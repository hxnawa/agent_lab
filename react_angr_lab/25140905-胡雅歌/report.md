# 实验报告：基于 ReAct Agent 与 angr 的自动化逆向分析

## 1. 实验目标

本实验将 ReAct（Reasoning + Acting）闭环用于本地 crackme 逆向：由决策层选择分析动作，由 angr 工具层执行二进制加载、符号执行、路径约束求解和 concrete 输入验证，最终求得能触发 `Success! Flag is found.` 的输入。

## 2. 交付物清单

- `crackme.c`：实验目标程序源码。
- `crackme`：macOS arm64 环境下编译得到的目标二进制。
- `react_angr_agent.py`：ReAct 主循环与 angr 工具封装源码。
- `requirements.txt`：Python 依赖说明。
- `run_log_deepseek.txt`：真实 DeepSeek/ONEAI Tool Calling 运行日志，包含 4 轮完整 Thought -> Action -> Observation。
- `run_log.txt`：离线 scripted planner 的备用验证日志。
- `README.md` / `DEEPSEEK_INTRANET_RUN.md`：构建、依赖安装和运行说明。

## 3. 目标程序

目标源码位于 `crackme.c`，核心逻辑如下：

- 输入长度小于 4 时输出 `Wrong password!`。
- `input[0] == 'A'` 才继续。
- `input[1] == 'B'` 会进入 `gadget_trap()` 死循环，应避免。
- `input[1] == 'Z'` 后继续检查：
  - `(input[2] ^ 0x12) == 'q'`
  - `(input[3] + 3) == 'H'`

因此第三位为 `ord('q') ^ 0x12 = 0x63 = 'c'`，第四位为 `ord('H') - 3 = 0x45 = 'E'`，最终最短有效输入为 `AZcE`。

## 4. 工具封装说明

源码文件 `react_angr_agent.py` 中封装了 4 个可由 Agent 调用的工具：

1. `inspect_binary()`
   加载目标二进制，返回架构、入口地址、关键符号地址以及 `Success`、`Wrong`、`trapped` 等语义字符串。

2. `controlled_explore(find_text, avoid_texts, max_steps)`
   使用符号 stdin 构造初始状态，约束输入为可打印字符；调用 angr 的 SimulationManager，寻找 stdout 中包含 `Success! Flag is found.` 的路径，同时避免 `gadget_trap` 地址、`trapped` 输出和错误路径。
   在当前 macOS arm64 验证环境中，Mach-O 的动态入口支持不完整，因此该工具在入口探索失败后自动切换到 `check_password` 函数级符号执行：用 `nm/otool/objdump/strings` 定位函数、stub 和成功/失败基本块，hook `strlen`/`puts`，再用 angr 搜索成功分支。

3. `solve_found_input()`
   在已找到成功状态后，从该状态的 solver 中求解符号 stdin，得到 concrete 输入。

4. `verify_input(candidate)`
   将候选输入喂给真实本地二进制，检查 stdout 是否包含成功字符串。

## 5. ReAct 主循环

主程序支持两种决策层：

- `--planner scripted`：离线、确定性的 ReAct 决策层，用于没有 API Key 的环境，能稳定生成不少于 3 轮完整 Thought -> Action -> Observation 日志。
- `--planner openai`：通过 OpenAI/兼容 API 的 tool calling 机制驱动同一套工具派发逻辑。程序已支持通过 `--base-url`、`--api-key-env` 和 `--model` 接入内网 DeepSeek/ONEAI 服务，例如 `deepseek-v4-flash`。

本次正式运行使用 `deepseek-v4-flash`，通过 OpenAI-compatible Tool Calling 接口调用工具，日志保存在 `run_log_deepseek.txt`。本地离线备用验证日志保存在 `run_log.txt`。正式日志中的闭环如下：

1. Thought：`Let's inspect the binary to understand its structure, strings, and symbols.`
   Action：`inspect_binary()`
   Observation：返回关键字符串、符号和架构信息。

2. Thought：`Explore to find the success path while avoiding the trap and wrong password paths.`
   Action：`controlled_explore(...)`
   Observation：函数级 fallback 在 `0x100003e48` 找到成功状态，并避开错误输出和 `gadget_trap`。

3. Thought：`Found success path, now solve for concrete stdin bytes.`
   Action：`solve_found_input()`
   Observation：得到 `input_full = AZcE@@@@@`，最短有效输入为 `AZcE`。

4. Thought：`Verify the solved input "AZcE" against the actual binary.`
   Action：`verify_input(candidate="AZcE")`
   Observation：程序输出 `Success! Flag is found.`。

## 6. 运行方法

```bash
gcc crackme.c -o crackme
python -m pip install -r requirements.txt
python react_angr_agent.py --binary ./crackme --planner scripted --log-file run_log.txt
```

内网 DeepSeek/ONEAI Tool Calling 模式：

```bash
export ONEAI_BASE_URL="https://oneai.17usoft.com/v1"
export ONEAI_API_KEY="<your key>"
export ONEAI_MODEL="deepseek-v4-flash"
python react_angr_agent.py --binary ./crackme --planner openai --model "$ONEAI_MODEL" --base-url "$ONEAI_BASE_URL" --api-key-env ONEAI_API_KEY --tool-choice auto --log-file run_log_deepseek.txt
```

## 7. 运行结果

最终求得输入：

```text
AZcE
```

验证运行时，程序输出：

```text
Enter password: Success! Flag is found.
```

实际 `run_log_deepseek.txt` 中共有 4 轮真实 LLM Tool Calling 闭环。日志开头记录了 `LLM: model=deepseek-v4-flash, base_url=https://oneai.17usoft.com/v1, api_key_env=ONEAI_API_KEY`，没有记录 API Key 明文。第 2 轮 `controlled_explore` 的函数级 fallback 找到成功地址 `0x100003e48`，同时避开错误输出块和 `gadget_trap`；第 3 轮 solver 给出 `input_full = AZcE@@@@@`，其中最短有效前缀为 `AZcE`；第 4 轮对真实二进制验证成功。

## 8. 思考题

在本实验中，LLM/Agent 决策层主要承担“语义理解、任务分解、搜索策略选择和工具编排”的角色。纯符号执行如果盲目遍历所有路径，会被 `input[1] == 'B'` 后的死循环拖入无效路径，也会在大量失败分支上消耗资源；而 ReAct 决策层可以先观察二进制中的语义线索，例如 `Success!`、`trapped`、`Wrong password!`，再把这些线索转化为 angr 的 `find`/`avoid` 条件。这样，LLM 不直接替代符号执行的严密约束求解，而是在更高层提供目标导向和剪枝策略，从而缓解搜索空间膨胀。


