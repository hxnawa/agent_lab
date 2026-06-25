# DeepSeek Tool Calling run guide

Use this file on the macOS intranet machine. Do not paste the real API key into
code, Git, screenshots, or the final report. Put it only in the shell environment
for the current terminal session.

## 1. Enter the project

```bash
cd /Users/user/Desktop/hyg/bjtu/react_angr_lab
```

## 2. Build the crackme

```bash
gcc crackme.c -o crackme
```

If `gcc` is unavailable, install Apple Command Line Tools:

```bash
xcode-select --install
```

## 3. Install dependencies

If you are using the `.venv` already created in this project, activate it:

```bash
source .venv/bin/activate
```

For a fresh Mac environment:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt
```

On Apple Silicon, old angr metadata may pull incompatible pinned wheels. The
local `.venv` in this project has already been adjusted with arm64-compatible
`capstone` and `unicorn` replacements.

## 4. Set the intranet LLM endpoint

```bash
export ONEAI_BASE_URL="https://oneai.17usoft.com/v1"
export ONEAI_API_KEY="<paste your key here>"
export ONEAI_MODEL="deepseek-v4-flash"
```

## 5. Run real LLM Tool Calling mode

```bash
python react_angr_agent.py --binary ./crackme --planner openai --model "$ONEAI_MODEL" --base-url "$ONEAI_BASE_URL" --api-key-env ONEAI_API_KEY --tool-choice auto --log-file run_log_deepseek.txt
```

The ONEAI DeepSeek endpoint may reject `tool_choice=required` in thinking mode,
so `auto` is the recommended setting. If you still want to test `required`, the
program will now retry with `auto` automatically when that specific error is
returned:

```bash
python react_angr_agent.py --binary ./crackme --planner openai --model "$ONEAI_MODEL" --base-url "$ONEAI_BASE_URL" --api-key-env ONEAI_API_KEY --tool-choice required --log-file run_log_deepseek.txt
```

## 6. What to submit

Submit `run_log_deepseek.txt` together with `report.md`. The log should show:

- `LLM: model=deepseek-v4-flash, base_url=https://oneai.17usoft.com/v1`
- At least 3 rounds of `Thought`, `Action`, and `Observation`
- Tool calls such as `inspect_binary`, `controlled_explore`, `solve_found_input`,
  and `verify_input`
- Final verification output containing `Success! Flag is found.`

Before sharing the log, quickly search it to confirm the API key was not printed:

```bash
grep -n "<your real key prefix>" run_log_deepseek.txt
```
