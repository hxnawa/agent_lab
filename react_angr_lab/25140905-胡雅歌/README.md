# ReAct + angr crackme lab

This directory contains the deliverables for `agent-lab.pdf`.

## Files

- `crackme.c`: target program from the lab handout.
- `react_angr_agent.py`: ReAct-style driver. It exposes angr-backed tools and dispatches actions from either a deterministic offline planner or an OpenAI tool-calling model.
- `requirements.txt`: Python dependencies.
- `report.md`: short lab report and thought question answer.
- `run_log.txt`: generated execution log after running the agent.

## Build

```bash
gcc crackme.c -o crackme
```

## Install dependencies

```bash
python -m pip install -r requirements.txt
```

If you use the OpenAI-compatible planner, also set an API key and optional model.
For the intranet DeepSeek endpoint on macOS, use these variables:

```bash
export ONEAI_BASE_URL="https://oneai.17usoft.com/v1"
export ONEAI_API_KEY="<your key>"
export ONEAI_MODEL="deepseek-v4-flash"
```

Do not write the real key into any source file or report.

## Run

Offline deterministic ReAct loop:

```bash
python react_angr_agent.py --binary ./crackme --planner scripted --log-file run_log.txt
```

OpenAI-compatible tool-calling loop:

```bash
python react_angr_agent.py --binary ./crackme --planner openai --model "$ONEAI_MODEL" --base-url "$ONEAI_BASE_URL" --api-key-env ONEAI_API_KEY --tool-choice auto --log-file run_log_deepseek.txt
```

The ONEAI DeepSeek endpoint may reject `tool_choice=required` in thinking mode,
so `auto` is the recommended setting for this service.
The generated `run_log_deepseek.txt` should contain the real LLM Tool Calling
trace.

Expected password:

```text
AZcE
```

## Verification note

This copy was verified on macOS arm64. The local `.venv` uses `angr==9.2.102`
with arm64-compatible `capstone`/`unicorn` replacements because the pinned
versions in angr's metadata are not usable on this machine. `run_log.txt`
contains the successful 4-round Thought -> Action -> Observation trace.

On Linux or Windows, start with the normal `requirements.txt` installation. If
your platform has the same dependency issue, install an architecture-compatible
`capstone` wheel and a newer `unicorn` wheel, then rerun the agent.
