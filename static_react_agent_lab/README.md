# Static ReAct Agent Lab

This project analyzes `targets/challenge` only. It implements a ReAct loop where
an OpenAI-compatible LLM calls read-only radare2 and Ghidra tools, then emits a
structured vulnerability result.

## Environment

```bash
python -m pip install -r requirements.txt

export R2_BIN="${R2_BIN:-/opt/homebrew/bin/r2}"
export GHIDRA_HEADLESS="${GHIDRA_HEADLESS:-/Users/user/Desktop/hyg/ghidra_11.4.1_PUBLIC/support/analyzeHeadless}"

export ONEAI_BASE_URL="https://oneai.17usoft.com/v1"
export ONEAI_MODEL="deepseek-v4-flash"
export ONEAI_API_KEY="<your key>"
```

Do not put the real API key in source code, logs, screenshots, or reports.

## Run

```bash
python agent_static.py \
  --binary targets/challenge \
  --planner openai \
  --model "$ONEAI_MODEL" \
  --base-url "$ONEAI_BASE_URL" \
  --api-key-env ONEAI_API_KEY \
  --tool-choice auto \
  --max-rounds 10 \
  --log-file logs/run.txt \
  --vuln-file vuln.json
```

If the LLM endpoint is unavailable, `--planner scripted` can be used to verify
the local r2/Ghidra tool chain, but the official submission log should be
generated with `--planner openai`.

## Output

- `logs/run.txt`: complete Thought -> Action -> Observation log.
- `vuln.json`: final structured Agent result with exactly `vuln_type`,
  `location`, and `cause`.

The analysis is static only. The target binary is never executed.
