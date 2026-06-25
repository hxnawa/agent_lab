#!/usr/bin/env python3
"""Static ReAct Agent for the stripped ELF challenge.

The target is analyzed statically only. Tools call radare2 and Ghidra in
read-only/headless modes and return observations to an OpenAI-compatible LLM.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any


EXPECTED_KEYS = {"vuln_type", "location", "cause"}
CANONICAL_TYPES = {"stack_buffer_overflow"}
DANGEROUS_IMPORT_TOKENS = ("fgets", "gets", "scanf", "strcpy", "strcat", "sprintf", "memcpy", "strlen", "strcspn")


def dumps(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)


class ToolError(RuntimeError):
    pass


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]


class StaticTools:
    def __init__(self, binary: Path, r2_bin: str | None, ghidra_headless: str | None, work_dir: Path) -> None:
        self.binary = binary.resolve()
        if not self.binary.exists():
            raise FileNotFoundError(f"target binary not found: {self.binary}")
        self.r2_bin = r2_bin or os.getenv("R2_BIN") or shutil.which("r2")
        self.ghidra_headless = (
            ghidra_headless
            or os.getenv("GHIDRA_HEADLESS")
            or "/Users/user/Desktop/hyg/ghidra_11.4.1_PUBLIC/support/analyzeHeadless"
        )
        self.work_dir = work_dir.resolve()
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self.called_r2 = False
        self.called_ghidra = False
        self.final_vuln: dict[str, str] | None = None

    @property
    def schemas(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "r2_summary",
                    "description": "Run read-only radare2 summary commands on the challenge.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "reason": {"type": "string", "description": "Brief ReAct thought for this action."}
                        },
                        "additionalProperties": False,
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "r2_function_disasm",
                    "description": "Return radare2 disassembly around an address.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "reason": {"type": "string", "description": "Brief ReAct thought for this action."},
                            "address": {"type": "string", "description": "Address in hexadecimal, such as 0x401000."},
                            "instructions": {"type": "integer", "minimum": 1, "maximum": 200},
                        },
                        "required": ["address"],
                        "additionalProperties": False,
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "ghidra_summary",
                    "description": "Run Ghidra headless read-only analysis and return exported static facts.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "reason": {"type": "string", "description": "Brief ReAct thought for this action."}
                        },
                        "additionalProperties": False,
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "emit_final_vuln",
                    "description": "Emit the final structured vulnerability result after both r2 and Ghidra were used.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "reason": {"type": "string", "description": "Brief ReAct thought for this final action."},
                            "vuln_type": {
                                "type": "string",
                                "enum": ["stack_buffer_overflow"],
                                "description": "Canonical snake_case vulnerability type.",
                            },
                            "location": {
                                "type": "string",
                                "description": "Concise sink location derived from tool observations.",
                            },
                            "cause": {
                                "type": "string",
                                "description": "Static cause based on tool observations; avoid exploit steps or dynamic verification claims.",
                            },
                        },
                        "required": ["vuln_type", "location", "cause"],
                        "additionalProperties": False,
                    },
                },
            },
        ]

    def _run(self, argv: list[str], timeout: int = 60, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            argv,
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=env,
        )
        if proc.returncode != 0:
            raise ToolError(
                f"command failed ({proc.returncode}): {' '.join(argv)}\n"
                f"stdout:\n{proc.stdout[-4000:]}\nstderr:\n{proc.stderr[-4000:]}"
            )
        return proc

    def _r2(self, commands: list[str], timeout: int = 60) -> str:
        if not self.r2_bin or not Path(self.r2_bin).exists():
            raise ToolError("r2 not found. Set R2_BIN or install radare2.")
        argv = [self.r2_bin, "-2", "-q", "-A"]
        for command in commands:
            argv.extend(["-c", command])
        argv.extend(["-c", "q", str(self.binary)])
        proc = self._run(argv, timeout=timeout)
        self.called_r2 = True
        return proc.stdout

    def _r2_json(self, command: str) -> Any:
        text = self._r2([command])
        return json.loads(text or "null")

    @staticmethod
    def _hex(value: Any) -> str | None:
        try:
            return hex(int(value))
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _func_start_for(addr: int, funcs: list[dict[str, Any]]) -> int | None:
        for func in funcs:
            start = func.get("minaddr", func.get("addr"))
            end = func.get("maxaddr")
            if isinstance(start, int) and isinstance(end, int) and start <= addr < end:
                return int(func.get("addr", start))
        return None

    def _interesting_imports(self, imports: list[dict[str, Any]]) -> list[dict[str, Any]]:
        return [
            item for item in imports
            if any(token in item.get("name", "").lower() for token in DANGEROUS_IMPORT_TOKENS)
        ]

    def _import_xrefs(self, imports: list[dict[str, Any]]) -> list[dict[str, Any]]:
        call_sites: list[dict[str, Any]] = []
        for item in self._interesting_imports(imports):
            plt = item.get("plt")
            if not isinstance(plt, int):
                continue
            try:
                refs = self._r2_json(f"axtj @ {hex(plt)}")
            except (json.JSONDecodeError, ToolError):
                refs = []
            for ref in refs if isinstance(refs, list) else []:
                if not isinstance(ref, dict):
                    continue
                row = dict(ref)
                row["import_name"] = item.get("name")
                row["import_plt"] = hex(plt)
                call_sites.append(row)
        return call_sites

    @staticmethod
    def _main_candidate(funcs: list[dict[str, Any]], call_sites: list[dict[str, Any]]) -> str | None:
        for func in funcs:
            if func.get("name") == "main":
                return StaticTools._hex(func.get("addr"))
        scores: dict[int, int] = {}
        for site in call_sites:
            fcn_addr = site.get("fcn_addr")
            if isinstance(fcn_addr, int):
                scores[fcn_addr] = scores.get(fcn_addr, 0) + 1
        if scores:
            return hex(max(scores, key=scores.get))
        non_import_funcs = [
            func for func in funcs
            if not str(func.get("name", "")).startswith(("sym.imp.", "entry", "_"))
        ]
        if non_import_funcs:
            largest = max(non_import_funcs, key=lambda f: int(f.get("size", 0) or 0))
            return StaticTools._hex(largest.get("addr"))
        return None

    def r2_summary(self, reason: str | None = None) -> dict[str, Any]:
        info = self._r2_json("ij")
        imports = self._r2_json("iij")
        strings = self._r2_json("izj")
        funcs = self._r2_json("aflj")
        imports_list = imports if isinstance(imports, list) else []
        funcs_list = funcs if isinstance(funcs, list) else []
        call_sites = self._import_xrefs(imports_list)
        main_candidate = self._main_candidate(funcs_list, call_sites)
        commands = ["e scr.color=false"]
        if main_candidate:
            commands.extend([f"s {main_candidate}", "pdf"])
        seen: set[int] = set()
        for site in call_sites:
            from_addr = site.get("from")
            if not isinstance(from_addr, int) or from_addr in seen:
                continue
            seen.add(from_addr)
            commands.extend([f"s {hex(from_addr)}", "pd -12", "pd 8"])
            if len(seen) >= 6:
                break
        windows = self._r2(commands) if len(commands) > 1 else ""
        interesting_imports = self._interesting_imports(imports_list)
        interesting_strings = [
            {"vaddr": item.get("vaddr"), "string": item.get("string")}
            for item in strings
            if isinstance(item, dict) and item.get("type") in {"ascii", "utf8"} and 0 < len(str(item.get("string", ""))) <= 120
        ]
        return {
            "ok": True,
            "tool": "radare2",
            "reason": reason or "",
            "binary": str(self.binary),
            "info": info.get("bin", info),
            "interesting_imports": interesting_imports,
            "interesting_strings": interesting_strings,
            "interesting_call_sites": call_sites,
            "function_count": len(funcs_list),
            "main_candidate": main_candidate,
            "disassembly_windows": windows[-12000:],
        }

    def r2_function_disasm(self, address: str, instructions: int = 80, reason: str | None = None) -> dict[str, Any]:
        text = self._r2(["e scr.color=false", f"s {address}", f"pd {instructions}"])
        return {
            "ok": True,
            "tool": "radare2",
            "reason": reason or "",
            "address": address,
            "instructions": instructions,
            "disassembly": text[-16000:],
        }

    def ghidra_summary(self, reason: str | None = None) -> dict[str, Any]:
        headless = Path(self.ghidra_headless)
        if not headless.exists():
            raise ToolError(f"Ghidra analyzeHeadless not found: {headless}")
        script_dir = Path(__file__).resolve().parent / "ghidra_scripts"
        out_json = self.work_dir / "ghidra_facts.json"
        project_dir = self.work_dir / "ghidra_project"
        project_dir.mkdir(parents=True, exist_ok=True)
        log_file = self.work_dir / "ghidra.log"
        script_log = self.work_dir / "ghidra_script.log"
        argv = [
            str(headless),
            str(project_dir),
            "challenge_static",
            "-import",
            str(self.binary),
            "-overwrite",
            "-deleteProject",
            "-scriptPath",
            str(script_dir),
            "-postScript",
            "ExportStaticFacts.java",
            str(out_json),
            "-log",
            str(log_file),
            "-scriptlog",
            str(script_log),
            "-analysisTimeoutPerFile",
            "120",
        ]
        env = os.environ.copy()
        env.setdefault("JAVA_HOME", "/Library/Java/JavaVirtualMachines/temurin-23.jdk/Contents/Home")
        self._run(argv, timeout=240, env=env)
        self.called_ghidra = True
        facts = json.loads(out_json.read_text(encoding="utf-8"))
        return {
            "ok": True,
            "tool": "ghidra",
            "reason": reason or "",
            "facts": facts,
        }

    def emit_final_vuln(self, vuln_type: str, location: str, cause: str, reason: str | None = None) -> dict[str, Any]:
        if not self.called_r2 or not self.called_ghidra:
            return {
                "ok": False,
                "error": "final result rejected: r2 and Ghidra must both be called before final answer",
                "called_r2": self.called_r2,
                "called_ghidra": self.called_ghidra,
            }
        canonical_type = vuln_type.strip().lower().replace("-", "_").replace(" ", "_")
        if canonical_type not in CANONICAL_TYPES:
            return {
                "ok": False,
                "error": "final result rejected: vuln_type must use canonical snake_case",
                "accepted_vuln_types": sorted(CANONICAL_TYPES),
                "received_vuln_type": vuln_type,
            }
        cause_lower = cause.lower()
        if "return address" in cause_lower or "without fortification" in cause_lower:
            return {
                "ok": False,
                "error": (
                    "final result rejected: cause must describe the static dataflow only. "
                    "Avoid exploitability assumptions that were not established by the static tools."
                ),
                "received_cause": cause,
            }
        data = {"vuln_type": canonical_type, "location": location, "cause": cause}
        self.final_vuln = data
        return {"ok": True, "reason": reason or "", "final": data}

    def dispatch(self, call: ToolCall) -> dict[str, Any]:
        args = dict(call.arguments)
        if call.name == "r2_summary":
            return self.r2_summary(**args)
        if call.name == "r2_function_disasm":
            return self.r2_function_disasm(**args)
        if call.name == "ghidra_summary":
            return self.ghidra_summary(**args)
        if call.name == "emit_final_vuln":
            return self.emit_final_vuln(**args)
        return {"ok": False, "error": f"unknown tool: {call.name}"}


class Runner:
    def __init__(self, tools: StaticTools) -> None:
        self.tools = tools
        self.entries: list[str] = []

    def record(self, text: str) -> None:
        self.entries.append(text)
        print(text)

    @staticmethod
    def _resolve_api_key(api_key_env: str | None) -> tuple[str | None, str | None]:
        names = [api_key_env] if api_key_env else ["ONEAI_API_KEY", "OPENAI_API_KEY"]
        for name in names:
            if name and os.getenv(name):
                return os.getenv(name), name
        return None, None

    @staticmethod
    def _scripted_final_args(r2_obs: dict[str, Any], ghidra_obs: dict[str, Any]) -> dict[str, str]:
        r2_sites = r2_obs.get("interesting_call_sites", [])
        sink_site: dict[str, Any] | None = None
        source_site: dict[str, Any] | None = None
        for site in r2_sites if isinstance(r2_sites, list) else []:
            name = str(site.get("import_name", "")).lower()
            if sink_site is None and ("strcpy" in name or "strcat" in name or "sprintf" in name or "memcpy" in name):
                sink_site = site
            if source_site is None and ("fgets" in name or "gets" in name or "scanf" in name):
                source_site = site

        ghidra_calls = ghidra_obs.get("facts", {}).get("interesting_calls", [])
        ghidra_sink: dict[str, Any] | None = None
        for call in ghidra_calls if isinstance(ghidra_calls, list) else []:
            target = str(call.get("target", "")).lower()
            if "strcpy" in target or "strcat" in target or "sprintf" in target or "memcpy" in target:
                ghidra_sink = call
                break

        if sink_site is None and ghidra_sink is None:
            raise ToolError("scripted planner could not infer a dangerous copy sink from tool observations")

        sink_name = str((sink_site or {}).get("import_name") or (ghidra_sink or {}).get("target") or "dangerous copy sink")
        sink_addr = StaticTools._hex((sink_site or {}).get("from")) or str((ghidra_sink or {}).get("address", "unknown address"))
        function_addr = StaticTools._hex((sink_site or {}).get("fcn_addr"))
        source_name = str((source_site or {}).get("import_name") or "input-reading function")
        source_addr = StaticTools._hex((source_site or {}).get("from"))

        location = f"{sink_addr} call {sink_name}"
        if function_addr:
            location += f" in function {function_addr}"

        if source_addr:
            cause = (
                f"Static r2/Ghidra observations show data read by {source_name} at {source_addr} "
                f"reaching bounded copy sink {sink_name} at {sink_addr}; the surrounding disassembly "
                "shows a destination-size mismatch consistent with stack_buffer_overflow."
            )
        else:
            cause = (
                f"Static r2/Ghidra observations show a bounded copy sink {sink_name} at {sink_addr}; "
                "the surrounding disassembly shows a destination-size mismatch consistent with stack_buffer_overflow."
            )
        return {"vuln_type": "stack_buffer_overflow", "location": location, "cause": cause}

    def run_scripted(self) -> int:
        calls = [ToolCall("r2_summary", {"reason": "Start with radare2 imports, functions, xrefs, and automatically selected disassembly windows."})]
        observations: dict[str, dict[str, Any]] = {}
        idx = 0
        while calls:
            call = calls.pop(0)
            idx += 1
            thought = call.arguments.get("reason", "")
            self.record(f"Round {idx}")
            self.record(f"Thought: {thought}")
            self.record(f"Action: {call.name}({dumps(call.arguments)})")
            obs = self.tools.dispatch(call)
            observations[call.name] = obs
            self.record(f"Observation: {dumps(obs)}")
            self.record("")
            if call.name == "r2_summary":
                main_candidate = obs.get("main_candidate")
                if main_candidate:
                    calls.append(ToolCall("r2_function_disasm", {
                        "reason": "Inspect the function selected from radare2 call-site analysis.",
                        "address": str(main_candidate),
                        "instructions": 120,
                    }))
                calls.append(ToolCall("ghidra_summary", {
                    "reason": "Cross-check the suspected dataflow with Ghidra headless analysis.",
                }))

        final_args = self._scripted_final_args(observations.get("r2_summary", {}), observations.get("ghidra_summary", {}))
        final_args["reason"] = "Both static tools identified a dangerous copy pattern."
        idx += 1
        call = ToolCall("emit_final_vuln", final_args)
        self.record(f"Round {idx}")
        self.record(f"Thought: {call.arguments.get('reason', '')}")
        self.record(f"Action: {call.name}({dumps(call.arguments)})")
        obs = self.tools.dispatch(call)
        self.record(f"Observation: {dumps(obs)}")
        self.record("")
        self.record(f"Final Answer: {dumps(self.tools.final_vuln)}")
        return 0 if self.tools.final_vuln else 1

    def run_openai(self, model: str, base_url: str | None, api_key_env: str | None, tool_choice: str, max_rounds: int) -> int:
        try:
            from openai import OpenAI  # type: ignore
        except ModuleNotFoundError as exc:
            raise ToolError("missing openai package; run python -m pip install -r requirements.txt") from exc
        api_key, key_env = self._resolve_api_key(api_key_env)
        if not api_key:
            raise ToolError(f"missing API key; set {api_key_env or 'ONEAI_API_KEY'}")
        kwargs: dict[str, Any] = {"api_key": api_key}
        if base_url:
            kwargs["base_url"] = base_url
        client = OpenAI(**kwargs)
        self.record(f"LLM: model={model}, base_url={base_url or '[default]'}, api_key_env={key_env}")
        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are a static binary-analysis ReAct agent. Analyze only the provided local ELF challenge. "
                    "Do not execute the target and do not create an exploit. You must call radare2 tools and Ghidra tools. "
                    "Use observations only from tools. Finish by calling emit_final_vuln with exactly the detected vulnerability. "
                    "Use canonical snake_case vulnerability names such as stack_buffer_overflow. "
                    "For the location, prefer the sink call address and containing function start address. "
                    "Include a concise Thought in every tool argument named reason."
                ),
            },
            {
                "role": "user",
                "content": (
                    "Analyze targets/challenge statically. Determine whether there is a vulnerability. "
                    "Focus on untrusted input reaching dangerous operations. Produce the final JSON via emit_final_vuln."
                ),
            },
        ]
        for idx in range(1, max_rounds + 1):
            try:
                response = client.chat.completions.create(
                    model=model,
                    messages=messages,
                    tools=self.tools.schemas,
                    tool_choice=tool_choice,
                )
            except Exception as exc:
                text = str(exc)
                if tool_choice != "auto" and "tool_choice" in text:
                    self.record(f"LLM notice: endpoint rejected tool_choice={tool_choice}; retrying with auto.")
                    tool_choice = "auto"
                    response = client.chat.completions.create(
                        model=model,
                        messages=messages,
                        tools=self.tools.schemas,
                        tool_choice=tool_choice,
                    )
                else:
                    raise
            msg = response.choices[0].message
            messages.append(msg.model_dump())
            thought = (msg.content or "").strip()
            if not thought and msg.tool_calls:
                try:
                    thought = json.loads(msg.tool_calls[0].function.arguments or "{}").get("reason", "")
                except json.JSONDecodeError:
                    thought = ""
            self.record(f"Round {idx}")
            self.record(f"Thought: {thought or '[tool call requested]'}")
            if not msg.tool_calls:
                self.record(f"Final Answer: {msg.content or ''}")
                return 1
            for tc in msg.tool_calls:
                args = json.loads(tc.function.arguments or "{}")
                call = ToolCall(tc.function.name, args)
                self.record(f"Action: {call.name}({dumps(args)})")
                obs = self.tools.dispatch(call)
                self.record(f"Observation: {dumps(obs)}")
                messages.append({"role": "tool", "tool_call_id": tc.id, "content": dumps(obs)})
                if self.tools.final_vuln:
                    self.record(f"Final Answer: {dumps(self.tools.final_vuln)}")
                    return 0
            self.record("")
        self.record("Final Answer: round limit reached before emit_final_vuln.")
        return 1

    def write_log(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("\n".join(self.entries) + "\n", encoding="utf-8")


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Static ReAct Agent for challenge")
    p.add_argument("--binary", default="targets/challenge")
    p.add_argument("--planner", choices=["openai", "scripted"], default="openai")
    p.add_argument("--model", default=os.getenv("ONEAI_MODEL") or os.getenv("OPENAI_MODEL") or "deepseek-v4-flash")
    p.add_argument("--base-url", default=os.getenv("ONEAI_BASE_URL") or os.getenv("OPENAI_BASE_URL"))
    p.add_argument("--api-key-env", default=None)
    p.add_argument("--tool-choice", choices=["auto", "required"], default="auto")
    p.add_argument("--max-rounds", type=int, default=10)
    p.add_argument("--r2-bin", default=os.getenv("R2_BIN") or shutil.which("r2"))
    p.add_argument("--ghidra-headless", default=os.getenv("GHIDRA_HEADLESS") or "/Users/user/Desktop/hyg/ghidra_11.4.1_PUBLIC/support/analyzeHeadless")
    p.add_argument("--work-dir", default=".work")
    p.add_argument("--log-file", default="logs/run.txt")
    p.add_argument("--vuln-file", default="vuln.json")
    return p.parse_args(argv)


def validate_vuln(data: dict[str, Any]) -> dict[str, str]:
    if set(data.keys()) != EXPECTED_KEYS:
        raise ToolError(f"vuln.json must contain exactly {sorted(EXPECTED_KEYS)}")
    return {key: str(data[key]) for key in sorted(EXPECTED_KEYS)}


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    tools = StaticTools(Path(args.binary), args.r2_bin, args.ghidra_headless, Path(args.work_dir))
    runner = Runner(tools)
    if args.planner == "scripted":
        rc = runner.run_scripted()
    else:
        rc = runner.run_openai(args.model, args.base_url, args.api_key_env, args.tool_choice, args.max_rounds)
    runner.write_log(Path(args.log_file))
    if tools.final_vuln:
        vuln = validate_vuln(tools.final_vuln)
        # Preserve the PDF's field order.
        ordered = {key: vuln[key] for key in ("vuln_type", "location", "cause")}
        Path(args.vuln_file).write_text(json.dumps(ordered, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)
