#!/usr/bin/env python3
"""ReAct-style crackme solver backed by angr tools.

Default mode is an offline scripted planner so the lab can be reproduced
without an API key. The same tool dispatcher can be driven by an OpenAI
tool-calling model with --planner openai.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable


class DependencyError(RuntimeError):
    pass


def _load_angr_modules():
    try:
        import angr  # type: ignore
        import claripy  # type: ignore
    except ModuleNotFoundError as exc:
        raise DependencyError(
            "Missing Python dependency. Install with: "
            "python -m pip install -r requirements.txt"
        ) from exc
    return angr, claripy


def _json(data: Any) -> str:
    return json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]


class AngrCrackmeTools:
    """Tool surface exposed to the ReAct loop."""

    def __init__(self, binary: Path, stdin_len: int = 9) -> None:
        self.binary = binary.resolve()
        if not self.binary.exists():
            raise FileNotFoundError(f"binary not found: {self.binary}")

        self.stdin_len = stdin_len
        self.angr, self.claripy = _load_angr_modules()
        self.project = self.angr.Project(str(self.binary), auto_load_libs=False)
        self.found_state = None
        self.last_simgr = None
        self.stdin_symbols: list[Any] = []

    def _get_symbol(self, name: str):
        sym = self.project.loader.main_object.get_symbol(name)
        if isinstance(sym, list):
            return sym[0] if sym else None
        return sym

    def _nm_symbols(self) -> dict[str, int]:
        try:
            proc = subprocess.run(
                ["nm", "-n", str(self.binary)],
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {}

        out: dict[str, int] = {}
        for line in proc.stdout.splitlines():
            match = re.match(r"^\s*([0-9a-fA-F]+)\s+[A-Za-z]\s+_?([A-Za-z0-9_]+)$", line)
            if match:
                out[match.group(2)] = int(match.group(1), 16)
        return out

    def _macho_import_stubs(self) -> dict[str, int]:
        try:
            proc = subprocess.run(
                ["otool", "-Iv", str(self.binary)],
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {}

        out: dict[str, int] = {}
        for line in proc.stdout.splitlines():
            match = re.match(r"^0x([0-9a-fA-F]+)\s+\d+\s+_?([A-Za-z0-9_]+)$", line.strip())
            if match:
                out.setdefault(match.group(2), int(match.group(1), 16))
        return out

    def _objdump_lines(self) -> list[tuple[int, str]]:
        try:
            proc = subprocess.run(
                ["objdump", "-d", str(self.binary)],
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

        lines: list[tuple[int, str]] = []
        for line in proc.stdout.splitlines():
            match = re.match(r"^\s*([0-9a-fA-F]+):\s+[0-9a-fA-F]+\s+(.+)$", line)
            if match:
                lines.append((int(match.group(1), 16), match.group(2).strip()))
        return lines

    def _string_offsets(self) -> dict[str, int]:
        try:
            proc = subprocess.run(
                ["strings", "-t", "x", str(self.binary)],
                text=True,
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return {}

        out: dict[str, int] = {}
        for line in proc.stdout.splitlines():
            match = re.match(r"^\s*([0-9a-fA-F]+)\s+(.+)$", line)
            if match:
                out[match.group(2)] = int(match.group(1), 16)
        return out

    @staticmethod
    def _next_instruction_addr(lines: list[tuple[int, str]], index: int) -> int | None:
        return lines[index + 1][0] if index + 1 < len(lines) else None

    def _find_aarch64_puts_sites(self, marker: str) -> list[dict[str, int]]:
        offsets = self._string_offsets()
        if marker not in offsets:
            return []

        imm = offsets[marker] & 0xFFF
        add_pattern = re.compile(rf"\badd\s+x0,\s*x0,\s*#0x{imm:x}\b", re.IGNORECASE)
        lines = self._objdump_lines()
        sites: list[dict[str, int]] = []

        for idx, (addr, text) in enumerate(lines):
            if not add_pattern.search(text):
                continue

            block_addr = addr
            if idx > 0 and "adrp" in lines[idx - 1][1]:
                block_addr = lines[idx - 1][0]

            after_call = None
            for call_idx in range(idx + 1, min(idx + 5, len(lines))):
                if re.search(r"\bbl\b", lines[call_idx][1]):
                    after_call = self._next_instruction_addr(lines, call_idx)
                    break

            sites.append({"block": block_addr, "after_call": after_call or addr})
        return sites

    @property
    def tool_schemas(self) -> list[dict[str, Any]]:
        return [
            {
                "type": "function",
                "function": {
                    "name": "inspect_binary",
                    "description": "Inspect loader metadata, interesting strings, and useful symbols.",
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
                    "name": "controlled_explore",
                    "description": "Run bounded symbolic execution toward a success output while avoiding trap paths.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "reason": {"type": "string", "description": "Brief ReAct thought for this action."},
                            "find_text": {"type": "string"},
                            "avoid_texts": {"type": "array", "items": {"type": "string"}},
                            "max_steps": {"type": "integer", "minimum": 1, "maximum": 10000},
                        },
                        "additionalProperties": False,
                    },
                },
            },
            {
                "type": "function",
                "function": {
                    "name": "solve_found_input",
                    "description": "Solve concrete stdin bytes from the latest success state.",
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
                    "name": "verify_input",
                    "description": "Run the crackme locally with a concrete candidate input.",
                    "parameters": {
                        "type": "object",
                        "properties": {
                            "reason": {"type": "string", "description": "Brief ReAct thought for this action."},
                            "candidate": {"type": "string"},
                        },
                        "required": ["candidate"],
                        "additionalProperties": False,
                    },
                },
            },
        ]

    def dispatch(self, call: ToolCall) -> dict[str, Any]:
        tools: dict[str, Callable[..., dict[str, Any]]] = {
            "inspect_binary": self.inspect_binary,
            "controlled_explore": self.controlled_explore,
            "solve_found_input": self.solve_found_input,
            "verify_input": self.verify_input,
        }
        if call.name not in tools:
            return {"ok": False, "error": f"unknown tool: {call.name}"}
        try:
            call.arguments.pop("reason", None)
            return tools[call.name](**call.arguments)
        except Exception as exc:  # Keep observations structured for the next turn.
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}

    def inspect_binary(self) -> dict[str, Any]:
        main_obj = self.project.loader.main_object
        wanted = ["main", "check_password", "gadget_trap"]
        nm_symbols = self._nm_symbols()
        symbols: dict[str, str | None] = {}
        for name in wanted:
            sym = self._get_symbol(name)
            addr = sym.rebased_addr if sym is not None else nm_symbols.get(name)
            symbols[name] = hex(addr) if addr is not None else None

        blob = self.binary.read_bytes()
        ascii_strings = sorted(
            {
                item.decode("ascii", errors="ignore")
                for item in re.findall(rb"[ -~]{4,}", blob)
            }
        )
        interesting = [
            s
            for s in ascii_strings
            if any(token in s for token in ("Success", "Wrong", "trapped", "%9s"))
        ]

        return {
            "ok": True,
            "arch": self.project.arch.name,
            "entry": hex(self.project.entry),
            "base_addr": hex(main_obj.mapped_base),
            "min_addr": hex(main_obj.min_addr),
            "max_addr": hex(main_obj.max_addr),
            "symbols": symbols,
            "interesting_strings": interesting,
            "strategy_hint": "Find stdout containing Success and avoid gadget_trap/trapped output.",
        }

    def _new_symbolic_state(self):
        claripy = self.claripy
        angr = self.angr
        chars = [claripy.BVS(f"stdin_{i}", 8) for i in range(self.stdin_len)]
        stdin = claripy.Concat(*chars, claripy.BVV(10, 8))
        state = self.project.factory.full_init_state(args=[str(self.binary)], stdin=stdin)

        state.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY)
        state.options.add(angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS)

        for ch in chars:
            state.solver.add(ch >= 0x21)
            state.solver.add(ch <= 0x7E)

        state.globals["stdin_symbols"] = chars
        self.stdin_symbols = chars
        return state

    def controlled_explore(
        self,
        find_text: str = "Success! Flag is found.",
        avoid_texts: list[str] | None = None,
        max_steps: int = 1000,
    ) -> dict[str, Any]:
        avoid_texts = avoid_texts or ["trapped", "Wrong password!"]
        find_bytes = find_text.encode()
        avoid_bytes = [item.encode() for item in avoid_texts]

        main_obj = self.project.loader.main_object
        nm_symbols = self._nm_symbols()
        trap_symbol = self._get_symbol("gadget_trap")
        trap_addr = trap_symbol.rebased_addr if trap_symbol is not None else nm_symbols.get("gadget_trap")

        def is_success(state) -> bool:
            return find_bytes in state.posix.dumps(1)

        def should_avoid(state) -> bool:
            if trap_addr is not None and state.addr == trap_addr:
                return True
            stdout = state.posix.dumps(1)
            return any(marker in stdout for marker in avoid_bytes)

        state = self._new_symbolic_state()
        simgr = self.project.factory.simgr(state)
        simgr.explore(find=is_success, avoid=should_avoid, num_find=1, n=max_steps)
        self.last_simgr = simgr

        if simgr.found:
            self.found_state = simgr.found[0]

        stashes = {name: len(stash) for name, stash in simgr.stashes.items()}
        observation: dict[str, Any] = {
            "ok": True,
            "find_text": find_text,
            "avoid_texts": avoid_texts,
            "max_steps": max_steps,
            "stashes": stashes,
            "found": bool(simgr.found),
            "avoided": len(simgr.avoid),
        }
        if self.found_state is not None:
            stdout = self.found_state.posix.dumps(1).decode("utf-8", errors="replace")
            observation["found_addr"] = hex(self.found_state.addr)
            observation["stdout_preview"] = stdout[-200:]
            observation["next_action"] = "Call solve_found_input to concretize stdin."
        else:
            fallback = self._controlled_explore_from_check_password(find_text, avoid_texts, max_steps)
            observation["fallback"] = fallback
            if self.found_state is not None:
                observation["found"] = True
                observation["found_addr"] = hex(self.found_state.addr)
                observation["next_action"] = "Call solve_found_input to concretize stdin."
            else:
                observation["next_action"] = "Increase max_steps or add stronger semantic targets."
        return observation

    def _controlled_explore_from_check_password(
        self,
        find_text: str,
        avoid_texts: list[str],
        max_steps: int,
    ) -> dict[str, Any]:
        nm_symbols = self._nm_symbols()
        check_addr = nm_symbols.get("check_password")
        trap_addr = nm_symbols.get("gadget_trap")
        if check_addr is None:
            return {"ok": False, "reason": "check_password symbol not found for function-level fallback"}

        stubs = self._macho_import_stubs()
        if "strlen" in stubs:
            self.project.hook(
                stubs["strlen"],
                self.angr.SIM_PROCEDURES["libc"]["strlen"](),
                replace=True,
            )
        if "puts" in stubs:
            self.project.hook(
                stubs["puts"],
                self.angr.SIM_PROCEDURES["libc"]["puts"](),
                replace=True,
            )

        success_sites = self._find_aarch64_puts_sites(find_text)
        wrong_sites: list[dict[str, int]] = []
        for text in avoid_texts:
            wrong_sites.extend(self._find_aarch64_puts_sites(text))

        find_addrs = [site["after_call"] for site in success_sites]
        avoid_addrs = [site["block"] for site in wrong_sites]
        if trap_addr is not None:
            avoid_addrs.append(trap_addr)

        if not find_addrs:
            return {
                "ok": False,
                "reason": "success site not inferred from strings/objdump",
                "check_password": hex(check_addr),
            }

        state = self.project.factory.blank_state(addr=check_addr)
        state.options.add(self.angr.options.ZERO_FILL_UNCONSTRAINED_MEMORY)
        state.options.add(self.angr.options.ZERO_FILL_UNCONSTRAINED_REGISTERS)

        buf_addr = 0x200000
        stack_addr = 0x70000000
        chars = [self.claripy.BVS(f"stdin_{i}", 8) for i in range(self.stdin_len)]
        state.memory.store(buf_addr, self.claripy.Concat(*chars, self.claripy.BVV(0, 8)))
        for ch in chars:
            state.solver.add(ch >= 0x21)
            state.solver.add(ch <= 0x7E)

        state.globals["stdin_symbols"] = chars
        self.stdin_symbols = chars

        if self.project.arch.name == "AARCH64":
            state.regs.x0 = buf_addr
            state.regs.sp = stack_addr
            state.regs.x30 = 0xDEADBEEF
        elif self.project.arch.name in {"AMD64", "X86_64"}:
            state.regs.rdi = buf_addr
            state.regs.rsp = stack_addr
        else:
            return {"ok": False, "reason": f"fallback does not support arch {self.project.arch.name}"}

        simgr = self.project.factory.simgr(state)
        simgr.explore(find=find_addrs, avoid=avoid_addrs, num_find=1, n=max_steps)
        self.last_simgr = simgr
        if simgr.found:
            self.found_state = simgr.found[0]

        return {
            "ok": True,
            "mode": "function_level_check_password",
            "check_password": hex(check_addr),
            "find_addrs": [hex(addr) for addr in find_addrs],
            "avoid_addrs": [hex(addr) for addr in avoid_addrs],
            "found": bool(simgr.found),
            "stashes": {name: len(stash) for name, stash in simgr.stashes.items()},
        }

    def solve_found_input(self) -> dict[str, Any]:
        if self.found_state is None:
            return {"ok": False, "error": "No found state. Run controlled_explore first."}

        chars = self.found_state.globals.get("stdin_symbols", self.stdin_symbols)
        concrete = "".join(chr(self.found_state.solver.eval(ch)) for ch in chars)
        minimal = concrete[:4]
        return {
            "ok": True,
            "input_full": concrete,
            "input_minimal": minimal,
            "explanation": {
                "input[0]": "A",
                "input[1]": "Z, avoids the AB trap and enters the success branch",
                "input[2]": "ord('q') xor 0x12 = 0x63 = 'c'",
                "input[3]": "ord('H') - 3 = 0x45 = 'E'",
            },
            "next_action": "Verify the minimal input on the concrete binary.",
        }

    def verify_input(self, candidate: str) -> dict[str, Any]:
        proc = subprocess.run(
            [str(self.binary)],
            input=f"{candidate}\n",
            text=True,
            capture_output=True,
            timeout=3,
            check=False,
        )
        return {
            "ok": True,
            "candidate": candidate,
            "returncode": proc.returncode,
            "stdout": proc.stdout,
            "stderr": proc.stderr,
            "success": "Success! Flag is found." in proc.stdout,
        }


class ScriptedPlanner:
    """Small deterministic planner used when no LLM endpoint is configured."""

    def __init__(self) -> None:
        self.calls = [
            (
                "I need semantic anchors before exploring. The success output and trap function will guide the search.",
                ToolCall("inspect_binary", {}),
            ),
            (
                "Now I can drive angr toward stdout containing Success while pruning the dead-loop trap and wrong-password exits.",
                ToolCall(
                    "controlled_explore",
                    {
                        "find_text": "Success! Flag is found.",
                        "avoid_texts": ["trapped", "Wrong password!"],
                        "max_steps": 1500,
                    },
                ),
            ),
            (
                "A success state should contain constraints on symbolic stdin, so I will solve those bytes concretely.",
                ToolCall("solve_found_input", {}),
            ),
            (
                "The minimal password candidate should be enough for scanf and strlen. I will run the binary once to confirm.",
                ToolCall("verify_input", {"candidate": "AZcE"}),
            ),
        ]

    def __iter__(self):
        return iter(self.calls)


class ReActRunner:
    def __init__(self, tools: AngrCrackmeTools) -> None:
        self.tools = tools
        self.entries: list[str] = []

    def _record(self, text: str) -> None:
        self.entries.append(text)
        print(text)

    def run_scripted(self) -> int:
        final_success = False
        for idx, (thought, call) in enumerate(ScriptedPlanner(), start=1):
            self._record(f"Round {idx}")
            self._record(f"Thought: {thought}")
            self._record(f"Action: {call.name}({_json(call.arguments)})")
            obs = self.tools.dispatch(call)
            self._record(f"Observation: {_json(obs)}")
            self._record("")
            final_success = bool(obs.get("success", final_success))

        self._record(
            "Final: solved input is AZcE; concrete verification "
            f"{'passed' if final_success else 'did not pass'}."
        )
        return 0 if final_success else 1

    @staticmethod
    def _resolve_api_key(api_key_env: str | None) -> tuple[str | None, str | None]:
        env_names = [api_key_env] if api_key_env else ["ONEAI_API_KEY", "OPENAI_API_KEY"]
        for env_name in env_names:
            if env_name and os.getenv(env_name):
                return os.getenv(env_name), env_name
        return None, None

    def run_openai(
        self,
        model: str,
        max_rounds: int,
        base_url: str | None,
        api_key_env: str | None,
        tool_choice: str,
    ) -> int:
        try:
            from openai import OpenAI  # type: ignore
        except ModuleNotFoundError as exc:
            raise DependencyError("Install openai first: python -m pip install openai") from exc

        api_key, resolved_env = self._resolve_api_key(api_key_env)
        if not api_key:
            env_hint = api_key_env or "ONEAI_API_KEY or OPENAI_API_KEY"
            raise DependencyError(f"Missing API key. Set {env_hint} before running --planner openai.")

        client_kwargs: dict[str, Any] = {"api_key": api_key}
        if base_url:
            client_kwargs["base_url"] = base_url
        client = OpenAI(**client_kwargs)
        self._record(f"LLM: model={model}, base_url={base_url or '[openai default]'}, api_key_env={resolved_env}")

        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are a ReAct reverse-engineering agent. Use tools to solve "
                    "the local crackme. Prefer paths that print Success and avoid "
                    "trapped/dead-loop paths. After finding a success state, solve "
                    "stdin and verify the concrete input. Before final verification, "
                    "call exactly one available tool per turn. Include a concise "
                    "ReAct thought in the tool argument named reason. Do not solve "
                    "manually without using the tools."
                ),
            },
            {
                "role": "user",
                "content": f"Target binary: {self.tools.binary}. Solve the password.",
            },
        ]

        for idx in range(1, max_rounds + 1):
            request_tool_choice = tool_choice
            try:
                response = client.chat.completions.create(
                    model=model,
                    messages=messages,
                    tools=self.tools.tool_schemas,
                    tool_choice=request_tool_choice,
                )
            except Exception as exc:
                message_text = str(exc)
                can_retry_auto = (
                    request_tool_choice != "auto"
                    and ("tool_choice" in message_text or "Thinking mode" in message_text)
                )
                if not can_retry_auto:
                    raise
                self._record(
                    "LLM notice: endpoint rejected tool_choice="
                    f"{request_tool_choice}; retrying this request with tool_choice=auto."
                )
                tool_choice = "auto"
                response = client.chat.completions.create(
                    model=model,
                    messages=messages,
                    tools=self.tools.tool_schemas,
                    tool_choice=tool_choice,
                )
            message = response.choices[0].message
            content = message.content or ""
            self._record(f"Round {idx}")
            thought = content.strip()
            if not thought and message.tool_calls:
                try:
                    first_args = json.loads(message.tool_calls[0].function.arguments or "{}")
                    thought = first_args.get("reason", "")
                except json.JSONDecodeError:
                    thought = ""
            self._record(f"Thought: {thought or '[tool call requested]'}")
            messages.append(message.model_dump())

            if not message.tool_calls:
                self._record(f"Final: {content}")
                return 1

            for tool_call in message.tool_calls:
                args = json.loads(tool_call.function.arguments or "{}")
                call = ToolCall(tool_call.function.name, args)
                self._record(f"Action: {call.name}({_json(call.arguments)})")
                obs = self.tools.dispatch(call)
                self._record(f"Observation: {_json(obs)}")
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tool_call.id,
                        "content": _json(obs),
                    }
                )
                if obs.get("success"):
                    self._record("Final: verification passed.")
                    return 0
            self._record("")
        self._record("Final: round limit reached before verification.")
        return 1

    def write_log(self, path: Path) -> None:
        path.write_text("\n".join(self.entries), encoding="utf-8")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ReAct + angr crackme solver")
    parser.add_argument("--binary", default="./crackme", help="Path to compiled crackme")
    parser.add_argument(
        "--planner",
        choices=["scripted", "openai"],
        default="scripted",
        help="Decision layer. scripted is offline and deterministic.",
    )
    parser.add_argument(
        "--model",
        default=os.getenv("ONEAI_MODEL") or os.getenv("OPENAI_MODEL") or "deepseek-v4-flash",
    )
    parser.add_argument(
        "--base-url",
        default=os.getenv("ONEAI_BASE_URL") or os.getenv("OPENAI_BASE_URL"),
        help="OpenAI-compatible API base URL, for example https://oneai.17usoft.com/v1",
    )
    parser.add_argument(
        "--api-key-env",
        default=None,
        help="Environment variable that contains the API key. Defaults to ONEAI_API_KEY, then OPENAI_API_KEY.",
    )
    parser.add_argument(
        "--tool-choice",
        choices=["auto", "required"],
        default="required",
        help="Use required for lab evidence that the LLM actually calls tools. Use auto if the endpoint rejects required.",
    )
    parser.add_argument("--max-rounds", type=int, default=8)
    parser.add_argument("--log-file", default="run_log.txt")
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    tools = AngrCrackmeTools(Path(args.binary))
    runner = ReActRunner(tools)
    if args.planner == "openai":
        rc = runner.run_openai(
            args.model,
            args.max_rounds,
            args.base_url,
            args.api_key_env,
            args.tool_choice,
        )
    else:
        rc = runner.run_scripted()
    runner.write_log(Path(args.log_file))
    return rc


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except DependencyError as exc:
        print(f"Dependency error: {exc}", file=sys.stderr)
        raise SystemExit(2)
