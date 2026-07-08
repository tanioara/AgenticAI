"""
ctf_agent/tools/file_tool.py
-----------------------------
FileTool: Static binary / file analysis utilities.
Wraps: file(1), strings(1), xxd(1), binwalk (if installed), objdump.

These are the first tools the agent should reach for on Reverse / Forensics.
"""

from __future__ import annotations

import time

from ctf_agent.tools.base import BaseTool, ToolResult, ToolSpec
from ctf_agent.sandbox.manager import SandboxManager


class FileTool(BaseTool):

    spec = ToolSpec(
        name="file_analysis",
        description=(
            "Run static analysis on a file inside the sandbox. "
            "Supported actions: 'identify' (file), 'strings', 'hex_dump', "
            "'disassemble' (objdump), 'entropy' (binwalk -E)."
        ),
        args_schema={
            "action": "One of: identify | strings | hex_dump | disassemble | entropy",
            "target": "Filename relative to /challenge (e.g. 'binary' or 'archive.zip').",
            "extra_args": "Optional extra flags passed to the underlying tool.",
        },
        categories=["reverse", "forensics", "pwn"],
    )

    _ACTION_TEMPLATES: dict[str, str] = {
        "identify":    "file /challenge/{target} {extra}",
        "strings":     "strings -n 6 /challenge/{target} {extra}",
        "hex_dump":    "xxd /challenge/{target} {extra} | head -80",
        "disassemble": "objdump -d -M intel /challenge/{target} {extra} | head -200",
        "entropy":     "binwalk -E /challenge/{target} {extra}",
    }

    def __init__(self, sandbox: SandboxManager) -> None:
        self._sandbox = sandbox

    def run(  # type: ignore[override]
        self,
        action: str,
        target: str,
        extra_args: str = "",
    ) -> ToolResult:
        template = self._ACTION_TEMPLATES.get(action)
        if template is None:
            return ToolResult(
                tool_name=self.spec.name,
                args={"action": action, "target": target},
                stdout="",
                stderr=f"Unknown action '{action}'. Choose from: {list(self._ACTION_TEMPLATES)}",
                exit_code=1,
                duration_ms=0.0,
            )

        command = template.format(target=target, extra=extra_args)
        t0 = time.perf_counter()
        result = self._sandbox.exec(command)
        elapsed_ms = (time.perf_counter() - t0) * 1000

        return ToolResult(
            tool_name=self.spec.name,
            args={"action": action, "target": target, "extra_args": extra_args},
            stdout=result.stdout,
            stderr=result.stderr,
            exit_code=result.exit_code,
            duration_ms=elapsed_ms,
        )
