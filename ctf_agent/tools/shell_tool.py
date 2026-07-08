"""
ctf_agent/tools/shell_tool.py
------------------------------
ShellTool: Execute an arbitrary shell command inside the Docker sandbox.

The Tool Operator agent uses this as the primary "do anything" escape hatch.
Commands run as the unprivileged `ctfuser` inside the container.
"""

from __future__ import annotations

from ctf_agent.tools.base import BaseTool, ToolResult, ToolSpec
from ctf_agent.sandbox.manager import SandboxManager


class ShellTool(BaseTool):

    spec = ToolSpec(
        name="shell_exec",
        description=(
            "Execute an arbitrary shell command inside the secure sandbox. "
            "Use for one-off commands that don't fit a specialised tool. "
            "Examples: `cat /challenge/flag.txt`, `echo hello | base64 -d`."
        ),
        args_schema={
            "command": "The exact shell command to run (bash -c wrapper applied).",
            "workdir": "Working directory inside container. Default: /challenge.",
        },
        categories=["web", "crypto", "pwn", "reverse", "forensics", "misc"],
    )

    def __init__(self, sandbox: SandboxManager) -> None:
        self._sandbox = sandbox

    def run(self, command: str, workdir: str = "/challenge") -> ToolResult:  # type: ignore[override]
        import time
        t0 = time.perf_counter()
        result = self._sandbox.exec(command, workdir=workdir)
        elapsed_ms = (time.perf_counter() - t0) * 1000

        return ToolResult(
            tool_name=self.spec.name,
            args={"command": command, "workdir": workdir},
            stdout=result.stdout,
            stderr=result.stderr,
            exit_code=result.exit_code,
            duration_ms=elapsed_ms,
        )
