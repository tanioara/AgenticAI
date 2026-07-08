"""
ctf_agent/tools/script_tool.py
-------------------------------
ScriptTool: Run an LLM-generated Python script inside the sandbox.

The Tool Operator agent can emit a small Python snippet (e.g. a
pwntools exploit, a crypto solver, or a base64/XOR decoder), and this
tool writes it to a tmpfs path and executes it.

Safety: The script runs inside the Docker sandbox under the unprivileged
`ctfuser` account with all the container-level restrictions still in
effect.
"""

from __future__ import annotations

import hashlib
import textwrap
import time

from ctf_agent.tools.base import BaseTool, ToolResult, ToolSpec
from ctf_agent.sandbox.manager import SandboxManager


class ScriptTool(BaseTool):

    spec = ToolSpec(
        name="script_runner",
        description=(
            "Write and execute a Python script inside the sandbox. "
            "Ideal for crypto solvers, pwntools exploits, or custom decoders. "
            "The script is written to /tmp/<hash>.py and run with python3."
        ),
        args_schema={
            "script": "The Python source code to execute.",
            "timeout": "Max execution seconds (default: 20).",
        },
        categories=["crypto", "pwn", "reverse", "misc"],
    )

    def __init__(self, sandbox: SandboxManager) -> None:
        self._sandbox = sandbox

    def run(self, script: str, timeout: int = 20) -> ToolResult:  # type: ignore[override]
        # 1. Derive a deterministic filename from script content
        script_hash = hashlib.sha256(script.encode()).hexdigest()[:12]
        script_path = f"/tmp/ctf_script_{script_hash}.py"

        # 2. Write the script into the container via a heredoc
        safe_script = textwrap.dedent(script)
        # Use printf to avoid shell quoting issues with heredoc in exec
        escaped = safe_script.replace("\\", "\\\\").replace("'", "'\\''")
        write_cmd = f"printf '%s' '{escaped}' > {script_path}"

        t0 = time.perf_counter()
        write_result = self._sandbox.exec(write_cmd, workdir="/tmp")
        if not write_result.success:
            elapsed_ms = (time.perf_counter() - t0) * 1000
            return ToolResult(
                tool_name=self.spec.name,
                args={"script": script[:200]},
                stdout="",
                stderr=f"Failed to write script: {write_result.stderr}",
                exit_code=write_result.exit_code,
                duration_ms=elapsed_ms,
            )

        # 3. Execute it with a timeout wrapper
        run_cmd = f"timeout {timeout} python3 {script_path}"
        exec_result = self._sandbox.exec(run_cmd, workdir="/challenge")
        elapsed_ms = (time.perf_counter() - t0) * 1000

        timed_out = exec_result.exit_code == 124  # timeout(1) exit code

        return ToolResult(
            tool_name=self.spec.name,
            args={"script": script[:200], "timeout": timeout},
            stdout=exec_result.stdout,
            stderr=exec_result.stderr,
            exit_code=exec_result.exit_code,
            duration_ms=elapsed_ms,
            timed_out=timed_out,
        )
