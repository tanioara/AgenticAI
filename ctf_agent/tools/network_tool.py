"""
ctf_agent/tools/network_tool.py
--------------------------------
NetworkTool: Interact with local network services inside the sandbox.

Wraps: curl, nc (netcat), nmap.
Note: The sandbox must be started with network_mode != "none" for these
to work.  The Planner is expected to set the correct network mode when
the challenge category is "web".
"""

from __future__ import annotations

import time

from ctf_agent.tools.base import BaseTool, ToolResult, ToolSpec
from ctf_agent.sandbox.manager import SandboxManager


class NetworkTool(BaseTool):

    spec = ToolSpec(
        name="net_probe",
        description=(
            "Send network requests from inside the sandbox to a local target service. "
            "Supported actions: 'http_get', 'http_post', 'tcp_connect', 'port_scan'."
        ),
        args_schema={
            "action": "One of: http_get | http_post | tcp_connect | port_scan",
            "host": "Target hostname or IP (e.g. '172.17.0.2' or 'localhost').",
            "port": "Target port number as string.",
            "path": "URL path for HTTP actions (e.g. '/admin').",
            "data": "POST body or raw bytes for tcp_connect.",
            "extra_args": "Extra flags passed to the underlying tool.",
        },
        categories=["web"],
    )

    def __init__(self, sandbox: SandboxManager) -> None:
        self._sandbox = sandbox

    def run(  # type: ignore[override]
        self,
        action: str,
        host: str = "localhost",
        port: str = "80",
        path: str = "/",
        data: str = "",
        extra_args: str = "",
    ) -> ToolResult:
        command = self._build_command(action, host, port, path, data, extra_args)
        if command is None:
            return ToolResult(
                tool_name=self.spec.name,
                args={"action": action},
                stdout="",
                stderr=f"Unknown action '{action}'.",
                exit_code=1,
                duration_ms=0.0,
            )

        t0 = time.perf_counter()
        result = self._sandbox.exec(command)
        elapsed_ms = (time.perf_counter() - t0) * 1000

        return ToolResult(
            tool_name=self.spec.name,
            args={
                "action": action, "host": host, "port": port,
                "path": path, "data": data,
            },
            stdout=result.stdout,
            stderr=result.stderr,
            exit_code=result.exit_code,
            duration_ms=elapsed_ms,
        )

    # ── helpers ───────────────────────────────────────────────────────────

    @staticmethod
    def _build_command(
        action: str, host: str, port: str, path: str, data: str, extra: str
    ) -> str | None:
        base_url = f"http://{host}:{port}{path}"
        match action:
            case "http_get":
                return f"curl -s -i --max-time 10 {extra!r} '{base_url}'"
            case "http_post":
                return (
                    f"curl -s -i --max-time 10 -X POST "
                    f"-d '{data}' {extra} '{base_url}'"
                )
            case "tcp_connect":
                # Echo data into netcat; timeout after 5s
                safe_data = data.replace("'", "'\\''")
                return f"echo '{safe_data}' | nc -w 5 {host} {port}"
            case "port_scan":
                return f"nmap -sV --open -p {port} {host}"
            case _:
                return None
