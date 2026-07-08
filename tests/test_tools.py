"""
tests/test_tools.py
--------------------
Unit tests for the tool abstraction layer using a mock sandbox.
No Docker required — the sandbox is replaced with a MockSandbox.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from ctf_agent.tools.base import ToolResult
from ctf_agent.tools.shell_tool import ShellTool
from ctf_agent.tools.file_tool import FileTool
from ctf_agent.tools.script_tool import ScriptTool
from ctf_agent.sandbox.manager import ExecResult


# ── Mock sandbox fixture ──────────────────────────────────────────────────────

def make_mock_sandbox(stdout: str = "", stderr: str = "", exit_code: int = 0):
    """Return a SandboxManager mock that returns the given output."""
    sandbox = MagicMock()
    sandbox.exec.return_value = ExecResult(
        stdout=stdout, stderr=stderr, exit_code=exit_code
    )
    return sandbox


# ── ShellTool tests ───────────────────────────────────────────────────────────

class TestShellTool:
    def test_success_result(self):
        sb = make_mock_sandbox(stdout="hello world", exit_code=0)
        tool = ShellTool(sb)
        result = tool.run(command="echo hello world")

        assert result.success is True
        assert result.stdout == "hello world"
        assert result.exit_code == 0
        assert result.tool_name == "shell_exec"
        sb.exec.assert_called_once_with("echo hello world", workdir="/challenge")

    def test_failure_result(self):
        sb = make_mock_sandbox(stderr="command not found", exit_code=127)
        tool = ShellTool(sb)
        result = tool.run(command="nonexistent_command")

        assert result.success is False
        assert result.exit_code == 127

    def test_as_text_includes_status(self):
        sb = make_mock_sandbox(stdout="output", exit_code=0)
        tool = ShellTool(sb)
        result = tool.run(command="ls")
        text = result.as_text()

        assert "OK" in text
        assert "shell_exec" in text
        assert "output" in text


# ── FileTool tests ────────────────────────────────────────────────────────────

class TestFileTool:
    def test_identify_action(self):
        sb = make_mock_sandbox(stdout="ELF 64-bit LSB executable", exit_code=0)
        tool = FileTool(sb)
        result = tool.run(action="identify", target="binary")

        assert result.success is True
        assert "ELF" in result.stdout
        # Verify the right command was constructed
        call_args = sb.exec.call_args[0][0]
        assert "file /challenge/binary" in call_args

    def test_strings_action(self):
        sb = make_mock_sandbox(stdout="flag{test}\nsome_string", exit_code=0)
        tool = FileTool(sb)
        result = tool.run(action="strings", target="binary")

        assert "flag{test}" in result.stdout

    def test_unknown_action(self):
        sb = make_mock_sandbox()
        tool = FileTool(sb)
        result = tool.run(action="unknown_action", target="binary")

        assert result.success is False
        assert "Unknown action" in result.stderr
        sb.exec.assert_not_called()


# ── ScriptTool tests ──────────────────────────────────────────────────────────

class TestScriptTool:
    def test_successful_script(self):
        # First exec (write) succeeds, second (run) produces output
        sb = MagicMock()
        sb.exec.side_effect = [
            ExecResult(stdout="", stderr="", exit_code=0),   # write
            ExecResult(stdout="picoCTF{found_it}", stderr="", exit_code=0),  # run
        ]
        tool = ScriptTool(sb)
        result = tool.run(script="print('picoCTF{found_it}')")

        assert result.success is True
        assert "picoCTF{found_it}" in result.stdout

    def test_timeout_detected(self):
        sb = MagicMock()
        sb.exec.side_effect = [
            ExecResult(stdout="", stderr="", exit_code=0),    # write
            ExecResult(stdout="", stderr="Killed", exit_code=124),  # timeout
        ]
        tool = ScriptTool(sb)
        result = tool.run(script="while True: pass", timeout=1)

        assert result.timed_out is True
        assert result.exit_code == 124
