"""
ctf_agent/logging/audit_logger.py
-----------------------------------
Structured audit logger for the CTF agent system.

Writes two outputs simultaneously:
  1. A JSONL file: one JSON object per log event (machine-readable, queryable).
  2. Rich console output: coloured, human-readable during development.

Every event carries: timestamp, session_id, event_type, agent, and a
payload dict.  This gives a complete, auditable trace of the agent's
thought process and every command it executed.

Usage:
    logger = AuditLogger(session_id="abc123")
    logger.log_plan(category="web", steps=[...])
    logger.log_tool_call(tool_name="shell_exec", args={...}, result=result)
    logger.log_decision(decision="verify", reason="output looks like a flag")
    logger.log_flag(flag="picoCTF{...}", confirmed=True)
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.text import Text

from ctf_agent.config import settings
from ctf_agent.tools.base import ToolResult

_console = Console(stderr=True)


class AuditLogger:
    """
    Append-only JSONL logger + Rich console output.

    One instance is created per solver session (one CTF challenge).
    """

    def __init__(self, session_id: str | None = None) -> None:
        self.session_id: str = session_id or uuid.uuid4().hex[:8]
        settings.log_dir.mkdir(parents=True, exist_ok=True)
        self._log_path: Path = settings.log_dir / f"session_{self.session_id}.jsonl"
        self._py_logger = logging.getLogger(f"ctf.{self.session_id}")

    # ── Public event methods ──────────────────────────────────────────────

    def log_challenge(self, text: str, files: list[str]) -> None:
        self._write("challenge_received", "orchestrator", {
            "text_preview": text[:300],
            "files": files,
        })
        _console.print(
            Text("📋  Challenge received", style="bold cyan") +
            Text(f" ({len(files)} file(s))", style="dim")
        )

    def log_plan(self, category: str, steps: list[dict]) -> None:
        self._write("plan_created", "planner", {
            "category": category,
            "steps": steps,
        })
        _console.print(
            f"[bold green]🗺  Plan[/] category=[yellow]{category}[/]  "
            f"steps={len(steps)}"
        )
        for i, s in enumerate(steps):
            _console.print(f"   [dim]{i+1}.[/] {s.get('description', '?')}")

    def log_tool_call(
        self,
        tool_name: str,
        args: dict[str, Any],
        result: ToolResult,
        turn: int,
    ) -> None:
        self._write("tool_executed", "tool_operator", {
            "turn": turn,
            "tool_name": tool_name,
            "args": args,
            "stdout": result.stdout[:2000],
            "stderr": result.stderr[:500],
            "exit_code": result.exit_code,
            "duration_ms": round(result.duration_ms, 1),
            "success": result.success,
        })
        status_icon = "✅" if result.success else "❌"
        _console.print(
            f"[bold]{status_icon}  Tool:[/] [cyan]{tool_name}[/]  "
            f"exit={result.exit_code}  "
            f"[dim]{result.duration_ms:.0f}ms[/]"
        )
        if result.stdout:
            _console.print(
                Text("   stdout: ", style="dim") +
                Text(result.stdout[:200].replace("\n", " ↩ "), style="white")
            )

    def log_analysis(self, agent: str, notes: str, flag_candidate: str | None) -> None:
        self._write("analysis", agent, {
            "notes": notes,
            "flag_candidate": flag_candidate,
        })
        if flag_candidate:
            _console.print(
                f"[bold magenta]🚩  Flag candidate:[/] [yellow]{flag_candidate}[/]"
            )
        else:
            _console.print(f"[dim]🔍  Analysis:[/] {notes[:120]}")

    def log_decision(self, decision: str, reason: str) -> None:
        self._write("routing_decision", "verifier", {
            "decision": decision,
            "reason": reason,
        })
        colour = {
            "flag_found": "bold green",
            "use_tool": "cyan",
            "verify": "yellow",
            "replan": "bold red",
            "give_up": "red",
        }.get(decision, "white")
        _console.print(f"[{colour}]→  Decision: {decision}[/]  [dim]{reason[:80]}[/]")

    def log_flag(self, flag: str, confirmed: bool) -> None:
        self._write("flag_result", "verifier", {
            "flag": flag,
            "confirmed": confirmed,
        })
        if confirmed:
            _console.rule(f"[bold green]🏁  FLAG FOUND: {flag}[/]")
        else:
            _console.print(f"[yellow]⚠  Unconfirmed flag candidate: {flag}[/]")

    def log_debate(self, discussion: list[dict]) -> None:
        self._write("consensus_debate", "verifier", {
            "discussion": discussion,
        })
        _console.print("[bold magenta]🤝 Agent Debate Started[/]")
        for d in discussion:
            _console.print(f"   [yellow]{d['from']}:[/] {d['msg']}")

    def log_error(self, agent: str, error: str) -> None:
        self._write("error", agent, {"error": error})
        _console.print(f"[bold red]⚠  Error ({agent}):[/] {error[:200]}")

    def log_give_up(self, reason: str) -> None:
        self._write("give_up", "orchestrator", {"reason": reason})
        _console.rule("[bold red]Agent gave up[/]")
        _console.print(f"[dim]{reason}[/]")

    # ── Internal ──────────────────────────────────────────────────────────

    def _write(self, event_type: str, agent: str, payload: dict[str, Any]) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat(),
            "session": self.session_id,
            "event": event_type,
            "agent": agent,
            **payload,
        }
        with self._log_path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        self._py_logger.debug("%s | %s", event_type, agent)
