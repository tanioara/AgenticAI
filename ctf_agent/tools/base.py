"""
ctf_agent/tools/base.py
-----------------------
Abstract base classes for all CTF tools.
Each concrete tool returns a ToolResult and describes itself via ToolSpec.
The Tool Operator agent selects tools by matching ToolSpec.name values.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolResult:
    """Standardised return value from every tool."""
    tool_name: str
    args: dict[str, Any]
    stdout: str
    stderr: str
    exit_code: int
    duration_ms: float
    timed_out: bool = False

    @property
    def success(self) -> bool:
        return self.exit_code == 0 and not self.timed_out

    def as_text(self) -> str:
        """Human-readable summary sent back to the LLM."""
        status = "OK" if self.success else f"FAIL(exit={self.exit_code})"
        lines = [
            f"[{self.tool_name}] {status} ({self.duration_ms:.0f}ms)",
            "--- STDOUT ---",
            self.stdout[:4000] if self.stdout else "(empty)",
        ]
        if self.stderr:
            lines += ["--- STDERR ---", self.stderr[:1000]]
        if self.timed_out:
            lines.append("⚠  Command timed out.")
        return "\n".join(lines)


@dataclass
class ToolSpec:
    """Metadata the Planner uses to reason about available tools."""
    name: str
    description: str
    args_schema: dict[str, str]   # {arg_name: description}
    categories: list[str] = field(default_factory=list)  # relevant CTF cats


class BaseTool(ABC):
    """All tools inherit from this class."""

    spec: ToolSpec  # Must be defined on each subclass

    @abstractmethod
    def run(self, **kwargs: Any) -> ToolResult:
        """Execute the tool and return a structured result."""

    def _timed_run(self, func, *args, **kwargs) -> tuple[Any, float]:
        """Helper to time any callable."""
        t0 = time.perf_counter()
        result = func(*args, **kwargs)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        return result, elapsed_ms
