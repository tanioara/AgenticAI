"""
ctf_agent/state.py
------------------
Defines the shared LangGraph state object (TypedDict) that every agent
node reads from and writes to.  LangGraph merges the returned dict into
the current state automatically.
"""

from __future__ import annotations

from typing import Any, Literal, TypedDict


# ── Enums / literals ──────────────────────────────────────────────────────────

CTFCategory = Literal["web", "crypto", "pwn", "reverse", "forensics", "misc", "unknown"]

AgentDecision = Literal[
    "use_tool",     # Tool Operator should run the next tool call
    "verify",       # Send current output to Verifier
    "replan",       # Verifier decided to backtrack to Planner
    "flag_found",   # Terminal: flag retrieved
    "give_up",      # Terminal: max iterations reached
]


# ── Sub-record types ──────────────────────────────────────────────────────────

class ToolCall(TypedDict):
    """Represents a single tool invocation recorded in the history."""
    turn: int
    tool_name: str
    tool_args: dict[str, Any]
    stdout: str
    stderr: str
    exit_code: int
    duration_ms: float


class PlanStep(TypedDict):
    """One step in the planner's execution plan."""
    index: int
    description: str
    tool_hint: str       # e.g. "file_analysis", "shell_exec"
    completed: bool


# ── Main state ────────────────────────────────────────────────────────────────

class CTFState(TypedDict):
    # ── Input ──────────────────────────────────────────────────────────────
    challenge_text: str           # Raw challenge description / problem statement
    challenge_files: list[str]    # Absolute paths to uploaded challenge files

    # ── Planner outputs ────────────────────────────────────────────────────
    category: CTFCategory         # Identified CTF category
    plan: list[PlanStep]          # Ordered list of steps to attempt
    current_step_index: int       # Which plan step is active

    # ── Tool Operator outputs ──────────────────────────────────────────────
    tool_history: list[ToolCall]  # Full audit trail of every command run
    last_tool_output: str         # Raw stdout+stderr of the most recent call
    pending_tool_call: dict[str, Any] | None  # Next tool the LLM wants to run

    # ── Verifier / control-flow ────────────────────────────────────────────
    analysis_notes: list[str]     # Analyst's running observations
    flag_candidate: str | None    # Best flag candidate found so far
    flag_confirmed: bool          # True when flag regex matches and is verified
    decision: AgentDecision       # Routing decision for the conditional edge

    # ── Meta ──────────────────────────────────────────────────────────────
    iteration: int                # Global turn counter (hard cap enforced here)
    error_log: list[str]          # Non-fatal errors recorded for audit
