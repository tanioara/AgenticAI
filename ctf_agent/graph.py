"""
ctf_agent/graph.py
-------------------
Main LangGraph StateGraph definition.

Graph topology (cyclic, backtracking capable):

                   ┌──────────────────────────────────────────────────┐
                   │                                                  │
    START ──► [planner] ──► [tool_operator] ──► [verifier] ──► routing
                  ▲                                    │
                  │               ┌───────────────────┘
                  │           "replan"
                  └───────────────┘

Routing decisions from the verifier:
  • "use_tool"   → tool_operator  (keep going)
  • "verify"     → verifier       (re-check without running a tool)
  • "replan"     → planner        (backtrack, new strategy)
  • "flag_found" → END            (success)
  • "give_up"    → END            (failure after max iterations)
"""

from __future__ import annotations

import functools
import logging
from typing import Any

from langgraph.graph import StateGraph, END

from ctf_agent.state import CTFState
from ctf_agent.agents.planner import planner_node
from ctf_agent.agents.tool_operator import tool_operator_node, ToolRegistry
from ctf_agent.agents.verifier import verifier_node
from ctf_agent.logging.audit_logger import AuditLogger
from ctf_agent.tools.base import BaseTool

logger = logging.getLogger(__name__)


# ── Routing function ──────────────────────────────────────────────────────────

def _route(state: CTFState) -> str:
    """
    Conditional edge: read state['decision'] and return the next node name.
    This is what makes the graph cyclic — we can loop back to planner.
    """
    decision = state.get("decision", "use_tool")
    logger.debug("Graph routing: decision=%s iteration=%d", decision, state["iteration"])

    match decision:
        case "flag_found":
            return END
        case "give_up":
            return END
        case "replan":
            return "planner"
        case "use_tool":
            return "tool_operator"
        case "verify":
            return "verifier"
        case _:
            logger.warning("Unknown decision '%s', defaulting to tool_operator", decision)
            return "tool_operator"


# ── Graph factory ─────────────────────────────────────────────────────────────

def build_graph(tools: list[BaseTool], audit: AuditLogger) -> Any:
    """
    Construct and compile the LangGraph StateGraph.

    Args:
        tools: List of instantiated BaseTool objects (bound to the sandbox).
        audit: The session AuditLogger instance.

    Returns:
        A compiled LangGraph app (Pregel runnable).
    """
    registry = ToolRegistry(tools)

    # ── Wrap node functions with injected dependencies ────────────────────
    # LangGraph nodes only receive (state) → dict; we curry the extras.

    def _planner(state: CTFState) -> dict:
        return planner_node(state, audit=audit)

    def _tool_operator(state: CTFState) -> dict:
        return tool_operator_node(state, registry=registry, audit=audit)

    def _verifier(state: CTFState) -> dict:
        return verifier_node(state, audit=audit)

    # ── Build the graph ───────────────────────────────────────────────────
    graph = StateGraph(CTFState)

    graph.add_node("planner", _planner)
    graph.add_node("tool_operator", _tool_operator)
    graph.add_node("verifier", _verifier)

    # Linear edges
    graph.add_edge("planner", "tool_operator")
    graph.add_edge("tool_operator", "verifier")

    # Cyclic / conditional edges from verifier
    graph.add_conditional_edges(
        "verifier",
        _route,
        {
            "tool_operator": "tool_operator",
            "planner": "planner",
            "verifier": "verifier",
            END: END,
        },
    )

    # Entry point
    graph.set_entry_point("planner")

    return graph.compile()


# ── Initial state factory ─────────────────────────────────────────────────────

def make_initial_state(
    challenge_text: str,
    challenge_files: list[str],
) -> CTFState:
    """Create a blank CTFState to kick off a new challenge session."""
    return CTFState(
        challenge_text=challenge_text,
        challenge_files=challenge_files,
        category="unknown",
        plan=[],
        current_step_index=0,
        tool_history=[],
        last_tool_output="",
        pending_tool_call=None,
        analysis_notes=[],
        flag_candidate=None,
        flag_confirmed=False,
        decision="use_tool",
        iteration=0,
        error_log=[],
    )
