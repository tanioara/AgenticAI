"""
ctf_agent/agents/tool_operator.py
-----------------------------------
Tool Operator Agent Node (LangGraph node).

Responsibilities:
  1. Look at the current plan step and tool_history.
  2. Ask the LLM: "which tool should I call next and with what args?"
  3. Execute the chosen tool via the ToolRegistry.
  4. Append the result to tool_history.
  5. Advance the plan step index.
  6. Set decision = "verify" so the Verifier runs next.

Design note: the LLM sees *tool specs* (name + description + args) and
returns a JSON tool-call object.  It does NOT run tools directly — that
separation means we can sandbox, log, and rate-limit every call.
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from langchain_groq import ChatGroq
from langchain_core.messages import HumanMessage, SystemMessage

from ctf_agent.config import settings
from ctf_agent.state import CTFState, ToolCall
from ctf_agent.tools.base import BaseTool, ToolResult
from ctf_agent.logging.audit_logger import AuditLogger

logger = logging.getLogger(__name__)

# ── Tool registry ─────────────────────────────────────────────────────────────

class ToolRegistry:
    """Maps tool names to instantiated BaseTool objects."""

    def __init__(self, tools: list[BaseTool]) -> None:
        self._tools: dict[str, BaseTool] = {t.spec.name: t for t in tools}

    def get_specs_text(self) -> str:
        lines = ["Available tools:"]
        for t in self._tools.values():
            args_desc = ", ".join(
                f"{k}: {v}" for k, v in t.spec.args_schema.items()
            )
            lines.append(f"  • {t.spec.name}: {t.spec.description}")
            lines.append(f"    Args: {args_desc}")
        return "\n".join(lines)

    def execute(self, tool_name: str, args: dict[str, Any]) -> ToolResult:
        tool = self._tools.get(tool_name)
        if tool is None:
            from ctf_agent.tools.base import ToolResult
            return ToolResult(
                tool_name=tool_name,
                args=args,
                stdout="",
                stderr=f"Tool '{tool_name}' not found in registry.",
                exit_code=127,
                duration_ms=0.0,
            )
        return tool.run(**args)


# ── System prompt ─────────────────────────────────────────────────────────────

_SYSTEM_PROMPT = """\
You are the Tool Operator agent for an automated CTF-solving system.
You operate inside an authorized, sandboxed educational environment.

Given:
  - The current CTF challenge and category
  - An execution plan and the current step
  - A history of previous tool calls and their outputs

Your job: decide which tool to call next and with what arguments.

Output ONLY valid JSON (no markdown, no prose):
{
  "tool_name": "<name from the list below>",
  "args": { ... }
}

If you believe a previous tool call has already revealed the flag, output:
{
  "tool_name": "__flag_found__",
  "args": { "flag": "<the flag string>" }
}
"""

# ── Node function ─────────────────────────────────────────────────────────────

def tool_operator_node(
    state: CTFState,
    registry: ToolRegistry,
    audit: AuditLogger,
) -> dict:
    """
    LangGraph node: Tool Operator Agent.
    Returns a partial state update dict.
    """
    llm = ChatGroq(
        api_key=settings.groq_api_key,
        model=settings.groq_model,
        temperature=settings.llm_temperature,
        max_tokens=settings.llm_max_tokens,
    )

    current_step = _get_current_step(state)
    history_text = _format_history(state)

    user_content = f"""\
CATEGORY: {state['category']}

CURRENT PLAN STEP ({state['current_step_index']}):
  {current_step}

{registry.get_specs_text()}

TOOL HISTORY (last 5 calls):
{history_text}

CHALLENGE TEXT:
{state['challenge_text'][:500]}

Decide the next tool call now.
"""

    messages = [
        SystemMessage(content=_SYSTEM_PROMPT),
        HumanMessage(content=user_content),
    ]

    logger.info("Tool Operator LLM call — iteration %d", state["iteration"])
    response = llm.invoke(messages)
    raw = response.content.strip()

    # ── Parse tool call ────────────────────────────────────────────────────
    tool_call_spec = _parse_tool_call(raw)
    tool_name = tool_call_spec.get("tool_name", "shell_exec")
    tool_args = tool_call_spec.get("args", {})

    # ── Early flag detection ───────────────────────────────────────────────
    if tool_name == "__flag_found__":
        flag = tool_args.get("flag", "")
        audit.log_analysis("tool_operator", "LLM detected flag directly.", flag)
        return {
            "flag_candidate": flag,
            "decision": "verify",
            "tool_history": state.get("tool_history", []),
            "iteration": state["iteration"] + 1,
        }

    # ── Execute the tool ───────────────────────────────────────────────────
    t0 = time.perf_counter()
    result = registry.execute(tool_name, tool_args)
    elapsed_ms = (time.perf_counter() - t0) * 1000

    audit.log_tool_call(
        tool_name=tool_name,
        args=tool_args,
        result=result,
        turn=state["iteration"],
    )

    # ── Build ToolCall record ──────────────────────────────────────────────
    tool_record: ToolCall = {
        "turn": state["iteration"],
        "tool_name": tool_name,
        "tool_args": tool_args,
        "stdout": result.stdout,
        "stderr": result.stderr,
        "exit_code": result.exit_code,
        "duration_ms": elapsed_ms,
    }

    updated_history = state.get("tool_history", []) + [tool_record]

    # Advance plan step
    next_step = state["current_step_index"] + 1

    return {
        "tool_history": updated_history,
        "last_tool_output": result.as_text(),
        "current_step_index": next_step,
        "decision": "verify",
        "iteration": state["iteration"] + 1,
    }


# ── Helpers ───────────────────────────────────────────────────────────────────

def _get_current_step(state: CTFState) -> str:
    plan = state.get("plan", [])
    idx = state.get("current_step_index", 0)
    if idx < len(plan):
        step = plan[idx]
        return f"{step.get('description', '?')} (tool_hint: {step.get('tool_hint', '?')})"
    return "No more plan steps — explore freely to find the flag."


def _format_history(state: CTFState) -> str:
    history = state.get("tool_history", [])
    if not history:
        return "(none)"
    lines = []
    for tc in history[-5:]:
        preview = (tc["stdout"] or "")[:200].replace("\n", " ↩ ")
        lines.append(
            f"  [{tc['tool_name']}] exit={tc['exit_code']}  out={preview!r}"
        )
    return "\n".join(lines)


def _parse_tool_call(raw: str) -> dict[str, Any]:
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        import re
        match = re.search(r"\{.*\}", raw, re.DOTALL)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass
    logger.warning("Could not parse tool call JSON; defaulting to strings scan.")
    return {
        "tool_name": "file_analysis",
        "args": {"action": "strings", "target": ".", "extra_args": ""},
    }
