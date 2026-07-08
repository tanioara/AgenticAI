"""
ctf_agent/agents/planner.py
----------------------------
Triage / Planner Agent Node (LangGraph node).

Responsibilities:
  1. Parse the challenge description and any uploaded files.
  2. Classify the CTF category (web, crypto, pwn, reverse, forensics, misc).
  3. Produce an ordered execution plan (list of PlanStep dicts).
  4. Decide whether the sandbox needs network access.

The agent uses structured output (JSON mode) to guarantee a parseable plan.
"""

from __future__ import annotations

import json
import logging

from langchain_groq import ChatGroq
from langchain_core.messages import HumanMessage, SystemMessage

from ctf_agent.config import settings
from ctf_agent.state import CTFState, PlanStep
from ctf_agent.logging.audit_logger import AuditLogger

logger = logging.getLogger(__name__)

# ── System prompt ─────────────────────────────────────────────────────────────

_SYSTEM_PROMPT = """\
You are the Triage and Planner agent for an automated CTF-solving system.
You operate exclusively on local, authorized educational challenges
(DVWA, picoCTF, OWASP Juice Shop, or locally provided CTF binaries).

Your job:
1. Read the challenge description and list of provided files.
2. Identify the CTF category from: web, crypto, pwn, reverse, forensics, misc.
3. Produce a clear, step-by-step execution plan.

Available tools (tool_hint values you may reference in steps):
  - shell_exec        : Run arbitrary bash commands in a sandbox
  - file_analysis     : Static analysis (file, strings, xxd, objdump, binwalk)
  - net_probe         : HTTP/TCP/port-scan a local service (web category only)
  - script_runner     : Execute a Python script (pwntools, crypto, etc.)

Output ONLY valid JSON matching this schema (no markdown fences, no prose):
{
  "category": "<web|crypto|pwn|reverse|forensics|misc>",
  "needs_network": <true|false>,
  "steps": [
    {
      "index": 0,
      "description": "Human-readable step description",
      "tool_hint": "<tool_name>",
      "completed": false
    }
  ]
}
"""

# ── Node function ─────────────────────────────────────────────────────────────

def planner_node(state: CTFState, audit: AuditLogger) -> dict:
    """
    LangGraph node: Triage/Planner Agent.
    Returns a partial state update dict.
    """
    llm = ChatGroq(
        api_key=settings.groq_api_key,
        model=settings.groq_model,
        temperature=settings.llm_temperature,
        max_tokens=settings.llm_max_tokens,
    )

    # ── Build context for the LLM ─────────────────────────────────────────
    file_listing = "\n".join(state["challenge_files"]) or "(none)"
    history_summary = _summarise_history(state)

    user_content = f"""\
CHALLENGE DESCRIPTION:
{state['challenge_text']}

UPLOADED FILES:
{file_listing}

{history_summary}

Produce the JSON plan now.
"""

    messages = [
        SystemMessage(content=_SYSTEM_PROMPT),
        HumanMessage(content=user_content),
    ]

    logger.info("Planner LLM call — iteration %d", state["iteration"])
    response = llm.invoke(messages)
    raw = response.content.strip()

    # ── Parse JSON response ────────────────────────────────────────────────
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        # Attempt to extract JSON block if the model wrapped it in prose
        import re
        match = re.search(r"\{.*\}", raw, re.DOTALL)
        if match:
            parsed = json.loads(match.group())
        else:
            logger.error("Planner returned unparseable output: %s", raw[:300])
            parsed = {
                "category": "misc",
                "needs_network": False,
                "steps": [
                    {"index": 0, "description": "Inspect challenge files", "tool_hint": "file_analysis", "completed": False},
                    {"index": 1, "description": "Search for flag pattern with grep/strings", "tool_hint": "shell_exec", "completed": False},
                ],
            }

    category = parsed.get("category", "misc")
    steps: list[PlanStep] = parsed.get("steps", [])

    audit.log_plan(category=category, steps=steps)

    return {
        "category": category,
        "plan": steps,
        "current_step_index": 0,
        "decision": "use_tool",
        "error_log": state.get("error_log", []),
    }


# ── Helper ────────────────────────────────────────────────────────────────────

def _summarise_history(state: CTFState) -> str:
    """Brief summary of previous tool calls, shown to planner during replan."""
    history = state.get("tool_history", [])
    notes = state.get("analysis_notes", [])
    if not history and not notes:
        return ""

    lines = ["PREVIOUS ATTEMPTS (summarised for replanning):"]
    for tc in history[-5:]:  # last 5 tool calls
        lines.append(
            f"  - [{tc['tool_name']}] exit={tc['exit_code']} "
            f"stdout_preview={tc['stdout'][:100]!r}"
        )
    for note in notes[-3:]:
        lines.append(f"  ANALYST NOTE: {note}")
    return "\n".join(lines)
