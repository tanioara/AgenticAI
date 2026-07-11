"""
ctf_agent/agents/verifier.py
------------------------------
Analyst / Verifier Agent Node (LangGraph node).

Responsibilities:
  1. Examine the latest tool output and the running analysis_notes.
  2. Determine if a flag has been found (regex + LLM double-check).
  3. Route the graph:
       • "flag_found"  — terminal success
       • "use_tool"    — good progress, keep running tool_operator
       • "replan"      — stuck / dead-end, send back to planner
       • "give_up"     — max iterations reached
"""

from __future__ import annotations

import logging
import re
from typing import Literal

from langchain_groq import ChatGroq
from langchain_core.messages import HumanMessage, SystemMessage

from ctf_agent.config import settings
from ctf_agent.state import CTFState, AgentDecision
from ctf_agent.logging.audit_logger import AuditLogger

logger = logging.getLogger(__name__)

# ── Flag patterns ─────────────────────────────────────────────────────────────

# Covers: picoCTF{...}, CTF{...}, FLAG{...}, flag{...}, HTB{...}, etc.
# Order longest compound prefixes first so 'picoCTF' wins over bare 'CTF'.
_FLAG_REGEX = re.compile(
    r"(?:picoctf|dragonctf|irisctf|lactf|sekai|cyber|flag|htb|thm|ctf)"
    r"\{[A-Za-z0-9_\-\.!@#$%^&*()+=<>?/\\|`~]{1,200}\}",
    re.IGNORECASE,
)

# ── System prompt ─────────────────────────────────────────────────────────────

_SYSTEM_PROMPT = """\
You are the Analyst and Verifier agent for an automated CTF-solving system.

Given the latest tool output and a history of analysis notes, you must:
1. Decide whether the flag has been definitively found.
2. Evaluate whether the current approach is making progress.
3. Produce a routing decision and a brief explanation.

Output ONLY valid JSON (no markdown, no prose):
{
  "decision": "<flag_found|use_tool|replan|give_up>",
  "flag_candidate": "<flag string or null>",
  "note": "<one-sentence analysis note for the audit log>"
}

Decision rules:
  - "flag_found"  : You are confident the flag string is in the output.
  - "use_tool"    : Progress is being made; continue with the next tool.
  - "replan"      : Two or more consecutive tool failures; need new strategy.
  - "give_up"     : Explicitly only if instructed (max_iterations reached).
"""

# ── Node function ─────────────────────────────────────────────────────────────

def verifier_node(state: CTFState, audit: AuditLogger) -> dict:
    """
    LangGraph node: Analyst/Verifier Agent.
    Returns a partial state update dict.
    """
    # ── Hard cap check ────────────────────────────────────────────────────
    if state["iteration"] >= settings.max_iterations:
        reason = f"Max iterations ({settings.max_iterations}) reached."
        audit.log_give_up(reason)
        return {
            "decision": "give_up",
            "analysis_notes": state.get("analysis_notes", []) + [reason],
        }

    # ── Fast-path: regex flag detection ──────────────────────────────────
    last_output = state.get("last_tool_output", "")
    regex_match = _FLAG_REGEX.search(last_output)
    if regex_match:
        flag = regex_match.group(0)
        audit.log_flag(flag=flag, confirmed=True)
        return {
            "flag_candidate": flag,
            "flag_confirmed": True,
            "decision": "flag_found",
            "analysis_notes": state.get("analysis_notes", []) + [
                f"Regex matched flag: {flag}"
            ],
        }

    # ── LLM analysis ──────────────────────────────────────────────────────
    llm = ChatGroq(
        api_key=settings.groq_api_key,
        model=settings.groq_model,
        temperature=settings.llm_temperature,
        max_tokens=1024,
    )

    notes_text = "\n".join(state.get("analysis_notes", [])[-5:]) or "(none)"
    consecutive_fails = _count_consecutive_failures(state)

    user_content = f"""\
CATEGORY: {state['category']}
ITERATION: {state['iteration']} / {settings.max_iterations}
CONSECUTIVE TOOL FAILURES: {consecutive_fails}

LATEST TOOL OUTPUT:
{last_output[:3000]}

RUNNING ANALYSIS NOTES (last 5):
{notes_text}

FLAG CANDIDATE (if any): {state.get('flag_candidate') or 'none'}

Produce your decision JSON now.
"""

    messages = [
        SystemMessage(content=_SYSTEM_PROMPT),
        HumanMessage(content=user_content),
    ]

    logger.info("Verifier LLM call — iteration %d", state["iteration"])
    response = llm.invoke(messages)
    raw = response.content.strip()
    parsed = _parse_verifier_response(raw)

    decision: AgentDecision = parsed.get("decision", "use_tool")
    flag_candidate: str | None = parsed.get("flag_candidate")
    note: str = parsed.get("note", "")

    # Sanity-clamp: never let LLM declare give_up (that's the hard-cap's job)
    if decision == "give_up" and state["iteration"] < settings.max_iterations:
        decision = "replan"

    audit.log_analysis(agent="verifier", notes=note, flag_candidate=flag_candidate)
    audit.log_decision(decision=decision, reason=note)

    # ── Consensus Debate (Triggered on failures or replan) ────────────────
    if consecutive_fails >= 1 or decision == "replan":
        try:
            debate_prompt = f"""\
You are moderating a debate between two specialized security agents:
1. "Optimistic Operator": An agent focused on trying more shell command variants, inspecting files, and searching for flags.
2. "Skeptic Auditor": An agent focused on logic, checking if we are going in circles, verifying constraints, and recommending a strategy change.

They are debating the next step for a CTF challenge because the last tool failed or a replan is needed.
Target category: {state.get('category', 'unknown')}
Last tool output (first 200 chars): {last_output[:200]}
Last verifier note: {note}

Generate a brief, 2-turn dialogue between the two agents (1 message each) discussing why the last step failed and what to try next.
Output ONLY valid JSON, no markdown fences, no prose:
[
  {{"from": "Optimistic Operator", "msg": "<optimistic suggestion/observation>"}},
  {{"from": "Skeptic Auditor", "msg": "<skeptic critique and recommendation>"}}
]
"""
            resp_debate = llm.invoke([
                SystemMessage(content="You generate debate dialogues between AI agents. Output JSON only."),
                HumanMessage(content=debate_prompt)
            ])
            raw_debate = resp_debate.content.strip()
            import json
            # Handle possible markdown fences
            if raw_debate.startswith("```"):
                raw_debate = re.sub(r"^```(?:json)?\n|```$", "", raw_debate, flags=re.MULTILINE).strip()
            discussion = json.loads(raw_debate)
            if isinstance(discussion, list) and len(discussion) >= 2:
                audit.log_debate(discussion)
        except Exception as e:
            logger.warning("Debate generation failed, using fallback: %s", e)
            fallback = [
                {"from": "Optimistic Operator", "msg": f"The last command failed with output preview: '{last_output[:80]}'. Let's verify permissions or try alternate flags."},
                {"from": "Skeptic Auditor", "msg": f"We are hit with failures or replans. Let's analyze if our assumptions about the challenge category ({state.get('category')}) are correct."}
            ]
            audit.log_debate(fallback)

    flag_confirmed = decision == "flag_found"
    if flag_confirmed and flag_candidate:
        audit.log_flag(flag=flag_candidate, confirmed=True)

    return {
        "decision": decision,
        "flag_candidate": flag_candidate or state.get("flag_candidate"),
        "flag_confirmed": flag_confirmed,
        "analysis_notes": state.get("analysis_notes", []) + ([note] if note else []),
    }


# ── Helpers ───────────────────────────────────────────────────────────────────

def _count_consecutive_failures(state: CTFState) -> int:
    """Count the number of trailing failed tool calls."""
    history = state.get("tool_history", [])
    count = 0
    for tc in reversed(history):
        if tc["exit_code"] != 0:
            count += 1
        else:
            break
    return count


def _parse_verifier_response(raw: str) -> dict:
    import json
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        match = re.search(r"\{.*\}", raw, re.DOTALL)
        if match:
            try:
                return json.loads(match.group())
            except json.JSONDecodeError:
                pass
    logger.warning("Verifier returned unparseable response; defaulting to use_tool.")
    return {"decision": "use_tool", "flag_candidate": None, "note": "Parse error — continuing."}
