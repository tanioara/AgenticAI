"""
security/analyst.py
-------------------
The two LLM agents that reason over the raw scanner findings, reusing the same
Groq brain the CTF agents use.

  • Analyst  — triages every non-passing finding, assigning a severity and a
               concise, business-aware rationale.
  • Advisor  — produces an overall posture grade (A–F), an executive summary,
               and a prioritised remediation plan.

Both degrade gracefully: if the LLM is unavailable or rate-limited, a
deterministic heuristic fallback keeps the report useful.
"""
from __future__ import annotations

import json
import logging
import re

from langchain_core.messages import HumanMessage, SystemMessage
from langchain_groq import ChatGroq

from ctf_agent.config import settings

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1, "pass": 0}
_STATUS_FALLBACK = {"fail": "high", "warn": "medium", "info": "info", "pass": "pass"}


def _llm() -> ChatGroq:
    return ChatGroq(
        api_key=settings.groq_api_key,
        model=settings.groq_model,
        temperature=settings.llm_temperature,
        max_tokens=settings.llm_max_tokens,
    )


def _parse_json(raw: str):
    raw = raw.strip()
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        m = re.search(r"[\[{].*[\]}]", raw, re.DOTALL)
        return json.loads(m.group()) if m else None


_ANALYST_PROMPT = """\
You are a senior application-security analyst reviewing the results of a PASSIVE,
authorised web-security posture scan (headers, TLS, cookies, disclosure, exposed
files). You never suggest offensive action — only assessment and defence.

For EACH finding you are given, assign a severity and a one-sentence rationale
that a security engineer would respect (mention the concrete attack it enables).

Severity scale: critical, high, medium, low, info.
Calibrate to real-world impact: an exposed .git or .env is critical; a missing
HSTS or CSP is high; a missing minor header is low/medium; informational notes
are info.

Output ONLY valid JSON, no prose, no fences:
{"assessments":[{"id":"<finding id>","severity":"<level>","rationale":"<one sentence>"}]}
"""

_ADVISOR_PROMPT = """\
You are the lead security advisor writing the executive summary of a web-security
posture review. You are given the assessed findings (each with a severity).

Produce a concise, actionable verdict. Also include a brief 2-turn dialogue (under "discussion") where the Analyst shares technical concern and the Advisor justifies the grade. Output ONLY valid JSON, no fences:
{
  "grade": "<A|B|C|D|F>",
  "posture": "<3-5 word verdict, e.g. 'Solid, minor hardening needed'>",
  "summary": "<2-3 sentence executive summary of the site's security posture>",
  "priorities": ["<most important fix first>", "<next>", "<next>"],
  "discussion": [
    {"from": "Analyst", "msg": "<Analyst's technical comment on findings>"},
    {"from": "Advisor", "msg": "<Advisor's business-risk translation and grade decision>"}
  ]
}
Grade A only if there are no high/critical issues. Any critical caps the grade at D or F.
Keep priorities specific and ordered by risk. Max 5 priorities.
"""


def triage(target: str, findings: list[dict]) -> dict[str, dict]:
    """Return {finding_id: {"severity":..., "rationale":...}} for non-pass findings."""
    actionable = [f for f in findings if f.get("status") in ("fail", "warn", "info")]
    result: dict[str, dict] = {}
    # heuristic baseline (always present)
    for f in actionable:
        result[f["id"]] = {
            "severity": _STATUS_FALLBACK.get(f["status"], "info"),
            "rationale": f.get("detail", ""),
        }
    if not actionable:
        return result

    payload = [
        {"id": f["id"], "check": f["check"], "status": f["status"],
         "title": f["title"], "detail": f["detail"]}
        for f in actionable
    ]
    try:
        resp = _llm().invoke([
            SystemMessage(content=_ANALYST_PROMPT),
            HumanMessage(content=f"TARGET: {target}\nFINDINGS:\n{json.dumps(payload, indent=2)}"),
        ])
        parsed = _parse_json(resp.content)
        for a in (parsed or {}).get("assessments", []):
            if a.get("id") in result:
                result[a["id"]] = {
                    "severity": str(a.get("severity", "info")).lower(),
                    "rationale": a.get("rationale", result[a["id"]]["rationale"]),
                }
    except Exception as e:  # noqa: BLE001
        logger.warning("Analyst LLM unavailable, using heuristic severities: %s", e)
    return result


def advise(target: str, assessed: list[dict]) -> dict:
    """Produce the overall grade + executive summary + prioritised remediation."""
    counts: dict[str, int] = {}
    for f in assessed:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1

    # Check if the target was unreachable (connection failure)
    connection_failed = any(f.get("id") == "target" and f.get("status") == "fail" for f in assessed)
    if connection_failed:
        return {
            "grade": "N/A",
            "posture": "Unable to connect",
            "summary": f"The security posture of {target} could not be assessed due to a connection issue. No vulnerabilities were identified as a result. Further testing is required to determine the site's security posture.",
            "priorities": ["Establish a stable connection to the site"],
            "counts": counts,
            "discussion": [
                {"from": "Analyst", "msg": f"Target {target} is unreachable. The host did not respond to TCP handshakes on HTTP/HTTPS. No passive recon could be completed."},
                {"from": "Advisor", "msg": "Understood. Bypassing standard grading. We must establish a stable connection first before assessing security posture."}
            ],
        }

    payload = [
        {"check": f["check"], "severity": f.get("severity"), "title": f["title"]}
        for f in assessed if f.get("severity") not in ("pass", None)
    ]
    try:
        resp = _llm().invoke([
            SystemMessage(content=_ADVISOR_PROMPT),
            HumanMessage(content=f"TARGET: {target}\nASSESSED FINDINGS:\n{json.dumps(payload, indent=2)}"),
        ])
        parsed = _parse_json(resp.content)
        if parsed and parsed.get("grade"):
            parsed["counts"] = counts
            return parsed
    except Exception as e:  # noqa: BLE001
        logger.warning("Advisor LLM unavailable, using heuristic grade: %s", e)

    # ── heuristic fallback ────────────────────────────────────────────────
    if counts.get("critical"):
        grade, posture = "F", "Critical exposure present"
    elif counts.get("high"):
        grade, posture = "C", "Important hardening required"
    elif counts.get("medium"):
        grade, posture = "B", "Solid, minor hardening needed"
    else:
        grade, posture = "A", "Strong security posture"
    prios = [f["title"] for f in sorted(
        payload, key=lambda x: -SEVERITY_RANK.get(x["severity"], 0))][:5]
    return {
        "grade": grade, "posture": posture,
        "summary": f"Automated posture review of {target}. "
                   f"{counts.get('critical',0)} critical, {counts.get('high',0)} high, "
                   f"{counts.get('medium',0)} medium issues detected.",
        "priorities": prios, "counts": counts,
        "discussion": [
            {"from": "Analyst", "msg": f"I've completed triaging the target. We detected {counts.get('critical', 0)} critical, {counts.get('high', 0)} high, and {counts.get('medium', 0)} medium vulnerabilities."},
            {"from": "Advisor", "msg": f"Understood. Given these findings, we are assigning a grade of {grade} with posture '{posture}'. I've compiled the priorities to secure the site."}
        ],
    }
