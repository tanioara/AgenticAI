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


# ── Remediation Engineer ──────────────────────────────────────────────────────
# Curated, correct config snippets keyed by finding id. Used as the reliable
# ground truth so the Engineer never ships hallucinated security config.
_FIX_LIBRARY: dict[str, dict] = {
    "hsts": {"platform": "nginx",
             "code": 'add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;',
             "note": "Add inside the HTTPS server block, then submit the domain to hstspreload.org."},
    "csp": {"platform": "nginx",
            "code": 'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; frame-ancestors \'none\'; base-uri \'self\';" always;',
            "note": "Start strict, then widen per-source as needed. Test in Report-Only mode first."},
    "xfo": {"platform": "nginx",
            "code": 'add_header X-Frame-Options "DENY" always;',
            "note": "Or use CSP 'frame-ancestors' for finer control."},
    "xcto": {"platform": "nginx",
             "code": 'add_header X-Content-Type-Options "nosniff" always;',
             "note": "Stops MIME-sniffing of responses."},
    "refpol": {"platform": "nginx",
               "code": 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
               "note": "Limits how much of the URL leaks to third parties."},
    "permpol": {"platform": "nginx",
                "code": 'add_header Permissions-Policy "geolocation=(), camera=(), microphone=()" always;',
                "note": "Disable browser features the site does not use."},
    "https-redirect": {"platform": "nginx",
                       "code": "server {\n    listen 80;\n    server_name _;\n    return 301 https://$host$request_uri;\n}",
                       "note": "Force every plaintext request onto HTTPS."},
    "disclosure": {"platform": "nginx",
                   "code": "server_tokens off;\nproxy_hide_header X-Powered-By;",
                   "note": "Stop advertising server/framework versions."},
    "tls-version": {"platform": "nginx",
                    "code": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers on;",
                    "note": "Drop TLS 1.0/1.1 entirely."},
    "cookies": {"platform": "app",
                "code": "Set-Cookie: session=<value>; Secure; HttpOnly; SameSite=Lax; Path=/",
                "note": "Set these attributes wherever your app issues cookies."},
    "git": {"platform": "nginx",
            "code": "location ~ /\\.(git|env|svn|hg) {\n    deny all;\n    return 404;\n}",
            "note": "Block access to VCS and secret files at the web-server layer."},
    "env": {"platform": "nginx",
            "code": "location ~ /\\.(git|env|svn|hg) {\n    deny all;\n    return 404;\n}",
            "note": "Block access to VCS and secret files at the web-server layer."},
    "tls-expiry": {"platform": "shell",
                   "code": "sudo certbot renew --quiet && sudo systemctl reload nginx",
                   "note": "Automate renewal via a cron/systemd timer so it never lapses."},
    "tls-cert": {"platform": "shell",
                 "code": "sudo certbot --nginx -d example.com",
                 "note": "Issue a valid, trusted certificate for the exact hostname."},
    "spf": {"platform": "dns",
            "code": "TXT  @  v=spf1 a mx ~all",
            "note": "Publish an SPF record to specify authorized sending hosts for the domain."},
    "dmarc": {"platform": "dns",
              "code": "TXT  _dmarc  v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc-reports@example.com",
              "note": "Configure a DMARC policy named _dmarc to protect the domain against spoofing."},
}


def _lib_key(fid: str) -> str | None:
    if fid in _FIX_LIBRARY:
        return fid
    if ".git" in fid:
        return "git"
    if ".env" in fid:
        return "env"
    return None


_ENGINEER_PROMPT = """\
You are a Remediation Engineer. Given a list of confirmed web-security findings and
reference server-config snippets, produce concrete, copy-paste fixes a developer can
apply immediately. Prefer nginx unless the fix is application-level.

Rules:
- Use the provided reference snippets VERBATIM when one is given; never invent header
  or config syntax.
- One fix per finding. Keep `note` to a single practical sentence.

Output ONLY valid JSON, no fences:
{"fixes":[{"id":"<finding id>","issue":"<short title>","platform":"<nginx|apache|app|shell>","code":"<copy-paste snippet>","note":"<one sentence>"}]}
"""


def remediate(target: str, assessed: list[dict]) -> dict:
    """The Remediation Engineer agent: turn findings into copy-paste fixes."""
    actionable = [
        f for f in assessed
        if f.get("status") in ("fail", "warn")
        or f.get("severity") in ("critical", "high", "medium")
    ]
    # Deterministic baseline straight from the curated library.
    base: list[dict] = []
    for f in actionable:
        key = _lib_key(f["id"])
        if not key:
            continue
        lib = _FIX_LIBRARY[key]
        base.append({
            "id": f["id"], "issue": f.get("check", f.get("title", key)),
            "platform": lib["platform"], "code": lib["code"], "note": lib["note"],
        })
    if not base and not actionable:
        return {"fixes": []}

    # Let the Engineer refine / cover anything the library missed.
    try:
        payload = {
            "findings": [{"id": f["id"], "title": f["title"], "severity": f.get("severity"),
                          "status": f.get("status")} for f in actionable],
            "reference_snippets": base,
        }
        resp = _llm().invoke([
            SystemMessage(content=_ENGINEER_PROMPT),
            HumanMessage(content=f"TARGET: {target}\n{json.dumps(payload, indent=2)}"),
        ])
        parsed = _parse_json(resp.content)
        fixes = (parsed or {}).get("fixes")
        if fixes:
            # keep only well-formed entries; fall back to base if empty
            clean = [x for x in fixes if x.get("code") and x.get("issue")]
            if clean:
                return {"fixes": clean}
    except Exception as e:  # noqa: BLE001
        logger.warning("Remediation Engineer LLM unavailable, using library fixes: %s", e)

    return {"fixes": base}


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
