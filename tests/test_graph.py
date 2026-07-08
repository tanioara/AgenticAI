"""
tests/test_graph.py
--------------------
Integration tests for the LangGraph state machine.
Uses mocked LLM responses to test routing logic deterministically —
no real LLM calls, no Docker required.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from ctf_agent.state import CTFState
from ctf_agent.agents.verifier import verifier_node, _FLAG_REGEX


# ── Flag regex tests ──────────────────────────────────────────────────────────

class TestFlagRegex:
    def test_detects_picoctf(self):
        text = "The answer is picoCTF{r3al_fl4g_here_123}"
        match = _FLAG_REGEX.search(text)
        assert match is not None
        assert match.group() == "picoCTF{r3al_fl4g_here_123}"

    def test_detects_htb(self):
        text = "HTB{s0m3_h4sh_v4lu3}"
        assert _FLAG_REGEX.search(text) is not None

    def test_detects_flag_lowercase(self):
        text = "flag{simple_test}"
        assert _FLAG_REGEX.search(text) is not None

    def test_does_not_match_noise(self):
        text = "No flag in this output — just noise 12345 $@#"
        assert _FLAG_REGEX.search(text) is None


# ── Verifier node routing tests ───────────────────────────────────────────────

def _make_state(**overrides) -> CTFState:
    base: CTFState = {
        "challenge_text": "test challenge",
        "challenge_files": [],
        "category": "misc",
        "plan": [],
        "current_step_index": 0,
        "tool_history": [],
        "last_tool_output": "",
        "pending_tool_call": None,
        "analysis_notes": [],
        "flag_candidate": None,
        "flag_confirmed": False,
        "decision": "use_tool",
        "iteration": 0,
        "error_log": [],
    }
    base.update(overrides)
    return base


class TestVerifierNode:
    def test_regex_fast_path_flag_found(self):
        """If the last tool output contains a flag, verifier short-circuits."""
        from ctf_agent.logging.audit_logger import AuditLogger
        audit = MagicMock(spec=AuditLogger)

        state = _make_state(last_tool_output="picoCTF{fast_path_found}")
        result = verifier_node(state, audit=audit)

        assert result["decision"] == "flag_found"
        assert result["flag_confirmed"] is True
        assert "picoCTF{fast_path_found}" in result["flag_candidate"]

    def test_max_iterations_triggers_give_up(self):
        from ctf_agent.config import settings
        from ctf_agent.logging.audit_logger import AuditLogger
        audit = MagicMock(spec=AuditLogger)

        state = _make_state(iteration=settings.max_iterations)
        result = verifier_node(state, audit=audit)

        assert result["decision"] == "give_up"
