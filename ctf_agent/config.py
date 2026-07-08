"""
ctf_agent/config.py
-------------------
Centralised configuration using pydantic-settings v2.
Fields with aliases accept both the raw env-var name (from .env) and
the prefixed form (CTF_GROQ_API_KEY etc.).
"""

from __future__ import annotations

from pathlib import Path

from pydantic import AliasChoices, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="CTF_",
        populate_by_name=True,   # allow access by field name, not just alias
        extra="ignore",
    )

    # ── LLM ──────────────────────────────────────────────────────────────
    # Accept GROQ_API_KEY (from .env) OR CTF_GROQ_API_KEY (prefixed override)
    groq_api_key: str = Field(
        ...,
        validation_alias=AliasChoices("GROQ_API_KEY", "CTF_GROQ_API_KEY"),
    )
    groq_model: str = Field(
        "llama-3.3-70b-versatile",
        validation_alias=AliasChoices("GROQ_MODEL", "CTF_GROQ_MODEL"),
    )
    llm_temperature: float = 0.0
    llm_max_tokens: int = 2048

    # ── Orchestration ─────────────────────────────────────────────────────
    max_iterations: int = 20          # hard cap on agent loop turns
    max_retries_per_tool: int = 3     # retries before escalating to planner

    # ── Docker sandbox ────────────────────────────────────────────────────
    sandbox_image: str = "ctf-sandbox:latest"
    sandbox_network: str = "none"     # "none" | "bridge" | "host"
    sandbox_cpu_quota: int = 50_000   # 50% of one CPU (out of 100_000)
    sandbox_mem_limit: str = "256m"
    sandbox_timeout: int = 30         # seconds per command

    # ── File paths ────────────────────────────────────────────────────────
    workspace_root: Path = Path("/Users/taniapirvu/AgenticAI")
    challenge_dir: Path = Path("/Users/taniapirvu/AgenticAI/challenges")
    log_dir: Path = Path("/Users/taniapirvu/AgenticAI/logs")

    # ── Logging ───────────────────────────────────────────────────────────
    log_level: str = "DEBUG"


# Module-level singleton — import this everywhere
settings = Settings()

