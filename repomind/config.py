"""Runtime settings, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Vercel sets VERCEL=1 in its functions: only /tmp is writable, work stops when a response is sent, and a request
# may run for at most 300 seconds on the free plan. The defaults below follow from that.
ON_VERCEL = bool(os.environ.get("VERCEL"))


def _bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in {"1", "true", "yes", "on"}


# LLM providers. Everything except "anthropic" speaks the OpenAI-compatible chat
# completions API, so any other compatible endpoint works with provider "openai"
# plus REPOMIND_LLM_BASE_URL / REPOMIND_MODEL / REPOMIND_LLM_API_KEY.
# Free tiers have small per-minute token limits, hence the smaller context budget,
# serialised calls, low reasoning effort and (where known) a tokens-per-minute
# ceiling ("tpm") that each request's input plus output allowance must fit under.
# Daily quotas are counted per model, so "fallback_model" takes over when the
# preset's default model runs out for the day.
PROVIDERS: dict[str, dict] = {
    "groq": {"base_url": "https://api.groq.com/openai/v1", "key_env": "GROQ_API_KEY",
             "model": "openai/gpt-oss-120b", "context_chars": 12000, "concurrency": 1, "max_output": 6000,
             "tpm": 8000, "effort": "low", "fallback_model": "openai/gpt-oss-20b"},
    "openrouter": {"base_url": "https://openrouter.ai/api/v1", "key_env": "OPENROUTER_API_KEY",
                   "model": "openai/gpt-oss-120b:free", "context_chars": 24000, "concurrency": 1, "max_output": 6000,
                   "effort": "low"},
    "ollama": {"base_url": "http://localhost:11434/v1", "key_env": "OLLAMA_API_KEY", "key_default": "ollama",
               "model": "qwen2.5-coder:7b", "context_chars": 16000, "concurrency": 1, "max_output": 4096},
    "openai": {"base_url": "https://api.openai.com/v1", "key_env": "OPENAI_API_KEY",
               "model": "gpt-5-mini", "context_chars": 60000, "concurrency": 3, "max_output": 16000},
    "anthropic": {"base_url": "", "key_env": "ANTHROPIC_API_KEY",
                  "model": "claude-opus-5-5", "context_chars": 120000, "concurrency": 4, "max_output": 16000},
}


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("REPOMIND_DATA_DIR",
                                                                       "/tmp/repomind" if ON_VERCEL else ROOT / "data")))
    # Postgres instead of the SQLite file, for hosts without a persistent disk (Neon on Vercel sets DATABASE_URL).
    database_url: str = field(default_factory=lambda: os.environ.get("REPOMIND_DATABASE_URL")
                              or os.environ.get("DATABASE_URL", ""), repr=False)
    rubric_path: Path = field(default_factory=lambda: Path(os.environ.get("REPOMIND_RUBRIC", Path(__file__).with_name("rubric.yaml"))))

    # LLM layer. Off unless explicitly enabled, so audits are deterministic by default.
    # Any provider in PROVIDERS works; empty values below take that provider's defaults.
    llm_enabled: bool = field(default_factory=lambda: _bool("REPOMIND_LLM", False))
    llm_provider: str = field(default_factory=lambda: os.environ.get("REPOMIND_LLM_PROVIDER", "groq").strip().lower())
    llm_model: str = field(default_factory=lambda: os.environ.get("REPOMIND_MODEL", ""))
    llm_base_url: str = field(default_factory=lambda: os.environ.get("REPOMIND_LLM_BASE_URL", ""))
    llm_api_key: str = field(default_factory=lambda: os.environ.get("REPOMIND_LLM_API_KEY", ""), repr=False)
    llm_effort: str = field(default_factory=lambda: os.environ.get("REPOMIND_EFFORT", ""))
    llm_context_chars: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_LLM_CONTEXT_CHARS", "0")))
    llm_concurrency: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_LLM_CONCURRENCY", "0")))

    # Executing repository code (tests, reproductions) only ever happens inside a
    # network-less, resource-limited Docker container, and only when enabled.
    sandbox_enabled: bool = field(default_factory=lambda: _bool("REPOMIND_SANDBOX", False))
    sandbox_image: str = field(default_factory=lambda: os.environ.get("REPOMIND_SANDBOX_IMAGE", "python:3.12-slim"))
    sandbox_timeout_s: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_SANDBOX_TIMEOUT", "300")))

    # Ingestion limits.
    clone_timeout_s: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_CLONE_TIMEOUT", "180")))
    clone_depth: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_CLONE_DEPTH", "500")))
    max_repo_mb: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_MAX_REPO_MB", "500")))
    max_files: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_MAX_FILES", "20000")))
    max_file_kb: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_MAX_FILE_KB", "512")))
    allow_local_paths: bool = field(default_factory=lambda: _bool("REPOMIND_ALLOW_LOCAL", False))

    # Service.
    # Inline audits run inside the request that starts them (POST /audits/{id}/run) instead of a background worker,
    # for platforms that stop work once a response is sent. The time budget keeps them under the platform's limit:
    # model reviews are skipped once it is nearly used up, and an audit still running past it is marked failed.
    inline_audits: bool = field(default_factory=lambda: _bool("REPOMIND_INLINE_AUDITS", ON_VERCEL))
    time_budget_s: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_TIME_BUDGET", "270" if ON_VERCEL else "0")))
    audit_workers: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_AUDIT_WORKERS", "2")))
    audits_per_hour: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_AUDITS_PER_HOUR", "20")))
    max_active_audits: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_MAX_ACTIVE_AUDITS", "20")))
    max_active_audits_per_user: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_MAX_ACTIVE_AUDITS_PER_USER", "3")))
    signups_per_hour: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_SIGNUPS_PER_HOUR", "5")))  # per address
    guest_enabled: bool = field(default_factory=lambda: _bool("REPOMIND_GUEST", True))
    guest_audits_per_hour: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_GUEST_AUDITS_PER_HOUR", "5")))  # all guests together
    proxy_hops: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_PROXY_HOPS", "0")))  # trusted reverse proxies in front
    token_ttl_hours: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_TOKEN_TTL_HOURS", "72")))

    def __post_init__(self) -> None:
        if self.llm_provider not in PROVIDERS:
            raise ValueError(f"REPOMIND_LLM_PROVIDER must be one of {', '.join(PROVIDERS)}")
        preset = PROVIDERS[self.llm_provider]
        self.llm_model = self.llm_model or preset["model"]
        self.llm_base_url = self.llm_base_url or preset["base_url"]
        self.llm_api_key = self.llm_api_key or os.environ.get(preset["key_env"], "") or preset.get("key_default", "")
        self.llm_context_chars = self.llm_context_chars or preset["context_chars"]
        self.llm_concurrency = self.llm_concurrency or preset["concurrency"]
        self.llm_effort = self.llm_effort or preset.get("effort", "medium")

    @property
    def db_path(self) -> Path:
        return self.data_dir / "repomind.sqlite3"

    @property
    def workspace_dir(self) -> Path:
        return self.data_dir / "workspaces"


settings = Settings()
