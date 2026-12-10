"""Runtime settings, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _bool(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get("REPOMIND_DATA_DIR", ROOT / "data")))
    rubric_path: Path = field(default_factory=lambda: Path(os.environ.get("REPOMIND_RUBRIC", ROOT / "config" / "rubric.yaml")))

    # LLM layer. Off unless explicitly enabled, so audits are free and deterministic by default.
    llm_enabled: bool = field(default_factory=lambda: _bool("REPOMIND_LLM", False))
    llm_model: str = field(default_factory=lambda: os.environ.get("REPOMIND_MODEL", "claude-opus-5-5"))
    llm_effort: str = field(default_factory=lambda: os.environ.get("REPOMIND_EFFORT", "medium"))
    llm_context_chars: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_LLM_CONTEXT_CHARS", "120000")))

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
    audit_workers: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_AUDIT_WORKERS", "2")))
    audits_per_hour: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_AUDITS_PER_HOUR", "20")))
    token_ttl_hours: int = field(default_factory=lambda: int(os.environ.get("REPOMIND_TOKEN_TTL_HOURS", "72")))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "repomind.sqlite3"

    @property
    def workspace_dir(self) -> Path:
        return self.data_dir / "workspaces"


settings = Settings()
