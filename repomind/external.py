"""Running the external scanners (Bandit, gitleaks)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path


def tool(name: str) -> str | None:
    """Locate a CLI tool on PATH or next to the running interpreter (virtualenv bin/)."""
    found = shutil.which(name)
    if found:
        return found
    local = Path(sys.executable).parent / name
    return str(local) if local.exists() else None


def bandit_command() -> list[str] | None:
    """Bandit as a CLI, or as `python -m bandit` where console scripts are not on PATH (serverless runtimes)."""
    found = tool("bandit")
    if found:
        return [found]
    try:
        import bandit  # noqa: F401
    except ImportError:
        return None
    return [sys.executable, "-m", "bandit"]


def run_tool(cmd: list[str], timeout: int = 300) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
