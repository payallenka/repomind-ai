"""Isolated execution of repository code.

Repository code is untrusted. It only ever runs inside a throw-away Docker
container with no network, a read-only copy of the repository, dropped
capabilities, and CPU / memory / process / time limits. Disabled unless
REPOMIND_SANDBOX=1 and Docker is available.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path

from .config import Settings


@dataclass
class SandboxResult:
    ran: bool
    exit_code: int | None
    output: str
    reason: str = ""


def available(settings: Settings) -> tuple[bool, str]:
    if not settings.sandbox_enabled:
        return False, "sandbox disabled (set REPOMIND_SANDBOX=1 to execute tests in an isolated container)"
    if not shutil.which("docker"):
        return False, "docker not installed"
    try:
        ok = subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        ok = False
    return (True, "") if ok else (False, "docker daemon not reachable")


def run_in_sandbox(repo_path: Path, script: str, settings: Settings, extra_files: dict[str, str] | None = None,
                   install_network: bool = False) -> SandboxResult:
    """Run a shell script against a copy of the repo.

    `install_network` allows a first phase with network access *only* for
    installing declared dependencies into a separate container whose output is
    discarded except for the installed environment volume; tests always run
    with --network none.
    """
    ok, why = available(settings)
    if not ok:
        return SandboxResult(False, None, "", why)
    name = f"repomind-{uuid.uuid4().hex[:10]}"
    volume = f"{name}-env"
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "repo"
        shutil.copytree(repo_path, work, symlinks=False, ignore=shutil.ignore_patterns(".git", "node_modules", ".venv"))
        for rel, content in (extra_files or {}).items():
            target = (work / rel).resolve()
            if not str(target).startswith(str(work.resolve())):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        common = ["--rm", "--cap-drop=ALL", "--security-opt=no-new-privileges", "--pids-limit=256",
                  "--memory=2g", "--cpus=2", "-v", f"{work}:/repo:ro", "-v", f"{volume}:/env", "-w", "/work",
                  "--user", "1000:1000", "--tmpfs", "/work:exec,size=512m", "--tmpfs", "/tmp:size=256m",
                  "-e", "HOME=/tmp", "-e", "PYTHONDONTWRITEBYTECODE=1"]
        try:
            subprocess.run(["docker", "volume", "create", volume], capture_output=True, timeout=30)
            subprocess.run(["docker", "run", "--rm", "-v", f"{volume}:/env", settings.sandbox_image, "chown", "1000:1000", "/env"],
                           capture_output=True, timeout=120)
            if install_network:
                install = ("cp -r /repo/. /work/ && python -m venv /env/venv && . /env/venv/bin/activate && "
                           "pip install -q pytest pytest-timeout >/dev/null 2>&1; "
                           "if [ -f requirements.txt ]; then pip install -q -r requirements.txt >/dev/null 2>&1; fi; "
                           "if [ -f pyproject.toml ]; then pip install -q -e . >/dev/null 2>&1 || true; fi; true")
                subprocess.run(["docker", "run", "--name", f"{name}-install", *common, settings.sandbox_image, "sh", "-c", install],
                               capture_output=True, text=True, timeout=settings.sandbox_timeout_s)
            proc = subprocess.run(["docker", "run", "--name", name, "--network", "none", *common, settings.sandbox_image,
                                   "sh", "-c", "cp -r /repo/. /work/ && { [ -d /env/venv ] && . /env/venv/bin/activate; true; } && " + script],
                                  capture_output=True, text=True, timeout=settings.sandbox_timeout_s)
            return SandboxResult(True, proc.returncode, (proc.stdout + proc.stderr)[-20000:])
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            return SandboxResult(True, None, "", f"timed out after {settings.sandbox_timeout_s}s")
        finally:
            subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True, timeout=30)
