"""Ingestion of awkward and hostile repositories."""

import subprocess

import pytest

from repomind.config import Settings
from repomind.ingestion import IngestionError, clone


@pytest.fixture
def settings(tmp_path):
    s = Settings()
    s.allow_local_paths, s.llm_enabled, s.sandbox_enabled = True, False, False
    s.data_dir = tmp_path / "data"
    return s


def test_source_that_contains_the_workspace_is_not_copied_into_itself(tmp_path, settings):
    """`repomind audit . --local` run from a checkout whose data directory is inside it."""
    source = tmp_path / "project"
    source.mkdir()
    (source / "app.py").write_text("x = 1\n")
    settings.data_dir = source / "data"
    old = settings.workspace_dir / "earlier-audit"
    old.mkdir(parents=True)
    (old / "leftover.py").write_text("y = 2\n")

    repo = clone(str(source), settings.workspace_dir / "now", settings)

    assert (repo.path / "app.py").exists()
    assert not (repo.path / "data" / "workspaces").exists()


def test_links_that_leave_the_repository_are_dropped(tmp_path, settings):
    outside = tmp_path / "host-secret.txt"
    outside.write_text("CANARY\n")
    source = tmp_path / "repo"
    (source / "docs").mkdir(parents=True)
    (source / "docs" / "guide.md").write_text("# Guide\n")
    (source / "README.md").symlink_to(outside)
    (source / "requirements.txt").symlink_to("../host-secret.txt")
    (source / "host").symlink_to(tmp_path, target_is_directory=True)
    (source / "loop").symlink_to(".", target_is_directory=True)
    (source / "GUIDE.md").symlink_to("docs/guide.md")

    repo = clone(str(source), settings.workspace_dir / "w", settings)

    assert repo.readme == "" and not repo.all_dependencies
    links = [p.name for p in repo.path.rglob("*") if p.is_symlink()]
    assert links == ["GUIDE.md"]  # a link to a file inside the repository is harmless and kept
    assert "CANARY" not in "".join(p.read_text() for p in repo.path.rglob("*") if p.is_file())


def test_clone_timeout_is_explained(tmp_path, settings, monkeypatch):
    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, kw["timeout"])

    monkeypatch.setattr("repomind.ingestion.subprocess.run", slow)
    settings.clone_timeout_s = 90
    with pytest.raises(IngestionError, match="longer than 90 seconds"):
        clone("https://github.com/owner/huge", tmp_path / "w", settings)


def test_a_private_or_missing_repository_gets_a_plain_answer(monkeypatch):
    import subprocess

    from repomind import ingestion
    failed = subprocess.CompletedProcess([], 128, "", "remote: Repository not found.\nfatal: Authentication failed for 'https://github.com/a/b/'")
    monkeypatch.setattr(ingestion.subprocess, "run", lambda *a, **k: failed)
    with pytest.raises(ingestion.IngestionError, match="Repository not found.*private"):
        ingestion._git(["clone", "https://github.com/a/b"])
