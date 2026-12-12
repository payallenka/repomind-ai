"""Ingestion of awkward and hostile repositories."""

import pytest

from repomind.config import Settings
from repomind.ingestion import clone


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
