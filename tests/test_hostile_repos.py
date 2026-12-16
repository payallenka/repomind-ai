"""Files that are valid to commit but that no parser expects must never fail an audit."""

import subprocess

import pytest

from repomind.config import Settings
from repomind.orchestrator import run_audit

CASES = {
    "long expression": {"a.py": "x = " + " + ".join(["1"] * 20_000)},
    "deep unary": {"a.py": "x = " + "-" * 20_000 + "1"},
    "deep parentheses": {"a.py": "x = " + "(" * 5_000 + "1" + ")" * 5_000},
    "parseable but deep": {"a.py": "x = " + " + ".join(["y"] * 900), "b.py": "@d(" + " + ".join(["y"] * 700) + ")\ndef f(): pass\n"},
    "deep attribute chain": {"a.py": "from fastapi import FastAPI\napp = FastAPI()\nz = a" + ".b()" * 450 + "\n"},
    "null byte": {"a.py": "x = 1\0"},
    "package.json is a list": {"package.json": "[]"},
    "package.json fields are wrong": {"package.json": '{"name": 3, "dependencies": ["a"], "devDependencies": "b"}'},
    "deep json": {"package.json": "[" * 100_000},
    "pyproject fields are wrong": {"pyproject.toml": 'project = 3\ntool = "x"\n'},
    "pyproject lists are wrong": {"pyproject.toml": "[project]\nname = 1\ndependencies = [1, 2]\n"},
    "Pipfile is wrong": {"Pipfile": "packages = 1\n"},
    "compose is a list": {"docker-compose.yml": "- a\n- b\n"},
    "compose services are a list": {"docker-compose.yml": "services:\n  - web\n"},
    "compose has odd keys": {"docker-compose.yml": "services:\n  1: {image: postgres}\n  web: null\n"},
    "deep yaml": {"docker-compose.yml": "services: " + "[" * 5_000},
    "notebook is a list": {"n.ipynb": "[]"},
    "notebook cells are wrong": {"n.ipynb": '{"cells": [1, {"cell_type": "code", "source": null}, {"cell_type": "code", "source": ["x=1"]}]}'},
}


@pytest.fixture
def audit(tmp_path):
    s = Settings()
    s.allow_local_paths, s.llm_enabled, s.sandbox_enabled = True, False, False
    s.data_dir = tmp_path / "data"
    return lambda path: run_audit(str(path), s)


def assert_clean(report):
    crashes = [e for a in report["agents"] for e in a["errors"] if "crashed" in e]
    assert not crashes
    assert report["scores"]["categories"]   # the audit got as far as scoring


@pytest.mark.parametrize("name", CASES)
def test_odd_files_do_not_break_the_audit(name, audit, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for path, text in {"ok.py": "def add(a, b):\n    return a + b\n", **CASES[name]}.items():
        (repo / path).write_text(text)
    assert_clean(audit(repo))


def test_commit_message_that_is_not_utf8(audit, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "ok.py").write_text("x = 1\n")

    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=repo, check=True, capture_output=True)

    git("init")
    git("add", ".")
    (tmp_path / "msg").write_bytes(b"caf\xe9 release\n")
    git("-c", "i18n.commitEncoding=latin-1", "-c", "i18n.logOutputEncoding=latin-1", "commit", "-F", str(tmp_path / "msg"))
    git("config", "i18n.logOutputEncoding", "latin-1")
    assert_clean(audit(repo))
