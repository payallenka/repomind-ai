import json
from pathlib import Path

import pytest

from repomind.cli import main

FIXTURE = str(Path(__file__).parent / "fixtures" / "flawed_genai_app")


@pytest.mark.parametrize("threshold,code", [("0", 0), ("100", 2)])
def test_fail_under_sets_the_exit_code(threshold, code, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REPOMIND_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("REPOMIND_LLM", "0")
    out = tmp_path / "report.json"
    assert main(["audit", FIXTURE, "--local", "--fail-under", threshold, "--out", str(out)]) == code
    assert ("FAILED" in capsys.readouterr().err) is (code == 2)
    assert json.loads(out.read_text())["scores"]["overall"] > 0  # the report is written either way


def test_a_repository_too_small_to_score_says_so(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REPOMIND_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("REPOMIND_LLM", "0")
    repo = tmp_path / "hello"
    repo.mkdir()
    (repo / "main.py").write_text('print("hello")\n')
    assert main(["audit", str(repo), "--local", "--fail-under", "50"]) == 2
    out = capsys.readouterr()
    assert "not scored: Only 1 line of first-party code" in out.out and "None" not in out.out
    assert "could not be scored" in out.err
