"""The detection benchmark's matching rules, and its accuracy gate."""

import importlib.util
import sys
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("benchmark", Path(__file__).parent.parent / "scripts" / "benchmark.py")
benchmark = importlib.util.module_from_spec(spec)
sys.modules["benchmark"] = benchmark  # dataclasses look their module up by name
spec.loader.exec_module(benchmark)

FINDING = {"title": "SQL built from string interpolation", "status": "verified",
           "evidence": [{"file": "app/db.py", "line_start": 7}]}


@pytest.mark.parametrize("label,expected", [
    ({"title": "SQL built"}, True),
    ({"title": "SQL built", "file": "app/db.py", "line": 9}, True),
    ({"title": "SQL built", "file": "app/db.py", "line": 40}, False),
    ({"title": "SQL built", "file": "other.py"}, False),
    ({"title": "Bare except"}, False),
])
def test_a_label_matches_on_title_and_location(label, expected):
    assert benchmark.matches(label, FINDING) is expected


def test_refuted_findings_do_not_count():
    assert not benchmark.matches({"title": "SQL built"}, {**FINDING, "status": "refuted"})


def test_detection_accuracy_stays_within_the_gate():
    data = benchmark.load()
    r = benchmark.run(data)
    assert r.recall >= data["gate"]["min_recall"], f"missed: {r.missed}"
    assert len(r.false_alarms) <= data["gate"]["max_false_alarms"], f"false alarms: {r.false_alarms}"
