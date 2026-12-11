"""Measure detection accuracy against the labelled repositories in evals/detection.yaml.

    python scripts/benchmark.py

Runs the static audit only, so it is free and deterministic. Exits 1 when the
result falls outside the gate in the YAML file.
"""

from __future__ import annotations

import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repomind.config import Settings  # noqa: E402
from repomind.orchestrator import run_audit  # noqa: E402

LINE_TOLERANCE = 3


def matches(label: dict[str, Any], finding: dict[str, Any]) -> bool:
    if finding["status"] == "refuted" or not re.search(label["title"], finding["title"]):
        return False
    if "file" not in label:
        return True
    return any(e["file"] == label["file"]
               and ("line" not in label or abs((e.get("line_start") or 0) - label["line"]) <= LINE_TOLERANCE)
               for e in finding["evidence"])


@dataclass
class Result:
    found: list[str] = field(default_factory=list)
    missed: list[str] = field(default_factory=list)
    false_alarms: list[str] = field(default_factory=list)
    traps: int = 0

    @property
    def recall(self) -> float:
        total = len(self.found) + len(self.missed)
        return len(self.found) / total if total else 1.0


def run(spec: dict[str, Any]) -> Result:
    result = Result()
    for case in spec["cases"]:
        s = Settings()
        s.allow_local_paths, s.llm_enabled, s.sandbox_enabled = True, False, False
        with tempfile.TemporaryDirectory() as tmp:
            s.data_dir = Path(tmp)
            findings = run_audit(str(ROOT / case["repo"]), s)["findings"]
        for label in case["expected"]:
            (result.found if any(matches(label, f) for f in findings) else result.missed).append(label["id"])
        result.traps += len(case["forbidden"])
        result.false_alarms += [label["id"] for label in case["forbidden"] if any(matches(label, f) for f in findings)]
    return result


def load() -> dict[str, Any]:
    return yaml.safe_load((ROOT / "evals" / "detection.yaml").read_text())


def main() -> int:
    spec = load()
    r, gate = run(spec), spec["gate"]
    print(f"Defects found   {len(r.found)}/{len(r.found) + len(r.missed)}  (recall {r.recall:.0%}, gate {gate['min_recall']:.0%})")
    print(f"False alarms    {len(r.false_alarms)}/{r.traps} traps  (gate {gate['max_false_alarms']})")
    for name in r.missed:
        print(f"  missed       {name}")
    for name in r.false_alarms:
        print(f"  false alarm  {name}")
    ok = r.recall >= gate["min_recall"] and len(r.false_alarms) <= gate["max_false_alarms"]
    print("PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
