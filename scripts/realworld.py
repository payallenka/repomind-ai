"""Audit real repositories at pinned commits and compare the findings with hand-made labels.

    python scripts/realworld.py                 # run every repository in evals/realworld.yaml
    python scripts/realworld.py headlamp        # only the ones whose name contains this
    python scripts/realworld.py --dump out/     # also write each report's findings as JSON

Every finding RepoMind reports must be labelled in evals/realworld.yaml, as a true or a false
alarm, after someone has read the code. The script fails when a finding labelled false comes
back, or when a finding nobody has reviewed appears, so new false alarms cannot slip in
unnoticed. Static analysis only: the model layer is off, so results are repeatable and free.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from repomind.config import Settings  # noqa: E402
from repomind.memory import CaseMemory  # noqa: E402
from repomind.orchestrator import run_audit  # noqa: E402

CACHE = Path(os.environ.get("REPOMIND_EVAL_CACHE", Path.home() / ".cache" / "repomind-eval"))


def checkout(url: str, commit: str) -> Path:
    """A clone of `url` at `commit` with up to 500 commits of history, kept between runs."""
    dest = CACHE / f"{url.rstrip('/').split('/')[-2]}__{url.rstrip('/').split('/')[-1]}__{commit[:12]}"
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        git = lambda *a: subprocess.run(["git", "-C", str(dest), *a], check=True, capture_output=True, timeout=600)  # noqa: E731
        git("init", "-q")
        git("remote", "add", "origin", url)
        git("fetch", "-q", "--depth", "500", "origin", commit)
        git("checkout", "-q", "FETCH_HEAD")
    return dest


def key(f: dict) -> str:
    ev = f["evidence"][0] if f["evidence"] else {}
    where = f"{ev.get('file')}:{ev.get('line_start')}" if ev.get("file") else "repository"
    return f"{f['agent']} | {f['title']} | {where}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("only", nargs="?", default="")
    ap.add_argument("--dump", type=Path)
    args = ap.parse_args()
    spec = yaml.safe_load((ROOT / "evals" / "realworld.yaml").read_text())
    settings = Settings()
    settings.allow_local_paths, settings.llm_enabled, settings.sandbox_enabled = True, False, False

    totals = {"true": 0, "false": 0, "unreviewed": 0}
    failed = False
    for repo in spec["repositories"]:
        if args.only not in repo["name"]:
            continue
        with tempfile.TemporaryDirectory() as tmp:
            settings.data_dir = Path(tmp)
            # Memory off: the shared memory is built from these labels, so this measures the rules alone.
            report = run_audit(str(checkout(repo["url"], repo["commit"])), settings, memory=CaseMemory([]))
        labels: dict[str, dict] = repo.get("findings") or {}
        seen = {key(f): f for f in report["findings"] if f["status"] != "refuted"}
        true = [k for k in seen if labels.get(k, {}).get("verdict") == "true"]
        false = [k for k in seen if labels.get(k, {}).get("verdict") == "false"]
        new = [k for k in seen if k not in labels]
        totals["true"] += len(true)
        totals["false"] += len(false)
        totals["unreviewed"] += len(new)
        s = report["scores"]
        print(f"\n{repo['name']}: {len(seen)} findings; {len(true)} true, {len(false)} false alarms, {len(new)} unreviewed"
              f"; score {s['overall']} ({s['grade']}); traits {', '.join(report['classification']['traits'])}")
        for k in false:
            print(f"  FALSE ALARM  {k}\n               {labels[k].get('why', '')}")
        for k in new:
            print(f"  UNREVIEWED   {k}")
        failed |= bool(false or new)
        if args.dump:
            args.dump.mkdir(parents=True, exist_ok=True)
            (args.dump / f"{repo['name']}.json").write_text(json.dumps(
                {"findings": report["findings"], "scores": s, "classification": report["classification"]}, indent=1))

    reviewed = totals["true"] + totals["false"]
    precision = totals["true"] / reviewed if reviewed else 1.0
    print(f"\nPrecision on reviewed findings: {precision:.0%} ({totals['true']} true, {totals['false']} false alarms); "
          f"{totals['unreviewed']} unreviewed")
    print("FAIL" if failed else "PASS")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
