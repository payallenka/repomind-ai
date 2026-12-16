"""Build repomind/memory_seed.json, the shared memory, from the labelled real-repository findings.

    python scripts/realworld.py --dump out/now
    python scripts/build_memory_seed.py out/now [older dumps...]

Every finding labelled in evals/realworld.yaml becomes a case: the finding, its code (a few lines
around the cited line, read from the pinned clone, with secret-looking values masked), the verdict
and the reason. Labels of findings that no longer appear (fixed false alarms) are taken from older
dumps given after the first.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from realworld import checkout, key  # noqa: E402

from repomind.memory import SEED_PATH, Case, case_from_finding, repo_link, to_json  # noqa: E402
from repomind.secret_scan import Masker, _values_to_mask  # noqa: E402

CONTEXT = 6


def context(clone: Path, file: str, line: int | None, fallback: str) -> str:
    path = clone / file
    if not line or not path.is_file():
        return fallback
    lines = path.read_text(errors="replace").splitlines()
    lo, hi = max(0, line - 1 - CONTEXT), min(len(lines), line + CONTEXT)
    text = "\n".join(lines[lo:hi])
    masker = Masker(_values_to_mask(SimpleNamespace(files={file: SimpleNamespace(text=text)}, configs={})))
    return masker.mask(text)


def main(dumps: list[Path]) -> int:
    spec = yaml.safe_load((ROOT / "evals" / "realworld.yaml").read_text())
    cases: dict[str, Case] = {}
    for repo in spec["repositories"]:
        labels = repo.get("findings") or {}
        found: dict[str, dict] = {}
        for d in reversed(dumps):            # the first dump wins: it is the current run
            path = d / f"{repo['name']}.json"
            if path.exists():
                found |= {key(f): f for f in json.loads(path.read_text())["findings"]}
        clone = checkout(repo["url"], repo["commit"])
        for k, label in labels.items():
            f = found.get(k)
            if f is None:
                print(f"skipped (not in any dump): {repo['name']}: {k}")
                continue
            case = case_from_finding(f, str(label["verdict"]), label.get("why", ""), repo["name"], source="seed",
                                     repo_url=repo_link(repo["url"], repo["commit"]))
            ev = (f.get("evidence") or [{}])[0]
            case.code = context(clone, ev.get("file") or "", ev.get("line_start"), case.code)
            cases[case.id] = case
    SEED_PATH.write_text(to_json(sorted(cases.values(), key=lambda c: (c.repo, c.agent, c.file, c.title))) + "\n")
    print(f"{len(cases)} cases -> {SEED_PATH.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main([Path(p) for p in sys.argv[1:]]))
