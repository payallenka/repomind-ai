"""Measure what memory does to findings it has never seen: leave one repository out.

    python scripts/memory_eval.py DUMP_DIR [OLDER_DUMP_DIR ...]          # exact repeats only, no model
    python scripts/memory_eval.py --llm DUMP_DIR [OLDER_DUMP_DIR ...]    # with the model judging precedent

For each repository in evals/realworld.yaml, its labelled findings (from the dumps written by
`scripts/realworld.py --dump`) are run through memory built from the *other* repositories'
cases only. A repository's own cases never help it, so the numbers show generalisation, not
recall of answers already seen.

Two numbers matter:
  false alarms caught  - labelled false alarms that memory moved to info severity
  real issues quietened - labelled real issues that memory moved to info severity (must stay 0)
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from realworld import checkout, key  # noqa: E402

from repomind.config import Settings  # noqa: E402
from repomind.memory import CaseMemory, apply, load_seed  # noqa: E402
from repomind.models import Finding, Severity  # noqa: E402
from repomind.secret_scan import Masker, _values_to_mask  # noqa: E402


def reader(clone: Path):
    cache: dict[str, tuple[list[str], Masker]] = {}

    def read(file: str, line: int, context: int) -> str:
        if file not in cache:
            path = clone / file
            text = path.read_text(errors="replace") if path.is_file() else ""
            cache[file] = (text.splitlines(), Masker(_values_to_mask(SimpleNamespace(files={file: SimpleNamespace(text=text)}, configs={}))))
        lines, masker = cache[file]
        lo, hi = max(0, line - 1 - context), min(len(lines), line + context)
        return masker.mask("\n".join(lines[lo:hi]))
    return read


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dumps", nargs="+", type=Path)
    ap.add_argument("--llm", action="store_true", help="let the model judge similar cases (uses the configured provider)")
    args = ap.parse_args()
    llm = None
    if args.llm:
        from repomind.llm import LLMClient
        settings = Settings()
        settings.llm_enabled = True
        llm = LLMClient(settings)
    memory = CaseMemory(load_seed())
    spec = yaml.safe_load((ROOT / "evals" / "realworld.yaml").read_text())
    totals = {"false": 0, "caught": 0, "true": 0, "quietened": 0}
    for repo in spec["repositories"]:
        labels = repo.get("findings") or {}
        found: dict[str, dict] = {}
        for d in reversed(args.dumps):
            path = d / f"{repo['name']}.json"
            if path.exists():
                found |= {key(f): f for f in json.loads(path.read_text())["findings"]}
        items = [(Finding(**found[k]), str(v["verdict"]), k) for k, v in labels.items() if k in found]
        findings = [f for f, _, _ in items]
        apply(findings, memory, reader(checkout(repo["url"], repo["commit"])), llm, repo["name"], exclude_repo=repo["name"])
        caught = [k for f, v, k in items if v == "false" and f.severity == Severity.info and f.memory]
        quiet = [k for f, v, k in items if v == "true" and f.severity == Severity.info and f.memory]
        n_false = sum(v == "false" for _, v, _ in items)
        totals["false"] += n_false
        totals["true"] += len(items) - n_false
        totals["caught"] += len(caught)
        totals["quietened"] += len(quiet)
        print(f"{repo['name']}: {len(caught)}/{n_false} false alarms caught; {len(quiet)}/{len(items) - n_false} real issues quietened")
        for k in quiet:
            print(f"  QUIETENED A REAL ISSUE  {k}")
    print(f"\nLeave-one-repository-out, {'model + exact' if llm else 'exact repeats only'}: "
          f"{totals['caught']}/{totals['false']} false alarms caught; {totals['quietened']}/{totals['true']} real issues quietened")
    if llm:
        print(f"Model calls: {llm.usage['calls']}, tokens in/out: {llm.usage['input_tokens']}/{llm.usage['output_tokens']}")
    return 1 if totals["quietened"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
