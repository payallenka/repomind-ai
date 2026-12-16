"""Command line: `python -m repomind audit <github-url-or-path> [--out report.json]`."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time

from .config import PROVIDERS, Settings
from .memory import CaseMemory
from .orchestrator import run_audit


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="repomind", description="Evidence-driven repository audit")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit a repository")
    a.add_argument("source", help="https://github.com/owner/repo, or a local path with --local")
    a.add_argument("--local", action="store_true", help="allow a local directory as the source")
    a.add_argument("--llm", action="store_true", help="enable the LLM review layer")
    a.add_argument("--provider", choices=sorted(PROVIDERS), help="LLM provider (default: groq, or REPOMIND_LLM_PROVIDER)")
    a.add_argument("--model", help="model name for the chosen provider")
    a.add_argument("--sandbox", action="store_true", help="execute tests in an isolated Docker container")
    a.add_argument("--fail-under", type=float, metavar="SCORE", help="exit with status 2 if the overall score is below SCORE (for CI)")
    a.add_argument("--out", help="write the full JSON report here")
    a.add_argument("--no-memory", action="store_true", help="do not recall past verdicts on findings")
    s = sub.add_parser("serve", help="run the web app")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8000)
    args = ap.parse_args(argv)

    if args.cmd == "serve":
        import uvicorn
        uvicorn.run("repomind.api:app", host=args.host, port=args.port)
        return 0

    settings = Settings()
    if args.provider or args.model:
        # Provider presets are resolved when Settings is built, so rebuild with the overrides.
        os.environ.update({k: v for k, v in {"REPOMIND_LLM_PROVIDER": args.provider, "REPOMIND_MODEL": args.model}.items() if v})
        settings = Settings()
    settings.allow_local_paths = settings.allow_local_paths or args.local
    settings.llm_enabled = settings.llm_enabled or args.llm
    settings.sandbox_enabled = settings.sandbox_enabled or args.sandbox
    t0 = time.time()

    def progress(stage: str, status: str, detail: str) -> None:
        if status == "done" or stage == "agents":
            print(f"[{time.time() - t0:6.1f}s] {stage:<10} {detail}", file=sys.stderr)

    report = run_audit(args.source, settings, progress, memory=CaseMemory([]) if args.no_memory else None)
    if args.out:
        with open(args.out, "w") as fh:
            json.dump(report, fh, indent=2)
    sc = report["scores"]
    result = f"{sc['overall']} / 100  (grade {sc['grade']})" if sc["overall"] is not None else f"not scored: {sc['score_reason']}"
    print(f"\n{report['repository']['name']}: {result}  -  {report['classification']['label']}")
    for c in sc["categories"]:
        val = f"{c['score']:5.1f}" if c["score"] is not None else "  N/A"
        print(f"  {c['name']:<34} {val}   weight {c['weight']:>4}% -> {c['effective_weight']:>5}%")
    st = report["finding_stats"]
    print(f"\nFindings: {st['total']}  status {st['by_status']}  severity {st['by_severity']}")
    mem = report.get("memory") or {}
    if mem.get("downgraded"):
        print(f"Memory: {len(mem['downgraded'])} findings matched past false alarms and are shown at info severity")
    for fx in report["top_fixes"][:8]:
        print(f"  - [{fx['severity']}/{fx['status']}] {fx['title']}  {fx['location'] or ''}")
    if args.fail_under is not None and sc["overall"] is None:
        print(f"\nFAILED: the repository could not be scored, so it cannot meet the required {args.fail_under:g}", file=sys.stderr)
        return 2
    if args.fail_under is not None and sc["overall"] < args.fail_under:
        print(f"\nFAILED: overall score {sc['overall']} is below the required {args.fail_under:g}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
