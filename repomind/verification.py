"""Evidence verification engine.

Every finding is checked against the repository before it can influence a
score:

* Each evidence item must point to a file that exists, at lines that exist.
* When a finding quotes code, the quote must actually appear in that file. A
  quote found a few lines away is re-anchored; a quote that is nowhere in the
  file refutes the finding (a hallucinated citation).
* Findings from deterministic tools and AST checks with valid evidence are
  `verified`; model judgements with valid evidence stay `potential`.
* Optionally, suspected bugs are reproduced: the model writes a test that
  passes only if the defect is real, and it is run in the sandbox. A passing
  reproduction upgrades the finding to `verified` (runtime evidence).
"""

from __future__ import annotations

import re

from . import sandbox
from .agents.base import AuditContext
from .models import Finding, Kind, Severity, Status


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _quote_lines(quote: str) -> list[str]:
    out = []
    for line in quote.splitlines():
        line = re.sub(r"^\s*\d+\s*\|\s?", "", line)     # model copied the line-number prefix
        if _norm(line) and len(_norm(line)) > 2:
            out.append(_norm(line))
    return out


def check_evidence(f: Finding, ctx: AuditContext) -> tuple[bool, list[str]]:
    """Returns (all evidence valid, notes). May re-anchor line numbers in place."""
    notes: list[str] = []
    ok = True
    for ev in f.evidence:
        text = ctx.idx.files[ev.file].text if ev.file in ctx.idx.files else ctx.idx.configs.get(ev.file)
        if text is None:
            # The model may have shortened the path; accept a unique suffix match.
            matches = [p for p in list(ctx.idx.files) + list(ctx.idx.configs) if p.endswith("/" + ev.file) or p == ev.file]
            if len(matches) == 1:
                notes.append(f"path {ev.file} resolved to {matches[0]}")
                ev.file = matches[0]
                text = ctx.idx.files[ev.file].text if ev.file in ctx.idx.files else ctx.idx.configs[ev.file]
            else:
                notes.append(f"cited file {ev.file} does not exist")
                ok = False
                continue
        # The model saw masked code, so its quotes are compared with masked code.
        lines = ctx.masker.mask(text).splitlines()
        if ev.line_start is not None and not (1 <= ev.line_start <= max(1, len(lines))):
            notes.append(f"line {ev.line_start} is outside {ev.file} ({len(lines)} lines)")
            ok = False
            continue
        if not ev.snippet or not ev.line_start:
            continue
        wanted = _quote_lines(ctx.masker.mask(ev.snippet))
        if not wanted:
            continue
        first = wanted[0]
        normed = [_norm(ln) for ln in lines]
        window = range(max(0, ev.line_start - 4), min(len(lines), (ev.line_end or ev.line_start) + 3))
        if any(first in normed[i] for i in window):
            continue
        anywhere = [i for i, ln in enumerate(normed) if first and first in ln]
        if anywhere:
            best = min(anywhere, key=lambda i: abs(i + 1 - ev.line_start))
            notes.append(f"quote found at line {best + 1}, not {ev.line_start}; re-anchored")
            span = (ev.line_end or ev.line_start) - ev.line_start
            ev.line_start, ev.line_end = best + 1, best + 1 + span
        else:
            notes.append(f"quoted code not found in {ev.file}")
            ok = False
    return ok, notes


def verify(findings: list[Finding], ctx: AuditContext) -> list[Finding]:
    for f in findings:
        if f.status in (Status.verified, Status.refuted) and f.kind == Kind.runtime:
            continue
        if f.status == Status.unverified and f.source == "static":
            continue  # e.g. README claims the agent already marked unverified
        if not f.evidence:
            # Deterministic absence checks are evidence in themselves (the whole repository was scanned).
            if f.source != "llm" and f.confidence >= 0.8:
                f.status = Status.verified
                f.critic_notes.append("absence confirmed by a full repository scan")
            elif f.source != "llm":
                f.status = Status.potential
            else:
                f.status = Status.unverified
            continue
        ok, notes = check_evidence(f, ctx)
        f.critic_notes += notes
        if not ok:
            f.status = Status.refuted
            f.critic_notes.append("evidence failed verification; excluded from scoring")
        elif f.source == "llm":
            f.status = Status.potential
        elif f.confidence >= 0.8:
            f.status = Status.verified
        else:
            f.status = Status.potential
    return findings


def reproduce(findings: list[Finding], ctx: AuditContext, limit: int = 3) -> list[str]:
    """Try to turn serious, unproven Python findings into runtime evidence."""
    log: list[str] = []
    ok, why = sandbox.available(ctx.settings)
    if not ok or ctx.llm is None:
        return [f"reproduction skipped: {why if not ok else 'LLM layer disabled'}"]
    candidates = [f for f in findings if f.status == Status.potential and f.severity in (Severity.critical, Severity.high)
                  and f.evidence and f.evidence[0].file.endswith(".py") and f.category not in {"git_practices", "documentation"}]
    for f in candidates[:limit]:
        try:
            test = ctx.llm.reproduction_test(f, ctx)
        except Exception as exc:
            log.append(f"{f.id}: test generation failed ({type(exc).__name__})")
            continue
        if not test:
            log.append(f"{f.id}: not reproducible with a unit test")
            continue
        out = sandbox.run_in_sandbox(ctx.repo.path, "python -m pytest -q -p no:cacheprovider test_repomind_repro.py 2>&1 | tail -n 30",
                                     ctx.settings, extra_files={"test_repomind_repro.py": test}, install_network=True)
        passed = out.ran and re.search(r"\b1 passed\b", out.output) and not re.search(r"failed|error", out.output)
        if passed:
            f.status = Status.verified
            f.kind = Kind.runtime
            f.source = f.source + "+sandbox"
            f.critic_notes.append("reproduced: generated test demonstrating the defect passed in the sandbox")
            f.evidence[0].note = (f.evidence[0].note or "") + " reproduced at runtime"
        else:
            f.critic_notes.append("reproduction attempt did not demonstrate the defect")
        log.append(f"{f.id}: {'reproduced' if passed else 'not reproduced'}")
    return log
