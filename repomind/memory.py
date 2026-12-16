"""Finding memory: past verdicts on findings, recalled when a similar finding appears.

People mark a finding as a real issue or a false alarm, with a reason. Each verdict is kept
as a *case*: the finding, the code it pointed at, the verdict and the reason. On the next
audit, every finding is compared with past cases:

* exact repeat - the same check fired on the same code (line numbers aside). The past
  verdict applies directly, without a model.
* similar case - the model is shown the new finding, its code and the closest past cases
  (real issues as well as false alarms, so it does not learn that everything is noise) and
  judges whether the same reasoning applies. It must quote the new code that shows it; a
  quote that is not in the code voids the judgement.

Memory never deletes a finding. A finding judged to be a false alarm keeps its evidence
and is shown at info severity, which carries no score penalty, with the reason and the
cases it was matched to. A wrong memory therefore quietens a real issue but cannot hide it.

Shared cases ship with RepoMind (memory_seed.json, reviewed labels from the real-repository
check). A workspace's own verdicts apply only to that workspace's audits.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

from .knowledge import tokenize
from .models import Finding, Severity, Status

if TYPE_CHECKING:
    from .llm import LLMClient

SEED_PATH = Path(__file__).with_name("memory_seed.json")
RECALL_K = 4             # past cases shown to the model per finding
BATCH = 6                # findings judged per model call


@dataclass
class Case:
    agent: str
    parameter: str
    title: str
    file: str
    anchor: str                  # the cited line, as shown in reports (secrets masked)
    code: str                    # the cited code with a little context, for the model
    verdict: str                 # "true" (real issue) | "false" (false alarm)
    reason: str
    repo: str = ""
    id: str = ""
    source: str = "seed"         # seed | user
    created_at: float = 0.0
    created_by: str = ""
    repo_url: str = ""           # where the code can be seen, pinned to the audited commit when known

    def __post_init__(self) -> None:
        if not self.id:
            self.id = hashlib.sha1(f"{self.fingerprint}|{self.repo}|{self.verdict}".encode()).hexdigest()[:12]

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.agent, self.parameter, self.title, self.anchor, self.repo)


def _norm_code(code: str) -> str:
    """Code with line-number prefixes and whitespace removed, so moved lines still match."""
    lines = [re.sub(r"^\s*\d+\s*\|\s?", "", ln) for ln in code.splitlines()]
    return re.sub(r"\s+", " ", " ".join(ln.strip() for ln in lines if ln.strip()))


def _stable_title(title: str) -> str:
    """Titles embed file names and numbers ("Very large module: a.py (900 LOC)"); keep the kind of finding."""
    return re.sub(r"[\w./-]+\.\w+|\d+", "", title).strip().lower()


def fingerprint(agent: str, parameter: str, title: str, anchor: str, repo: str) -> str:
    """Same check on the same line of code. A finding with no code line ("No CI pipeline") only
    matches within the same repository: what was true of one repository says nothing of another."""
    where = _norm_code(anchor) or f"repo:{repo}"
    return hashlib.sha1(f"{agent}|{parameter}|{_stable_title(title)}|{where}".encode()).hexdigest()


def load_seed(path: Path = SEED_PATH) -> list[Case]:
    if not path.exists():
        return []
    return [Case(**c) for c in json.loads(path.read_text())]


# ---- recall -------------------------------------------------------------------

@dataclass
class Recalled:
    case: Case
    similarity: float


@dataclass
class CaseMemory:
    cases: list[Case]
    _docs: list[Counter] = field(default_factory=list, repr=False)
    _idf: dict[str, float] = field(default_factory=dict, repr=False)
    _exact: dict[str, Case] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        self._docs = [Counter(_case_tokens(c.agent, c.parameter, c.title, c.file, c.code)) for c in self.cases]
        df: Counter = Counter()
        for d in self._docs:
            df.update(d.keys())
        n = max(1, len(self._docs))
        self._idf = {t: math.log(1 + n / c) for t, c in df.items()}
        for c in self.cases:          # user verdicts are newer than seed ones and win
            if c.source == "user" or c.fingerprint not in self._exact:
                self._exact[c.fingerprint] = c

    def __len__(self) -> int:
        return len(self.cases)

    def exact(self, f: Finding, anchor: str, repo: str) -> Case | None:
        return self._exact.get(fingerprint(f.agent, f.parameter, f.title, anchor, repo))

    def recall(self, f: Finding, code: str, k: int = RECALL_K, exclude_repo: str | None = None) -> list[Recalled]:
        """Past verdicts on the same check (agent and parameter), the same kind of finding first, then
        by cosine similarity of TF-IDF vectors over the title, file path and code. Code from different
        repositories is rarely alike, so there is no similarity cut-off: the model judges relevance."""
        q = Counter(_case_tokens(f.agent, f.parameter, f.title, f.evidence[0].file if f.evidence else "", code))
        qv = {t: w * self._idf.get(t, 0.0) for t, w in q.items()}
        qn = math.sqrt(sum(v * v for v in qv.values())) or 1.0
        scored = []
        kind = _stable_title(f.title)
        for case, doc in zip(self.cases, self._docs, strict=True):
            if (case.agent, case.parameter) != (f.agent, f.parameter) or (exclude_repo and case.repo == exclude_repo) or not case.code:
                continue
            dv = {t: w * self._idf.get(t, 0.0) for t, w in doc.items()}
            dn = math.sqrt(sum(v * v for v in dv.values())) or 1.0
            sim = sum(qv[t] * dv.get(t, 0.0) for t in qv) / (qn * dn)
            scored.append((_stable_title(case.title) == kind, Recalled(case, round(sim, 3))))
        return [r for _, r in sorted(scored, key=lambda x: (not x[0], -x[1].similarity))][:k]


def _case_tokens(agent: str, parameter: str, title: str, file: str, code: str) -> list[str]:
    check = [f"check:{agent}:{parameter}", f"title:{_stable_title(title)}"]
    path = [f"path:{p}" for p in re.split(r"[/._-]+", file.lower()) if p]
    return check * 3 + tokenize(_stable_title(title)) + path + tokenize(_norm_code(code))


# ---- applying memory to an audit ---------------------------------------------------

CodeReader = Callable[[str, int, int], str]     # (file, line, context lines) -> code, secrets masked


def apply(findings: list[Finding], memory: CaseMemory, read_code: CodeReader, llm: LLMClient | None,
          repo: str, exclude_repo: str | None = None) -> dict[str, Any]:
    """Downgrade findings that past verdicts show to be false alarms. Returns a summary for the report."""
    summary: dict[str, Any] = {"cases": len(memory), "exact": [], "judged": 0, "downgraded": [], "kept": [], "errors": []}
    if not len(memory):
        return summary
    pending: list[tuple[Finding, str, list[Recalled]]] = []
    for f in findings:
        if f.status == Status.refuted or f.severity == Severity.info:
            continue
        ev = f.evidence[0] if f.evidence else None
        anchor = read_code(ev.file, ev.line_start, 0) if ev and ev.line_start else ""
        hit = memory.exact(f, anchor, repo)
        if hit and (not exclude_repo or hit.repo != exclude_repo):
            summary["exact"].append(f.id)
            if hit.verdict == "false":
                _downgrade(f, f"same finding on the same code was marked a false alarm before: {hit.reason}", [hit.id])
                summary["downgraded"].append(f.id)
            else:
                f.critic_notes.append(f"memory: confirmed as a real issue before ({hit.reason})")
            continue
        if not anchor:
            continue        # without code to compare, similar cases from other repositories prove nothing
        code = read_code(ev.file, ev.line_start, 12)
        recalled = memory.recall(f, code, exclude_repo=exclude_repo)
        if llm is not None and any(r.case.verdict == "false" for r in recalled):
            pending.append((f, code, recalled))

    for i in range(0, len(pending), BATCH):
        batch = pending[i:i + BATCH]
        try:
            verdicts = llm.judge_with_precedent([(f, code, [(r.case, r.similarity) for r in rec]) for f, code, rec in batch])
        except Exception as exc:  # the audit stands without memory; say so
            summary["errors"].append(f"memory judgement failed: {type(exc).__name__}")
            continue
        summary["judged"] += len(batch)
        for f, code, rec in batch:
            v = verdicts.get(f.id)
            if not v:
                continue
            ids = [c for c in v["case_ids"] if c in {r.case.id for r in rec}]
            quote = _norm_code(v["quote"])
            if v["verdict"] == "false_alarm" and ids and quote and quote in _norm_code(code):
                _downgrade(f, v["reason"], ids)
                summary["downgraded"].append(f.id)
            elif v["verdict"] == "real":
                summary["kept"].append(f.id)
    return summary


def _downgrade(f: Finding, reason: str, case_ids: list[str]) -> None:
    f.critic_notes.append(f"memory: likely false alarm, shown at info severity: {reason} (past cases {', '.join(case_ids)})")
    f.memory = {"verdict": "false_alarm", "reason": reason, "case_ids": case_ids, "original_severity": f.severity.value}
    f.severity = Severity.info
    f.confidence = min(f.confidence, 0.3)
    if f.status == Status.verified:
        f.status = Status.potential


def repo_link(url: str, commit: str = "") -> str:
    """A browsable link to the repository, pinned to the commit; empty for local paths."""
    if not url.startswith(("https://", "http://")):
        return ""
    url = url.removesuffix(".git").rstrip("/")
    return f"{url}/tree/{commit}" if commit else url


def case_from_finding(finding: dict[str, Any], verdict: str, reason: str, repo: str, user: str = "", now: float = 0.0,
                      source: str = "user", repo_url: str = "") -> Case:
    """A case from a finding as it appears in a report (evidence snippets already masked)."""
    ev = (finding.get("evidence") or [{}])[0]
    snippet = ev.get("snippet") or ""
    return Case(agent=finding["agent"], parameter=finding["parameter"], title=finding["title"], file=ev.get("file") or "",
                anchor=snippet.splitlines()[0] if snippet else "", code=snippet, verdict=verdict, reason=reason.strip(),
                repo=repo, source=source, created_at=now, created_by=user, repo_url=repo_url)


def to_json(cases: list[Case]) -> str:
    return json.dumps([asdict(c) for c in cases], indent=1)
