"""Core data structures shared by every stage of the audit pipeline."""

from __future__ import annotations

import hashlib
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_ORDER = {s: i for i, s in enumerate(Severity)}


class Status(str, Enum):
    """How much the platform trusts a finding after verification.

    verified   - confirmed by a deterministic tool, AST check or reproduced test.
    potential  - the cited code exists, but the claim itself is a judgement
                 (LLM reasoning or a heuristic) and was not proven.
    unverified - no evidence could be attached (for example a missing feature).
    refuted    - the cited evidence does not exist or contradicts the claim;
                 the finding is kept for transparency but never scored.
    """

    verified = "verified"
    potential = "potential"
    unverified = "unverified"
    refuted = "refuted"


class Kind(str, Enum):
    """Whether a finding was observed in code or demonstrated at runtime."""

    static = "static"          # read from code or configuration
    absence = "absence"        # something expected was not found
    runtime = "runtime"        # demonstrated by executing code (tests, load)


class Evidence(BaseModel):
    file: str
    line_start: int | None = None
    line_end: int | None = None
    snippet: str | None = None
    note: str | None = None


class Finding(BaseModel):
    id: str = ""
    category: str
    parameter: str
    title: str
    severity: Severity
    description: str
    recommendation: str = ""
    evidence: list[Evidence] = Field(default_factory=list)
    source: str = "static"            # static | llm | tool:<name> | sandbox
    agent: str = ""
    kind: Kind = Kind.static
    status: Status = Status.potential
    confidence: float = 0.7
    corroborated_by: list[str] = Field(default_factory=list)
    critic_notes: list[str] = Field(default_factory=list)
    memory: dict[str, Any] | None = None   # set when past verdicts changed this finding (see memory.py)

    def ensure_id(self) -> "Finding":
        if not self.id:
            loc = self.evidence[0] if self.evidence else None
            key = f"{self.category}|{self.parameter}|{self.title}|{loc.file if loc else ''}|{loc.line_start if loc else ''}"
            self.id = hashlib.sha1(key.encode()).hexdigest()[:12]
        return self


class ParameterAssessment(BaseModel):
    """An agent's base score for one rubric parameter, before finding penalties.

    score is 0-100, or None when the parameter could not be assessed (it is then
    excluded from the category average rather than counted as zero).
    """

    score: float | None
    rationale: str
    source: str = "static"


class AgentResult(BaseModel):
    agent: str
    category: str
    assessments: dict[str, ParameterAssessment] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    facts: dict[str, Any] = Field(default_factory=dict)   # shared with other agents / report
    errors: list[str] = Field(default_factory=list)
    duration_s: float = 0.0
    llm_status: str = "off"        # off | reviewed | skipped (nothing to show the model) | failed

    def assess(self, key: str, score: float | None, rationale: str, source: str = "static") -> None:
        if score is not None:
            score = max(0.0, min(100.0, float(score)))
        self.assessments[key] = ParameterAssessment(score=score, rationale=rationale, source=source)

    def find(self, parameter: str, title: str, severity: Severity | str, description: str,
             recommendation: str = "", evidence: list[Evidence] | None = None,
             source: str = "static", kind: Kind = Kind.static, confidence: float = 0.8) -> Finding:
        f = Finding(category=self.category, parameter=parameter, title=title,
                    severity=Severity(severity), description=description,
                    recommendation=recommendation, evidence=evidence or [],
                    source=source, agent=self.agent, kind=kind, confidence=confidence)
        self.findings.append(f.ensure_id())
        return f
