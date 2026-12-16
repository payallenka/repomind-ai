"""Scoring: parameter -> category -> weighted overall score.

* Deterministic agents fold their own findings into their parameter scores, so
  those findings are not penalised a second time.
* Model (LLM) findings were not part of any measurement, so they deduct from
  their parameter, weighted by status: verified 100%, potential 50%,
  unverified 25%, refuted 0%.
* Parameters that could not be assessed are excluded (not counted as zero);
  categories that do not apply, or have no assessed parameter, are N/A and their
  weight is redistributed proportionally. Coverage is reported alongside.
* Most checks score the absence of problems, and finding no problems in a handful
  of lines proves nothing. Below MIN_SCORED_LOC lines of first-party code nothing
  is scored, so a hello-world cannot look well engineered; findings still apply.
"""

from __future__ import annotations

from typing import Any

from .models import AgentResult, Finding, Severity, Status
from .rubric import Rubric

PENALTY = {Severity.critical: 30, Severity.high: 18, Severity.medium: 8, Severity.low: 3, Severity.info: 0}
STATUS_WEIGHT = {Status.verified: 1.0, Status.potential: 0.5, Status.unverified: 0.25, Status.refuted: 0.0}
MAX_PENALTY = 45
MIN_SCORED_LOC = 50   # first-party, non-test lines of code


def grade(score: float) -> str:
    return "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"


def score(rubric: Rubric, traits: set[str], results: dict[str, AgentResult], findings: list[Finding],
          source_loc: int) -> dict[str, Any]:
    by_cat = {r.category: r for r in results.values()}
    llm_pen: dict[tuple[str, str], float] = {}
    for f in findings:
        if f.source.startswith("llm"):
            key = (f.category, f.parameter)
            llm_pen[key] = llm_pen.get(key, 0) + PENALTY[f.severity] * STATUS_WEIGHT[f.status] * f.confidence

    categories = []
    for cat in rubric.categories:
        entry: dict[str, Any] = {"key": cat.key, "name": cat.name, "weight": cat.weight, "parameters": []}
        if not cat.applies(traits):
            entry.update(applicable=False, score=None, reason="Not applicable to this repository type")
            categories.append(entry)
            continue
        res = by_cat.get(cat.key)
        scores = []
        for p in cat.active_parameters(traits):
            a = res.assessments.get(p.key) if res else None
            base = a.score if a else None
            pen = min(MAX_PENALTY, llm_pen.get((cat.key, p.key), 0.0))
            final = None if base is None else round(max(0.0, base - pen), 1)
            entry["parameters"].append({"key": p.key, "name": p.name, "method": p.method, "base": base,
                                        "penalty": round(pen, 1), "score": final, "source": a.source if a else None,
                                        "rationale": a.rationale if a else "Not assessed."})
            if final is not None:
                scores.append(final)
        active = len(cat.active_parameters(traits))
        entry["coverage"] = round(len(scores) / active, 2) if active else 0
        if scores:
            entry.update(applicable=True, score=round(sum(scores) / len(scores), 1))
        else:
            entry.update(applicable=False, score=None, reason="No parameter could be assessed")
        entry["findings"] = sum(1 for f in findings if f.category == cat.key and f.status != Status.refuted)
        categories.append(entry)

    if source_loc < MIN_SCORED_LOC:
        status = "no_source" if source_loc == 0 else "too_small"
        reason = ("No first-party source code was found." if status == "no_source" else
                  f"Only {source_loc} line{'s' * (source_loc != 1)} of first-party code; at least {MIN_SCORED_LOC} are needed for a meaningful score.")
        for c in categories:
            if c["score"] is not None:
                c.update(applicable=False, score=None, reason="Not scored: " + reason)
    else:
        status, reason = "scored", None

    scored = [c for c in categories if c["score"] is not None]
    total_w = sum(c["weight"] for c in scored)
    overall = 0.0
    for c in categories:
        c["effective_weight"] = round(100 * c["weight"] / total_w, 2) if c["score"] is not None and total_w else 0.0
        if c["score"] is not None:
            overall += c["score"] * c["effective_weight"] / 100
    params_total = sum(len(c["parameters"]) for c in categories if c.get("parameters"))
    params_scored = sum(1 for c in categories for p in c.get("parameters", []) if p["score"] is not None)
    parameter_coverage = params_scored / params_total if params_total else 0
    return {
        "overall": round(overall, 1) if scored else None,
        "grade": grade(overall) if scored else "N/A",
        "weight_covered": round(total_w, 1),
        "parameter_coverage": round(parameter_coverage, 2),
        "assessment_scope": "broad" if parameter_coverage >= 0.75 else "partial" if parameter_coverage >= 0.4 else "limited",
        "score_status": status,
        "score_reason": reason,
        "categories": categories,
    }


def top_fixes(findings: list[Finding], rubric: Rubric, limit: int = 10) -> list[dict[str, Any]]:
    weights = {c.key: c.weight for c in rubric.categories}
    ranked = sorted(
        (f for f in findings if f.status != Status.refuted and f.severity != Severity.info and f.recommendation),
        key=lambda f: -(PENALTY[f.severity] * (weights.get(f.category, 5) / 10) * max(0.25, STATUS_WEIGHT[f.status]) * f.confidence))
    return [{"id": f.id, "title": f.title, "category": f.category, "severity": f.severity.value, "status": f.status.value,
             "recommendation": f.recommendation,
             "location": f"{f.evidence[0].file}:{f.evidence[0].line_start}" if f.evidence and f.evidence[0].line_start else None}
            for f in ranked[:limit]]


def strengths(scores: dict[str, Any], limit: int = 8) -> list[dict[str, Any]]:
    out = []
    for c in scores["categories"]:
        if c["score"] is None:
            continue
        for p in c.get("parameters", []):
            if p["score"] is not None and p["score"] >= 85:
                out.append({"category": c["name"], "parameter": p["name"], "score": p["score"], "rationale": p["rationale"], "w": c["weight"]})
    out.sort(key=lambda x: (-x["w"], -x["score"]))
    for x in out:
        x.pop("w")
    return out[:limit]
