"""Supervisor: plans the audit and runs the pipeline.

ingest -> code intelligence -> classify -> knowledge index -> plan ->
agents (parallel waves, respecting dependencies) -> evidence verification ->
critic -> reproduction -> scoring -> report
"""

from __future__ import annotations

import shutil
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__, critic, sandbox, scoring, verification
from . import memory as case_memory
from .agents import ALL_AGENTS, Agent, AuditContext
from .classifier import PRIMARY_LABELS, classify
from .config import Settings
from .ingestion import clone
from .intelligence import build_index
from .knowledge import KnowledgeIndex
from .memory import CaseMemory, load_seed
from .models import SEVERITY_ORDER, AgentResult, Status
from .redact import redact
from .rubric import Rubric, load_rubric

STAGES = ["ingest", "index", "classify", "knowledge", "plan", "agents", "verify", "critic", "reproduce", "score", "report"]
ProgressFn = Callable[[str, str, str], None]


def plan(rubric: Rubric, traits: set[str]) -> tuple[list[Agent], list[dict[str, str]]]:
    """Choose agents for the categories that apply; explain the ones skipped."""
    chosen, skipped = [], []
    for cls in ALL_AGENTS:
        agent = cls()
        cat = rubric.category(agent.category)
        if cat.applies(traits):
            chosen.append(agent)
        else:
            skipped.append({"agent": agent.name, "category": cat.name,
                            "reason": f"requires one of: {', '.join(cat.applies_when)}"})
    return chosen, skipped


def _waves(agents: list[Agent]) -> list[list[Agent]]:
    names = {a.name for a in agents}
    done: set[str] = set()
    remaining = list(agents)
    waves = []
    while remaining:
        ready = [a for a in remaining if all(d in done or d not in names for d in a.depends_on)]
        if not ready:  # dependency cycle: run the rest together rather than deadlock
            ready = remaining
        waves.append(ready)
        done |= {a.name for a in ready}
        remaining = [a for a in remaining if a not in ready]
    return waves


def _run_agent(agent: Agent, ctx: AuditContext) -> AgentResult:
    t0 = time.time()
    try:
        res = agent.run(ctx)
    except Exception as exc:
        res = AgentResult(agent=agent.name, category=agent.category,
                          errors=[f"agent crashed: {type(exc).__name__}: {exc}", traceback.format_exc(limit=3)])
    res.duration_s = round(time.time() - t0, 2)
    return res


def run_audit(source: str, settings: Settings, progress: ProgressFn | None = None, workdir: Path | None = None,
              memory: CaseMemory | None = None, memory_exclude_repo: str | None = None) -> dict[str, Any]:
    """Audit a repository. `memory` holds past verdicts (default: the shared seed cases);
    `memory_exclude_repo` leaves one repository's cases out, for honest evaluation."""
    progress = progress or (lambda *_: None)
    timings: dict[str, float] = {}
    started = time.time()
    rubric = load_rubric(settings.rubric_path)
    work = workdir or settings.workspace_dir / uuid.uuid4().hex
    llm, llm_error = None, None
    if settings.llm_enabled:
        from .llm import LLMClient
        try:
            llm = LLMClient(settings)
        except Exception as e:  # missing key or SDK: fall back to the deterministic audit, and say so
            llm_error = redact(str(e))
    if llm is not None and settings.time_budget_s:
        # Leave time after the last model call for verification, scoring, the report and saving it.
        llm.deadline = started + settings.time_budget_s - 45

    def stage(name: str, detail: str = "") -> Callable[[], None]:
        t = time.time()
        progress(name, "running", detail)

        def finish(msg: str = "") -> None:
            timings[name] = round(time.time() - t, 2)
            progress(name, "done", msg)
        return finish

    try:
        done = stage("ingest", source)
        repo = clone(source, work, settings)
        done(f"{repo.name} @ {repo.commit[:8] or 'working tree'}")

        done = stage("index")
        idx = build_index(repo.path, settings)
        done(f"{len(idx.files)} source files, {idx.total_loc} LOC, {len(idx.functions)} functions")

        done = stage("classify")
        cls = classify(repo, idx)
        done(f"{PRIMARY_LABELS[cls.primary]}; traits: {', '.join(sorted(cls.traits)) or 'none'}")

        done = stage("knowledge")
        kn = KnowledgeIndex(idx)
        done(f"{len(kn.chunks)} chunks indexed")

        done = stage("plan")
        ctx = AuditContext(repo=repo, idx=idx, classification=cls, knowledge=kn, rubric=rubric, settings=settings, llm=llm)
        agents, skipped = plan(rubric, cls.traits)
        waves = _waves(agents)
        # Warm shared analyses once, before agents read them concurrently. The secret scan reads the whole
        # history and can take a while on large repositories, so say what is happening.
        progress("plan", "running", "Scanning the code and its history for secrets")
        _ = ctx.parents, ctx.routes, ctx.llm_calls, ctx.llm_functions
        if llm is not None:
            llm.masker = ctx.masker
        done(" -> ".join("[" + ", ".join(a.name for a in w) + "]" for w in waves))

        done = stage("agents")
        results: dict[str, AgentResult] = {}
        for wave in waves:
            with ThreadPoolExecutor(max_workers=min(8, len(wave))) as pool:
                futures = {pool.submit(_run_agent, a, ctx): a for a in wave}
                for fut in as_completed(futures):
                    res = fut.result()
                    results[res.agent] = res
                    progress("agents", "running", f"{res.agent} finished: {len(res.findings)} findings")
            for res in (results[a.name] for a in wave):
                for k, v in res.facts.items():
                    ctx.facts.setdefault(k, v)
        findings = [f for r in results.values() for f in r.findings]
        done(f"{len(results)} agents, {len(findings)} raw findings")

        done = stage("verify")
        findings = verification.verify(findings, ctx)
        refuted = sum(f.status == Status.refuted for f in findings)
        done(f"{refuted} findings refuted by evidence checks")

        done = stage("critic")
        findings, critic_log = critic.critique(findings, ctx)
        memory = memory if memory is not None else CaseMemory(load_seed())

        def read_code(file: str, line: int, context: int) -> str:
            return ctx.masker.mask(idx.snippet(file, line, context))
        recall = case_memory.apply(findings, memory, read_code, llm, repo.name, exclude_repo=memory_exclude_repo)
        critic_log += recall["errors"]
        done(f"{len(findings)} findings after consolidation; {len(recall['downgraded'])} matched past false alarms")

        done = stage("reproduce")
        repro_log = verification.reproduce(findings, ctx)
        done("; ".join(repro_log)[:200])

        done = stage("score")
        scores = scoring.score(rubric, cls.traits, results, findings, sum(f.loc for f in idx.source_files()))
        done(f"overall {scores['overall']} ({scores['grade']})")

        done = stage("report")
        report = _report(repo, idx, cls, agents, skipped, results, findings, scores, rubric, ctx, settings,
                         critic_log, repro_log, timings, started, llm, llm_error)
        report["memory"] = {k: v for k, v in recall.items() if k != "errors"} | {"ai": llm is not None}
        done()
        return ctx.masker.mask_tree(report)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _report(repo, idx, cls, agents, skipped, results, findings, scores, rubric, ctx, settings,
            critic_log, repro_log, timings, started, llm, llm_error=None) -> dict[str, Any]:
    findings = sorted(findings, key=lambda f: (f.status == Status.refuted, SEVERITY_ORDER[f.severity], -f.confidence))
    sandbox_ok, sandbox_why = sandbox.available(settings)
    limitations = [
        "Scalability findings are potential risks identified from code. RepoMind did not run load tests against a deployed instance.",
        "Dependency vulnerabilities are not matched against a CVE database in offline mode; only dependency hygiene is scored.",
        "Git practices are judged from the cloned history" + (" (shallow clone; older history not analysed)." if ctx.facts.get("shallow_clone") else "."),
        "Commit history is never used to infer whether code was written by a person or by AI.",
        "Novelty cannot be proven from a repository; README claims are recorded as unverified.",
    ]
    if scores["score_reason"]:
        limitations.append(scores["score_reason"] + " No scores were assigned; the findings still apply.")
    if llm_error:
        limitations.append(f"LLM layer could not start ({llm_error}); the audit ran on static analysis only.")
    elif llm is None:
        limitations.append("LLM layer disabled: judgement-only parameters (SOLID, design trade-offs, differentiation) are not scored. Set REPOMIND_LLM=1.")
    if not sandbox_ok:
        limitations.append(f"Repository code was not executed ({sandbox_why}).")
    if idx.truncated:
        limitations.append(f"Repository exceeded {settings.max_files} files; analysis was truncated.")
    if idx.py_parse_errors:
        limitations.append(f"{len(idx.py_parse_errors)} Python files could not be parsed and were skipped by AST checks.")
    for r in results.values():
        for e in r.errors:
            if not e.startswith("Traceback"):
                limitations.append(f"{r.agent}: {e.splitlines()[0][:200]}")

    statuses = [r.llm_status for r in results.values()]
    coverage = {"reviewed": statuses.count("reviewed"), "failed": statuses.count("failed"), "skipped": statuses.count("skipped")}
    if coverage["failed"]:
        limitations.append(f"LLM review is incomplete: {coverage['failed']} of {coverage['reviewed'] + coverage['failed']} reviews failed, "
                           "so those categories rest on static analysis alone.")

    agent_view = []
    for a in agents:
        r = results.get(a.name)
        agent_view.append({"agent": a.name, "category": a.category, "duration_s": r.duration_s if r else None,
                           "findings": len(r.findings) if r else 0, "errors": [e.splitlines()[0] for e in (r.errors if r else [])],
                           "llm": r.llm_status if r else "off"})
    facts = {k: v for k, v in ctx.facts.items() if k not in {"diagram"} and _jsonable(v)}
    return {
        "version": __version__,
        "repository": {"url": repo.url, "name": repo.name, "commit": repo.commit, "branch": repo.branch,
                       "files": len(idx.files), "loc": idx.total_loc, "languages": cls.languages,
                       "functions": len(idx.functions), "classes": len(idx.classes), "manifests": repo.manifests,
                       "readme": repo.readme_path},
        "classification": {**cls.to_dict(), "label": PRIMARY_LABELS[cls.primary]},
        "plan": {"agents": [a.name for a in agents], "skipped": skipped},
        "scores": scores,
        "strengths": scoring.strengths(scores),
        "top_fixes": scoring.top_fixes(findings, rubric),
        "findings": [f.model_dump(mode="json") for f in findings],
        "finding_stats": {
            "total": len(findings),
            "by_status": {s.value: sum(f.status == s for f in findings) for s in Status},
            "by_severity": {s: sum(f.severity.value == s and f.status != Status.refuted for f in findings)
                            for s in ("critical", "high", "medium", "low", "info")},
        },
        "architecture": {"diagram": ctx.facts.get("diagram", ""), "components": ctx.facts.get("components", {}),
                         "layers": ctx.facts.get("layers", []), "package_edges": ctx.facts.get("package_edges", {}),
                         "single_points_of_failure": ctx.facts.get("single_points_of_failure", [])},
        "facts": facts,
        "agents": agent_view,
        "verification": {"critic": critic_log[:50], "reproduction": repro_log},
        "limitations": limitations,
        "llm": {"enabled": llm is not None, "provider": settings.llm_provider if llm else None,
                "model": settings.llm_model if llm else None, "usage": llm.usage if llm else None, "coverage": coverage if llm else None},
        "timings": timings,
        "duration_s": round(time.time() - started, 1),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


def _jsonable(v: Any) -> bool:
    import json
    try:
        json.dumps(v)
        return True
    except (TypeError, ValueError):
        return False
