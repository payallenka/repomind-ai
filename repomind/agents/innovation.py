"""Innovation and complexity agent.

A repository cannot prove global novelty. This agent scores what the code
*demonstrates* (problem complexity, custom algorithms, depth of AI
integration, measured results) and lists novelty claims from the README as
unverified claims rather than rewarding them.
"""

from __future__ import annotations

import re

from ..models import AgentResult, Kind, Severity, Status
from .base import Agent, AuditContext, scale

CLAIMS = re.compile(r"(?i)\b(first[- ]ever|world'?s first|novel|state[- ]of[- ]the[- ]art|sota|revolutionary|groundbreaking|"
                    r"unprecedented|cutting[- ]edge|beats? (gpt|all)|outperforms?|\d{2,3}(\.\d+)?\s?% (better|faster|more accurate|improvement))")
RESULTS = re.compile(r"(?i)(\|\s*(model|method|baseline)\b.*\|)|(accuracy|f1|recall@\d+|mrr|bleu|rouge|latency|p95|p99|throughput)\s*[:=|]\s*\d")


class InnovationAgent(Agent):
    name = "innovation"
    category = "innovation"
    depends_on = ("genai", "architecture")
    llm_focus = ("Assess what the code demonstrates beyond a baseline tutorial implementation: custom algorithms, "
                 "non-trivial engineering trade-offs, and meaningful AI integration. Distinguish demonstrated "
                 "differentiation (visible in code or measured results) from unverified claims in documentation.")
    llm_queries = ["algorithm score rank optimize custom", "pipeline orchestrate evaluate benchmark"]
    llm_parameters = ["differentiation"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx = ctx.idx
        loc = idx.total_loc
        components = ctx.facts.get("components", {})
        n_traits = len(ctx.traits - {"containerized"})
        res.assess("problem_complexity", min(100, 0.5 * scale(loc, 20000, 300) + 5 * min(5, len(components)) + 6 * n_traits),
                   f"{loc} lines of first-party code across {len(idx.language_loc)} languages; {len(components)} infrastructure "
                   f"components; traits: {', '.join(sorted(ctx.traits)) or 'none'}.")

        # Custom algorithms: non-trivial functions that are not thin glue around library calls.
        algo = [f for f in idx.functions if not idx.files[f.file].non_production and f.complexity >= 8 and f.length >= 20
                and not re.search(r"(route|get|post|handler|view|main|cli|setup|config)", f.name)]
        res.facts["algorithmic_functions"] = [f"{f.file}:{f.lineno} {f.qualname} (complexity {f.complexity})" for f in algo[:10]]
        res.assess("custom_algorithms", min(100, 30 + 7 * len(algo)),
                   f"{len(algo)} substantial non-glue functions (complexity >= 8, >= 20 lines).")

        if ctx.traits & {"genai", "rag", "multi_agent", "core_ml"}:
            depth = sum(1 for t in ("rag", "multi_agent", "core_ml") if t in ctx.traits)
            calls = len(ctx.llm_calls)
            only_wrapper = calls <= 2 and depth == 0
            res.assess("ai_integration", 40 + 15 * depth + min(20, 3 * calls) - (20 if only_wrapper else 0),
                       f"{calls} model call sites; AI sub-systems: {', '.join(t for t in ('rag', 'multi_agent', 'core_ml') if t in ctx.traits) or 'direct LLM calls only'}.")
            if only_wrapper:
                res.find("ai_integration", "AI usage is a thin wrapper around a model API", Severity.info,
                         "The project sends prompts to a hosted model without retrieval, tools, evaluation or orchestration.",
                         "Differentiate with domain data (retrieval), tools, evaluation and measured improvements over a baseline.",
                         kind=Kind.absence, confidence=0.6)
        else:
            res.assess("ai_integration", None, "No AI components.")

        readme = ctx.repo.readme
        results = RESULTS.findall(readme)
        evals = idx.has(r"benchmark|evaluate|eval_|baseline|ablation", include_configs=False)
        res.assess("measured_results", 25 + (40 if results else 0) + (25 if evals else 0),
                   f"{len(results)} result/metric statements in README; evaluation code {'present' if evals else 'absent'}.")

        claims = [(i, m.group(0)) for i, line in enumerate(readme.splitlines(), 1) for m in [CLAIMS.search(line)] if m]
        res.facts["novelty_claims"] = [f"line {i}: {c}" for i, c in claims[:10]]
        for i, c in claims[:3]:
            f = res.find("differentiation", f"Unverified claim in README: \"{c}\"", Severity.info,
                         "The README makes a novelty or performance claim. The repository does not contain evidence that proves "
                         "it (a repository alone cannot establish global novelty)." + ("" if results else " No measured results accompany it."),
                         "Back claims with a reproducible benchmark against a named baseline, or soften the wording.",
                         [ctx.ev(ctx.repo.readme_path, i)] if ctx.repo.readme_path in idx.configs else [], confidence=0.9)
            f.status = Status.unverified
        res.assess("differentiation", None if ctx.llm is None else 50,
                   "Demonstrated differentiation needs reasoning over the code (enable the LLM layer). "
                   f"{len(claims)} novelty claims recorded as unverified.")
