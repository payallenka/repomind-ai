"""Code quality agent: modularity, duplication, complexity, naming, dead code,
exception handling, type safety, maintainability, separation of concerns."""

from __future__ import annotations

import ast
import re
import statistics

from ..intelligence import fan_in
from ..models import AgentResult, Severity
from .base import Agent, AuditContext, scale

SNAKE = re.compile(r"^_{0,2}[a-z][a-z0-9_]*_{0,2}$")
PASCAL = re.compile(r"^_?[A-Z][A-Za-z0-9]*$")
ENTRYPOINT_DECORATORS = re.compile(r"(route|get|post|put|patch|delete|task|command|fixture|validator|listener|"
                                   r"on_event|exception_handler|middleware|property|setter|cli|app\.|router\.|register|hook|receiver)")


PYTHON_SHARE = 0.2      # below this share of first-party code, Python-only metrics are not reported


def _judge_handler(handler: ast.ExceptHandler, fallback: bool) -> tuple[int, int, int]:
    """(swallowed, bare, broad) for one except clause."""
    body_is_pass = all(isinstance(s, (ast.Pass, ast.Continue)) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
                       for s in handler.body)
    is_broad = handler.type is None or (isinstance(handler.type, ast.Name) and handler.type.id in {"Exception", "BaseException"})
    if handler.type is None:
        return 0, 1, 0
    if is_broad and body_is_pass and not fallback:
        return 1, 0, 0
    return 0, 0, int(is_broad)


class CodeQualityAgent(Agent):
    name = "code_quality"
    category = "code_quality"
    llm_focus = ("Judge SOLID principles and naming quality: god classes, classes with mixed responsibilities, "
                 "hard-coded dependencies that block substitution, misleading names. Only report issues you can "
                 "point to in the provided code.")
    llm_queries = ["class service manager handler controller", "def __init__ self config client", "utils helpers common"]
    llm_parameters = ["solid"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx = ctx.idx
        src = idx.source_files()
        if not src:
            for p in ("modularity", "duplication", "complexity", "naming", "dead_code", "exception_handling",
                      "type_safety", "maintainability", "separation_of_concerns"):
                res.assess(p, None, "No first-party source files found.")
            return
        funcs = [f for f in idx.functions if not idx.files[f.file].non_production]
        # The AST checks below only read Python. In a repository that is mostly another language,
        # a handful of Python scripts must not stand in for the whole codebase.
        total_loc = sum(f.loc for f in src)
        py_share = sum(f.loc for f in src if f.lang == "python") / max(1, total_loc)
        python_led = py_share >= PYTHON_SHARE
        if not python_led:
            funcs = []
        not_python = (f"Python is {py_share:.0%} of the first-party code, so the Python-only check does not "
                      "represent this repository; the LLM review covers other languages.")

        # Modularity: file size distribution and god files.
        locs = [f.loc for f in src]
        big = sorted((f for f in src if f.loc > 800), key=lambda f: -f.loc)
        median_loc = statistics.median(locs)
        res.assess("modularity", min(scale(median_loc, 150, 600), scale(len(big) / len(src), 0, 0.25)),
                   f"{len(src)} source files, median {median_loc:.0f} LOC, {len(big)} files above 800 LOC.")
        for f in big[:5]:
            res.find("modularity", f"Very large module: {f.path} ({f.loc} LOC)", Severity.medium if f.loc > 1500 else Severity.low,
                     "Large modules usually mix several responsibilities and are hard to review and test.",
                     "Split the module by responsibility (for example routes, services, data access).",
                     [ctx.ev(f.path, 1, note=f"{f.loc} lines of code")], confidence=0.9)

        # Duplication.
        total = max(1, sum(locs))
        dup_ratio = idx.duplicated_lines / total
        res.assess("duplication", scale(dup_ratio, 0.03, 0.25),
                   f"{idx.duplicated_lines} of {total} lines ({dup_ratio:.1%}) sit in repeated 6-line blocks.")
        for d in idx.duplicates[:5]:
            if d.length < 4:
                continue
            res.find("duplication", f"Duplicated block between {d.a_file} and {d.b_file}", Severity.low,
                     f"A block of at least {d.length + 5} normalised lines appears in both places.",
                     "Extract the shared logic into one function or module.",
                     [ctx.ev(d.a_file, d.a_line, d.a_line + 5), ctx.ev(d.b_file, d.b_line, d.b_line + 5)],
                     confidence=0.95)

        # Complexity (Python AST; other languages via a branch-keyword proxy).
        if funcs:
            cc = [f.complexity for f in funcs]
            high = sorted((f for f in funcs if f.complexity > 15), key=lambda f: -f.complexity)
            res.assess("complexity", min(scale(statistics.mean(cc), 3, 12), scale(len(high) / len(funcs), 0.01, 0.15)),
                       f"{len(funcs)} Python functions, mean cyclomatic complexity {statistics.mean(cc):.1f}, "
                       f"{len(high)} above 15.")
            for f in high[:6]:
                res.find("complexity", f"High cyclomatic complexity in {f.qualname} ({f.complexity})",
                         Severity.medium if f.complexity > 25 else Severity.low,
                         f"{f.qualname} has {f.complexity} independent paths over {f.length} lines.",
                         "Break the function into smaller steps, replace branching with lookup tables or polymorphism.",
                         [ctx.ev(f.file, f.lineno, note=f"complexity {f.complexity}")], confidence=1.0)
        else:
            branchy = [len(re.findall(r"\b(if|for|while|case|catch|&&|\|\|)\b", f.text)) / max(1, f.loc) for f in src if f.lang != "python"] or [0.1]
            res.assess("complexity", scale(statistics.mean(branchy), 0.08, 0.3),
                       "Estimated from branch-keyword density (no Python AST available).")

        # Naming conventions (Python).
        if funcs:
            bad_fn = [f for f in funcs if not SNAKE.match(f.name) and not f.name.startswith("test")
                      and not any("override" in d for d in f.decorators) and not re.match(r"^(setUp|tearDown|visit_|do_[A-Z])", f.name)]
            bad_cls = [c for c in idx.classes if not PASCAL.match(c.name)]
            short = [f for f in funcs if len(f.name) <= 2 and f.name not in {"_", "__"}]
            n = len(funcs) + len(idx.classes)
            ratio = (len(bad_fn) + len(bad_cls) + len(short)) / max(1, n)
            res.assess("naming", scale(ratio, 0.02, 0.2),
                       f"{len(bad_fn)} functions and {len(bad_cls)} classes break PEP 8 casing; {len(short)} cryptic names.")
            for f in (bad_fn + short)[:3]:
                res.find("naming", f"Non-conventional name: {f.qualname}", Severity.info,
                         "Function names should be descriptive snake_case in Python.", "Rename to snake_case.",
                         [ctx.ev(f.file, f.lineno)], confidence=0.9)
        else:
            res.assess("naming", None, "Naming is only checked statically for Python; LLM review covers other languages."
                       if python_led else not_python)

        res.assess("solid", None, "Requires architecture reasoning (enable the LLM layer).")

        # Dead code: module-level functions never referenced anywhere by name.
        candidates = [f for f in funcs if not f.is_method and not f.name.startswith("_") and "." not in f.qualname
                      and not f.decorators and f.name not in {"main", "handler", "lambda_handler", "setup", "app", "create_app"}
                      and not idx.files[f.file].path.endswith(("__init__.py", "conftest.py", "setup.py", "manage.py"))]
        dead = [f for f in candidates if f.name not in idx.referenced_names]
        if candidates:
            # A library's public API is legitimately unreferenced internally; weigh this lightly.
            ratio = len(dead) / len(candidates)
            res.assess("dead_code", scale(ratio, 0.1, 0.6),
                       f"{len(dead)} of {len(candidates)} public module-level functions are never referenced in the repository.")
            for f in dead[:5]:
                res.find("dead_code", f"Possibly unused function {f.name}", Severity.info,
                         f"No reference to `{f.name}` was found anywhere in the repository. It may be dead code, or "
                         "public API used by external callers.", "Remove it, or document it as public API.",
                         [ctx.ev(f.file, f.lineno)], confidence=0.55)
        else:
            res.assess("dead_code", None, "No candidates (Python module-level functions) to check." if python_led else not_python)

        # Exception handling.
        bare, swallowed, broad, handlers = 0, 0, 0, 0
        for path, tree in idx.py_ast.items():
            if idx.files[path].non_production:
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Try):
                    continue
                # `try: x = parse(...)  except Exception: pass` keeps the default x already had: a fallback, not a lost error.
                fallback = all(isinstance(s, (ast.Assign, ast.AnnAssign)) and all(isinstance(t, ast.Name) for t in
                               (s.targets if isinstance(s, ast.Assign) else [s.target])) for s in node.body)
                for handler in node.handlers:
                    handlers += 1
                    swallowed_here, bare_here, broad_here = _judge_handler(handler, fallback)
                    bare += bare_here
                    swallowed += swallowed_here
                    broad += broad_here
                    if bare_here:
                        res.find("exception_handling", "Bare `except:` clause", Severity.medium,
                                 "A bare except also catches KeyboardInterrupt and SystemExit and hides real failures.",
                                 "Catch the specific exceptions you expect, and log or re-raise the rest.",
                                 [ctx.ev(path, handler.lineno)], confidence=1.0)
                    elif swallowed_here:
                        res.find("exception_handling", "Exception silently swallowed", Severity.medium,
                                 "`except Exception: pass` discards errors without logging, making failures invisible.",
                                 "Log the exception with context, or narrow the exception type.",
                                 [ctx.ev(path, handler.lineno)], confidence=1.0)
        js_catches = sum(len(re.findall(r"\bcatch\s*(\([^)]*\))?\s*\{", f.text)) for f in src if f.lang in {"javascript", "typescript"})
        js_empty = idx.text_search(r"catch\s*(\(\s*\w*\s*\))?\s*\{\s*\}", include_configs=False, limit=20)
        for f, ln, _ in js_empty[:5]:
            res.find("exception_handling", "Empty catch block", Severity.low, "Errors are caught and discarded.",
                     "Handle, log or rethrow the error.", [ctx.ev(f, ln)], confidence=1.0)
        bad = bare + swallowed + len(js_empty)
        n_handlers = handlers + js_catches
        if n_handlers:
            res.assess("exception_handling", scale(bad / n_handlers, 0, 0.3) - min(20, 20 * broad / n_handlers),
                       f"{handlers} Python handlers: {bare} bare, {swallowed} swallowed, {broad} broad; "
                       f"{len(js_empty)} of {js_catches} JS/TS catch blocks empty.")
        elif any(f.lang in {"go", "rust"} for f in src):
            res.assess("exception_handling", None, "Errors are returned as values (Go/Rust); not measured statically.")
        else:
            res.assess("exception_handling", 55, "No exception handling found at all; failures propagate unhandled.")

        # Type safety.
        parts, notes = [], []
        if funcs:
            ann = statistics.mean(f.annotation_ratio for f in funcs)
            parts.append(scale(ann, 0.85, 0.1))
            notes.append(f"{ann:.0%} of Python parameters and returns are annotated")
            checker = any(re.search(r"\[(tool\.)?mypy\]|\[tool\.pyright\]|mypy|pyright", t)
                          for p, t in idx.configs.items() if p.endswith((".toml", ".ini", ".cfg", ".yaml", ".yml", ".json")))
            parts[-1] = min(100, parts[-1] + (10 if checker else 0))
            notes.append("type checker configured" if checker else "no type checker configured")
        ts = idx.source_files("typescript")
        if ts:
            anys = sum(len(re.findall(r":\s*any\b|as any\b|<any>", f.text)) for f in ts)
            strict = any('"strict": true' in t for p, t in idx.configs.items() if p.endswith("tsconfig.json"))
            parts.append(min(100, scale(anys / max(1, sum(f.loc for f in ts)) * 1000, 1, 20) + (10 if strict else -10)))
            notes.append(f"TypeScript: {anys} `any` usages, strict mode {'on' if strict else 'off'}")
        elif idx.source_files("javascript") and not funcs:
            parts.append(35)
            notes.append("plain JavaScript without static types")
        res.assess("type_safety", statistics.mean(parts) if parts else None, "; ".join(notes) or "No typed language detected.")

        # Separation of concerns: import cycles and hub modules.
        fi = fan_in(idx)
        n_nodes = max(1, len(idx.graph))
        cyc_nodes = sum(len(c) for c in idx.cycles)
        res.assess("separation_of_concerns", scale(cyc_nodes / n_nodes, 0, 0.3),
                   f"{len(idx.cycles)} import cycles involving {cyc_nodes} of {n_nodes} internal modules.")
        for comp in idx.cycles[:4]:
            res.find("separation_of_concerns", f"Circular import between {len(comp)} modules", Severity.low if len(comp) < 4 else Severity.medium,
                     "Modules in a cycle cannot be understood, tested or reused independently: " + " -> ".join(comp[:6]),
                     "Move shared types into a lower-level module or invert the dependency.",
                     [ctx.ev(p, 1) for p in comp[:3]], confidence=1.0)
        res.facts["top_fan_in"] = sorted(fi.items(), key=lambda kv: -kv[1])[:5]

        # Maintainability: combination of the measurable signals above.
        measured = [res.assessments[k].score for k in ("modularity", "duplication", "complexity", "exception_handling", "type_safety")
                    if res.assessments.get(k) and res.assessments[k].score is not None]
        docs = statistics.mean([1.0 if f.has_docstring else 0.0 for f in funcs if f.length > 10] or [0.5])
        res.assess("maintainability", round(0.85 * statistics.mean(measured) + 15 * docs, 1) if measured else None,
                   f"Composite of size, duplication, complexity, error handling and typing; {docs:.0%} of non-trivial functions documented.")
