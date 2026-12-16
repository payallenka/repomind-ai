"""Agent base class, shared audit context and AST helpers reused across agents."""

from __future__ import annotations

import ast
import re
import threading
from dataclasses import dataclass, field
from functools import cached_property
from typing import TYPE_CHECKING, Any

import yaml

from ..classifier import Classification
from ..config import Settings
from ..ingestion import Repository
from ..intelligence import CodeIndex
from ..knowledge import KnowledgeIndex
from ..models import AgentResult, Evidence
from ..redact import redact
from ..rubric import Rubric
from ..secret_scan import Masker, SecretScan, scan

if TYPE_CHECKING:
    from ..llm import LLMClient


HTTP_METHODS = {"get", "post", "put", "patch", "delete", "route", "api_route", "websocket"}
LLM_CALL = re.compile(r"(messages\.(create|stream|parse)|chat\.completions\.create|responses\.create|completions\.create|"
                      r"generate_content|\.invoke$|\.ainvoke$|\.predict$|\.apredict$|^completion$|^acompletion$|"
                      r"\.run$|\.arun$|\.kickoff$|\.chat$|\.complete$|\.acomplete$)")
LLM_RECEIVER_HINT = re.compile(r"(client|llm|chain|model|agent|crew|graph|openai|anthropic|chat|gpt|claude|engine|query_engine)", re.I)


def call_name(node: ast.Call) -> str:
    """Dotted name of a call target, e.g. 'self.client.messages.create'."""
    parts: list[str] = []
    cur: ast.AST = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    elif isinstance(cur, ast.Call):
        parts.append(call_name(cur) + "()")
    return ".".join(reversed(parts))


def is_llm_call(name: str) -> bool:
    if not LLM_CALL.search(name):
        return False
    # Generic verbs (.run/.chat/.invoke) only count when the receiver looks like an LLM object.
    if re.search(r"(messages\.|completions\.|responses\.create|generate_content|^a?completion$)", name):
        return True
    return bool(LLM_RECEIVER_HINT.search(name.rsplit(".", 1)[0] if "." in name else ""))


@dataclass
class Route:
    file: str
    line: int
    method: str
    path: str
    handler: str
    is_async: bool
    node: ast.FunctionDef | ast.AsyncFunctionDef | None
    framework: str
    params_src: str = ""


def compose_services(text: str) -> dict[str, dict[str, Any]]:
    """Services defined in a compose file. Anything that is not shaped like one yields no services."""
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, RecursionError):
        return {}
    services = data.get("services") if isinstance(data, dict) else None
    if not isinstance(services, dict):
        return {}
    return {str(name): spec for name, spec in services.items() if isinstance(spec, dict)}


@dataclass
class LLMCallSite:
    file: str
    line: int
    name: str
    function: str          # enclosing function qualname ('' for module level)
    awaited: bool
    in_async: bool


@dataclass
class AuditContext:
    repo: Repository
    idx: CodeIndex
    classification: Classification
    knowledge: KnowledgeIndex
    rubric: Rubric
    settings: Settings
    llm: "LLMClient | None" = None
    facts: dict[str, Any] = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def traits(self) -> set[str]:
        return self.classification.traits

    def publish(self, key: str, value: Any) -> None:
        with self._lock:
            self.facts[key] = value

    def ev(self, file: str, line: int | None, end: int | None = None, note: str | None = None) -> Evidence:
        """Evidence with the exact source text at that location (so it can be re-verified)."""
        snippet = None
        if line:
            snippet = self.idx.snippet(file, line) if end is None else "\n".join(
                self.idx.snippet(file, ln) for ln in range(line, min(end, line + 8) + 1))
        return Evidence(file=file, line_start=line, line_end=end or line, snippet=snippet, note=note)

    @cached_property
    def secrets(self) -> SecretScan:
        return scan(self.repo.path, self.repo.has_history, self.idx)

    @cached_property
    def masker(self) -> Masker:
        return Masker(self.secrets.values)

    # ---- shared analyses (computed once, lazily, thread-safe enough for reads) ----
    @cached_property
    def routes(self) -> list[Route]:
        return _find_routes(self.idx)

    @cached_property
    def parents(self) -> dict[str, dict[ast.AST, ast.AST]]:
        out: dict[str, dict[ast.AST, ast.AST]] = {}
        for path, tree in self.idx.py_ast.items():
            m: dict[ast.AST, ast.AST] = {}
            for node in ast.walk(tree):
                for child in ast.iter_child_nodes(node):
                    m[child] = node
            out[path] = m
        return out

    def enclosing_function(self, path: str, node: ast.AST) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
        parents = self.parents.get(path, {})
        cur = parents.get(node)
        while cur is not None and not isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            cur = parents.get(cur)
        return cur

    def in_loop(self, path: str, node: ast.AST) -> ast.AST | None:
        parents = self.parents.get(path, {})
        cur = parents.get(node)
        while cur is not None and not isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if isinstance(cur, (ast.For, ast.AsyncFor, ast.While, ast.comprehension)):
                return cur
            cur = parents.get(cur)
        return None

    @cached_property
    def llm_calls(self) -> list[LLMCallSite]:
        out: list[LLMCallSite] = []
        for path, tree in self.idx.py_ast.items():
            if self.idx.files[path].non_production:
                continue
            parents = self.parents[path]
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name = call_name(node)
                    if is_llm_call(name):
                        fn = self.enclosing_function(path, node)
                        out.append(LLMCallSite(path, node.lineno, name, fn.name if fn else "",
                                               isinstance(parents.get(node), ast.Await),
                                               isinstance(fn, ast.AsyncFunctionDef)))
        for sf in self.idx.source_files():
            if sf.lang in {"javascript", "typescript"}:
                for i, line in enumerate(sf.lines, 1):
                    if re.search(r"\.(messages\.create|chat\.completions\.create|generateContent|invoke)\(", line):
                        out.append(LLMCallSite(sf.path, i, line.strip()[:80], "", "await" in line, True))
        return out

    @cached_property
    def llm_functions(self) -> set[str]:
        """Names of functions that (transitively, by name) make an LLM call."""
        names = {c.function for c in self.llm_calls if c.function}
        calls_by_fn: dict[str, set[str]] = {}
        for tree in self.idx.py_ast.values():
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    called = {call_name(c).rsplit(".", 1)[-1] for c in ast.walk(node) if isinstance(c, ast.Call)}
                    calls_by_fn.setdefault(node.name, set()).update(called)
        for _ in range(4):
            grown = {fn for fn, called in calls_by_fn.items() if called & names} | names
            if grown == names:
                break
            names = grown
        return names


def _find_routes(idx: CodeIndex) -> list[Route]:
    routes: list[Route] = []
    for path, tree in idx.py_ast.items():
        if idx.files[path].non_production:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in node.decorator_list:
                if not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Attribute):
                    continue
                method = dec.func.attr.lower()
                if method not in HTTP_METHODS:
                    continue
                route_path = ""
                if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                    route_path = dec.args[0].value
                if method in {"route", "api_route"}:
                    for kw in dec.keywords:
                        if kw.arg == "methods":
                            method = ",".join(e.value for e in getattr(kw.value, "elts", []) if isinstance(e, ast.Constant)).lower() or "get"
                    if method in {"route", "api_route"}:
                        method = "get"
                fw = "flask" if dec.func.attr == "route" else "fastapi"
                try:
                    params_src = ast.unparse(node.args) + " " + " ".join(ast.unparse(d) for d in node.decorator_list)
                except Exception:
                    params_src = ""
                routes.append(Route(path, node.lineno, method, route_path, node.name,
                                    isinstance(node, ast.AsyncFunctionDef), node, fw, params_src))
                break
    express = re.compile(r"\b(app|router|server)\.(get|post|put|patch|delete)\(\s*['\"`]([^'\"`]+)")
    for sf in idx.source_files():
        if sf.lang not in {"javascript", "typescript"}:
            continue
        for i, line in enumerate(sf.lines, 1):
            m = express.search(line)
            if m:
                routes.append(Route(sf.path, i, m.group(2), m.group(3), "", "async" in line, None, "express", line))
    return routes


CI_PATH = re.compile(r"(\.github/workflows/|\.gitlab-ci|\.circleci/|azure-pipelines|Jenkinsfile|bitbucket-pipelines|"
                     r"(^|/)\.travis\.ya?ml$|(^|/)\.drone\.ya?ml$|(^|/)appveyor\.ya?ml$|\.buildkite/|\.woodpecker)")
TEST_CMD = re.compile(r"pytest|python -m unittest|npm (run )?test|yarn test|pnpm (run )?test|(go|\$\(GO\)) test|mvn (-\S+ )*test|gradle\w* test|"
                      r"\btox\b|\bnox\b|vitest|jest|playwright test|coverage run|cargo test|bun test|rspec|phpunit")


def ci_files(idx: CodeIndex) -> dict[str, str]:
    return {p: t for p, t in idx.configs.items() if CI_PATH.search(p)}


def ci_text(idx: CodeIndex) -> str:
    """CI configuration plus the repository scripts and Makefile targets it invokes."""
    files = ci_files(idx)
    text = "\n".join(files.values())
    for script in set(re.findall(r"([\w./-]+\.sh)\b", text)):
        script = script.lstrip("./")
        for p, t in idx.configs.items():
            if p == script or p.endswith("/" + script):
                text += "\n" + t
    if re.search(r"\bmake \w+", text):
        text += "\n" + idx.configs.get("Makefile", "")
    return text


def ci_runs_tests(idx: CodeIndex) -> bool:
    return bool(ci_files(idx)) and bool(TEST_CMD.search(ci_text(idx)))


class Agent:
    """A specialised reviewer for one rubric category.

    Subclasses implement `analyse` (deterministic) and may declare
    `llm_queries` + `llm_focus` to get an evidence-bound LLM review on top.
    """

    name: str = "agent"
    category: str = ""
    depends_on: tuple[str, ...] = ()
    llm_queries: list[str] = []
    llm_focus: str = ""
    llm_parameters: list[str] = []      # parameters the LLM may score (judgement-only ones)

    def run(self, ctx: AuditContext) -> AgentResult:
        res = AgentResult(agent=self.name, category=self.category)
        self.analyse(ctx, res)
        out_of_time = getattr(ctx.llm, "out_of_time", None)       # clients without a time budget never run out
        if ctx.llm is not None and self.llm_focus and out_of_time is not None and out_of_time():
            res.llm_status = "skipped"
            res.errors.append("LLM review skipped: the audit's time budget was nearly used up.")
        elif ctx.llm is not None and self.llm_focus:
            try:
                res.llm_status = "reviewed" if ctx.llm.review(self, ctx, res) else "skipped"
            except Exception as exc:  # LLM problems never fail the audit
                res.llm_status = "failed"
                res.errors.append(f"LLM review failed: {type(exc).__name__}: {redact(str(exc))[:200]}")
        return res

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:  # pragma: no cover - abstract
        raise NotImplementedError


# ---- scoring helpers ---------------------------------------------------------

def scale(value: float, best: float, worst: float) -> float:
    """Linear 100..0 between `best` and `worst` (either direction), clamped."""
    if best == worst:
        return 100.0
    t = (value - best) / (worst - best)
    return round(100.0 * (1 - min(1.0, max(0.0, t))), 1)


def presence(found: bool, yes: float = 90, no: float = 30) -> float:
    return yes if found else no
