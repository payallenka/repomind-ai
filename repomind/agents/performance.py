"""Scalability and performance agent.

Every finding here is a *potential* problem identified from code. Nothing is
reported as a demonstrated bottleneck unless it was measured (load test or
profile); the report keeps that distinction explicit.

Runs after the architecture and backend agents and builds on their facts:
for each handler the architecture agent flagged as running model calls inline,
it checks whether the call also blocks the event loop.
"""

from __future__ import annotations

import ast
import re

from ..models import AgentResult, Severity
from .base import Agent, AuditContext, call_name

QUERY_CALL = re.compile(r"(\.(query|execute|fetch|fetchrow|fetchall|find|find_one|findOne|findMany|findUnique|get_object|"
                        r"filter|filter_by|aggregate|scalar|scalars|select)$|objects\.(get|filter|all))")
UNBOUNDED = re.compile(r"(\.all\(\)$|\.fetchall\(\)$|\.read\(\)$|\.readlines\(\)$|\.to_list\(None\)|\.find\(\{?\}?\)$)")
# A query built with a limit, or a paginated one, is bounded even when it ends in .all().
PAGINATED = re.compile(r"\.limit\(|\.paginate\(|\bLIMIT\s+(\d|\?|%s|:)|\.slice\(")


class PerformanceAgent(Agent):
    name = "performance"
    category = "scalability"
    depends_on = ("architecture", "backend")
    llm_focus = ("Find scalability risks: blocking I/O on hot paths, N+1 queries, unbounded result sets or memory "
                 "growth, missing pooling, shared mutable state under concurrency, and algorithmic hot spots. "
                 "These are potential issues from code; do not claim measured latency.")
    llm_queries = ["for loop query session execute", "async def await client", "global cache dict append", "pool engine connect"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx = ctx.idx

        # Blocking I/O: reuse backend agent's AST scan + inline model calls from the architecture agent.
        blocking = ctx.facts.get("blocking_in_async", [])
        inline = ctx.facts.get("inline_llm_routes", [])
        sync_llm_in_async = []
        for item in inline:
            for ln, nm, awaited in item["direct_calls"]:
                if item["is_async"] and not awaited:
                    sync_llm_in_async.append((item, ln, nm))
        for item, ln, nm in sync_llm_in_async[:5]:
            f = res.find("blocking_io", f"Synchronous model call blocks the event loop in {item['handler']}", Severity.high,
                         f"`{nm}` is called without `await` inside an async request handler. While the model responds, the "
                         "event loop cannot serve any other request, so throughput collapses to one request at a time per worker.",
                         "Use the provider's async client (e.g. AsyncAnthropic / AsyncOpenAI) and await it, or offload with "
                         "asyncio.to_thread, and move long generations to a background job.",
                         [ctx.ev(item["file"], ln, note="un-awaited model call"), ctx.ev(item["file"], item["line"], note="async handler")],
                         confidence=0.9)
            f.corroborated_by.append("architecture: inline model call in request handler")
        sync_handlers_llm = [i for i in inline if not i["is_async"]]
        n_issues = len(blocking) + len(sync_llm_in_async)
        if ctx.routes or idx.functions:
            res.assess("blocking_io", max(10, 92 - 15 * n_issues - 6 * len(sync_handlers_llm)),
                       f"{len(blocking)} blocking calls in async code, {len(sync_llm_in_async)} un-awaited model calls in async "
                       f"handlers, {len(sync_handlers_llm)} sync handlers waiting on models.")
        else:
            res.assess("blocking_io", None, "No request-serving code.")

        # N+1 queries and unbounded reads.
        n1: list[tuple[str, int, str]] = []
        unbounded: list[tuple[str, int, str]] = []
        for path, tree in idx.py_ast.items():
            if idx.files[path].non_production:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    nm = call_name(node)
                    if QUERY_CALL.search(nm) and not re.search(r"(re|os|path|json|dict|str|params|args|headers|form|environ|cfg|config|settings)\.", nm) \
                            and ctx.in_loop(path, node) is not None:
                        n1.append((path, node.lineno, nm))
                    if UNBOUNDED.search(nm + "()" if not nm.endswith(")") else nm) and not re.search(r"(file|f|fh|fp|resp|response|stdin|sys)\.read", nm):
                        fn = ctx.enclosing_function(path, node)
                        if fn and re.search(r"\.(all|fetchall)$", nm) and not PAGINATED.search(ast.unparse(fn)):
                            unbounded.append((path, node.lineno, nm))
        for sf in idx.source_files():
            if sf.lang in {"javascript", "typescript"}:
                in_loop = False
                for i, line in enumerate(sf.lines, 1):
                    if re.search(r"\b(for\s*\(|\.forEach\(|\.map\(\s*async)", line):
                        in_loop = True
                        start = i
                    if in_loop and i - start < 8 and re.search(r"await\s+\w+\.(find|findOne|findMany|query|findUnique|get)\(", line):
                        n1.append((sf.path, i, line.strip()[:60]))
                    if in_loop and i - start >= 8:
                        in_loop = False
        for path, ln, nm in n1[:6]:
            res.find("n_plus_one", f"Query inside a loop ({nm})", Severity.medium,
                     "A database query runs once per loop iteration; with N items this is N+1 round-trips.",
                     "Fetch in one query (JOIN / IN (...) / select_related / prefetch / batch loader).",
                     [ctx.ev(path, ln)], confidence=0.65)
        if "database" in ctx.traits:
            res.assess("n_plus_one", max(15, 92 - 12 * len(n1)), f"{len(n1)} query calls inside loops.")
        else:
            res.assess("n_plus_one", None, "No database access detected.")
        for path, ln, nm in unbounded[:4]:
            res.find("unbounded_work", f"Unbounded result set ({nm})", Severity.low,
                     "Loads every matching row into memory; cost grows with table size.",
                     "Paginate or stream results and set an explicit limit.", [ctx.ev(path, ln)], confidence=0.6)
        reads_all = idx.text_search(r"\.read\(\)|readlines\(\)|pd\.read_csv\([^)]*\)$", include_configs=False, limit=30)
        res.assess("unbounded_work", max(20, 90 - 8 * len(unbounded) - min(20, len(reads_all))),
                   f"{len(unbounded)} unbounded queries; {len(reads_all)} whole-file reads.")

        # Connection pooling.
        if "database" in ctx.traits:
            pool = idx.has(r"pool_size|max_overflow|create_pool|Pool\(|pool\s*[:=]|connectionLimit|poolSize|QueuePool|pgbouncer|max_connections|CONN_MAX_AGE")
            engine = idx.has(r"create_engine|create_async_engine|PrismaClient|mongoose\.connect|MongoClient|new Pool", include_configs=False)
            per_req = idx.text_search(r"(psycopg2|sqlite3|pymysql)\.connect\(", include_configs=False, limit=10)
            score = 88 if pool else (70 if engine else 45)
            res.assess("connection_pooling", score - 10 * min(3, len(per_req)),
                       f"Explicit pool configuration {'found' if pool else 'not found'}; {len(per_req)} raw connect() calls.")
            for f, ln, _ in per_req[:3]:
                if ctx.idx.files[f].non_production:
                    continue
                res.find("connection_pooling", "New database connection opened per call", Severity.low,
                         "Opening a connection per operation adds latency and can exhaust database connection limits under load.",
                         "Create one pooled engine/client at startup and reuse it.", [ctx.ev(f, ln)], confidence=0.6)
        else:
            res.assess("connection_pooling", None, "No database.")

        # Caching (performance view).
        cache = ctx.facts.get("caching_present")
        res.assess("caching", 85 if cache else (45 if ("web_backend" in ctx.traits or "genai" in ctx.traits) else None),
                   "Caching used on hot paths." if cache else "No caching of repeated work.")

        # Concurrency safety: module-level mutable globals mutated from functions.
        mutated = []
        for path, tree in idx.py_ast.items():
            if idx.files[path].non_production:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Global):
                    fn = ctx.enclosing_function(path, node)
                    mutated.append((path, node.lineno, ", ".join(node.names), fn.name if fn else ""))
        locks = idx.has(r"threading\.Lock|asyncio\.Lock|RLock|Semaphore|select_for_update|with_for_update|atomic", include_configs=False)
        for path, ln, names, fn in mutated[:4]:
            res.find("concurrency_safety", f"Global state `{names}` mutated in {fn or 'module'}", Severity.low if locks else Severity.medium,
                     "Shared module state written from functions races under concurrent requests or threads.",
                     "Keep state in request scope, or protect it with a lock / move it to an external store.",
                     [ctx.ev(path, ln)], confidence=0.6)
        res.assess("concurrency_safety", max(20, 90 - 12 * len(mutated) + (5 if locks else 0)),
                   f"{len(mutated)} `global` mutations; synchronisation primitives {'used' if locks else 'not used'}.")

        # Resource limits.
        limits = idx.has(r"resources:\s*\n\s*(limits|requests)|mem_limit|cpus:|memory:\s*\d|--max-requests|limit_concurrency|timeout_keep_alive|ulimits", include_configs=True)
        deployable = "containerized" in ctx.traits or "web_backend" in ctx.traits
        res.assess("resource_limits", (85 if limits else 40) if deployable else None,
                   "Container/process resource limits set." if limits else "No CPU/memory or concurrency limits configured.")

        # Load testing evidence.
        lt = sorted(ctx.repo.all_dependencies & {"locust", "k6", "artillery", "pytest-benchmark", "vegeta", "autocannon", "wrk", "gatling"})
        lt_files = [p for p in list(idx.files) + list(idx.configs) if re.search(r"(locustfile|k6|load.?test|benchmark|perf)", p, re.I)]
        res.assess("load_testing", 90 if (lt or lt_files) else (25 if "web_backend" in ctx.traits else None),
                   f"Load/benchmark tooling: {', '.join(lt + lt_files[:3]) or 'none'}. RepoMind did not run a load test, so every "
                   "scalability finding in this category is a code-level risk, not a measured bottleneck.")
        res.facts["load_tested_by_repomind"] = False
