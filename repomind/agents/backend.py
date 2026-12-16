"""Backend engineering agent: API design, auth, validation, async correctness,
rate limiting, idempotency, error handling, versioning, pagination, logging."""

from __future__ import annotations

import ast
import re

from ..models import AgentResult, Kind, Severity
from .base import Agent, AuditContext, call_name, scale

AUTH_DEPS = {"python-jose", "pyjwt", "jwt", "authlib", "passlib", "fastapi-users", "flask-login", "flask-jwt-extended",
             "django-allauth", "djangorestframework-simplejwt", "passport", "jsonwebtoken", "next-auth", "@auth/core",
             "bcrypt", "argon2-cffi", "itsdangerous", "oauthlib", "fastapi-security", "firebase-admin", "supabase", "clerk"}
AUTH_MARKER = re.compile(r"(Depends\(\s*(get_current|current_user|auth|verify|require)|Security\(|login_required|"
                         r"permission_classes|IsAuthenticated|jwt_required|authenticate|requireAuth|passport\.authenticate|"
                         r"verify_token|get_current_user|current_user|HTTPBearer|OAuth2PasswordBearer|api_key|"
                         r"\b(auth|isAuthenticated|ensureAuth\w*|verifyJWT|verifyToken|requireUser|protect)\s*\()", re.I)
BLOCKING = re.compile(r"^(time\.sleep|requests\.(get|post|put|patch|delete|request|head)|urllib\.request\.urlopen|"
                      r"subprocess\.(run|call|check_output|check_call)|open|psycopg2\.connect|sqlite3\.connect|"
                      r"httpx\.(get|post|put|delete|request)|socket\.\w+)$")
MUTATING = {"post", "put", "patch", "delete"}


class BackendAgent(Agent):
    name = "backend"
    category = "backend"
    llm_focus = ("Review API endpoints for broken authorization (missing ownership checks, IDOR), inconsistent "
                 "status codes and error responses, missing validation, and business-logic flaws. Cite the handler.")
    llm_queries = ["route endpoint get post delete user id", "current_user owner permission role admin",
                   "HTTPException status_code raise error", "request body schema validate"]
    llm_parameters = ["authorization"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx, deps, routes = ctx.idx, ctx.repo.all_dependencies, ctx.routes
        res.facts["route_count"] = len(routes)
        res.facts["routes"] = [f"{r.method.upper()} {r.path or '?'} ({r.file}:{r.line})" for r in routes[:60]]
        if not routes:
            res.errors.append("No HTTP routes detected; backend parameters assessed from code signals only.")

        # API design: REST-ish paths, explicit status codes, verbs in paths.
        verb_paths = [r for r in routes if re.search(r"/(get|create|update|delete|add|remove|fetch)[_A-Za-z]*(/|$)", r.path, re.I)]
        status_codes = idx.has(r"status_code\s*=|status\.HTTP_|\.status\(\d{3}\)|HTTPStatus\.|abort\(\d{3}", include_configs=False)
        schemas = idx.has(r"response_model\s*=|ResponseModel|Serializer\)|class \w+\((BaseModel|Schema)\)", include_configs=False)
        score = 70 - 25 * (len(verb_paths) / max(1, len(routes))) + (12 if status_codes else -10) + (12 if schemas else 0)
        res.assess("api_design", score if routes else None,
                   f"{len(routes)} routes; {len(verb_paths)} use verbs in the path; explicit status codes "
                   f"{'used' if status_codes else 'not found'}; typed response schemas {'used' if schemas else 'not found'}.")
        for r in verb_paths[:3]:
            res.find("api_design", f"RPC-style path {r.method.upper()} {r.path}", Severity.info,
                     "The HTTP method already expresses the action; verbs in paths make the API inconsistent.",
                     "Use resource nouns, e.g. POST /items instead of POST /create_item.", [ctx.ev(r.file, r.line)], confidence=0.9)

        # Authentication.
        auth_libs = sorted(deps & AUTH_DEPS)
        auth_code = idx.text_search(AUTH_MARKER, include_configs=False, limit=200)
        protected = [r for r in routes if AUTH_MARKER.search(r.params_src) or _router_protected(ctx, r)]
        dev_only = _dev_only_modules(ctx)
        mutating_open = [r for r in routes if r.method.split(",")[0] in MUTATING and r not in protected
                         and r.file.rsplit("/", 1)[-1].rsplit(".", 1)[0] not in dev_only
                         and not re.search(r"(login|logout|signup|register|token|refresh|auth|webhook|health|callback|password|reset|verify)",
                                           r.path + r.handler, re.I)]
        if routes:
            cover = len(protected) / len(routes)
            base = 35 + (25 if auth_libs or auth_code else 0) + 40 * cover
            res.assess("authentication", base,
                       f"Auth libraries: {', '.join(auth_libs) or 'none'}; {len(protected)}/{len(routes)} routes show an auth dependency.")
            if not auth_libs and not auth_code:
                res.find("authentication", "No authentication mechanism found", Severity.high,
                         f"{len(routes)} HTTP endpoints are exposed with no authentication library or auth dependency.",
                         "Add authentication (OAuth2/JWT or sessions) and require it on non-public endpoints.",
                         [ctx.ev(r.file, r.line) for r in routes[:2]], kind=Kind.absence, confidence=0.7)
            else:
                for r in mutating_open[:5]:
                    res.find("authentication", f"State-changing endpoint without visible auth: {r.method.upper()} {r.path}",
                             Severity.medium, "No authentication dependency or decorator is attached to this handler or its router.",
                             "Require an authenticated principal, or document why the endpoint is public.",
                             [ctx.ev(r.file, r.line)], confidence=0.55)
        else:
            res.assess("authentication", 60 if auth_libs or auth_code else None, "No routes to protect." if not auth_libs else f"Auth libraries: {', '.join(auth_libs)}")

        # Authorization: roles / ownership checks.
        authz = idx.text_search(r"(role|roles|is_admin|is_superuser|permission|owner_id|user_id\s*==|\.owner\b|has_perm|scopes|rbac|tenant_id|org_id)", include_configs=False, limit=50)
        id_routes = [r for r in routes if re.search(r"\{\w*id\}|:\w*id\b|<\w*:?\w*id>", r.path, re.I)]
        res.assess("authorization", (45 + min(45, 3 * len(authz))) if routes else None,
                   f"{len(authz)} role/ownership checks; {len(id_routes)} routes take a resource id (candidates for ownership checks).")

        # Input validation.
        validators = sorted(deps & {"pydantic", "marshmallow", "cerberus", "voluptuous", "zod", "joi", "yup", "class-validator",
                                    "express-validator", "ajv", "valibot", "djangorestframework", "wtforms", "attrs", "msgspec"})
        raw_access = idx.text_search(r"request\.(json|form|args|get_json|body)\b|req\.(body|query|params)\.", include_configs=False, limit=50)
        typed_routes = [r for r in routes if r.framework == "fastapi" and r.node is not None and
                        any(a.annotation is not None for a in r.node.args.args)]
        if routes:
            score = 40 + (30 if validators else 0) + 30 * (len(typed_routes) / len(routes)) - min(25, 3 * len(raw_access))
            res.assess("input_validation", score, f"Validation libraries: {', '.join(validators) or 'none'}; "
                       f"{len(typed_routes)} routes with typed parameters; {len(raw_access)} raw request-body accesses.")
            if raw_access and not validators:
                f, ln, _ = raw_access[0]
                res.find("input_validation", "Request data used without schema validation", Severity.medium,
                         "Handlers read raw request data directly; malformed or malicious input reaches business logic.",
                         "Validate every request body and query string against a schema (Pydantic, Zod, Joi, ...).",
                         [ctx.ev(f, ln) for f, ln, _ in raw_access[:3]], confidence=0.75)
        else:
            res.assess("input_validation", None, "No routes found.")

        # Async correctness: blocking calls inside async functions.
        blocking: list[tuple[str, int, str, str]] = []
        for path, tree in idx.py_ast.items():
            if idx.files[path].non_production:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.AsyncFunctionDef):
                    for c in ast.walk(node):
                        if isinstance(c, ast.Call):
                            nm = call_name(c)
                            if BLOCKING.match(nm) and ctx.enclosing_function(path, c) is node:
                                blocking.append((path, c.lineno, nm, node.name))
        async_fns = [f for f in idx.functions if f.is_async]
        if async_fns:
            res.assess("async_programming", scale(len(blocking) / len(async_fns), 0, 0.2),
                       f"{len(async_fns)} async functions, {len(blocking)} blocking calls inside them.")
        else:
            res.assess("async_programming", None, "No async code.")
        for path, ln, nm, fn in blocking[:8]:
            sev = Severity.high if nm.startswith(("time.sleep", "requests.")) else Severity.medium
            res.find("async_programming", f"Blocking call `{nm}` inside async function {fn}", sev,
                     "A synchronous call inside `async def` blocks the event loop, stalling every concurrent request.",
                     "Use an async client (httpx.AsyncClient, asyncio.sleep, aiofiles) or run it via asyncio.to_thread.",
                     [ctx.ev(path, ln)], confidence=0.95)
        ctx.publish("blocking_in_async", blocking)

        # Background processing.
        bg = "queue" in ctx.traits or idx.has(r"BackgroundTasks|add_task\(|asyncio\.create_task|ThreadPoolExecutor|setImmediate|worker", include_configs=False)
        res.assess("background_processing", 85 if "queue" in ctx.traits else (65 if bg else 40),
                   "Dedicated task queue" if "queue" in ctx.traits else ("In-process background work only" if bg else "No background processing"))

        # Rate limiting.
        rl_deps = deps & {"slowapi", "flask-limiter", "fastapi-limiter", "django-ratelimit", "express-rate-limit",
                          "rate-limiter-flexible", "limits", "@upstash/ratelimit", "throttled-py"}
        rl_code = idx.has(r"rate.?limit|throttl|limit_req|RateLimiter", include_configs=True)
        res.assess("rate_limiting", 88 if rl_deps else (65 if rl_code else 25),
                   f"Rate limiting: {', '.join(sorted(rl_deps)) or ('custom code' if rl_code else 'none found')}.")
        if routes and not rl_deps and not rl_code:
            res.find("rate_limiting", "No rate limiting on public API", Severity.medium,
                     "Without request limits a single client can exhaust workers, the database or paid model quota.",
                     "Add per-client rate limits at the gateway or with middleware (slowapi, express-rate-limit).",
                     kind=Kind.absence, confidence=0.7)

        # Idempotency.
        idem = idx.has(r"idempoten|Idempotency-Key|upsert|ON CONFLICT|get_or_create|dedup", include_configs=False)
        posts = [r for r in routes if "post" in r.method]
        res.assess("idempotency", (85 if idem else 45) if posts else None,
                   "Idempotency keys / upserts found." if idem else f"{len(posts)} POST endpoints without idempotency handling.")

        # Error handling.
        handlers = idx.has(r"exception_handler|errorhandler|@app\.exception|app\.use\(\s*\(?\s*err|ErrorBoundary|middleware.*error", include_configs=False)
        http_exc = len(idx.text_search(r"HTTPException|abort\(|res\.status\(\d{3}\)|raise \w+Error", include_configs=False, limit=200))
        res.assess("error_handling", (50 + (30 if handlers else 0) + min(20, http_exc)) if routes else None,
                   f"Global error handlers {'present' if handlers else 'absent'}; {http_exc} explicit error responses.")

        # Versioning.
        versioned = [r for r in routes if re.search(r"/v\d+(/|$)", r.path)] or idx.text_search(r"prefix\s*=\s*['\"]/?(api/)?v\d", include_configs=False, limit=1)
        res.assess("api_versioning", (85 if versioned else 40) if routes else None,
                   "Versioned API prefix found." if versioned else "No /v1-style versioning.")

        # Pagination.
        list_routes = [r for r in routes if r.method == "get" and not re.search(r"\{|:\w|<", r.path) and r.path not in {"/", ""}
                       and not re.search(r"health|ready|live|metrics|docs|openapi|static|favicon", r.path)]
        pag = idx.has(r"\b(limit|offset|page|per_page|page_size|cursor|skip)\b\s*[:=]", include_configs=False)
        res.assess("pagination", (85 if pag else 40) if list_routes else None,
                   f"{len(list_routes)} collection endpoints; pagination parameters {'found' if pag else 'not found'}.")

        # Logging.
        log_cfg = deps & {"structlog", "loguru", "python-json-logger", "winston", "pino", "bunyan", "sentry-sdk", "@sentry/node"}
        std_logging = idx.has(r"logging\.getLogger|logger\.(info|warning|error|exception)", include_configs=False)
        prints = idx.text_search(r"^\s*print\(|console\.log\(", include_configs=False, limit=500)
        prod_prints = [p for p in prints if not re.search(r"(cli|script|example|notebook|__main__|bin/)", p[0])]
        res.assess("logging", (40 + (35 if log_cfg else 0) + (20 if std_logging else 0) - min(25, len(prod_prints) // 4)),
                   f"Structured logging: {', '.join(sorted(log_cfg)) or 'none'}; stdlib logging {'used' if std_logging else 'unused'}; "
                   f"{len(prod_prints)} print/console.log calls in application code.")


def _dev_only_modules(ctx: AuditContext) -> set[str]:
    """Router modules that are only mounted in development or local mode, e.g.
    `if settings.ENVIRONMENT == "local": api_router.include_router(private.router)`."""
    out: set[str] = set()
    for tree in ctx.idx.py_ast.values():
        for node in ast.walk(tree):
            if isinstance(node, ast.If) and re.search(r"(?i)(env|debug|local|develop|dev\b|testing)", ast.unparse(node.test)):
                for c in ast.walk(ast.Module(body=node.body, type_ignores=[])):
                    if isinstance(c, ast.Call) and call_name(c).endswith(("include_router", "register_blueprint")) and c.args:
                        out.add(ast.unparse(c.args[0]).split(".")[0])
    return out


def _router_protected(ctx: AuditContext, r) -> bool:
    """FastAPI routers / Flask blueprints can carry dependencies for all their routes."""
    text = ctx.idx.files[r.file].text
    return bool(re.search(r"(APIRouter|include_router)\([^)]*dependencies\s*=", text, re.S)) or \
        bool(re.search(r"before_request|app\.use\(\s*(auth|requireAuth|passport)", text))
