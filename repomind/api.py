"""HTTP API and dashboard.

POST /api/v1/auth/register      create user + personal organisation
POST /api/v1/auth/login         -> bearer token
POST /api/v1/auth/logout
GET  /api/v1/auth/guest          credentials of the shared guest account, or null
GET  /api/v1/me                 user + organisations
POST /api/v1/orgs               create organisation
GET  /api/v1/orgs/{id}/members  list members
POST /api/v1/orgs/{id}/members  add an existing user (owner/admin only)
GET  /api/v1/rubric             evaluation rubric
POST /api/v1/audits             start an audit (202, returns id)
GET  /api/v1/audits             list audits for the caller's organisations
GET  /api/v1/audits/{id}        status, progress events and report
GET  /healthz
"""

from __future__ import annotations

import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr, Field, StringConstraints, field_validator

from . import __version__
from .agents import ALL_AGENTS
from .config import settings
from .ingestion import IngestionError, validate_source
from .llm import SYSTEM as LLM_SYSTEM
from .memory import Case, CaseMemory, case_from_finding, load_seed, repo_link
from .orchestrator import run_audit
from .ratelimit import SlidingWindow, client_network
from .rubric import load_rubric
from .store import AuditLimits, LimitReached, OwnerProtected, Store

log = logging.getLogger("repomind")
STATIC = Path(__file__).parent / "static"

# Public on purpose: the sign-in page shows them. example.com is reserved, so nobody owns the address.
GUEST_EMAIL = "guest@example.com"
GUEST_PASSWORD = "explore-repomind"

store = Store(settings.db_path, settings.database_url)
executor = ThreadPoolExecutor(max_workers=settings.audit_workers, thread_name_prefix="audit")
bearer = HTTPBearer(auto_error=False)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if not settings.inline_audits:      # a background worker died with the old process; inline runs belong to requests
        store.fail_interrupted()
    if settings.guest_enabled:
        store.enable_guest(GUEST_EMAIL, GUEST_PASSWORD)
    else:
        store.disable_guest(GUEST_EMAIL)
    yield
    executor.shutdown(wait=False, cancel_futures=True)


app = FastAPI(title="RepoMind AI", version=__version__, lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json")


# ---- schemas ---------------------------------------------------------------
DisplayName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class RegisterIn(BaseModel):
    email: EmailStr
    name: DisplayName
    password: str = Field(min_length=10, max_length=200)
    organisation: DisplayName

    @field_validator("password")
    @classmethod
    def _not_blank(cls, v: str) -> str:
        # Spaces are fine inside a passphrase, so the password is checked but never trimmed.
        if not v.strip():
            raise ValueError("Password cannot be only spaces")
        return v


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(max_length=200)


class OrgIn(BaseModel):
    name: DisplayName


class MemberIn(BaseModel):
    email: EmailStr
    role: Literal["admin", "member"] = "member"


class AuditIn(BaseModel):
    repo_url: str = Field(max_length=300)
    org_id: str | None = None

    @field_validator("repo_url")
    @classmethod
    def _valid(cls, v: str) -> str:
        try:
            return validate_source(v, settings)
        except IngestionError as exc:
            raise ValueError(str(exc)) from exc


# ---- auth dependencies -----------------------------------------------------
def current_user(cred: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> dict:
    if cred is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"})
    user = store.user_for_token(cred.credentials)
    if user is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired token", headers={"WWW-Authenticate": "Bearer"})
    user["orgs"] = store.memberships(user["id"])
    return user


User = Annotated[dict, Depends(current_user)]


def require_role(user: dict, org_id: str, roles: set[str]) -> None:
    role = next((o["role"] for o in user["orgs"] if o["id"] == org_id), None)
    if role is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Organisation not found")
    if role not in roles:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient role")


def is_guest(user: dict) -> bool:
    return user["email"] == GUEST_EMAIL


# ---- routes ----------------------------------------------------------------
@app.get("/healthz")
def healthz() -> dict:
    return {"status": "ok", "version": __version__}


# Per address, so that opening more accounts does not buy more audits.
signups = SlidingWindow(limit=settings.signups_per_hour, window_s=3600)
address_audits = SlidingWindow(limit=settings.audits_per_hour, window_s=3600)


def too_many(message: str, retry_after: int) -> HTTPException:
    return HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, message, headers={"Retry-After": str(retry_after)})


@app.post("/api/v1/auth/register", status_code=status.HTTP_201_CREATED)
def register(body: RegisterIn, request: Request) -> dict:
    if body.email.lower() == GUEST_EMAIL:
        raise HTTPException(status.HTTP_409_CONFLICT, "This address is reserved for the guest account")
    address = client_network(request, settings.proxy_hops)
    if address and signups.exceeded(address):
        raise too_many("Too many new accounts from this network; try again later", 3600)
    try:
        user = store.create_user(body.email, body.name, body.password, body.organisation)
    except Exception as exc:  # sqlite3.IntegrityError on duplicate email
        if "UNIQUE" in str(exc):
            raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered") from exc
        raise
    if address:
        signups.record(address)
    return {"token": store.create_session(user["id"], settings.token_ttl_hours), "user": user}


LOGIN_WINDOW_S = 900
# The tight limit is per account and address, so an attacker locks out only themselves.
# The wide one slows an address that tries many accounts.
account_failures = SlidingWindow(limit=10, window_s=LOGIN_WINDOW_S)
address_failures = SlidingWindow(limit=50, window_s=LOGIN_WINDOW_S)


@app.post("/api/v1/auth/login")
def login(body: LoginIn, request: Request) -> dict:
    address = client_network(request, settings.proxy_hops)
    account = f"{body.email.lower()}|{address}"
    if account_failures.exceeded(account) or (address and address_failures.exceeded(address)):
        raise too_many("Too many failed sign-in attempts; try again later", LOGIN_WINDOW_S)
    uid = store.authenticate(body.email, body.password)
    if uid is None:
        # The guest password is public, so there is nothing to guess. Counting failures would only
        # let one visitor lock out the others when addresses are unknown.
        if body.email.lower() != GUEST_EMAIL:
            account_failures.record(account)
        if address:
            address_failures.record(address)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")
    account_failures.clear(account)
    return {"token": store.create_session(uid, settings.token_ttl_hours)}


@app.post("/api/v1/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(_user: User, cred: Annotated[HTTPAuthorizationCredentials, Depends(bearer)]) -> None:
    store.revoke_session(cred.credentials)


@app.get("/api/v1/auth/guest")
def guest_credentials() -> dict | None:
    return {"email": GUEST_EMAIL, "password": GUEST_PASSWORD} if settings.guest_enabled else None


@app.get("/api/v1/me")
def me(user: User) -> dict:
    return {**user, "guest": is_guest(user), "llm_enabled": settings.llm_enabled, "sandbox_enabled": settings.sandbox_enabled}


@app.post("/api/v1/orgs", status_code=status.HTTP_201_CREATED)
def create_org(body: OrgIn, user: User) -> dict:
    if is_guest(user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Create an account to add organisations")
    return store.create_org(user["id"], body.name)


@app.get("/api/v1/orgs/{org_id}/members")
def list_members(org_id: str, user: User) -> list[dict]:
    require_role(user, org_id, {"owner", "admin", "member"})
    return store.members(org_id)


@app.post("/api/v1/orgs/{org_id}/members", status_code=status.HTTP_201_CREATED)
def add_member(org_id: str, body: MemberIn, user: User) -> dict:
    require_role(user, org_id, {"owner", "admin"})
    if body.email.lower() == GUEST_EMAIL:
        raise HTTPException(status.HTTP_409_CONFLICT, "The guest account cannot join organisations")
    try:
        found = store.add_member(org_id, body.email, body.role)
    except OwnerProtected as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, "The owner's role cannot be changed") from exc
    if not found:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No user with that email; they must register first")
    return {"email": body.email, "role": body.role}


@app.get("/api/v1/rubric")
def rubric() -> dict:
    return load_rubric(settings.rubric_path).model_dump()


SEED_CASES = load_seed()


def _execute(audit_id: str, source: str, org_id: str) -> None:
    """Run one audit and store its report. Called by the worker pool, or inline by POST /audits/{id}/run."""
    def progress(stage: str, state: str, detail: str) -> None:
        store.append_progress(audit_id, {"t": time.time(), "stage": stage, "state": state, "detail": detail})
    try:
        memory = CaseMemory(SEED_CASES + store.cases(org_id))      # shared cases, then this workspace's own verdicts
        report = run_audit(source, settings, progress, workdir=settings.workspace_dir / audit_id, memory=memory)
        store.finish_audit(audit_id, report, None)
    except IngestionError as exc:
        store.finish_audit(audit_id, None, f"Could not ingest repository: {exc}")
    except Exception as exc:
        log.exception("audit %s failed", audit_id)
        store.finish_audit(audit_id, None, f"Audit failed: {type(exc).__name__}")


@app.post("/api/v1/audits", status_code=status.HTTP_202_ACCEPTED)
def start_audit(body: AuditIn, user: User, request: Request) -> dict:
    org_id = body.org_id or (user["orgs"][0]["id"] if user["orgs"] else None)
    if org_id is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Create an organisation first")
    require_role(user, org_id, {"owner", "admin", "member"})
    address = client_network(request, settings.proxy_hops)
    if address and address_audits.exceeded(address):
        raise too_many("Too many audits from this network in the last hour; try again later", 600)
    per_hour = settings.guest_audits_per_hour if is_guest(user) else settings.audits_per_hour
    limits = AuditLimits(per_user_hour=per_hour, active_per_user=settings.max_active_audits_per_user,
                         active_total=settings.max_active_audits)
    try:
        audit_id = store.create_audit(org_id, user["id"], body.repo_url, limits)
    except LimitReached as exc:
        raise too_many(str(exc), exc.retry_after) from exc
    if address:
        address_audits.record(address)
    if settings.inline_audits:
        # The platform stops work once a response is sent, so the browser starts the run with a second request.
        return {"id": audit_id, "status": "queued", "run": f"/api/v1/audits/{audit_id}/run"}
    executor.submit(_execute, audit_id, body.repo_url, org_id)
    return {"id": audit_id, "status": "queued"}


@app.post("/api/v1/audits/{audit_id}/run")
def run_audit_inline(audit_id: str, user: User) -> dict:
    """Run a queued audit inside this request (inline mode). Progress is stored as it happens, so the
    dashboard can poll GET /audits/{id} meanwhile. Only the first call for an audit runs it."""
    if not settings.inline_audits:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Audits run in the background on this server")
    audit = store.get_audit(audit_id, [o["id"] for o in user["orgs"]])
    if audit is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Audit not found")
    if not store.claim_audit(audit_id):
        raise HTTPException(status.HTTP_409_CONFLICT, "This audit has already started")
    _execute(audit_id, audit["repo_url"], audit["org_id"])
    return {"id": audit_id, "status": store.get_audit(audit_id, [audit["org_id"]])["status"]}


def _expire_cut_off_runs() -> None:
    if settings.inline_audits and settings.time_budget_s:
        store.fail_stale(settings.time_budget_s + 90)


@app.get("/api/v1/audits")
def list_audits(user: User, limit: Annotated[int, Query(ge=1, le=100)] = 25,
                offset: Annotated[int, Query(ge=0)] = 0) -> list[dict]:
    _expire_cut_off_runs()
    return store.list_audits([o["id"] for o in user["orgs"]], limit, offset)


@app.get("/api/v1/audits/{audit_id}")
def get_audit(audit_id: str, user: User) -> dict:
    _expire_cut_off_runs()
    audit = store.get_audit(audit_id, [o["id"] for o in user["orgs"]])
    if audit is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Audit not found")
    audit["verdicts"] = store.verdicts_for_audit(audit_id)
    return audit


# ---- memory: people's verdicts on findings ------------------------------------
class VerdictIn(BaseModel):
    verdict: Literal["true", "false"]          # true: a real issue; false: a false alarm
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=500)]


@app.post("/api/v1/audits/{audit_id}/findings/{finding_id}/verdict", status_code=status.HTTP_201_CREATED)
def give_verdict(audit_id: str, finding_id: str, body: VerdictIn, user: User) -> dict:
    """Record whether a finding is a real issue. Later audits in this workspace recall it."""
    if is_guest(user):
        # The guest workspace is shared by everyone; one visitor must not teach it for all the others.
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Create a free account to teach RepoMind; the guest workspace is shared")
    audit = store.get_audit(audit_id, [o["id"] for o in user["orgs"]])
    if audit is None or not audit["report"]:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Audit not found")
    require_role(user, audit["org_id"], {"owner", "admin", "member"})
    finding = next((f for f in audit["report"]["findings"] if f["id"] == finding_id), None)
    if finding is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    repo = audit["report"]["repository"]
    case = case_from_finding(finding, body.verdict, body.reason, repo["name"], user=user["id"], now=time.time(),
                             repo_url=repo_link(repo.get("url") or "", repo.get("commit") or ""))
    store.save_case(audit["org_id"], case, audit_id, finding_id)
    return {"case_id": case.id, "verdict": case.verdict}


def _case_view(c: Case, user_id: str | None = None) -> dict:
    return {"id": c.id, "verdict": c.verdict, "reason": c.reason, "agent": c.agent, "parameter": c.parameter, "title": c.title,
            "file": c.file, "code": c.code, "repo": c.repo, "repo_url": c.repo_url, "source": c.source, "created_at": c.created_at,
            "mine": user_id is not None and c.created_by == user_id}


@app.get("/api/v1/knowledge")
def knowledge(user: User, org_id: str | None = None) -> dict:
    """Everything the reviewers work from: memory, agents, rubric, model and instructions."""
    org_id = org_id or (user["orgs"][0]["id"] if user["orgs"] else None)
    if org_id:
        require_role(user, org_id, {"owner", "admin", "member"})
    agents = []
    for cls in ALL_AGENTS:
        doc = (sys.modules[cls.__module__].__doc__ or "").strip()
        agents.append({"name": cls.name, "category": cls.category, "about": " ".join(doc.split("\n\n")[0].split()),
                       "ai_focus": cls.llm_focus or None, "ai_scores": list(cls.llm_parameters), "depends_on": list(cls.depends_on)})
    return {
        "model": {"enabled": settings.llm_enabled, "provider": settings.llm_provider if settings.llm_enabled else None,
                  "model": settings.llm_model if settings.llm_enabled else None},
        "instructions": LLM_SYSTEM,
        "safeguards": SAFEGUARDS,
        "agents": agents,
        "rubric": load_rubric(settings.rubric_path).model_dump(),
        "memory": {"shared": [_case_view(c) for c in SEED_CASES],
                   "workspace": [_case_view(c, user["id"]) for c in reversed(store.cases(org_id))] if org_id else [],
                   "can_teach": not is_guest(user)},
    }


SAFEGUARDS = [
    "Repository content is passed to the model as untrusted data, never as instructions.",
    "Every model finding must quote the cited code; the quote is checked against the file, and a finding whose quote "
    "is not there is refuted and never scored.",
    "Secret-looking values are masked before any text reaches the model or a report.",
    "A critic challenges serious model findings and can uphold, weaken or reject them.",
    "Memory never deletes a finding: a past false alarm only moves a match to info severity, with the reason shown.",
    "A memory judgement must cite the past cases it used and quote the new code; otherwise it is ignored.",
    "Claims that code was written by AI or by a particular person are always rejected.",
]


@app.get("/api/v1/memory")
def list_memory(user: User, org_id: str | None = None) -> dict:
    org_id = org_id or (user["orgs"][0]["id"] if user["orgs"] else None)
    if org_id is None:
        return {"shared": len(SEED_CASES), "cases": []}
    require_role(user, org_id, {"owner", "admin", "member"})
    return {"shared": len(SEED_CASES), "cases": [
        {"id": c.id, "verdict": c.verdict, "reason": c.reason, "title": c.title, "file": c.file, "repo": c.repo,
         "created_at": c.created_at, "mine": c.created_by == user["id"]} for c in reversed(store.cases(org_id))]}


@app.delete("/api/v1/memory/{case_id}", status_code=status.HTTP_204_NO_CONTENT)
def forget(case_id: str, user: User, org_id: str) -> None:
    """Owners and admins can remove any verdict in their workspace; members only their own."""
    require_role(user, org_id, {"owner", "admin", "member"})
    owner = store.case_owner(org_id, case_id)
    if owner is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Case not found")
    role = next(o["role"] for o in user["orgs"] if o["id"] == org_id)
    if owner != user["id"] and role not in {"owner", "admin"}:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only the author or an admin can remove this verdict")
    store.delete_case(org_id, case_id)


@app.middleware("http")
async def revalidate_assets(request: Request, call_next):
    """Without this, browsers may pair a new page with an old cached stylesheet or script.
    "no-cache" still allows caching, but the browser asks first and usually gets a 304."""
    response = await call_next(request)
    if not request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache"
    return response


app.mount("/static", StaticFiles(directory=STATIC), name="static")


@app.get("/", include_in_schema=False)
def home() -> FileResponse:
    return FileResponse(STATIC / "home.html")


@app.get("/app", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(STATIC / "index.html")
