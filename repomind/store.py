"""Persistence: users, organisations, memberships, sessions, audits, remembered verdicts.

SQLite by default (one file, no server). With a postgres:// URL the same queries run on Postgres, for hosts
without a persistent disk such as Vercel with Neon. Every audit belongs to an organisation; every read is
scoped by the caller's memberships so one tenant can never see another tenant's reports.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterator

from .memory import Case

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
    password_hash TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS orgs (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS memberships (
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    PRIMARY KEY (user_id, org_id));
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audits (
    id TEXT PRIMARY KEY, org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id), repo_url TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    progress TEXT NOT NULL DEFAULT '[]', report TEXT, error TEXT,
    overall REAL, grade TEXT, created_at REAL NOT NULL, finished_at REAL);
CREATE TABLE IF NOT EXISTS cases (
    org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE, fingerprint TEXT NOT NULL, id TEXT NOT NULL,
    audit_id TEXT, finding_id TEXT, data TEXT NOT NULL, verdict TEXT NOT NULL CHECK (verdict IN ('true', 'false')),
    created_by TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at REAL NOT NULL,
    PRIMARY KEY (org_id, fingerprint));
CREATE INDEX IF NOT EXISTS idx_cases_audit ON cases(audit_id);
CREATE INDEX IF NOT EXISTS idx_audits_org_created ON audits(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_memberships_org ON memberships(org_id);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
"""

GUEST_ORG = "guest"
_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _algo, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), **_SCRYPT)
    return hmac.compare_digest(digest.hex(), digest_hex)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class OwnerProtected(Exception):
    """An owner's role cannot be changed by inviting them again."""


@dataclass(frozen=True)
class AuditLimits:
    per_user_hour: int
    active_per_user: int
    active_total: int


class LimitReached(Exception):
    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.retry_after = retry_after


class _Postgres:
    """The few calls Store makes on a connection, translated for psycopg: `?` placeholders become `%s`."""

    def __init__(self, conn: Any):
        self._c = conn

    def execute(self, sql: str, params: tuple | list = ()) -> Any:
        return self._c.execute(sql.replace("?", "%s"), params)


class Store:
    def __init__(self, path: Path, url: str = ""):
        self._lock = threading.Lock()
        self.postgres = url.startswith(("postgres://", "postgresql://"))
        if self.postgres:
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
            # prepare_threshold=None: Neon's (and any PgBouncer's) transaction pooling cannot keep prepared
            # statements between transactions. check: serverless pools drop idle connections.
            self._pool = ConnectionPool(url, min_size=0, max_size=4, open=True, check=ConnectionPool.check_connection,
                                        kwargs={"row_factory": dict_row, "prepare_threshold": None})
            with self.conn() as c:
                c.execute("SELECT pg_advisory_xact_lock(7243)")     # one instance creates the schema at a time
                for statement in SCHEMA.replace(" REAL", " DOUBLE PRECISION").split(";"):
                    if statement.strip():
                        c.execute(statement)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            self.path = path
            with self.conn() as c:
                c.executescript(SCHEMA)

    @contextmanager
    def conn(self) -> Iterator[Any]:
        """A connection in a transaction: committed when the block ends, rolled back if it raises."""
        if self.postgres:
            with self._pool.connection() as pg:
                yield _Postgres(pg)
            return
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        c.execute("PRAGMA journal_mode = WAL")
        try:
            with c:
                yield c
        finally:
            c.close()

    # ---- users and organisations --------------------------------------
    def create_user(self, email: str, name: str, password: str, org_name: str) -> dict[str, Any]:
        uid, oid, now = uuid.uuid4().hex, uuid.uuid4().hex, time.time()
        with self.conn() as c:
            c.execute("INSERT INTO users (id, email, name, password_hash, created_at) VALUES (?, ?, ?, ?, ?)",
                      (uid, email.lower(), name, hash_password(password), now))
            c.execute("INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)", (oid, org_name, now))
            c.execute("INSERT INTO memberships (user_id, org_id, role) VALUES (?, ?, 'owner')", (uid, oid))
        return {"id": uid, "email": email.lower(), "name": name, "org_id": oid}

    def authenticate(self, email: str, password: str) -> str | None:
        with self.conn() as c:
            row = c.execute("SELECT id, password_hash FROM users WHERE email = ?", (email.lower(),)).fetchone()
        if not row:
            verify_password(password, hash_password("timing-equaliser"))
            return None
        return row["id"] if verify_password(password, row["password_hash"]) else None

    def create_session(self, user_id: str, ttl_hours: int) -> str:
        token = secrets.token_urlsafe(32)
        with self.conn() as c:
            c.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
            c.execute("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)",
                      (_token_hash(token), user_id, time.time() + ttl_hours * 3600))
        return token

    def revoke_session(self, token: str) -> None:
        with self.conn() as c:
            c.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))

    def user_for_token(self, token: str) -> dict[str, Any] | None:
        with self.conn() as c:
            row = c.execute("SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id "
                            "WHERE s.token_hash = ? AND s.expires_at > ?", (_token_hash(token), time.time())).fetchone()
        return dict(row) if row else None

    def memberships(self, user_id: str) -> list[dict[str, Any]]:
        with self.conn() as c:
            rows = c.execute("SELECT o.id, o.name, m.role FROM memberships m JOIN orgs o ON o.id = m.org_id "
                             "WHERE m.user_id = ? ORDER BY o.created_at", (user_id,)).fetchall()
        return [dict(r) for r in rows]

    def role(self, user_id: str, org_id: str) -> str | None:
        with self.conn() as c:
            row = c.execute("SELECT role FROM memberships WHERE user_id = ? AND org_id = ?", (user_id, org_id)).fetchone()
        return row["role"] if row else None

    def create_org(self, user_id: str, name: str) -> dict[str, Any]:
        oid = uuid.uuid4().hex
        with self.conn() as c:
            c.execute("INSERT INTO orgs (id, name, created_at) VALUES (?, ?, ?)", (oid, name, time.time()))
            c.execute("INSERT INTO memberships (user_id, org_id, role) VALUES (?, ?, 'owner')", (user_id, oid))
        return {"id": oid, "name": name, "role": "owner"}

    def add_member(self, org_id: str, email: str, role: str) -> bool:
        with self.conn() as c:
            row = c.execute("SELECT id FROM users WHERE email = ?", (email.lower(),)).fetchone()
            if not row:
                return False
            current = c.execute("SELECT role FROM memberships WHERE user_id = ? AND org_id = ?", (row["id"], org_id)).fetchone()
            if current and current["role"] == "owner":
                raise OwnerProtected
            c.execute("INSERT INTO memberships (user_id, org_id, role) VALUES (?, ?, ?) "
                      "ON CONFLICT (user_id, org_id) DO UPDATE SET role = excluded.role", (row["id"], org_id, role))
        return True

    def members(self, org_id: str) -> list[dict[str, Any]]:
        with self.conn() as c:
            rows = c.execute("SELECT u.email, u.name, m.role FROM memberships m JOIN users u ON u.id = m.user_id "
                             "WHERE m.org_id = ? ORDER BY u.email", (org_id,)).fetchall()
        return [dict(r) for r in rows]

    # ---- shared guest account ------------------------------------------
    def enable_guest(self, email: str, password: str) -> None:
        """Create or reset the guest account. It is only a member of its organisation, so a
        visitor holding the published password cannot invite anyone into it."""
        now = time.time()
        with self.conn() as c:
            c.execute("INSERT INTO users (id, email, name, password_hash, created_at) VALUES (?, ?, 'Guest', ?, ?) "
                      "ON CONFLICT (email) DO UPDATE SET password_hash = excluded.password_hash",
                      (uuid.uuid4().hex, email, hash_password(password), now))
            c.execute("INSERT INTO orgs (id, name, created_at) VALUES (?, 'Guest workspace', ?) ON CONFLICT (id) DO NOTHING",
                      (GUEST_ORG, now))
            c.execute("DELETE FROM memberships WHERE user_id = (SELECT id FROM users WHERE email = ?)", (email,))
            c.execute("INSERT INTO memberships (user_id, org_id, role) SELECT id, ?, 'member' FROM users WHERE email = ?",
                      (GUEST_ORG, email))

    def disable_guest(self, email: str) -> None:
        """Sign every guest out and make the published password useless. Their audits are kept."""
        with self.conn() as c:
            c.execute("DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE email = ?)", (email,))
            c.execute("UPDATE users SET password_hash = '' WHERE email = ?", (email,))

    # ---- audits --------------------------------------------------------
    def create_audit(self, org_id: str, user_id: str, repo_url: str, limits: AuditLimits) -> str:
        """Queue an audit, or raise LimitReached. Checked and inserted under one write lock,
        so parallel requests cannot all pass the check."""
        aid, now = uuid.uuid4().hex, time.time()
        active = "status IN ('queued', 'running')"
        with self.conn() as c:
            # Serialise writers: SQLite takes its write lock now; Postgres takes a lock held until commit.
            c.execute("SELECT pg_advisory_xact_lock(7244)" if self.postgres else "BEGIN IMMEDIATE")

            def count(where: str, *args: Any) -> int:
                return c.execute(f"SELECT COUNT(*) AS n FROM audits WHERE {where}", args).fetchone()["n"]

            if count("user_id = ? AND created_at > ?", user_id, now - 3600) >= limits.per_user_hour:
                raise LimitReached(f"Limit of {limits.per_user_hour} audits per hour reached", retry_after=600)
            if count(f"user_id = ? AND {active}", user_id) >= limits.active_per_user:
                raise LimitReached(f"You already have {limits.active_per_user} audits in progress; wait for one to finish", retry_after=30)
            if count(active) >= limits.active_total:
                raise LimitReached("The audit queue is full; try again in a few minutes", retry_after=120)
            c.execute("INSERT INTO audits (id, org_id, user_id, repo_url, status, created_at) VALUES (?, ?, ?, ?, 'queued', ?)",
                      (aid, org_id, user_id, repo_url, now))
        return aid

    def append_progress(self, audit_id: str, event: dict[str, Any]) -> None:
        with self._lock, self.conn() as c:
            row = c.execute("SELECT progress FROM audits WHERE id = ?", (audit_id,)).fetchone()
            events = json.loads(row["progress"]) if row else []
            events.append(event)
            c.execute("UPDATE audits SET progress = ?, status = CASE WHEN status = 'queued' THEN 'running' ELSE status END "
                      "WHERE id = ?", (json.dumps(events[-300:]), audit_id))

    def finish_audit(self, audit_id: str, report: dict[str, Any] | None, error: str | None) -> None:
        with self.conn() as c:
            if report is not None:
                c.execute("UPDATE audits SET status = 'completed', report = ?, overall = ?, grade = ?, finished_at = ? WHERE id = ?",
                          (json.dumps(report), report["scores"]["overall"], report["scores"]["grade"], time.time(), audit_id))
            else:
                c.execute("UPDATE audits SET status = 'failed', error = ?, finished_at = ? WHERE id = ?",
                          (error, time.time(), audit_id))

    def claim_audit(self, audit_id: str) -> bool:
        """Mark a queued audit as running; False if another request already took it."""
        with self.conn() as c:
            return c.execute("UPDATE audits SET status = 'running' WHERE id = ? AND status = 'queued'",
                             (audit_id,)).rowcount == 1

    def fail_stale(self, older_than_s: float) -> None:
        """Audits started longer ago than any run can last were cut off by the platform's time limit."""
        with self.conn() as c:
            c.execute("UPDATE audits SET status = 'failed', error = 'stopped by the time limit; try a smaller repository', "
                      "finished_at = ? WHERE status IN ('queued', 'running') AND created_at < ?",
                      (time.time(), time.time() - older_than_s))

    def fail_interrupted(self) -> None:
        """Audits left running by a previous process can never finish."""
        with self.conn() as c:
            c.execute("UPDATE audits SET status = 'failed', error = 'interrupted by server restart', finished_at = ? "
                      "WHERE status IN ('queued', 'running')", (time.time(),))

    def list_audits(self, org_ids: list[str], limit: int, offset: int) -> list[dict[str, Any]]:
        if not org_ids:
            return []
        marks = ",".join("?" * len(org_ids))
        with self.conn() as c:
            rows = c.execute(f"SELECT id, org_id, repo_url, status, overall, grade, error, created_at, finished_at FROM audits "
                             f"WHERE org_id IN ({marks}) ORDER BY created_at DESC LIMIT ? OFFSET ?",
                             (*org_ids, limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def get_audit(self, audit_id: str, org_ids: list[str]) -> dict[str, Any] | None:
        if not org_ids:
            return None
        marks = ",".join("?" * len(org_ids))
        with self.conn() as c:
            row = c.execute(f"SELECT * FROM audits WHERE id = ? AND org_id IN ({marks})", (audit_id, *org_ids)).fetchone()
        if not row:
            return None
        out = dict(row)
        out["progress"] = json.loads(out["progress"])
        out["report"] = json.loads(out["report"]) if out["report"] else None
        return out

    # ---- memory: verdicts people gave on findings --------------------------
    def save_case(self, org_id: str, case: Case, audit_id: str, finding_id: str) -> None:
        """One verdict per finding and workspace; a new verdict replaces the old one."""
        with self.conn() as c:
            c.execute("INSERT INTO cases (org_id, fingerprint, id, audit_id, finding_id, data, verdict, created_by, created_at) "
                      "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (org_id, fingerprint) DO UPDATE SET id = excluded.id, "
                      "audit_id = excluded.audit_id, finding_id = excluded.finding_id, data = excluded.data, "
                      "verdict = excluded.verdict, created_by = excluded.created_by, created_at = excluded.created_at",
                      (org_id, case.fingerprint, case.id, audit_id, finding_id, json.dumps(asdict(case)), case.verdict,
                       case.created_by, case.created_at))

    def cases(self, org_id: str) -> list[Case]:
        with self.conn() as c:
            rows = c.execute("SELECT data FROM cases WHERE org_id = ? ORDER BY created_at", (org_id,)).fetchall()
        return [Case(**json.loads(r["data"])) for r in rows]

    def case_owner(self, org_id: str, case_id: str) -> str | None:
        with self.conn() as c:
            row = c.execute("SELECT created_by FROM cases WHERE org_id = ? AND id = ?", (org_id, case_id)).fetchone()
        return row["created_by"] if row else None

    def delete_case(self, org_id: str, case_id: str) -> bool:
        with self.conn() as c:
            return c.execute("DELETE FROM cases WHERE org_id = ? AND id = ?", (org_id, case_id)).rowcount > 0

    def verdicts_for_audit(self, audit_id: str) -> dict[str, dict[str, str]]:
        """{finding id: {verdict, case id}} for findings people judged in this audit's report."""
        with self.conn() as c:
            rows = c.execute("SELECT finding_id, verdict, id FROM cases WHERE audit_id = ?", (audit_id,)).fetchall()
        return {r["finding_id"]: {"verdict": r["verdict"], "case_id": r["id"]} for r in rows}
