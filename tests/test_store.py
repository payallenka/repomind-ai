"""The store behaves the same on SQLite and on Postgres.

Postgres runs when REPOMIND_TEST_POSTGRES_URL points at a disposable database (CI starts one); its tables are
dropped and recreated for every test.
"""

import os
import time

import pytest

from repomind.memory import Case
from repomind.store import GUEST_ORG, AuditLimits, LimitReached, Store

PG_URL = os.environ.get("REPOMIND_TEST_POSTGRES_URL", "")
LIMITS = AuditLimits(per_user_hour=3, active_per_user=2, active_total=5)


@pytest.fixture(params=["sqlite", "postgres"])
def store(request, tmp_path):
    if request.param == "sqlite":
        return Store(tmp_path / "db.sqlite3")
    if not PG_URL:
        pytest.skip("set REPOMIND_TEST_POSTGRES_URL to run the Postgres store tests")
    import psycopg
    with psycopg.connect(PG_URL, autocommit=True) as c:
        c.execute("DROP TABLE IF EXISTS cases, audits, sessions, memberships, orgs, users CASCADE")
    return Store(tmp_path / "unused", PG_URL)


def test_users_sessions_and_workspaces(store):
    u = store.create_user("Ada@Example.com", "Ada", "correct horse battery", "Ada's team")
    assert store.authenticate("ada@example.com", "correct horse battery") == u["id"]
    assert store.authenticate("ada@example.com", "wrong") is None
    token = store.create_session(u["id"], ttl_hours=1)
    assert store.user_for_token(token)["email"] == "ada@example.com"
    store.revoke_session(token)
    assert store.user_for_token(token) is None

    other = store.create_user("bob@example.com", "Bob", "correct horse battery", "Bob's team")
    assert store.add_member(u["org_id"], "bob@example.com", "admin")
    assert store.add_member(u["org_id"], "bob@example.com", "member")          # role updated, not duplicated
    assert store.role(other["id"], u["org_id"]) == "member"
    assert sorted(m["role"] for m in store.memberships(other["id"])) == ["member", "owner"]


def test_the_guest_account_can_be_enabled_again(store):
    store.enable_guest("guest@example.com", "pw-one")
    store.enable_guest("guest@example.com", "pw-two")                         # restarts must not fail
    guest = store.authenticate("guest@example.com", "pw-two")
    assert guest and store.role(guest, GUEST_ORG) == "member"


def test_audit_limits_claiming_progress_and_results(store):
    u = store.create_user("a@example.com", "A", "correct horse battery", "Team")
    first = store.create_audit(u["org_id"], u["id"], "https://github.com/o/r", LIMITS)
    store.create_audit(u["org_id"], u["id"], "https://github.com/o/r", LIMITS)
    with pytest.raises(LimitReached):
        store.create_audit(u["org_id"], u["id"], "https://github.com/o/r", LIMITS)   # two already active

    assert store.claim_audit(first) and not store.claim_audit(first)
    store.append_progress(first, {"stage": "ingest", "state": "done"})
    store.finish_audit(first, {"scores": {"overall": 71.5, "grade": "B"}}, None)
    audit = store.get_audit(first, [u["org_id"]])
    assert audit["status"] == "completed" and audit["report"]["scores"]["grade"] == "B"
    assert audit["progress"] == [{"stage": "ingest", "state": "done"}]
    assert store.get_audit(first, ["someone-else"]) is None
    assert [a["id"] for a in store.list_audits([u["org_id"]], 10, 0)][-1] == first


def test_timestamps_keep_sub_second_precision(store):
    """Postgres REAL is a 4-byte float, which would round today's timestamps by minutes."""
    u = store.create_user("t@example.com", "T", "correct horse battery", "Team")
    before = time.time()
    aid = store.create_audit(u["org_id"], u["id"], "https://github.com/o/r", LIMITS)
    assert abs(store.get_audit(aid, [u["org_id"]])["created_at"] - before) < 1


def test_runs_past_the_time_limit_are_failed(store):
    u = store.create_user("s@example.com", "S", "correct horse battery", "Team")
    aid = store.create_audit(u["org_id"], u["id"], "https://github.com/o/r", LIMITS)
    store.fail_stale(older_than_s=3600)
    assert store.get_audit(aid, [u["org_id"]])["status"] == "queued"
    with store.conn() as c:
        c.execute("UPDATE audits SET created_at = ? WHERE id = ?", (time.time() - 7200, aid))
    store.fail_stale(older_than_s=3600)
    assert store.get_audit(aid, [u["org_id"]])["status"] == "failed"


def test_remembered_verdicts(store):
    u = store.create_user("v@example.com", "V", "correct horse battery", "Team")
    aid = store.create_audit(u["org_id"], u["id"], "https://github.com/o/r", LIMITS)
    case = Case(agent="security", parameter="secrets", title="Hard-coded credential", file="tests/t.py",
                anchor="password = 'x'", code="password = 'x'", verdict="false", reason="test fixture",
                repo="r", source="user", created_at=time.time(), created_by=u["id"])
    store.save_case(u["org_id"], case, aid, "f1")
    case.verdict, case.reason = "true", "real after all"
    store.save_case(u["org_id"], case, aid, "f1")                             # one verdict per finding
    assert [(c.verdict, c.reason) for c in store.cases(u["org_id"])] == [("true", "real after all")]
    assert store.verdicts_for_audit(aid)["f1"]["verdict"] == "true"
    assert store.case_owner(u["org_id"], case.id) == u["id"]
    assert store.delete_case(u["org_id"], case.id) and store.cases(u["org_id"]) == []
