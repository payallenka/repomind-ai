import os
import time
from pathlib import Path

import pytest

FIXTURE = Path(__file__).parent / "fixtures" / "flawed_genai_app"


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    os.environ["REPOMIND_DATA_DIR"] = str(tmp_path_factory.mktemp("api"))
    os.environ["REPOMIND_ALLOW_LOCAL"] = "1"
    import importlib

    import repomind.config
    importlib.reload(repomind.config)
    import repomind.api
    importlib.reload(repomind.api)
    from fastapi.testclient import TestClient
    with TestClient(repomind.api.app) as c:
        yield c
    os.environ.pop("REPOMIND_ALLOW_LOCAL", None)
    os.environ.pop("REPOMIND_DATA_DIR", None)


def register(client, email):
    r = client.post("/api/v1/auth/register", json={"email": email, "name": "N", "password": "correct horse battery", "organisation": email})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_auth_required(client):
    assert client.get("/api/v1/audits").status_code == 401
    assert client.get("/api/v1/me", headers={"Authorization": "Bearer nope"}).status_code == 401


def test_register_login_and_duplicate(client):
    register(client, "a@example.com")
    assert client.post("/api/v1/auth/register", json={"email": "a@example.com", "name": "N", "password": "correct horse battery", "organisation": "x"}).status_code == 409
    assert client.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "wrong password!"}).status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": "a@example.com", "password": "correct horse battery"})
    assert r.status_code == 200 and r.json()["token"]


def test_rejects_invalid_repo_url(client):
    h = register(client, "b@example.com")
    r = client.post("/api/v1/audits", json={"repo_url": "https://evil.example/x; rm -rf /"}, headers=h)
    assert r.status_code == 422


def test_audit_flow_and_tenant_isolation(client):
    h1 = register(client, "owner@example.com")
    h2 = register(client, "other@example.com")
    r = client.post("/api/v1/audits", json={"repo_url": str(FIXTURE)}, headers=h1)
    assert r.status_code == 202, r.text
    aid = r.json()["id"]
    for _ in range(120):
        audit = client.get(f"/api/v1/audits/{aid}", headers=h1).json()
        if audit["status"] in ("completed", "failed"):
            break
        time.sleep(0.25)
    assert audit["status"] == "completed", audit.get("error")
    assert audit["report"]["scores"]["overall"] is not None
    assert any(e["stage"] == "agents" for e in audit["progress"])
    # Another tenant can neither read nor list it.
    assert client.get(f"/api/v1/audits/{aid}", headers=h2).status_code == 404
    assert client.get("/api/v1/audits", headers=h2).json() == []


def test_org_membership_roles(client):
    h_owner = register(client, "lead@example.com")
    h_member = register(client, "dev@example.com")
    org = client.get("/api/v1/me", headers=h_owner).json()["orgs"][0]["id"]
    assert client.post(f"/api/v1/orgs/{org}/members", json={"email": "dev@example.com"}, headers=h_member).status_code == 404
    assert client.post(f"/api/v1/orgs/{org}/members", json={"email": "dev@example.com"}, headers=h_owner).status_code == 201
    assert client.post(f"/api/v1/orgs/{org}/members", json={"email": "lead@example.com", "role": "admin"}, headers=h_member).status_code == 403
    assert len(client.get(f"/api/v1/orgs/{org}/members", headers=h_member).json()) == 2


def test_owner_cannot_be_demoted(client):
    h_owner, h_admin = register(client, "boss@example.com"), register(client, "deputy@example.com")
    org = client.get("/api/v1/me", headers=h_owner).json()["orgs"][0]["id"]
    members = f"/api/v1/orgs/{org}/members"
    assert client.post(members, json={"email": "deputy@example.com", "role": "admin"}, headers=h_owner).status_code == 201

    for h in (h_admin, h_owner):  # nor can an owner lock themselves out
        assert client.post(members, json={"email": "Boss@example.com", "role": "member"}, headers=h).status_code == 409
    roles = {m["email"]: m["role"] for m in client.get(members, headers=h_owner).json()}
    assert roles == {"boss@example.com": "owner", "deputy@example.com": "admin"}
    # Other roles can still be changed.
    assert client.post(members, json={"email": "deputy@example.com", "role": "member"}, headers=h_owner).status_code == 201


@pytest.mark.parametrize("field", ["name", "organisation", "password"])
def test_blank_registration_fields_are_rejected(client, field):
    body = {"email": "blank@example.com", "name": "N", "password": "correct horse battery", "organisation": "O", field: " " * 12}
    assert client.post("/api/v1/auth/register", json=body).status_code == 422


def test_names_are_trimmed_but_passwords_are_not(client):
    body = {"email": "trim@example.com", "name": " Ada ", "password": " spaced passphrase ", "organisation": " Lab "}
    h = {"Authorization": f"Bearer {client.post('/api/v1/auth/register', json=body).json()['token']}"}
    me = client.get("/api/v1/me", headers=h).json()
    assert me["name"] == "Ada" and me["orgs"][0]["name"] == "Lab"
    login = {"email": "trim@example.com", "password": " spaced passphrase "}
    assert client.post("/api/v1/auth/login", json=login).status_code == 200
    assert client.post("/api/v1/auth/login", json={**login, "password": "spaced passphrase"}).status_code == 401
    assert client.post("/api/v1/orgs", json={"name": "   "}, headers=h).status_code == 422


@pytest.fixture
def behind_proxy(client, monkeypatch):
    """The app as deployed behind one proxy; returns headers for a given caller address."""
    import repomind.api as api
    monkeypatch.setattr(api.settings, "proxy_hops", 1)
    return lambda ip: {"X-Forwarded-For": ip}


def test_failed_sign_ins_do_not_lock_out_other_people(client, behind_proxy):
    register(client, "victim@example.com")
    login = {"email": "victim@example.com", "password": "correct horse battery"}
    for _ in range(10):
        client.post("/api/v1/auth/login", json={**login, "password": "guess"}, headers=behind_proxy("9.9.9.9"))
    # The attacker is stopped, even with the right password; the real user elsewhere is not.
    assert client.post("/api/v1/auth/login", json=login, headers=behind_proxy("9.9.9.9")).status_code == 429
    assert client.post("/api/v1/auth/login", json=login, headers=behind_proxy("1.1.1.1")).status_code == 200


def test_many_accounts_from_an_unknown_address_do_not_lock_everyone_out(client):
    register(client, "bystander@example.com")
    for i in range(60):
        client.post("/api/v1/auth/login", json={"email": f"x{i}@example.com", "password": "guess"})
    assert client.post("/api/v1/auth/login", json={"email": "bystander@example.com", "password": "correct horse battery"}).status_code == 200


def test_one_address_cannot_try_many_accounts(client, behind_proxy):
    codes = [client.post("/api/v1/auth/login", json={"email": f"y{i}@example.com", "password": "guess"}, headers=behind_proxy("9.9.9.8")).status_code
             for i in range(51)]
    assert codes[49] == 401 and codes[50] == 429


@pytest.fixture
def idle_queue(client, monkeypatch):
    """Audits are accepted but never run, so they stay active."""
    import repomind.api as api
    monkeypatch.setattr(api.executor, "submit", lambda *a, **k: None)
    yield api
    api.store.fail_interrupted()


def start(client, headers):
    return client.post("/api/v1/audits", json={"repo_url": "https://github.com/a/b"}, headers=headers)


def test_one_user_cannot_fill_the_queue(client, idle_queue):
    h = register(client, "busy@example.com")
    assert [start(client, h).status_code for _ in range(4)] == [202, 202, 202, 429]
    blocked = start(client, h)
    assert "3 audits in progress" in blocked.json()["detail"] and int(blocked.headers["Retry-After"]) > 0


def test_queue_is_capped_across_accounts(client, idle_queue, monkeypatch):
    monkeypatch.setattr(idle_queue.settings, "max_active_audits", 4)
    codes = [start(client, register(client, f"crowd{i}@example.com")).status_code for i in range(6)]
    assert codes == [202] * 4 + [429] * 2


def test_more_accounts_do_not_buy_more_audits(client, idle_queue, behind_proxy, monkeypatch):
    monkeypatch.setattr(idle_queue.address_audits, "limit", 2)
    codes = [start(client, {**register(client, f"sock{i}@example.com"), **behind_proxy("9.9.9.7")}).status_code for i in range(3)]
    assert codes == [202, 202, 429]
    other = {**register(client, "elsewhere@example.com"), **behind_proxy("1.1.1.2")}
    assert start(client, other).status_code == 202


def test_signups_are_limited_per_address(client, behind_proxy):
    def sign_up(i, ip):
        body = {"email": f"signup{i}@example.com", "name": "N", "password": "correct horse battery", "organisation": "O"}
        return client.post("/api/v1/auth/register", json=body, headers=behind_proxy(ip)).status_code
    assert [sign_up(i, "9.9.9.6") for i in range(6)] == [201] * 5 + [429]
    assert sign_up(6, "1.1.1.3") == 201


def test_limits_hold_under_parallel_requests(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from repomind.store import AuditLimits, LimitReached, Store
    store = Store(tmp_path / "db.sqlite3")
    user = store.create_user("p@example.com", "P", "correct horse battery", "O")
    limits = AuditLimits(per_user_hour=100, active_per_user=3, active_total=100)

    def attempt(_):
        try:
            return bool(store.create_audit(user["org_id"], user["id"], "https://github.com/a/b", limits))
        except LimitReached:
            return False
    with ThreadPoolExecutor(16) as pool:
        assert sum(pool.map(attempt, range(40))) == 3


def test_browsers_revalidate_the_page_and_its_assets(client):
    for path in ("/", "/app", "/static/styles.css", "/static/app.js"):
        r = client.get(path)
        assert r.status_code == 200 and r.headers["cache-control"] == "no-cache"
    assert client.get(path, headers={"If-None-Match": r.headers["etag"]}).status_code == 304


def test_homepage_lists_the_rubric_as_it_is(client):
    page = client.get("/").text
    for category in client.get("/api/v1/rubric").json()["categories"]:
        row = next((line for line in page.splitlines() if f'<th scope="row">{category["name"]}</th>' in line), "")
        assert f'{category["weight"]:g}%' in row, category["name"]


def run_and_wait(client, h):
    aid = client.post("/api/v1/audits", json={"repo_url": str(FIXTURE)}, headers=h).json()["id"]
    for _ in range(240):
        audit = client.get(f"/api/v1/audits/{aid}", headers=h).json()
        if audit["status"] in ("completed", "failed"):
            return audit
        time.sleep(0.25)
    raise AssertionError("audit did not finish")


def test_a_verdict_is_remembered_by_the_next_audit_in_the_same_workspace(client):
    h, other = register(client, "teacher@example.com"), register(client, "stranger@example.com")
    first = run_and_wait(client, h)
    target = next(f for f in first["report"]["findings"]
                  if f["status"] != "refuted" and f["severity"] in ("high", "medium") and f["evidence"] and f["evidence"][0]["line_start"])
    url = f"/api/v1/audits/{first['id']}/findings/{target['id']}/verdict"
    assert client.post(url, json={"verdict": "false", "reason": "ok"}, headers=h).status_code == 422          # reason too short
    assert client.post(url, json={"verdict": "false", "reason": "intentional in this demo"}, headers=other).status_code == 404
    assert client.post(url, json={"verdict": "false", "reason": "intentional in this demo"}, headers=h).status_code == 201
    assert client.get(f"/api/v1/audits/{first['id']}", headers=h).json()["verdicts"][target["id"]]["verdict"] == "false"

    again = next(f for f in run_and_wait(client, h)["report"]["findings"] if f["id"] == target["id"])
    assert again["severity"] == "info" and again["memory"]["original_severity"] == target["severity"]
    elsewhere = next(f for f in run_and_wait(client, other)["report"]["findings"] if f["id"] == target["id"])
    assert elsewhere["severity"] == target["severity"] and not elsewhere["memory"]      # other workspaces are unaffected

    org = client.get("/api/v1/me", headers=h).json()["orgs"][0]["id"]
    cases = client.get("/api/v1/memory", headers=h).json()
    assert cases["shared"] > 0 and len(cases["cases"]) == 1
    assert client.delete(f"/api/v1/memory/{cases['cases'][0]['id']}?org_id={org}", headers=h).status_code == 204
    assert client.get("/api/v1/memory", headers=h).json()["cases"] == []


def test_the_knowledge_page_shows_what_the_reviewers_work_from(client):
    h, other = register(client, "reader@example.com"), register(client, "outsider@example.com")
    k = client.get("/api/v1/knowledge", headers=h).json()
    assert {"model", "instructions", "safeguards", "agents", "rubric", "memory"} <= set(k)
    assert len(k["agents"]) == 12 and all(a["about"] for a in k["agents"])
    assert all(c["repo_url"] for c in k["memory"]["shared"])
    assert len(k["memory"]["shared"]) > 100 and k["memory"]["workspace"] == [] and k["memory"]["can_teach"]
    assert abs(sum(c["weight"] for c in k["rubric"]["categories"]) - 100) < 1e-6
    org = client.get("/api/v1/me", headers=other).json()["orgs"][0]["id"]
    assert client.get(f"/api/v1/knowledge?org_id={org}", headers=h).status_code == 404     # not your workspace
