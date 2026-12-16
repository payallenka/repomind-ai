"""The shared guest account: its password is public, so it must stay harmless."""

import importlib

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def start(tmp_path, monkeypatch):
    """Start the app on one database; call again to restart it with other settings."""
    monkeypatch.setenv("REPOMIND_DATA_DIR", str(tmp_path))
    clients = []

    def _start(**env):
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        import repomind.api
        import repomind.config
        importlib.reload(repomind.config)
        api = importlib.reload(repomind.api)
        api.executor.submit = lambda *_a: None  # audits stay queued
        client = TestClient(api.app)
        client.__enter__()
        clients.append(client)
        return client

    yield _start
    for client in clients:
        client.__exit__(None, None, None)


def sign_in(client, creds):
    r = client.post("/api/v1/auth/login", json=creds)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def register(client, email):
    return client.post("/api/v1/auth/register", json={"email": email, "name": "N", "password": "correct horse battery", "organisation": "Team"})


def test_published_credentials_sign_in(start):
    client = start()
    me = client.get("/api/v1/me", headers=sign_in(client, client.get("/api/v1/auth/guest").json())).json()
    assert me["guest"] is True
    assert [o["role"] for o in me["orgs"]] == ["member"]


def test_guest_cannot_create_join_or_share_organisations(start):
    client = start()
    creds = client.get("/api/v1/auth/guest").json()
    guest = sign_in(client, creds)
    org = client.get("/api/v1/me", headers=guest).json()["orgs"][0]["id"]
    owner = {"Authorization": f"Bearer {register(client, 'owner@example.com').json()['token']}"}
    team = client.get("/api/v1/me", headers=owner).json()["orgs"][0]["id"]
    assert client.post("/api/v1/orgs", json={"name": "Mine"}, headers=guest).status_code == 403
    assert client.post(f"/api/v1/orgs/{org}/members", json={"email": "owner@example.com"}, headers=guest).status_code == 403
    assert client.post(f"/api/v1/orgs/{team}/members", json={"email": creds["email"].upper()}, headers=owner).status_code == 409


def test_failed_sign_ins_do_not_lock_guests_out(start):
    client = start()
    creds = client.get("/api/v1/auth/guest").json()
    for _ in range(12):
        assert client.post("/api/v1/auth/login", json={**creds, "password": "wrong"}).status_code == 401
    sign_in(client, creds)


def test_guests_share_a_smaller_audit_allowance(start):
    client = start(REPOMIND_GUEST_AUDITS_PER_HOUR="1")
    creds = client.get("/api/v1/auth/guest").json()
    body = {"repo_url": "https://github.com/owner/repo"}
    assert client.post("/api/v1/audits", json=body, headers=sign_in(client, creds)).status_code == 202
    assert client.post("/api/v1/audits", json=body, headers=sign_in(client, creds)).status_code == 429
    owner = {"Authorization": f"Bearer {register(client, 'owner@example.com').json()['token']}"}
    assert [client.post("/api/v1/audits", json=body, headers=owner).status_code for _ in range(2)] == [202, 202]


def test_turning_guests_off_ends_their_sessions_and_on_restores_audits(start):
    client = start()
    creds = client.get("/api/v1/auth/guest").json()
    guest = sign_in(client, creds)
    client.post("/api/v1/audits", json={"repo_url": "https://github.com/owner/repo"}, headers=guest)
    client = start(REPOMIND_GUEST="0")
    assert client.get("/api/v1/auth/guest").json() is None
    assert client.get("/api/v1/me", headers=guest).status_code == 401
    assert client.post("/api/v1/auth/login", json=creds).status_code == 401
    assert register(client, creds["email"]).status_code == 409
    client = start(REPOMIND_GUEST="1")
    assert len(client.get("/api/v1/audits", headers=sign_in(client, creds)).json()) == 1


def test_guests_cannot_teach_the_shared_memory(start):
    client = start(REPOMIND_GUEST="1")
    token = client.post("/api/v1/auth/login", json={"email": "guest@example.com", "password": "explore-repomind"}).json()["token"]
    r = client.post("/api/v1/audits/x/findings/y/verdict", json={"verdict": "false", "reason": "not a real issue"},
                    headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


def test_guests_can_read_the_knowledge_but_not_teach(start):
    client = start(REPOMIND_GUEST="1")
    token = client.post("/api/v1/auth/login", json={"email": "guest@example.com", "password": "explore-repomind"}).json()["token"]
    k = client.get("/api/v1/knowledge", headers={"Authorization": f"Bearer {token}"}).json()
    assert k["memory"]["shared"] and k["memory"]["can_teach"] is False
