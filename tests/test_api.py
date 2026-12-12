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
