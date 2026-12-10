"""End-to-end smoke test of the user flow against a running RepoMind server.

    python scripts/smoke_test.py http://127.0.0.1:8000 [https://github.com/owner/repo]

Walks the same path a user takes in the dashboard: health check, register,
sign in, start an audit, follow its progress, read the report, list history,
check another tenant cannot see it, sign out. Stdlib only, so it can be run
against a deployed instance from anywhere.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")
REPO = sys.argv[2] if len(sys.argv) > 2 else "https://github.com/fastapi/full-stack-fastapi-template"
failures: list[str] = []


def call(method: str, path: str, body: dict | None = None, token: str | None = None) -> tuple[int, object]:
    req = urllib.request.Request(BASE + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json", **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read()
            ctype = resp.headers.get("content-type", "")
            return resp.status, (json.loads(raw) if raw and "json" in ctype else raw.decode(errors="replace"))
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw.decode(errors="replace")


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"  {'PASS' if ok else 'FAIL'}  {name}{('  -  ' + detail) if detail else ''}")
    if not ok:
        failures.append(name)


def main() -> int:
    print(f"RepoMind smoke test against {BASE}\n")
    code, body = call("GET", "/healthz")
    check("health check", code == 200 and body.get("status") == "ok", str(body))
    code, body = call("GET", "/")
    check("dashboard page served", code == 200 and "RepoMind" in str(body))
    code, _ = call("GET", "/static/app.js")
    check("dashboard script served", code == 200)

    email, password = f"smoke-{uuid.uuid4().hex[:8]}@example.com", "smoke-test-password"
    code, body = call("POST", "/api/v1/auth/register", {"email": email, "name": "Smoke", "password": password, "organisation": "Smoke Org"})
    check("register", code == 201, f"HTTP {code}")
    code, body = call("POST", "/api/v1/auth/login", {"email": email, "password": "wrong-password-x"})
    check("wrong password rejected", code == 401, f"HTTP {code}")
    code, body = call("POST", "/api/v1/auth/login", {"email": email, "password": password})
    token = body.get("token") if isinstance(body, dict) else None
    check("sign in", code == 200 and bool(token), f"HTTP {code}")
    if not token:
        return 1

    code, me = call("GET", "/api/v1/me", token=token)
    check("profile and organisation", code == 200 and len(me.get("orgs", [])) == 1, f"LLM {'on' if me.get('llm_enabled') else 'off'}")
    code, _ = call("GET", "/api/v1/audits")
    check("API requires authentication", code == 401, f"HTTP {code}")
    code, body = call("POST", "/api/v1/audits", {"repo_url": "/etc/passwd"}, token)
    check("non-GitHub source rejected", code == 422, f"HTTP {code}")

    code, body = call("POST", "/api/v1/audits", {"repo_url": REPO}, token)
    check("audit accepted", code == 202, f"HTTP {code} {body}")
    audit_id = body.get("id") if isinstance(body, dict) else None
    if not audit_id:
        return 1

    print(f"\n  following audit {audit_id} of {REPO}")
    seen: set[str] = set()
    started = time.time()
    audit: dict = {}
    while time.time() - started < 600:
        _, audit = call("GET", f"/api/v1/audits/{audit_id}", token=token)
        for ev in audit.get("progress", []):
            key = f"{ev['stage']}:{ev['state']}"
            if ev["state"] == "done" and key not in seen:
                seen.add(key)
                print(f"    {time.time() - started:6.1f}s  {ev['stage']:<10} {ev['detail'][:90]}")
        if audit.get("status") in ("completed", "failed"):
            break
        time.sleep(2)
    print()
    check("audit completed", audit.get("status") == "completed", audit.get("error") or "")
    report = audit.get("report") or {}
    if report:
        s = report["scores"]
        check("overall score and grade", s["overall"] is not None and s["grade"] in "ABCDF", f"{s['overall']} ({s['grade']})")
        weights = sum(c["effective_weight"] for c in s["categories"] if c["score"] is not None)
        check("category weights redistribute to 100%", abs(weights - 100) < 0.1, f"{weights:.2f}%")
        check("all 12 categories present", len(s["categories"]) == 12)
        check("findings carry evidence", all(f["evidence"] or f["kind"] == "absence" or f["status"] == "unverified" for f in report["findings"]),
              f"{len(report['findings'])} findings, {report['finding_stats']['by_status']}")
        check("architecture diagram generated", report["architecture"]["diagram"].startswith("flowchart"))
        check("all pipeline stages ran", {"ingest", "index", "classify", "knowledge", "plan", "agents", "verify", "critic", "score", "report"} <= {k.split(':')[0] for k in seen})

    code, listing = call("GET", "/api/v1/audits", token=token)
    check("audit appears in history", code == 200 and any(a["id"] == audit_id for a in listing))

    code, other = call("POST", "/api/v1/auth/register", {"email": f"other-{uuid.uuid4().hex[:8]}@example.com", "name": "Other",
                                                         "password": password, "organisation": "Other Org"})
    other_token = other.get("token") if isinstance(other, dict) else None
    code, _ = call("GET", f"/api/v1/audits/{audit_id}", token=other_token)
    check("other organisation cannot read the audit", code == 404, f"HTTP {code}")

    call("POST", "/api/v1/auth/logout", token=token)
    code, _ = call("GET", "/api/v1/me", token=token)
    check("sign out revokes the session", code == 401, f"HTTP {code}")

    print(f"\n{'ALL PASSED' if not failures else f'{len(failures)} FAILED: ' + ', '.join(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
