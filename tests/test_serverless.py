"""Running on a serverless host (Vercel): inline audits, the time budget, and fetching code without git."""

import importlib
import io
import shutil
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from repomind import ingestion
from repomind.agents.base import Agent
from repomind.config import Settings
from repomind.models import AgentResult

FIXTURE = Path(__file__).parent / "fixtures" / "flawed_genai_app"


# ---- inline audits ------------------------------------------------------------------

@pytest.fixture
def start(tmp_path, monkeypatch):
    monkeypatch.setenv("REPOMIND_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("REPOMIND_ALLOW_LOCAL", "1")
    clients = []

    def _start(**env):
        for key, value in env.items():
            monkeypatch.setenv(key, value)
        import repomind.api
        import repomind.config
        importlib.reload(repomind.config)
        api = importlib.reload(repomind.api)
        client = TestClient(api.app)
        client.__enter__()
        clients.append(client)
        return client, api

    yield _start
    for client in clients:
        client.__exit__(None, None, None)
    import repomind.api
    import repomind.config
    monkeypatch.delenv("REPOMIND_INLINE_AUDITS", raising=False)
    monkeypatch.delenv("REPOMIND_TIME_BUDGET", raising=False)
    importlib.reload(repomind.config)
    importlib.reload(repomind.api)


def register(client, email):
    r = client.post("/api/v1/auth/register", json={"email": email, "name": "N", "password": "correct horse battery",
                                                  "organisation": email})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['token']}"}


def test_an_inline_audit_runs_inside_the_request_that_starts_it(start):
    client, _ = start(REPOMIND_INLINE_AUDITS="1", REPOMIND_TIME_BUDGET="0")
    h, other = register(client, "a@example.com"), register(client, "b@example.com")
    created = client.post("/api/v1/audits", json={"repo_url": str(FIXTURE)}, headers=h).json()
    assert created["status"] == "queued" and created["run"] == f"/api/v1/audits/{created['id']}/run"
    assert client.get(f"/api/v1/audits/{created['id']}", headers=h).json()["status"] == "queued"   # nothing runs by itself

    assert client.post(created["run"], headers=other).status_code == 404          # not your workspace
    r = client.post(created["run"], headers=h)
    assert r.status_code == 200 and r.json()["status"] == "completed"
    audit = client.get(f"/api/v1/audits/{created['id']}", headers=h).json()
    assert audit["report"]["scores"]["overall"] > 0 and any(e["stage"] == "report" for e in audit["progress"])
    assert client.post(created["run"], headers=h).status_code == 409             # only the first call runs it


def test_a_run_cut_off_by_the_time_limit_is_marked_failed(start):
    client, api = start(REPOMIND_INLINE_AUDITS="1", REPOMIND_TIME_BUDGET="10")
    h = register(client, "c@example.com")
    aid = client.post("/api/v1/audits", json={"repo_url": str(FIXTURE)}, headers=h).json()["id"]
    assert client.get(f"/api/v1/audits/{aid}", headers=h).json()["status"] == "queued"   # still within the budget
    with api.store.conn() as c:
        c.execute("UPDATE audits SET status = 'running', created_at = ? WHERE id = ?", (time.time() - 500, aid))
    audit = client.get(f"/api/v1/audits/{aid}", headers=h).json()
    assert audit["status"] == "failed" and "time limit" in audit["error"]


def test_background_servers_do_not_offer_the_run_endpoint(start):
    client, api = start(REPOMIND_INLINE_AUDITS="0")
    api.executor.submit = lambda *_a: None
    h = register(client, "d@example.com")
    created = client.post("/api/v1/audits", json={"repo_url": str(FIXTURE)}, headers=h).json()
    assert "run" not in created
    assert client.post(f"/api/v1/audits/{created['id']}/run", headers=h).status_code == 404


# ---- time budget --------------------------------------------------------------------

def test_model_calls_stop_at_the_deadline():
    from repomind.llm import LLMClient
    client = LLMClient(Settings(llm_provider="groq", llm_api_key="test-key", time_budget_s=60))
    client.masker = SimpleNamespace(mask=lambda s: s)
    client.deadline = time.time() - 1
    with pytest.raises(TimeoutError):
        client._call("anything", {"type": "object"})


def test_an_agent_skips_its_model_review_when_time_is_up():
    class Reviewer(Agent):
        name, category, llm_focus = "probe", "code_quality", "anything"

        def analyse(self, ctx, res):
            pass

    def must_not_be_called(*_):
        raise AssertionError("review ran after the deadline")

    res = Reviewer().run(SimpleNamespace(llm=SimpleNamespace(out_of_time=lambda: True, review=must_not_be_called)))
    assert isinstance(res, AgentResult) and res.llm_status == "skipped" and "time budget" in res.errors[0]


# ---- fetching code without git ------------------------------------------------------

ADVERTISEMENT = (b"001e# service=git-upload-pack\n0000"
                 b"0155" + b"a" * 40 + b" HEAD\x00multi_ack thin-pack symref=HEAD:refs/heads/trunk agent=git/github\n"
                 b"003f" + b"a" * 40 + b" refs/heads/trunk\n0000")


def test_the_default_branch_and_commit_are_read_from_the_ref_advertisement():
    assert ingestion.parse_head(ADVERTISEMENT) == ("a" * 40, "trunk")
    with pytest.raises(ingestion.IngestionError):
        ingestion.parse_head(b"001e# service=git-upload-pack\n0000")


def _tarball(entries: list[tuple[str, bytes | None, str | None]]) -> io.BytesIO:
    """(name, content, symlink target) entries, packed like a GitHub archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, content, link in entries:
            info = tarfile.TarInfo(name)
            if link is not None:
                info.type, info.linkname = tarfile.SYMTYPE, link
                tar.addfile(info)
            else:
                info.size = len(content or b"")
                tar.addfile(info, io.BytesIO(content or b""))
    buf.seek(0)
    return buf


def test_archives_are_unpacked_without_escaping_the_destination(tmp_path):
    archive = _tarball([
        ("pax_global_header", b"", None),
        ("repo-abc/app.py", b"print('hi')\n", None),
        ("repo-abc/README.md", b"# Demo\n", None),
        ("repo-abc/../../escape.txt", b"nope", None),
        ("/repo-abc/absolute.txt", b"nope", None),
        ("repo-abc/passwd", None, "/etc/passwd"),
        ("repo-abc/docs/readme-link.md", None, "../README.md"),
    ])
    dest = tmp_path / "out"
    ingestion.extract_archive(archive, dest, 10 * 1024 * 1024)
    assert (dest / "app.py").read_text() == "print('hi')\n"
    assert (dest / "docs" / "readme-link.md").is_symlink()          # a link inside the repository is kept
    assert not (dest / "passwd").exists()                           # a link out of it is dropped
    assert not (tmp_path / "escape.txt").exists() and not list(tmp_path.rglob("absolute.txt"))


def test_archives_above_the_size_limit_are_refused(tmp_path):
    archive = _tarball([("repo-abc/big.bin", b"x" * 4096, None)])
    with pytest.raises(ingestion.IngestionError, match="limit"):
        ingestion.extract_archive(archive, tmp_path / "out", 1024)


def test_without_git_a_github_repository_is_fetched_as_an_archive(tmp_path, monkeypatch):
    archive = _tarball([("itsdangerous-" + "a" * 40 + "/README.md", b"# itsdangerous\n", None),
                        ("itsdangerous-" + "a" * 40 + "/src/app.py", b"x = 1\n", None)])
    requested = []

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_http(url, timeout):
        requested.append(url)
        return Response(ADVERTISEMENT if "info/refs" in url else archive.getvalue())

    real_which = shutil.which
    monkeypatch.setattr(ingestion.shutil, "which", lambda n: None if n == "git" else real_which(n))
    monkeypatch.setattr(ingestion, "_http", fake_http)
    repo = ingestion.clone("https://github.com/pallets/itsdangerous", tmp_path / "repo", Settings())
    assert (repo.name, repo.commit, repo.branch, repo.has_history) == ("itsdangerous", "a" * 40, "trunk", False)
    assert repo.readme_path == "README.md" and (repo.path / "src" / "app.py").exists()
    assert requested[1] == f"https://codeload.github.com/pallets/itsdangerous/tar.gz/{'a' * 40}"   # the exact commit
