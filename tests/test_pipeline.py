"""End-to-end audit of a deliberately flawed GenAI service (tests/fixtures/flawed_genai_app)."""

from pathlib import Path

import pytest

from repomind.config import Settings
from repomind.orchestrator import run_audit

FIXTURE = Path(__file__).parent / "fixtures" / "flawed_genai_app"


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    s = Settings()
    s.allow_local_paths = True
    s.llm_enabled = False
    s.sandbox_enabled = False
    s.data_dir = tmp_path_factory.mktemp("data")
    events = []
    r = run_audit(str(FIXTURE), s, lambda *e: events.append(e))
    r["_events"] = events
    return r


def titles(report, **match):
    return [f["title"] for f in report["findings"] if all(f[k] == v for k, v in match.items())]


def test_classification(report):
    traits = set(report["classification"]["traits"])
    assert {"web_backend", "genai", "rag", "core_ml", "database", "containerized"} <= traits


def test_all_stages_reported(report):
    done = {e[0] for e in report["_events"] if e[1] == "done"}
    assert {"ingest", "index", "classify", "knowledge", "plan", "agents", "verify", "critic", "score", "report"} <= done


def test_security_findings_are_verified(report):
    sec = {f["title"]: f for f in report["findings"] if f["category"] == "security"}
    sql = next(f for t, f in sec.items() if t.startswith("SQL built from string interpolation"))
    assert sql["status"] == "verified" and sql["evidence"][0]["file"] == "app/db.py" and sql["evidence"][0]["line_start"] == 7
    assert any("key in app/rag.py" in t for t in sec)
    assert any(t == "Secret baked into image" for t in sec)


def test_agent_collaboration_sync_model_call(report):
    """Architecture flags inline model work; performance confirms it blocks the event loop."""
    assert any("runs inline in request handler ask" in t for t in titles(report, category="architecture"))
    perf = [f for f in report["findings"] if f["title"].startswith("Synchronous model call blocks the event loop")]
    assert perf and perf[0]["corroborated_by"] and perf[0]["severity"] == "high"


def test_static_checks(report):
    assert "Bare `except:` clause" in titles(report, category="code_quality")
    assert any("time.sleep" in t for t in titles(report, category="backend"))
    assert any("data leakage" in t.lower() for t in titles(report, category="ai_engineering"))
    assert any(t.startswith("Query inside a loop") for t in titles(report, category="scalability"))


def test_novelty_claim_is_unverified(report):
    claims = [f for f in report["findings"] if f["title"].startswith("Unverified claim in README")]
    assert claims and all(f["status"] == "unverified" for f in claims)


def test_scores_are_consistent(report):
    s = report["scores"]
    assert 0 <= s["overall"] <= 100
    scored = [c for c in s["categories"] if c["score"] is not None]
    assert abs(sum(c["effective_weight"] for c in scored) - 100) < 0.1
    git = next(c for c in s["categories"] if c["key"] == "git_practices")
    assert git["score"] is None  # local copy without history: N/A, not zero
    assert report["architecture"]["diagram"].startswith("flowchart")
