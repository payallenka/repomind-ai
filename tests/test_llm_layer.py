"""LLM layer wiring, with the model call stubbed (no network, no cost)."""

from pathlib import Path

from repomind.config import Settings
from repomind.llm import LLMClient
from repomind.orchestrator import run_audit

FIXTURE = Path(__file__).parent / "fixtures" / "flawed_genai_app"


def test_llm_findings_are_verified_against_source(monkeypatch, tmp_path):
    calls = []

    def fake_call(self, user, schema, max_tokens=16000):
        calls.append((user, schema))
        props = schema["properties"]
        if "verdicts" in props:  # critic pass: reject nothing, uphold everything
            ids = [line.split('"')[1] for line in user.splitlines() if line.startswith("<finding id=")]
            return {"verdicts": [{"id": i, "verdict": "upheld", "reason": "matches code"} for i in ids]}
        params = props["findings"]["items"]["properties"]["parameter"]["enum"]
        out = {"findings": [
            {"parameter": params[0], "title": "Real issue quoted correctly", "severity": "medium", "description": "d",
             "recommendation": "r", "file": "app/main.py", "line_start": 3, "line_end": 3,
             "quote": "    history.append(question)"},   # real line (16), wrong line number -> re-anchored
            {"parameter": params[0], "title": "Hallucinated issue", "severity": "high", "description": "d",
             "recommendation": "r", "file": "app/main.py", "line_start": 5, "line_end": 5,
             "quote": "os.system(user_input)"},          # not in the file -> refuted
        ]}
        if "parameter_scores" in props:
            sp = props["parameter_scores"]["items"]["properties"]["parameter"]["enum"]
            out["parameter_scores"] = [{"parameter": p, "score": 61, "rationale": "stub"} for p in sp]
        return out

    monkeypatch.setattr(LLMClient, "__init__", lambda self, s: setattr(self, "settings", s) or setattr(self, "usage", {"calls": 0}))
    monkeypatch.setattr(LLMClient, "_call", fake_call)
    s = Settings()
    s.allow_local_paths, s.llm_enabled, s.sandbox_enabled, s.data_dir = True, True, False, tmp_path
    report = run_audit(str(FIXTURE), s)

    llm = [f for f in report["findings"] if f["source"].startswith("llm")]
    real = [f for f in llm if f["title"] == "Real issue quoted correctly"]
    fake = [f for f in llm if f["title"] == "Hallucinated issue"]
    assert real and all(f["status"] == "potential" and f["evidence"][0]["line_start"] == 16 for f in real)
    assert fake and all(f["status"] == "refuted" for f in fake)
    # Untrusted repository content is fenced, and judgement-only parameters get scored.
    assert all("<repository>" in u for u, _ in calls)
    cq = next(c for c in report["scores"]["categories"] if c["key"] == "code_quality")
    solid = next(p for p in cq["parameters"] if p["key"] == "solid")
    assert solid["score"] is not None and solid["source"] == "llm"
    cov = report["llm"]["coverage"]
    assert cov["reviewed"] >= 5 and cov["failed"] == 0
    # Refuted findings never reduce a score.
    assert all(p["penalty"] < 45 for c in report["scores"]["categories"] for p in c.get("parameters", []))


def test_failed_reviews_are_reported_not_hidden(monkeypatch, tmp_path):
    def failing_call(self, user, schema, max_tokens=16000):
        if user.startswith("Category: Security"):
            return {"findings": [], "parameter_scores": []}
        raise RuntimeError("provider down")

    monkeypatch.setattr(LLMClient, "__init__", lambda self, s: setattr(self, "settings", s) or setattr(self, "usage", {"calls": 0}))
    monkeypatch.setattr(LLMClient, "_call", failing_call)
    s = Settings()
    s.allow_local_paths, s.llm_enabled, s.sandbox_enabled, s.data_dir = True, True, False, tmp_path
    report = run_audit(str(FIXTURE), s)

    cov = report["llm"]["coverage"]
    assert cov["reviewed"] == 1 and cov["failed"] >= 5
    status = {a["agent"]: a["llm"] for a in report["agents"]}
    assert status["security"] == "reviewed" and status["backend"] == "failed" and status["devops"] == "off"
    assert any("LLM review is incomplete" in lim for lim in report["limitations"])
