"""OpenAI-compatible provider path (Groq, OpenRouter, Ollama, ...), with the HTTP client faked."""

import json
from pathlib import Path
from types import SimpleNamespace

import httpx
import openai
import pytest

from repomind.config import Settings
from repomind.llm import SYSTEM, LLMClient, clean_findings, clean_scores
from repomind.orchestrator import run_audit

FIXTURE = Path(__file__).parent / "fixtures" / "flawed_genai_app"
SCHEMA = {"type": "object", "properties": {"findings": {"type": "array"}}, "required": ["findings"], "additionalProperties": False}


def reply(content, finish="stop"):
    return SimpleNamespace(choices=[SimpleNamespace(finish_reason=finish, message=SimpleNamespace(content=content, refusal=None))],
                           usage=SimpleNamespace(prompt_tokens=100, completion_tokens=20))


def bad_request(msg):
    return openai.BadRequestError(msg, response=httpx.Response(400, request=httpx.Request("POST", "http://x")), body=None)


class FakeCompletions:
    def __init__(self, script):
        self.script, self.requests = list(script), []

    def create(self, **kw):
        self.requests.append(kw)
        step = self.script.pop(0)
        if isinstance(step, Exception):
            raise step
        return step


def client_with(monkeypatch, script, **env):
    for k, v in {"GROQ_API_KEY": "test-key", **env}.items():
        monkeypatch.setenv(k, v)
    c = LLMClient(Settings())
    fake = FakeCompletions(script)
    c.client = SimpleNamespace(chat=SimpleNamespace(completions=fake))
    return c, fake


def test_groq_defaults(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    s = Settings()
    assert (s.llm_provider, s.llm_base_url, s.llm_model) == ("groq", "https://api.groq.com/openai/v1", "openai/gpt-oss-120b")
    assert s.llm_api_key == "test-key" and s.llm_concurrency == 1 and s.llm_context_chars <= 20000


def test_unknown_provider_rejected(monkeypatch):
    monkeypatch.setenv("REPOMIND_LLM_PROVIDER", "nope")
    with pytest.raises(ValueError):
        Settings()


def test_structured_output_request(monkeypatch):
    c, fake = client_with(monkeypatch, [reply('{"findings": []}')])
    assert c._call("hi <repository>x</repository>", SCHEMA) == {"findings": []}
    req = fake.requests[0]
    assert req["response_format"]["type"] == "json_schema" and req["response_format"]["json_schema"]["strict"] is True
    assert req["messages"][0]["role"] == "system" and "untrusted" in req["messages"][0]["content"]
    assert req["reasoning_effort"] == "low" and req["max_completion_tokens"] <= 6000
    assert c.usage["calls"] == 1 and c.usage["input_tokens"] == 100


def test_request_fits_free_tier_token_limit(monkeypatch):
    c, fake = client_with(monkeypatch, [reply('{"findings": []}')])
    user = "x" * Settings().llm_context_chars * 1  # a full context budget of repository text
    c._call(user, SCHEMA)
    est_input = (len(SYSTEM) + len(user)) // 3  # ~3 chars per token, conservative for code
    assert est_input + fake.requests[0]["max_completion_tokens"] <= 8000


def test_falls_back_to_json_mode_when_schema_unsupported(monkeypatch):
    c, fake = client_with(monkeypatch, [bad_request("response_format json_schema is not supported by this model"),
                                        reply('Here you go:\n```json\n{"findings": []}\n```'),
                                        reply('{"findings": []}')])
    assert c._call("q", SCHEMA) == {"findings": []}
    second = fake.requests[1]
    assert second["response_format"] == {"type": "json_object"} and json.dumps(SCHEMA) in second["messages"][1]["content"]
    assert c._schema_supported is False and c.usage["json_mode_fallbacks"] == 1
    c._call("q", SCHEMA)  # later calls go straight to JSON mode
    assert fake.requests[2]["response_format"] == {"type": "json_object"}


def rate_limited(msg):
    return openai.RateLimitError(msg, response=httpx.Response(429, request=httpx.Request("POST", "http://x")), body=None)


DAILY = "Rate limit reached on tokens per day (TPD): Limit 200000"


def test_daily_quota_switches_to_the_fallback_model(monkeypatch):
    ok = reply('{"findings": []}')
    c, fake = client_with(monkeypatch, [rate_limited(DAILY), ok, ok])
    assert c._call("q", SCHEMA) == {"findings": []}
    c._call("q", SCHEMA)  # later calls start on the fallback
    assert [r["model"] for r in fake.requests] == ["openai/gpt-oss-120b"] + ["openai/gpt-oss-20b"] * 2
    assert c.usage["fallback_model"] == "openai/gpt-oss-20b"


def test_calls_stop_once_every_model_is_spent(monkeypatch):
    c, fake = client_with(monkeypatch, [rate_limited(DAILY), rate_limited(DAILY)])
    for _ in range(3):
        with pytest.raises(RuntimeError, match="quota"):
            c._call("q", SCHEMA)
    assert len(fake.requests) == 2  # one per model, then no further traffic


def test_explicit_model_is_never_swapped(monkeypatch):
    c, fake = client_with(monkeypatch, [rate_limited(DAILY)], REPOMIND_MODEL="qwen/qwen3.8-27b")
    with pytest.raises(RuntimeError, match="quota"):
        c._call("q", SCHEMA)
    assert [r["model"] for r in fake.requests] == ["qwen/qwen3.8-27b"]


def test_per_minute_limit_does_not_switch_model(monkeypatch):
    c, _ = client_with(monkeypatch, [rate_limited("Rate limit reached on tokens per minute (TPM): Limit 8000")])
    with pytest.raises(openai.RateLimitError):
        c._call("q", SCHEMA)
    assert c.model == "openai/gpt-oss-120b" and not c._quota_spent


def test_truncated_output_is_an_error(monkeypatch):
    c, _ = client_with(monkeypatch, [reply('{"findings": [', finish="length")])
    with pytest.raises(RuntimeError, match="truncated"):
        c._call("q", SCHEMA)


def test_malformed_items_are_dropped():
    ok = {"parameter": "solid", "severity": "High", "file": "./app/main.py", "line_start": "12", "line_end": 3,
          "quote": "x = 1", "title": "t", "description": "d", "recommendation": "r"}
    items = [ok, {**ok, "parameter": "made_up"}, {**ok, "severity": "urgent"}, {**ok, "quote": ""},
             {**ok, "line_start": "abc"}, "not a dict"]
    out = clean_findings(items, ["solid"])
    assert len(out) == 1 and out[0]["severity"] == "high" and out[0]["file"] == "app/main.py"
    assert out[0]["line_start"] == 12 and out[0]["line_end"] == 12
    escaped = clean_findings([{**ok, "quote": 'a = 1,\\n    b = "x",\\n'}], ["solid"])[0]["quote"]
    assert escaped == 'a = 1,\n    b = "x",\n'
    assert clean_scores([{"parameter": "solid", "score": 140, "rationale": "r"}, {"parameter": "x", "score": 5}], ["solid"]) == \
        [{"parameter": "solid", "score": 100, "rationale": "r"}]


def test_missing_key_falls_back_to_static_audit(monkeypatch, tmp_path):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("REPOMIND_LLM_API_KEY", raising=False)
    s = Settings()
    s.allow_local_paths, s.llm_enabled, s.sandbox_enabled, s.data_dir = True, True, False, tmp_path
    report = run_audit(str(FIXTURE), s)
    assert report["llm"]["enabled"] is False
    assert any("GROQ_API_KEY" in lim for lim in report["limitations"])
