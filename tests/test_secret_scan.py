"""Credentials found in a repository must not reach reports or the model provider."""

import json
import time
from types import SimpleNamespace

import pytest

from repomind.config import Settings
from repomind.intelligence import build_index
from repomind.llm import LLMClient
from repomind.orchestrator import run_audit
from repomind.secret_scan import Masker, _values_to_mask


def j(*parts):
    """Join at run time, so this file holds nothing a secret scanner would report."""
    return "".join(parts)


VALUES = {
    "env": j("hunter2", "hunter2xyz"),
    "code": j("zz", "TOP99zzTOP99"),
    "aws": j("AKIA", "QWERTYUIOPASDFGH"),
    "compose": j("pg", "S3cretPw"),
    "url": j("url", "Pw77"),
    "key": j("MIIEvQIBADANBgkq", "hkiG9w0BAQEFAASC"),
}


@pytest.fixture
def leaky_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    files = {
        ".env": f"DB_PASSWORD={VALUES['env']}\n",
        "app.py": f"AWS_SECRET_KEY = '{VALUES['code']}'\nid = '{VALUES['aws']}'\n\ndef verify_token(token):\n    return token == AWS_SECRET_KEY\n",
        "docker-compose.yml": f"services:\n  db:\n    image: postgres\n    environment:\n      POSTGRES_PASSWORD: {VALUES['compose']}\n",
        "config.yml": f"database: postgres://admin:{VALUES['url']}@db/app\n",
        "keys.py": f"KEY = '''-----BEGIN PRIVATE KEY-----\n{VALUES['key']}\n-----END PRIVATE KEY-----'''\n",
    }
    for name, text in files.items():
        (repo / name).write_text(text)
    return repo


def test_no_secret_reaches_the_model_or_the_report(leaky_repo, tmp_path, monkeypatch):
    prompts = []

    def send(self, model, user, schema, max_tokens):
        prompts.append(user)
        if "findings" not in schema["properties"]:
            return {"verdicts": []}
        # A model quotes the masked line it was shown, so the quote must still verify.
        quote = next((ln.split("|", 1)[1].strip() for ln in user.splitlines() if "AWS_SECRET_KEY = " in ln), "")
        return {"parameter_scores": [], "findings": [{
            "parameter": schema["properties"]["findings"]["items"]["properties"]["parameter"]["enum"][0], "title": "Key in code",
            "severity": "high", "description": "d", "recommendation": "r", "file": "app.py", "line_start": 1, "line_end": 1, "quote": quote}]}

    monkeypatch.setenv("GROQ_API_KEY", "test-key")
    monkeypatch.setattr(LLMClient, "_request_openai", send)
    s = Settings()
    s.allow_local_paths, s.llm_enabled, s.sandbox_enabled, s.data_dir = True, True, False, tmp_path / "data"
    report = run_audit(str(leaky_repo), s)

    sent, stored = "\n".join(prompts), json.dumps(report)
    assert "AWS_SECRET_KEY" in sent and "verify_token" in sent, "the surrounding code should still be reviewed"
    for name, value in VALUES.items():
        assert value not in sent, f"{name} value was sent to the model"
        assert value not in stored, f"{name} value was stored in the report"
    assert ".env" in stored, "the committed file itself is still reported"
    quoted = [f for f in report["findings"] if f["title"] == "Key in code"]
    assert quoted and all(f["status"] == "potential" for f in quoted)


def values_in(tmp_path, name, text):
    (tmp_path / name).write_text(text)
    return _values_to_mask(build_index(tmp_path, Settings()))


@pytest.mark.parametrize("name,text", [
    ("a.py", "password = get_password(user)\n"),
    ("a.py", 'token = f"{settings.prefix}/login"\n'),
    ("a.ts", 'const tokenUrl = "/login/access-token"\n'),
    ("a.yml", "password: ${DB_PASSWORD}\n"),
])
def test_expressions_and_paths_are_not_treated_as_secrets(tmp_path, name, text):
    assert values_in(tmp_path, name, text) == set()


def test_ordinary_words_survive_masking():
    m = Masker({"production", "s3cret-value-123456"})
    assert m.mask('run in production; env = "production"') == 'run in production; env = "****"'
    assert m.mask("a s3cret-value-123456 b") == "a **** b"
    assert Masker(()).mask("unchanged") == "unchanged"


def test_masking_keeps_line_numbers():
    text = "a\nsecret-value-123\nb\n"
    assert len(Masker({"secret-value-123"}).mask(text).splitlines()) == 3


@pytest.mark.parametrize("unit", ["a.", "token", "password=", "://a:", "eyJ", "-----BEGIN PRIVATE KEY-----"])
def test_huge_single_line_files_are_scanned_quickly(unit):
    text = unit * (400_000 // len(unit))
    idx = SimpleNamespace(files={"a.js": SimpleNamespace(text=text)}, configs={"b.yml": text})
    started = time.monotonic()
    _values_to_mask(idx)
    assert time.monotonic() - started < 10    # linear: well under 2 s; quadratic: minutes
