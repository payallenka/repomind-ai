from types import SimpleNamespace

import pytest

from repomind.agents.base import Agent
from repomind.redact import redact


@pytest.mark.parametrize("secret", ["org_01abcdefghijkmnpqrstuvwx", "org-AbCdEfGh1234", "gsk_" + "a1" * 12,
                                    "sk-ab****yz12", "Bearer " + "abc123def456"])
def test_account_details_are_removed(secret):
    out = redact(f"Error 429 for `{secret}` on tokens per day: Limit 200000")
    assert secret not in out and "[redacted]" in out and "Limit 200000" in out


def test_ordinary_text_is_untouched():
    text = "task-runner in organization settings: sk- prefix, org_chart.py not found"
    assert redact(text) == text


def test_failed_llm_review_does_not_leak_into_the_report():
    class Dummy(Agent):
        name, category, llm_focus = "dummy", "security", "focus"

        def analyse(self, ctx, res):
            pass

    def boom(*_):
        # The id sits across the 200-character cut, so redaction must happen before truncation.
        raise RuntimeError("x" * 190 + " org_01abcdefghijkmnpqrstuvwx")

    res = Dummy().run(SimpleNamespace(llm=SimpleNamespace(review=boom)))
    assert len(res.errors) == 1 and "org_01" not in res.errors[0]
