"""Remove provider account details from error text before it reaches a report.

Provider SDK errors quote organisation ids and (partially masked) API keys.
Reports are shown to every member of a workspace, so none of that belongs there.
"""

from __future__ import annotations

import re

_PATTERNS = [
    re.compile(r"\borg[-_][A-Za-z0-9]{8,}"),                            # Groq / OpenAI organisation ids
    re.compile(r"\b(?:gsk_|sk-|sk_|AIza|hf_)[A-Za-z0-9_*.\-]{6,}"),     # API keys, including masked ones (sk-ab***yz)
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9_.\-]{8,}"),
]


def redact(text: str) -> str:
    for rx in _PATTERNS:
        text = rx.sub("[redacted]", text)
    return text
