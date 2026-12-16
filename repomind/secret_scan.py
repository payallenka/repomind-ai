"""Find credentials in a repository, and keep their values out of everything RepoMind emits.

The security agent reports *where* a credential is. Its value must not travel any
further: reports are stored and shown to a whole workspace, and prompts go to a
third-party model provider. `Masker` is applied at those two exits.

Finding and masking use different bars on purpose. A finding should be a probable
credential; masking also covers weaker guesses, because hiding a harmless value
costs little and leaking a real one does not.
"""

from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .external import run_tool, tool
from .intelligence import CodeIndex

SECRET_PATTERNS = {
    "AWS access key": r"AKIA[0-9A-Z]{16}",
    "GitHub token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "OpenAI key": r"sk-(proj-)?[A-Za-z0-9_-]{32,}",
    "Anthropic key": r"sk-ant-[A-Za-z0-9_-]{32,}",
    "Google API key": r"AIza[0-9A-Za-z_-]{35}",
    "Slack token": r"xox[baprs]-[A-Za-z0-9-]{10,}",
    "Stripe key": r"sk_live_[0-9a-zA-Z]{24,}",
    "Private key": r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "Hard-coded credential": r"(?i)\b(password|passwd|secret|api_key|apikey|secret_key|access_token|auth_token)\b\s*[:=]\s*['\"][^'\"\s{}$<>]{8,}['\"]",
}
PLACEHOLDER = re.compile(r"(?i)(change.?me|your[_-]|example|placeholder|dummy|xxx+|\*\*\*|test|fake|sample|<.*>|\$\{|os\.environ|getenv|process\.env)")
ENV_FILE = re.compile(r"(^|/)\.env(\.(local|prod|production|dev|development|staging))?$")
_ENV_SECRET = re.compile(r"\s*(?:export\s+)?(\w*(SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)\w*)\s*=\s*['\"]?([^'\"\s#]*)", re.I)

# These run over whole files, including minified ones with lines of 500 kB, so they start at a
# fixed word and every repeat is bounded. An unbounded prefix here makes the search quadratic.
_SECRET_NAME = r"(?:passw(?:or)?d|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential)[\w.-]{0,40}"
# name = "value" in any file, and name=value / name: value in configuration files, where values are not expressions.
_QUOTED_VALUE = re.compile(rf"(?i){_SECRET_NAME}['\"]?\s{{0,4}}(?::\s{{0,4}}\w{{1,20}}\s{{0,4}})?[:=]\s{{0,4}}[rbf]?(['\"])(?P<value>[^'\"\r\n]{{6,500}})\1")
_PLAIN_VALUE = re.compile(rf"(?i){_SECRET_NAME}['\"]?[ \t]{{0,4}}[:= ][ \t]{{0,4}}(?P<value>[^\s'\"#${{<]{{6,500}})")
_NOT_A_VALUE = re.compile(r"[{}()<>]|^/|^https?:|^\.\w")      # an expression, a path or a link
_URL_PASSWORD = re.compile(r"://[^\s:/@'\"]{1,100}:(?P<value>[^\s:/@'\"${]{3,200})@")
_TOKEN = re.compile("|".join(f"(?:{rx})" for name, rx in SECRET_PATTERNS.items() if name not in {"Private key", "Hard-coded credential"})
                    + r"|(?<![\w-])eyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}")
_KEY_BLOCK = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(.*?)(?:-----END|\Z)", re.S)

# gitleaks rules that match a *shape* (a name next to a long string, a JWT, a `kind: Secret`) rather than a
# provider's key format. They are right in production code and wrong almost everywhere else, so their
# hits are kept only in production files, on code lines, with a value that is not a plain identifier.
GENERIC_RULES = {"generic-api-key", "jwt", "jwt-base64", "kubernetes-secret-yaml", "curl-auth-header", "curl-auth-user",
                 "hashicorp-tf-password", "sourcegraph-access-token"}
_NON_PROD_PATH = re.compile(r"(?i)(test|spec|fixture|example|sample|mock|demo|tutorial|storybook|\.stories\.)|(^|/)docs?/")
_DOC_LINE = re.compile(r"^\s*(\*|/\*|//|#|<!--|--|\{/\*)")
# A word or a code identifier (database, Secret, secretName, client-secret), or a host or API group name
# (scheduling.k8s.io): a name, not a credential.
_IDENTIFIER = re.compile(r"[A-Za-z]+(?:[_.-][A-Za-z]+)*|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:io|com|org|net|dev|local|svc|cluster)")
# Formats that only a provider issues: worth reporting even in a test file, since they may be live.
PROVIDER_FORMAT = re.compile(r"(?i)aws|github|gitlab|slack|stripe|openai|anthropic|google|gcp|azure|twilio|sendgrid|npm|pypi|"
                             r"shopify|heroku|digitalocean|hugging ?face|mailgun|square|atlassian")


_CREDENTIAL = re.compile(r"(?i)\b(password|passwd|secret|api_key|apikey|secret_key|access_token|auth_token)\b\s*[:=]\s*"
                         r"['\"](?P<value>[^'\"\s{}$<>]{8,})['\"]")


def non_production(file: str, idx: CodeIndex) -> bool:
    """Tests, fixtures, examples, docs and stories: a credential there is a sample unless it has a provider's format."""
    return bool(_NON_PROD_PATH.search(file)) or file.endswith((".md", ".rst", ".txt")) or \
        (file in idx.files and idx.files[file].non_production)


def _in_block_comment(text: str, line: int) -> bool:
    """True when the line sits inside a /* ... */ comment."""
    offset = sum(len(ln) + 1 for ln in text.splitlines()[: line - 1])
    start = text.rfind("/*", 0, offset + 1)
    return start != -1 and text.find("*/", start) >= offset


def looks_like_identifier(value: str) -> bool:
    return bool(_IDENTIFIER.fullmatch(value.strip("'\" ")))


@dataclass(frozen=True)
class SecretHit:
    file: str
    line: int       # 0: only in the git history, no longer in the current file
    label: str
    source: str     # tool:gitleaks | tool:pattern


@dataclass(frozen=True)
class SecretScan:
    hits: list[SecretHit]
    values: frozenset[str]      # never log or store these
    used_gitleaks: bool


def scan(root: Path, has_history: bool, idx: CodeIndex) -> SecretScan:
    hits: dict[tuple[str, int], SecretHit] = {}
    values = _values_to_mask(idx)
    used_gitleaks = tool("gitleaks") is not None
    for hit, value in _gitleaks(root, has_history, idx) if used_gitleaks else []:
        if hit is not None:
            hits.setdefault((hit.file, hit.line), hit)
        if not looks_like_identifier(value):
            values |= _split(value)
    for label, rx in SECRET_PATTERNS.items():
        for file, line, text in idx.text_search(rx, include_tests=True, limit=40):
            if label == "Hard-coded credential" and not _credential_assignment(file, text, idx):
                continue
            if label == "Private key" and non_production(file, idx):
                continue
            hits.setdefault((file, line), SecretHit(file, line, label, "tool:pattern"))
    for path in filter(ENV_FILE.search, idx.configs):
        for line, text in enumerate(idx.configs[path].splitlines(), 1):
            m = _ENV_SECRET.match(text)
            if m and len(m.group(3)) >= 8 and not PLACEHOLDER.search(m.group(3)) and not re.fullmatch(r"(?i)changethis|secret|password\d*", m.group(3)):
                hits.setdefault((path, line), SecretHit(path, line, f"Real-looking {m.group(1)} in committed {path}", "tool:pattern"))
    return SecretScan(list(hits.values()), frozenset(values), used_gitleaks)


def _credential_assignment(file: str, text: str, idx: CodeIndex) -> bool:
    """`password = "..."` in production code, with a value that is neither a placeholder nor an identifier."""
    m = _CREDENTIAL.search(text)
    if not m or non_production(file, idx) or _DOC_LINE.match(text) or PLACEHOLDER.search(text):
        return False
    return not looks_like_identifier(m.group("value"))


def _split(value: str) -> set[str]:
    """A multi-line value (a private key) is masked line by line, so line numbers stay correct."""
    return {part.strip() for part in value.splitlines() if len(part.strip()) >= 3}


def _values_to_mask(idx: CodeIndex) -> set[str]:
    values: set[str] = set()
    for path, text in idx.configs.items():
        if ENV_FILE.search(path):        # a committed .env holds real values, words included
            values |= {m.group(3) for m in map(_ENV_SECRET.match, text.splitlines()) if m and len(m.group(3)) >= 3}
    for text, is_config in [(f.text, False) for f in idx.files.values()] + [(t, True) for t in idx.configs.values()]:
        values |= {m.group(0) for m in _TOKEN.finditer(text)}
        for rx in (_QUOTED_VALUE, _URL_PASSWORD, *([_PLAIN_VALUE] if is_config else [])):
            values |= {v for m in rx.finditer(text) if not _NOT_A_VALUE.search(v := m.group("value")) and not looks_like_identifier(v)}
        for block in _KEY_BLOCK.findall(text):
            values |= {part for part in _split(block) if len(part) >= 16}
    return values


def _gitleaks(root: Path, has_history: bool, idx: CodeIndex) -> list[tuple[SecretHit | None, str]]:
    """gitleaks hits, placed on the line where the value is *today*. gitleaks reports the line in the commit
    that introduced the value, which after later edits points at unrelated code. A hit is None when it
    should not be reported, but its value is still masked."""
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp) / "gitleaks.json"
        common = ["--report-format", "json", "--report-path", str(report), "--no-banner", "--exit-code", "0"]
        binary = tool("gitleaks") or "gitleaks"
        proc = run_tool([binary, "git" if has_history else "dir", str(root), *common], timeout=240)
        if proc is None or not report.exists():   # gitleaks before 8.19
            run_tool([binary, "detect", "--source", str(root), *common], timeout=240)
        try:
            data = json.loads(report.read_text() or "[]")
        except (OSError, ValueError):
            return []
    return [placed for item in data if (placed := place_gitleaks_hit(item, root, idx)) is not None]


def place_gitleaks_hit(item: dict, root: Path, idx: CodeIndex) -> tuple[SecretHit | None, str] | None:
    """Put one gitleaks result on the line where its value is today, or drop it (hit None) when it is
    a shape-only match outside production code. None: the file is not part of the index."""
    file = item.get("File", "")
    if file.startswith(str(root)):
        file = str(Path(file).relative_to(root))
    if file not in idx.files and file not in idx.configs:
        return None
    value = item.get("Secret", "")
    label = item.get("Description") or item.get("RuleID", "secret")
    generic = item.get("RuleID", "") in GENERIC_RULES
    text = idx.files[file].text if file in idx.files else idx.configs[file]
    first = (value.strip().splitlines() or [""])[0]
    lines = text.splitlines()
    line = next((i for i, ln in enumerate(lines, 1) if first and first in ln), 0)
    if generic and (not line or non_production(file, idx) or _DOC_LINE.match(lines[line - 1]) or _in_block_comment(text, line)
                    or looks_like_identifier(value) or PLACEHOLDER.search(value)):
        return None, value
    if non_production(file, idx) and not PROVIDER_FORMAT.search(item.get("RuleID", "") + " " + label):
        return None, value      # a private key or password in a test fixture is generated for the test
    if not line:
        commit = str(item.get("Commit", ""))[:7]
        label = f"{label} (in git history{', commit ' + commit if commit else ''})"
    return SecretHit(file, line, label, "tool:gitleaks"), value


class Masker:
    """Replaces known secret values in any text. Never changes the number of lines."""

    def __init__(self, values: Iterable[str]):
        strong, weak = [], []
        for v in sorted(set(values), key=len, reverse=True):
            # A short or purely alphabetic value ("production") may also be an ordinary word,
            # so it is only replaced where it is used as a value: after = or :, or in quotes.
            (strong if len(v) >= 12 and not v.isalpha() else weak).append(re.escape(v))
        parts = []
        if strong:
            parts.append("|".join(strong))
        if weak:
            parts.append(rf"(?:(?<=[=:'\"])|(?<=[=:] ))(?:{'|'.join(weak)})(?![\w-])")
        self._rx = re.compile("|".join(parts)) if parts else None

    @staticmethod
    def _cover(m: re.Match) -> str:
        value = m.group(0)
        return f"{value[:4]}****" if len(value) >= 20 else "****"   # a hint of which key it is, for long ones only

    def mask(self, text: str) -> str:
        return self._rx.sub(self._cover, text) if self._rx else text

    def mask_tree(self, node: Any) -> Any:
        """Mask every string inside nested dicts and lists."""
        if isinstance(node, str):
            return self.mask(node)
        if isinstance(node, dict):
            return {self.mask_tree(k): self.mask_tree(v) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [self.mask_tree(v) for v in node]
        return node
