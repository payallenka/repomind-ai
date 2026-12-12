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


@dataclass(frozen=True)
class SecretHit:
    file: str
    line: int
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
        hits[(hit.file, hit.line)] = hit
        values |= _split(value)
    for label, rx in SECRET_PATTERNS.items():
        for file, line, text in idx.text_search(rx, include_tests=True, limit=40):
            if label != "Hard-coded credential" or not PLACEHOLDER.search(text):
                hits.setdefault((file, line), SecretHit(file, line, label, "tool:pattern"))
    for path in filter(ENV_FILE.search, idx.configs):
        for line, text in enumerate(idx.configs[path].splitlines(), 1):
            m = _ENV_SECRET.match(text)
            if m and len(m.group(3)) >= 8 and not PLACEHOLDER.search(m.group(3)) and not re.fullmatch(r"(?i)changethis|secret|password\d*", m.group(3)):
                hits.setdefault((path, line), SecretHit(path, line, f"Real-looking {m.group(1)} in committed {path}", "tool:pattern"))
    return SecretScan(list(hits.values()), frozenset(values), used_gitleaks)


def _split(value: str) -> set[str]:
    """A multi-line value (a private key) is masked line by line, so line numbers stay correct."""
    return {part.strip() for part in value.splitlines() if len(part.strip()) >= 3}


def _values_to_mask(idx: CodeIndex) -> set[str]:
    values: set[str] = set()
    for text, is_config in [(f.text, False) for f in idx.files.values()] + [(t, True) for t in idx.configs.values()]:
        values |= {m.group(0) for m in _TOKEN.finditer(text)}
        for rx in (_QUOTED_VALUE, _URL_PASSWORD, *([_PLAIN_VALUE] if is_config else [])):
            values |= {m.group("value") for m in rx.finditer(text) if not _NOT_A_VALUE.search(m.group("value"))}
        for block in _KEY_BLOCK.findall(text):
            values |= {part for part in _split(block) if len(part) >= 16}
    return values


def _gitleaks(root: Path, has_history: bool, idx: CodeIndex) -> list[tuple[SecretHit, str]]:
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
    out = []
    for item in data:
        file = item.get("File", "")
        if file.startswith(str(root)):
            file = str(Path(file).relative_to(root))
        if file in idx.files or file in idx.configs:
            label = item.get("Description") or item.get("RuleID", "secret")
            out.append((SecretHit(file, int(item.get("StartLine", 1)), label, "tool:gitleaks"), item.get("Secret", "")))
    return out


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
