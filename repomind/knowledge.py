"""Knowledge index: hybrid retrieval over code chunks.

Chunks are structural (one per Python function/class, fixed windows for other
languages and configs). Retrieval combines BM25 lexical scores with a symbol
match boost and a one-hop expansion along the dependency graph, so an agent
asking about "authentication" gets the auth functions and the modules that
import them. Used to assemble focused context for the LLM review stage.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from .intelligence import CodeIndex
from .secret_scan import ENV_FILE

_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_WINDOW = 60


def tokenize(text: str) -> list[str]:
    out: list[str] = []
    for tok in _TOKEN.findall(text):
        low = tok.lower()
        out.append(low)
        # split snake_case and camelCase so "getUserToken" matches "token"
        parts = re.findall(r"[a-z]+|[A-Z][a-z]*|[0-9]+", tok)
        if len(parts) > 1:
            out += [p.lower() for p in parts if len(p) > 2]
    return out


@dataclass
class Chunk:
    id: int
    file: str
    start: int
    end: int
    symbol: str
    text: str


class KnowledgeIndex:
    def __init__(self, idx: CodeIndex):
        self.idx = idx
        self.chunks: list[Chunk] = []
        self._build_chunks()
        self._tf = [Counter(tokenize(c.text + " " + c.symbol + " " + c.file)) for c in self.chunks]
        self._len = [sum(tf.values()) for tf in self._tf]
        self._avg = (sum(self._len) / len(self._len)) if self._len else 1.0
        df: Counter = Counter()
        for tf in self._tf:
            df.update(tf.keys())
        n = len(self.chunks)
        self._idf = {t: math.log(1 + (n - d + 0.5) / (d + 0.5)) for t, d in df.items()}

    def _add(self, file: str, start: int, end: int, symbol: str, lines: list[str]) -> None:
        text = "\n".join(lines[start - 1:end])
        if text.strip():
            self.chunks.append(Chunk(len(self.chunks), file, start, end, symbol, text))

    def _build_chunks(self) -> None:
        covered: dict[str, list[tuple[int, int]]] = {}
        top_level = sorted(
            [(f.file, f.lineno, f.end_lineno, f.qualname) for f in self.idx.functions if "." not in f.qualname]
            + [(c.file, c.lineno, c.end_lineno, c.name) for c in self.idx.classes], key=lambda t: (t[0], t[1]))
        for file, start, end, name in top_level:
            if any(s <= start <= e for s, e in covered.get(file, [])):
                continue
            lines = self.idx.files[file].lines
            # Split very large classes into windows so a chunk stays focused.
            for s in range(start, end + 1, _WINDOW * 2):
                self._add(file, s, min(end, s + _WINDOW * 2 - 1), name, lines)
            covered.setdefault(file, []).append((start, end))
        for sf in self.idx.files.values():
            if sf.is_generated:
                continue
            lines = sf.lines
            spans = covered.get(sf.path, [])
            # Remaining module-level code (imports, routes, config) in windows.
            for s in range(1, len(lines) + 1, _WINDOW):
                e = min(len(lines), s + _WINDOW - 1)
                if spans and all(any(a <= ln <= b for a, b in spans) for ln in range(s, e + 1)):
                    continue
                self._add(sf.path, s, e, "", lines)
        for path, text in self.idx.configs.items():
            if ENV_FILE.search(path):
                continue  # nothing to review in it but credentials
            if path.endswith((".md", ".rst", ".txt", ".json")) and not path.lower().startswith("readme"):
                continue
            lines = text.splitlines()
            for s in range(1, len(lines) + 1, _WINDOW):
                self._add(path, s, min(len(lines), s + _WINDOW - 1), "", lines)

    def search(self, query: str, k: int = 12, expand: bool = True) -> list[Chunk]:
        q = tokenize(query)
        if not q or not self.chunks:
            return []
        k1, b = 1.5, 0.75
        scores: list[tuple[float, int]] = []
        qset = set(q)
        for i, tf in enumerate(self._tf):
            s = 0.0
            for t in qset:
                f = tf.get(t)
                if f:
                    s += self._idf.get(t, 0) * f * (k1 + 1) / (f + k1 * (1 - b + b * self._len[i] / self._avg))
            if s:
                sym = self.chunks[i].symbol.lower()
                if sym and any(t in sym for t in qset):
                    s *= 1.5          # structural boost: query names the symbol
                if self.idx.files.get(self.chunks[i].file, None) and self.idx.files[self.chunks[i].file].non_production:
                    s *= 0.6
                scores.append((s, i))
        scores.sort(reverse=True)
        picked = [self.chunks[i] for _, i in scores[:k]]
        if expand and picked:
            # Graph expansion: include the best chunk of files the top hits import.
            seen_files = {c.file for c in picked}
            neighbours = set()
            for c in picked[:3]:
                neighbours |= self.idx.graph.get(c.file, set())
            for _s, i in scores[k:]:
                c = self.chunks[i]
                if c.file in neighbours and c.file not in seen_files:
                    picked.append(c)
                    seen_files.add(c.file)
                if len(picked) >= k + 3:
                    break
        return picked

    def context(self, queries: list[str], budget_chars: int, k: int = 10) -> str:
        """Concatenate the best chunks for several queries, numbered by line, within a budget.

        Queries take turns: every query's best chunk is placed before any query's
        second, so a small budget still covers all of an agent's questions. A chunk
        that does not fit is skipped and smaller ones after it are still tried.
        """
        ranked = [self.search(q, k=k) for q in queries]
        seen: set[int] = set()
        parts: list[str] = []
        used = 0
        for rank in range(max(map(len, ranked), default=0)):
            for chunks in ranked:
                if rank >= len(chunks) or chunks[rank].id in seen:
                    continue
                c = chunks[rank]
                seen.add(c.id)
                numbered = "\n".join(f"{c.start + i:5d} | {line}" for i, line in enumerate(c.text.splitlines()))
                block = f"<file path=\"{c.file}\" lines=\"{c.start}-{c.end}\">\n{numbered}\n</file>\n"
                if used + len(block) > budget_chars:
                    continue
                parts.append(block)
                used += len(block)
        return "".join(parts)
