"""Code intelligence engine.

Builds a single in-memory index of the repository that every agent reads from:
source files, Python ASTs and symbols, per-function cyclomatic complexity, an
internal module dependency graph (Python and JS/TS), import cycles and
structural duplication.
"""

from __future__ import annotations

import ast
import hashlib
import os
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from .config import Settings
from .ingestion import SKIP_DIRS

LANGUAGES = {
    ".py": "python", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".java": "java", ".kt": "kotlin", ".rs": "rust",
    ".rb": "ruby", ".php": "php", ".cs": "csharp", ".cpp": "cpp", ".cc": "cpp", ".c": "c", ".h": "c",
    ".swift": "swift", ".scala": "scala", ".sql": "sql", ".ipynb": "notebook",
}
CONFIG_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml",
                "Makefile", "Procfile", ".env.example", ".dockerignore", ".gitignore", "nginx.conf"}
CONFIG_EXT = {".yml", ".yaml", ".toml", ".ini", ".cfg", ".json", ".md", ".rst", ".txt", ".conf", ".tf", ".env", ".sh", ".prisma", ".hcl"}
GENERATED = re.compile(r"(\.min\.(js|css)$|_pb2\.py$|\.pb\.go$|/migrations/versions/|/alembic/versions/|/generated/|/components/ui/)")   # components/ui: shadcn's vendored primitives
EXAMPLE_PATH = re.compile(r"(^|/)(examples?|samples?|demos?|docs?|tutorials?|playground|sandbox|benchmarks?)(/|$)"
                          r"|(^|/)[^/]*\b(demo|examples?|tutorial|playground)\b[^/]*\.ipynb$", re.I)
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|e2e|cypress|playwright)(/|$)|(^|/)(test_[^/]+|[^/]+_test\.(py|go)|[^/]+\.(test|spec)\.[jt]sx?)$"
                       r"|(^|/)(__mocks__|__fixtures__|fixtures?|\.storybook)/|\.stories\.[jt]sx?$|(^|/)story_?[Hh]elpers?\.[jt]sx?$")


@dataclass
class SourceFile:
    path: str
    lang: str
    text: str
    is_test: bool = False
    is_generated: bool = False
    is_example: bool = False

    @property
    def non_production(self) -> bool:
        """Tests, examples, docs and demos: analysed, but not judged as the product."""
        return self.is_test or self.is_example

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()

    @property
    def loc(self) -> int:
        n = 0
        for line in self.text.splitlines():
            s = line.strip()
            if s and not s.startswith(("#", "//", "/*", "*")):
                n += 1
        return n


@dataclass
class PyFunction:
    name: str
    qualname: str
    file: str
    lineno: int
    end_lineno: int
    complexity: int
    n_args: int
    is_async: bool
    has_docstring: bool
    annotation_ratio: float
    decorators: list[str]
    is_method: bool

    @property
    def length(self) -> int:
        return self.end_lineno - self.lineno + 1


@dataclass
class PyClass:
    name: str
    file: str
    lineno: int
    end_lineno: int
    n_methods: int
    bases: list[str]
    has_docstring: bool


@dataclass
class DuplicateBlock:
    a_file: str
    a_line: int
    b_file: str
    b_line: int
    length: int


@dataclass
class CodeIndex:
    root: Path
    files: dict[str, SourceFile] = field(default_factory=dict)
    configs: dict[str, str] = field(default_factory=dict)          # rel path -> text (yaml, Dockerfile, ...)
    py_ast: dict[str, ast.Module] = field(default_factory=dict)
    py_parse_errors: list[str] = field(default_factory=list)
    functions: list[PyFunction] = field(default_factory=list)
    classes: list[PyClass] = field(default_factory=list)
    imports: dict[str, set[str]] = field(default_factory=dict)      # file -> external/internal module names
    graph: dict[str, set[str]] = field(default_factory=dict)        # internal file -> internal files it imports
    cycles: list[list[str]] = field(default_factory=list)
    duplicates: list[DuplicateBlock] = field(default_factory=list)
    duplicated_lines: int = 0
    referenced_names: set[str] = field(default_factory=set)
    language_loc: dict[str, int] = field(default_factory=dict)
    skipped_files: int = 0
    truncated: bool = False

    # ---- convenience views -------------------------------------------------
    def source_files(self, lang: str | None = None, include_tests: bool = False) -> list[SourceFile]:
        return [f for f in self.files.values()
                if (include_tests or not f.non_production) and not f.is_generated and (lang is None or f.lang == lang)]

    def test_files(self) -> list[SourceFile]:
        return [f for f in self.files.values() if f.is_test]

    @property
    def total_loc(self) -> int:
        return sum(self.language_loc.values())

    @property
    def primary_language(self) -> str:
        return max(self.language_loc, key=self.language_loc.get) if self.language_loc else "unknown"

    def text_search(self, pattern: str | re.Pattern, include_tests: bool = False, include_configs: bool = True,
                    limit: int = 50) -> list[tuple[str, int, str]]:
        """Regex search across source (and config) files -> [(file, line, text)]."""
        rx = re.compile(pattern) if isinstance(pattern, str) else pattern
        out: list[tuple[str, int, str]] = []
        corpora: list[tuple[str, str]] = [(f.path, f.text) for f in self.files.values()
                                          if (include_tests or not f.non_production) and not f.is_generated]
        if include_configs:
            corpora += [(p, t) for p, t in self.configs.items()
                        if include_tests or not (EXAMPLE_PATH.search(p) or TEST_PATH.search(p) or p.endswith((".md", ".rst", ".txt")))]
        for path, text in corpora:
            if not rx.search(text):
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    out.append((path, i, line.strip()[:240]))
                    if len(out) >= limit:
                        return out
        return out

    def has(self, pattern: str, **kw) -> bool:
        return bool(self.text_search(pattern, limit=1, **kw))

    def snippet(self, path: str, line: int, context: int = 0) -> str:
        text = self.files[path].text if path in self.files else self.configs.get(path, "")
        lines = text.splitlines()
        lo, hi = max(0, line - 1 - context), min(len(lines), line + context)
        return "\n".join(lines[lo:hi])


# --------------------------------------------------------------------------
# Building the index
# --------------------------------------------------------------------------

def build_index(root: Path, settings: Settings) -> CodeIndex:
    idx = CodeIndex(root=root)
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d in {".github", ".circleci", ".gitlab"})
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            rel = PurePosixPath(full.relative_to(root)).as_posix()
            if full.is_symlink():
                continue
            ext = full.suffix.lower()
            lang = LANGUAGES.get(ext)
            is_config = fname in CONFIG_NAMES or fname.startswith(("Dockerfile", ".env")) or ext in CONFIG_EXT
            if not lang and not is_config:
                continue
            try:
                size = full.stat().st_size
            except OSError:
                continue
            if size > settings.max_file_kb * 1024:
                idx.skipped_files += 1
                continue
            count += 1
            if count > settings.max_files:
                idx.truncated = True
                break
            try:
                text = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if lang == "notebook":
                text = _notebook_source(text)
                lang = "python"
            if lang:
                sf = SourceFile(path=rel, lang=lang, text=text, is_test=bool(TEST_PATH.search(rel)),
                                is_generated=bool(GENERATED.search("/" + rel)), is_example=bool(EXAMPLE_PATH.search(rel)))
                idx.files[rel] = sf
                if not sf.is_generated:
                    idx.language_loc[lang] = idx.language_loc.get(lang, 0) + sf.loc
            else:
                idx.configs[rel] = text
        if idx.truncated:
            break

    _analyse_python(idx)
    _build_graph(idx)
    prod = {p for p, f in idx.files.items() if not f.non_production}
    # Largest first, then by path: set order varies between processes, and a report must not.
    idx.cycles = sorted(_find_cycles({k: v & prod for k, v in idx.graph.items() if k in prod}), key=lambda c: (-len(c), c))
    _find_duplicates(idx)
    return idx


def _notebook_source(raw: str) -> str:
    import json
    try:
        cells = json.loads(raw)["cells"]
        return "\n\n".join("".join(c["source"]) for c in cells if isinstance(c, dict) and c.get("cell_type") == "code" and c.get("source"))
    except (ValueError, TypeError, KeyError, RecursionError):
        return ""  # not a notebook, whatever its extension says


# ---- Python ---------------------------------------------------------------

_BRANCH_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.With, ast.AsyncWith,
                 ast.IfExp, ast.Assert, ast.comprehension, ast.match_case)


def cyclomatic_complexity(node: ast.AST) -> int:
    """McCabe complexity of a function body (nested functions excluded)."""
    score = 1
    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(n, _BRANCH_NODES) and not isinstance(n, (ast.With, ast.AsyncWith)):
            score += 1
        elif isinstance(n, ast.BoolOp):
            score += len(n.values) - 1
        stack.extend(ast.iter_child_nodes(n))
    return score


def decorator_name(d: ast.expr) -> str:
    try:
        return ast.unparse(d)
    except Exception:  # pragma: no cover - unparse failure on odd nodes
        return ""


def _analyse_python(idx: CodeIndex) -> None:
    for sf in idx.files.values():
        if sf.lang != "python" or sf.is_generated:
            continue
        try:
            tree = ast.parse(sf.text, filename=sf.path)
        except (SyntaxError, ValueError, RecursionError, MemoryError):  # the last two: nesting too deep for the parser
            idx.py_parse_errors.append(sf.path)
            continue
        idx.py_ast[sf.path] = tree
        mods: set[str] = set()
        for node in _runtime_module_imports(tree):
            if isinstance(node, ast.Import):
                mods |= {a.name for a in node.names}
            else:
                base = "." * node.level + (node.module or "")
                mods.add(base)
                mods |= {f"{base}.{a.name}" if base.strip(".") or node.level else a.name for a in node.names}
        for node in ast.walk(tree):
            if isinstance(node, ast.Name):
                idx.referenced_names.add(node.id)
            elif isinstance(node, ast.Attribute):
                idx.referenced_names.add(node.attr)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value.isidentifier():
                idx.referenced_names.add(node.value)  # getattr / __all__ / string dispatch
        idx.imports[sf.path] = mods
        _collect_symbols(idx, sf.path, tree)


def _runtime_module_imports(tree: ast.Module) -> list[ast.Import | ast.ImportFrom]:
    """Imports executed when the module loads: excludes function-level (lazy) imports and
    `if TYPE_CHECKING:` blocks, which cannot create import-time cycles."""
    out: list[ast.Import | ast.ImportFrom] = []

    def visit(stmts: list[ast.stmt]) -> None:
        for s in stmts:
            if isinstance(s, (ast.Import, ast.ImportFrom)):
                out.append(s)
            elif isinstance(s, ast.If):
                test = ast.unparse(s.test)
                if "TYPE_CHECKING" not in test:
                    visit(s.body)
                visit(s.orelse)
            elif isinstance(s, (ast.Try, ast.With)):
                visit(s.body)
                for h in getattr(s, "handlers", []):
                    visit(h.body)
                visit(getattr(s, "orelse", []))
                visit(getattr(s, "finalbody", []))
    visit(tree.body)
    return out


def _collect_symbols(idx: CodeIndex, path: str, tree: ast.Module) -> None:
    def visit(node: ast.AST, prefix: str, in_class: bool) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = child.args
                all_args = [a for a in args.posonlyargs + args.args + args.kwonlyargs if a.arg not in {"self", "cls"}]
                annotated = sum(1 for a in all_args if a.annotation is not None) + (1 if child.returns else 0)
                ratio = annotated / (len(all_args) + 1)
                idx.functions.append(PyFunction(
                    name=child.name, qualname=f"{prefix}{child.name}", file=path, lineno=child.lineno,
                    end_lineno=child.end_lineno or child.lineno, complexity=cyclomatic_complexity(child),
                    n_args=len(all_args), is_async=isinstance(child, ast.AsyncFunctionDef),
                    has_docstring=ast.get_docstring(child) is not None, annotation_ratio=ratio,
                    decorators=[decorator_name(d) for d in child.decorator_list], is_method=in_class))
                visit(child, f"{prefix}{child.name}.", False)
            elif isinstance(child, ast.ClassDef):
                methods = [c for c in child.body if isinstance(c, (ast.FunctionDef, ast.AsyncFunctionDef))]
                idx.classes.append(PyClass(
                    name=child.name, file=path, lineno=child.lineno, end_lineno=child.end_lineno or child.lineno,
                    n_methods=len(methods), bases=[decorator_name(b) for b in child.bases],
                    has_docstring=ast.get_docstring(child) is not None))
                visit(child, f"{prefix}{child.name}.", True)
            else:
                visit(child, prefix, in_class)
    visit(tree, "", False)


# ---- dependency graph -----------------------------------------------------

# Static runtime imports only: `import type` is erased at compile time and `import()` loads lazily,
# so neither can create a load-time cycle.
_JS_IMPORT = re.compile(r"""(?:\bimport\s+(?!type\s)[^'"]*?\bfrom\s*|\brequire\s*\(\s*|\bimport\s+)['"]([^'"]+)['"]""")


def _module_name(path: str) -> str:
    p = PurePosixPath(path)
    parts = list(p.with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _build_graph(idx: CodeIndex) -> None:
    # Python: map every dotted suffix of a module path to its file, so both
    # "pkg.mod" and "src.pkg.mod" style imports resolve.
    by_module: dict[str, str] = {}
    for path in idx.py_ast:
        parts = _module_name(path).split(".")
        for i in range(len(parts)):
            by_module.setdefault(".".join(parts[i:]), path)

    for path, mods in idx.imports.items():
        edges: set[str] = set()
        pkg_parts = _module_name(path).split(".")
        if not path.endswith("__init__.py"):
            pkg_parts = pkg_parts[:-1]
        for mod in mods:
            name = mod
            if mod.startswith("."):
                level = len(mod) - len(mod.lstrip("."))
                base = pkg_parts[: len(pkg_parts) - (level - 1)] if level > 1 else pkg_parts
                name = ".".join([*base, mod.lstrip(".")]).strip(".")
            parts = name.split(".")
            for i in range(len(parts), 0, -1):
                target = by_module.get(".".join(parts[:i]))
                if target:
                    if target != path:
                        edges.add(target)
                    break
        idx.graph[path] = edges

    # JS / TS relative imports.
    js_files = {p for p, f in idx.files.items() if f.lang in {"javascript", "typescript"}}
    for path in js_files:
        edges = set()
        base = PurePosixPath(path).parent
        for spec in _JS_IMPORT.findall(idx.files[path].text):
            if not spec.startswith("."):
                continue
            target = os.path.normpath((base / spec).as_posix())
            for cand in (target, *(target + e for e in (".ts", ".tsx", ".js", ".jsx", ".mjs")),
                         *(f"{target}/index{e}" for e in (".ts", ".tsx", ".js", ".jsx"))):
                if cand in js_files:
                    edges.add(cand)
                    break
        idx.graph[path] = edges


def _find_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Tarjan's strongly connected components; returns components larger than one node."""
    index_of: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    out: list[list[str]] = []
    counter = 0

    for start in graph:
        if start in index_of:
            continue
        work = [(start, iter(sorted(graph.get(start, ()))))]
        index_of[start] = low[start] = counter
        counter += 1
        stack.append(start)
        on_stack.add(start)
        while work:
            node, it = work[-1]
            advanced = False
            for nxt in it:
                if nxt not in index_of:
                    index_of[nxt] = low[nxt] = counter
                    counter += 1
                    stack.append(nxt)
                    on_stack.add(nxt)
                    work.append((nxt, iter(sorted(graph.get(nxt, ())))))
                    advanced = True
                    break
                if nxt in on_stack:
                    low[node] = min(low[node], index_of[nxt])
            if advanced:
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == index_of[node]:
                comp = []
                while True:
                    w = stack.pop()
                    on_stack.discard(w)
                    comp.append(w)
                    if w == node:
                        break
                if len(comp) > 1:
                    out.append(sorted(comp))
    return out


# ---- duplication ----------------------------------------------------------

_WINDOW = 6
_TRIVIAL = re.compile(r"^(import |from |package |#|//|/?\*|(const|let|var) [\w{}:, ]+ = require\(|[)\]}{(]+[,;]?$|else:|try:|pass$|return$|\"\"\"|''')")
# A bare name in a list (an import or export list, an enum) or a quoted Go import path: shared shape, not shared logic.
_LIST_ITEM = re.compile(r"^(\.\.\.)?[\w$.]+,?$|^\w+\s*:\s*\w+,?$|^\w*\s*\"[^\"]*\"$")
_SKIPPED_BLOCK = re.compile(
    r"/\*.*?\*/"                                                    # block comments, including JSDoc
    r"|^\s*import\b[^;]{0,3000}?\bfrom\s*['\"][^'\"\n]+['\"]"        # JS/TS imports, single or multi-line
    r"|^\s*export\s*\{[^}]{0,3000}\}"                                  # export { a, b }
    r"|^\s*module\.exports\s*=\s*\{[^}]{0,3000}\}"                     # module.exports = { a, b }
    r"|^\s*import\s*\([^)]{0,3000}\)",                                  # Go import ( ... )
    re.S | re.M)


def _skipped_lines(sf: SourceFile, tree: ast.AST | None) -> set[int]:
    """Lines that repeat across files without being duplicated logic: comments, docstrings,
    import and export lists, and typing overload stubs."""
    skip: set[int] = set()
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                skip.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
            elif isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                skip.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))     # docstrings
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
                    decorator_name(d).rsplit(".", 1)[-1] == "overload" for d in node.decorator_list):
                first = min([d.lineno for d in node.decorator_list] + [node.lineno])
                skip.update(range(first, (node.end_lineno or node.lineno) + 1))
    elif sf.lang != "python":
        for m in _SKIPPED_BLOCK.finditer(sf.text):
            start = sf.text.count("\n", 0, m.start()) + 1
            skip.update(range(start, start + m.group(0).count("\n") + 1))
    return skip


def _find_duplicates(idx: CodeIndex) -> None:
    seen: dict[str, tuple[str, int]] = {}
    dup_lines: set[tuple[str, int]] = set()
    pairs: dict[tuple[str, str], DuplicateBlock] = {}
    for sf in idx.source_files():
        skip = _skipped_lines(sf, idx.py_ast.get(sf.path))
        norm: list[tuple[int, str]] = []
        for i, line in enumerate(sf.text.splitlines(), 1):
            s = re.sub(r"\s+", " ", line.strip())
            if i not in skip and len(s) > 3 and not _TRIVIAL.match(s) and not _LIST_ITEM.match(s):
                norm.append((i, s))
        for k in range(len(norm) - _WINDOW + 1):
            window = norm[k:k + _WINDOW]
            h = hashlib.md5("\n".join(s for _, s in window).encode()).hexdigest()
            here = (sf.path, window[0][0])
            if h in seen and seen[h] != here:
                other = seen[h]
                if other[0] == sf.path and abs(other[1] - here[1]) < _WINDOW:
                    continue
                for ln, _ in window:
                    dup_lines.add((sf.path, ln))
                key = (other[0], sf.path)
                if key not in pairs:
                    pairs[key] = DuplicateBlock(other[0], other[1], sf.path, here[1], _WINDOW)
                else:
                    pairs[key].length += 1
            else:
                seen.setdefault(h, here)
    idx.duplicated_lines = len(dup_lines)
    idx.duplicates = sorted(pairs.values(), key=lambda d: -d.length)[:50]


def fan_in(idx: CodeIndex) -> dict[str, int]:
    counts: dict[str, int] = defaultdict(int)
    for edges in idx.graph.values():
        for t in edges:
            counts[t] += 1
    return counts
