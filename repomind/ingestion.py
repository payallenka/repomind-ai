"""Repository ingestion: validated clone, size limits, manifests, README."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from .config import Settings

GITHUB_URL = re.compile(r"^https://github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)(?:\.git)?/?$")


class IngestionError(Exception):
    pass


@dataclass
class Repository:
    url: str
    path: Path
    name: str
    commit: str = ""
    branch: str = ""
    has_history: bool = False
    readme: str = ""
    readme_path: str = ""
    dependencies: dict[str, set[str]] = field(default_factory=dict)   # ecosystem -> package names
    manifests: list[str] = field(default_factory=list)
    lockfiles: list[str] = field(default_factory=list)
    package_names: set[str] = field(default_factory=set)   # names this repo publishes itself
    publishes_package: bool = False

    @property
    def all_dependencies(self) -> set[str]:
        out: set[str] = set()
        for deps in self.dependencies.values():
            out |= deps
        return out


def validate_source(source: str, settings: Settings) -> str:
    source = source.strip()
    if GITHUB_URL.match(source):
        return source
    if settings.allow_local_paths and Path(source).expanduser().is_dir():
        return str(Path(source).expanduser().resolve())
    raise IngestionError("Provide a public GitHub repository URL like https://github.com/owner/repo")


def _git(args: list[str], cwd: Path | None = None, timeout: int = 60) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_ASKPASS": "/bin/true"}
    try:
        proc = subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        raise IngestionError(f"Reading the repository took longer than {timeout} seconds. "
                             "It may be too large, or GitHub may be slow; try again later.") from exc
    if proc.returncode != 0:
        err = proc.stderr.strip()
        # GitHub answers the same way for a private repository and a missing one, so say both.
        if "Repository not found" in err or "Authentication failed" in err or "could not read Username" in err:
            raise IngestionError("Repository not found. Check the URL; if the repository is private, make it public "
                                 "or audit a local copy with the command line.")
        raise IngestionError(err[-500:] or f"git {args[0]} failed")
    return proc.stdout


USER_AGENT = "RepoMind (+https://github.com/payallenka/repomind-ai)"
NOT_FOUND = ("Repository not found. Check the URL; if the repository is private, make it public "
             "or audit a local copy with the command line.")


def _http(url: str, timeout: int) -> urllib.response.addinfourl:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        return urllib.request.urlopen(req, timeout=timeout)  # noqa: S310 - fixed https hosts only
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            raise IngestionError(NOT_FOUND) from exc
        raise IngestionError(f"GitHub answered {exc.code}; try again later") from exc
    except (urllib.error.URLError, TimeoutError) as exc:
        raise IngestionError(f"Could not reach GitHub: {exc}") from exc


def parse_head(advertisement: bytes) -> tuple[str, str]:
    """(commit, branch) of HEAD from git's smart-HTTP ref advertisement (pkt-line format)."""
    for raw in advertisement.split(b"\n"):
        line = raw.decode("utf-8", "replace")
        m = re.search(r"([0-9a-f]{40}) HEAD\x00(.*)", line)
        if m:
            branch = re.search(r"symref=HEAD:refs/heads/(\S+)", m.group(2))
            return m.group(1), branch.group(1) if branch else ""
    raise IngestionError("The repository is empty or has no default branch")


def _download_archive(owner: str, name: str, dest: Path, settings: Settings) -> tuple[str, str]:
    """Fetch the default branch at one commit as a tarball, for hosts without git. No history comes with it,
    so checks that need history are reported as not assessable."""
    with _http(f"https://github.com/{owner}/{name}.git/info/refs?service=git-upload-pack", 30) as r:
        commit, branch = parse_head(r.read(1_000_000))
    limit = settings.max_repo_mb * 1024 * 1024
    with tempfile.TemporaryFile() as tmp:
        with _http(f"https://codeload.github.com/{owner}/{name}/tar.gz/{commit}", settings.clone_timeout_s) as r:
            size = 0
            while chunk := r.read(1 << 20):
                size += len(chunk)
                if size > limit:
                    raise IngestionError(f"Repository archive is above the {settings.max_repo_mb} MB limit")
                tmp.write(chunk)
        tmp.seek(0)
        extract_archive(tmp, dest, limit)
    return commit, branch


def extract_archive(fileobj, dest: Path, limit_bytes: int) -> None:
    """Unpack a GitHub tarball into dest, dropping its top-level folder. The "data" filter refuses absolute
    paths, paths that climb out of dest, device files and links that point outside."""
    dest.mkdir(parents=True, exist_ok=True)
    total = 0
    with tarfile.open(fileobj=fileobj, mode="r:gz") as tar:
        members = []
        for m in tar:
            parts = Path(m.name).parts
            if len(parts) < 2 or Path(m.name).is_absolute() or ".." in parts:
                continue                    # the global header, or a name trying to leave the repository
            total += max(m.size, 0)
            if total > limit_bytes:
                raise IngestionError(f"Repository is above the {limit_bytes // (1024 * 1024)} MB limit")
            m.name = str(Path(*parts[1:]))
            if m.islnk() or m.issym():
                m.linkname = m.linkname if not m.islnk() else str(Path(*Path(m.linkname).parts[1:]))
            members.append(m)
        tar.extractall(dest, members=members, filter=_keep_safe)


def _keep_safe(member: tarfile.TarInfo, path: str) -> tarfile.TarInfo | None:
    """Skip, rather than fail on, members the "data" filter refuses (a link out of the repository, say)."""
    try:
        return tarfile.data_filter(member, path)
    except tarfile.FilterError:
        return None


def _dir_size_mb(path: Path) -> float:
    total = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += (Path(root) / f).lstat().st_size
            except OSError:
                pass
    return total / (1024 * 1024)


def _copy_local(source: Path, dest: Path, settings: Settings) -> None:
    """Copy a local checkout, leaving out the workspace so a copy never descends into itself."""
    skip_names = shutil.ignore_patterns("node_modules", ".venv", "venv", "__pycache__")
    skip_paths = {dest.resolve(), settings.workspace_dir.resolve()}

    def ignore(directory: str, names: list[str]) -> set[str]:
        return set(skip_names(directory, names)) | {n for n in names if (Path(directory) / n).resolve() in skip_paths}

    shutil.copytree(source, dest, symlinks=True, ignore=ignore)


def _drop_unsafe_links(root: Path) -> None:
    """Remove symbolic links that could make a later step read outside the repository.

    A repository can ship README.md as a link to any path on this machine. Only
    links to regular files inside the repository are kept; directory links are
    always removed because they can also form endless loops.
    """
    base = root.resolve()
    for directory, dirs, files in os.walk(root):
        for name in dirs + files:
            path = Path(directory) / name
            if not path.is_symlink():
                continue
            try:
                target = path.resolve(strict=True)
                safe = target.is_file() and target.is_relative_to(base)
            except (OSError, RuntimeError):  # broken link or link loop
                safe = False
            if not safe:
                path.unlink()


def clone(source: str, dest: Path, settings: Settings) -> Repository:
    source = validate_source(source, settings)
    if dest.exists():
        shutil.rmtree(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)

    commit = branch = ""
    if source.startswith("https://") and not shutil.which("git"):
        m = GITHUB_URL.match(source)
        name = m.group("repo")  # type: ignore[union-attr]
        commit, branch = _download_archive(m.group("owner"), name, dest, settings)  # type: ignore[union-attr]
    elif source.startswith("https://"):
        # Hooks disabled, only https allowed, no credential prompts, bounded history.
        _git(["-c", "core.hooksPath=/dev/null", "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
              "clone", "--quiet", "--single-branch", "--no-tags", f"--depth={settings.clone_depth}",
              source, str(dest)], timeout=settings.clone_timeout_s)
        name = GITHUB_URL.match(source).group("repo")  # type: ignore[union-attr]
    else:
        _copy_local(Path(source), dest, settings)
        name = Path(source).name
    _drop_unsafe_links(dest)

    size = _dir_size_mb(dest)
    if size > settings.max_repo_mb:
        shutil.rmtree(dest, ignore_errors=True)
        raise IngestionError(f"Repository is {size:.0f} MB, above the {settings.max_repo_mb} MB limit")

    repo = Repository(url=source, path=dest, name=name, commit=commit, branch=branch)
    if (dest / ".git").exists():
        try:
            repo.commit = _git(["rev-parse", "HEAD"], cwd=dest).strip()
            repo.branch = _git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=dest).strip()
            repo.has_history = True
        except IngestionError:
            pass
    _read_readme(repo)
    _read_manifests(repo)
    return repo


def _read_readme(repo: Repository) -> None:
    for cand in sorted(repo.path.iterdir(), key=lambda p: p.name.lower()):
        if cand.is_file() and cand.name.lower().startswith("readme"):
            repo.readme = cand.read_text(encoding="utf-8", errors="replace")[:200_000]
            repo.readme_path = cand.name
            return


_REQ_LINE = re.compile(r"^\s*([A-Za-z0-9_.\-\[\]]+)")
LOCKFILES = {"poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "package-lock.json", "yarn.lock",
             "pnpm-lock.yaml", "bun.lockb", "Cargo.lock", "go.sum", "Gemfile.lock", "composer.lock"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".tox",
             ".mypy_cache", ".pytest_cache", "site-packages", "vendor", "third_party", ".next", "target"}


def _norm(name: str) -> str:
    return re.sub(r"\[.*\]", "", name).strip().lower().replace("_", "-")


def _read_manifests(repo: Repository) -> None:
    py: set[str] = set()
    js: set[str] = set()
    other: set[str] = set()
    for root, dirs, files in os.walk(repo.path):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        rel_root = Path(root).relative_to(repo.path)
        if len(rel_root.parts) > 3 or any(re.fullmatch(r"(examples?|samples?|demos?|docs?|tests?|tutorials?|benchmarks?|fixtures?)", part, re.I) for part in rel_root.parts):
            continue
        for f in files:
            p = Path(root) / f
            rel = str(rel_root / f)
            try:
                if f in LOCKFILES:
                    repo.lockfiles.append(rel)
                if re.fullmatch(r"requirements.*\.(txt|in)", f):
                    repo.manifests.append(rel)
                    for line in p.read_text(errors="replace").splitlines():
                        line = line.split("#")[0].strip()
                        if line and not line.startswith("-"):
                            m = _REQ_LINE.match(line)
                            if m:
                                py.add(_norm(m.group(1)))
                elif f == "pyproject.toml":
                    repo.manifests.append(rel)
                    data = tomllib.loads(p.read_text(errors="replace"))
                    proj = data.get("project", {})
                    own = proj.get("name") or data.get("tool", {}).get("poetry", {}).get("name")
                    if own:
                        repo.package_names.add(_norm(own))
                        repo.publishes_package = repo.publishes_package or len(rel_root.parts) == 0
                    specs = list(proj.get("dependencies", []))
                    for extra in proj.get("optional-dependencies", {}).values():
                        specs += extra
                    for group in data.get("dependency-groups", {}).values():
                        specs += [s for s in group if isinstance(s, str)]
                    for spec in specs:
                        m = _REQ_LINE.match(spec)
                        if m:
                            py.add(_norm(m.group(1)))
                    poetry = data.get("tool", {}).get("poetry", {})
                    for sect in ("dependencies", "dev-dependencies"):
                        py |= {_norm(k) for k in poetry.get(sect, {}) if k.lower() != "python"}
                    for grp in poetry.get("group", {}).values():
                        py |= {_norm(k) for k in grp.get("dependencies", {})}
                elif f == "setup.py":
                    repo.manifests.append(rel)
                    for m in re.finditer(r"['\"]([A-Za-z0-9_.\-]+)\s*(?:[<>=!~].*?)?['\"]", p.read_text(errors="replace")):
                        py.add(_norm(m.group(1)))
                elif f == "Pipfile":
                    repo.manifests.append(rel)
                    data = tomllib.loads(p.read_text(errors="replace"))
                    for sect in ("packages", "dev-packages"):
                        py |= {_norm(k) for k in data.get(sect, {})}
                elif f == "package.json":
                    repo.manifests.append(rel)
                    data = json.loads(p.read_text(errors="replace"))
                    if data.get("name"):
                        repo.package_names.add(str(data["name"]).lower())
                        if len(rel_root.parts) == 0 and not data.get("private") and (data.get("main") or data.get("exports") or data.get("module")):
                            repo.publishes_package = True
                    for sect in ("dependencies", "devDependencies", "peerDependencies"):
                        js |= {k.lower() for k in (data.get(sect) or {})}
                elif f in {"go.mod", "Cargo.toml", "pom.xml", "build.gradle", "Gemfile", "composer.json"}:
                    repo.manifests.append(rel)
                    other |= {m.lower() for m in re.findall(r"[A-Za-z0-9_.\-/]+", p.read_text(errors="replace"))[:2000]}
            except (OSError, ValueError, TypeError, AttributeError, RecursionError):
                continue  # not valid, or valid but not shaped like a manifest (a list, a number, endless nesting)
    py -= repo.package_names
    js -= repo.package_names
    if py:
        repo.dependencies["python"] = py
    if js:
        repo.dependencies["javascript"] = js
    if other:
        repo.dependencies["other"] = other
