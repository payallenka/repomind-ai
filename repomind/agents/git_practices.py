"""Git and development practices agent.

Reads commit history only to evaluate how the code evolved: message quality,
change granularity, use of pull requests, and whether tests evolve with code.
It deliberately does not reward raw commit counts, and it never infers whether
code was AI-generated: history alone cannot show that.
"""

from __future__ import annotations

import re
import statistics
import subprocess

from ..models import AgentResult, Severity
from .base import Agent, AuditContext, scale

CONVENTIONAL = re.compile(r"^(feat|fix|docs|style|refactor|perf|test|tests|build|ci|chore|revert)(\([^)]+\))?!?:\s")
GENERIC = re.compile(r"^(update|updates|fix|fixes|fixed|wip|changes|change|commit|minor|stuff|test|.|initial commit|first commit|"
                     r"update readme\.md|add files via upload|asdf|temp|tmp|misc|save|done|final)\s*\.?$", re.I)
NOISE = re.compile(r"(lock\.json|\.lock$|yarn\.lock|pnpm-lock|poetry\.lock|uv\.lock|\.min\.|dist/|\.ipynb$|\.svg$|\.csv$)")


class GitAgent(Agent):
    name = "git"
    category = "git_practices"

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        if not ctx.repo.has_history:
            for p in ("commit_messages", "commit_granularity", "collaboration", "test_evolution"):
                res.assess(p, None, "No git history available.")
            return
        try:
            raw = subprocess.run(["git", "log", "--no-color", "--pretty=format:@@@%H\x1f%ae\x1f%at\x1f%P\x1f%s", "--numstat"],
                                 cwd=ctx.repo.path, capture_output=True, text=True, errors="replace", timeout=120).stdout
        except (OSError, subprocess.TimeoutExpired):
            raw = ""
        commits = []
        for block in raw.split("@@@")[1:]:
            lines = block.strip("\n").splitlines()
            head = lines[0].split("\x1f")
            if len(head) < 5:
                continue
            files, added = [], 0
            for ln in lines[1:]:
                parts = ln.split("\t")
                if len(parts) == 3:
                    files.append(parts[2])
                    if parts[0].isdigit() and not NOISE.search(parts[2]):
                        added += int(parts[0]) + int(parts[1])
            commits.append({"sha": head[0], "author": head[1], "ts": int(head[2]), "merge": len(head[3].split()) > 1,
                            "subject": head[4], "files": files, "changed": added})
        shallow = (ctx.repo.path / ".git" / "shallow").exists()
        res.facts.update(commits_analysed=len(commits), shallow_clone=shallow,
                         authors=len({c["author"] for c in commits}),
                         ai_authorship="not assessed: commit history cannot establish whether code was AI-generated")
        if not commits:
            for p in ("commit_messages", "commit_granularity", "collaboration", "test_evolution"):
                res.assess(p, None, "No commits.")
            return
        span_days = (commits[0]["ts"] - commits[-1]["ts"]) / 86400
        res.facts["span_days"] = round(span_days, 1)

        own = [c for c in commits if not c["merge"]]
        subjects = [c["subject"] for c in own]
        conventional = sum(bool(CONVENTIONAL.match(s)) for s in subjects)
        generic = [c for c in own if GENERIC.match(c["subject"].strip())]
        short = sum(len(s) < 12 for s in subjects)
        good = (len(subjects) - len(generic) - short * 0.5) / max(1, len(subjects))
        res.assess("commit_messages", min(100, 100 * good + 10 * (conventional / max(1, len(subjects)) > 0.5)),
                   f"{len(subjects)} non-merge commits: {len(generic)} generic messages, {short} under 12 characters, "
                   f"{conventional} follow Conventional Commits.")
        if len(generic) > max(3, 0.25 * len(subjects)):
            res.find("commit_messages", f"{len(generic)} commits have uninformative messages", Severity.low,
                     "Messages such as 'update' or 'fix' make history impossible to search or bisect: e.g. "
                     + ", ".join(f"'{c['subject']}'" for c in generic[:4]) + ".",
                     "Describe what changed and why, optionally using Conventional Commits.", confidence=0.95)

        sizes = [c["changed"] for c in own if c["changed"]]
        if sizes:
            giant = [c for c in own if c["changed"] > 2000]
            med = statistics.median(sizes)
            # A single huge commit holding most of the code means history shows no incremental development.
            largest_share = max(sizes) / max(1, sum(sizes))
            res.assess("commit_granularity", min(scale(med, 120, 800), scale(len(giant) / len(own), 0.03, 0.3), scale(largest_share, 0.3, 0.9)),
                       f"Median change {med:.0f} lines; {len(giant)} commits over 2000 lines; largest commit is {largest_share:.0%} of all changes.")
            if largest_share > 0.7 and len(own) > 1:
                big = max(own, key=lambda c: c["changed"])
                res.find("commit_granularity", "Most of the code arrived in a single commit", Severity.info,
                         f"Commit {big['sha'][:8]} ('{big['subject'][:60]}') contains {largest_share:.0%} of all changed lines, so "
                         "the history does not show how the design evolved. This says nothing about who or what wrote the code.",
                         "Commit in small, reviewable steps.", confidence=0.9)
        else:
            res.assess("commit_granularity", None, "No line statistics.")

        merges = [c for c in commits if c["merge"]]
        prs = [c for c in merges if re.search(r"Merge pull request|Merge branch|\(#\d+\)", c["subject"])] + \
              [c for c in own if re.search(r"\(#\d+\)$", c["subject"])]
        authors = res.facts["authors"]
        res.assess("collaboration", min(100, 40 + 40 * min(1.0, len(prs) / max(1, len(commits) * 0.15)) + (10 if authors > 1 else 0) +
                                       (10 if any(p.startswith(".github/") and re.search(r"(pull_request_template|CODEOWNERS|CONTRIBUTING)", p, re.I) for p in ctx.idx.configs) else 0)),
                   f"{len(prs)} pull-request merges; {authors} contributors.")

        touch_src = [c for c in own if any(re.search(r"\.(py|js|ts|tsx|go|java|rb|rs)$", f) and not re.search(r"test|spec", f) for f in c["files"])]
        with_tests = [c for c in touch_src if any(re.search(r"(test|spec)", f, re.I) for f in c["files"])]
        if touch_src:
            ratio = len(with_tests) / len(touch_src)
            res.assess("test_evolution", min(100, 30 + 140 * ratio), f"{len(with_tests)} of {len(touch_src)} code-changing commits also change tests.")
        else:
            res.assess("test_evolution", None, "No code-changing commits.")
