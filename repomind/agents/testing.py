"""Testing and reliability agent.

Static analysis of the test suite, plus (when the sandbox is enabled) an
actual run of the Python test suite in an isolated container. The LLM layer
can additionally generate reproduction tests for suspected bugs; that happens
in the verification engine, which owns the sandbox for reproduction.
"""

from __future__ import annotations

import ast
import re

from .. import sandbox
from ..models import AgentResult, Kind, Severity, Status
from .base import Agent, AuditContext, call_name, ci_runs_tests, scale
from .base import ci_files as ci_files_of


class TestingAgent(Agent):
    name = "testing"
    category = "testing"

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx, deps = ctx.idx, ctx.repo.all_dependencies
        tests = idx.test_files()
        src_loc = sum(f.loc for f in idx.source_files())
        test_loc = sum(f.loc for f in tests)
        n_test_funcs = sum(1 for f in idx.functions if idx.files[f.file].is_test and f.name.startswith("test"))
        n_test_funcs += sum(len(re.findall(r"\b(it|test)\(\s*['\"`]", f.text)) for f in tests if f.lang in {"javascript", "typescript"})
        res.facts.update(test_files=len(tests), test_functions=n_test_funcs, test_loc=test_loc, source_loc=src_loc)

        if not tests:
            res.assess("test_presence", 5, "No test files found.")
            res.find("test_presence", "No automated tests", Severity.high,
                     "The repository has no test suite, so regressions are only caught by users.",
                     "Start with tests for the core business logic and the most-used endpoints; run them in CI.",
                     kind=Kind.absence, confidence=0.95)
            for p in ("test_ratio", "test_types", "edge_cases"):
                res.assess(p, 0, "No tests.")
        else:
            res.assess("test_presence", min(100, 50 + 3 * n_test_funcs), f"{len(tests)} test files with {n_test_funcs} test cases.")
            ratio = test_loc / max(1, src_loc)
            res.assess("test_ratio", scale(ratio, 0.8, 0.05), f"Test code is {ratio:.0%} of application code ({test_loc}/{src_loc} LOC).")
            joined = "\n".join(f.text for f in tests)
            kinds = {
                "unit": bool(tests),
                "integration": bool(re.search(r"TestClient|test_client|supertest|testcontainers|httpx\.AsyncClient|pytest\.mark\.integration|@SpringBootTest|database_url|fixture.*(db|session)", joined)),
                "e2e": bool(re.search(r"playwright|cypress|selenium|puppeteer|webdriver", joined + " ".join(deps))),
            }
            res.facts["test_kinds"] = [k for k, v in kinds.items() if v]
            res.assess("test_types", 40 + 30 * kinds["integration"] + 30 * kinds["e2e"],
                       "Test levels: " + ", ".join(k for k, v in kinds.items() if v) + ".")
            edge = len(re.findall(r"pytest\.raises|assertRaises|parametrize|toThrow|rejects\.|hypothesis|@given|\.each\(|status_code\s*==\s*4\d\d|toHaveStatus\(4\d\d|\.status\)\.toBe\(4\d\d", joined))
            res.assess("edge_cases", min(100, 35 + 5 * edge), f"{edge} error-path, parametrised or property-based tests.")
            asserts = len(re.findall(r"\bassert\b|expect\(|assert\w*\(", joined))
            if n_test_funcs and asserts < n_test_funcs * 0.5:
                res.find("edge_cases", "Tests with few assertions", Severity.low,
                         f"{n_test_funcs} test cases contain only {asserts} assertions; some tests may only check that code runs.",
                         "Assert on outputs and side effects, including failure paths.", confidence=0.6)

        ci_files = ci_files_of(idx)
        ci_tests = ci_runs_tests(idx)
        res.assess("ci_testing", 92 if ci_tests else (45 if ci_files else 15),
                   "CI runs the tests." if ci_tests else ("CI exists but does not run tests." if ci_files else "No CI configuration."))
        if tests and not ci_tests:
            res.find("ci_testing", "Tests are not run in CI", Severity.medium,
                     "Tests exist but no pipeline runs them on every change, so they drift and break silently.",
                     "Add a CI job that installs dependencies and runs the test suite on every push and pull request.",
                     kind=Kind.absence, confidence=0.85)

        timeouts = idx.text_search(r"timeout\s*=|timeout:\s*\d|AbortSignal\.timeout", include_configs=False, limit=50)
        retries = deps & {"tenacity", "backoff", "retrying", "stamina", "p-retry", "async-retry", "axios-retry"} or idx.has(r"max_retries|retry", include_configs=False)
        degrade = idx.has(r"fallback|circuit|degrad|default_response|except .*Timeout", include_configs=False)
        no_timeout = self._http_without_timeout(ctx)
        res.assess("resilience", 30 + (25 if timeouts else 0) + (25 if retries else 0) + (15 if degrade else 0) - min(20, 5 * len(no_timeout)),
                   f"Timeouts {'set' if timeouts else 'not set'}; retries {'used' if retries else 'not used'}; graceful degradation "
                   f"{'present' if degrade else 'absent'}; {len(no_timeout)} outbound HTTP calls without a timeout.")
        for path, ln, nm in no_timeout[:4]:
            res.find("resilience", f"Outbound call `{nm}` without a timeout", Severity.medium,
                     "requests/httpx calls without a timeout can hang a worker indefinitely when the remote side stalls.",
                     "Pass an explicit timeout and handle the timeout exception.", [ctx.ev(path, ln)], confidence=0.95)

        self._execute(ctx, res, tests)

    def _http_without_timeout(self, ctx: AuditContext) -> list[tuple[str, int, str]]:
        out = []
        for path, tree in ctx.idx.py_ast.items():
            if ctx.idx.files[path].non_production:
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    nm = call_name(node)
                    if re.fullmatch(r"requests\.(get|post|put|patch|delete|head|request)", nm) and not any(k.arg == "timeout" for k in node.keywords):
                        out.append((path, node.lineno, nm))
        return out

    def _execute(self, ctx: AuditContext, res: AgentResult, tests) -> None:
        py_tests = [t for t in tests if t.lang == "python"]
        if not py_tests:
            res.assess("test_execution", None, "Only Python test suites are executed in the sandbox.")
            return
        ok, why = sandbox.available(ctx.settings)
        if not ok:
            res.assess("test_execution", None, f"Not executed: {why}.")
            res.facts["sandbox"] = why
            return
        out = sandbox.run_in_sandbox(ctx.repo.path, "python -m pytest -q -x --timeout=60 -p no:cacheprovider 2>&1 | tail -n 60",
                                     ctx.settings, install_network=True)
        res.facts["test_run_output"] = out.output[-4000:]
        if not out.ran or out.exit_code is None:
            res.assess("test_execution", None, f"Sandbox run failed: {out.reason}")
            return
        m_pass = re.search(r"(\d+) passed", out.output)
        m_fail = re.search(r"(\d+) (failed|error)", out.output)
        passed = int(m_pass.group(1)) if m_pass else 0
        failed = int(m_fail.group(1)) if m_fail else 0
        total = passed + failed
        res.assess("test_execution", (100 * passed / total) if total else 20,
                   f"Sandboxed pytest run: {passed} passed, {failed} failed/errored.", source="sandbox")
        if failed:
            res.find("test_execution", f"{failed} tests fail in a clean environment", Severity.medium,
                     "The test suite does not pass from a fresh install, so it cannot gate changes.",
                     "Fix or quarantine failing tests and pin the environment.", source="sandbox",
                     kind=Kind.runtime, confidence=0.9).status = Status.verified
