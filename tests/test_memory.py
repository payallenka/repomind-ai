"""Memory of past verdicts: exact repeats, precedent judged by the model, and the safety rules
(never delete, quotes must be real, verdicts stay in their workspace)."""

import time

import pytest

from repomind.memory import Case, CaseMemory, apply, case_from_finding, load_seed
from repomind.models import Evidence, Finding, Severity, Status

CODE = {
    ("src/a.py", 10): "    password = 'sample-pass-1'",
    ("src/b.py", 3): "    password = 'sample-pass-1'",
    ("src/c.py", 7): "    token = make_token(user)",
}


def read_code(file, line, context):
    return CODE.get((file, line), "")


def finding(file="src/b.py", line=3, title="Hard-coded credential in src/b.py", agent="security", parameter="secrets",
            severity=Severity.critical) -> Finding:
    return Finding(category="security", parameter=parameter, title=title, severity=severity, description="d",
                   agent=agent, evidence=[Evidence(file=file, line_start=line)], status=Status.verified).ensure_id()


def case(verdict="false", anchor="password = 'sample-pass-1'", repo="other", title="Hard-coded credential in tests/t.py", **kw) -> Case:
    return Case(agent="security", parameter="secrets", title=title, file="tests/t.py", anchor=anchor, code=anchor,
                verdict=verdict, reason="sample value in a fixture", repo=repo, **kw)


def test_an_exact_repeat_of_a_false_alarm_is_downgraded_not_removed():
    findings = [finding()]
    out = apply(findings, CaseMemory([case()]), read_code, llm=None, repo="mine")
    f = findings[0]
    assert len(findings) == 1 and out["downgraded"] == [f.id]
    assert f.severity == Severity.info and f.memory["original_severity"] == "critical"
    assert f.status == Status.potential and "sample value" in f.memory["reason"]


def test_a_confirmed_real_issue_is_kept():
    findings = [finding()]
    apply(findings, CaseMemory([case(verdict="true")]), read_code, llm=None, repo="mine")
    assert findings[0].severity == Severity.critical and findings[0].memory is None


def test_other_checks_and_other_code_do_not_match():
    findings = [finding(file="src/c.py", line=7), finding(agent="code_quality", parameter="naming")]
    apply(findings, CaseMemory([case()]), read_code, llm=None, repo="mine")
    assert all(f.severity == Severity.critical for f in findings)


def test_a_finding_without_code_is_only_remembered_in_its_own_repository():
    absent = lambda: Finding(category="devops", parameter="ci_cd", title="No CI/CD pipeline", severity=Severity.medium,  # noqa: E731
                             description="d", agent="devops").ensure_id()
    past = Case(agent="devops", parameter="ci_cd", title="No CI/CD pipeline", file="", anchor="", code="",
                verdict="false", reason="uses Travis", repo="node-app")
    elsewhere, same = [absent()], [absent()]
    apply(elsewhere, CaseMemory([past]), read_code, llm=None, repo="another-app")
    apply(same, CaseMemory([past]), read_code, llm=None, repo="node-app")
    assert elsewhere[0].severity == Severity.medium and same[0].severity == Severity.info


def test_a_users_newer_verdict_wins_over_the_seed():
    seed = case(verdict="false")
    user = case(verdict="true", source="user", created_at=time.time())
    findings = [finding()]
    apply(findings, CaseMemory([seed, user]), read_code, llm=None, repo="mine")
    assert findings[0].severity == Severity.critical


def test_leave_one_out_ignores_the_repositorys_own_cases():
    findings = [finding()]
    apply(findings, CaseMemory([case(repo="mine")]), read_code, llm=None, repo="mine", exclude_repo="mine")
    assert findings[0].severity == Severity.critical


class FakeLLM:
    def __init__(self, verdict, quote, case_ids=None):
        self.verdict, self.quote, self.case_ids, self.calls = verdict, quote, case_ids, 0

    def judge_with_precedent(self, items):
        self.calls += 1
        return {f.id: {"verdict": self.verdict, "quote": self.quote, "reason": "same kind of fixture value",
                       "case_ids": self.case_ids or [c.id for c, _ in cases]} for f, _, cases in items}


def similar_setup():
    # Not an exact repeat (different value), but the same check on similar code.
    CODE[("src/d.py", 5)] = "    password = 'another-sample-2'"
    past = case(anchor="password = 'sample-pass-1'")
    return [finding(file="src/d.py", line=5)], CaseMemory([past]), past


@pytest.mark.parametrize("verdict,quote,downgraded", [
    ("false_alarm", "password = 'another-sample-2'", True),
    ("false_alarm", "password = 'made-up-line'", False),       # quote not in the code: judgement void
    ("unsure", "password = 'another-sample-2'", False),
    ("real", "password = 'another-sample-2'", False),
])
def test_model_judgement_with_precedent(verdict, quote, downgraded):
    findings, memory, _ = similar_setup()
    llm = FakeLLM(verdict, quote)
    out = apply(findings, memory, read_code, llm=llm, repo="mine")
    assert llm.calls == 1 and out["judged"] == 1
    assert (findings[0].severity == Severity.info) is downgraded


def test_a_judgement_must_cite_a_case_it_was_shown():
    findings, memory, _ = similar_setup()
    apply(findings, memory, read_code, llm=FakeLLM("false_alarm", "password = 'another-sample-2'", case_ids=["invented"]), repo="mine")
    assert findings[0].severity == Severity.critical


def test_no_false_alarm_precedent_means_no_model_call():
    findings, _, _ = similar_setup()
    llm = FakeLLM("false_alarm", "x")
    apply(findings, CaseMemory([case(verdict="true", anchor="password = 'zzz'")]), read_code, llm=llm, repo="mine")
    assert llm.calls == 0


def test_a_failing_model_leaves_the_audit_intact():
    class Broken:
        def judge_with_precedent(self, items):
            raise TimeoutError
    findings, memory, _ = similar_setup()
    out = apply(findings, memory, read_code, llm=Broken(), repo="mine")
    assert findings[0].severity == Severity.critical and out["errors"]


def test_case_from_a_report_finding():
    f = finding().model_dump(mode="json")
    f["evidence"][0]["snippet"] = "    password = '****'\n    other()"
    c = case_from_finding(f, "false", "  fixture value  ", "repo")
    assert c.anchor == "    password = '****'" and c.reason == "fixture value" and c.source == "user"


def test_the_shared_seed_loads_and_has_both_verdicts():
    seed = load_seed()
    assert {c.verdict for c in seed} == {"true", "false"}
    assert len({c.id for c in seed}) == len(seed)
    assert all(c.reason for c in seed)


def test_cases_link_to_the_code_at_the_audited_commit():
    from repomind.memory import repo_link
    assert repo_link("https://github.com/o/r.git", "abc123") == "https://github.com/o/r/tree/abc123"
    assert repo_link("https://github.com/o/r/") == "https://github.com/o/r"
    assert repo_link("/home/me/project", "abc123") == ""          # local checkouts have nothing to link to
    assert all(c.repo_url.startswith("https://github.com/") and "/tree/" in c.repo_url for c in load_seed())
