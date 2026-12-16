import ast
from pathlib import Path

import pytest

from repomind.agents.base import AuditContext
from repomind.agents.genai import GenAIAgent
from repomind.classifier import classify
from repomind.config import Settings
from repomind.critic import critique
from repomind.ingestion import IngestionError, Repository, validate_source
from repomind.intelligence import _find_cycles, build_index, cyclomatic_complexity
from repomind.knowledge import KnowledgeIndex
from repomind.models import AgentResult, Evidence, Finding, Severity, Status
from repomind.rubric import Rubric, load_rubric
from repomind.scoring import MIN_SCORED_LOC, score, strengths
from repomind.verification import verify

ROOT = Path(__file__).resolve().parent.parent


def make_ctx(tmp_path: Path, files: dict[str, str]) -> AuditContext:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    settings = Settings()
    repo = Repository(url=str(tmp_path), path=tmp_path, name="t")
    idx = build_index(tmp_path, settings)
    return AuditContext(repo=repo, idx=idx, classification=classify(repo, idx), knowledge=KnowledgeIndex(idx),
                        rubric=load_rubric(settings.rubric_path), settings=settings)


def test_rubric_weights_sum_to_100():
    r = load_rubric(ROOT / "repomind" / "rubric.yaml")
    assert sum(c.weight for c in r.categories) == 100
    assert len(r.categories) == 12


def test_rubric_rejects_bad_weights():
    with pytest.raises(ValueError):
        Rubric.model_validate({"categories": [{"key": "a", "name": "A", "weight": 50, "parameters": []}]})


def test_cyclomatic_complexity():
    fn = ast.parse("def f(x):\n    if x and x > 1:\n        return 1\n    for i in x:\n        pass\n    return 0\n").body[0]
    assert cyclomatic_complexity(fn) == 4  # 1 + if + and + for


def test_cycle_detection():
    graph = {"a": {"b"}, "b": {"c"}, "c": {"a"}, "d": {"a"}}
    assert _find_cycles(graph) == [["a", "b", "c"]]


def test_source_validation():
    s = Settings()
    s.allow_local_paths = False
    assert validate_source("https://github.com/owner/repo", s) == "https://github.com/owner/repo"
    for bad in ["http://github.com/o/r", "https://github.com/o/r; rm -rf /", "git@github.com:o/r.git", "file:///etc", "/etc"]:
        with pytest.raises(IngestionError):
            validate_source(bad, s)


def test_verification_refutes_hallucinated_quote_and_reanchors(tmp_path):
    ctx = make_ctx(tmp_path, {"app.py": "import os\n\n\ndef run(q):\n    return os.system(q)\n"})
    fake = Finding(category="security", parameter="injection", title="x", severity=Severity.high, description="d",
                   source="llm", evidence=[Evidence(file="app.py", line_start=5, snippet="cursor.execute(query % q)")]).ensure_id()
    moved = Finding(category="security", parameter="injection", title="y", severity=Severity.high, description="d",
                    source="llm", evidence=[Evidence(file="app.py", line_start=1, snippet="    5 | return os.system(q)")]).ensure_id()
    missing = Finding(category="security", parameter="injection", title="z", severity=Severity.high, description="d",
                      source="llm", evidence=[Evidence(file="nope.py", line_start=1, snippet="x")]).ensure_id()
    verify([fake, moved, missing], ctx)
    assert fake.status == Status.refuted
    assert moved.status == Status.potential and moved.evidence[0].line_start == 5
    assert missing.status == Status.refuted


def test_critic_rejects_authorship_claims_and_merges_cross_agent(tmp_path):
    ctx = make_ctx(tmp_path, {"a.py": "x = 1\n"})
    ai = Finding(category="git_practices", parameter="commit_messages", title="Code appears AI-generated",
                 severity=Severity.medium, description="d", agent="git").ensure_id()
    a = Finding(category="security", parameter="injection", title="SQL injection in query", severity=Severity.high,
                description="d", agent="security", source="static", status=Status.verified,
                evidence=[Evidence(file="a.py", line_start=1)]).ensure_id()
    b = Finding(category="security", parameter="injection", title="SQL injection risk", severity=Severity.medium,
                description="d", agent="backend", source="llm", evidence=[Evidence(file="a.py", line_start=2)]).ensure_id()
    out, _ = critique([ai, a, b], ctx)
    assert ai.status == Status.refuted
    assert len([f for f in out if f.category == "security"]) == 1
    assert a.corroborated_by


def test_scoring_redistributes_weight_and_penalises_only_model_findings():
    rubric = load_rubric(ROOT / "repomind" / "rubric.yaml")
    res = AgentResult(agent="code_quality", category="code_quality")
    res.assess("modularity", 80, "r")
    static = Finding(category="code_quality", parameter="modularity", title="t", severity=Severity.critical,
                     description="d", status=Status.verified).ensure_id()
    llm = Finding(category="code_quality", parameter="modularity", title="u", severity=Severity.medium, description="d",
                  source="llm", status=Status.potential, confidence=1.0).ensure_id()
    out = score(rubric, set(), {"code_quality": res}, [static, llm], source_loc=500)
    cq = next(c for c in out["categories"] if c["key"] == "code_quality")
    assert cq["score"] == 80 - 8 * 0.5          # static finding already counted in the base score
    assert cq["effective_weight"] == 100.0      # the only scored category takes all the weight
    assert out["overall"] == cq["score"]
    assert next(c for c in out["categories"] if c["key"] == "ai_engineering")["score"] is None


def test_knowledge_search_finds_symbol(tmp_path):
    ctx = make_ctx(tmp_path, {"auth.py": "def verify_token(token):\n    return token == 'x'\n", "other.py": "def add(a, b):\n    return a + b\n"})
    hits = ctx.knowledge.search("verify token authentication")
    assert hits and hits[0].file == "auth.py"


def genai_result(tmp_path, files) -> AgentResult:
    ctx = make_ctx(tmp_path, files)
    ctx.classification.traits.update({"multi_agent", "genai", "core_ml"})
    res = AgentResult(agent="genai", category="ai_engineering")
    GenAIAgent().analyse(ctx, res)
    return res


def genai_findings(tmp_path, files):
    return [f.title for f in genai_result(tmp_path, files).findings]


def test_agent_loop_limit_is_judged_only_where_agent_code_exists(tmp_path):
    def termination(name, files):
        res = genai_result(tmp_path / name, files)
        assert not [f for f in res.findings if f.parameter == "agent_termination"]   # frameworks stop runaway loops by default
        return res.assessments["agent_termination"].score
    assert termination("declared", {"a.py": "x = 1\n"}) is None
    graph = "from langgraph.graph import StateGraph\n\ng = StateGraph(dict)\n"
    assert termination("used", {"a.py": "import os\n" + graph}) == 65
    assert termination("limited", {"a.py": graph + "g.compile().invoke({}, {'recursion_limit': 10})\n"}) == 88


@pytest.mark.parametrize("args,flagged", [("X, y", True), ("X, y, test_size=0.2", True), ("X, y, random_state=1", False),
                                          ("X, y, shuffle=False", False), ("X, y, **opts", False)])
def test_unseeded_split(tmp_path, args, flagged):
    titles = genai_findings(tmp_path, {"t.py": f"from sklearn.model_selection import train_test_split\n\na = train_test_split({args})\n"})
    assert ("Train/test split is not seeded" in titles) is flagged


@pytest.mark.parametrize("loc,status", [(0, "no_source"), (MIN_SCORED_LOC - 1, "too_small"), (MIN_SCORED_LOC, "scored")])
def test_too_little_code_gets_no_score_at_all(loc, status):
    res = AgentResult(agent="security", category="security")
    res.assess("secrets", 95, "0 secrets found")       # absence of problems, which a few lines cannot show
    out = score(load_rubric(ROOT / "repomind" / "rubric.yaml"), set(), {"security": res}, [], source_loc=loc)
    sec = next(c for c in out["categories"] if c["key"] == "security")
    assert out["score_status"] == status
    if status == "scored":
        assert out["overall"] == sec["score"] == 95 and out["score_reason"] is None
    else:
        assert out["overall"] is None and out["grade"] == "N/A" and sec["score"] is None
        assert out["score_reason"] and sec["reason"].startswith("Not scored")
        assert strengths(out) == []
