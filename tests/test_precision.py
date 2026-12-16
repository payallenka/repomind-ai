"""Each test pins one cause of a false alarm found by auditing real repositories
(see evals/realworld.yaml), so the same mistake cannot come back unnoticed."""

from pathlib import Path

import pytest

from repomind.agents.backend import BackendAgent
from repomind.agents.base import AuditContext, ci_runs_tests
from repomind.agents.code_quality import CodeQualityAgent
from repomind.agents.documentation import DocumentationAgent
from repomind.agents.security import SecurityAgent
from repomind.classifier import classify
from repomind.config import Settings
from repomind.ingestion import Repository, _read_manifests
from repomind.intelligence import build_index
from repomind.knowledge import KnowledgeIndex
from repomind.models import AgentResult
from repomind.rubric import load_rubric
from repomind.secret_scan import Masker, _values_to_mask, place_gitleaks_hit, scan

ROOT = Path(__file__).resolve().parent.parent


def j(*parts):
    """Join at run time, so this file holds nothing a secret scanner would report."""
    return "".join(parts)


def ctx_for(tmp_path: Path, files: dict[str, str]) -> AuditContext:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    settings = Settings()
    repo = Repository(url=str(tmp_path), path=tmp_path, name="t")
    _read_manifests(repo)
    idx = build_index(tmp_path, settings)
    return AuditContext(repo=repo, idx=idx, classification=classify(repo, idx), knowledge=KnowledgeIndex(idx),
                        rubric=load_rubric(settings.rubric_path), settings=settings)


def run(agent, ctx) -> AgentResult:
    res = AgentResult(agent=agent.name, category=agent.category)
    agent.analyse(ctx, res)
    return res


# ---- secrets ---------------------------------------------------------------

def test_a_field_name_map_is_not_a_credential(tmp_path):
    ctx = ctx_for(tmp_path, {"src/Resource.tsx": "const names = {\n  secret: 'secretName',\n  password: 'passwordField',\n};\n"})
    assert not [h for h in scan(tmp_path, False, ctx.idx).hits if h.source == "tool:pattern"]


def test_test_passwords_are_not_reported(tmp_path):
    ctx = ctx_for(tmp_path, {"tests/test_login.py": f"password = '{j('Pa55', 'word1!')}'\n"})
    assert not scan(tmp_path, False, ctx.idx).hits


def test_a_production_credential_is_still_reported(tmp_path):
    ctx = ctx_for(tmp_path, {"app/settings.py": f"api_key = '{j('9fQ2', 'x81Lm0Pz')}'\n"})
    assert [h.file for h in scan(tmp_path, False, ctx.idx).hits] == ["app/settings.py"]


def gitleaks_item(file, value, rule="generic-api-key", line=25):
    return {"File": file, "Secret": value, "RuleID": rule, "Description": "Generic API Key", "StartLine": line, "Commit": "abcdef123"}


def test_a_gitleaks_hit_is_placed_where_the_value_is_today(tmp_path):
    value = j("ghp_", "A" * 36)
    ctx = ctx_for(tmp_path, {"src/a.ts": "import x from './x';\n\nconst t = '" + value + "';\n"})
    hit, _ = place_gitleaks_hit(gitleaks_item("src/a.ts", value, rule="github-pat", line=1), tmp_path, ctx.idx)
    assert hit.line == 3


def test_a_shape_only_hit_that_left_the_file_is_dropped(tmp_path):
    ctx = ctx_for(tmp_path, {"src/a.ts": "import type PodGroup from './podGroup';\n"})
    hit, value = place_gitleaks_hit(gitleaks_item("src/a.ts", j("k8", "s9Lq0vX2mN")), tmp_path, ctx.idx)
    assert hit is None and value          # not reported, still masked


def test_a_provider_key_that_left_the_file_is_reported_from_history(tmp_path):
    ctx = ctx_for(tmp_path, {"src/a.py": "x = 1\n"})
    hit, _ = place_gitleaks_hit(gitleaks_item("src/a.py", j("AKIA", "QWERTYUIOPASDFGH"), rule="aws-access-token"), tmp_path, ctx.idx)
    assert hit.line == 0 and "in git history" in hit.label


@pytest.mark.parametrize("file,line,value", [
    ("src/routes/auth.route.js", " *   refreshToken: {jwt}", j("eyJhbGciOiJIUzI1NiJ9", ".eyJzdWIiOiIxMjM0In0", ".abcdefghijklmn")),
    ("charts/app/templates/secret.yaml", "kind: Secret", "Secret"),
    ("src/components/EditButton.test.tsx", "data: {{ token: '{jwt}' }}", j("cHJl", "dGVuZC10b2tlbg==")),
])
def test_shape_only_hits_in_docs_tests_or_on_words_are_dropped(tmp_path, file, line, value):
    ctx = ctx_for(tmp_path, {file: "x\n" + line.format(jwt=value) + "\n"})
    hit, _ = place_gitleaks_hit(gitleaks_item(file, value), tmp_path, ctx.idx)
    assert hit is None


def test_words_are_not_masked(tmp_path):
    (tmp_path / "values.yaml").write_text("kind: Secret\nsecretName: database\n")
    values = _values_to_mask(build_index(tmp_path, Settings()))
    assert Masker(values).mask("database (requires one of: database)") == "database (requires one of: database)"


# ---- security rules ----------------------------------------------------------

def titles(res: AgentResult) -> list[str]:
    return [f.title for f in res.findings]


def test_js_yaml_load_is_not_unsafe_deserialization(tmp_path):
    ctx = ctx_for(tmp_path, {"src/load.ts": "import yaml from 'js-yaml';\nexport const parse = (s: string) => yaml.load(s);\n"})
    assert "Unsafe deserialization" not in titles(run(SecurityAgent(), ctx))


@pytest.mark.parametrize("call,flagged", [("yaml.load(s)", True), ("yaml.load(s, Loader=yaml.SafeLoader)", False),
                                          ("yaml.load(s, Loader=yaml.CSafeLoader)", False), ("pickle.loads(s)", True)])
def test_python_deserialization(tmp_path, call, flagged):
    ctx = ctx_for(tmp_path, {"app/load.py": f"import pickle\nimport yaml\n\ndef parse(s):\n    return {call}\n"})
    assert ("Unsafe deserialization" in titles(run(SecurityAgent(), ctx))) is flagged


@pytest.mark.parametrize("path,flagged", [("Dockerfile", True), ("frontend/Dockerfile.playwright", False), ("tests/Dockerfile", False)])
def test_root_container_rule_skips_test_images(tmp_path, path, flagged):
    ctx = ctx_for(tmp_path, {path: "FROM python:3.12\nCMD [\"python\"]\n", "app.py": "x = 1\n"})
    assert ("Container runs as root" in titles(run(SecurityAgent(), ctx))) is flagged


def test_a_scratch_image_is_not_running_as_root(tmp_path):
    ctx = ctx_for(tmp_path, {"Dockerfile": "FROM golang:1.22 AS build\nFROM scratch\nCOPY --from=build /app /app\n"})
    assert "Container runs as root" not in titles(run(SecurityAgent(), ctx))


# ---- classification -----------------------------------------------------------

def test_a_declared_but_unused_agent_framework_is_not_a_multi_agent_system(tmp_path):
    ctx = ctx_for(tmp_path, {"package.json": '{"dependencies": {"@langchain/langgraph": "1.0.0", "react": "18.0.0"}}',
                             "src/app.tsx": "import React from 'react';\nexport const App = () => null;\n"})
    assert "multi_agent" not in ctx.traits and "genai" not in ctx.traits


def test_an_imported_agent_framework_is(tmp_path):
    ctx = ctx_for(tmp_path, {"package.json": '{"dependencies": {"@langchain/langgraph": "1.0.0"}}',
                             "src/graph.ts": "import { StateGraph } from '@langchain/langgraph';\nexport const g = new StateGraph({});\n"})
    assert "multi_agent" in ctx.traits


def test_the_word_embed_is_not_retrieval(tmp_path):
    files = {f"cmd/f{i}.go": "package cmd\n\n//go:embed static\nvar embedded string\n// embeds the UI\n" for i in range(3)}
    assert "rag" not in ctx_for(tmp_path, files).traits


# ---- code quality ----------------------------------------------------------------

def test_identical_import_lists_and_docstrings_are_not_duplication(tmp_path):
    imports = "import {\n  Dialog,\n  DialogClose,\n  DialogContent,\n  DialogDescription,\n  DialogFooter,\n  DialogHeader,\n  DialogTitle,\n} from '@/components/ui/dialog';\n"
    doc = '    """Sign a value.\n\n    The secret key should be random.\n    Never commit it.\n    Rotate it yearly.\n    Keep it long.\n    Keep it safe.\n    """\n'
    ctx = ctx_for(tmp_path, {"a/Add.tsx": imports + "export const Add = () => 1;\n", "a/Edit.tsx": imports + "export const Edit = () => 2;\n",
                             "p/one.py": "def one():\n" + doc + "    return 1\n", "p/two.py": "def two():\n" + doc + "    return 2\n"})
    assert ctx.idx.duplicates == []


def test_identical_logic_is_duplication(tmp_path):
    body = "".join(f"    total = total + item.price * {i}\n" for i in range(8))
    ctx = ctx_for(tmp_path, {"a.py": "def a(item, total):\n" + body + "    return total\n", "b.py": "def b(item, total):\n" + body + "    return total\n"})
    assert ctx.idx.duplicates


def test_a_parse_with_a_default_is_not_a_swallowed_error(tmp_path):
    code = "def ts(raw):\n    value = None\n    try:\n        value = int(raw)\n    except Exception:\n        pass\n    return value\n"
    assert "Exception silently swallowed" not in titles(run(CodeQualityAgent(), ctx_for(tmp_path, {"a.py": code})))


def test_a_swallowed_side_effect_is_still_reported(tmp_path):
    code = "def save(db, row):\n    try:\n        db.insert(row)\n    except Exception:\n        pass\n"
    assert "Exception silently swallowed" in titles(run(CodeQualityAgent(), ctx_for(tmp_path, {"a.py": code})))


def test_python_metrics_do_not_speak_for_a_typescript_repository(tmp_path):
    ts = "".join(f"export function f{i}(a: number): number {{\n  return a + {i};\n}}\n" for i in range(60))
    res = run(CodeQualityAgent(), ctx_for(tmp_path, {"src/lib.ts": ts, "scripts/tool.py": "def BadName():\n    return 1\n"}))
    assert res.assessments["naming"].score is None
    assert "Non-conventional name: BadName" not in titles(res)


def test_one_empty_catch_in_a_large_codebase_is_not_a_zero(tmp_path):
    good = "".join(f"export function f{i}() {{\n  try {{ run({i}); }} catch (e) {{ log(e); }}\n}}\n" for i in range(40))
    res = run(CodeQualityAgent(), ctx_for(tmp_path, {"src/a.ts": good + "export function g() {\n  try { run(); } catch (e) {}\n}\n"}))
    assert res.assessments["exception_handling"].score > 80


# ---- ci, backend, docs ------------------------------------------------------------

def test_travis_ci_counts_as_ci(tmp_path):
    ctx = ctx_for(tmp_path, {".travis.yml": "language: node_js\nscript:\n  - yarn test\n", "src/a.js": "module.exports = 1;\n"})
    assert ci_runs_tests(ctx.idx)


def test_a_make_target_that_runs_go_test_counts(tmp_path):
    ctx = ctx_for(tmp_path, {".github/workflows/t.yml": "jobs:\n  t:\n    steps:\n      - run: make test\n",
                             "Makefile": "test:\n\t$(GO) test ./...\n", "main.go": "package main\n"})
    assert ci_runs_tests(ctx.idx)


def test_express_auth_middleware_protects_a_route(tmp_path):
    routes = ("const router = express.Router();\nrouter.post('/send-verification-email', auth(), controller.send);\n"
              "router.post('/logout', validate(logout), controller.logout);\n")
    ctx = ctx_for(tmp_path, {"package.json": '{"dependencies": {"express": "4.0.0", "passport": "1.0.0"}}', "src/routes/auth.route.js": routes})
    assert not [t for t in titles(run(BackendAgent(), ctx)) if t.startswith("State-changing endpoint")]


def test_a_router_mounted_only_in_development_is_not_public(tmp_path):
    ctx = ctx_for(tmp_path, {
        "app/api/routes/private.py": "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.post('/users/')\ndef create_user(body: dict):\n    return body\n",
        "app/api/routes/items.py": "from fastapi import APIRouter, Depends\nrouter = APIRouter()\n\n@router.post('/items/')\ndef create(user=Depends(get_current_user)):\n    return 1\n",
        "app/api/main.py": "from app.api.routes import items, private\n\napi_router.include_router(items.router)\n"
                           "if settings.ENVIRONMENT == 'local':\n    api_router.include_router(private.router)\n",
    })
    assert not [t for t in titles(run(BackendAgent(), ctx)) if t.startswith("State-changing endpoint")]


def test_readme_code_block_comments_are_not_headings_and_commands_count(tmp_path):
    readme = "# Lib\n\nA library.\n\n```\npip install lib\n# this is a comment\n```\n\n## Usage\n\nCall it.\n"
    res = run(DocumentationAgent(), ctx_for(tmp_path, {"README.md": readme, "lib.py": "def f():\n    return 1\n"}))
    assert not [t for t in titles(res) if t.startswith("README is missing")]


# ---- second round --------------------------------------------------------------------

def test_a_paginated_query_is_not_unbounded(tmp_path):
    from repomind.agents.performance import PerformanceAgent
    code = ("def list_items(session, skip, limit):\n    statement = select(Item).offset(skip).limit(limit)\n"
            "    return session.exec(statement).all()\n")
    ctx = ctx_for(tmp_path, {"app/items.py": code, "requirements.txt": "sqlmodel\n"})
    assert not [t for t in titles(run(PerformanceAgent(), ctx)) if t.startswith("Unbounded result set")]


def test_a_document_database_needs_no_migrations(tmp_path):
    from repomind.agents.database import DatabaseAgent
    ctx = ctx_for(tmp_path, {"package.json": '{"dependencies": {"mongoose": "8.0.0", "express": "4.0.0"}}',
                             "src/models/user.js": "const mongoose = require('mongoose');\nmodule.exports = mongoose.model('User', new mongoose.Schema({}));\n"})
    ctx.classification.traits.add("database")
    res = run(DatabaseAgent(), ctx)
    assert "No schema migrations" not in titles(res) and res.assessments["migrations"].score is None


def test_a_sample_token_inside_a_block_comment_is_dropped(tmp_path):
    value = j("Zm9v", "OmJhcg==")
    text = f"package main\n\n/* example curl\n   curl -H 'Authorization: Basic {value}' localhost\n*/\nfunc main() {{}}\n"
    ctx = ctx_for(tmp_path, {"basic/main.go": text})
    hit, _ = place_gitleaks_hit(gitleaks_item("basic/main.go", value, rule="curl-auth-header"), tmp_path, ctx.idx)
    assert hit is None


def test_a_private_key_in_a_test_fixture_is_dropped(tmp_path):
    header = j("-----BEGIN ", "RSA PRIVATE KEY-----")
    ctx = ctx_for(tmp_path, {"pkg/exec/exec_test.go": f"package exec\n\nvar key = `{header}\nMIIB\n`\n"})
    assert not scan(tmp_path, False, ctx.idx).hits
    hit, _ = place_gitleaks_hit(gitleaks_item("pkg/exec/exec_test.go", header, rule="private-key"), tmp_path, ctx.idx)
    assert hit is None


def test_an_api_group_name_is_not_a_key(tmp_path):
    group = j("scheduling", ".k8s.io")
    ctx = ctx_for(tmp_path, {"src/status.tsx": f"const POD_GROUP_API_GROUP = '{group}';\n"})
    hit, _ = place_gitleaks_hit(gitleaks_item("src/status.tsx", group), tmp_path, ctx.idx)
    assert hit is None


def test_require_lines_are_not_duplication(tmp_path):
    head = "".join(f"const m{i} = require('m{i}');\n" for i in range(8))
    ctx = ctx_for(tmp_path, {"a.js": head + "run(1);\n", "b.js": head + "run(2);\n"})
    assert ctx.idx.duplicates == []


def test_identifier_check_is_linear_on_long_values():
    import time

    from repomind.secret_scan import looks_like_identifier
    started = time.monotonic()
    looks_like_identifier("a" * 5000 + "!")
    assert time.monotonic() - started < 1
