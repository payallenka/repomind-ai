# RepoMind AI: autonomous software engineering auditor

[![ci](https://github.com/payallenka/repomind-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/payallenka/repomind-ai/actions/workflows/ci.yml)

RepoMind audits a GitHub repository the way a principal engineer would. It scores code quality, system design,
backend engineering, AI/GenAI engineering, scalability, security, testing, databases, DevOps, git practices,
documentation and innovation, and returns a report with verified findings, code references, an architecture diagram
and prioritised fixes.

Every finding carries its evidence (file, lines, exact source text) and a verification status. Nothing that fails
verification can affect a score.

https://github.com/user-attachments/assets/87ad7761-db37-4ac1-b049-3aa2bf2e8434

**Demo** (2 min 40 s, with narration): the homepage, an audit report, a false alarm marked with its reason, and the
Knowledge page. If the player does not load, [download the video](docs/demo.mp4).

### What it does today

- **12 specialist agents** review a repository in dependency order, using deterministic checks, tools (gitleaks,
  Bandit, AST analysis) and an LLM review that must quote the code it cites.
- **Evidence verification** refutes any citation whose file, lines or quoted code are not in the repository.
- **Scores from a weighted rubric**, with areas that do not apply marked N/A instead of penalised.
- **Memory of human verdicts.** Users mark findings as real issues or false alarms with a reason, and later audits
  recall those verdicts. A matched finding is quietened with the reason, never deleted.
- **A Knowledge page** that shows everything the reviewers work from: remembered cases, what each agent checks, the
  rubric, and the exact instructions and safeguards the model receives.
- **Measured on real code**: 7 public repositories with 156 hand-labelled findings, run as a regression test.
- **Multi-tenant web app** with workspaces, roles, a guest demo account and live progress, packaged with Docker.
  It is free to run on Groq's free tier.

## Pipeline

```mermaid
flowchart TD
    U["<b>User signs in + pastes GitHub URL</b><br/>account, organisation, rate limit"] --> I
    I["<b>1. Repository ingestion</b><br/>validated https clone, hooks off, size limits<br/>README, manifests, lockfiles"] --> C
    C["<b>2. Code intelligence</b><br/>Python AST, symbols, complexity<br/>import graph, cycles, duplication"] --> K
    K["<b>3. Classification</b><br/>backend · GenAI · RAG · multi-agent · ML · library<br/>decides which rubric parts apply"] --> N
    N["<b>4. Knowledge index</b><br/>code chunks per function/class<br/>keyword + symbol + dependency search"] --> P
    P["<b>5. Supervisor plan</b><br/>pick agents, skip N/A categories,<br/>order agents that depend on others"] --> W1

    subgraph AG["6. Specialist agents"]
        W1["<b>Wave 1, in parallel</b><br/>Code quality · Architecture · Backend · GenAI<br/>Security · Testing · Database · DevOps · Git · Docs"]
        W2["<b>Wave 2</b><br/>Performance · Innovation<br/>build on wave 1 facts"]
        W1 -- "shared facts, e.g. model calls<br/>inside request handlers" --> W2
    end
    T["Tools: Bandit · gitleaks · AST checks<br/>optional LLM review per category (Groq / Claude / any OpenAI-compatible)"] -.-> AG

    W2 --> V["<b>7. Evidence verification</b><br/>cited file, lines and quoted code must exist<br/>made-up citations are refuted"]
    V --> CR["<b>8. Critic + memory</b><br/>merge duplicates, cross-agent corroboration<br/>policy rules, LLM challenge<br/>recall past verdicts on similar findings"]
    CR --> R["<b>9. Reproduction (optional)</b><br/>generated test runs in a locked-down<br/>Docker sandbox to prove a bug"]
    R --> S["<b>10. Scoring</b><br/>parameter → category → weighted overall<br/>N/A weight redistributed"]
    S --> D["<b>11. Dashboard report</b><br/>scores, verified findings with code,<br/>architecture diagram, top fixes, limitations"]

    classDef agents fill:#1a0f2b,stroke:#a855f7,color:#fff
    classDef verify fill:#1f1405,stroke:#f59e0b,color:#fff
    classDef out fill:#04170f,stroke:#10b981,color:#fff
    class W1,W2 agents
    class V,CR,R verify
    class D out
```

Agents share one code index and publish facts to each other. For example, the architecture agent finds request
handlers that run model calls inline, and the performance agent, which runs after it, checks whether those calls
also block the event loop. Its finding records the architecture agent as corroboration.

## Using it

The web app is the main way to use RepoMind, and the one covered by browser tests:

1. **Sign in.** Create an account, or use **Guest login** to explore without registering.
2. **Paste a GitHub URL** and run the audit. Progress shows each stage as it runs.
3. **Read the report.** It shows the overall and per-area scores, top fixes, findings with the cited code, an
   architecture diagram, every scored parameter, and what each agent did.
4. **Mark findings.** Under each finding, choose **Real issue** or **False alarm** and give a reason. Your
   workspace's next audits remember it.
5. **Open Knowledge** (top bar) to see the memory, agents, rubric and model instructions. Verdicts you gave can be
   forgotten from there.

## Quick start

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

# Command line
repomind audit https://github.com/owner/repo --out report.json
repomind audit ./some/local/checkout --local

# Web app (homepage at http://127.0.0.1:8000, dashboard at /app, API docs at /api/docs)
repomind serve
```

Or with Docker (includes git and gitleaks):

```bash
docker compose up --build
```

Install [gitleaks](https://github.com/gitleaks/gitleaks) locally for full-history secret scanning. Without it,
RepoMind falls back to its own secret patterns. Bandit is installed as a Python dependency.

### Enabling the LLM review layer

Static analysis runs on every audit at no cost. Set `REPOMIND_LLM=1` to add an evidence-bound LLM review per
category. It scores judgement-only parameters (SOLID, design trade-offs, prompt engineering, differentiation), adds
findings, and runs an adversarial critic pass over serious model findings. Every model finding must quote the code it
cites; the verification engine refutes any quote that is not in the file.

The default provider is **Groq's free tier** (`openai/gpt-oss-120b`), so the AI layer costs nothing to run:

```bash
export GROQ_API_KEY=...            # free key from https://console.groq.com/keys
REPOMIND_LLM=1 repomind audit https://github.com/owner/repo
```

Other providers are selected with `REPOMIND_LLM_PROVIDER` (or `--provider` on the CLI):

| Provider | Key | Default model | Notes |
|---|---|---|---|
| `groq` (default) | `GROQ_API_KEY` | `openai/gpt-oss-120b` | Free tier; calls are serialised and the context budget is kept small for its per-minute token limits |
| `openrouter` | `OPENROUTER_API_KEY` | `openai/gpt-oss-120b:free` | Free `:free` models, rate-limited |
| `ollama` | none | `qwen2.5-coder:7b` | Self-hosted, fully local; point `REPOMIND_LLM_BASE_URL` at any Ollama, vLLM or llama.cpp server |
| `openai` | `OPENAI_API_KEY` | `gpt-5-mini` | Also the generic choice for any other OpenAI-compatible endpoint via `REPOMIND_LLM_BASE_URL` |
| `anthropic` | `ANTHROPIC_API_KEY` or `ant auth login` | `claude-opus-5-5` | Paid; largest context budget, structured outputs and server-side fallback |

`REPOMIND_MODEL`, `REPOMIND_LLM_BASE_URL`, `REPOMIND_LLM_API_KEY`, `REPOMIND_LLM_CONTEXT_CHARS`,
`REPOMIND_LLM_CONCURRENCY` and `REPOMIND_EFFORT` override the preset. Requests use JSON-schema structured output where
the model supports it and fall back to JSON mode otherwise; either way every returned item is validated and malformed
ones are dropped. Rate-limit responses are retried with the server's back-off. When Groq's daily quota for the default
model is spent, the audit continues on `openai/gpt-oss-20b`; a model you set yourself is never swapped. If no key is configured the audit still
completes on static analysis and the report says why. Token usage and latency are recorded in each report.

### Enabling sandboxed execution

`REPOMIND_SANDBOX=1` (requires Docker) runs the repository's Python test suite. With the LLM layer also on, it runs
generated reproduction tests for serious suspected bugs. Code runs in a throw-away container with
`--network none`, a read-only copy of the repo, dropped capabilities, a non-root user and CPU, memory, process and
time limits. Dependency installation is the only step with network access.

## Scoring

The rubric is in [repomind/rubric.yaml](repomind/rubric.yaml) (12 categories, weights summing to 100, ~100 parameters)
and can be edited freely. It is validated on load.

- **Parameter scores (0–100)** come from measurements, e.g. annotation coverage, complexity distribution, test-to-code
  ratio, CI stages. Each carries a one-line rationale.
- **Not assessable ≠ zero.** A parameter that cannot be measured is excluded and reported as such. Coverage is shown
  per category and overall.
- **Assessment scope.** Overall parameter coverage is labelled broad (75% or more), partial (40–74%), or limited
  (below 40%).
- **Too little code is not scored.** Most checks score the absence of problems, which a few lines cannot show.
  Below 50 lines of first-party, non-test code the report has findings but no scores, and `--fail-under` fails.
- **Applicability.** The classifier tags the repository (`web_backend`, `genai`, `rag`, `multi_agent`, `core_ml`,
  `database`, `library`, `containerized`, …). Categories and parameters that don't apply are N/A, and their weight is
  redistributed proportionally. A library is not marked down for lacking rate limiting.
- **Findings and scores.** Deterministic agents already fold their findings into their measurements. Model findings
  deduct from their parameter, weighted by status: verified 100%, potential 50%, unverified 25%, refuted 0%.

### Finding statuses

| Status | Meaning |
|---|---|
| `verified` (shown as "evidence found") | Confirmed by a deterministic tool (Bandit, gitleaks, AST check), a full-repository absence scan, or a reproduction test that passed in the sandbox |
| `potential` | The cited code exists, but the claim is a judgement (model review or heuristic) |
| `unverified` | No evidence can be attached, e.g. README novelty claims |
| `refuted` | Cited file, line or quoted code does not exist, or the critic rejected it. Shown for transparency, never scored |

Policies enforced by the critic:

- Authorship is never inferred: claims that code is AI-generated are rejected.
- Novelty claims are recorded as unverified.
- Scalability findings from code are labelled as potential risks, not measured bottlenecks.
- Issues found only in tests, examples or docs are down-weighted.

## Agents

| Agent | Category | Tools and techniques |
|---|---|---|
| Supervisor | – | Plans agents from the classification, runs dependency-ordered parallel waves |
| Repository | – | git (shallow, hooks disabled, https only), manifest/lockfile parsing, size limits |
| Code intelligence | – | Python `ast`, McCabe complexity, import graph (Python + JS/TS), Tarjan cycles, structural duplication |
| Code quality | Code quality | AST metrics, naming, dead code, exception handling, type coverage, `tsconfig` strictness |
| Architecture | System design | Component detection (deps + compose), layering, package coupling, inline model work, Mermaid diagram |
| Backend | Backend | Route extraction (FastAPI/Flask/Express), auth coverage, validation, blocking calls in `async def`, rate limits, versioning |
| GenAI | AI engineering | RAG (chunking, hybrid retrieval, reranking, eval), multi-agent (termination, recovery, HITL), LLM eng (structured output, routing, budgets, injection, observability), ML (leakage, seeds, tracking) |
| Performance | Scalability | N+1 queries in loops, unbounded reads, pooling, global mutable state, resource limits |
| Security | Security | gitleaks, Bandit, AST SQL/eval checks, JWT/TLS/CORS/debug config, password hashing, sensitive logging, prompt-injection surfaces, Dockerfile hardening |
| Testing | Testing | Test levels, edge-case tests, CI test execution (follows scripts), timeouts/retries, sandboxed pytest |
| Database | Database | Models, constraints, migrations, indexes, transactions, tenant keys |
| DevOps | DevOps | Dockerfile, compose/K8s, CI stages, env management, health checks, observability, lockfiles |
| Git | Git practices | Message quality, change granularity, PR merges, tests-with-code; never counts commits as skill |
| Documentation | Documentation | README sections, setup, API docs, architecture docs/ADRs, docstrings |
| Innovation | Innovation | Complexity, custom algorithms, AI depth, measured results; novelty claims marked unverified |
| Critic | – | Dedup + cross-agent corroboration, policy checks, LLM challenge pass |
| Report | – | Weighted scores, strengths, top fixes, limitations |

## API

All `/api/v1` routes except register/login need `Authorization: Bearer <token>`. Audits belong to an organisation, and
every read is scoped to the caller's memberships.

| Method | Path | |
|---|---|---|
| POST | `/api/v1/auth/register` | `{email, name, password, organisation}` → token |
| POST | `/api/v1/auth/login` | `{email, password}` → token (throttled per account and address after repeated failures) |
| GET | `/api/v1/me` | User and organisations |
| POST | `/api/v1/orgs` · GET/POST `/api/v1/orgs/{id}/members` | Organisation management (owner/admin add members; the owner's role is fixed) |
| POST | `/api/v1/audits` | `{repo_url, org_id?}` → `202 {id}` (limited per user, per address and by queue size; `429` with `Retry-After`) |
| GET | `/api/v1/audits` · `/api/v1/audits/{id}` | History; status, live progress events and the full report |
| GET | `/api/v1/rubric` | The active rubric |
| POST | `/api/v1/audits/{id}/findings/{finding_id}/verdict` | `{verdict: "true" \| "false", reason}`: remember a finding as a real issue or a false alarm (not for guests) |
| GET | `/api/v1/memory` · DELETE `/api/v1/memory/{case_id}?org_id=` | The workspace's remembered verdicts; forget one (its author, or a workspace owner/admin) |
| GET | `/api/v1/knowledge?org_id=` | What the reviewers work from: memory, agents, rubric, model and instructions |

## Configuration

Settings are environment variables (see [.env.example](.env.example)): `REPOMIND_DATA_DIR`, `REPOMIND_RUBRIC`,
`REPOMIND_LLM`, `REPOMIND_LLM_PROVIDER`, `REPOMIND_MODEL`, `REPOMIND_LLM_BASE_URL`, `REPOMIND_LLM_API_KEY`, `REPOMIND_EFFORT`, `REPOMIND_SANDBOX`, `REPOMIND_AUDIT_WORKERS`,
`REPOMIND_AUDITS_PER_HOUR`, `REPOMIND_MAX_ACTIVE_AUDITS`, `REPOMIND_MAX_ACTIVE_AUDITS_PER_USER`, `REPOMIND_SIGNUPS_PER_HOUR`, `REPOMIND_PROXY_HOPS`, `REPOMIND_GUEST`, `REPOMIND_GUEST_AUDITS_PER_HOUR`, `REPOMIND_MAX_REPO_MB`, `REPOMIND_MAX_FILES`, `REPOMIND_CLONE_DEPTH`,
`REPOMIND_ALLOW_LOCAL` (accept local paths; development only).

### Guest access

The sign-in page offers a shared guest account (`guest@example.com` / `explore-repomind`), so visitors can try RepoMind
without registering. The password is public by design. Guests see each other's audits, cannot create or join
organisations, and together may start `REPOMIND_GUEST_AUDITS_PER_HOUR` audits an hour (default 5). With `REPOMIND_LLM=1`
those audits use your provider's quota. `REPOMIND_GUEST=0` turns the account off and signs out every guest.

### Behind a reverse proxy

Set `REPOMIND_PROXY_HOPS` to the number of proxies in front of the app (usually `1` on a hosting platform). Without it
RepoMind cannot tell visitors apart, so the per-address limits on sign-in, sign-up and audits are off; the per-user and
queue limits still apply. Do not set it higher than the real number, or callers can forge their address.

### Untrusted repositories

- Links that point outside the repository are removed before anything is read.
- Credentials found in a repository are reported by file and line. Their values are masked in reports and in prompts
  sent to the model provider. Masking is pattern-based, so an unusual secret format can still get through.
- Files that cannot be parsed are skipped.

## Development

```bash
pytest -q          # engine unit tests, end-to-end audit of tests/fixtures/flawed_genai_app, API + tenant isolation, stubbed LLM layer and provider client
ruff check repomind tests scripts
pip install -e ".[e2e]" && playwright install chromium   # enables the browser tests in tests/test_browser.py
python scripts/smoke_test.py http://127.0.0.1:8000   # full user flow against a running server (local or deployed)
```

`tests/fixtures/flawed_genai_app` is a deliberately broken FastAPI + RAG + ML service. The integration tests assert
that each planted defect is found, verified and located at the right line.

## Detection benchmark

```bash
python scripts/benchmark.py
```

`evals/detection.yaml` labels two repositories: the flawed fixture, and a correct service whose code resembles the
same defects, to catch false alarms. Current result: **19 of 20 defects found, 0 false alarms in 17 traps**. CI fails
if either gets worse.

Read these numbers as a regression gate, not as accuracy on unseen code: the sample is small and the checks were
developed against it. The benchmark covers static analysis only; findings from the LLM are not measured yet.

## Real-repository check

```bash
python scripts/realworld.py            # all repositories; add a name to run one
```

`evals/realworld.yaml` pins seven public repositories (Python, TypeScript, Go and JavaScript: a library, two API
templates, a large Kubernetes UI, two RAG apps and a set of Go examples) to exact commits. Every finding RepoMind
reports on them was checked against the cited code and labelled true or false. The labels also list 101 false alarms
found on the first run, each with the reason, and their causes are now fixed: test fixtures and documentation reported
as secrets, gitleaks lines taken from old commits, Python-only rules applied to JavaScript, AI checks triggered by
words like "embed" anywhere in a repository, import lists counted as duplication, and others. `tests/test_precision.py`
pins each cause with a small test.

Current result: **55 findings, all confirmed, 0 false alarms**. The script fails when a labelled false alarm returns
or a finding nobody has reviewed appears, so a new finding has to be checked before it is accepted.

What this does and does not show:

- It is static analysis only. The LLM layer is off, so runs are repeatable and free; model findings are not covered.
- It measures false alarms, not missed issues. A repository can still have problems RepoMind does not report.
- Seven repositories are a sample. A new codebase can hit a pattern none of them has; when it does, add the
  repository here, label its findings, and fix the cause.

## Memory: learning from verdicts

In a report, each finding has **Real issue** and **False alarm** buttons. A verdict needs a reason
("sample password in a test fixture"). RepoMind keeps it as a *case*: the finding, the code it cited, the
verdict and the reason. Later audits recall past cases:

- **Exact repeat.** The same check on the same line of code (line numbers aside) takes the past verdict
  directly, with no model. A finding without a code line, such as "No CI pipeline", is only matched within
  the same repository.
- **Similar case.** The model sees the new finding, its code and up to four past verdicts on the same check,
  both real issues and false alarms. It decides whether a past false alarm's reason applies, citing the case
  ids and quoting the new code that shows it. A quote that is not in the code, or a case it was not shown,
  voids the judgement. "Unsure" changes nothing.

This is retrieval of past verdicts, not training: the model is unchanged, and every case can be read and
deleted (`GET`/`DELETE /api/v1/memory`). Safety rules:

- **Never deleted, only quietened.** A matched finding keeps its evidence and is shown at info severity
  (no score penalty), with the reason, the original severity and the cases it matched. A wrong memory makes a
  real issue quieter; it cannot hide it.
- **Visible.** The Knowledge page lists every case with its verdict, reason, code, and a link to the repository at
  the commit the verdict was given on.
- **Scoped.** A workspace's verdicts apply only to its own audits. The guest workspace is shared, so guests
  cannot give verdicts. Shared cases ship in `repomind/memory_seed.json`: the 121 distinct labelled findings
  from the real-repository check, rebuilt with `scripts/build_memory_seed.py`.

Measured with `python scripts/memory_eval.py --llm DUMPS...`, leaving each repository out so it only gets
the other six repositories' cases:

| | Result |
|---|---|
| False alarms quietened | **23 of 101** |
| Real issues wrongly quietened | **0 of 55** |
| Cost | 18 calls on Groq's free tier |

It mostly helps where one repository's mistake recurs in another (sample passwords in tests, example tokens
in API docs). A false alarm with no similar past case is not caught; that is what the rules and the
real-repository check are for. Model judgements vary between runs, so treat these numbers as indicative.
Without the model, only exact repeats are matched (0 of 101 across repositories, by design).

## Gating CI on a score

The command line is covered by unit tests; the GitHub Actions recipe below has not been run in a real workflow yet.

```bash
repomind audit https://github.com/owner/repo --fail-under 70   # exits 2 below 70
```

In GitHub Actions, audit the checkout itself (this also works for private repositories):

```yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 0}        # full history, for the git checks
- uses: actions/setup-python@v5
  with: {python-version: "3.12"}
- run: pip install git+https://github.com/payallenka/repomind-ai
- run: repomind audit . --local --fail-under 70
```

## Known gaps

- **Unseen code.** Zero false alarms holds on the seven labelled repositories, whose rules were fixed against them.
  A new codebase can still produce false alarms; memory and the real-repository check are how they get caught and fixed.
- **Flow analysis.** Agents check patterns and cited code. They do not yet trace request flows end to end (entry
  point → call chain → data store), which would catch issues that span several files.
- **Server-side request forgery.** URLs built from user input are not detected (the benchmark's one miss).

- **Deep AST for non-Python code.** JS/TS are analysed with import-graph and pattern checks. Tree-sitter would give
  them the same depth as Python.
- **Dependency CVEs.** No vulnerability database lookup yet (OSV / pip-audit / npm audit). Only dependency hygiene is scored.
- **Load testing.** Locust/k6 against a deployed instance is not implemented, so scalability findings are code-level risks.
- **Retrieval.** The knowledge index is lexical + structural (BM25, symbol boost, dependency-graph expansion). Adding
  embeddings would improve recall for natural-language queries.
- **Orchestration.** The supervisor is a small dependency-ordered scheduler rather than LangGraph. Agents are plain
  classes, so moving to LangGraph nodes is mechanical if checkpointing or human-in-the-loop steps are needed.
- **Queue.** Audits run on an in-process thread pool. Multiple API replicas would need a shared queue (Redis/RQ,
  Celery) and Postgres instead of SQLite.
