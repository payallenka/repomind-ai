# RepoMind AI

**Evidence-driven engineering audits for GitHub repositories.** Twelve specialist agents and an LLM review a
repository the way a principal engineer would. Every claim is checked against the code before it can count, and the
verdicts people give on findings are remembered in later audits.

[![ci](https://github.com/payallenka/repomind-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/payallenka/repomind-ai/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![FastAPI](https://img.shields.io/badge/API-FastAPI-009688)
![Docker](https://img.shields.io/badge/runs%20in-Docker-2496ed)
![LLM: Groq free tier](https://img.shields.io/badge/LLM-Groq%20free%20tier-f55036)
![Deployed on Vercel](https://img.shields.io/badge/deployed%20on-Vercel%20%2B%20Neon-000000)

**Live:** [repomind-ai-kappa.vercel.app](https://repomind-ai-kappa.vercel.app). Choose **Guest login** to try it
without an account.

https://github.com/user-attachments/assets/87ad7761-db37-4ac1-b049-3aa2bf2e8434

**Demo** (2 min 40 s, with narration): the homepage, an audit report, a false alarm marked with its reason, and the
Knowledge page. If the player does not load, [download the video](docs/demo.mp4).

## Highlights

- **Evidence first.** Every finding cites a file, a line range and the exact source text. Citations are verified
  against the repository, and anything that fails is refuted and cannot affect a score.
- **Deterministic checks, then judgement.** AST analysis, gitleaks and Bandit run first. An LLM then reviews the code
  each agent retrieves for it, and it must quote that code.
- **Memory of human verdicts.** People mark findings as real issues or false alarms, with a reason. Later audits
  recall those verdicts through retrieval, not fine-tuning. A matched finding is quietened and the reason shown; it
  is never deleted.
- **Measured on real code.** 7 public repositories pinned to exact commits, with 156 hand-labelled findings. The
  check runs as a regression test.
- **Transparent.** A Knowledge page shows the remembered cases, what each agent checks, the scoring rubric, and the
  exact instructions and safeguards the model works under.
- **A product, not a script.** Multi-tenant web app with workspaces, roles, a guest demo account, live progress and
  rate limits. Runs in Docker or deployed free on Vercel with Postgres, covered by 221 tests including browser tests.

## Architecture

### System

```mermaid
flowchart LR
    subgraph Client
        B["Browser<br/>dashboard · report · Knowledge page"]
    end

    subgraph App["RepoMind (one container)"]
        API["FastAPI<br/>sessions · workspaces and roles<br/>rate limits · audit queue"]
        W["Worker pool<br/>runs audits in the background"]
        P["Audit pipeline<br/>12 agents · verification · critic · memory"]
        DB[("SQLite<br/>users · audits · reports<br/>remembered verdicts")]
        SEED[("Built-in memory<br/>121 labelled cases")]
    end

    subgraph Outside["External, read-only or isolated"]
        GH["GitHub<br/>https clone, hooks off"]
        T["gitleaks · Bandit"]
        LLM["LLM provider<br/>Groq by default<br/>sees masked excerpts only"]
        SB["Docker sandbox, optional<br/>no network · read-only · non-root"]
    end

    B -- "REST + polling" --> API
    API <--> DB
    API -- "enqueue" --> W --> P
    P -- "report" --> DB
    SEED --> P
    DB -- "workspace verdicts" --> P
    P --> GH
    P --> T
    P --> LLM
    P --> SB
```

The API answers immediately with an audit id. The browser polls for progress while a worker runs the pipeline.
Reports and verdicts are stored per workspace, and every read is checked against the caller's memberships.

### Audit pipeline

```mermaid
flowchart TD
    subgraph U["1 · Understand the repository"]
        I["Ingest<br/>validated clone, size limits,<br/>manifests, README"] --> X["Index<br/>AST, symbols, complexity,<br/>import graph, duplication"]
        X --> C["Classify<br/>backend · GenAI · RAG · library …<br/>decides which checks apply"]
        C --> K["Knowledge index<br/>code chunks, BM25 + symbols<br/>+ dependency expansion"]
    end

    subgraph R["2 · Review"]
        PL["Plan<br/>pick agents, skip N/A areas,<br/>order by dependencies"] --> W1
        W1["Wave 1, in parallel<br/>code quality · architecture · backend · GenAI · security<br/>testing · database · DevOps · git · docs"]
        W1 -- "shared facts" --> W2["Wave 2<br/>performance · innovation"]
    end

    subgraph V["3 · Check every claim"]
        VE["Verify<br/>cited file, lines and quote must exist"] --> CR["Critic<br/>merge duplicates, corroborate,<br/>policy rules, LLM challenge"]
        CR --> ME["Memory<br/>recall past verdicts on<br/>similar findings"]
        ME --> RP["Reproduce, optional<br/>generated test in the sandbox"]
    end

    subgraph O["4 · Report"]
        S["Score<br/>parameter → category → overall,<br/>N/A weight redistributed"] --> RE["Report<br/>findings with code, top fixes,<br/>architecture diagram, limitations"]
    end

    K --> PL
    W2 --> VE
    RP --> S

    classDef understand fill:#0f172a,stroke:#38bdf8,color:#fff
    classDef review fill:#1a0f2b,stroke:#a855f7,color:#fff
    classDef check fill:#1f1405,stroke:#f59e0b,color:#fff
    classDef report fill:#04170f,stroke:#10b981,color:#fff
    class I,X,C,K understand
    class PL,W1,W2 review
    class VE,CR,ME,RP check
    class S,RE report
```

Agents share one code index and publish facts to each other. For example, the architecture agent finds request
handlers that call a model inline, and the performance agent, which runs after it, checks whether those calls also
block the event loop. Its finding records the architecture agent as corroboration.

### How a model's claim becomes a finding

```mermaid
flowchart LR
    A["Agent's deterministic<br/>analysis"] --> Q["Retrieve relevant code<br/>from the knowledge index"]
    Q --> M["Mask secrets,<br/>send excerpts to the LLM"]
    M --> J["Structured JSON<br/>validated, malformed items dropped"]
    J --> F{"Cited file, lines<br/>and quote exist?"}
    F -- no --> RF["Refuted<br/>shown, never scored"]
    F -- yes --> CH{"Critic challenge<br/>and policy rules"}
    CH -- rejected --> RF
    CH -- kept --> PO["Potential finding<br/>counts at 50%"]
    A --> DV["Tool or AST result<br/>verified, counts at 100%"]
```

The model cannot add a finding about code it was not shown, and its findings count for less than tool-verified ones.
Problems with the LLM (missing key, rate limits, malformed output) never fail an audit. It continues on static
analysis, and the report says why.

### Design decisions

| Decision | Why |
|---|---|
| Deterministic checks first, LLM second | Rules are repeatable and free but lack context. The model adds judgement (design, prompts, authorization logic) only where rules cannot decide. |
| Every claim must cite code that verification can find | Stops invented findings. A claim that cannot be checked is labelled unverified or refuted, not silently kept. |
| Memory by retrieval, not fine-tuning | About 150 labels is far too few to train on. Retrieval works from the first verdict, each decision cites the cases it used, and a wrong verdict can be deleted. |
| Memory quietens, never deletes | A wrong memory makes a real issue quieter but cannot hide it. The original severity and the reason stay in the report. |
| N/A instead of zero | A library is not marked down for lacking rate limiting. The weights of areas that do not apply are shared among the rest. |
| Secrets masked before anything leaves | Credentials found in a repository are reported by location. Their values are masked in reports and in prompts. |
| Provider-neutral LLM client, Groq by default | Free to run. Any OpenAI-compatible endpoint, Ollama or Anthropic can be swapped in with one setting. |
| SQLite locally, Postgres when deployed | One container and no extra services for local use. With a database URL, the same store runs on Postgres, which is what the serverless deployment uses. |
| Background workers on a server, in-request runs on serverless | A container runs audits in a worker pool. Serverless platforms freeze work once a response is sent, so there the browser starts the audit with a second request that runs it within the platform's time limit. |

## Evaluation

| Check | What it measures | Result |
|---|---|---|
| [Detection benchmark](#detection-benchmark) | Planted defects in a broken service, plus look-alike traps in a correct one | **19 of 20** defects found, **0 of 17** traps flagged |
| [Real-repository check](#real-repository-check) | Every finding on 7 pinned public repositories, labelled by hand | **55 confirmed, 0 false alarms** (101 false alarms on the first run) |
| [Memory evaluation](#memory-learning-from-verdicts) | Leave one repository out, so it only gets the other six repositories' verdicts | **23 of 101** false alarms quietened, **0 of 55** real issues touched |

The detection benchmark runs in CI, and the real-repository check fails when a labelled false alarm returns. Both
measure static analysis, and the rules were improved against these repositories, so treat them as regression gates
rather than accuracy on unseen code. The memory evaluation is the held-out number.

### Detection benchmark

```bash
python scripts/benchmark.py
```

`evals/detection.yaml` labels two repositories: `tests/fixtures/flawed_genai_app`, a deliberately broken
FastAPI + RAG + ML service, and a correct service whose code resembles the same defects. The integration tests also
assert that each planted defect is found, verified and located at the right line.

### Real-repository check

```bash
python scripts/realworld.py            # all repositories; add a name to run one
```

`evals/realworld.yaml` pins seven public repositories to exact commits: a Python library, two API templates, a large
Kubernetes UI, two RAG apps and a set of Go examples, covering Python, TypeScript, JavaScript and Go. Every finding was
checked against the cited code and labelled true or false, with the reason.

The first run produced 101 false alarms. Their causes are fixed, and `tests/test_precision.py` pins each one with a
small test. Examples: test fixtures and documentation reported as secrets, gitleaks lines taken from old commits,
Python-only rules applied to JavaScript, AI checks triggered by the word "embed", and import lists counted as
duplication. The script fails when a labelled false alarm returns or a finding nobody has reviewed appears.

It measures false alarms, not missed issues, and seven repositories are a sample. When a new codebase hits a pattern
none of them has, the repository is added, its findings labelled, and the cause fixed.

## Memory: learning from verdicts

```mermaid
sequenceDiagram
    actor U as Reviewer
    participant App as RepoMind
    participant Mem as Memory
    participant LLM as LLM

    U->>App: Mark a finding as false alarm, with a reason
    App->>Mem: Save case: check, code, verdict, reason, repo at commit
    Note over App,Mem: A later audit in the same workspace
    App->>Mem: Same check on the same code?
    alt exact repeat
        Mem-->>App: Past verdict, applied directly without a model
    else similar finding
        Mem-->>App: Up to 4 past verdicts on the same check
        App->>LLM: New finding, its code and the past cases
        LLM-->>App: Decision citing case ids and quoting the new code
        App->>App: Ignore it unless the cases and the quote check out
    end
    App-->>U: Finding shown at info severity, with the reason and matched cases
```

- **Exact repeat.** The same check on the same line of code (line numbers aside) takes the past verdict directly. A
  finding without a code line, such as "No CI pipeline", is only matched within the same repository.
- **Similar case.** The model sees the new finding, its code and up to four past verdicts on the same check, both
  real issues and false alarms. A quote that is not in the code, or a case it was not shown, voids the judgement.
  "Unsure" changes nothing.
- **Never deleted, only quietened.** A matched finding keeps its evidence and is shown at info severity (no score
  penalty), with the reason, the original severity and the cases it matched.
- **Scoped.** A workspace's verdicts apply only to its own audits. The guest workspace is shared, so guests cannot
  give verdicts. The 121 built-in cases ship in `repomind/memory_seed.json`, built from the real-repository labels
  by `scripts/build_memory_seed.py`.
- **Visible.** The Knowledge page lists every case with its verdict, reason, code, and a link to the repository at
  the commit the verdict was given on. Your own verdicts can be forgotten there.

Measured with `python scripts/memory_eval.py --llm DUMPS...`: 23 of 101 false alarms quietened and 0 of 55 real
issues touched, in 18 calls on Groq's free tier. It mostly helps where one repository's mistake recurs in another,
such as sample passwords in tests or example tokens in API docs. Model judgements vary between runs, so treat the
numbers as indicative. Without the model, only exact repeats match (0 of 101 across repositories, by design).

## Using it

The web app is the main way to use RepoMind, and the one covered by browser tests.

1. **Sign in.** Create an account, or use **Guest login** to explore without registering.
2. **Paste a GitHub URL** and run the audit. Progress shows each stage as it runs.
3. **Read the report.** It shows the overall and per-area scores, top fixes, findings with the cited code, an
   architecture diagram, every scored parameter, and what each agent did.
4. **Mark findings.** Under each finding, choose **Real issue** or **False alarm** and give a reason. Your
   workspace's next audits remember it.
5. **Open Knowledge** in the top bar to see the memory, agents, rubric and model instructions.

## Running it

With Docker (includes git and gitleaks):

```bash
cp .env.example .env          # set REPOMIND_LLM=1 and GROQ_API_KEY for the AI layer
docker compose up --build     # homepage at http://localhost:8000, dashboard at /app
```

Or with Python 3.11+:

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
repomind serve                                   # web app
repomind audit https://github.com/owner/repo     # command line; --out report.json saves the report
```

Install [gitleaks](https://github.com/gitleaks/gitleaks) for full-history secret scanning. Without it, RepoMind falls
back to its own secret patterns. Bandit is installed as a Python dependency.

<details>
<summary><b>Deploying to Vercel (free)</b></summary>

The live instance runs on Vercel's free Hobby plan with a free Neon Postgres database. Every push to `main`
deploys automatically.

```mermaid
flowchart LR
    push["git push main"] --> vercel["Vercel build<br/>(pyproject.toml)"]
    vercel --> fn["Python function<br/>index.py → FastAPI"]
    fn --> neon[("Neon Postgres<br/>DATABASE_URL")]
    fn --> gh["GitHub archive<br/>(codeload)"]
    fn --> groq["Groq<br/>gpt-oss-120b"]
```

1. Import the repository in Vercel. FastAPI is detected from `index.py`, and `vercel.json` allows 300 s per request.
2. Under **Storage**, add a Neon database and connect it to the project. This sets `DATABASE_URL`.
3. Set `REPOMIND_LLM=1`, `GROQ_API_KEY`, `REPOMIND_PROXY_HOPS=1` and, optionally, `REPOMIND_GUEST=1`.

What changes on a serverless host (detected from Vercel's `VERCEL` variable):

- **Audits run inside a request.** `POST /audits` returns a `run` link, and the dashboard calls it. The audit has a
  270 s budget (`REPOMIND_TIME_BUDGET`). The model review stops 45 s before the end, so the report is always
  saved. Runs the platform cut off are marked failed.
- **No git binary.** The repository is fetched as a GitHub archive of the default branch's latest commit, with the
  same size limit and safe extraction. Without history, git practices are scored N/A.
- **No Docker,** so sandboxed execution is off.

</details>

<details>
<summary><b>Enabling the LLM layer and choosing a provider</b></summary>

Static analysis runs on every audit at no cost. `REPOMIND_LLM=1` adds the evidence-bound review per category: it
scores judgement-only parameters (SOLID, design trade-offs, prompt engineering, differentiation), adds findings, runs
an adversarial critic pass over serious model findings, and judges similar cases for memory.

The default is **Groq's free tier** (`openai/gpt-oss-120b`):

```bash
export GROQ_API_KEY=...            # free key from https://console.groq.com/keys
REPOMIND_LLM=1 repomind audit https://github.com/owner/repo
```

| Provider (`REPOMIND_LLM_PROVIDER`) | Key | Default model | Notes |
|---|---|---|---|
| `groq` (default) | `GROQ_API_KEY` | `openai/gpt-oss-120b` | Free tier; calls are serialised and context kept small for its per-minute limits |
| `openrouter` | `OPENROUTER_API_KEY` | `openai/gpt-oss-120b:free` | Free `:free` models, rate-limited |
| `ollama` | none | `qwen2.5-coder:7b` | Fully local; point `REPOMIND_LLM_BASE_URL` at Ollama, vLLM or llama.cpp |
| `openai` | `OPENAI_API_KEY` | `gpt-5-mini` | Also the choice for any other OpenAI-compatible endpoint |
| `anthropic` | `ANTHROPIC_API_KEY` or `ant auth login` | `claude-opus-5-5` | Paid; largest context budget |

`REPOMIND_MODEL`, `REPOMIND_LLM_BASE_URL`, `REPOMIND_LLM_API_KEY`, `REPOMIND_LLM_CONTEXT_CHARS`,
`REPOMIND_LLM_CONCURRENCY` and `REPOMIND_EFFORT` override the preset. Requests use JSON-schema structured output
where supported and JSON mode otherwise. Rate-limit responses are retried with the server's back-off. When Groq's
daily quota for the default model is spent, the audit continues on `openai/gpt-oss-20b`; a model you set yourself is
never swapped. Token usage and latency are recorded in each report.

</details>

<details>
<summary><b>Sandboxed execution</b></summary>

`REPOMIND_SANDBOX=1` (requires Docker) runs the repository's Python test suite and, with the LLM layer on, generated
reproduction tests for serious suspected bugs. Code runs in a throw-away container with `--network none`, a read-only
copy of the repository, dropped capabilities, a non-root user, and CPU, memory, process and time limits. Installing
dependencies is the only step with network access.

</details>

<details>
<summary><b>Gating CI on a score</b></summary>

```bash
repomind audit https://github.com/owner/repo --fail-under 70   # exits 2 below 70
```

The command line is covered by unit tests. The GitHub Actions recipe below has not been run in a real workflow yet.

```yaml
- uses: actions/checkout@v4
  with: {fetch-depth: 0}        # full history, for the git checks
- uses: actions/setup-python@v5
  with: {python-version: "3.12"}
- run: pip install git+https://github.com/payallenka/repomind-ai
- run: repomind audit . --local --fail-under 70
```

</details>

## Scoring

The rubric is in [repomind/rubric.yaml](repomind/rubric.yaml): 12 categories with weights summing to 100, and about
100 parameters. It can be edited freely and is validated on load.

- **Parameter scores (0–100)** come from measurements such as annotation coverage, complexity distribution,
  test-to-code ratio and CI stages. Each carries a one-line rationale.
- **Not assessable is not zero.** A parameter that cannot be measured is excluded and reported, and coverage is
  shown per category and overall (broad 75%+, partial 40–74%, limited below 40%).
- **Applicability.** The classifier tags the repository (`web_backend`, `genai`, `rag`, `multi_agent`, `core_ml`,
  `database`, `library`, `containerized` and others). Areas that do not apply are N/A and their weight is shared out.
- **Too little code is not scored.** Below 50 lines of first-party, non-test code the report has findings but no
  scores.
- **Findings and scores.** Model findings deduct from their parameter, weighted by status.

| Status | Meaning | Weight |
|---|---|---|
| `verified` ("evidence found") | Confirmed by a tool (Bandit, gitleaks, AST check), a full-repository absence scan, or a sandbox reproduction | 100% |
| `potential` | The cited code exists, but the claim is a judgement (model review or heuristic) | 50% |
| `unverified` | No evidence can be attached, such as README novelty claims | 25% |
| `refuted` | The cited file, lines or quote do not exist, or the critic rejected it; shown for transparency | 0% |

The critic also enforces policies: authorship is never inferred (claims that code is AI-generated are rejected),
scalability findings from code are potential risks rather than measured bottlenecks, and issues found only in tests,
examples or docs are down-weighted.

## Agents

| Agent | Area | Tools and techniques |
|---|---|---|
| Code quality | Code quality | AST metrics, naming, dead code, exception handling, type coverage, `tsconfig` strictness |
| Architecture | System design | Components from dependencies and compose, layering, package coupling, inline model work, Mermaid diagram |
| Backend | Backend | Routes (FastAPI, Flask, Express), auth coverage, validation, blocking calls in `async def`, rate limits, versioning |
| GenAI | AI engineering | RAG (chunking, hybrid retrieval, reranking, eval), multi-agent, LLM engineering (structured output, budgets, injection, observability), ML (leakage, seeds, tracking) |
| Security | Security | gitleaks, Bandit, AST SQL and eval checks, JWT/TLS/CORS/debug config, password hashing, sensitive logging, prompt-injection surfaces, Dockerfile hardening |
| Testing | Testing | Test levels, edge cases, CI test execution, timeouts and retries, sandboxed pytest |
| Database | Database | Models, constraints, migrations, indexes, transactions, tenant keys |
| DevOps | DevOps | Dockerfile, compose and Kubernetes, CI stages, environment management, health checks, observability, lockfiles |
| Git practices | Git | Message quality, change size, PR merges, tests with code; never counts commits as skill |
| Documentation | Documentation | README sections, setup, API docs, architecture docs and ADRs, docstrings |
| Performance | Scalability | N+1 queries, unbounded reads, pooling, global mutable state, resource limits; builds on wave 1 facts |
| Innovation | Innovation | Complexity, custom algorithms, AI depth, measured results; novelty claims marked unverified |

## API

All `/api/v1` routes except register and login need `Authorization: Bearer <token>`. Interactive docs are at
`/api/docs`.

| Method | Path | |
|---|---|---|
| POST | `/api/v1/auth/register` · `/api/v1/auth/login` | Returns a token; login is throttled per account and address after repeated failures |
| GET | `/api/v1/me` | User and workspaces |
| POST | `/api/v1/orgs` · GET/POST `/api/v1/orgs/{id}/members` | Workspace management (owners and admins add members) |
| POST | `/api/v1/audits` | `{repo_url, org_id?}` → `202 {id}`; limited per user, per address and by queue size (`429` with `Retry-After`) |
| GET | `/api/v1/audits` · `/api/v1/audits/{id}` | History; status, live progress and the full report |
| POST | `/api/v1/audits/{id}/findings/{finding_id}/verdict` | `{verdict: "true" \| "false", reason}`: remember a finding as a real issue or a false alarm |
| GET | `/api/v1/memory` · DELETE `/api/v1/memory/{case_id}?org_id=` | The workspace's verdicts; forget one (its author, or an owner or admin) |
| GET | `/api/v1/knowledge?org_id=` | What the reviewers work from: memory, agents, rubric, model and instructions |
| GET | `/api/v1/rubric` | The active rubric |

<details>
<summary><b>Configuration</b></summary>

Settings are environment variables (see [.env.example](.env.example)): `REPOMIND_DATA_DIR`, `REPOMIND_RUBRIC`,
`REPOMIND_LLM`, `REPOMIND_LLM_PROVIDER`, `REPOMIND_MODEL`, `REPOMIND_LLM_BASE_URL`, `REPOMIND_LLM_API_KEY`,
`REPOMIND_EFFORT`, `REPOMIND_SANDBOX`, `REPOMIND_AUDIT_WORKERS`, `REPOMIND_AUDITS_PER_HOUR`,
`REPOMIND_MAX_ACTIVE_AUDITS`, `REPOMIND_MAX_ACTIVE_AUDITS_PER_USER`, `REPOMIND_SIGNUPS_PER_HOUR`,
`REPOMIND_PROXY_HOPS`, `REPOMIND_GUEST`, `REPOMIND_GUEST_AUDITS_PER_HOUR`, `REPOMIND_MAX_REPO_MB`,
`REPOMIND_MAX_FILES`, `REPOMIND_CLONE_DEPTH`, `REPOMIND_DATABASE_URL` or `DATABASE_URL` (use Postgres),
`REPOMIND_INLINE_AUDITS`, `REPOMIND_TIME_BUDGET`, `REPOMIND_ALLOW_LOCAL` (accept local paths; development only).

**Guest access.** The sign-in page offers a shared guest account (`guest@example.com` / `explore-repomind`). The
password is public by design. Guests see each other's audits, cannot create or join workspaces or give verdicts,
and together may start `REPOMIND_GUEST_AUDITS_PER_HOUR` audits an hour (default 5), which use your LLM quota.
`REPOMIND_GUEST=0` turns the account off and signs out every guest.

**Behind a reverse proxy.** Set `REPOMIND_PROXY_HOPS` to the number of proxies in front of the app (usually `1`).
Without it the per-address limits are off; per-user and queue limits still apply. Do not set it higher than the real
number, or callers can forge their address.

**Untrusted repositories.** Links pointing outside the repository are removed before anything is read, files that
cannot be parsed are skipped, and credential values are masked. Masking is pattern-based, so an unusual secret format
can still get through.

</details>

## Project layout

```text
repomind/
  api.py             FastAPI app: auth, workspaces, audits, verdicts, memory, knowledge
  orchestrator.py    The pipeline: plans agents into waves and runs every stage
  ingestion.py       Validated clone (or GitHub archive without git), size limits, manifests
  intelligence.py    Code index: AST, symbols, complexity, import graph, duplication
  classifier.py      Repository traits that decide which checks apply
  knowledge.py       Retrieval over code chunks: BM25, symbols, dependency expansion
  agents/            The 12 specialist agents and their shared context
  llm.py             Provider-neutral LLM client and evidence-bound review
  verification.py    Checks citations; runs reproductions in the sandbox
  critic.py          Consolidation, corroboration, policy rules
  memory.py          Remembered verdicts: exact match, recall, model judgement
  secret_scan.py     Secret detection and masking
  scoring.py         Parameter → category → overall score
  sandbox.py         Locked-down Docker execution
  store.py           Persistence on SQLite or Postgres
  rubric.yaml        The scoring rubric
  static/            Dashboard and homepage
index.py             Vercel entry point
vercel.json          Function limits for Vercel
evals/               Labelled benchmark and real-repository findings
scripts/             Benchmark, real-repository check, memory evaluation, smoke test
tests/               Unit, API, tenant isolation, precision, hostile repositories, browser
```

## Development

```bash
pytest -q                                 # 221 tests: engine, pipeline, API, tenant isolation, LLM layer (stubbed), precision, browser
REPOMIND_TEST_POSTGRES_URL=postgresql://... pytest tests/test_store.py   # also run the store tests on Postgres
ruff check repomind tests scripts
pip install -e ".[e2e]" && playwright install chromium   # enables the browser tests
python scripts/smoke_test.py http://127.0.0.1:8000       # full user flow against a running server
```

CI runs ruff, the full test suite including browser tests, and the detection benchmark on every push.

## Known gaps

- **Unseen code.** Zero false alarms holds on the seven labelled repositories, whose rules were fixed against them.
  A new codebase can still produce false alarms; memory and the real-repository check are how they get caught.
- **Flow analysis.** Agents check patterns and cited code. They do not yet trace request flows end to end (entry
  point → call chain → data store), which would catch issues spanning several files.
- **Server-side request forgery.** URLs built from user input are not detected (the benchmark's one miss).
- **Deep analysis for non-Python code.** JavaScript and TypeScript get import-graph and pattern checks. Tree-sitter
  would give them the same depth as Python.
- **Dependency CVEs.** No vulnerability database lookup yet (OSV, pip-audit, npm audit). Only dependency hygiene is
  scored.
- **Load testing.** Scalability findings are code-level risks, not measured under load.
- **Large repositories on the free deployment.** An audit must finish within Vercel's 300 s limit, so very large
  repositories are better audited locally or with Docker.
- **Retrieval.** The knowledge index is lexical and structural. Embeddings would improve recall for natural-language
  queries.
- **Scale-out.** Audits run on an in-process worker pool with SQLite. Several API replicas would need a shared queue
  (Redis/RQ or Celery) and Postgres.
