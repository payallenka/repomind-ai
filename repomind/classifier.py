"""Classifies a repository into traits that decide which rubric parameters apply.

Traits: web_backend, frontend, genai, rag, multi_agent, core_ml, database,
cache, queue, containerized, cli, library. Each trait carries the evidence
that triggered it so the report can explain the classification.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .ingestion import Repository
from .intelligence import CodeIndex

# trait -> (dependency names, import/code regex)
SIGNALS: dict[str, tuple[set[str], str | None]] = {
    "web_backend": ({"fastapi", "flask", "django", "starlette", "aiohttp", "tornado", "sanic", "litestar",
                     "express", "fastify", "koa", "@nestjs/core", "hono", "next", "gin-gonic/gin", "spring-boot"},
                    r"@(app|router|bp|blueprint)\.(get|post|put|patch|delete|route)\(|app\.(get|post|put|delete)\(\s*['\"]/"),
    "frontend": ({"react", "vue", "svelte", "@angular/core", "solid-js", "preact"}, None),
    "genai": ({"openai", "anthropic", "langchain", "langchain-core", "langchain-openai", "llama-index", "llama-index-core",
               "litellm", "google-generativeai", "google-genai", "cohere", "mistralai", "groq", "ollama", "transformers",
               "@anthropic-ai/sdk", "ai", "@langchain/core", "dspy", "dspy-ai", "instructor", "guidance", "vllm"},
              r"\b(ChatOpenAI|OpenAI\(|Anthropic\(|messages\.create|chat\.completions|ChatAnthropic|genai\.GenerativeModel)"),
    "rag": ({"chromadb", "pinecone-client", "pinecone", "faiss-cpu", "faiss-gpu", "qdrant-client", "weaviate-client",
             "pymilvus", "pgvector", "lancedb", "sentence-transformers", "rank-bm25", "llama-index", "elasticsearch",
             "@pinecone-database/pinecone", "chromadb-client", "voyageai"},
            r"\b(similarity_search|as_retriever|VectorStore\w*|vector_?store|TextSplitter|embed_documents|embed_query|"
            r"embedDocuments|embedQuery|\w+Embeddings\()"),
    "multi_agent": ({"langgraph", "crewai", "autogen", "pyautogen", "ag2", "smolagents", "openai-agents", "@langchain/langgraph",
                     "letta", "camel-ai", "agno", "pydantic-ai"},
                    r"\b(StateGraph|AgentExecutor|Crew\(|create_react_agent|add_node\(|handoff|supervisor_agent)"),
    "core_ml": ({"scikit-learn", "sklearn", "torch", "tensorflow", "keras", "xgboost", "lightgbm", "catboost",
                 "pytorch-lightning", "lightning", "jax", "flax", "statsmodels", "mlflow", "wandb", "optuna"},
                r"\b(train_test_split|model\.fit\(|\.backward\(\)|optimizer\.step\(\)|cross_val_score)"),
    "database": ({"sqlalchemy", "psycopg2", "psycopg2-binary", "psycopg", "asyncpg", "pymongo", "motor", "django",
                  "peewee", "tortoise-orm", "sqlmodel", "mysqlclient", "pymysql", "redis-om", "prisma", "@prisma/client",
                  "mongoose", "sequelize", "typeorm", "pg", "mysql2", "knex", "drizzle-orm", "alembic", "sqlite3", "aiosqlite"},
                 r"\b(CREATE TABLE|sqlite3\.connect|create_engine\(|declarative_base|models\.Model)\b"),
    "cache": ({"redis", "aioredis", "pymemcache", "ioredis", "cachetools", "diskcache", "fastapi-cache2"},
              r"\b(lru_cache|@cache\b|cache\.get\(|redis\.Redis)"),
    "queue": ({"celery", "rq", "arq", "dramatiq", "kafka-python", "confluent-kafka", "aiokafka", "pika", "aio-pika",
               "kombu", "bullmq", "bull", "amqplib", "kafkajs", "nats-py", "huey", "taskiq"},
              r"\b(@shared_task|@celery\.task|@app\.task|Queue\(|BackgroundTasks|send_task)\b"),
    "cli": ({"click", "typer", "argparse", "fire", "commander", "yargs"}, r"\b(argparse\.ArgumentParser|@click\.command|typer\.Typer)"),
}


@dataclass
class Classification:
    traits: set[str] = field(default_factory=set)
    evidence: dict[str, list[str]] = field(default_factory=dict)
    primary: str = "library"
    languages: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"primary": self.primary, "traits": sorted(self.traits), "evidence": self.evidence,
                "languages": self.languages}


# For these traits a manifest entry is not enough: the framework must be imported by first-party code.
# A dependency that is declared and never used (or only pulled in for a type) says nothing about the product.
IMPORT_BACKED = {"genai", "rag", "multi_agent"}
_PY_MODULE = {"google-generativeai": "google.generativeai", "google-genai": "google.genai", "pyautogen": "autogen",
              "openai-agents": "agents", "dspy-ai": "dspy", "camel-ai": "camel", "chromadb-client": "chromadb"}


def _module(dep: str) -> str:
    return _PY_MODULE.get(dep) or re.sub(r"-(client|cpu|gpu)$", "", dep).replace("-", "_")


def import_pattern(dep: str) -> str:
    """A regex for an import of `dep` in Python, JavaScript/TypeScript or Go source."""
    py = re.escape(_module(dep))
    js = re.escape(dep)
    return (rf"(?m)^\s*(from|import)\s+{py}\b|(\bfrom\s+|\brequire\(\s*|\bimport\(\s*|^\s*import\s+)['\"]{js}(/[^'\"]*)?['\"]"
            rf"|^\s*(import\s+)?(\w+\s+)?\"[\w.-]+/{js}(/[^\"]*)?\"")


def imported(idx: CodeIndex, dep: str) -> bool:
    """True when first-party code imports the dependency."""
    return idx.has(import_pattern(dep), include_configs=False)


def classify(repo: Repository, idx: CodeIndex) -> Classification:
    deps = repo.all_dependencies
    # Go modules are listed by full path (github.com/gin-gonic/gin); match on owner/name too.
    deps = deps | {d.split("/", 1)[1] for d in deps if re.match(r"(github\.com|gitlab\.com|bitbucket\.org)/[^/]+/", d)}
    out = Classification(languages=dict(sorted(idx.language_loc.items(), key=lambda kv: -kv[1])))
    for trait, (names, pattern) in SIGNALS.items():
        ev: list[str] = []
        hits = sorted(deps & names)
        if trait in IMPORT_BACKED:
            hits = [d for d in hits if imported(idx, d)]
        if hits:
            ev.append("dependencies: " + ", ".join(hits[:6]))
        if pattern:
            # A code pattern alone is weaker evidence; require two matches unless deps agree.
            matches = idx.text_search(pattern, include_configs=False, limit=3)
            # Libraries and frameworks mention the patterns they implement (docstrings, helpers);
            # for a published package, code evidence only counts when a dependency backs it.
            if matches and (hits or (len(matches) >= 2 and not repo.publishes_package)):
                ev += [f"{f}:{ln}" for f, ln, _ in matches[:2]]
        if ev:
            out.traits.add(trait)
            out.evidence[trait] = ev

    # Notebooks / train scripts imply ML even without manifests.
    if "core_ml" not in out.traits and any(re.search(r"(^|/)(train|training)[^/]*\.py$", p) for p in idx.files):
        if idx.has(r"\b(fit|backward)\(", include_configs=False):
            out.traits.add("core_ml")
            out.evidence["core_ml"] = ["training script with fit/backward calls"]

    if "rag" in out.traits and "genai" not in out.traits:
        out.traits.add("genai")
        out.evidence.setdefault("genai", ["implied by retrieval components"])
    if "multi_agent" in out.traits and "genai" not in out.traits:
        out.traits.add("genai")
        out.evidence.setdefault("genai", ["implied by agent framework"])

    dockerfiles = [p for p in idx.configs if p.rsplit("/", 1)[-1].startswith("Dockerfile")]
    if dockerfiles:
        out.traits.add("containerized")
        out.evidence["containerized"] = dockerfiles[:3]

    # A published package without its own HTTP service is a library / framework.
    if repo.publishes_package and "web_backend" not in out.traits:
        out.traits.add("library")
        out.evidence["library"] = ["publishes package: " + ", ".join(sorted(repo.package_names)[:3])]

    # Primary type, most specific first.
    for t in ("multi_agent", "rag", "genai", "core_ml", "web_backend", "frontend", "library", "cli"):
        if t in out.traits:
            out.primary = t
            break
    return out


PRIMARY_LABELS = {
    "multi_agent": "Multi-agent system", "rag": "RAG application", "genai": "GenAI application",
    "core_ml": "Core ML project", "web_backend": "Traditional backend", "frontend": "Frontend application",
    "cli": "Command-line tool", "library": "Library / other",
}
