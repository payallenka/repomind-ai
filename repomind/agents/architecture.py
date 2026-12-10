"""System design and architecture agent.

Detects components (frameworks, stores, queues, caches, model providers,
deployment units), layering and package coupling, communication style, and
produces the architecture diagram. Publishes `inline_llm_routes` for the
performance agent, which checks whether those handlers block the event loop.
"""

from __future__ import annotations

import ast
import re
from collections import defaultdict
from pathlib import PurePosixPath

import yaml

from ..models import AgentResult, Severity
from .base import Agent, AuditContext, call_name

COMPONENTS: dict[str, tuple[str, set[str], str]] = {
    # key: (label, dependency names, compose image regex)
    "postgres": ("PostgreSQL", {"psycopg2", "psycopg2-binary", "psycopg", "asyncpg", "pg", "pgvector"}, r"postgres"),
    "mysql": ("MySQL", {"pymysql", "mysqlclient", "mysql2", "aiomysql"}, r"mysql|mariadb"),
    "mongodb": ("MongoDB", {"pymongo", "motor", "mongoose", "mongodb"}, r"mongo"),
    "sqlite": ("SQLite", {"aiosqlite", "sqlite3", "better-sqlite3"}, r"$^"),
    "redis": ("Redis", {"redis", "aioredis", "ioredis", "redis-om"}, r"redis"),
    "rabbitmq": ("RabbitMQ", {"pika", "aio-pika", "amqplib", "kombu"}, r"rabbitmq"),
    "kafka": ("Kafka", {"kafka-python", "confluent-kafka", "aiokafka", "kafkajs"}, r"kafka"),
    "celery": ("Celery workers", {"celery"}, r"$^"),
    "vector_db": ("Vector DB", {"chromadb", "pinecone", "pinecone-client", "qdrant-client", "weaviate-client", "pymilvus", "faiss-cpu", "lancedb"}, r"qdrant|weaviate|milvus|chroma"),
    "openai": ("OpenAI API", {"openai", "langchain-openai"}, r"$^"),
    "anthropic": ("Anthropic API", {"anthropic", "langchain-anthropic", "@anthropic-ai/sdk"}, r"$^"),
    "s3": ("Object storage", {"boto3", "minio", "@aws-sdk/client-s3"}, r"minio"),
    "nginx": ("Reverse proxy", set(), r"nginx|traefik|caddy"),
    "elasticsearch": ("Elasticsearch", {"elasticsearch", "@elastic/elasticsearch"}, r"elasticsearch|opensearch"),
}
LAYERS = {
    "interface": r"(^|/)(api|routes?|routers?|controllers?|views|endpoints|handlers|web)(/|\.py$)",
    "service": r"(^|/)(services?|domain|use_?cases|core|logic|agents?)(/|\.py$)",
    "data": r"(^|/)(models?|repositor(y|ies)|db|database|dal|schemas?|entities|crud)(/|\.py$)",
    "config": r"(^|/)(config|settings)(/|\.py$)",
}


def _compose_services(ctx: AuditContext) -> dict[str, dict]:
    services: dict[str, dict] = {}
    for path, text in ctx.idx.configs.items():
        name = PurePosixPath(path).name
        if re.match(r"(docker-)?compose.*\.ya?ml$", name):
            try:
                data = yaml.safe_load(text) or {}
            except yaml.YAMLError:
                continue
            for svc, spec in (data.get("services") or {}).items():
                if isinstance(spec, dict):
                    services[svc] = {**spec, "_file": path}
    return services


def _group_of(path: str) -> str:
    parts = PurePosixPath(path).parts
    if len(parts) == 1:
        return "(root)"
    if parts[0] in {"src", "app", "lib", "packages", "apps", "backend", "server"} and len(parts) > 2:
        return f"{parts[0]}/{parts[1]}"
    return parts[0]


class ArchitectureAgent(Agent):
    name = "architecture"
    category = "architecture"
    llm_focus = ("Evaluate the system design: service boundaries, coupling, synchronous vs asynchronous "
                 "communication for slow work, caching, single points of failure, fault tolerance and the "
                 "design patterns used. Judge trade-offs, and report bottlenecks with code evidence.")
    llm_queries = ["main app create_app startup lifespan", "router include service client", "queue worker task background",
                   "cache redis retry timeout", "docker compose services replicas"]
    llm_parameters = ["design_patterns"]

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx, deps = ctx.idx, ctx.repo.all_dependencies
        services = _compose_services(ctx)
        images = " ".join(str(s.get("image", "")) + " " + svc for svc, s in services.items())

        components: dict[str, str] = {}
        for key, (label, names, rx) in COMPONENTS.items():
            if deps & names or (services and re.search(rx, images, re.I)):
                components[key] = label
        if idx.has(r"sqlite3\.connect|sqlite:///", include_configs=False):
            components["sqlite"] = "SQLite"
        for trait, label in (("web_backend", "API server"), ("frontend", "Web frontend")):
            if trait in ctx.traits:
                components[trait] = label
        res.facts["components"] = components
        res.facts["compose_services"] = sorted(services)

        # ---- layering and package coupling -------------------------------
        paths = [f.path for f in idx.source_files()]
        layers = {name for name, rx in LAYERS.items() if any(re.search(rx, p) for p in paths)}
        group_edges: dict[tuple[str, str], int] = defaultdict(int)
        for src, targets in idx.graph.items():
            if idx.files.get(src) and idx.files[src].non_production:
                continue
            for t in targets:
                a, b = _group_of(src), _group_of(t)
                if a != b:
                    group_edges[(a, b)] += 1
        mutual = {tuple(sorted(k)) for k in group_edges if (k[1], k[0]) in group_edges}
        res.facts["package_edges"] = {f"{a} -> {b}": n for (a, b), n in sorted(group_edges.items(), key=lambda kv: -kv[1])[:25]}
        res.facts["layers"] = sorted(layers)
        small = len(paths) < 8
        layer_score = 85 if small else 40 + 15 * len(layers)
        res.assess("service_boundaries", min(100, layer_score) - 10 * min(4, len(mutual)) - 5 * min(4, len(idx.cycles)),
                   f"Layers present: {', '.join(sorted(layers)) or 'none'}; {len(mutual)} mutually dependent package pairs; "
                   f"{len(idx.cycles)} import cycles." + (" Small codebase, layering matters less." if small else ""))
        for a, b in sorted(mutual)[:3]:
            res.find("service_boundaries", f"Bidirectional dependency between {a} and {b}", Severity.low,
                     f"`{a}` imports `{b}` and `{b}` imports `{a}`; neither can change independently.",
                     "Define a one-way dependency direction (e.g. interface -> service -> data).",
                     [ctx.ev(_any_edge_file(idx, a, b), 1), ctx.ev(_any_edge_file(idx, b, a), 1)], confidence=0.9)

        # ---- communication: slow work inside request handlers ------------
        inline: list[dict] = []
        llm_fns = ctx.llm_functions
        for r in ctx.routes:
            if r.node is None:
                continue
            called = {call_name(c) for c in ast.walk(r.node) if isinstance(c, ast.Call)}
            uses_bg = any(re.search(r"(add_task|delay|apply_async|enqueue|send_task|create_task)$", c) for c in called)
            direct = [c for c in ctx.llm_calls if c.file == r.file and r.node.lineno <= c.line <= (r.node.end_lineno or r.line)]
            indirect = sorted({c.rsplit(".", 1)[-1] for c in called} & llm_fns)
            if (direct or indirect) and not uses_bg and not re.search(r"stream|sse|websocket", r.path + r.handler, re.I):
                inline.append({"file": r.file, "line": r.line, "handler": r.handler, "path": r.path, "is_async": r.is_async,
                               "direct_calls": [(c.line, c.name, c.awaited) for c in direct], "via": indirect})
        ctx.publish("inline_llm_routes", inline)
        has_async_infra = "queue" in ctx.traits or bool(components.keys() & {"celery", "rabbitmq", "kafka"})
        for item in inline[:5]:
            res.find("communication", f"LLM work runs inline in request handler {item['handler']} ({item['path'] or '?'})",
                     Severity.medium,
                     "The endpoint waits for a model call before responding. Model latency (seconds to minutes) is "
                     "held on a web worker for every request, which limits throughput and risks client timeouts.",
                     "Accept the request, enqueue the work (task queue or background job), return a job id, and let "
                     "clients poll or subscribe for the result; or stream the response.",
                     [ctx.ev(item["file"], item["line"], note="route handler")] +
                     [ctx.ev(item["file"], ln, note=f"model call {nm}") for ln, nm, _ in item["direct_calls"][:2]],
                     confidence=0.8)
        async_routes = sum(r.is_async for r in ctx.routes)
        comm = 70.0
        if ctx.routes:
            comm = 72 + 8 * (async_routes / len(ctx.routes)) + (15 if has_async_infra else 0) - 12 * min(3, len(inline))
        elif has_async_infra:
            comm = 85
        res.assess("communication", comm, f"{async_routes}/{len(ctx.routes)} handlers async; background processing "
                   f"{'present' if has_async_infra else 'absent'}; {len(inline)} handlers run model calls inline.")

        long_running = bool(inline) or "core_ml" in ctx.traits
        if has_async_infra:
            res.assess("messaging", 88, "Queue / task infrastructure present: " + ", ".join(
                sorted(set(ctx.classification.evidence.get("queue", [])) | {components[k] for k in components if k in {"celery", "rabbitmq", "kafka"}}))[:200])
        elif long_running:
            res.assess("messaging", 35, "Long-running work exists but there is no queue or event-driven processing.")
            res.find("messaging", "No asynchronous job processing for long-running work", Severity.medium,
                     "Model calls or training jobs run in the request path with no task queue or event bus.",
                     "Introduce a job queue (Celery/RQ/Arq/BullMQ or a managed queue) with retries and idempotent workers.",
                     kind="absence", confidence=0.75)
        else:
            res.assess("messaging", None, "No long-running work detected that would need a queue.")

        # ---- caching -----------------------------------------------------
        cache_hits = idx.text_search(r"lru_cache|@cache\b|@cached|cache\.(get|set)\(|redis\.|setex\(|Cache-Control|ttl", include_configs=False, limit=10)
        needs_cache = "web_backend" in ctx.traits or "genai" in ctx.traits
        ctx.publish("caching_present", bool(cache_hits) or "redis" in components)
        if cache_hits or "redis" in components:
            res.assess("caching", 80 + (10 if "redis" in components else 0),
                       f"Caching found ({len(cache_hits)} code sites{', Redis' if 'redis' in components else ''}).")
        elif needs_cache:
            res.assess("caching", 40, "No caching layer found for a service that handles repeated requests.")
            res.find("caching", "No caching strategy", Severity.low,
                     "Repeated reads or model calls are recomputed on every request.",
                     "Cache hot reads and deterministic model responses (in-process LRU or Redis) with explicit invalidation.",
                     kind="absence", confidence=0.6)
        else:
            res.assess("caching", None, "Caching not relevant to this repository type.")

        # ---- scaling -----------------------------------------------------
        signals = []
        if any(isinstance(s.get("deploy"), dict) and s["deploy"].get("replicas") for s in services.values()):
            signals.append("compose replicas")
        k8s = [p for p, t in idx.configs.items() if re.search(r"^kind:\s*(Deployment|StatefulSet)", t, re.M)]
        if k8s:
            signals.append("Kubernetes deployments")
        if any(re.search(r"^kind:\s*HorizontalPodAutoscaler", t, re.M) for t in idx.configs.values()):
            signals.append("autoscaling")
        workers = idx.text_search(r"(gunicorn.*-w\s*\d|--workers\s*\d|workers\s*=\s*\d|uvicorn.*--workers|pm2|cluster\.fork)", limit=3)
        if workers:
            signals.append("multiple worker processes")
        in_memory_state = idx.text_search(r"^(sessions|cache|store|jobs|tasks|results|db|state)\s*(:\s*\w[^=]*)?=\s*(\{\}|\[\]|dict\(\)|defaultdict)", include_configs=False, limit=5)
        if in_memory_state and "web_backend" in ctx.traits:
            for f, ln, _ in in_memory_state[:2]:
                res.find("scaling", "Process-local state blocks horizontal scaling", Severity.medium,
                         "Module-level mutable state is not shared between worker processes or replicas, so a second "
                         "instance would see different data.", "Move shared state to a database, cache or queue.",
                         [ctx.ev(f, ln)], confidence=0.6)
        if "web_backend" in ctx.traits or services:
            res.assess("scaling", 35 + 18 * len(signals) - 10 * min(2, len(in_memory_state)),
                       "Scaling signals: " + (", ".join(signals) or "none (single process, no replicas configured)") + ".")
        else:
            res.assess("scaling", None, "Not a deployed service.")

        # ---- fault tolerance --------------------------------------------
        ft = []
        if ctx.repo.all_dependencies & {"tenacity", "backoff", "retrying", "p-retry", "async-retry", "stamina"} or idx.has(r"\bretr(y|ies)\b", include_configs=False):
            ft.append("retries")
        if idx.has(r"timeout\s*=|timeout:\s*\d|AbortSignal\.timeout|setTimeout\(", include_configs=False):
            ft.append("timeouts")
        if any("healthcheck" in s for s in services.values()) or idx.has(r"['\"]/(health|healthz|ready|readyz|live)['\"]"):
            ft.append("health checks")
        if any(s.get("restart") for s in services.values()) or idx.has(r"restartPolicy|livenessProbe"):
            ft.append("restart policies")
        if idx.has(r"circuit|breaker|fallback", include_configs=False):
            ft.append("fallbacks/circuit breaking")
        dbs = [components[k] for k in ("postgres", "mysql", "mongodb", "redis") if k in components]
        spof = [d for d in dbs if not idx.has(rf"(replica|cluster|sentinel|ha|failover).*{d.lower()[:5]}|{d.lower()[:5]}.*(replica|cluster|sentinel|failover)")]
        res.facts["single_points_of_failure"] = spof
        if "web_backend" in ctx.traits or services or "genai" in ctx.traits:
            res.assess("fault_tolerance", 30 + 13 * len(ft) - (5 if spof else 0),
                       f"Resilience mechanisms: {', '.join(ft) or 'none'}. Single instances without replication: "
                       f"{', '.join(spof) or 'none detected'} (expected for small deployments).")
        else:
            res.assess("fault_tolerance", None, "Not a long-running service.")
        res.assess("design_patterns", None, "Requires architecture reasoning (enable the LLM layer).")

        res.facts["diagram"] = build_diagram(ctx, components, group_edges, services)


def _any_edge_file(idx, a: str, b: str) -> str:
    for src, targets in idx.graph.items():
        if _group_of(src) == a and any(_group_of(t) == b for t in targets):
            return src
    return next(iter(idx.graph))


def _mid(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", name) or "root"


def build_diagram(ctx: AuditContext, components: dict[str, str], group_edges: dict, services: dict) -> str:
    """Mermaid flowchart: clients -> entry points -> internal packages -> external components."""
    lines = ["flowchart LR"]
    groups: dict[str, int] = defaultdict(int)
    for f in ctx.idx.source_files():
        groups[_group_of(f.path)] += f.loc
    top = [g for g, _ in sorted(groups.items(), key=lambda kv: -kv[1])[:10]]

    lines.append("  subgraph code[\"Repository modules\"]")
    for g in top:
        lines.append(f"    {_mid('m_' + g)}[\"{g}<br/><small>{groups[g]} LOC</small>\"]")
    lines.append("  end")
    for (a, b), n in sorted(group_edges.items(), key=lambda kv: -kv[1])[:20]:
        if a in top and b in top:
            lines.append(f"  {_mid('m_' + a)} -->|{n}| {_mid('m_' + b)}")

    entry = None
    if "frontend" in components:
        lines.append("  user([User]) --> fe[\"Web frontend\"]")
        entry = "fe"
    else:
        lines.append("  user([Client])")
        entry = "user"
    if "web_backend" in components:
        lines.append(f"  {entry} --> api[\"API server\"]")
        route_files = {_group_of(r.file) for r in ctx.routes}
        for g in route_files & set(top):
            lines.append(f"  api --> {_mid('m_' + g)}")
        entry = "api"
    elif top:
        lines.append(f"  {entry} --> {_mid('m_' + top[0])}")

    ext = {k: v for k, v in components.items() if k not in {"web_backend", "frontend"}}
    users_of: dict[str, set[str]] = defaultdict(set)
    probes = {
        "postgres": r"psycopg|asyncpg|postgres", "mysql": r"pymysql|mysql", "mongodb": r"pymongo|motor|mongoose",
        "sqlite": r"sqlite", "redis": r"redis", "rabbitmq": r"pika|amqp", "kafka": r"kafka", "celery": r"celery|shared_task",
        "vector_db": r"chroma|pinecone|qdrant|weaviate|milvus|faiss|lancedb", "openai": r"openai|ChatOpenAI",
        "anthropic": r"anthropic|ChatAnthropic", "s3": r"boto3|s3|minio", "elasticsearch": r"elasticsearch",
    }
    for key, rx in probes.items():
        if key not in ext:
            continue
        for f, _ln, _t in ctx.idx.text_search(rx, include_configs=False, limit=40):
            g = _group_of(f)
            if g in top:
                users_of[key].add(g)
    if ext:
        lines.append("  subgraph ext[\"Infrastructure and external services\"]")
        for key, label in ext.items():
            shape = f"[(\"{label}\")]" if key in {"postgres", "mysql", "mongodb", "sqlite", "vector_db", "elasticsearch"} else f"[\"{label}\"]"
            lines.append(f"    x_{key}{shape}")
        lines.append("  end")
        for key in ext:
            for g in sorted(users_of.get(key, ()))[:3]:
                lines.append(f"  {_mid('m_' + g)} -.-> x_{key}")
            if not users_of.get(key):
                lines.append(f"  {entry} -.-> x_{key}")
    lines.append("  classDef ext fill:#1d1430,stroke:#a855f7,color:#eee")
    if ext:
        lines.append("  class " + ",".join(f"x_{k}" for k in ext) + " ext")
    return "\n".join(lines)
