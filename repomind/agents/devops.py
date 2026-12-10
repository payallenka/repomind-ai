"""Deployment and DevOps agent: Dockerfiles, compose/Kubernetes, CI/CD,
environment management, health checks, observability, reproducible builds."""

from __future__ import annotations

import re

import yaml

from ..models import AgentResult, Kind, Severity
from .base import TEST_CMD, Agent, AuditContext, ci_files, ci_text


class DevOpsAgent(Agent):
    name = "devops"
    category = "devops"

    def analyse(self, ctx: AuditContext, res: AgentResult) -> None:
        idx, deps = ctx.idx, ctx.repo.all_dependencies
        dockerfiles = {p: t for p, t in idx.configs.items() if p.rsplit("/", 1)[-1].startswith("Dockerfile")}
        if dockerfiles:
            score = 0.0
            for t in dockerfiles.values():
                s = 50
                notes = []
                if len(re.findall(r"^\s*FROM\s", t, re.M | re.I)) > 1:
                    s += 15; notes.append("multi-stage")
                if re.search(r"^\s*USER\s+(?!root)", t, re.M | re.I):
                    s += 10; notes.append("non-root")
                if re.search(r"^\s*HEALTHCHECK", t, re.M | re.I):
                    s += 10; notes.append("healthcheck")
                if re.search(r"--no-cache-dir|rm -rf /var/lib/apt/lists|npm ci|--frozen-lockfile|uv sync --frozen", t):
                    s += 8; notes.append("lean installs")
                if re.search(r"COPY\s+\S*requirements|COPY\s+package(-lock)?\.json|COPY\s+pyproject", t):
                    s += 7; notes.append("dependency layer cached")
                score += min(100, s)
            has_ignore = any(p.endswith(".dockerignore") for p in idx.configs)
            score = score / len(dockerfiles) + (5 if has_ignore else -10)
            res.assess("containerization", score, f"{len(dockerfiles)} Dockerfiles; .dockerignore {'present' if has_ignore else 'missing'}.")
        else:
            deployable = "web_backend" in ctx.traits or "genai" in ctx.traits
            res.assess("containerization", 30 if deployable else None, "No Dockerfile." if deployable else "Not a deployable service.")
            if deployable:
                res.find("containerization", "Service is not containerised", Severity.low,
                         "There is no Dockerfile, so the runtime environment is undocumented and hard to reproduce.",
                         "Add a multi-stage Dockerfile with a pinned base image and non-root user.", kind=Kind.absence, confidence=0.8)

        compose = {p: t for p, t in idx.configs.items() if re.search(r"(docker-)?compose[^/]*\.ya?ml$", p)}
        k8s = {p: t for p, t in idx.configs.items() if re.search(r"^kind:\s*(Deployment|Service|StatefulSet|Ingress)", t, re.M)}
        helm = any(p.endswith("Chart.yaml") for p in idx.configs)
        if compose or k8s or helm:
            hc = restart = 0
            n = 0
            for t in compose.values():
                try:
                    svcs = (yaml.safe_load(t) or {}).get("services") or {}
                except yaml.YAMLError:
                    continue
                for spec in svcs.values():
                    if isinstance(spec, dict):
                        n += 1
                        hc += "healthcheck" in spec
                        restart += "restart" in spec or "deploy" in spec
            probes = sum(len(re.findall(r"(liveness|readiness)Probe", t)) for t in k8s.values())
            res.assess("orchestration", 55 + (15 if k8s or helm else 0) + (15 * hc / n if n else 0) + (10 * restart / n if n else 0) + min(10, probes * 3),
                       f"Compose files: {len(compose)} ({n} services, {hc} with healthchecks); Kubernetes manifests: {len(k8s)}; Helm: {'yes' if helm else 'no'}.")
        else:
            res.assess("orchestration", None if "web_backend" not in ctx.traits else 35, "No compose or Kubernetes configuration.")

        ci = ci_files(idx)
        joined = ci_text(idx)
        stages = {
            "test": bool(TEST_CMD.search(joined)),
            "lint": bool(re.search(r"ruff|flake8|pylint|eslint|black --check|prettier|golangci|mypy|tsc", joined)),
            "build": bool(re.search(r"docker build|docker/build-push-action|npm run build|python -m build|go build|mvn package", joined)),
            "deploy": bool(re.search(r"deploy|kubectl|helm upgrade|terraform apply|fly deploy|vercel|railway|render|gcloud run|aws ecs", joined)),
            "security": bool(re.search(r"codeql|trivy|snyk|pip-audit|npm audit|gitleaks|bandit|semgrep", joined)),
        }
        res.facts["ci_stages"] = [k for k, v in stages.items() if v]
        res.assess("ci_cd", (30 + 14 * sum(stages.values())) if ci else 10,
                   f"{len(ci)} pipeline files; stages: {', '.join(k for k, v in stages.items() if v) or 'none'}." if ci else "No CI/CD pipeline.")
        if not ci:
            res.find("ci_cd", "No CI/CD pipeline", Severity.medium, "Nothing builds, tests or deploys the code automatically.",
                     "Add a CI workflow that lints, tests and builds on every pull request.", kind=Kind.absence, confidence=0.9)

        example = [p for p in idx.configs if re.search(r"\.env\.(example|sample|template)$|env\.example", p)]
        settings_mod = idx.has(r"BaseSettings|pydantic_settings|os\.environ|os\.getenv|process\.env|dotenv|ConfigParser|config\(", include_configs=False)
        committed_env = [p for p in idx.configs if re.search(r"(^|/)\.env$", p)]
        res.assess("environment", 40 + (30 if example else 0) + (25 if settings_mod else 0) - (30 if committed_env else 0),
                   f"Env template: {', '.join(example) or 'none'}; config read from environment: {'yes' if settings_mod else 'no'}; "
                   f"committed .env: {', '.join(committed_env) or 'no'}.")

        health = [(r.file, r.line, r.path) for r in ctx.routes if re.search(r"(health|ready|live|ping|status)", r.path + r.handler, re.I)] or \
            idx.text_search(r"['\"][^'\"\s]*/(health|healthz|health-check|ready|readyz|livez|ping)/?['\"]|HEALTHCHECK|healthcheck:", limit=5)
        is_service = "web_backend" in ctx.traits
        res.assess("health_checks", (90 if health else 35) if is_service else None,
                   f"Health endpoint at {health[0][0]}:{health[0][1]}" if health else "No health endpoint.")
        if is_service and not health:
            res.find("health_checks", "No health-check endpoint", Severity.low,
                     "Load balancers and orchestrators cannot tell whether the service is ready or should be restarted.",
                     "Expose /healthz (liveness) and /readyz (dependencies reachable).", kind=Kind.absence, confidence=0.75)

        obs = sorted(deps & {"prometheus-client", "prometheus_client", "opentelemetry-api", "opentelemetry-sdk", "sentry-sdk", "datadog",
                             "ddtrace", "newrelic", "structlog", "@sentry/node", "prom-client", "@opentelemetry/api", "elastic-apm", "logfire"})
        res.assess("observability", 35 + 18 * min(3, len(obs)) if (is_service or obs) else None,
                   f"Observability libraries: {', '.join(obs) or 'none'}.")

        locks = ctx.repo.lockfiles
        pinned_base = all(re.search(r"FROM\s+\S+(:\d|@sha256)", t) for t in dockerfiles.values()) if dockerfiles else False
        res.assess("reproducible_builds", 35 + (40 if locks else 0) + (15 if pinned_base else 0) + (10 if re.search(r"python_requires|requires-python|engines|\.nvmrc|\.python-version|\.tool-versions", " ".join(idx.configs) + " ".join(idx.configs.values())[:200000]) else 0),
                   f"Lockfiles: {', '.join(locks) or 'none'}; pinned base images: {'yes' if pinned_base else 'no'}.")
