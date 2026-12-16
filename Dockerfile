# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

ARG GITLEAKS_VERSION=8.21.2
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates curl \
    && case "$(uname -m)" in x86_64) arch=x64 ;; aarch64) arch=arm64 ;; *) echo "unsupported: $(uname -m)" >&2; exit 1 ;; esac \
    && curl -sSfL "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${arch}.tar.gz" \
       | tar -xz -C /usr/local/bin gitleaks \
    && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md ./
COPY repomind ./repomind
RUN pip install --no-cache-dir .

RUN useradd --create-home --uid 1000 repomind && mkdir -p /data && chown repomind /data
USER repomind
ENV REPOMIND_DATA_DIR=/data PYTHONUNBUFFERED=1
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "repomind.api:app", "--host", "0.0.0.0", "--port", "8000"]
