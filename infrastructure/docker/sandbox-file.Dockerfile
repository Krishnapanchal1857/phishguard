# syntax=docker/dockerfile:1.7
# PhishGuard AI - sandbox-file service (static inspection of untrusted files).
#
# Build context: backend/ (only backend/sandbox is copied; no backend core).
#   docker build -f infrastructure/docker/sandbox-file.Dockerfile -t phishguard/sandbox-file:local backend
#
# Security posture:
#   - installs only the sandbox HTTP stack: NO database, Redis, Celery, S3,
#     auth or provider SDKs; no backend pyproject dependencies.
#   - runs as non-root UID/GID 10002; no secrets are required or accepted.
#   - intended to run with NO network egress at all (compose: internal-only
#     network; Kubernetes: default-deny NetworkPolicy). File parsing still has
#     to enforce bombs/size/depth caps in code (docs/06 section 6).
#   - plain containers are NOT sufficient isolation for deep detonation; the
#     deep sandbox adapter is a separate, stronger-isolated deployment.
#   - `--no-access-log` keeps untrusted filenames/URLs out of stdout logs.
#
# Extra dependencies (if the sandbox package needs any) must be declared in
# backend/sandbox/file/requirements.txt (owned by the sandbox workstream); it is
# installed when present and must not include database/queue/client libraries.

ARG PYTHON_IMAGE=python:3.12-slim

FROM ${PYTHON_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    HOME=/tmp

RUN groupadd --system --gid 10002 sandbox \
    && useradd --system --uid 10002 --gid sandbox \
        --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin sandbox \
    && python -m venv /opt/venv \
    && pip install --no-cache-dir "fastapi>=0.115,<1" "uvicorn>=0.30,<1"

WORKDIR /app
COPY sandbox /app/sandbox

RUN if [ -f /app/sandbox/file/requirements.txt ]; then \
        pip install --no-cache-dir -r /app/sandbox/file/requirements.txt; \
    fi

USER 10002:10002
EXPOSE 8200

HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=4 \
    CMD ["python", "-c", "import sys,urllib.request\nok=False\ntry:\n    r=urllib.request.urlopen('http://127.0.0.1:8200/health',timeout=4)\n    ok=200<=getattr(r,'status',0)<300\nexcept Exception:\n    ok=False\nsys.exit(0 if ok else 1)"]

CMD ["uvicorn", "sandbox.file.app:app", "--host", "0.0.0.0", "--port", "8200", "--workers", "1", "--no-access-log", "--no-server-header"]
