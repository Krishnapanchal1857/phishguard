# syntax=docker/dockerfile:1.7
# PhishGuard AI - Celery worker image (investigations, actions, maintenance queues).
#
# Build context: backend/.
#   docker build -f infrastructure/docker/worker.Dockerfile -t phishguard/worker:local backend
#
# Same application and dependency set as the API image (modular monolith, see
# docs/02-architecture.md section 3) but a different command. The worker has no
# inbound HTTP port and runs as non-root UID/GID 10001.

ARG PYTHON_IMAGE=python:3.12-slim

# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS builder

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:$PATH"

WORKDIR /build

RUN python -m venv /opt/venv \
    && pip install --upgrade pip setuptools wheel

COPY pyproject.toml README.md alembic.ini ./
COPY api ./api
COPY agents ./agents
COPY database ./database
COPY detection ./detection
COPY intelligence ./intelligence
COPY schemas ./schemas
COPY security ./security
COPY services ./services
COPY tools ./tools
COPY workers ./workers
COPY workflows ./workflows

RUN pip install .

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    APP_ENV=production \
    HOME=/home/phishguard

RUN groupadd --system --gid 10001 phishguard \
    && useradd --system --uid 10001 --gid phishguard \
        --home-dir /home/phishguard --create-home --shell /usr/sbin/nologin phishguard \
    && mkdir -p /home/phishguard \
    && chown 10001:10001 /home/phishguard

WORKDIR /app

COPY --from=builder --chown=root:root /opt/venv /opt/venv
COPY --from=builder --chown=root:root /build /app

USER 10001:10001

# Celery remote-control ping reaches the worker through the broker (Redis).
HEALTHCHECK --interval=60s --timeout=12s --start-period=45s --retries=4 \
    CMD ["celery", "-A", "workers.celery_app", "inspect", "ping", "--timeout", "8"]

CMD ["celery", "-A", "workers.celery_app", "worker", "-Q", "investigations,actions,maintenance", "--loglevel=INFO"]
