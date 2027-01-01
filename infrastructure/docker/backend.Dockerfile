# syntax=docker/dockerfile:1.7
# PhishGuard AI - backend API image (FastAPI + uvicorn).
#
# Build context: backend/ (keeps the Docker context small and avoids shipping
# tests, virtualenvs or the rest of the monorepo).
#   docker build -f infrastructure/docker/backend.Dockerfile -t phishguard/api:local backend
#
# Runtime contract (see docs/10-implementation-contract.md):
#   - imports `api.main:app` with backend/ packages installed from pyproject.toml
#   - runs as non-root UID/GID 10001, no write access to the application tree
#   - listens on 0.0.0.0:8000; health probe tries /health then /api/v1/health
#   - migrations are a separate step (`alembic -c alembic.ini upgrade head`)
#     or opt-in via RUN_MIGRATIONS=1 on container start (single-replica only).

ARG PYTHON_IMAGE=python:3.12-slim

# ---------------------------------------------------------------------------
# Builder: resolve and install Python dependencies into an isolated venv.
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

# Only runtime packages are copied; tests, caches and local virtualenvs stay out
# of the image even if they exist in the build context.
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
# Runtime: slim image with the venv and application code, non-root user.
# ---------------------------------------------------------------------------
FROM ${PYTHON_IMAGE} AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    APP_ENV=production \
    PORT=8000

RUN groupadd --system --gid 10001 phishguard \
    && useradd --system --uid 10001 --gid phishguard \
        --home-dir /home/phishguard --create-home --shell /usr/sbin/nologin phishguard

WORKDIR /app

COPY --from=builder --chown=root:root /opt/venv /opt/venv
COPY --from=builder --chown=root:root /build /app

# Optional one-shot migration guard: RUN_MIGRATIONS=1 runs `alembic upgrade head`
# before the main command. Leave it off when running multiple API replicas and
# run the dedicated migration job/task instead.
RUN printf '%s\n' \
    '#!/bin/sh' \
    'set -eu' \
    'if [ "${RUN_MIGRATIONS:-0}" = "1" ]; then' \
    '  echo "RUN_MIGRATIONS=1: applying database migrations" >&2' \
    '  cd /app && alembic -c alembic.ini upgrade head' \
    'fi' \
    'exec "$@"' > /usr/local/bin/docker-entrypoint.sh \
    && chmod 0755 /usr/local/bin/docker-entrypoint.sh

USER 10001:10001
EXPOSE 8000

# Uses only the Python standard library. Accepts 2xx from /health or /api/v1/health.
HEALTHCHECK --interval=15s --timeout=5s --start-period=25s --retries=5 \
    CMD ["python", "-c", "import sys,urllib.request\nok=False\nfor p in ('/health','/api/v1/health'):\n    try:\n        r=urllib.request.urlopen('http://127.0.0.1:8000'+p,timeout=4)\n        ok=ok or 200<=getattr(r,'status',0)<300\n    except Exception:\n        pass\nsys.exit(0 if ok else 1)"]

ENTRYPOINT ["/usr/local/bin/docker-entrypoint.sh"]
CMD ["uvicorn", "api.main:app", "--host", "0.0.0.0", "--port", "8000"]
