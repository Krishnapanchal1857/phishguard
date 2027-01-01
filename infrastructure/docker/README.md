# infrastructure/docker/

Container definitions and the **local full-stack** Compose file for PhishGuard AI.
Production deployment is intentionally different: see
[`infrastructure/cloud/README.md`](../cloud/README.md) and
[`deployment-contract.md`](../cloud/deployment-contract.md). The repository-root
`docker-compose.yml` (data dependencies only) is unchanged and owned elsewhere.

## Contents

| File | Purpose |
|------|---------|
| `backend.Dockerfile` | FastAPI API image (`uvicorn api.main:app`, port 8000). Also the image used by the `migrate` service / Kubernetes Job. |
| `worker.Dockerfile` | Celery worker image (`celery -A workers.celery_app worker -Q investigations,actions,maintenance`). |
| `sandbox-fetch.Dockerfile` | `sandbox.fetch.app:app` on port 8100. Fetches URLs with pinned public IPs; the only sandbox allowed an egress route. |
| `sandbox-file.Dockerfile` | `sandbox.file.app:app` on port 8200. Static untrusted-file inspection; no network route. |
| `sandbox-qr.Dockerfile` | `sandbox.qr.app:app` on port 8300. Image validation/QR decoding; no network route. |
| `frontend.Dockerfile` | Next.js standalone server (`node server.js`, port 3000) for optional container deployments. Vercel remains the reference host. |
| `docker-compose.apps.yml` | Local full stack: data services + API + worker + 3 sandboxes + optional frontend. |
| `compose.env.example` | Key checklist for the Compose env file. Empty required values make Compose fail fast; generate a real `.env` with the script instead. |

## Image contract

| Image | Build context | Dockerfile | Runs as | Port | Healthcheck |
|-------|---------------|------------|---------|------|-------------|
| `phishguard/api` | `backend/` | `../infrastructure/docker/backend.Dockerfile` | `10001:10001` | 8000 | 2xx from `/health`, else `/api/v1/health` (stdlib Python) |
| `phishguard/worker` | `backend/` | `../infrastructure/docker/worker.Dockerfile` | `10001:10001` | none | `celery inspect ping` through Redis |
| `phishguard/sandbox-fetch` | `backend/` | `../infrastructure/docker/sandbox-fetch.Dockerfile` | `10002:10002` | 8100 | 2xx from `/health` |
| `phishguard/sandbox-file` | `backend/` | `../infrastructure/docker/sandbox-file.Dockerfile` | `10002:10002` | 8200 | 2xx from `/health` |
| `phishguard/sandbox-qr` | `backend/` | `../infrastructure/docker/sandbox-qr.Dockerfile` | `10002:10002` | 8300 | 2xx from `/health` |
| `phishguard/frontend` | `frontend/` | `../infrastructure/docker/frontend.Dockerfile` | `10001:10001` | 3000 | 2xx (non-5xx) from `/` via Node `fetch` |

Build commands (from the repository root):

```bash
docker build -f infrastructure/docker/backend.Dockerfile       -t phishguard/api:local backend
docker build -f infrastructure/docker/worker.Dockerfile        -t phishguard/worker:local backend
docker build -f infrastructure/docker/sandbox-fetch.Dockerfile -t phishguard/sandbox-fetch:local backend
docker build -f infrastructure/docker/sandbox-file.Dockerfile  -t phishguard/sandbox-file:local backend
docker build -f infrastructure/docker/sandbox-qr.Dockerfile    -t phishguard/sandbox-qr:local backend
docker build -f infrastructure/docker/frontend.Dockerfile      -t phishguard/frontend:local frontend
```

### Design notes

- **Backend images** are multi-stage: a builder installs the package from
  `backend/pyproject.toml` into `/opt/venv`; the runtime stage copies only the
  venv and runtime source, runs as non-root UID/GID `10001`, and contains no
  compiler toolchain or tests. `RUN_MIGRATIONS=1` (on the API image) runs
  `alembic -c alembic.ini upgrade head` once before the main command; leave it
  off when running more than one API replica or when using the migration Job.
  Package list is explicit: `tests/`, virtualenvs and caches are never copied.
  If a new runtime module directory is added to the backend, add it to both
  Dockerfiles.
- **Sandbox images** install only the sandbox HTTP stack (`fastapi`, `uvicorn`)
  and the copied `sandbox/` package. They contain **no** database, Redis,
  Celery, S3 or provider SDKs and no backend core code. Optional pinning of
  versions belongs in `backend/sandbox/<name>/requirements.txt` (none exist
  today). They run as UID/GID `10002` with `read_only` rootfs, dropped
  capabilities, `no-new-privileges`, tmpfs `/tmp`, PID/memory/CPU limits, and
  `uvicorn --no-access-log --no-server-header` so untrusted URLs/payloads are
  not written to stdout access logs.
- **Frontend image** expects `output: "standalone"` (already set in
  `frontend/next.config.ts`) and copies explicit source directories only
  (`app/`, `components/`, `lib/`). `NEXT_PUBLIC_*` arguments are compiled into
  the browser bundle at build time; they are public values, never secrets.
- Docker healthchecks use only tooling present in the slim images (Python stdlib
  or Node `fetch`); no `curl`/`wget` is installed.

## Local full-stack Compose

`docker-compose.apps.yml` runs a complete local environment. It is **local
development/demo only** and is not a production deployment template.

```bash
# 1. Create .env once with fresh random local secrets (never overwrites; never commit).
python scripts/generate_local_secrets.py --write-env

# 2. Validate rendered configuration (no Docker daemon needed).
docker compose --env-file .env -f infrastructure/docker/docker-compose.apps.yml config --quiet

# 3. Start / inspect / stop.
docker compose --env-file .env -f infrastructure/docker/docker-compose.apps.yml up -d --build
python scripts/smoke_test.py --base-url http://localhost:8000
docker compose --env-file .env -f infrastructure/docker/docker-compose.apps.yml down
```

Local endpoints (all published on `127.0.0.1` only): API `http://localhost:8000`,
frontend `http://localhost:3000`, Mailpit UI `http://localhost:8025`. Postgres,
Redis, MinIO and SMTP (Mailpit `1025`) are reachable only on the internal `data`
network.

### Required variables

Compose interpolates `${VAR:?message}` for every secret, so a missing or empty
value aborts rendering with an explicit error. `generate_local_secrets.py
--write-env` fills all of them from `.env.example`:

`POSTGRES_PASSWORD`, `REDIS_PASSWORD`, `S3_ACCESS_KEY_ID`,
`S3_SECRET_ACCESS_KEY`, `AUTH_JWT_PRIVATE_KEY_B64`, `AUTH_JWT_PUBLIC_KEY_B64`,
`API_KEY_HASH_PEPPER`, `PASSWORD_PEPPER`, `MFA_ENCRYPTION_KEY`,
`INTERNAL_SERVICE_TOKEN`.

Optional overrides live in the same `.env` (see `.env.example` and
`compose.env.example`): `API_PORT`, `FRONTEND_PORT`, `MAILPIT_UI_PORT`,
`COMPOSE_NEXT_PUBLIC_API_BASE_URL`, `COMPOSE_S3_ENDPOINT_URL`,
`SANDBOX_MAX_RESPONSE_BYTES`, provider enable flags and keys (all disabled and
empty by default). Base URLs inside the Compose network use service names
(`postgres`, `redis`, `minio`, `mailpit`, `sandbox-fetch`, ...); the backend and
worker receive these via the shared `x-app-env` anchor.

### Services

| Service | Image | Networks | Notes |
|---------|-------|----------|-------|
| `postgres` | `postgres:16-alpine` | `data` | Volume `pgdata`; password required. Local bootstrap superuser — production uses separate RLS-enforced roles. |
| `redis` | `redis:7-alpine` | `data` | AOF persistence, `--requirepass`; Volume `redisdata`. |
| `minio` + `minio-init` | `minio/minio`, `minio/mc` | `data` | Creates the artifacts bucket. No secret env leak outside `data`. |
| `mailpit` | `axllent/mailpit` | `data`, `public` | SMTP 1025 internal, UI on loopback only. |
| `migrate` | built `phishguard/backend:local` | `data` | One-shot `alembic -c alembic.ini upgrade head`; API/worker wait for completion. |
| `backend` | built `phishguard/api:local` | `public`, `data`, `sandbox` | UID 10001, read-only rootfs, published `127.0.0.1:8000`. |
| `worker` | built `phishguard/worker:local` | `data`, `sandbox`, `egress` | UID 10001, read-only rootfs, `--concurrency=2` locally. |
| `frontend` | built `phishguard/frontend:local` | `public` | UID 10001, read-only rootfs with tmpfs `/app/.next/cache`. |
| `sandbox-fetch` | built `phishguard/sandbox-fetch:local` | `sandbox`, `egress` | UID 10002; only sandbox with an egress route. No secrets. |
| `sandbox-file` | built `phishguard/sandbox-file:local` | `sandbox` | UID 10002; internal network only. No secrets. |
| `sandbox-qr` | built `phishguard/sandbox-qr:local` | `sandbox` | UID 10002; internal network only. No secrets. |

### Network model (Compose)

- `public` — bridge; host-published ports are bound to `127.0.0.1` only.
- `data` — `internal: true`; Postgres, Redis, MinIO, Mailpit, API, worker, migrate.
- `sandbox` — `internal: true`; API/worker <-> sandbox services only.
- `egress` — bridge; **only** worker and `sandbox-fetch` are attached. The worker
  needs it for optional LLM/threat-intel providers and email; locally
  `sandbox-fetch` uses it to reach the internet directly.

## Security posture and known gaps

- **No secrets in the repository or images.** Compose requires secret values from
  the environment. `.env` is gitignored; generate it locally and never commit it.
  Deployed environments use a managed secret store (see
  `infrastructure/cloud/deployment-contract.md`).
- **Sandboxes receive no application secrets, no database/Redis/S3 configuration
  and no data-network route.** They are attached only to `sandbox` (plus `egress`
  for `sandbox-fetch`).
- **Sandbox internal auth:** the sandbox services support optional
  `INTERNAL_SERVICE_TOKEN` authentication and otherwise run in local-dev open
  mode. This prototype deliberately does not inject any secret into sandbox
  containers; isolation relies on the internal `sandbox` network (Compose) and
  NetworkPolicy (Kubernetes). See the deployment contract for the accepted-risk
  note and the recommended harden­ing if the cluster network is shared.
- **Egress-proxy gap (important):** `backend/sandbox/fetch/fetcher.py` currently
  validates the destination and connects from a pinned socket directly; it does
  not use HTTP `CONNECT` or proxy environment variables. Local Compose therefore
  lets `sandbox-fetch` reach the internet directly, relying on the in-process
  SSRF controls (public-IP-only, port allowlist 80/443, manual redirect
  re-validation, timeouts, size caps, sanitized output). **Deployments must
  force egress through an allowlisting proxy/gateway at the network layer** (or
  add proxy mode to the fetcher first) and must not copy the Compose `egress`
  network design. The Kubernetes baseline is fail-closed (only DNS + the proxy
  port are allowed for `sandbox-fetch`).
- **Plain containers are not sufficient for deep file detonation.** The
  file/QR images are defense-in-depth static processors; deep dynamic analysis
  requires a microVM/gVisor-class isolated deployment (docs/06 section 6).
- **Healthcheck assumptions:** API health accepts `/health` or `/api/v1/health`;
  sandbox services expose `/health`. If the API health route differs, update
  `backend.Dockerfile`, `infrastructure/cloud/k8s/api.yaml` and the alerts/docs
  together.
- **Backend entrypoints:** at the time these images were authored, the backend
  was still landing `api/main.py`, `workers/celery_app.py` and `alembic.ini`
  from the backend workstream. The commands above follow
  `docs/10-implementation-contract.md`; reconcile the Dockerfile `CMD`/`COPY`
  lists if those entrypoints change.
- **Verification status:** static validation and `docker compose config` were
  run locally without a Docker daemon. **No image was built or started**, and no
  runtime behaviour of these images has been verified here.
