# PhishGuard AI — Deployment Contract

This is the runtime contract shared by `infrastructure/docker/` (local
development), `infrastructure/cloud/k8s/` (Kubernetes baseline) and any other
container runtime. It is provider-neutral. No live environment has been
provisioned against it yet; see the verification status at the end.

## 1. Workloads

| Workload | Image (Dockerfile) | Command | Port | Health / probes | UID:GID | Secret set |
|----------|--------------------|---------|------|-----------------|---------|------------|
| `api` | `backend.Dockerfile` | `uvicorn api.main:app --host 0.0.0.0 --port 8000` | 8000 (HTTP); 9464 metrics exporter when enabled | `GET /health` (fallback `/api/v1/health`) 2xx | 10001:10001 | api |
| `worker` | `worker.Dockerfile` | `celery -A workers.celery_app worker -Q investigations,actions,maintenance --loglevel=INFO [--concurrency=N]` | 9464 metrics exporter when enabled | `celery inspect ping` via broker | 10001:10001 | worker |
| `migrate` | `backend.Dockerfile` | `alembic -c alembic.ini upgrade head` | none | exit 0 | 10001:10001 | migrate |
| `sandbox-fetch` | `sandbox-fetch.Dockerfile` | `uvicorn sandbox.fetch.app:app --host 0.0.0.0 --port 8100 --workers 1 --no-access-log --no-server-header` | 8100 | `GET /health` | 10002:10002 | **none** |
| `sandbox-file` | `sandbox-file.Dockerfile` | `uvicorn sandbox.file.app:app --host 0.0.0.0 --port 8200 --workers 1 --no-access-log --no-server-header` | 8200 | `GET /health` | 10002:10002 | **none** |
| `sandbox-qr` | `sandbox-qr.Dockerfile` | `uvicorn sandbox.qr.app:app --host 0.0.0.0 --port 8300 --workers 1 --no-access-log --no-server-header` | 8300 | `GET /health` | 10002:10002 | **none** |
| `frontend` (optional) | `frontend.Dockerfile` | `node server.js` (Next.js standalone) | 3000 | `GET /` non-5xx | 10001:10001 | **none** |

All images are non-root with read-only-root-filesystem support. Writable paths
are tmpfs/emptyDir only: `/tmp` (API 64 MiB, worker 128 MiB, migrate 32 MiB,
sandboxes 64–128 MiB, frontend 64 MiB) and `/app/.next/cache` (frontend
128 MiB). No workload needs a host mount, Docker socket, service-account token
(auto-mounted tokens are disabled in Kubernetes) or writable application tree.
No workload runs database migrations at startup in the cluster; migrations are
the one-shot `migrate` workload. On the API image only, `RUN_MIGRATIONS=1` runs
`alembic upgrade head` first and is intended for single-instance local use.

## 2. Secret and configuration contract

Non-secret configuration lives in a ConfigMap (`phishguard-config` for the app
namespace, `phishguard-sandbox-config` for the sandbox namespace) and mirrors
`.env.example` keys: app URLs (`APP_ENV=production`, `API_BASE_URL`,
`FRONTEND_BASE_URL`, `CORS_ALLOWED_ORIGINS` as an explicit allowlist, never
`*`), budgets, retention, upload limits, sandbox service URLs/timeouts, SMTP
host/port/STARTTLS and `*_ENABLED` provider flags (all `false` by default).

Secrets are provisioned from a managed secret manager (External Secrets
Operator, Secrets Store CSI driver or the platform's native injection). They
are never committed and never delivered to sandbox pods or frontend. Baseline
Kubernetes Secret names and keys:

### `phishguard-api-secrets` (namespace `phishguard`)

| Key | Required | Notes |
|-----|----------|-------|
| `DATABASE_URL` | yes | `postgresql+asyncpg://<app_role>:<password>@<private-host>:5432/<db>?ssl=require`; non-superuser, RLS-enforced, `NOBYPASSRLS` role |
| `REDIS_URL` | yes | `rediss://:<password>@<private-host>:6379/0` (TLS + auth) |
| `CELERY_BROKER_URL` | yes | `rediss://:<password>@<private-host>:6379/1` |
| `CELERY_RESULT_BACKEND` | yes | `rediss://:<password>@<private-host>:6379/2` |
| `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY` | yes | Scoped to the artifacts bucket only |
| `AUTH_JWT_PRIVATE_KEY_B64`, `AUTH_JWT_PUBLIC_KEY_B64` | yes | Base64-encoded Ed25519 PKCS#8 / SPKI PEM pair; `AUTH_JWT_ALGORITHM=EdDSA` |
| `API_KEY_HASH_PEPPER`, `PASSWORD_PEPPER` | yes | ≥ 32 random bytes each, base64/hex; rotating invalidates existing hashes |
| `MFA_ENCRYPTION_KEY` | yes | Base64 32-byte key (KMS-backed in production); rotating requires re-encryption |
| `INTERNAL_SERVICE_TOKEN` | yes | High-entropy shared secret for internal service calls (API side) |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | if SMTP relay uses auth | Optional only when the relay authenticates by workload identity |

Provider/LLM keys (`OPENAI_API_KEY`, `VIRUSTOTAL_API_KEY`,
`URLHAUS_AUTH_KEY`, `PHISHTANK_APP_KEY`, `ABUSEIPDB_API_KEY`,
`OPENPHISH_API_KEY`, `GOOGLE_WEB_RISK_PROJECT_ID` /
`GOOGLE_APPLICATION_CREDENTIALS`, `SENTRY_DSN`, `OTEL_EXPORTER_OTLP_*`) are
**optional** and must stay unset/disabled until licence and commercial-use
review is documented (`docs/02-architecture.md` §9). When enabled, add only the
needed keys to the workload that uses them.

### `phishguard-worker-secrets` (namespace `phishguard`)

Same `DATABASE_URL`, `REDIS_URL`, `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`,
`S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `INTERNAL_SERVICE_TOKEN` and
`SMTP_USERNAME`/`SMTP_PASSWORD` as above, **plus** enabled provider keys and
optional `GOOGLE_APPLICATION_CREDENTIALS`. Do **not** put
`AUTH_JWT_PRIVATE_KEY_B64`, `API_KEY_HASH_PEPPER`, `PASSWORD_PEPPER` or
`MFA_ENCRYPTION_KEY` in the worker secret; the worker does not need them. If
worker-side connector secret encryption is added later and needs the MFA/KMS
key, grant it through a dedicated KMS identity rather than copying the API
secret.

### `phishguard-migrate-secrets` (namespace `phishguard`)

| Key | Required | Notes |
|-----|----------|-------|
| `DATABASE_MIGRATION_URL` | yes | Schema-owner / migration role only; never mounted into API or worker; prefer a short-lived credential issued per release |

### Sandbox configuration (no Secret)

`sandbox-fetch` reads `SANDBOX_ALLOWED_PORTS` (default `80,443`),
`SANDBOX_MAX_RESPONSE_BYTES` (default `2097152`, hard cap 5 MiB),
`SANDBOX_FETCH_TIMEOUT_SECONDS` (default 10, max 30),
`SANDBOX_FETCH_CONNECT_TIMEOUT_SECONDS` (default 3) and, for forward
compatibility, `SANDBOX_EGRESS_PROXY_URL` (currently ignored by the fetcher).
`sandbox-qr` reads `SANDBOX_QR_MAX_IMAGE_BYTES` (default 5 MiB) and
`SANDBOX_QR_MAX_PIXELS` (default 25,000,000). `sandbox-file` uses its built-in
caps (25 MiB body, archive entries/depth/uncompressed/ratio limits).

- **Client IP allowlists / hostnames:** none are required between services;
  internal URLs use cluster DNS or Compose service names.
- **Local vs production values:** URLs in `.env.example` like
  `redis://localhost:6379` are local defaults only. Deployments must set the
  private TLS endpoints above. `scripts/generate_local_secrets.py` output is
  **local development only**.

## 3. Network and egress matrix

| Source | Destination | Ports | Production posture |
|--------|-------------|-------|--------------------|
| Ingress controller/LB | `api` | 8000/TCP | Public via WAF + TLS only |
| Ingress controller/LB | `frontend` | 3000/TCP | Public via CDN/TLS if self-hosted |
| Monitoring namespace | `api`, `worker` | 9464/TCP | Metrics scrape only |
| `api` | PostgreSQL, Redis, object storage | 5432, 6379, 443 (or 9000 in-VPC) | Private endpoints, TLS, credentials from secret |
| `api` | sandbox services | 8100, 8200, 8300 | Internal only; API holds `INTERNAL_SERVICE_TOKEN`; sandboxes do not validate it in the baseline (see §6) |
| `worker` | PostgreSQL, Redis, object storage | 5432, 6379, 443 (or 9000) | Private endpoints, TLS |
| `worker` | sandbox services | 8100, 8200, 8300 | Internal only |
| `worker` | public LLM / threat-intel APIs | 443/TCP | Only when the provider is enabled; no private/link-local destinations |
| `worker` | SMTP relay | 587/2525/TCP (STARTTLS) or private 443 | Only when email delivery is enabled |
| `migrate` | PostgreSQL | 5432/TCP | Private endpoint; migration role |
| `sandbox-fetch` | cluster DNS | 53/UDP+TCP | Name resolution for validation |
| `sandbox-fetch` | **egress proxy/gateway only** | 3128/TCP in baseline policy | Then proxy → public internet 80/443 only; blocks private/loopback/link-local/metadata/CGNAT/reserved and non-web ports. **Current fetcher does not speak proxy protocol** — see §6 |
| `sandbox-file`, `sandbox-qr` | none | — | No egress rules; no DNS; no credentials |
| `frontend` | none | — | DNS only; browsers call the public API directly |
| Any pod | cloud metadata `169.254.169.254` | — | Blocked in NetworkPolicy public rules; still require IMDSv2/hop-limit hardening |
| Any pod | public internet inbound | — | Denied (default-deny) |

Kubernetes NetworkPolicy is L3/L4 and cannot express FQDNs, private endpoint
identities or cloud metadata identity; pair it with cloud firewall/security
groups and CNI FQDN policies in production.

## 4. Migration contract

1. Back up/snapshot before destructive or long-locking changes; verify the
   snapshot exists.
2. Run `alembic -c alembic.ini upgrade head` exactly once per release via the
   `migrate` workload, using `DATABASE_MIGRATION_URL` and the migration image
   digest, before new API/worker versions start.
3. Use expand/contract migrations (add nullable/backfill/switch/drop in
   separate releases) so the previous app version keeps working during
   rolling deploys. Take explicit lock timeouts in migration scripts.
4. Migrations must be idempotent-safe for retry after crash and must never
   require interactive input.
5. Verify completion (`kubectl wait` / job exit 0) and schema revision before
   rolling Deployments. Do not run migrations from API replicas concurrently.
6. Failure handling: stop the rollout, inspect logs, fix forward or restore
   via PITR (never drop production data to "retry cleanly"). The previous app
   version should remain able to serve against the previous schema on rollback.

## 5. Identity, auth and runtime configuration invariants

- `APP_ENV=production` (anything other than local/test enables production
  defaults: secure cookies, privileged MFA requirement, celery execution mode).
- `TRUST_PROXY_HEADERS` defaults to false; enable only behind a trusted proxy
  that strips client-supplied forwarding headers. Kubernetes baseline leaves it
  unset (false). Ensure forwarded-header handling is validated before enabling.
- `CORS_ALLOWED_ORIGINS` must be an explicit list of HTTPS origins, never `*`.
- Do not enable `AUTH_DEV_RETURN_TOKENS`; it is ignored outside local/test
  environments, but keep it unset in deployed config.
- Provider adapters and LLM stay disabled by default and report
  `not_configured` without credentials. Never represent an unconfigured
  provider as connected.
- Logs, audit logs and telemetry must exclude raw artifacts, credentials,
  tokens and URL userinfo (`docs/06` §10).

## 6. Accepted gaps and hardening backlog

| Gap | Effect if unaddressed | Required action before production |
|-----|-----------------------|-----------------------------------|
| Fetcher does not use `SANDBOX_EGRESS_PROXY_URL` / HTTP proxy; uses pinned direct sockets | Strict Kubernetes NetworkPolicy fails closed (fetch unavailable); Compose relies on direct egress + in-process SSRF controls | Add proxy-mode support to the fetcher or deploy a transparent/forced egress gateway (see `cloud/README.md` §6) |
| Sandboxes intentionally receive no `INTERNAL_SERVICE_TOKEN`; services run in local-dev open mode | Any pod able to reach sandbox IPs on 8100/8200/8300 could call them; mitigated by NetworkPolicy allowing only `api`/`worker` pods; Compose internal `sandbox` network | Keep NetworkPolicy enforced; if cluster network is shared/untrusted, introduce a narrowly scoped secret token for callers and sandboxes |
| Backend API/worker entrypoints and metric emission were not yet present when this contract was written | Images cannot serve traffic and dashboards/alerts have no series until backend lands | Reconcile `api.main:app`, `workers.celery_app`, `alembic.ini`, health routes and metric names against the backend release; then run smoke tests |
| Plain containers for `sandbox-file`/`sandbox-qr` | Not sufficient isolation for deep dynamic detonation | Deep sandbox adapter must run in microVM/gVisor-class isolation (docs/06 §6) |
| Provider licence/commercial-use review pending | Enabling providers may breach terms | Keep `*_ENABLED=false` until review is documented and credentials are provisioned |
| No provider IaC / cluster apply / image builds verified | Deployment path is untested on a real target | Apply in staging, run kustomize/kubeconform/policy checks, image scan/sign, load and restore drills (G6) |

## 7. Verification status

Validated locally (no Docker daemon, no cluster, no browser):

- `docker compose --env-file <generated-local-env> -f docker-compose.yml config --quiet`
  and the same for `infrastructure/docker/docker-compose.apps.yml`.
- Static checks in `scripts/validate_infra.py` (YAML/JSON parse, Kustomize
  coverage, workload security contexts, Compose interpolation/sandbox isolation,
  alert shape + runbook links, dashboard layout, extension manifest/icons/JS
  syntax).
- `scripts/verify_no_secrets.py` heuristic scan; `scripts/smoke_test.py` unit
  behaviour only against a local fake/absent server (no deployed API existed).

Not validated: image builds, container runtime behaviour, actual Kubernetes
API-server admission, CNI policy enforcement, managed-service connectivity,
observability ingestion, or live scans.
