# PhishGuard AI

Autonomous Phishing Investigation, Threat Intelligence, and Cyber Defense Platform.

PhishGuard AI is a multi-tenant cybersecurity SaaS platform for individuals, businesses, IT administrators, and security analysts. It detects, investigates, and responds to phishing URLs, malicious email, SMS/messaging scams, QR-code phishing, suspicious files, brand impersonation, and related campaigns.

A backend-enforced permission system, immutable evidence store, and deterministic risk engine surround a bounded multi-agent investigation workflow. Risk scores, permissions, and response approvals are always enforced in backend code—never invented by an LLM.

---

## Project Status

The repository is actively implemented beyond Phase 0 with a runnable FastAPI backend, Next.js frontend, isolated sandbox services, threat-intelligence adapters, ML pipeline code, Docker/Kubernetes manifests, and passing backend tests (**75 passed** via `pytest backend/tests`).

| Area | Status | Notes |
|------|--------|-------|
| Architecture & specs (`docs/01`–`10`) | Complete | Requirements, architecture, agent matrix, data model, API spec, threat model, UI design system |
| Backend API (`backend/api/`) | Implemented | 13 FastAPI routers under `/api/v1` including SSE events (`/investigations/{id}/events`) |
| Auth, RBAC, security (`backend/security/`) | Implemented | JWT, Argon2, MFA/TOTP, API keys, rate limiting, redaction |
| Detection & risk engine (`backend/detection/`) | Implemented | URL, email, message, QR, file, UPI analyzers + deterministic risk scoring |
| Sandbox services (`backend/sandbox/`) | Implemented | Isolated `fetch`, `file`, and `qr` FastAPI services |
| Threat intelligence (`backend/intelligence/`) | Implemented (adapters) | 8 adapters + cache, rate limit, circuit breaker; stay `not_configured` until API keys & licensing are supplied |
| Agent registry & workflow runner (`backend/agents/`, `backend/workflows/`) | Implemented | 9 agent specs (00–08), tool ownership matrix, deterministic bounded state-machine runner |
| Backend tests (`backend/tests/`) | Passing | 75/75 passing (API smoke, approval resume, workflow smoke, provider contracts/resilience) |
| Frontend (`frontend/`) | Mostly implemented | Landing, auth, overview, all 5 scanners, investigation detail, history, approvals, response, agents, analytics, awareness, intelligence, settings |
| Frontend scaffolded pages | Pending | 6 placeholders: `/admin`, `/admin/logs`, `/admin/members`, `/admin/organization`, `/intelligence/campaigns`, `/intelligence/graph` |
| ML pipeline (`ml-models/`) | Pipeline only | Code for features/train/eval/inference/OOD; only synthetic demo generator bundled (real-world corpora pending license) |
| Celery worker (`backend/workers/`) | Pending | README only; runner falls back to inline / FastAPI background tasks |
| Database migrations (Alembic) | Pending | Local/test startup uses `create_local_schema()`; no Alembic migration scripts yet |
| Browser extension (`browser-extension/`) | Pending | README only |
| Infra & CI (`infrastructure/`, `.github/`) | Implemented | Dockerfiles, Compose, K8s manifests + network policies, Prometheus alerts, 6 runbooks, CI workflow |

See [`TODO.md`](TODO.md) for the detailed checklist.

---

## Quick Start (Local Development)

### Prerequisites

* **Python 3.12+**
* **Node.js 20.9+** and npm
* **Docker Desktop** (optional for local PostgreSQL, Redis, MinIO, and Mailpit)

### 1. Configure environment variables

From the repository root (`phishguard-ai/`):

**Windows (PowerShell):**
```powershell
# Generate .env with fresh local-only secrets (only if .env does not exist)
.\.venv\Scripts\python.exe scripts\generate_local_secrets.py --write-env --path .env

# Configure frontend public env
Copy-Item frontend\.env.example frontend\.env.local
```

**macOS / Linux:**
```bash
python3 scripts/generate_local_secrets.py --write-env --path .env
cp frontend/.env.example frontend/.env.local
```

Default `frontend/.env.example` expects the backend at `NEXT_PUBLIC_API_BASE_URL=http://localhost:8000/api/v1`.

*(If you do not have a Python virtualenv yet, run `scripts\bootstrap_dev.ps1` on Windows or `scripts/bootstrap_dev.sh` on macOS/Linux. Note that the Celery step printed by the bootstrap script is not available yet—skip it.)*

### 2. Optional: start local data services

```powershell
docker compose up -d
```

Starts **PostgreSQL** (`:5432`), **Redis** (`:6379`), **MinIO** (`:9000` / console `:9001`), and **Mailpit** (`:1025` / UI `:8025`).

### 3. Run the backend API

From the repository root:

**Windows (PowerShell):**
```powershell
cd backend
..\.venv\Scripts\python.exe -m uvicorn api.main:app --reload --port 8000
```

**macOS / Linux:**
```bash
cd backend
../.venv/bin/python -m uvicorn api.main:app --reload --port 8000
```

* Health check: `http://localhost:8000/health`
* Readiness check: `http://localhost:8000/ready`
* OpenAPI / Swagger UI (local/test only): `http://localhost:8000/docs`

In local/test mode, startup automatically initializes the schema via `create_local_schema()` and seeds agent definitions.

### 4. Run the frontend (separate terminal)

```powershell
cd frontend
npm run dev
```

*(Run `npm ci` first if `frontend/node_modules` is not installed.)*

* App URL: `http://localhost:3000`

### 5. Run tests & smoke checks

From the repository root:

```powershell
# Backend test suite (75 tests)
.\.venv\Scripts\python.exe -m pytest backend\tests -q

# Frontend typecheck / production build
cd frontend; npm run typecheck; npm run build

# Live API smoke test (with the backend running on port 8000)
.\.venv\Scripts\python.exe scripts\smoke_test.py --base-url http://localhost:8000

# Secret-hygiene check
.\.venv\Scripts\python.exe scripts\verify_no_secrets.py
```

---

## Repository Layout

| Path | Description |
|------|-------------|
| `backend/api/` | FastAPI app, middleware, errors, pagination, and 13 routers |
| `backend/database/` | SQLAlchemy 2 models (`identity`, `investigations`, `response`) and session helpers |
| `backend/detection/` | URL, email, message, QR, file, and UPI analyzers + deterministic risk engine |
| `backend/intelligence/` | Threat-intel registry, caching, rate limiting, circuit breaker, and 8 provider adapters |
| `backend/sandbox/` | Isolated `fetch`, `file`, and `qr` FastAPI services |
| `backend/agents/` & `backend/tools/` | Agent catalogue (00–08) and static tool ownership matrix |
| `backend/workflows/` | Bounded investigation runner (`runner.py`), tools, and dispatch (`dispatch.py`) |
| `backend/services/` | Domain services (actions, audit, auth, campaigns, evidence, reports, rules, etc.) |
| `backend/security/` | Password hashing, tokens, MFA, API keys, RBAC, redaction, rate limiting |
| `backend/tests/` | Pytest suite for API, workflows, approvals, and threat-intel providers |
| `backend/workers/` | Reserved for Celery worker app & tasks (not yet implemented) |
| `frontend/` | Next.js App Router web app (glassmorphism design system, Tailwind CSS v4, Recharts, React Flow) |
| `ml-models/` | Training, evaluation, feature, inference, and OOD modules + dataset registry |
| `infrastructure/` | Dockerfiles, Compose, Kubernetes manifests, network policies, Prometheus alerts, runbooks |
| `scripts/` | Dev bootstrap, local secret generator, smoke test, infra validator, secret scanner |
| `browser-extension/` | Reserved for Manifest V3 browser extension (not yet implemented) |
| `docs/` | Architecture review artifacts (`01`–`10`) and ADRs |

---

## Tech Stack

| Layer | Technology |
|-------|------------|
| Frontend | Next.js 16 (App Router), React 19, TypeScript, Tailwind CSS v4, Recharts, `@xyflow/react` |
| Backend | Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2 (async) |
| Workflow | Deterministic bounded runner (`backend/workflows/runner.py`); Celery/LangGraph planned |
| AI / ML | scikit-learn pipeline scripts (`ml-models/`); real-world datasets pending licensing |
| Data | PostgreSQL 16 (or SQLite for local/test), Redis 7, MinIO / S3-compatible object storage |
| Delivery | Docker, Kubernetes manifests, GitHub Actions CI |

---

## Architecture & Review Docs

Start with [`docs/README.md`](docs/README.md):

| # | Document |
|---|----------|
| 1 | [`docs/01-requirements-traceability.md`](docs/01-requirements-traceability.md) |
| 2 | [`docs/02-architecture.md`](docs/02-architecture.md) |
| 3 | [`docs/03-agent-responsibility-permission-matrix.md`](docs/03-agent-responsibility-permission-matrix.md) |
| 4 | [`docs/04-data-model.md`](docs/04-data-model.md) |
| 5 | [`docs/05-api-specification.md`](docs/05-api-specification.md) |
| 6 | [`docs/06-security-threat-model.md`](docs/06-security-threat-model.md) |
| 7 | [`docs/07-development-roadmap.md`](docs/07-development-roadmap.md) |
| 8 | [`docs/08-repository-structure.md`](docs/08-repository-structure.md) |
| 9 | [`docs/09-ui-design-system.md`](docs/09-ui-design-system.md) |
| 10 | [`docs/10-implementation-contract.md`](docs/10-implementation-contract.md) |

---

## Known Limitations

* **Threat-intelligence providers** (`virustotal`, `urlhaus`, `phishtank`, `google_web_risk`, `abuseipdb`, `openphish`, etc.) stay `not_configured` until valid credentials and commercial-use licensing are reviewed and added.
* **ML models** are not trained on real-world data yet; `ml-models/datasets/registry.json` contains only an in-repo synthetic demo generator for pipeline testing.
* **Background workers** (Celery) and **Alembic migrations** are not implemented yet.
* **Admin subpages, campaigns view, and threat graph** (`/admin/*`, `/intelligence/campaigns`, `/intelligence/graph`) are currently scaffolded placeholders.
* **Keep `.env` and `.env.local` local**—never commit generated secrets or API keys.
#   P h i s h - G u a r d 
 
 
