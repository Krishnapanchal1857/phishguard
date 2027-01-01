# TODO / Implementation Status

Legend: `[ ]` not started · `[~]` in progress · `[x]` done and verified · `[!]` blocked

Repository status: **Active implementation (Phases 1–5 largely built; 75/75 backend tests passing).**  
Several items remain pending or scaffolded: 6 frontend pages, Celery workers, Alembic migrations, live threat-intel credentials/licensing, real ML datasets/models, and the browser extension.

## Phase 0 — Intake and architecture review

- [x] Inspect workspace for existing code and uploaded documents
- [!] Ingest and reconcile original project documentation (not present in workspace)
- [x] Requirements traceability matrix (`docs/01-requirements-traceability.md`)
- [x] Architecture document (`docs/02-architecture.md`)
- [x] Agent responsibility and permission matrix (`docs/03-agent-responsibility-permission-matrix.md`)
- [x] Database data model and ER diagram (`docs/04-data-model.md`)
- [x] API specification (`docs/05-api-specification.md`)
- [x] Security threat model (`docs/06-security-threat-model.md`)
- [x] Development roadmap (`docs/07-development-roadmap.md`)
- [x] Initial repository structure (`docs/08-repository-structure.md`)
- [x] UI design tokens, component inventory, breakpoints and layout system (`docs/09-ui-design-system.md`)
- [x] Implementation contract (`docs/10-implementation-contract.md`)
- [ ] Architecture review sign-off by product owner
- [ ] Resolve open decisions in `docs/02-architecture.md` §17

## Phase 1 — Foundation

- [x] Backend Python package (`backend/pyproject.toml`), Next.js app (`frontend/`), CI workflow (`.github/workflows/ci.yml`)
- [x] Local Docker Compose stack (`docker-compose.yml`: PostgreSQL, Redis, MinIO, Mailpit)
- [~] Database schema & migrations: SQLAlchemy models implemented; `create_local_schema()` works for local/test, **Alembic migrations & forced Postgres RLS policies still pending**
- [x] Design-system glass components and app shell (`frontend/components/`)
- [x] Auth, tokens, passwords, MFA, API keys, rate limiting, RBAC (`backend/security/`, `backend/api/routers/auth.py`)
- [x] Organizations, memberships, audit log, request IDs, error envelope
- [~] Verification: backend `pytest backend/tests` passes (**75/75**); frontend `typecheck`/`build`/E2E still to verify regularly

## Phase 2 — Detection and intelligence

- [x] URL, email, message, QR, file, and UPI detection modules (`backend/detection/`)
- [x] Isolated sandbox FastAPI services: `fetch`, `file`, `qr` (`backend/sandbox/`)
- [x] Deterministic risk engine with versioned logic and explanations (`backend/detection/risk/engine.py`)
- [~] ML pipeline code implemented (`ml-models/src/phishguard_ml/`: features, train, evaluate, inference, OOD); **no real-world licensed datasets or deployed trained models yet**
- [x] Provider adapter framework: caching, rate limits, retries, circuit breaker, provenance (`backend/intelligence/`)
- [x] Provider adapters implemented & unit tested: VirusTotal, URLhaus, PhishTank, Google Web Risk, AbuseIPDB, OpenPhish, RDAP, DNS
- [!] Licensing review & live credentials before enabling providers; adapters remain `not_configured`

## Phase 3 — Multi-agent investigation engine

- [x] Agent specs (00–08) and seeding (`backend/agents/registry.py`)
- [x] Static tool catalogue & ownership matrix (`backend/tools/registry.py`)
- [~] Investigation orchestrator: deterministic bounded state-machine runner implemented (`backend/workflows/runner.py`) with budgets, deadlines, evidence & approvals; **LangGraph checkpointer not wired**
- [ ] Celery worker app & task modules (`backend/workers/` currently has README only); `dispatch.py` falls back to inline / FastAPI background tasks
- [x] SSE progress stream endpoint (`backend/api/routers/events.py`)
- [~] Frontend investigation detail (`frontend/app/(app)/investigations/[id]/page.tsx`) currently polls every 3s; **wire SSE hook (`use-investigation-events.ts`)**
- [x] Workflow smoke & approval resume tests (`backend/tests/workflow/`, `backend/tests/api/`)

## Phase 4 — Evidence, correlation and reporting

- [x] Evidence store & object storage services (`backend/services/evidence.py`, `object_storage.py`)
- [x] Campaign & correlation service (`backend/services/campaigns.py`)
- [x] Report generation grounded in persisted evidence (`backend/services/reports.py`)
- [x] Frontend `/intelligence` overview page (indicators & campaigns)
- [ ] Frontend `/intelligence/campaigns` page (currently scaffolded placeholder)
- [ ] Frontend `/intelligence/graph` React Flow workspace (currently scaffolded placeholder)

## Phase 5 — Response, approvals and notifications

- [x] Response action catalogue & services (`backend/services/actions.py`, `backend/api/routers/response.py`)
- [x] Approval workflow, expiry, and resume-from-approval (`backend/tests/api/test_approval_resume_api.py`)
- [x] Notifications & organization settings APIs (`backend/api/routers/notifications.py`, `organizations.py`, `admin.py`)
- [x] Frontend `/approvals`, `/response`, `/history`, `/analytics`, `/awareness`, `/settings`, and all 5 scanner pages
- [ ] Frontend admin pages (currently scaffolded placeholders): `/admin`, `/admin/logs`, `/admin/members`, `/admin/organization`

## Phase 6 — Hardening, extension and private beta

- [x] Dockerfiles, K8s manifests & network policies (`infrastructure/`)
- [x] Prometheus alerts & 6 operational runbooks (`infrastructure/observability/`)
- [x] Secret-hygiene & infra validation scripts (`scripts/verify_no_secrets.py`, `scripts/validate_infra.py`)
- [ ] Initialize Git repository (workspace currently has no `.git/`)
- [ ] Update stale subfolder READMEs (e.g. `backend/database/README.md`, `backend/workers/README.md`)
- [ ] Browser extension prototype (`browser-extension/` currently has README only)
- [ ] Load/performance testing, query review, index tuning, penetration test plan
- [ ] Private beta deployment, backups, and restore drill
- [ ] Evaluation report on time-separated unseen real-world data

## Open blockers / risks

- No live threat-intel provider credentials or confirmed commercial-use permissions are available.
- Provider licensing (especially PhishTank, URLhaus, OpenPhish, Google Web Risk) must be reviewed before commercial enablement.
- Real-world ML datasets with defensible licensing and time-separated labels must be selected before training production models.
