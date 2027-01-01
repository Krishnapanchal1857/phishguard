# 08 — Repository Structure

Status: **Draft for review** · The directories and placeholder READMEs exist; application code is not started.

## 1. Actual structure created in Phase 0

```text
phishguard-ai/
├── README.md                      # Project overview, status, doc index
├── TODO.md                        # Phase checklist and blockers
├── .env.example                   # Non-secret configuration template (all secrets blank)
├── .gitignore
├── docker-compose.yml             # Local dependencies only: PostgreSQL, Redis, MinIO, Mailpit
├── docs/
│   ├── README.md                  # Review package guide and source gap
│   ├── 01-requirements-traceability.md
│   ├── 02-architecture.md
│   ├── 03-agent-responsibility-permission-matrix.md
│   ├── 04-data-model.md
│   ├── 05-api-specification.md
│   ├── 06-security-threat-model.md
│   ├── 07-development-roadmap.md
│   ├── 08-repository-structure.md
│   ├── 09-ui-design-system.md
│   └── adr/
│       └── README.md              # ADR process; ADR files added as decisions are accepted
├── frontend/
│   └── README.md                  # Planned Next.js application
├── backend/
│   ├── README.md                  # Planned Python package and runtime roles
│   ├── api/                       # FastAPI routers, dependencies, middleware
│   ├── agents/                    # Agent registry + subgraphs (00–08)
│   ├── tools/                     # Tool Gateway and tool implementations
│   ├── detection/                 # URL/email/SMS/QR/file pipelines + risk engine
│   ├── intelligence/              # Provider adapters, normalization, caching
│   ├── workflows/                 # LangGraph investigation graph, state, budgets
│   ├── database/                  # SQLAlchemy models, repositories, Alembic migrations, RLS
│   ├── security/                  # AuthN/Z, permissions, RLS context, redaction, SSRF policy
│   ├── services/                  # Domain services (evidence, actions, approvals, reports)
│   ├── schemas/                   # Shared Pydantic API/agent/tool schemas
│   ├── workers/                   # Celery app, jobs, queues, recovery sweeper
│   ├── sandbox/                   # Isolated fetch/file/QR service entrypoints
│   └── tests/                     # Unit, integration, API, agent, security, DB isolation tests
├── browser-extension/
│   └── README.md                  # Planned Manifest V3 prototype
├── ml-models/
│   └── README.md                  # Dataset registry, training, evaluation, model cards
├── infrastructure/
│   └── README.md                  # Dockerfiles, Terraform/cloud, observability, CI/CD deployment
└── scripts/
    └── README.md                  # Dev setup, secret generation, evaluation, migration helpers
```

Every directory README states its responsibility and planned contents. Empty directories
are intentionally tracked with a README; no fake modules or stub endpoints exist.

## 2. Planned frontend structure (Phase 1+)

```text
frontend/
├── package.json, pnpm-lock.yaml, tsconfig.json, next.config.ts, eslint.config.*
├── tailwind.config.* (or CSS-first Tailwind v4 config), postcss.config.*
├── public/                        # Static branding assets only (no secrets)
├── app/
│   ├── layout.tsx, globals.css    # Theme tokens, root providers
│   ├── (marketing)/page.tsx       # Landing
│   ├── (auth)/login|register|verify-email|forgot-password|reset-password/page.tsx
│   └── (app)/
│       ├── layout.tsx             # GlassSidebar / GlassNavbar shell, org switcher
│       ├── overview/page.tsx
│       ├── investigations/[id]/page.tsx        # Investigation Command Center
│       ├── scanners/url|email|message|qr|file/page.tsx
│       ├── intelligence/{indicators,campaigns,graph}/...
│       ├── agents/{page.tsx,[agentKey]/runs/...}
│       ├── response/{page.tsx}    # Incident response center
│       ├── approvals/page.tsx
│       ├── history/page.tsx
│       ├── analytics/page.tsx
│       ├── awareness/page.tsx
│       └── admin/{members,organization,integrations,rules,audit,usage}/page.tsx
├── components/
│   ├── glass/                     # Design-system primitives only
│   ├── charts/                    # Recharts wrappers with accessible tables
│   ├── graph/                     # React Flow wrappers + list fallback
│   └── domain/                    # RiskIndicator, AgentStatusCard, EvidenceCard, etc.
├── lib/
│   ├── api/                       # Typed fetch client, SSE reader, problem+json handling
│   ├── hooks/                     # useInvestigationEvents, useOrg, etc.
│   ├── auth/                      # In-memory token handling, refresh single-flight
│   └── utils/                     # Formatting, safe link handling, risk copy
├── content/awareness/             # Versioned static awareness content
├── styles/                        # Tokens, theme CSS
└── tests/                         # Vitest + Playwright (unit, a11y, responsive)
```

Server Components render shells and static content; client components handle charts,
forms, uploads, SSE and React Flow. No provider secrets or privileged business logic live in
the frontend. All data comes from `/api/v1`.

## 3. Planned backend structure and dependency rules

```text
backend/
├── pyproject.toml                 # Python 3.12+, uv lock, Ruff/mypy/pytest config
├── alembic.ini
├── api/
│   ├── main.py                    # App factory, middleware, routers, lifespan
│   ├── deps.py                    # Auth, org context, permissions, DB session
│   └── routers/                   # auth, users, investigations, scans, intel, agents, response, admin, events
├── agents/
│   ├── registry.py                # Agent definitions + allowlists (single source)
│   ├── base.py                    # Shared subgraph/state/IO helpers
│   ├── orchestrator/              # Agent 00
│   ├── url_investigation/         # Agent 01
│   ├── email_investigation/       # Agent 02 (+ file analysis)
│   ├── smishing/                  # Agent 03
│   ├── qr_investigation/          # Agent 04
│   ├── threat_intelligence/       # Agent 05
│   ├── ml_detection/              # Agent 06
│   ├── brand_correlation/         # Agent 07
│   └── decision_response/         # Agent 08
├── tools/
│   ├── registry.py                # Tool catalogue + schemas + ownership
│   ├── gateway.py                 # The only tool invocation path
│   └── implementations/           # Thin adapters calling detection/intelligence/sandbox/services
├── detection/
│   ├── url/, email/, sms/, qr/, file/
│   ├── rules/                     # Rule compiler/executor, keyword packs
│   ├── risk/                      # Deterministic risk engine + versioned weights
│   └── normalization.py
├── intelligence/
│   ├── providers/                 # virustotal, urlhaus, phishtank, web_risk, abuseipdb, openphish, rdap, dns
│   ├── registry.py, cache.py, rate_limit.py, circuit_breaker.py, schemas.py
├── workflows/
│   ├── investigation_graph.py     # Nodes, edges, checkpointer, interrupts
│   ├── state.py, budgets.py, planner.py, events.py
├── database/
│   ├── models/                    # SQLAlchemy models by domain
│   ├── repositories/              # Tenant-scoped queries; set_local_context helpers
│   ├── migrations/                # Alembic versions + RLS/role setup
│   └── session.py                 # Engine/pool, transaction-local settings, RLS context
├── security/
│   ├── auth/                      # Passwords, JWT, refresh rotation, MFA, step-up
│   ├── permissions.py             # Role/scope matrix, approval invariants
│   ├── redaction.py               # PII/secret scrubbing
│   ├── ssrf.py                    # IP rules, pinned resolution, redirect validation
│   ├── prompt_safety.py           # Data-block framing + output schemas
│   └── rate_limit.py
├── services/
│   ├── evidence.py, risk.py, correlation.py, campaigns.py, reports.py
│   ├── actions/{catalogue.py,executor.py,verification.py,connectors/}
│   ├── approvals.py, notifications.py, audit.py, retention.py, analytics.py, object_storage.py
├── schemas/                       # Pydantic models shared across modules
├── workers/
│   ├── celery_app.py, tasks/{investigations.py,maintenance.py,actions.py,reports.py,exports.py}
│   └── recovery.py                # Lease sweeper, stale job requeue
├── sandbox/
│   ├── fetch/                     # Pinned-IP fetch + redirect/TLS capture
│   ├── file/                      # Static/deep file inspection
│   ├── qr/                        # Image validation + decode
│   └── browser/                   # Optional isolated dynamic inspection
└── tests/
    ├── unit/, integration/, api/, agents/, security/, database/, providers/, e2e/
    └── fixtures/                  # Synthetic fixtures, recorded provider responses, malicious samples metadata
```

**Dependency direction (enforced by review/lint where practical):**

```text
api → services → {database, workflows, detection, intelligence, security, tools? no}
agents → tools (gateway only) + schemas
tools → {detection, intelligence, services, sandbox clients}
workflows → agents subgraphs + services + agents registry
services → database + security + provider interfaces
database → schemas only (no API/agent imports)
security → database (auth repositories) + schemas; no FastAPI route imports
sandbox → nothing from backend core (standalone runtime, shared schemas package/copy)
```

Rules:

- Agents never import a concrete provider adapter, database model or sandbox client directly; they use tool gateway APIs (runtime binds implementations).
- Routers contain no business logic, no SQL and no provider calls. Services own transactions. Repositories enforce tenant scoping and are the only code setting DB context.
- Provider adapters return normalized `ProviderResult`; no adapter-specific type leaks into agents/risk.
- `sandbox/` has its own minimal dependency set and separate container images; it must not import modules that hold DB/secret configuration.
- Shared types live in `backend/schemas/`; frontend types are generated from OpenAPI, not hand-duplicated.
- No circular imports between agents; agent-to-agent work always goes through Orchestrator tasks.

## 4. Other top-level directories

| Directory | Planned contents |
|-----------|------------------|
| `browser-extension/` | Manifest V3 extension (`manifest.json`, `src/`, tests, icons, privacy note). Minimal permissions; explicit user action; no automatic history upload. Built in Phase 6 |
| `ml-models/` | Dataset/licence registry, feature specs, training scripts, evaluation notebooks/scripts, model cards, calibrated artifacts stored in registry/object storage (not necessarily in git). No unlicensed data or customer data |
| `infrastructure/` | `docker/` Dockerfiles, `cloud/` IaC (provider chosen in O-2), `observability/` dashboards/alerts, `ci/` deployment workflows/docs, `runbooks/` |
| `scripts/` | Local bootstrap, key generation, seed data, evaluation runs, migration checks, fixture builders. Scripts must be safe by default and never contain secrets |
| `docs/adr/` | Numbered accepted Architecture Decision Records derived from `§02.16`; superseded ADRs retained |

## 5. Naming and code conventions

- **Python:** `snake_case`; packages by domain above; Pydantic schemas end in `Request`/`Response`/`Input`/`Output`; services are classes/functions with explicit dependencies; async I/O throughout API/workers. Enforce Ruff + strict typing (mypy or pyright) in CI.
- **TypeScript/React:** `PascalCase` components, `kebab-case` files or project-standard consistent naming; strict TypeScript; no `any` in API boundaries; server state via a typed client, no ad-hoc `fetch` in components.
- **Database:** plural snake_case tables, singular columns, `*_id` FKs, named constraints (`ck_`, `uq_`, `ix_`, `fk_`), migrations with descriptive revision messages.
- **Prompts/rules/weights:** versioned files with changelog, referenced by version string recorded in assessments/runs.
- **Environment:** `.env` never committed; `.env.example` documents every variable and whether it is required; frontend variables prefixed `NEXT_PUBLIC_` only when safe to expose.

## 6. Local development quick start (once Phase 1 exists)

This is the target workflow; it cannot run yet.

```bash
cp .env.example .env            # fill local-only values; secrets remain blank or generated locally
docker compose up -d            # postgres, redis, minio, mailpit
cd backend && uv sync && alembic upgrade head && uvicorn api.main:app --reload
# other terminal:
cd backend && celery -A workers.celery_app worker -Q investigations,maintenance,actions --loglevel=info
cd frontend && pnpm install && pnpm dev
# tests:
cd backend && pytest
cd frontend && pnpm test && pnpm exec playwright test
```

Actual commands and package managers will be fixed in Phase 1 when the tooling is
implemented and verified; the structure above is the agreed target.

## 7. Repository governance

- Protect the default branch; require pull requests, passing CI, at least one reviewer and
  security review for changes touching auth, permissions, approvals, sandbox, SSRF policy,
  data model/RLS, secrets or agent tool allowlists.
- CODEOWNERS by area once the repo is hosted; commit signing optional now, recommended for
  production release tags.
- No generated build output, datasets, model binaries, uploads, coverage files, `.env`
  files or credentials committed. `.gitignore` covers the planned stack.
- Large artifacts/datasets/models go to approved storage/registry with checksums and
  provenance, not git history.
- Release tags and container images are immutable and traceable to a commit.
