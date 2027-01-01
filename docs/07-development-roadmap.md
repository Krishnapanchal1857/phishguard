# 07 — Development Roadmap

Status: **Draft for review** · Phase 0 is current. No application code has been started.

The roadmap is sequential by **exit gates**, not by calendar promises. A phase starts only
when the previous gate is met; unfinished items may not be reported as complete. The
original brief's phases 1–6 are preserved and expanded with an explicit Phase 0 review gate
and a documentation reconciliation step.

## 1. Phase overview

| Phase | Name | Primary outcomes | Exit gate |
|-------|------|------------------|-----------|
| **0** | Architecture and intake | This review package; repository skeleton; baseline traceability | Product-owner approval + missing-doc reconciliation plan |
| **1** | Foundation and tenancy | Monorepo, CI, local stack, migrations, auth, organizations/RBAC/RLS, audit skeleton, design system, app shell, landing/auth pages | G1 |
| **2** | Detection, risk and threat intelligence | URL/email/message/QR/file pipelines, sandbox-fetch/sandbox-file baselines, risk engine v1, provider framework and adapters (disabled until licensed), ML evaluation harness and first models if data gates pass, scanner UIs, history, dashboards | G2 |
| **3** | Multi-agent investigation engine | LangGraph workflow, checkpointing, budgets, Tool Gateway, Agents 00–08, Celery execution, SSE, command center, permission/failure/injection tests | G3 |
| **4** | Evidence, correlation and reporting | Evidence lifecycle, indicator correlation, brand/campaign clustering, threat graph API + React Flow, reports/exports | G4 |
| **5** | Response, approvals and notifications | Incidents, action catalogue, approval center, step-up MFA, execution + verification framework, notifications, audit APIs/export | G5 |
| **6** | Hardening, extension and private beta | Security review, load/performance, observability, backup/restore, browser extension prototype, deployment, evaluation report | G6 |

## 2. Phase 0 — Already performed / remaining

**Done (this package):** workspace inspection, eight review artifacts, UI design-system
prerequisite, repository directory skeleton, `.env.example`, non-production compose
skeleton, `README.md`, `TODO.md`.

**Remaining before Phase 1 starts:**

- Product owner reviews and approves or requests changes to the eight artifacts.
- Resolve open decisions O-1…O-8 in `docs/02-architecture.md` §17 (at minimum O-1, O-2, O-3, O-4, O-6).
- Upload the original project documents; run the reconciliation checklist in
  `docs/01-requirements-traceability.md` §5. Any conflict creates an addendum and, if it
  changes architecture, a re-review. *If the documents are not available, the product
  owner must explicitly accept the brief as the baseline.*
- Confirm which Python/Node versions and package managers the team standardizes on
  (proposed: Python 3.12+, uv; Node 22 LTS, pnpm).

## 3. Phase 1 — Foundation and tenancy

**Scope**

1. **Repo and CI:** initialize git; backend Python project with Ruff, mypy/pyright, pytest,
   Alembic; frontend Next.js App Router TypeScript project with ESLint, type-check, Vitest,
   Playwright; CI jobs for lint, types, tests, migration check, SAST, dependency and secret
   scanning; pre-commit hooks.
2. **Local stack:** Docker Compose services for PostgreSQL, Redis, MinIO (S3-compatible) and
   Mailpit (email capture) with health checks and named volumes. No real secrets. (The
   compose file in this scaffold is a starting point and must be verified with
   `docker compose config` and brought up in Phase 1.)
3. **Database foundation:** Alembic baseline with identity/tenancy tables, RLS helper
   functions, DB roles and grants, reference seeds (roles, agent definitions when available).
   Test harness against real PostgreSQL.
4. **Auth:** register, email verification, login, rotating refresh, logout, forgot/reset,
   session list/revoke, Argon2id, rate limiting, audit events. Email adapter with local
   Mailpit.
5. **Organizations and RBAC:** personal org creation, org switch header, invitations,
   membership management, roles/permissions from `§05.2`, last-owner protection, RLS context
   helper and cross-tenant test suite.
6. **API platform:** problem+json errors, request IDs, validation, OpenAPI generation,
   pagination helpers, rate-limit middleware, CORS/security headers, audit-log service.
7. **Frontend foundation:** design tokens (CSS variables, dark/light), typography, Tailwind
   theme, core glass components, app shell (sidebar/nav/bottom nav), landing page, auth
   pages, organization onboarding, empty dashboard shell. No fabricated data.
8. **Settings/admin foundation:** organization profile, members list, basic org settings.

**Exit gate G1:** all Phase 1 tests/lint/type/build pass; cross-tenant RLS suite green for
every tenant table; auth/session tests green; accessibility baseline (axe + keyboard) on
landing/auth/shell; no critical/high dependency or secret findings; compose and migrations
verified locally.

## 4. Phase 2 — Detection, risk and threat intelligence

**Scope**

1. **Submission pipeline:** upload streaming, SHA-256, object storage adapter, security
   event + investigation creation, dedup/idempotency, async Celery task skeleton, status
   polling. (SSE arrives in Phase 3; for Phase 2 the UI polls status.)
2. **Shared detection primitives:** indicator normalization, URL canonicalization, Public
   Suffix List, rule compiler/executor with ReDoS limits, keyword/rule seeding (English,
   Hindi, Marathi baseline packs), entity extraction.
3. **Sandbox services v1:**
   - `sandbox-fetch`: pinned-IP fetcher behind egress proxy, redirect/TLS/header capture, limits; full SSRF suite passing.
   - `sandbox-file`: static PDF/Office/archive inspection with bomb limits; signature scan adapter optional (ClamAV); deep detonation adapter interface (may remain `not_configured` until Phase 6 if isolation is not yet verified).
   - `sandbox-decode`: QR/barcode decoding under image limits. (Can be a mode of sandbox-file or its own service; chosen in Phase 2 ADR.)
4. **Detection modules:** URL, email (EML/JSON), SMS (en/hi/mr), QR, file — each emits typed findings and coverage gaps; no verdicts outside risk engine except deterministic safety signals.
5. **Risk engine v1:** deterministic scoring per `§02.8`, versioned weights/rules, output contract, unit/property/golden tests, `risk_assessments` persistence. Calibration with analyst review before any accuracy claim.
6. **Threat intelligence framework:** ProviderRegistry, adapters for all listed providers, Redis/Postgres cache, rate limiter, circuit breaker, normalize/provenance, statuses; each provider disabled by default and reported `not_configured` until credentials + license confirmation. RDAP/DNS adapters are infrastructure config, enabled once resolver policy is set.
7. **ML workstream (parallel, gated):**
   - Feature pipelines, dataset intake with license/provenance registry, temporal splitting, training/eval harness, model registry, calibration, SHAP, OOD.
   - First candidates: URL XGBoost, email TF-IDF baseline, SMS multilingual transformer when a licensed dataset exists.
   - If data gates are not met, ML remains inactive and `ml_classifier` is missing evidence; no placeholder probabilities.
8. **Frontend:** URL, email, message, QR, file scanner workspaces; result view with plain-language "Why flagged", evidence, missing checks and limitations; scan history; overview with real aggregates; org analytics basics; admin rules CRUD; integrations/settings; awareness center content (can start here if Phase 1 capacity allows).
9. **Direct scan endpoints and `/investigations`** returning 202; background jobs run a deterministic single-pass orchestrator placeholder only for this phase? **No final agent architecture is bypassed:** Phase 2 wires the real detection pipeline through the service/tool layer that Phase 3 agents will call. Temporary sequencing inside Celery is allowed but marked as Phase 2 infrastructure and replaced by the LangGraph workflow in Phase 3; no fake agent runs are recorded.

**Exit gate G2:** detection, risk, parser-bomb and SSRF tests green; provider contract/failure tests green (live smoke tests only where authorized); scanner UI flows verified with real local results; risk determinism verified; ML metrics gate passed for any model marked active, otherwise explicitly inactive; no provider falsely shown as connected.

## 5. Phase 3 — Multi-agent investigation engine

**Scope**

1. **Runtime:** LangGraph state schema, nodes and conditional edges per `§02.5`; `AsyncPostgresSaver` checkpointing; graph recursion limit; budget service; cancellation; leases; crash recovery sweeper; Celery queues and resume-on-approval hook (approval UI still Phase 5, backend interrupt path tested early with test-only action stub).
2. **Agent subgraphs:** Agents 00–08 with typed I/O, `select_tools` constrained policy, deterministic fallbacks, timeouts/retries, persistent `agent_runs`/`agent_tasks`; real LLM provider adapter and versioned prompt templates. Injection-defense wrappers and tests.
3. **Tool Gateway:** registry, allowlist enforcement, schema validation, policy, budget, caching, logging, evidence emission; permission test matrix across all agents/tools.
4. **SSE:** transactional event outbox, Redis publish, SSE endpoint with replay, auth, heartbeat, sanitized payloads; frontend `fetch`-based SSE hook.
5. **Command Center UI:** timeline, active agents, task status, tool execution table, evidence panel, errors, decisions, pending approvals (read-only until Phase 5), report preview; responsive layouts; reduced-motion support.
6. **Agent monitor:** `/agents`, runs, trace UI; overview risk distribution now derives from real assessments; scan history updated on completion.
7. **Workflow tests:** happy path for each artifact type; missing provider; conflicting evidence; LLM invalid output/fallback; tool denial; budget exhaustion; cancellation; worker restart/resume; injection corpus.

**Exit gate G3:** G3 security tests pass; every investigation run traces evidence → assessment → decision; budgets cannot be exceeded; no infinite loops under adversarial plans; checkpoint resume proven; SSE reconnect/replay proven; UI states for running/failed/cancelled/completed verified.

## 6. Phase 4 — Evidence, correlation and reporting

**Scope**

1. **Evidence lifecycle:** immutable evidence service, dedup, raw artifact retention, download authorization, evidence viewer, retention job foundation.
2. **Agent 07 capabilities in depth:** brand catalogue management (org + system brands), homoglyph/IDN/keyboard-distance/logo/hash and content similarity features with explanations; correlation link generation; deterministic campaign clustering with time windows and confidence thresholds; campaign management UI.
3. **Threat graph:** graph builder with node/edge caps, `/intelligence/graph/{id}` and expansion, React Flow view with accessible list fallback and keyboard/table alternatives.
4. **Threat intelligence UI:** indicators list/detail with provider provenance and unconfigured states; campaign pages.
5. **Reports:** structured JSON report + accessible PDF export, citations to evidence, optional grounded narrative with citation validation, report UI and download.
6. **Feedback analytics:** detection feedback endpoint/UI and labelled performance analytics with sample-size/insufficient-data handling.

**Exit gate G4:** immutability and citation integrity tests; campaign precision reviewed on labelled synthetic/curated set; graph queries bounded and tenant-isolated; report contains no claim without evidence; retention job tested.

## 7. Phase 5 — Response, approvals, notifications and audit UX

**Scope**

1. **Incident management:** incidents API + UI, statuses, assignee, linkage to investigations/campaigns.
2. **Action catalogue and executor framework:** auto actions (report, internal notify, private watchlist, incident create/update, auto ticket only if allowed by org policy), connector adapter interfaces, idempotent execution claims. Real external connectors only when an authorized org integration is selected; otherwise recommendations stay visibly "connector not configured".
3. **Approvals:** approval service and endpoints, separation of duties, step-up MFA enforcement, expiry sweeper, optimistic concurrency, re-validation before execution; Approval Center and Incident Response UI.
4. **Verification:** independent read-back adapters, verification states, retry policy, failure → notification + incident/action flag. No success without verification.
5. **Notifications:** in-app notifications, unread counts, notification center, preferences; optional email adapter.
6. **Audit UX/export:** audit log viewer and async export with CSV injection protection; org admin security dashboard; system health view.
7. **API keys:** create/list/revoke with scopes and step-up; tests that API keys cannot approve actions.

**Exit gate G5:** approval/execution attack suite green; backend auto-action integration test with a local test connector verifies real read-back (test fake used only in tests); no fake external success; UI labels unconfigured connectors; audit coverage matrix checked.

## 8. Phase 6 — Hardening, browser extension and private beta

**Scope**

1. **Security hardening:** internal review, dependency/container/SAST/secret scan closure, pen-test or external review if available, threat-model update, security headers/CSP validation, rate-limit/load tests, data-deletion test.
2. **Performance:** k6/Playwright/Lighthouse runs against staging; query plan review for top endpoints; tune indexes/pool sizes; graph/table virtualization; bundle analysis.
3. **Reliability:** backup/restore drill, Redis loss behavior, worker crash recovery, provider outage drill, circuit breaker tuning, alerting/runbooks, SLOs, on-call routing.
4. **Evaluation report:** time-separated unseen test set metrics for active models and full risk pipeline; operational metrics; document limitations honestly.
5. **Browser extension prototype (MV3):** minimal permissions (`activeTab`, `contextMenus`, host permission only for API domain), check-current-URL against PhishGuard API with user's explicit action or explicit auto-check setting, context-menu "Investigate with PhishGuard", open command center; no browsing-history upload, no credential access, no content-script injection into pages beyond what is needed. Unit tests + manual Chrome/Edge matrix.
6. **Deployment (private beta):** Vercel frontend (staging/prod), container registry + cloud API/workers, managed PostgreSQL/Redis/S3, secrets manager, DNS/TLS, WAF, CI/CD, migrations runbook, observability, status/incident process. Beta gated by feature flags; provider integrations default off.

**Exit gate G6:** all security gates closed; load targets measured and documented; restore drill passed; staging smoke tests passed; evaluation report published internally; no claimed production readiness beyond what tests demonstrate.

## 9. Testing strategy

| Layer | Tools (proposed) | Focus |
|-------|------------------|-------|
| Unit | pytest, Vitest | Services, risk math, parsers, canonicalization, policy, pure components |
| API/integration | pytest + httpx + real PostgreSQL/Redis/MinIO test containers | Auth, RBAC, RLS, idempotency, async flows, SSE replay |
| Workflow/agent | LangGraph test harness with deterministic fake LLM and mock providers | Graph paths, budgets, retries, conflicts, fallbacks, cancellation, resume |
| Permission/security | pytest suites + `bandit`/Semgrep + custom injection corpus | Agent×tool matrix, prompt injection, SSRF/DNS rebinding, SSRF redirects, parser bombs, approval bypass, authZ |
| ML evaluation | Python evaluation harness (scikit-learn metrics), time-separated splits | Precision, recall, F1, FPR, calibration, OOD, slices/languages |
| Provider contracts | pytest + respx/httpx mock transports; optional live smoke tests | Normalization, errors, rate limits, caching, provenance |
| Frontend | Vitest + Testing Library, Playwright (Chromium, WebKit, Firefox as feasible) | States, keyboard, responsive viewports 360/390/768/1024/1440, dark/light, SSE UI |
| Accessibility | axe-core automated + manual keyboard/screen-reader spot checks | WCAG 2.2 AA target on all key flows; non-color severity cues |
| Performance | k6 (API) + Lighthouse/Next bundle analysis | p95 latency, SSE delivery, graphs, Core Web Vitals |
| E2E | Playwright against local/staging compose | Register → verify → login → scan each type → command center → approve → verify action |

**Test data:** synthetic fixtures only in repo; no live personal data; known-malware samples
only inside isolated test sandboxes or represented by hashes/fixtures; datasets tracked with
license/provenance. Provider tests use recorded normalized fixtures plus mocked transports.

## 10. Evaluation metrics and gates

| Metric | Definition | Use / gate |
|--------|------------|------------|
| Precision | TP / (TP + FP) on labelled evaluation set | Per artifact type/language; threshold set with product risk tolerance; report with confidence intervals |
| Recall | TP / (TP + FN) | Watch for high-severity misses; per-language SMS slices |
| F1 | Harmonic mean | Summary metric only; not sole gate |
| False-positive rate | FP / (FP + TN) | Explicit low-FP goal; measured on benign hard negatives |
| Investigation completion rate | terminal completed (or completed-with-findings) / started, with categories | Agent observability and reliability gate |
| Tool success rate | non-error tool executions / all tool executions (excluding `not_configured`? report separately) | Provider/adapter health |
| Evidence coverage | present category weight / profile total weight from risk assessments | Follow-up planner and UI quality |
| Investigation latency | p50/p95 time from queued to terminal by artifact type | Performance targets in `§02.13` |
| Cost per investigation | metered LLM + provider + sandbox cost / completed investigation | Budget tuning and unit economics |
| Label coverage | investigations with feedback label / completed | Guards analytics honesty |
| OOD/abstention rate | abstained predictions / ML calls | Model safety |

**Data hygiene:** deduplicate and group by domain/campaign/family before splitting; train on
older data, validate on later, test on the latest unseen time period. Report all metrics on
the held-out test only once per evaluation iteration; keep a separate golden regression set.

## 11. Team workstreams and dependencies

The work can run in parallel only after Phase 1 contracts exist:

- **Backend platform** (API, auth, tenancy, DB) → all backend work.
- **Detection/Sandbox** (parsers, SSRF-safe fetch, file/QR) → agents and risk evidence.
- **AI/ML** (risk engine, provider adapters, model/eval pipeline) → assessment quality.
- **Agent platform** (LangGraph, Tool Gateway, SSE) → command center.
- **Frontend/Design system** (components, pages, accessibility) → usable product.
- **Security/DevOps** (CI, infra, monitoring, reviews) → gates.

Critical path: Phase 1 tenancy/auth → Phase 2 submission + sandbox-fetch/file + risk engine
→ Phase 3 Tool Gateway + orchestrator + URL/email agents → Phase 4 graph/report → Phase 5
approval/action framework → Phase 6 hardening. SMS/QR/file depth and awareness content can
run alongside once Phase 2 core exists.

## 12. Definition of done for every feature

- Requirement ID traced and acceptance criteria met; deviations documented and approved.
- Backend: typed schema, authorization check, org scoping/RLS coverage, validation, error handling, audit/security logging where relevant, tests (unit + integration).
- Frontend: real data only, loading/empty/error/unavailable states, mobile/tablet/desktop behavior, keyboard/focus, dark/light themes, reduced motion, non-color status cues.
- Security: threat-model impact considered; secrets not exposed; rate/size limits; logs redacted.
- Tests, lint, type-check and build run; results recorded honestly. No "works" claim without execution.
- Docs updated (README/TODO/traceability/OpenAPI/ADRs as applicable).

## 13. Schedule guidance

No dates are promised before team size and the missing-document review are known. A solo
engineer should expect the full scope (nine agents, five scanners, integrations, UI,
hardening) to be a multi-month effort. The roadmap is deliberately structured so the first
useful vertical slice (URL + email scanning with evidence and command center) is reached
at the end of Phase 3, rather than attempting every phase simultaneously.
