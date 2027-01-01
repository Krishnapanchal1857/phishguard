# 01 — Requirements Traceability Matrix

Status: **Draft for review** · All items below are **Specified — not implemented**.

## 1. Purpose and source baseline

This matrix traces every stated requirement to a design component, a delivery phase and a
verification method so that scope cannot silently disappear during implementation.

| Source | Identifier | Status |
|--------|------------|--------|
| Task brief §3 — original functional requirements 1–14 | `FR-B01` … `FR-B14` | Baseline; **uploaded original documents not present** |
| Task brief §4–§16, §18 — expanded platform requirements | `FR-E01` … `FR-E27` | New / expanded scope |
| Task brief §13 and UI/UX addendum | `UX-01` … `UX-14`, `NFR` | New / cross-cutting |
| Referenced "original project documentation" | — | **Missing.** Must be ingested and reconciled before Phase 1 sign-off |

**Intake gap.** No prior repository, code, wireframes, database scripts or project
documents were found in the workspace. `FR-B01`–`FR-B14` are therefore derived from the
numbered list in the brief and may omit detail that existed in the missing documents
(for example exact field lists, original scoring formulas, page layouts or keyword
rules). These are not assumed away: section 5 lists the reconciliation checklist that
must be completed when the documents arrive.

## 2. Original functional requirements (baseline)

| ID | Requirement | Design component / document | Phase | Verification | Status |
|----|-------------|-----------------------------|-------|--------------|--------|
| FR-B01 | User registration and authentication | Auth service, `users`/`refresh_tokens`, JWT access + rotating refresh, email verification, password reset, optional TOTP/WebAuthn (`§02`, `§05`, `§06`) | 1 | API tests for register/login/refresh/reuse detection/reset; authZ tests; Argon2id checks | Specified |
| FR-B02 | URL phishing scanner | URL detection pipeline, URL Investigation Agent (01), sandbox fetch, risk engine, scan API/UI (`§02.7`, `§05`) | 2–3 | Golden URL set; unit tests for canonicalization, SSRF; precision/recall evaluation | Specified |
| FR-B03 | Email content analysis | Email detection pipeline, Email Investigation Agent (02), MIME/EML parsing, SPF/DKIM/DMARC evaluation, attachment metadata (`§02.7`) | 2–3 | EML fixtures; parser limits; auth-result tests; phishing email benchmark | Specified |
| FR-B04 | Suspicious message analysis | SMS detection pipeline, Smishing Agent (03), English/Hindi/Marathi rules and models (`§02.7`, `§03`) | 2–3 | Multilingual labelled message fixtures; language detection/abstention tests | Specified |
| FR-B05 | Risk scoring | Deterministic Risk Scoring Service v1 with versioned weights, factor breakdown, uncertainty and missing evidence (`§02.8`) | 2 | Unit/property tests for bounds, determinism, version pinning; golden assessments | Specified |
| FR-B06 | Threat reports | Report service producing JSON/PDF report from persisted evidence IDs; evidence-grounded narrative; UI report page (`§02.11`) | 4 | Golden report tests; every claim has evidence reference; snapshot tests | Specified |
| FR-B07 | Detection history | `scan_history` projection + `GET /scan-history`, filters/search, investigation links (`§04`, `§05`) | 1–2 | API tests, org-isolation tests, pagination/filter tests | Specified |
| FR-B08 | User dashboard | Security overview page with real tenant-scoped aggregates, recent investigations, alerts, risk distribution (`§09`) | 2 | Component tests; API contract tests using empty and populated data; no fabricated series allowed | Specified |
| FR-B09 | Admin dashboard | Organization admin dashboard: members, roles, rules, integrations, analytics, audit logs, health (`§09`) | 1–2, 5 | RBAC tests for every admin endpoint; audit assertions; UI role-gating tests | Specified |
| FR-B10 | User management | Organization membership, invitations, roles, disable/remove, session revocation (`§04`, `§05`) | 1 | Membership/RBAC/IDOR tests; last-owner protection tests | Specified |
| FR-B11 | Detection logs | `tool_executions`, `agent_runs`, `audit_logs`, investigation timeline; `/organizations/{org_id}/detection-logs`, `/agents/runs/{run_id}/trace`, `/admin/logs` view (`§04`, `§05`, `§09.8`) | 2–5 | Log completeness assertions; redaction tests; SSE/log ordering tests | Specified |
| FR-B12 | Suspicious keyword management | Versioned `detection_rules` for multilingual keyword/regex rules, seeded system rules + org overrides, validated regex execution (`§02.7`, `§04`) | 2 | Rule CRUD tests; ReDoS-safe evaluation tests; precedence/version tests | Specified |
| FR-B13 | Security analytics | Tenant-scoped analytics API and Recharts pages: detections over time, risk distribution, outcomes, agent/tool metrics (`§02.12`, `§09`) | 2, 6 | Aggregate query tests against seeded fixtures; empty-state tests; metric definition tests | Specified |
| FR-B14 | Cybersecurity awareness | Awareness center with curated guidance, phishing examples, glossary/tooltips, quiz; content versioned and not generated on the fly (`§09`, Phase 6) | 6 | Link/content review; accessibility tests; no backend claims required | Specified |

## 3. Expanded requirements

### 3.1 Investigation, agents and intelligence

| ID | Requirement | Design component / document | Phase | Verification | Status |
|----|-------------|-----------------------------|-------|--------------|--------|
| FR-E01 | Genuine autonomous investigation loop: observe → plan → select tools → execute → collect evidence → evaluate → decide → respond → verify | LangGraph investigation graph with bounded plan rounds, checkpointing, retries, budgets, cancellation (`§02.5`, `§02.6`) | 3 | Workflow tests for happy path, missing info, provider outage, exhaustion, cancellation, resume | Specified |
| FR-E02 | Agent 01 URL investigation | URL Agent subgraph + URL detection/tools (`§03`) | 2–3 | Agent task tests with mocked tools; sandbox redirect tests | Specified |
| FR-E03 | Agent 02 Email investigation | Email Agent subgraph + auth checks/link and attachment extraction (`§03`) | 2–3 | EML fixture tests; spoofed header and spoofed Auth-Results tests | Specified |
| FR-E04 | Agent 03 Smishing, EN/HI/MR | Multilingual rule packs and classifiers, transliteration normalization, UPI/bank scam patterns (`§02.7`, `§03`) | 2–3 | Per-language recall/false-positive tests; language-ID abstention tests | Specified |
| FR-E05 | Agent 04 QR investigation | QR decoder inside bounded parser, payload classification, hands off URLs to URL Agent (`§02.7`, `§03`) | 2–3 | QR fixture matrix (URL, UPI, WiFi, vCard, damaged/ambiguous, image bomb) | Specified |
| FR-E06 | Agent 05 threat intelligence | Provider registry, adapters, cache, rate limits, retries, circuit breaker, normalization, provenance (`§02.9`) | 2–3 | Adapter contract tests; timeout/429/5xx/malformed-response tests; cache tests | Specified |
| FR-E07 | Agent 06 ML detection | Feature pipelines, model registry, calibrated inference, SHAP explanations, OOD detection (`§02.10`) | 2–3 | Held-out evaluation; calibration/Brier; OOD tests; explanation stability tests | Specified |
| FR-E08 | Agent 07 brand and correlation | Brand catalogue, lookalike scoring, indicator correlation, campaign clustering (`§02.11`) | 4 | Synthetic labelled campaign graphs; homoglyph/IDN tests; cluster precision review | Specified |
| FR-E09 | Agent 08 decision and response | Evidence validation, conflict handling, risk read, conclusion, response recommendation, execution requests, verification (`§03`) | 3–5 | Conflict-evidence tests; approval gating tests; action verification tests | Specified |
| FR-E10 | File analysis (suspicious attachments/files) | File pipeline: hash, magic/MIME, static PDF/Office/archive analysis, ClamAV and sandbox adapter, no execution in API workers (`§02.7`) | 2–6 | Malformed files, zip bombs, macro docs, EICAR-equivalent test, sandbox-unavailable behavior | Specified |
| FR-E11 | Evidence management | Immutable `evidence` rows + object storage raw artifacts, digests, provenance, reliability (`§02.6`, `§04`) | 3–4 | Immutability tests; org-isolation tests; object-store failure tests | Specified |
| FR-E12 | Threat intelligence graph | Graph builder/API and React Flow view over indicators, evidence, campaigns and infrastructure (`§02.11`, `§05`) | 4 | Graph query tests; empty/large graph rendering tests; node cap/performance tests | Specified |
| FR-E13 | Campaign investigations | Correlation clustering, `campaigns`, campaign indicators, UI pages (`§02.11`, `§04`, `§09`) | 4 | Same-campaign detection fixtures; cross-tenant non-correlation tests | Specified |
| FR-E14 | Incident management | `incidents` lifecycle, severity, assignment, linkage to investigations/actions (`§04`, `§05`) | 5 | Lifecycle transition tests; RBAC tests | Specified |
| FR-E15 | Approval center and human-in-the-loop workflow | `approval_requests`, LangGraph interrupt/resume, separation of duties, step-up MFA, expiry, optimistic concurrency (`§02.5`, `§05`, `§06`) | 5 | Attempted self-approval, stale decision, expired request, unauthorized approver, replay tests | Specified |
| FR-E16 | Defensive response actions and verification | Action catalogue/adapters (domain block, DNS/firewall changes via org connectors, mailbox quarantine/delete, account disable, public reporting, external comms); read-back verification (`§02.11`) | 5 | Adapter contract tests; idempotent execution; verification failure tests; no simulated success | Specified |
| FR-E17 | Notifications | In-app notification service + optional email adapter; approval/incident events (`§02.11`) | 5 | Event-driven creation tests; preference/read-state tests | Specified |
| FR-E18 | Organizations, members and multi-tenancy | `organizations`, `organization_members`, `roles`, RLS, tenant context, invitations (`§04`, `§06`) | 1 | RLS isolation tests across every tenant table; cross-tenant IDOR suite | Specified |
| FR-E19 | Integrations and settings | Org integration configuration, write-only secret inputs, provider status, retention settings (`§05`, `§09`) | 1, 5 | Secret-never-returned tests; connectivity status tests; audit tests | Specified |
| FR-E20 | Reusable threat-intelligence provider adapters | VirusTotal, URLhaus, PhishTank, Google Web Risk, AbuseIPDB, OpenPhish, RDAP and DNS adapters with normalized verdicts and reliability (`§02.9`) | 2 | Contract tests, fixtures; live smoke test only after credentials + license review | Specified |
| FR-E21 | Asynchronous investigations with SSE progress | Celery workers, durable event log, Redis pub/sub, SSE with `Last-Event-ID` replay (`§02.4`, `§05`) | 3 | Integration test with real Redis/Postgres; reconnect/replay tests; unauthorized subscription tests | Specified |
| FR-E22 | Investigation Command Center | Investigation workspace: phase progress, active agents, task status, tool history, evidence, errors, decisions, approvals, results (`§09`) | 3–5 | API contract tests; responsive and keyboard tests; empty/running/failed/cancelled states | Specified |
| FR-E23 | API keys for machine access | Scoped, hashed org API keys with expiry/revocation; never stored plaintext (`§04`, `§05`) | 5 | Auth tests, scope enforcement, revocation, last-used tracking | Specified |
| FR-E24 | Audit logging | Append-only `audit_logs`, security event coverage, export, retention (`§04`, `§06`) | 1+ | Coverage matrix tests; update/delete denied for app role; redaction tests | Specified |
| FR-E25 | Detection rule management | Admin CRUD for org keyword/regex/weight rules, versioning, validation, test-before-save (`§02.7`, `§05`) | 2 | CRUD + validation tests, ReDoS limits, version rollover tests | Specified |
| FR-E26 | Report generation and export | Structured report API + accessible PDF export; citations to evidence; LLM narrative optional and non-authoritative (`§02.11`) | 4 | Report completeness, citation integrity, export accessibility checks | Specified |
| FR-E27 | Browser extension prototype | MV3 extension: check current URL, context-menu scan, open investigation; minimal permissions; no silent history upload (`§07`) | 6 | Manual browser matrix + unit tests; permission review | Specified |

### 3.2 Cross-cutting and non-functional requirements

| ID | Requirement | Design response | Verification | Status |
|----|-------------|-----------------|--------------|--------|
| NFR-01 | Secure by default; untrusted email/file/web content | Deny-by-default sandboxes, parser limits, backend policy enforcement, redaction (`§06`) | Threat-model tests in CI; abuse-case test suite | Specified |
| NFR-02 | Organization-level isolation | `org_id` on all tenant data + PostgreSQL RLS + service-layer checks + tests (`§04.4`) | Automated cross-tenant tests per table and endpoint | Specified |
| NFR-03 | WCAG 2.2 AA accessibility target | Semantic HTML, ARIA patterns, contrast tokens, keyboard, reduced motion, non-color severity cues (`§09`) | axe checks, keyboard scripts, manual audit | Specified |
| NFR-04 | Mobile-first responsive design | Mobile bottom nav/sheet, adaptive grids, touch targets ≥ 44 px, responsive charts/tables (`§09`) | Playwright viewports 360/390/768/1024/1440; visual review | Specified |
| NFR-05 | Performance | API p95 targets; streaming file uploads; paginated lists; graph node caps; query indexes (`§02.13`) | k6/load tests; query plans; Lighthouse budgets | Specified |
| NFR-06 | Reliability: retries, timeouts, recovery | Per-tool timeouts/retries, task idempotency, checkpoint resume, dead-letter queue, circuit breakers (`§02.5`) | Failure-injection integration tests | Specified |
| NFR-07 | Observability | Structured JSON logs with request/investigation IDs, metrics, traces; alert thresholds (`§02.12`) | Log/metric assertions; alert runbook review | Specified |
| NFR-08 | Provider abstraction | LLM, threat intel, object storage, email, sandbox and identity connectors behind interfaces (`§02.9`, `§02.14`) | Contract tests; mock providers; switch-provider config test | Specified |
| NFR-09 | Safe autonomy | Backend Tool Gateway, agent allowlists, budgets, approval gates, no shell/SQL tools (`§03`, `§06`) | Permission test matrix; prompt-injection corpus; attempted bypass tests | Specified |
| NFR-10 | Privacy and data retention | Data classification, configurable retention, legal hold, deletion job, PII redaction (`§04.6`) | Retention job tests; deletion audit tests | Specified |
| NFR-11 | Quality and evaluation | Unit/integration/E2E/security/ML tests; metrics list in `§07.5`; time-separated unseen evaluation data (`§07`) | CI quality gates; published evaluation report before beta | Specified |
| NFR-12 | Honest UI: no fabricated data | All figures from backend; explicit empty/loading/error/unavailable states; "not configured" for missing providers (`§09`) | Code review checklist; tests asserting unavailable-provider labeling | Specified |
| NFR-13 | Cost and abuse control | Per-user/org rate limits, investigation budgets (LLM tokens, tool calls, wall clock), provider quotas, spend dashboards (`§02.5`, `§06`) | Budget-exhaustion tests; load/abuse tests | Specified |
| NFR-14 | Deployment portability | Dockerized API/workers; Vercel frontend; managed PG/Redis/S3; env-driven configuration | Deployment smoke test in staging | Specified |
| NFR-15 | Documentation | README, TODO, `.env.example`, OpenAPI, ADRs, runbooks, security docs kept current | Review checklist per phase | Specified |
| NFR-16 | Theme support | Dark primary + fully designed light theme via CSS custom properties; persisted preference; system default | Visual/a11y checks in both themes | Specified |

### 3.3 UI/UX requirements (glassmorphism addendum)

| ID | Requirement | Design response | Phase | Status |
|----|-------------|-----------------|-------|--------|
| UX-01 | Refined glassmorphism, not excessive blur/neon | Tokenized glass tiers 1–3, capped blur, solid fallbacks, hierarchy rules (`§09`) | 1 | Specified |
| UX-02 | Dark navy/charcoal primary, light theme | Semantic color tokens for both themes with contrast pairs (`§09.2`) | 1 | Specified |
| UX-03 | Reusable component library | GlassCard, GlassPanel, GlassModal, GlassSidebar, GlassNavbar, GlassButton, GlassInput, GlassDropdown, GlassTabs, GlassBadge, RiskIndicator, AgentStatusCard, InvestigationTimeline, EvidenceCard, ThreatScoreCard, ResponsiveDataTable, EmptyState, LoadingSkeleton (`§09.5`) | 1+ | Specified |
| UX-04 | Beginner-friendly explanations | Plain-language risk descriptions, "Why flagged" evidence, tooltips/glossary, progressive disclosure (`§09.7`) | 1+ | Specified |
| UX-05 | Complete states | Loading, success, warning, empty, error, unavailable, cancelled, pending-approval states for every data surface | 1+ | Specified |
| UX-06 | Predictable navigation | Persistent sidebar desktop, collapsible rail tablet, bottom nav + more sheet mobile, breadcrumbs, command search | 1 | Specified |
| UX-07 | Sensitive action confirmations | Confirmation dialog + reason; approval center uses step-up auth; destructive buttons require explicit selection | 5 | Specified |
| UX-08 | Onboarding | First-run checklist on overview, dismissible sample walkthrough using the user's own first scan (no fake scans) | 1–2 | Specified |
| UX-09 | Landing page | Hero, capabilities, how it works, trust/security, CTAs, honest status | 1 | Specified |
| UX-10 | Auth pages | Login, registration, verify email, forgot/reset password, MFA | 1 | Specified |
| UX-11 | 21 required app pages | Full page map and layout definitions in `§09.8` | 1–6 | Specified |
| UX-12 | Threat severity not by color alone | Icon + label + shape/pattern alongside color on all risk indicators | 1+ | Specified |
| UX-13 | Reduced motion and blur performance | `prefers-reduced-motion`, no decorative loops, blur caps/fallbacks on low-power devices (`§09.6`) | 1 | Specified |
| UX-14 | Mobile upload/scanning workflows | Native file/camera capture support for QR, touch targets, single-column, sticky primary action | 2 | Specified |

## 4. Agent coverage trace

Every agent role in the brief maps to a designed responsibility, typed contract,
permission set and persisted run record. The authoritative matrix is
[`03-agent-responsibility-permission-matrix.md`](03-agent-responsibility-permission-matrix.md).

| Brief role | Agent key | Primary FRs |
|------------|-----------|-------------|
| Agent 00 Orchestrator | `orchestrator` | FR-E01, FR-E21, FR-E22 |
| Agent 01 URL Investigation | `url_investigation` | FR-B02, FR-E02 |
| Agent 02 Email Investigation | `email_investigation` | FR-B03, FR-E03 |
| Agent 03 Smishing | `smishing` | FR-B04, FR-E04 |
| Agent 04 QR Investigation | `qr_investigation` | FR-E05 |
| Agent 05 Threat Intelligence | `threat_intelligence` | FR-E06, FR-E20 |
| Agent 06 ML Detection | `ml_detection` | FR-E07, FR-B05 |
| Agent 07 Brand and Correlation | `brand_correlation` | FR-E08, FR-E12, FR-E13 |
| Agent 08 Decision and Response | `decision_response` | FR-E09, FR-E15, FR-E16, FR-B05 |

## 5. Reconciliation checklist for the missing original documents

Complete this before Phase 1 exit. Record results as an addendum to this matrix.

- [ ] Add each original requirement/use case with a stable source reference.
- [ ] Compare original URL/email/SMS/QR/file inputs and outputs with `§05` schemas.
- [ ] Compare original risk-scoring factors/weights and categories with `§02.8`; preserve any mandated formula or document the migration decision.
- [ ] Compare original database schema/fields with `§04`; produce mapping, not a destructive replacement.
- [ ] Compare original roles and permissions with `§03` and `§06.3`; resolve gaps.
- [ ] Compare original pages, navigation, copy and design requirements with `§09`; retain existing UI requirements unless the product owner approves change.
- [ ] Import original suspicious keyword lists/rules with source language and license.
- [ ] Import any existing test fixtures or evaluation datasets and note licenses.
- [ ] Record any requirement that cannot be met as `Blocked` with owner and decision.
- [ ] Obtain product-owner sign-off on the combined baseline.

## 6. Status semantics

- **Specified** — design exists in this package; no code or runtime verification yet.
- **In progress / Implemented / Verified** — only used after code exists and the listed verification has actually run. Status changes must include the test command/result or report link.
- No item may move to **Verified** based on a claim without an executed check.
