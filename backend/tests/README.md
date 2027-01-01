# backend/tests

Planned test suites: `unit/`, `integration/`, `api/`, `agents/`, `security/`, `database/`,
`providers/`, `e2e/` and `fixtures/`. **Status:** not started (Phase 1+).

Mandatory suites before their gates: cross-tenant RLS/IDOR for every tenant table, RBAC
role×endpoint, agent×tool permission matrix, SSRF/DNS-rebinding/redirect, prompt-injection
corpus, parser bombs/limits, provider failure/timeout/429/cache, budget/termination,
cancellation/crash resume, approval bypass, SSE replay. Tests use real PostgreSQL/Redis/
MinIO (test containers) rather than SQLite. Gate definitions: `docs/07-development-roadmap.md`.
