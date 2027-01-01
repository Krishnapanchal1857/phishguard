# backend/

Planned Python 3.12+ backend: FastAPI API, Celery workers, LangGraph investigation engine,
detection pipelines, tool gateway, threat-intelligence adapters and sandbox services.

**Status:** not started (Phase 1). No application code exists yet.

Subpackages: `api/`, `agents/`, `tools/`, `detection/`, `intelligence/`, `workflows/`,
`database/`, `security/`, `services/`, `schemas/`, `workers/`, `sandbox/`, `tests/`.

Module boundaries and dependency direction: `docs/08-repository-structure.md` §3.
Architecture: `docs/02-architecture.md`. Permissions: `docs/03-agent-responsibility-permission-matrix.md`.
No secrets in code; configuration is validated from environment at startup.
