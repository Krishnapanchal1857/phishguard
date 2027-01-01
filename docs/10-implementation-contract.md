# 10 — Implementation Contract (working agreement for parallel build)

Status: Internal build contract. It makes the architecture documents executable. If this file and
`docs/02`–`docs/06` disagree, the architecture documents win and this file must be corrected.

## 1. Runtime and import conventions

- Repository root: `phishguard-ai/`. Backend packages are importable with `backend/` on
  `PYTHONPATH` (run commands from `backend/`): `api`, `agents`, `tools`, `detection`,
  `intelligence`, `workflows`, `database`, `security`, `services`, `schemas`, `workers`, `sandbox`.
- Python 3.12+ target; the local interpreter is Python 3.14. Async I/O in API, services and
  workers. SQLAlchemy 2 async. Pydantic v2 for all boundaries.
- Local development uses SQLite via `sqlite+aiosqlite` when `DATABASE_URL` is unset in
  `APP_ENV=local|test`. PostgreSQL is required in every other environment; SQLite is never a
  production mode. RLS policies run only on PostgreSQL.
- Files/artifacts go through `services.object_storage.get_object_storage()`; local filesystem
  storage is used when `STORAGE_BACKEND=local`, S3 when configured.
- No module may invent data when a provider/integration is unavailable. Report `not_configured`
  or a coverage gap.

## 2. Shared backend interfaces

### 2.1 Configuration and errors (owned by `backend-core`)

`api.config.Settings` (pydantic-settings, `.env` loaded from repo root or backend dir):
key fields include `app_env`, `api_base_url`, `frontend_base_url`, `cors_allowed_origins`,
`database_url`, `database_migration_url`, `auth_jwt_*`, `access_token_ttl_seconds`,
`refresh_token_ttl_days`, `api_key_hash_pepper`, `password_pepper`, `mfa_encryption_key`,
`internal_service_token`, investigation limits/deadline, retention days, upload limits,
`llm_enabled`, `llm_provider`, `llm_model`, provider `<NAME>_ENABLED` flags and credentials,
`email_provider`, `smtp_*`, `storage_backend`, `artifact_local_dir`, `s3_*`,
`celery_enabled`, `celery_broker_url`, `celery_result_backend`,
`investigation_execution_mode` (`inline|background|celery`, default `background` in local,
`inline` in tests).

`api.errors.ProblemError(status_code, code, title, detail=None, errors=None)` produces RFC 9457
`application/problem+json` with `request_id` and `instance`. Request ID middleware sets
`request.state.request_id` and echoes `X-Request-Id`.

### 2.2 Database (owned by `backend-core`)

- `database.base.Base`, `database.session` exposing `get_engine()`, `get_sessionmaker()`,
  `dispose_engine()`, and `async def set_tenant_context(session, org_id, user_id=None,
  request_id=None)` (no-op on SQLite; transaction-local `set_config` on PostgreSQL).
- `database.models` exports every SQLAlchemy model in `docs/04`. `database.models.__all__`
  lists them. All ORM attributes match the table columns in `docs/04`.
- Tests may override `get_db` with a test session factory.

### 2.3 Auth dependencies (owned by `backend-core`, consumed by feature routers)

`api.deps` exposes:

- `get_db(request: Request) -> AsyncIterator[AsyncSession]` — request-scoped session.
- `get_current_principal(...) -> Principal` — bearer JWT user **or** `pgk_` API key.
  `Principal` fields: `user_id: UUID | None`, `api_key_id: UUID | None`, `org_id: UUID | None`,
  `auth_method: Literal["user","api_key"]`, `auth_time: datetime | None`, `amr: list[str]`,
  `permissions: frozenset[str]`.
- `get_org_context(principal = Depends(get_current_principal), x_organization_id: UUID =
  Header(...), db = Depends(get_db)) -> OrgContext` — validates active membership (or API key
  org binding), calls `set_tenant_context(db, org, user, request_id)`, returns
  `OrgContext(org_id, user_id, role, permissions, principal, organization)`.
- `require_permission(*permissions)` — dependency raising `403 insufficient_permission`
  unless the context holds all listed permissions. Role permission matrix follows `docs/05 §2`.
- Routers declare `router = APIRouter()` and are included by `api.main.create_app()`.

Feature router modules to be wired after parallel work:
`api.routers.investigations`, `scans`, `intelligence`, `agents`, `response`, `history`,
`analytics`, `events`.

### 2.4 Object storage (owned by `backend-core`)

`services.object_storage`:
`get_object_storage()` returning an object with async `put_bytes(key, data, content_type) -> str`,
`get_bytes(key) -> bytes`, `delete(key) -> None`, `presigned_get_url(key, expires_seconds=300) ->
str | None`, and `exists(key) -> bool`. Local backend stores under `artifact_local_dir` and
returns `None` for presigned URLs. S3 backend uses boto3 (sync calls run in a thread).

### 2.5 Detection and risk (owned by `detection-risk`)

`schemas.detection` defines `Finding`, `ExtractedIndicator`, `DetectionResult`.
`schemas.risk` defines `RiskCategory`, `RiskAssessmentResult`, `RiskConflict`.

Public functions:

```python
from detection.analyzers import analyze_url, analyze_email, analyze_message, analyze_qr, analyze_file
# each returns DetectionResult; analyze_qr receives the decoded payload string;
# analyze_file(data: bytes, filename: str | None = None) -> DetectionResult

from detection.risk.engine import assess
# assess(artifact_type: str, findings: Sequence[Finding | Mapping]) -> RiskAssessmentResult
```

`Finding` fields: `category`, `severity` (0..1), `reliability` (0..1), `freshness` (0..1),
`source_name`, `title`, `summary`, `evidence_type`, `payload` (dict, JSON-safe),
`is_positive` (default True), `is_clean_check` (default False), `is_coverage_gap` (default False),
`source_reported_at` (optional datetime).

`DetectionResult` fields: `artifact_type`, `normalized_artifact` (JSON-safe dict),
`findings: list[Finding]`, `extracted_indicators: list[ExtractedIndicator]` (`indicator_type`,
`value`, `display_value`), `warnings: list[str]`, `module_versions: dict[str, str]`.

Risk engine follows `docs/02 §8` exactly (weights v1, coverage, confidence, inconclusive rule,
critical floors, conflicts, provisional, missing evidence). ML category contributes only when a
finding with `source_name == "ml_classifier"` is supplied; otherwise ML fields are null/False and
`ml_classifier` is listed in `missing_evidence`.

### 2.6 Intelligence and sandbox (owned by `intelligence-sandbox`)

- `schemas.intelligence`: `ProviderResult` (`provider_key`, `provider_version`,
  `indicator_type`, `verdict` in `malicious|suspicious|clean|unknown|not_configured|error|
  rate_limited`, `score`, `reliability_hint`, `summary`, `details`, `source_url`,
  `source_reported_at`, `fetched_at`, `expires_at`, `raw_ref`, `rate_limit`, `error_code`) and
  indicator normalization helpers.
- `intelligence.registry.ProviderRegistry` (singleton `get_registry()`): `list_providers()`,
  `status(provider_key)`, `lookup(indicator_type, value, provider_keys=None)` returning
  `ProviderResult`s. Unconfigured/disabled providers always return `not_configured`.
- Sandbox packages are standalone (no backend core imports): `sandbox.fetch.fetcher`,
  `sandbox.file.inspector`, `sandbox.qr.decoder`, each with an optional FastAPI `app` in
  `sandbox/<name>/app.py`. Request/response models are in `schemas/sandbox.py` only for callers;
  sandbox services define equivalent local models so they remain import-independent.

### 2.7 Workflow and workers (owned by `workflow-engine`)

Public entry points consumed by API/services/tests:

```python
from workflows.dispatch import schedule_investigation, schedule_resume
# schedule_investigation(background_tasks, investigation_id: UUID, org_id: UUID) -> None
# schedule_resume(background_tasks, investigation_id: UUID, org_id: UUID) -> None

from workflows.runner import run_investigation
# async run_investigation(investigation_id: UUID, org_id: UUID) -> None
```

`run_investigation` is idempotent for terminal investigations and executes the bounded
observe → plan → dispatch/execute → collect → evaluate → decide → respond → verify → finalize
loop. It persists `agent_runs`, `agent_tasks`, `tool_executions`, `evidence`,
`risk_assessments` (final row with `is_final=true` and `investigations.final_risk_assessment_id`),
`investigation_events`, indicators, threat_intelligence rows (including `not_configured`
coverage), scan_history updates, and proposed response actions/approval requests. When an action
needs approval and LangGraph suspension is unavailable, it leaves the investigation
`awaiting_approval` with a pending `approval_requests` row; `schedule_resume` re-enters
`run_investigation`, which detects existing approval decisions, executes approved actions through
the action executor, verifies, and finalizes. No invented LLM output; deterministic planner by
default.

Report builder consumed by API: `services.reports.build_report(session, investigation) -> dict`
(grounded in persisted evidence, risk assessment and timeline).

### 2.8 Feature API/services (owned by `api-features`)

Routers: `investigations`, `scans`, `intelligence`, `agents`, `response`, `history`,
`analytics`, `events`. Routes follow `docs/05`. Scan endpoints create durable `investigations`
+ `security_events`, store raw artifact bytes through object storage, create `scan_history`,
emit an `investigation_events` row, then call `schedule_investigation` (inline mode tests run it
synchronously). Response approvals use human sessions only, enforce separation of duties,
`expected_version`, expiry, step-up (`auth_time` ≤ 10 minutes for destructive/org-wide actions),
and execute approved actions via idempotent executors. No live connector is simulated.

## 3. Ownership matrix (avoid overlapping edits)

| Workstream | Owns |
|------------|------|
| backend-core | `backend/pyproject.toml`, `backend/alembic.ini`, `backend/api/{__init__,main,deps,errors,middleware}.py`, `backend/api/routers/{__init__,auth,users,organizations,admin,notifications}.py`, `backend/database/**`, `backend/security/**`, `backend/schemas/{__init__,common,auth,organization,admin,notification}.py`, `backend/services/{__init__,auth,organizations,audit,notifications,retention,object_storage}.py`, `backend/tests/{conftest,core/**,security/**}` |
| detection-risk | `backend/detection/**`, `backend/schemas/{detection,risk}.py`, `backend/tests/detection/**` |
| intelligence-sandbox | `backend/intelligence/**`, `backend/sandbox/**`, `backend/schemas/{intelligence,sandbox}.py`, `backend/tests/{providers,sandbox}/**` |
| workflow-engine | `backend/workflows/**`, `backend/agents/**`, `backend/tools/**`, `backend/workers/**`, `backend/services/{evidence,risk,reports,correlation,campaigns}.py`, `backend/schemas/{agent,evidence,workflow}.py`, `backend/tests/{agents,workflow}/**` |
| api-features | `backend/api/routers/{investigations,scans,intelligence,agents,response,history,analytics,events}.py`, `backend/services/{investigations,approvals,actions,analytics,intelligence_service}.py`, `backend/schemas/{investigation,response,analytics}.py`, `backend/tests/{api,response}/**` |
| frontend | `frontend/**` |
| ml-models | `ml-models/**` |
| infra-extension | `infrastructure/**`, `scripts/**`, `browser-extension/**`, `.github/**` |
| integrator (main) | root files, `docs/**`, `backend/tests/e2e/**`, final wiring and verification |

Only the owner edits a path. If a contract gap is found, report it to the integrator rather than
editing another workstream's files.
