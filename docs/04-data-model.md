# 04 — Database Design and ER Diagram

Status: **Draft for review** · Target: PostgreSQL 16+ · Migrations: Alembic

## 1. Conventions

- **Identifiers:** UUID primary keys, generated in the application (UUIDv7 preferred for
  time-ordered inserts; `gen_random_uuid()` acceptable fallback). No sequential IDs exposed.
- **Time:** `timestamptz` in UTC everywhere. Every mutable table has `created_at` and
  `updated_at`; append-only tables have `created_at` only.
- **Tenant column:** every tenant-owned table has `org_id uuid NOT NULL REFERENCES organizations(id)`.
  A row's organization is never inferred through a join when it can be stored directly.
- **Enumerations:** `text` + `CHECK` constraints (mapped to Python `StrEnum`) for easier
  forward migrations than native PostgreSQL enums.
- **JSON:** `jsonb` only for bounded, versioned payloads (`schema_version` field), never for
  fields that need relational constraints or analytics. Raw files never live in the database.
- **Immutability:** `evidence`, `risk_assessments`, `audit_logs`, `investigation_events` and
  terminal `tool_executions` are append-only. Corrections create new rows linked by
  `supersedes_id` where applicable.
- **Secrets:** password hashes, API-key hashes, encrypted connector credentials references
  and MFA secrets are the only secret material stored, and never in plaintext.

## 2. ER diagrams

### 2.1 Identity, tenancy and governance

```mermaid
erDiagram
    organizations ||--o{ organization_members : "has members"
    users ||--o{ organization_members : "member account"
    roles ||--o{ organization_members : "assigned role"
    organizations ||--o{ org_invitations : "issues"
    users ||--o{ org_invitations : "accepts"
    users ||--o{ refresh_tokens : "owns sessions"
    organizations ||--o{ api_keys : "owns"
    users ||--o{ api_keys : "creates"
    organizations ||--o{ organization_integrations : "configures"
    organizations ||--o{ detection_rules : "owns custom"
    organizations ||--o{ audit_logs : "audited scope"
    users ||--o{ audit_logs : "actor"

    organizations {
        uuid id PK
        text name
        text slug UK
        text plan
        text status
        jsonb settings
        timestamptz created_at
        timestamptz updated_at
        timestamptz deleted_at
    }
    users {
        uuid id PK
        citext email UK
        text password_hash
        text full_name
        text status
        timestamptz email_verified_at
        timestamptz last_login_at
        timestamptz created_at
        timestamptz updated_at
    }
    roles {
        uuid id PK
        text key UK
        text name
        jsonb permissions
        boolean is_system
    }
    organization_members {
        uuid id PK
        uuid org_id FK
        uuid user_id FK
        uuid role_id FK
        text status
        timestamptz joined_at
    }
    org_invitations {
        uuid id PK
        uuid org_id FK
        citext email
        uuid role_id FK
        bytea token_hash
        timestamptz expires_at
        timestamptz accepted_at
    }
    refresh_tokens {
        uuid id PK
        uuid user_id FK
        bytea token_hash UK
        uuid family_id
        timestamptz expires_at
        timestamptz revoked_at
    }
    api_keys {
        uuid id PK
        uuid org_id FK
        text name
        text key_prefix
        bytea key_hash UK
        text_array scopes
        timestamptz expires_at
        timestamptz revoked_at
    }
    organization_integrations {
        uuid id PK
        uuid org_id FK
        text provider_key
        text category
        text status
        text secret_ref
        jsonb config
        timestamptz updated_at
    }
    detection_rules {
        uuid id PK
        uuid org_id FK
        text rule_key
        text rule_type
        text artifact_type
        text language
        jsonb definition
        numeric severity
        boolean enabled
        integer version
    }
    audit_logs {
        uuid id PK
        uuid org_id FK
        text actor_type
        uuid actor_id
        text action
        text resource_type
        uuid resource_id
        jsonb metadata_redacted
        timestamptz created_at
    }
```

Auth support tables not drawn: `email_verification_tokens` and `password_reset_tokens`
(`id`, `user_id`, `token_hash`, `expires_at`, `used_at`, `created_at`); both are deleted
after expiry and store only hashes.

### 2.2 Investigations, agents and evidence

```mermaid
erDiagram
    organizations ||--o{ investigations : "owns"
    users ||--o{ investigations : "submits"
    investigations ||--o{ security_events : "triggered by"
    investigations ||--o{ agent_runs : "executes"
    agent_definitions ||--o{ agent_runs : "typed by"
    agent_runs ||--o{ agent_tasks : "plans"
    agent_runs ||--o{ tool_executions : "invokes"
    investigations ||--o{ tool_executions : "logs"
    investigations ||--o{ evidence : "collects"
    agent_runs ||--o{ evidence : "produces"
    tool_executions ||--o{ evidence : "yields"
    indicators ||--o{ evidence : "referenced in"
    investigations ||--o{ threat_intelligence : "queries"
    indicators ||--o{ threat_intelligence : "checked by"
    investigations ||--o{ risk_assessments : "assessed by"
    investigations ||--o{ investigation_events : "emits"
    investigations ||--o{ scan_history : "projects to"
    investigations ||--o{ detection_feedback : "receives"
    users ||--o{ detection_feedback : "labels"

    investigations {
        uuid id PK
        uuid org_id FK
        uuid created_by FK
        text artifact_type
        text title
        text status
        text priority
        text current_phase
        text artifact_sha256
        text artifact_object_key
        text dedup_fingerprint
        integer plan_round
        uuid final_risk_assessment_id FK
        jsonb decision_json
        text report_object_key
        text error_code
        timestamptz deadline_at
        timestamptz started_at
        timestamptz completed_at
        timestamptz cancel_requested_at
        integer version
    }
    security_events {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid created_by FK
        text event_type
        text source
        text input_sha256
        jsonb sanitized_payload
        timestamptz occurred_at
        timestamptz received_at
    }
    agent_definitions {
        uuid id PK
        text agent_key UK
        text version
        text role_summary
        jsonb tool_allowlist
        integer max_tool_calls
        boolean enabled
    }
    agent_runs {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid agent_definition_id FK
        uuid parent_run_id FK
        text status
        integer plan_round
        jsonb state_json
        jsonb input_json
        jsonb output_json
        jsonb budget_json
        jsonb budget_used_json
        text llm_provider
        text llm_model
        text prompt_version
        integer tokens_in
        integer tokens_out
        numeric cost_usd
        text error_code
        timestamptz started_at
        timestamptz completed_at
    }
    agent_tasks {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid agent_run_id FK
        text agent_key
        text task_type
        text status
        integer attempt
        integer max_attempts
        text reason_code
        jsonb input_json
        jsonb output_json
        text error_code
        timestamptz started_at
        timestamptz completed_at
    }
    tool_executions {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid agent_run_id FK
        uuid task_id FK
        text tool_key
        text tool_version
        text status
        integer attempt
        text execution_policy
        text input_digest
        jsonb input_redacted
        text output_digest
        jsonb output_redacted
        boolean cached
        integer latency_ms
        numeric cost_units
        text error_code
        timestamptz started_at
        timestamptz completed_at
    }
    evidence {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid indicator_id FK
        uuid agent_run_id FK
        uuid tool_execution_id FK
        text evidence_type
        text title
        text summary
        jsonb payload
        text raw_object_key
        text content_sha256
        numeric reliability
        text source_name
        text source_url
        timestamptz observed_at
        timestamptz collected_at
        timestamptz created_at
    }
    indicators {
        uuid id PK
        uuid org_id FK
        text indicator_type
        text value_normalized
        bytea value_hash
        text display_value
        timestamptz first_seen_at
        timestamptz last_seen_at
    }
    threat_intelligence {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid indicator_id FK
        text provider_key
        text verdict
        numeric provider_score
        numeric reliability
        jsonb details
        text raw_object_key
        text source_url
        timestamptz source_reported_at
        timestamptz fetched_at
        timestamptz expires_at
        boolean cache_hit
        text status
        text error_code
    }
    risk_assessments {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        text artifact_type
        numeric score
        text risk_level
        text confidence_band
        numeric uncertainty
        numeric coverage
        boolean provisional
        numeric ml_probability
        numeric ml_confidence
        boolean ml_ood
        numeric evidence_reliability
        text weights_version
        text rules_version
        jsonb model_versions
        jsonb factors
        jsonb conflicts
        jsonb missing_evidence
        jsonb recommended_actions
        jsonb applied_floors
        boolean is_final
        timestamptz created_at
    }
    model_versions {
        uuid id PK
        text model_key
        text version
        text artifact_uri
        text artifact_sha256
        text framework
        text feature_schema_version
        timestamptz training_cutoff
        jsonb metrics
        text calibration_method
        numeric decision_threshold
        boolean is_active
        timestamptz created_at
    }
    investigation_events {
        bigint id PK
        uuid org_id FK
        uuid investigation_id FK
        bigint seq
        text event_type
        jsonb payload
        timestamptz created_at
    }
    scan_history {
        uuid id PK
        uuid org_id FK
        uuid user_id FK
        uuid investigation_id FK
        text artifact_type
        text input_digest
        text input_preview_redacted
        text status
        text risk_level
        numeric risk_score
        timestamptz created_at
    }
    detection_feedback {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid user_id FK
        text label
        text notes
        timestamptz created_at
    }
```

### 2.3 Correlation, response and notifications

```mermaid
erDiagram
    organizations ||--o{ campaigns : "owns"
    organizations ||--o{ indicators : "owns"
    organizations ||--o{ incidents : "tracks"
    organizations ||--o{ watchlist_entries : "maintains"
    organizations ||--o{ notifications : "scopes"
    users ||--o{ notifications : "receives"
    investigations ||--o{ incidents : "may open"
    campaigns ||--o{ incidents : "may group"
    campaigns ||--o{ campaign_indicators : "contains"
    indicators ||--o{ campaign_indicators : "member of"
    indicators ||--o{ watchlist_entries : "watched as"
    investigations ||--o{ response_actions : "recommends"
    incidents ||--o{ response_actions : "responds via"
    agent_runs ||--o{ response_actions : "proposes"
    response_actions ||--o| approval_requests : "requires"
    users ||--o{ approval_requests : "decides"
    users ||--o{ response_actions : "approves"

    campaigns {
        uuid id PK
        uuid org_id FK
        text name
        text status
        numeric confidence
        timestamptz first_seen_at
        timestamptz last_seen_at
        text summary
    }
    campaign_indicators {
        uuid id PK
        uuid org_id FK
        uuid campaign_id FK
        uuid indicator_id FK
        text role
        numeric confidence
        uuid evidence_id FK
        timestamptz first_seen_at
        timestamptz last_seen_at
    }
    watchlist_entries {
        uuid id PK
        uuid org_id FK
        uuid indicator_id FK
        uuid added_by FK
        text reason
        timestamptz created_at
        timestamptz removed_at
    }
    incidents {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid campaign_id FK
        text title
        text severity
        text status
        uuid assignee_id FK
        timestamptz opened_at
        timestamptz resolved_at
    }
    response_actions {
        uuid id PK
        uuid org_id FK
        uuid investigation_id FK
        uuid incident_id FK
        uuid requested_by_user_id FK
        uuid requested_by_agent_run_id FK
        text action_type
        text target_type
        text target_value
        jsonb parameters
        text policy_mode
        text status
        text idempotency_key UK
        smallint required_approvals
        smallint approvals_received
        uuid approved_by FK
        timestamptz approved_at
        timestamptz executed_at
        text verification_status
        jsonb verification_details
        text failure_code
        integer version
    }
    approval_requests {
        uuid id PK
        uuid org_id FK
        uuid response_action_id FK
        uuid requested_by_user_id FK
        text status
        text required_permission
        jsonb canonical_preview
        integer action_version
        text policy_version
        timestamptz expires_at
        uuid decided_by FK
        timestamptz decided_at
        text decision_reason
        integer version
    }
    notifications {
        uuid id PK
        uuid org_id FK
        uuid user_id FK
        text notification_type
        text title
        text body
        text link
        timestamptz read_at
        timestamptz created_at
    }
```

`incidents.assignee_id`, `campaign_indicators.evidence_id`, `response_actions.approved_by` and
`approval_requests.decided_by` are foreign keys added in the migration even where the
diagram omits the extra relationship line to avoid clutter.

## 3. Table catalogue and key constraints

### 3.1 Identity and tenancy

| Table | Purpose | Key constraints / notes |
|-------|---------|-------------------------|
| `organizations` | Tenant boundary | `slug` unique; `status IN ('active','suspended','pending_deletion')`; soft delete only via lifecycle job |
| `users` | Global identities | `email citext` unique; `password_hash` Argon2id PHC string; `status`; MFA fields encrypted (`mfa_secret_enc`, `mfa_enabled_at`); never store raw passwords |
| `roles` | System role definitions | Keys: `owner`, `org_admin`, `security_manager`, `analyst`, `approver`, `member`, `viewer`; `permissions` is a documented permission set; seeded by migration |
| `organization_members` | User↔org↔role | `UNIQUE(org_id, user_id)`; `status IN ('active','invited','suspended')`; prevents cross-org role assignment via composite FKs in service layer |
| `org_invitations` | Pending invitations | `token_hash` only; expiry; single-use; `UNIQUE(org_id, email)` where pending |
| `refresh_tokens` | Rotating sessions | `token_hash` unique; `family_id` for reuse detection; revoke family on reuse; cleanup job |
| `api_keys` | Machine access | `key_prefix` displayed; `key_hash` unique (HMAC-SHA-256 with server pepper); `scopes text[]` allowlisted; optional expiry/revocation |
| `organization_integrations` | Provider configuration state | `UNIQUE(org_id, provider_key)`; `secret_ref` points to secrets manager; `config` holds non-secret fields only; status `not_configured|configured|error|disabled` |
| `detection_rules` | System + org rules | `org_id` nullable for system rules; `UNIQUE NULLS NOT DISTINCT (org_id, rule_key, version)`; `rule_type IN ('keyword','regex','heuristic_weight','brand_term','allowlist')`; `enabled`; immutable versions |
| `audit_logs` | Security/business audit | Append-only; `actor_type IN ('user','api_key','agent','system','platform_admin')`; `org_id` nullable only for platform-level auth events; indexed by org/time/action |

### 3.2 Investigations and agent execution

| Table | Purpose | Key constraints / notes |
|-------|---------|-------------------------|
| `investigations` | Aggregate root for one investigation | `artifact_type IN ('url','email','message','qr','file')`; `status IN ('queued','running','awaiting_approval','completed','failed','cancelled')`; `priority`; `plan_round`; `artifact_sha256`; raw artifact in object storage; one final risk assessment via `final_risk_assessment_id` (deferred FK to avoid cycle); budget exhaustion/expired approvals still end `completed` with provisional/action outcome |
| `security_events` | Normalized trigger record (submission or future webhook/SIEM event) | `event_type`; `input_sha256`; sanitized payload; `investigation_id` nullable if rejected at intake; link to raw object |
| `agent_definitions` | Versioned agent registry | `UNIQUE(agent_key, version)`; only one active version per key enforced by partial unique index; seeded via migration |
| `agent_runs` | One agent invocation within an investigation | `status`; `parent_run_id` self-FK; `plan_round`; token/cost fields; unique active orchestrator run per investigation/round can be enforced in service |
| `agent_tasks` | Typed work units | `UNIQUE(agent_run_id, task_key)`; attempt counters; dependency array references task IDs; output schema-validated before save |
| `tool_executions` | Every Tool Gateway call | `status IN ('queued','running','succeeded','failed','timeout','denied','cancelled','cached')`; redacted inputs/outputs; latency/cost; index on `(org_id, investigation_id, started_at)` |
| `evidence` | Immutable findings | `reliability numeric(4,3) CHECK (0..1)`; `raw_object_key` for large raw data; `UNIQUE(investigation_id, evidence_type, source_name, content_sha256)` where `content_sha256` present; revisions via new row + `supersedes_id` |
| `indicators` | Normalized IOC per org | `indicator_type IN ('url','domain','ip','file_hash','email_address','phone_number','upi_id','certificate_fingerprint','favicon_hash','qr_payload')`; `UNIQUE(org_id, indicator_type, value_hash)`; `value_normalized` for display/analysis; never global across tenants |
| `threat_intelligence` | Provider lookup records | `provider_key`; `verdict`; nullable score/reliability; raw reference; `source_reported_at`, `fetched_at`, `expires_at`; `cache_hit`; query/purge indexes |
| `risk_assessments` | Deterministic assessment snapshots | `score numeric(5,2) CHECK (0..100)`; `risk_level`; `confidence_band`; `coverage 0..1`; versions; only one `is_final=true` per investigation (partial unique index) |
| `investigation_events` | Durable SSE/outbox events | `UNIQUE(investigation_id, seq)`; `seq` assigned in transaction; index `(org_id, investigation_id, seq)`; partition/archive strategy in Phase 6 |
| `scan_history` | User-facing history projection | One row per investigation per submitting user (`UNIQUE(user_id, investigation_id)`); minimal redacted input preview; can be rebuilt from `investigations` + `security_events`; default retention matches investigation metadata (180 days) |
| `detection_feedback` | Analyst ground-truth labels | `label IN ('confirmed_threat','benign','unsure')`; used for real detection-performance analytics; append-only or latest-per-user view; retained with investigation metadata (180 days) |
| `model_versions` | Global model registry | `UNIQUE(model_key, version)`; partial unique active version per `model_key`; `artifact_sha256` required; `training_cutoff` required; `metrics` recorded on the time-separated test set; read-only for app role; only approved active models load |

### 3.3 Correlation and response

| Table | Purpose | Key constraints / notes |
|-------|---------|-------------------------|
| `campaigns` | Org-scoped grouping of related investigations | `status IN ('open','monitoring','closed')`; confidence 0..1; created only by validated correlation service |
| `campaign_indicators` | Campaign membership | `UNIQUE(campaign_id, indicator_id, role)`; contains confidence and optional evidence |
| `watchlist_entries` | Private org watchlist | Active row unique per `(org_id, indicator_id)` where `removed_at IS NULL`; removal is soft, audited |
| `incidents` | Response cases | `severity IN ('low','medium','high','critical')`; `status IN ('open','investigating','contained','resolved','closed')`; links to investigation/campaign |
| `response_actions` | Proposed/executed defensive actions | `UNIQUE(idempotency_key)`; `policy_mode IN ('auto','approval')`; status check; target/parameters snapshot immutable for a given `version`; exactly one of `requested_by_user_id` / `requested_by_agent_run_id` set; optimistic `version`; `required_approvals` (1, or 2 for policy-defined high-impact actions) and `approvals_received` (reset when version changes); `approved_by`/`approved_at` reflect the latest effective approval for display |
| `approval_requests` | Human decision records | Multiple rows allowed over an action's life (history preserved); partial unique index enforces at most one `status='pending'` per action. Each approval is bound to `action_version` + `policy_version` + `canonical_preview`. `status IN ('pending','approved','rejected','expired','cancelled')`; `decided_by` must be an eligible user and, when `requested_by_user_id` is set, `decided_by <> requested_by_user_id` (service check + trigger); rejection reason required |
| `notifications` | In-app notifications | `(user_id, read_at)` index; body contains summary only, no sensitive payload; created from domain events |

## 4. Row-Level Security and database roles

### 4.1 Roles

| DB role | Privileges |
|---------|------------|
| `phishguard_migrator` | Owns schema, runs Alembic migrations; not used at runtime |
| `phishguard_api` | Runtime API role. Subject to RLS (`FORCE ROW LEVEL SECURITY`). DML on operational tables; append-only tables allow `SELECT, INSERT` only; **no access to LangGraph checkpointer tables**; no DDL; no `BYPASSRLS` |
| `phishguard_worker` | Runtime worker role. Same RLS-governed tenant privileges as `phishguard_api`, plus `SELECT, INSERT, UPDATE, DELETE` on the framework-managed LangGraph checkpointer tables (which are not tenant-RLS tables). No DDL; no `BYPASSRLS`; no cross-tenant queries outside the trusted job context |
| `phishguard_retention` | Narrow role/security-definer functions that delete only rows past policy expiry and write retention audit records |
| `phishguard_readonly` | Optional BI/analytics role with RLS enforced and no access to raw secret columns |

Alembic, the API and the worker use separate connection URLs/credentials. Migrations never
run with runtime credentials.

### 4.2 Tenant context

Every request/transaction sets transaction-local context **after** authenticating the user
and verifying active membership and active organization:

```sql
SELECT set_config('app.current_org_id', $1, true);
SELECT set_config('app.current_user_id', $2, true);
SELECT set_config('app.request_id', $3, true);
```

Workers receive trusted job metadata `{org_id, investigation_id}` and set the same
`app.current_org_id` at the start of every transaction. Using `set_config(..., true)`
(equivalent to `SET LOCAL`) prevents tenant context leaking across pooled connections.
If the setting is missing, the expression is `NULL`, comparisons are not true, and access
is denied.

### 4.3 Policies

```sql
ALTER TABLE investigations ENABLE ROW LEVEL SECURITY;
ALTER TABLE investigations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON investigations
  USING (org_id = nullif(current_setting('app.current_org_id', true), '')::uuid)
  WITH CHECK (org_id = nullif(current_setting('app.current_org_id', true), '')::uuid);
```

- Applied uniformly to every table with `org_id` (all tables in §3 except `users`, `roles`,
  `agent_definitions`, `model_versions`). `organizations` uses `id = current_org_id`.
- `detection_rules`: `SELECT` allows `org_id = current_org_id OR org_id IS NULL`; `INSERT/UPDATE/DELETE`
  only allow `org_id = current_org_id` (system rules are written by migrations only).
- `audit_logs` and `evidence`: `SELECT, INSERT` policies for runtime roles; `UPDATE/DELETE`
  not granted. Retention uses `phishguard_retention` functions.
- `refresh_tokens`, `users`, `email_verification_tokens`, `password_reset_tokens`: not
  tenant-scoped. Runtime access is only through dedicated auth repository methods using
  the authenticated user's ID (and the API process only). Direct ad-hoc access is not
  exposed. The worker does not need auth-token tables.
- `roles`, `agent_definitions`, `model_versions` are read-only reference tables for
  `phishguard_api` and `phishguard_worker`.
- Platform-admin access does not use runtime tenant queries. It uses a separately
  deployed, MFA-protected admin workflow with its own audited role and is out of scope for
  the private beta UI unless explicitly approved.

### 4.4 Application-layer authorization (not replaced by RLS)

RLS prevents cross-tenant reads/writes after a bug; it does not express role permissions
(e.g. only an approver may approve). Every endpoint additionally checks membership, role
permission, resource ownership and, for approvals, separation of duties and step-up
authentication. Tests must cover both layers.

### 4.5 LangGraph checkpointer tables

`AsyncPostgresSaver` manages its own tables (e.g. `checkpoints`, `checkpoint_blobs`,
`checkpoint_writes`, `checkpoint_migrations`) in the same PostgreSQL database. They are
internal framework tables keyed by `thread_id = investigation_id`; they do not carry
`org_id` and therefore cannot use the tenant RLS policy. Compensating controls:

- `phishguard_api` and `phishguard_readonly` have **no** privileges on these tables;
  only `phishguard_worker` can read/write them.
- Checkpoint state is built from references, normalized values and validated structured
  summaries — raw artifacts, full email/message bodies and secrets are never placed in state.
- The worker verifies that the job's trusted `org_id` matches the `investigations.org_id`
  for `thread_id` before resuming; results are only written to tenant tables under RLS.
- Retention purges checkpoint threads for terminal investigations after 30 days; threads
  awaiting approval are retained until the approval is decided/expired and the graph is
  finalized. Checkpoint table growth is monitored.
- Any custom checkpointer that adds tenant data must preserve this separation and be
  covered by cross-tenant tests.

**Checkpointer migration ownership.** LangGraph migrations for these tables run separately
from Alembic application migrations and are pinned to the LangGraph version in the worker
image; schema changes are verified in integration tests before deployment.

## 5. Indexes

| Table | Index | Purpose |
|-------|-------|---------|
| `organization_members` | `(user_id, status)`, `(org_id, role_id)` | Membership lookups, admin lists |
| `refresh_tokens` | `(user_id, revoked_at)`, `(family_id)`, `(expires_at)` | Session listing, reuse detection, cleanup |
| `api_keys` | `(org_id, revoked_at)`, `(key_hash)` unique | Auth lookup, admin list |
| `investigations` | `(org_id, created_at DESC)`, `(org_id, status)`, `(org_id, artifact_type, created_at DESC)`, `(org_id, dedup_fingerprint, created_at DESC)` partial where active, `(deadline_at)` partial where running | History, dashboards, dedup, deadline sweeper |
| `evidence` | `(org_id, investigation_id, created_at)`, `(indicator_id)`, `(agent_run_id)`, unique dedup index from §3.2 | Timeline, correlation, agent trace |
| `indicators` | unique `(org_id, indicator_type, value_hash)`, `(org_id, last_seen_at DESC)` | Upsert, intel list |
| `agent_runs` | `(org_id, investigation_id, started_at)`, `(org_id, agent_key, created_at DESC)`, partial `(investigation_id)` where status running | Trace, agent monitor |
| `agent_tasks` | `(agent_run_id, status)`, `(org_id, investigation_id, status)` | Task lists, progress |
| `tool_executions` | `(org_id, investigation_id, started_at)`, `(org_id, tool_key, status, started_at DESC)`, `(agent_run_id)` | Trace, tool analytics |
| `threat_intelligence` | `(org_id, indicator_id, provider_key, fetched_at DESC)`, `(org_id, provider_key, fetched_at DESC)`, `(expires_at)` | Latest verdict, cache/purge |
| `risk_assessments` | `(org_id, created_at DESC)`, unique `(investigation_id)` where `is_final` | Analytics, final lookup |
| `investigation_events` | unique `(investigation_id, seq)`, `(org_id, investigation_id, seq)` | SSE replay, timeline |
| `scan_history` | `(org_id, created_at DESC)`, `(org_id, user_id, created_at DESC)`, `(org_id, risk_level)` | History filters |
| `campaigns` / `campaign_indicators` | `(org_id, last_seen_at DESC)`, `(campaign_id)`, `(indicator_id)` | Campaign lists, graph expansion |
| `response_actions` | `(org_id, status, requested_at DESC)`, `(investigation_id)`, `(incident_id)` | Approval center, case view |
| `approval_requests` | partial unique `(response_action_id)` where pending; partial `(org_id, expires_at)` where pending; `(org_id, status, created_at DESC)` | One pending per action, expiry sweeper, queue |
| `notifications` | `(user_id, read_at, created_at DESC)` | Unread count/list |
| `detection_rules` | `(org_id, artifact_type, enabled)`, unique version key | Rule resolution |
| `audit_logs` | `(org_id, created_at DESC)`, `(org_id, action, created_at DESC)`, `(resource_type, resource_id)`, `(actor_id)` | Audit search |
| `detection_feedback` | `(org_id, investigation_id)`, `(org_id, label, created_at)` | Labelled performance metrics |

Large append-only tables (`investigation_events`, `audit_logs`, `tool_executions`) are
candidates for monthly range partitioning and archival once volume requires it; the
query patterns above are designed to be partition-friendly.

## 6. Object storage layout, privacy and retention

### 6.1 Object storage

- Private bucket(s), block public access, TLS-only bucket policy, server-side encryption
  with a customer-managed key where supported, versioning + lifecycle rules, access logs.
- Key layout: `org/{org_id}/investigations/{investigation_id}/artifacts/{sha256}` (raw upload),
  `.../raw/{evidence_id}` (bounded raw tool output),
  `.../reports/{report_version}.pdf|json`.
- Access only through short-lived server-generated signed URLs (≤ 5 minutes) after an
  authorization check, or server-side streaming. Keys are never accepted from clients.
- Downloads are served with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`
  and a restrictive CSP; HTML artifacts are never rendered on the application origin.

### 6.2 Data classification and minimization

| Class | Examples | Handling |
|-------|----------|----------|
| Restricted | Provider keys, connector credentials, SMTP/API secrets, MFA secrets | Managed secrets store/KMS; never in DB plaintext, logs, prompts, SSE or frontend |
| Confidential personal data | Raw email bodies, message text, uploaded files, mailbox identifiers, IP addresses | Private object storage + bounded DB metadata; redacted previews; tenant isolation; retention limits; no third-party LLM unless policy permits |
| Confidential business data | Risk assessments, incidents, approvals, audit logs, campaigns | Tenant-scoped, RBAC, encryption at rest/in transit |
| Internal | Agent/tool operational metrics, anonymized timings | Operational access, no tenant content |

Raw text displayed in the UI is escaped. Preview in `scan_history` is capped (e.g. 160
characters), stripped of credentials/query tokens where possible, and can be disabled per
organization.

### 6.3 Retention policy (defaults; per-organization overrides within bounds)

| Data | Default retention | Trigger |
|------|-------------------|---------|
| Raw uploaded artifact + raw tool captures | 30 days | Investigation closed or upload time (whichever later) |
| Normalized evidence, non-final risk assessments, agent runs/tasks, tool executions, non-final `investigation_events`, `scan_history`, `detection_feedback` | 180 days | Investigation closed (or created for standalone records) |
| Investigation metadata (including final risk assessment summary) | 180 days by default; retained up to 730 days while referenced by an approval, response action, verification record, closed incident or campaign | Needed to keep historical response records and FKs intact; evidence/raw objects still expire at 180 days unless linked to an open incident or legal hold |
| `investigation_events` | 180 days | Created |
| Approvals, response actions, verification records and closed incidents | 730 days | Created (security accountability); canonical previews are immutable snapshots so approval history remains readable |
| `campaigns` | 365 days after last linked activity, or 730 days if referenced by a retained incident | Created/updated; no cross-tenant data |
| `audit_logs` | 365 days default; 2,190 days for regulated plan option | Created; append-only until retention job |
| Notifications | 90 days | Read/created |
| Expired/revoked auth tokens and unreferenced reset tokens | 7 days after expiry/revocation | Scheduled maintenance |
| Backups | 35 days | Managed database backup policy |
| Closed organization deletion | Within 30 days, backups expire within 35 days | Deletion request verified by owner support flow |

**Retention job.** A daily Celery maintenance job calls narrowly scoped retention functions,
deletes objects and rows in batches, records counts and failures, and writes a retention
event to the audit log. Legal holds (`organizations.settings.legal_hold`) pause deletion
for the organization. Failed deletions retry and alert; the platform does not report a
row as deleted until both object and DB deletion succeed. Data-subject/export requests are
handled by organization admins through documented admin endpoints in Phase 5.

## 7. Migration and integrity rules

- All schema changes are Alembic migrations reviewed for lock time, backward compatibility
  and RLS coverage. Every new tenant table migration must add RLS policies and a test that
  proves cross-tenant denial.
- Deployments use expand/contract: add nullable/new structures, backfill in batches, switch
  reads/writes, remove old structures in a later release.
- Foreign keys use `ON DELETE RESTRICT` by default for investigation records. Cascades are
  allowed only for ephemeral child data and never for audit/evidence. Organization
  deletion is an explicit lifecycle job, not a cascading hard delete.
- Check constraints mirror critical enums listed in §3. Every `CHECK` has a named constraint.
- Testcontainers/real PostgreSQL is used for tests; SQLite is not an acceptable substitute
  because RLS, `citext`, JSONB and locking semantics matter.

## 8. Query and transaction notes

- **Dedup:** submission transaction inserts `security_events`/`investigation`, computes
  fingerprint, and checks active duplicate under an advisory lock on the fingerprint hash
  to prevent race duplicates.
- **Event sequence:** worker locks the investigation row (`SELECT … FOR UPDATE`) or takes an
  advisory lock per investigation, computes `next seq = max(seq)+1`, inserts event, updates
  state, commits, then publishes to Redis. Sequence gaps are acceptable if a transaction
  rolls back; replay uses `seq > last_seen`.
- **Final risk assessment:** risk evaluations insert immutable versions; finalization flips
  `is_final` in one transaction with the partial unique index guaranteeing a single final
  row, and updates `investigations.final_risk_assessment_id`.
- **Action/approval races:** status transitions use `UPDATE … WHERE id=? AND status=? AND version=? RETURNING *`.
  Zero rows means conflict (`409`). Execution re-reads approval inside the same transaction
  that claims the action (`status='approved' → 'executing'`).
- **Dashboard aggregates:** queries are always filtered by `org_id` and a bounded time
  range; expensive analytics can use materialized views refreshed by the maintenance
  worker later, but only if they remain tenant-scoped and refresh-lag is displayed.
