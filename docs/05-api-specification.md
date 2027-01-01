# 05 — API Specification

Status: **Draft for review** · Base path: `/api/v1` · Contract style: REST/JSON + SSE · OpenAPI 3.1 will be generated from FastAPI/Pydantic and published as the normative machine-readable contract.

## 1. Conventions

| Topic | Rule |
|-------|------|
| Base URL | `https://api.<domain>/api/v1` (environment-configured) |
| Format | JSON UTF-8, `snake_case` fields, RFC 3339 UTC timestamps, UUID strings |
| Versioning | Path major version. Additive, backward-compatible changes only within v1. Breaking changes → `/api/v2`; deprecation communicated with `Deprecation`/`Sunset` headers and at least 90 days notice |
| Auth (browser) | `Authorization: Bearer <access JWT>` (15 min) + `X-Organization-Id: <uuid>` on org-scoped routes. Refresh token is an `HttpOnly; Secure; SameSite=Lax` cookie scoped to `/api/v1/auth` |
| Auth (machine) | `Authorization: Bearer pgk_<prefix>_<secret>` API key bound to one organization; scoped; hashed at rest; never usable for approval decisions |
| CORS | Explicit allowlist of frontend origins; credentials allowed only for those origins; `Authorization`, `X-Organization-Id`, `Idempotency-Key`, `X-Request-Id`, `X-Requested-With`, `Last-Event-ID` allowed |
| Content types | `application/json` unless stated; file/EML uploads use `multipart/form-data` |
| Async | Scan and investigation creation return `202 Accepted` with `Location` and an investigation resource; never blocks on external providers |
| Idempotency | `Idempotency-Key` header optional on POST; retained 24 h per org+endpoint+key. Same key and body hash returns original response (`Idempotent-Replayed: true`); same key with different body → `409 idempotency_conflict` |
| Concurrency | Mutating actions on approvals/actions require `expected_version`; stale version → `409 version_conflict` |
| Pagination | `limit` (default 25, max 100) + opaque `cursor`; response `{items, next_cursor, has_more}` |
| Filtering | Explicit query params (`status`, `artifact_type`, `risk_level`, `from`, `to`, `q`); `from` inclusive, `to` exclusive; unknown params rejected or documented per endpoint |
| Error format | RFC 9457 `application/problem+json` |
| Request tracing | `X-Request-Id` accepted/generated; echoed in response and problem body. `traceparent` supported |
| Rate limits | Per IP, user, org and endpoint class; `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset` headers; exceeded → `429` + `Retry-After` |
| Caching | User-scoped responses `Cache-Control: no-store` unless explicitly marked; no shared caching of tenant data |
| Redaction | Secrets, raw tokens, full provider payloads and unredacted PII never appear in responses or logs |

### 1.1 Error envelope

```json
{
  "type": "https://phishguard.example/problems/investigation-not-found",
  "title": "Investigation not found",
  "status": 404,
  "detail": "No investigation with this identifier exists in the active organization.",
  "instance": "/api/v1/investigations/018f4c0e-...",
  "code": "investigation_not_found",
  "request_id": "req_01J...",
  "errors": []
}
```

Validation errors (`422`) put field issues in `errors: [{field, code, message}]`. Security-sensitive
errors never reveal whether another tenant owns an ID (cross-tenant access returns `404`).

### 1.2 Status codes

`200` OK · `201` created · `202` accepted for async work · `204` no content · `400` malformed ·
`401` unauthenticated/expired token · `403` authenticated but forbidden (role, scope, approval rule) ·
`404` not found or not visible in tenant · `409` state/version/idempotency conflict · `413` payload too large ·
`415` unsupported media type · `422` schema/semantic validation · `429` rate limited · `500` internal ·
`502/503/504` upstream/unavailable/timeout (only where the request itself cannot be completed).

## 2. Roles, permissions and visibility

Role permissions are additive sets checked server-side for every request. `owner` includes
`org_admin`; `org_admin`, `security_manager` and `approver` include approval permission, but
separation of duties (requester ≠ approver) and MFA step-up rules still apply.

| Permission | owner | org_admin | security_manager | analyst | approver | member | viewer |
|------------|:-----:|:---------:|:----------------:|:-------:|:--------:|:------:|:------:|
| `investigations.create` | ✓ | ✓ | ✓ | ✓ | — | ✓ | — |
| `investigations.read_all` | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| `investigations.read_own` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `feedback.submit` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| `intelligence.read` | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| `response.read` | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| `response.request` | ✓ | ✓ | ✓ | ✓ | — | — | — |
| `response.approve` | ✓ | ✓ | ✓ | — | ✓ | — | — |
| `rules.manage` | ✓ | ✓ | ✓ | — | — | — | — |
| `integrations.manage` | ✓ | ✓ | ✓ | — | — | — | — |
| `members.manage` | ✓ | ✓ | — | — | — | — | — |
| `org.manage` | ✓ | ✓ | — | — | — | — | — |
| `apikeys.manage` | ✓ | ✓ | — | — | — | — | — |
| `audit.read` | ✓ | ✓ | ✓ | — | — | — | — |
| `analytics.read` | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |

- `member` sees only investigations they created (and their own scan history). All other
  roles with `read_all` see the organization's investigations.
- **Approval endpoints require an interactive user session**, not an API key, and require
  recent MFA step-up (`auth_time` ≤ 10 min) for actions flagged destructive/org-wide. Access
  tokens carry `amr`/`auth_time`; the server enforces freshness.
- Organization header mismatch or inactive membership → `403 org_access_denied`. Access to
  an object from another organization → `404`.

## 3. Authentication and user endpoints

| Method & path | Auth | Request | Response | Notes |
|---------------|------|---------|----------|-------|
| `POST /auth/register` | Public, rate-limited | `{email, password, full_name, organization_name?}` | `202 {user_id, verification_required: true}` | Password ≥ 12 chars, breached-password check via k-anonymity provider if configured; creates personal organization only after email verification |
| `POST /auth/verify-email` | Public | `{token}` | `200 {user, organization, access_token, token_type, expires_in, refresh_cookie_set}` | Token single-use, hashed at rest, 24 h expiry |
| `POST /auth/resend-verification` | Public, strict limit | `{email}` | `202 {}` | Always generic response to prevent account enumeration |
| `POST /auth/login` | Public, strict limit | `{email, password}` | `200 {access_token, token_type, expires_in, user, organizations:[{id,name,slug,role}]}` + refresh cookie | Generic `401 invalid_credentials`; failed attempts throttled; unverified email → `403 email_not_verified` |
| `POST /auth/refresh` | Refresh cookie + allowed Origin + `X-Requested-With` | — | `200 {access_token, expires_in}` + rotated refresh cookie | Rotation on every use; reuse of an old token revokes the whole token family and requires re-login. Refresh **does not** reset `auth_time`; only an explicit step-up does |
| `POST /auth/logout` | Refresh cookie or bearer | — | `204` | Revokes session; clears cookie |
| `POST /auth/forgot-password` | Public, strict limit | `{email}` | `202 {}` | Always generic; reset token 30 min, single-use, hashed |
| `POST /auth/reset-password` | Public | `{token, new_password}` | `204` | Revokes all sessions; sends security notification |
| `POST /auth/mfa/totp/enroll` | User | — | `200 {otp_auth_url, recovery_codes}` | Secret encrypted; enrollment confirmed before activation; required for `owner`, `org_admin`, `approver` in production |
| `POST /auth/mfa/totp/verify` | User | `{code}` | `204` | Activates or completes step-up, updates `auth_time` |
| `POST /auth/mfa/webauthn/*` | User | WebAuthn ceremony payloads | ceremony response | Phishing-resistant option for privileged roles |
| `POST /auth/step-up` | User | `{password, mfa_factor?}` (TOTP/WebAuthn challenge as enrolled) | `200 {access_token, expires_in, auth_time}` | Issues a fresh short-lived access token with current `auth_time` and `amr` for approvals; audited; API keys cannot call it |
| `GET /auth/sessions` | User | — | list of sessions (device, created, last used, current) | Revoke individual/all |
| `DELETE /auth/sessions/{session_id}` | User | — | `204` | Revokes refresh family |
| `GET /users/me` | User | — | `{id, email, full_name, status, mfa_enabled, organizations:[{id,name,slug,role}], preferences}` | Never returns password hash or MFA secret |
| `PATCH /users/me` | User | `{full_name?, preferences?}` | `200 user` | Email change requires verification flow |
| `GET /users/me/notification-preferences` · `PUT` | User | preferences | preferences | Security-critical notifications cannot be disabled |

## 4. Investigation endpoints

| Method & path | Permission | Description |
|---------------|------------|-------------|
| `POST /investigations` | `investigations.create` | Generic async submission for any artifact type (see §5 payload rules); returns `202` |
| `GET /investigations` | read own/all | List with filters: `status`, `artifact_type`, `risk_level`, `created_by`, `from`, `to`, `q`; cursor paginated |
| `GET /investigations/{id}` | read | Full summary, final assessment, counts, pending approvals, report availability, artifact metadata (redacted) |
| `GET /investigations/{id}/status` | read | Lightweight progress snapshot (polling fallback and initial SSE state) |
| `GET /investigations/{id}/evidence` | read | Paginated evidence list with summaries and provenance; no raw secrets; filter by `evidence_type`, `category` |
| `GET /evidence/{evidence_id}` | read | One evidence record with payload, reliability, source, timestamps, linked agent/tool IDs |
| `GET /evidence/{evidence_id}/download` | read | `302` to a ≤ 5 min signed object URL if raw data is retained and permitted; `404 raw_unavailable` after retention expiry |
| `GET /investigations/{id}/report` | read | Structured final report JSON; `409 report_not_ready` if no final report yet |
| `GET /investigations/{id}/report/export?format=pdf\|json` | read | `302` signed download URL for generated export; generation may return `202` with `Location` while building |
| `POST /investigations/{id}/cancel` | creator, or role with `read_all` | Sets cancellation; `202` with investigation if active; `409 invalid_state_transition` if terminal |
| `POST /investigations/{id}/feedback` | `feedback.submit` + read | `{label: confirmed_threat\|benign\|unsure, notes?}` → `201`; feeds labelled analytics, never silently changes risk score |
| `POST /investigations/{id}/rescan` | `investigations.create` + read | Creates a new investigation for the same artifact with `force=true` semantics; `202` |
| `GET /investigations/{id}/events` | read | SSE stream (see §11) |

### 4.1 Investigation resource

```json
{
  "id": "018f4c0e-7a1c-7c3a-9d5e-1b2c3d4e5f60",
  "organization_id": "018f4a10-1111-7aaa-8bbb-000000000001",
  "artifact_type": "url",
  "title": "URL investigation · secure-login-example.xyz",
  "status": "running",
  "priority": "normal",
  "current_phase": "execute",
  "plan_round": 1,
  "reused": false,
  "created_by": {"id": "018f4a20-...", "display_name": "Asha Rao"},
  "created_at": "2026-12-26T10:15:00Z",
  "started_at": "2026-12-26T10:15:01Z",
  "completed_at": null,
  "deadline_at": "2026-12-26T10:20:01Z",
  "risk": null,
  "pending_approvals": 0,
  "report_available": false,
  "event_stream_url": "/api/v1/investigations/018f4c0e-7a1c-7c3a-9d5e-1b2c3d4e5f60/events"
}
```

`status` is one of `queued | running | awaiting_approval | completed | failed | cancelled`. Budget exhaustion and expired approvals still end as `completed` with a provisional assessment / expired action; `failed` means an unrecoverable engine error before a usable decision exists.
`current_phase` is one of `observe | plan | execute | collect | evaluate | decide | respond | verify | finalize`.
`risk` after completion contains `assessment_id`, `score`, `risk_level`, `confidence_band`,
`provisional`, `coverage`, `evidence_reliability`, `ml_probability`, `ml_ood`.

### 4.2 Status resource (progress is derived from real records)

```json
{
  "id": "018f4c0e-7a1c-7c3a-9d5e-1b2c3d4e5f60",
  "status": "running",
  "current_phase": "execute",
  "plan_round": 1,
  "active_agent_keys": ["url_investigation", "threat_intelligence"],
  "task_counts": {"queued": 1, "running": 2, "succeeded": 3, "failed": 0, "skipped": 0},
  "tool_call_counts": {"running": 1, "succeeded": 6, "failed": 0, "denied": 0, "cancelled": 0},
  "evidence_count": 7,
  "budget": {
    "plan_rounds": {"used": 1, "limit": 3},
    "tasks": {"used": 5, "limit": 24},
    "tool_calls": {"used": 7, "limit": 60},
    "wall_clock_seconds_remaining": 241
  },
  "updated_at": "2026-12-26T10:15:14Z"
}
```

No synthetic progress percentage is returned; the UI renders phases and task counts and may
compute a clearly labeled "tasks completed" bar only from these counts.

### 4.3 Cancel semantics

Cancellation is cooperative and idempotent at the state level: `queued` jobs are marked
`cancelled` without execution; running jobs observe the flag at the next checkpoint and
cancel in-flight sandbox jobs; `awaiting_approval` cancels pending approval requests.
Evidence already collected is retained per retention policy. Terminal state returns `409`.

## 5. Detection scan endpoints

All scan endpoints create an investigation and return `202 Accepted`; they differ only in
validation and parsing. Multipart scan endpoints stream uploads to object storage with the
size limits below and never load the entire file in API memory.

| Endpoint | Content types | Fields | Limits | Notes |
|----------|---------------|--------|--------|-------|
| `POST /scan/url` | `application/json` | `{url, context?, force?}` | URL ≤ 8192 chars; only `http`, `https`, `hxxp`-style defanged input (normalized safely), and scheme-less domains with explicit confirmation | Rejects credentials in URL? Stores redacted; fetch tool strips userinfo and will not send it |
| `POST /scan/email` | `multipart/form-data` **or** `application/json` | Multipart: `file` (`.eml`, ≤ 10 MB), `context?`; JSON: `{raw_email ≤ 1 MB, context?}` | Deep MIME limits: 50 parts, depth 10, header 64 KB | No remote content loading. Pasted email without full headers yields missing SPF/DKIM/DMARC evidence, marked explicitly |
| `POST /scan/message` | `application/json` | `{text, channel: sms\|whatsapp\|rcs\|other, sender_hint?, context?, force?}` | `text` ≤ 5000 chars | English/Hindi/Marathi and code-mixed supported; other languages flagged low confidence |
| `POST /scan/qr` | `multipart/form-data` | `image` (PNG/JPEG/WebP, ≤ 5 MB), `context?`, `force?` | Decoded pixel cap 25 MP; max 5 QR codes per image | Rejects SVG; decode occurs in sandbox |
| `POST /scan/file` | `multipart/form-data` | `file` (≤ 25 MB default, org-configurable), `context?`, `force?` | Streaming upload; archive/depth caps enforced in sandbox | Never executes file in API/worker. Encrypted/unsupported files yield explicit coverage gap |
| `POST /investigations` | JSON | `{artifact_type, artifact:{...}, context?, force?}` | Same per-type validation | Generic equivalent; `artifact` schema is a discriminated union matching the scan fields. Upload endpoints remain the way to send binary/multipart artifacts |

Example:

```http
POST /api/v1/scan/url
Authorization: Bearer <access token>
X-Organization-Id: 018f4a10-1111-7aaa-8bbb-000000000001
Idempotency-Key: 7c9e6679-7425-40de-944b-e07fc1f90ae7
Content-Type: application/json

{"url": "http://secure-login-example.xyz/verify?id=8821", "context": "Received by email today"}
```

```http
HTTP/1.1 202 Accepted
Location: /api/v1/investigations/018f4c0e-7a1c-7c3a-9d5e-1b2c3d4e5f60
Idempotent-Replayed: false

{ ...investigation resource... }
```

If an active/recent duplicate exists, response is `200 OK` with the existing investigation
and `"reused": true` (unless `force`/rescan). Validation failures return `422`; oversize
uploads `413`; unsupported upload type `415`.

## 6. Threat intelligence endpoints

| Method & path | Permission | Description |
|---------------|------------|-------------|
| `GET /intelligence/indicators` | `intelligence.read` | Paginated org indicators; filters `indicator_type`, `q`, `verdict`, `campaign_id`, `from`, `to`; includes latest aggregated verdict summary and source count |
| `GET /intelligence/indicators/{id}` | `intelligence.read` | Indicator detail, related investigations/campaigns, provider verdicts with provenance, evidence links |
| `GET /intelligence/campaigns` | `intelligence.read` | Paginated campaigns with status, confidence, indicator count, first/last seen; filters `status`, `from`, `to` |
| `GET /intelligence/campaigns/{id}` | `intelligence.read` | Campaign detail, members, linked investigations/incidents, relationship summary |
| `PATCH /intelligence/campaigns/{id}` | `response.request` | `{name?, status?}` — rename/close only; membership changes are audited and evidence-backed |
| `GET /intelligence/graph/{id}` | `intelligence.read` | Bounded threat graph rooted at an investigation ID or campaign ID (resolved within org). Params: `depth` 1–3 (default 2), `limit` ≤ 150 nodes, `include_incidents` bool |
| `GET /intelligence/graph/{id}/expand?node_id=...` | `intelligence.read` | Expand one node with same caps; returns nodes/edges to merge |

Graph response:

```json
{
  "root_id": "018f4c0e-...",
  "root_type": "investigation",
  "nodes": [
    {"id": "investigation:018f4c0e-...", "type": "investigation", "label": "URL investigation", "risk_level": "high", "meta": {}},
    {"id": "indicator:018f4c0f-...", "type": "domain", "label": "secure-login-example.xyz", "risk_level": "suspicious", "meta": {}}
  ],
  "edges": [
    {"id": "edge:...", "source": "investigation:018f4c0e-...", "target": "indicator:018f4c0f-...", "type": "contains", "confidence": 0.92, "evidence_ids": ["..."]}
  ],
  "truncated": false,
  "generated_at": "2026-12-26T10:20:00Z"
}
```

Campaigns are tenant-scoped only. Provider verdicts always include `provider_key`, `status`, `verdict`,
`reliability`, `source_reported_at`, `fetched_at`, `cached`; unconfigured providers appear in
`provider_statuses` as `not_configured` rather than being omitted silently.

## 7. Agent endpoints

| Method & path | Permission | Description |
|---------------|------------|-------------|
| `GET /agents` | any authenticated member | List active agent definitions with version, role summary, allowed tool keys, recent org run counts and last run status |
| `GET /agents/{agent_key}/runs` | read-all roles (+ creator for own investigation) | Paginated runs for an agent in the active org; filters `status`, `investigation_id`, `from`, `to` |
| `GET /agents/runs/{run_id}/trace` | same visibility as the linked investigation | Full trace: run metadata, tasks, ordered tool executions (redacted args/results, timings, errors, cache hits), evidence references, LLM usage metadata, and related events |

`{agent_key}` is the stable key from the agent matrix (e.g. `url_investigation`). A run trace is
read-only and never exposes provider API keys, raw hidden prompts, or another tenant's data.
Users without `read_all` may view traces only for investigations they created.

## 8. Response and approval endpoints

| Method & path | Permission | Description |
|---------------|------------|-------------|
| `GET /response/actions` | `response.read` | Paginated actions; filters `status`, `action_type`, `investigation_id`, `incident_id`, `approval_status`; requested by user/agent |
| `GET /response/actions/{id}` | `response.read` | Action detail with canonical target, policy, status history, approval state, execution attempts, verification evidence, linked investigation/incident |
| `POST /response/actions` | `response.request` | Manually request an action `{investigation_id, action_type, target_ref?, reason, parameters?}`; validated against catalogue; approval policy applied identically |
| `POST /response/actions/{id}/approve` | `response.approve` (browser session only, step-up MFA when required) | `{expected_version, reason?}` → `200` updated action. Backend checks separation of duties, permission, MFA freshness, expiry, canonical target unchanged |
| `POST /response/actions/{id}/reject` | `response.approve` (browser session only) | `{expected_version, reason}` (reason required) → `200` updated action; pending approval closes |
| `POST /response/actions/{id}/cancel` | requester or `response.approve` | Cancels pending/not-yet-executed action; executed actions cannot be un-executed, a new compensating action must be requested |

Action status values: `proposed | awaiting_approval | approved | executing | executed |
verification_pending | verified | verification_failed | rejected | expired | cancelled | failed`.
Verification is never assumed: only `verified` may be displayed as completed successfully.

Approve example:

```http
POST /api/v1/response/actions/018f4d20-.../approve
Authorization: Bearer <fresh step-up access token>
X-Organization-Id: 018f4a10-...
Content-Type: application/json

{"expected_version": 2, "reason": "Confirmed phishing campaign targeting finance team"}
```

```json
{
  "id": "018f4d20-...",
  "action_type": "domain_block",
  "target": {"type": "domain", "value": "secure-login-example.xyz"},
  "policy_mode": "approval",
  "status": "approved",
  "version": 3,
  "approval": {"id": "018f4d21-...", "status": "approved", "decided_by": "...", "decided_at": "2026-12-26T10:34:00Z"},
  "execution": {"attempts": 0, "verification_status": null},
  "message": "Action approved. Execution will be scheduled; approval alone does not mean the action was executed."
}
```

Common errors: `403 approval_forbidden` (wrong role, API key, self-approval, insufficient step-up,
action is org-wide and needs second approver), `409 approval_expired`, `409 version_conflict`,
`409 invalid_state_transition`.

### 8.1 Incident endpoints (Phase 5)

| Method & path | Permission | Description |
|---------------|------------|-------------|
| `GET /incidents` | `response.read` | Paginated incidents; filters `status`, `severity`, `assignee_id`, `investigation_id`, `campaign_id` |
| `POST /incidents` | `response.request` | `{title, severity, investigation_id?, campaign_id?, assignee_id?}` → `201`; also created automatically by the AUTO `incident_create` action with idempotency |
| `GET /incidents/{id}` | `response.read` | Incident detail, linked investigation/campaign/indicators and response actions with verification state |
| `PATCH /incidents/{id}` | `response.request` | `{title?, severity?, status?, assignee_id?}` with `expected_version`; allowed transitions validated (`open → investigating → contained → resolved → closed`, reopen rules documented in service); every change audited |
| `GET /incidents/{id}/timeline` | `response.read` | Ordered case timeline (events, approvals, actions, verification) |

Incident severity is an operational triage label owned by the organization; it never
overwrites the deterministic risk assessment of a linked investigation.

## 9. History, dashboard and notifications

| Method & path | Permission | Description |
|---------------|------------|-------------|
| `GET /dashboard/overview?period=7d\|30d\|90d` | any org member (own scope for member) | Real aggregates: investigation counts by status/risk, open approvals, open incidents, active investigations, labelled detection performance (if labels exist), recent investigations, scan volume series by day |
| `GET /scan-history` | read scope | Searchable history projection; filters `artifact_type`, `status`, `risk_level`, `from`, `to`, `q`; member sees own only |
| `GET /organizations/{org_id}/detection-logs` | `analytics.read` | Org-wide detection log derived from persisted execution records: timestamp, investigation, artifact type, source (rule/model/provider/tool), outcome code, risk level, latency, status. Filters `investigation_id`, `source_type`, `status`, `from`, `to`; cursor paginated; sanitized payloads only (no raw content or secrets) |
| `GET /notifications` | User | Paginated own notifications, `unread_only` filter |
| `GET /notifications/unread-count` | User | `{unread_count}` |
| `POST /notifications/{id}/read` | Owner | `204`; idempotent |
| `POST /notifications/read-all` | User | `204`; `{updated_count}` |
| `GET /organizations/{org_id}/analytics/overview` | `analytics.read` | Period KPIs + series from persisted data |
| `GET /organizations/{org_id}/analytics/detections` | `analytics.read` | Labelled performance metrics (precision, recall, F1, false-positive rate) with label coverage; `insufficient_data` state when sample is too small |
| `GET /organizations/{org_id}/analytics/investigations` | `analytics.read` | Completion rate, latency percentiles, budget exhaustion, plan rounds, cost per investigation |
| `GET /organizations/{org_id}/analytics/agents` | `analytics.read` | Agent runs, completion, tool success rate, evidence coverage, failure categories, latency/cost from execution records |
| `GET /organizations/{org_id}/usage` | `analytics.read` | Monthly org usage/quota counters (investigations, LLM tokens, provider calls, storage) with limits and reset dates |

Every analytics response includes `generated_at`, `period`, `sample_sizes` and, where relevant,
`insufficient_data: true` with explanatory `notes`.

## 10. Organization, admin and settings endpoints

| Method & path | Permission | Description |
|---------------|------------|-------------|
| `GET /organizations` | User | Organizations the user actively belongs to |
| `POST /organizations` | User | Create an additional organization (becomes `owner`); name validated |
| `GET /organizations/{org_id}` · `PATCH` | member / `org.manage` | Read settings; update name, timezone, retention within allowed bounds, notification defaults |
| `DELETE /organizations/{org_id}` | owner + step-up + typed confirmation | Schedules deletion (30-day grace, cancelable); never immediate cascading delete |
| `POST /organizations/{org_id}/deletion/cancel` | owner | Cancels pending deletion during grace period |
| `GET /organizations/{org_id}/members` | member (limited fields) / `members.manage` (full) | List members and roles |
| `POST /organizations/{org_id}/invitations` | `members.manage` | `{email, role}`; single-use token emailed; `201`; only an `owner` may grant the `owner` role |
| `GET /organizations/{org_id}/invitations` · `DELETE .../{id}` | `members.manage` | List pending; revoke |
| `POST /invitations/accept` | User | `{token}` → membership created, audited |
| `PATCH /organizations/{org_id}/members/{user_id}` | `members.manage` | Change role; cannot demote/remove last active owner; cannot change own role to gain approval on own request |
| `DELETE /organizations/{org_id}/members/{user_id}` | `members.manage` | Remove member, revoke sessions for that org; last-owner protected |
| `GET /organizations/{org_id}/detection-rules` | `analytics.read` or `rules.manage` | System + org rules (filters `artifact_type`, `rule_type`, `enabled`) |
| `POST /organizations/{org_id}/detection-rules` | `rules.manage` | Create org rule; validated; new version; `201` |
| `PATCH /organizations/{org_id}/detection-rules/{id}` | `rules.manage` | Enable/disable or create a new version of an **organization** rule. System rules are immutable and cannot be edited or disabled by tenants; organizations add tuning/allowlist rules instead |
| `POST /organizations/{org_id}/detection-rules/test` | `rules.manage` | Run candidate rule against sample text (bounded), returns matches/timing, no persistence |
| `DELETE /organizations/{org_id}/detection-rules/{id}` | `rules.manage` | Soft-disable org rule; versions retained for audit |
| `GET /organizations/{org_id}/integrations` | `integrations.manage` | Provider catalogue with org status (`not_configured|configured|error|disabled`), last check, missing credential fields; **never secret values** |
| `PUT /organizations/{org_id}/integrations/{provider_key}` | `integrations.manage` | Save non-secret config and write-only secret fields (encrypted via secrets manager); returns status only |
| `POST /organizations/{org_id}/integrations/{provider_key}/test` | `integrations.manage` | Server-side connectivity/auth check through adapter; returns `{ok, status, latency_ms, message}`; does not perform a billable lookup beyond provider-specific harmless endpoint or a single low-cost probe explicitly documented |
| `DELETE /organizations/{org_id}/integrations/{provider_key}` | `integrations.manage` | Disable and remove stored secret reference; disconnect audit event |
| `GET /organizations/{org_id}/audit-logs` | `audit.read` | Cursor-paginated; filters `action`, `actor_id`, `resource_type`, `resource_id`, `from`, `to`; exported values redacted |
| `GET /organizations/{org_id}/audit-logs/export` | `audit.read` | Async CSV/JSONL export with signed download; injection-safe CSV |
| `GET /organizations/{org_id}/api-keys` | `apikeys.manage` | List keys (prefix, scopes, last used, expiry, revoked); no hashes |
| `POST /organizations/{org_id}/api-keys` | `apikeys.manage` + step-up | `{name, scopes, expires_at?}` → secret shown **once** in `201`; stored hashed |
| `DELETE /organizations/{org_id}/api-keys/{id}` | `apikeys.manage` | Revoke immediately; `204` |
| `GET /organizations/{org_id}/system-health` | `org.manage` or `audit.read` | Dependency status as visible to org: DB/queue heartbeat, configured providers status, last maintenance run. Infrastructure details sanitized |

## 11. Server-Sent Events (SSE)

```http
GET /api/v1/investigations/{id}/events HTTP/1.1
Authorization: Bearer <access token>
X-Organization-Id: <uuid>
Accept: text/event-stream
Last-Event-ID: 42
```

Response headers: `Content-Type: text/event-stream`, `Cache-Control: no-cache, no-transform`,
`Connection: keep-alive`, `X-Accel-Buffering: no`.

```text
id: 43
event: agent.task.updated
data: {"investigation_id":"018f4c0e-...","seq":43,"phase":"execute","agent_key":"url_investigation","task_id":"...","status":"succeeded","summary_code":"redirect_chain_captured","at":"2026-12-26T10:15:09Z"}

: heartbeat
```

- On connect the server sends `event: snapshot` with the status resource (no `id`, or current
  last seq), then replays events with `seq > Last-Event-ID` before streaming live events.
- Delivery is at-least-once; clients deduplicate by `id`/`seq`. Order is per investigation.
- Event types: `snapshot`, `investigation.status`, `phase.changed`, `agent.started`,
  `agent.task.updated`, `agent.completed`, `tool.started`, `tool.completed`,
  `evidence.added`, `risk.assessed`, `decision.made`, `approval.requested`,
  `approval.decided`, `action.updated`, `error`, `heartbeat`, `done`.
- Payloads are small and sanitized (IDs, enum statuses, short server-generated labels). Detailed
  content is fetched via REST. Errors in the stream (`event: error`) carry `{code, message, retryable}`
  and then close.
- Browser usage: since native `EventSource` cannot set `Authorization`, the frontend uses a
  `fetch`-based SSE reader with the bearer header. Tokens are never placed in query strings.
- Limits: max 5 concurrent streams per user, 15-minute connection lifetime (client reconnects
  with `Last-Event-ID`), 15-second heartbeat, disconnected clients do not stop the investigation.

## 12. Endpoint traceability

| Requirement | Endpoints |
|-------------|-----------|
| FR-B01 | `/auth/*`, `/users/me` |
| FR-B02–B05, FR-E10, FR-E21 | `/scan/*`, `/investigations*`, `/investigations/{id}/events` |
| FR-B06, FR-E26 | `/investigations/{id}/report`, `/report/export` |
| FR-B07 | `/scan-history` |
| FR-B08, FR-B13 | `/dashboard/overview`, `/organizations/{org_id}/analytics/*` |
| FR-B11 | `/organizations/{org_id}/detection-logs`, `/investigations/{id}/events`, `/agents/runs/{run_id}/trace`, `/organizations/{org_id}/audit-logs` |
| FR-B09–B12, FR-E19 | `/organizations/{org_id}/*` |
| FR-B14 | Awareness content is versioned static content in the frontend; no dynamic API required |
| FR-E11 | `/investigations/{id}/evidence`, `/evidence/{id}`, `/evidence/{id}/download` |
| FR-E12, FR-E13 | `/intelligence/graph/{id}`, `/intelligence/campaigns*`, `/intelligence/indicators*` |
| FR-E14 | `/incidents*`, `/response/actions` |
| FR-E15, FR-E16 | `/response/actions*` |
| FR-E17 | `/notifications*` |
| FR-E18 | `/organizations*`, `/invitations/accept` |
| FR-E22 | `/investigations/{id}/status`, `/events`, `/agents/*` |
| FR-E23 | `/organizations/{org_id}/api-keys*` |
| FR-E24 | `/organizations/{org_id}/audit-logs*` |
| FR-E25 | `/organizations/{org_id}/detection-rules*` |

## 13. Contract governance

- FastAPI routers produce OpenAPI 3.1; CI compares the generated schema against committed
  examples and fails on breaking changes within v1 (lint via `openapi-diff` or equivalent).
- Every endpoint has: auth requirement, permission, request/response Pydantic schema, error
  codes, rate-limit class, idempotency/concurrency behavior, audit requirement and tests.
- Handler code does not contain business logic; routers validate/authorize and call services.
  Services set tenant context and return domain objects; response models exclude secrets.
- The OpenAPI document, generated TypeScript client types and this specification are updated
  in the same change. This document is the design source; the generated OpenAPI will be the
  runtime contract.
