# 02 — Architecture Document

Status: **Draft for architectural review** · Version 0.1 · 2026-12-26

## 1. Goals, non-goals and design principles

**Goal.** A multi-tenant cybersecurity SaaS platform that accepts suspicious URLs, emails,
messages, QR images and files, runs bounded autonomous investigations with real tools,
produces evidence-backed and reproducible risk conclusions, and executes authorized
defensive actions with human approval where required.

**Non-goals for v1.** Endpoint detection/response (EDR) agent, full email gateway, SIEM
replacement, arbitrary internet scanning, offensive tooling, automatic public threat
reporting, or autonomous destructive actions. The browser extension is a thin client,
not a security boundary.

**Principles**

1. **Evidence before conclusion.** Every material finding references immutable evidence
   with source, timestamp and reliability. "Unknown" is a first-class answer.
2. **Deterministic where it matters.** Risk scores, thresholds, permissions, approval
   gates and action execution are backend code and versioned configuration, never LLM output.
3. **Least privilege everywhere.** Agents receive named tools scoped to their role; the
   Tool Gateway enforces access in backend code, independent of prompts.
4. **Untrusted by default.** Emails, messages, files, QR images, web pages and provider
   responses are data. They never become instructions or code.
5. **Bounded autonomy.** Every investigation has finite plan rounds, task, tool, time,
   token and cost budgets. No graph cycle exists without a decrementing budget and a gate.
6. **One source of truth per concern.** LangGraph owns investigation state; PostgreSQL
   owns durable records; S3 owns raw artifacts; deterministic engines own scores; policy
   code owns permissions.
7. **Honest surfaces.** Unconfigured or failing providers appear as unavailable, never
   clean or simulated. Analytics are computed from stored data.

## 2. System context

```mermaid
flowchart LR
    subgraph Users
        U1[Individual / analyst]
        U2[Org admin / approver]
        U3[Browser extension]
    end

    subgraph PhishGuard["PhishGuard AI platform"]
        WEB[Next.js frontend<br/>Vercel]
        API[FastAPI /api/v1<br/>authn, authz, REST, SSE]
        ORCH[Investigation workers<br/>LangGraph + Celery]
        SBX[Sandbox services<br/>fetch / file / render]
        DATA[(PostgreSQL<br/>RLS, checkpoints, records)]
        REDIS[(Redis<br/>queue, pub/sub, limits, cache)]
        S3[(S3-compatible<br/>object storage)]
    end

    subgraph External
        TI[Threat-intel providers]
        LLM[Configured LLM provider]
        DIR[DNS / RDAP]
        TARGET[Untrusted websites]
        CONN[Customer security connectors]
        MAIL[Email delivery]
    end

    U1 --> WEB
    U2 --> WEB
    U3 --> API
    WEB -->|HTTPS REST + SSE| API
    API --> DATA
    API --> REDIS
    API --> S3
    API -->|enqueue / cancel / resume| REDIS
    ORCH --> REDIS
    ORCH --> DATA
    ORCH --> S3
    ORCH -->|sandbox jobs| SBX
    SBX -. only via egress proxy .-> TARGET
    ORCH -->|through provider adapters| TI
    ORCH --> DIR
    ORCH -->|structured, redacted tasks| LLM
    ORCH -->|approved execution only| CONN
    API --> MAIL
```

## 3. Container architecture

| Container | Responsibility | State it owns | Scaling model |
|-----------|----------------|---------------|---------------|
| `frontend` (Next.js on Vercel) | Rendering, accessible UI, client-side charts/graphs, authenticated API calls, SSE consumption | None authoritative; URL/theme/preferences only | CDN + serverless |
| `api` (FastAPI) | AuthN/Z, tenant context, request validation, REST/SSE, upload streaming, enqueue/cancel/resume commands, read models | No workflow state | Stateless, horizontal |
| `worker-orchestrator` (Celery + LangGraph) | Runs investigation graph, agent subgraphs, Tool Gateway calls, risk/decision nodes, report creation | LangGraph checkpoints in PostgreSQL; `agent_*`, `tool_executions`, `evidence` | Horizontal by queue; one active lease per investigation |
| `worker-maintenance` (Celery) | Retention/deletion, aggregate refresh, exports, notification fan-out, stale-job recovery | Jobs are idempotent | Low concurrency |
| `sandbox-fetch` | Fetches URLs/redirects with pinned public IPs via egress proxy; returns sanitized artifacts | Ephemeral jobs only | Isolated pool |
| `sandbox-file` | Static/deep file inspection; no host mounts, no credentials, network disabled | Ephemeral jobs only | Isolated pool |
| `postgres` | Primary relational store, RLS, workflow checkpoints, durable event log | All durable records | Managed HA |
| `redis` | Celery broker, SSE fan-out, rate limits, provider token buckets, short-lived cache, cancellation flags | Ephemeral / reconstructible | Managed with persistence |
| `object-store` | Raw uploads, large tool outputs, generated reports/exports; encrypted, private | Versioned objects | Managed S3-compatible |
| `llm-provider` | Optional structured planning/narrative tasks | None in our boundary | External |
| `threat-intel providers` | Reputation and registration data | None in our boundary | External |

**Modular monolith first.** API and worker roles share one Python codebase (`backend/`) and
one release artifact/image, deployed with different commands. This keeps transactions,
schemas and policy in one repository while allowing independent scaling. Splitting into
microservices is deferred until a measured bottleneck or isolation requirement demands it;
the sandbox services are separate from day one because they run untrusted data.

## 4. Technology choices and deployment

| Concern | Choice | Notes |
|---------|--------|-------|
| Frontend | Next.js App Router, React, TypeScript, Tailwind, React Flow, Recharts | Server Components for shell/content; client components for interactive workspaces; API calls go to FastAPI, not Next.js business logic |
| API | Python 3.12+, FastAPI, Pydantic v2, SQLAlchemy 2 async, Alembic | OpenAPI 3.1 generated from Pydantic models |
| Workflow | LangGraph + `AsyncPostgresSaver` checkpointer | State schema versioned; graph and prompts versioned in code/config |
| Queue | Celery + Redis broker | Redis is not the source of truth for jobs; DB status + checkpoint enable recovery |
| Data | PostgreSQL 16+ with `pgcrypto`, `citext`; Redis 7+; S3-compatible storage | RLS on every tenant table; objects encrypted at rest |
| ML | scikit-learn, XGBoost, Hugging Face Transformers, PyTorch (future), SHAP | Training offline; artifacts in model registry/object storage with SHA-256 |
| Auth | Argon2id password hashing; short-lived JWT access token in memory; rotating opaque refresh token in HttpOnly cookie; TOTP/WebAuthn for privileged roles | Same-site `app.`/`api.` subdomains simplify cookie policy |
| Observability | OpenTelemetry traces/metrics/logs; Prometheus/Grafana/Loki-compatible backend | Trace IDs propagated API → Celery → graph → tools |
| Deployment | Vercel (frontend); containers on a cloud container runtime (ECS/Fargate, Cloud Run, AKS or equivalent) | Provider-neutral infrastructure; no hardcoded secrets |

**Deployment topology (reference).** Public API behind a WAF/load balancer; API, workers
and data services in a private network; sandbox workloads on a dedicated node pool with
egress restricted to an allowlisting proxy and no route to private ranges or the cloud
metadata service. LLM and threat-intelligence calls leave only from worker/sandbox egress
with redacted payloads.

## 5. Autonomous investigation engine

### 5.1 State model

`InvestigationState` is a versioned TypedDict/Pydantic model checkpointed by LangGraph.
Raw artifact bytes and untrusted full text are **not** stored in checkpoints; state holds
references, normalized values and validated structured results only.

```text
InvestigationState
  schema_version: str
  investigation_id, org_id, artifact_type
  phase: observe | plan | execute | collect | evaluate | decide | respond | verify | finalize
  artifact_ref: {kind, object_key?, normalized_summary, sha256, size}
  observations: list[ObservationRef]           # deterministic pre-triage references
  plan_round: int
  plan: list[TaskSpec]                         # agent_key, task_type, inputs_ref, reason, depends_on
  tasks: dict[task_id, TaskSummary]            # status, attempt, result_ref, error_code
  evidence_ids: list[uuid]
  indicator_ids: list[uuid]
  missing_evidence: list[MissingEvidence]      # category, reason, requested_by
  conflicts: list[Conflict]                    # evidence_ids, description, severity
  risk_assessment_id: uuid | null
  ml_results: list[MlResultRef]                # probability, confidence, ood, model_version
  decision: DecisionRecord | null              # conclusion, limitations, evidence citations
  response_action_ids: list[uuid]
  pending_approval_ids: list[uuid]
  errors: list[BoundedError]                   # code, agent, tool, attempt, retryable, message
  final_report_ref: str | null
  cancel_requested: bool
  budget: {plan_rounds_used, tasks_used, tool_calls_used, llm_tokens_used, cost_usd_used,
           wall_clock_deadline, per_tool_limits}
  updated_at
```

`TaskSpec.inputs_ref` contains only identifiers and normalized fields, not arbitrary
instructions. Agent outputs must validate against the agent's Pydantic output schema;
invalid output is a typed task failure, not text passed downstream.

### 5.2 Graph

```mermaid
flowchart TD
    A[INTAKE<br/>normalize, hash, persist artifact, dedup] --> B[OBSERVE<br/>deterministic triage, extract candidates, gaps]
    B --> C[PLAN<br/>orchestrator: plan proposal + validator]
    C --> D[DISPATCH<br/>bounded parallel agent subgraphs]
    D --> E[COLLECT<br/>evidence, indicators, task results]
    E --> F[EVALUATE<br/>risk engine, conflicts, coverage]
    F -->|follow-up justified and budget remains| C
    F -->|sufficient or budget exhausted| G[DECIDE<br/>validate, conclude, recommend]
    G --> H[RESPOND<br/>auto actions + approval requests]
    H -->|approval required| I[[INTERRUPT<br/>checkpoint and wait]]
    I -->|approved / rejected / expired| J
    H --> J[VERIFY<br/>independent read-back]
    J -->|verification failed and retryable| H
    J --> K[FINALIZE<br/>report, notifications, status]
```

The exact node names in code will be `intake`, `observe`, `plan`, `dispatch`, `collect`,
`evaluate`, `decide`, `respond`, `verify`, `finalize`, matching the brief's loop. Each
agent is a compiled LangGraph subgraph with its own state slice, tools and output schema.

### 5.3 Phase behavior

| Phase | Owner | What happens | Persisted artifacts |
|-------|-------|--------------|---------------------|
| **Observe** | Graph + deterministic pre-triage | Validate input, compute SHA-256, store raw in object storage, create submission evidence, extract cheap deterministic signals (e.g. URL parse, message language, attachment MIME) and identify missing information | `investigations`, `security_events`, submission `evidence`, `investigation_events` |
| **Plan** | Agent 00 + Plan Validator | Choose tasks from the task catalogue based on artifact type, observations and gaps. LLM proposal is optional; deterministic playbook is the fallback. Validator rejects unknown tasks, dependency cycles, over-budget plans and tasks without required inputs | `agent_runs` (orchestrator), `agent_tasks`, plan reason in run state |
| **Select tools / execute** | Assigned agent + Tool Gateway | Each agent selects from its allowed tools (LLM-assisted or deterministic), calls them via the gateway, and returns a schema-validated result. Independent tasks run concurrently within a configured concurrency cap | `agent_runs`, `tool_executions`, `evidence`, `threat_intelligence`, `indicators` |
| **Collect** | Graph | Merge task results, validate references, deduplicate evidence by `(source, source_id, content_sha256)`, normalize indicators | `evidence`, `indicators` |
| **Evaluate** | Deterministic evaluator + Orchestrator | Risk engine scores present evidence per artifact profile; conflicts and coverage computed; Orchestrator may justify one or more follow-up tasks targeting missing/low-reliability categories. Every follow-up carries a machine-checkable `reason_code` | `risk_assessments` (draft versions), `investigation_events` |
| **Decide** | Agent 08 | Validate evidence sufficiency, read final risk assessment, resolve or disclose conflicts, state conclusion and limitations with evidence citations. LLM may draft narrative only; conclusion enum, risk read and citations are validated deterministically | `risk_assessments` (final), decision record in `agent_runs`, `investigation_events` |
| **Respond** | Agent 08 + Action Service | Recommend/queue actions from the response catalogue. Automatic actions use idempotent executors. Approval-required actions create `response_actions` + `approval_requests` and interrupt the graph | `response_actions`, `approval_requests`, `notifications`, `audit_logs` |
| **Verify** | Action Service | After execution, read back state through the connector and compare with desired state. Persist verification result; on failure schedule bounded retry or mark failed and notify | `response_actions.verification_*`, `audit_logs`, events |
| **Finalize** | Graph | Generate report snapshot, close open records, emit terminal event, update `scan_history`, send notifications | report object, `investigations`, `scan_history`, events |

### 5.4 Planning, tool selection and the role of the LLM

There are two bounded decision points where an LLM may be used, each wrapped by a
deterministic validator:

1. **Task planning (`orchestrator.plan`).** Input: sanitized observations, artifact type,
   missing-evidence categories, budget. Output JSON: list of proposed tasks from the task
   catalogue with `task_type`, `reason_code`, `targets`, `depends_on`. Validator checks:
   allowed task types, required inputs present, no cycles, limits, dedup against tasks
   already completed. If the proposal adds nothing valid, deterministic defaults run.
2. **Tool selection (per agent `select_tools`).** Input: task type, available typed
   context, list of tools allowed for that agent. Output JSON: ordered tool calls with
   arguments from the tool's argument schema. The Tool Gateway independently re-validates
   permission, schema, budgets and egress policy.

If the LLM is disabled, over budget, slow or returns invalid JSON, each agent uses its
deterministic tool policy and the investigation continues. LLM calls always set
temperature ≤ 0.2, max output tokens, timeout and JSON-schema/structured-output mode;
prompt templates are versioned. No LLM output is executed as code, SQL, a shell command
or an arbitrary URL fetch.

### 5.5 Bounded loop and budgets

No unbounded agent cycle exists: `evaluate → plan` is the only backward edge and it is
guarded by the budget service.

| Limit | Default (configurable) | Enforcement |
|-------|------------------------|-------------|
| Plan rounds per investigation | 3 (initial + up to 2 follow-ups) | State counter checked before `plan`; hard-fail to `decide` when reached |
| Agent tasks | 24 | Validator rejects plans exceeding remaining allowance; per-task caps |
| Tool calls | 60 | Tool Gateway denies after budget exhausted |
| Concurrent agent tasks | 6 per investigation | Worker semaphore |
| Wall-clock deadline | 5 minutes (quick scan) / 15 minutes (deep) | Deadline checked before nodes/tools; external calls have shorter timeouts; cancellation flag polled |
| Per-tool timeout | 3–30 s depending on tool | `asyncio.timeout`; adapters pass timeout to HTTP clients |
| Retries per tool/task | 2 retries on timeout/429/5xx with exponential backoff + jitter | Attempt counter in `tool_executions` / `agent_tasks`; no retry after deadline |
| LLM tokens | 24k input + 4k output per investigation | Central token/cost meter; planner falls back to deterministic policy at 80% |
| LLM cost | Configurable USD cap per investigation and org monthly cap | Cost table by provider/model, versioned |
| Sandbox jobs | 3 per investigation | Budget service |

**Termination guarantee.** Each pass consumes at least one plan round. `plan_round` is
incremented on entry to `plan`; the conditional edge to `plan` requires
`plan_round < max_plan_rounds` and remaining budget. Tool loops inside an agent are bounded
by a per-task tool-call list length (max 6). Recursion limit is also set on the compiled
graph as a defense in depth. Budget exhaustion is a normal terminal path: the
investigation concludes with a `provisional`/`inconclusive` assessment listing what was
not checked, never a silently lowered score.

### 5.6 Lifecycle, retries, cancellation, idempotency and dedup

**Investigation status:** `queued → running → awaiting_approval → running → completed`,
with terminal `failed` and `cancelled`. `awaiting_approval` means the graph is interrupted
and no worker is actively holding the job. Budget exhaustion or an expired approval does
not create a separate investigation status: the graph resumes and finalizes as `completed`
with a provisional assessment / an `expired` action. `failed` is reserved for unrecoverable
engine errors before a usable decision/report exists.

**Execution and recovery.** API creates records then enqueues a Celery task
`run_investigation(investigation_id, resume_command_id?)`. Workers acquire a short
PostgreSQL lease (`SELECT … FOR UPDATE SKIP LOCKED` / advisory lock keyed by investigation)
so duplicate deliveries cannot execute the graph twice. LangGraph checkpoints after every
superstep in PostgreSQL. On worker crash, the lease expires and a sweeper re-enqueues the
job from the latest checkpoint. External calls use idempotency keys
`(investigation_id, task_id, tool_key, arg_hash)` where the provider supports them; local
duplicate calls are suppressed. An approval resume is a *new command* carrying a signed
reference to the approval decision; the worker reloads the decision from the database and
never trusts the job payload as authorization.

**Cancellation.** `POST /investigations/{id}/cancel` sets `cancel_requested_at`, writes a
Redis cancellation flag and publishes an event. The worker checks the flag at node
boundaries, before each tool, and cancels in-flight `asyncio` tasks; sandbox jobs receive
a kill request. Late external results are discarded and their executions marked
`cancelled_late`. Cancellation while `awaiting_approval` closes pending approvals as
`cancelled`. Terminal states are immutable.

**Duplicate prevention.** An `Idempotency-Key` header deduplicates submissions for 24 h.
Independently, a fingerprint of `(org_id, artifact_type, normalized_input_hash)` is matched
against active investigations and completed investigations within a configurable window
(default 24 h); a reuse returns the existing investigation with `reused: true`, except
that a user-requested rescan with `force=true` creates a new investigation. Automatic
actions never duplicate across retries due to action idempotency keys.

**Provider failures.** A tool failure returns a typed `ToolResult{status: error|timeout|
unavailable|not_configured|rate_limited}`. The agent records an error evidence item
(`type=coverage_gap`) and continues. Retries only where safe. Circuit breakers prevent
repeated calls to a failing provider. A missing provider reduces coverage and cannot
produce a clean verdict.

### 5.7 Checkpointing and human approval

**Checkpointer isolation.** LangGraph's `AsyncPostgresSaver` tables are framework-managed
internal tables keyed by `thread_id` (derived from `investigation_id`) and are not
tenant-RLS tables. They are therefore isolated by database grants: only the
`phishguard_worker` DB role (not `phishguard_api`, browser, LLM or sandbox identities) may
read or write them. Checkpoint state contains IDs, references and validated structured
summaries (no raw artifacts); every worker run still sets `app.current_org_id` for tenant
tables and verifies the job's org and investigation before resuming a thread. A retention
job deletes checkpoint threads for terminal investigations after 30 days; threads with
pending approvals are kept until resolved.

LangGraph interrupts before executing an approval-required action. The interrupt payload
contains only `approval_request_id`, a canonical human-readable description generated by
the Action Service (not by the LLM), and expiry. The API resumes with
`Command(resume={"approval_request_id", "decision": "approved|rejected", "actor_id"})`;
the graph node re-reads the approval row and verifies `status=approved`, actor
authorization, non-expiry and action version. A forged resume payload cannot approve
anything because the graph does not accept the decision from its payload. Rejections and
expirations follow the same resume path and end the action as `rejected`/`expired`.

### 5.8 Real-time progress (SSE)

- Every state change appends an `investigation_events` row with a per-investigation
  monotonic `seq` in the same database transaction as the state change.
- After commit, the worker publishes `{investigation_id, seq}` to a Redis channel. The API
  SSE endpoint reads from the DB on connect (optional `after_seq`) and then subscribes to
  Redis, deduplicating by `seq`. If Redis pub/sub drops an event, the client reconnects
  with `Last-Event-ID` and the API replays from PostgreSQL. Redis is therefore an
  optimization, not the source of truth.
- Event payloads contain identifiers, statuses and short sanitized labels only. Raw
  email bodies, URLs with credentials, file names with PII, tool secrets and LLM prompts
  are never sent over SSE. The frontend fetches details through authorized REST calls.
- Event types: `investigation.status`, `phase.changed`, `agent.started`,
  `agent.task.updated`, `agent.completed`, `tool.started`, `tool.completed`,
  `evidence.added`, `risk.assessed`, `decision.made`, `approval.requested`,
  `approval.decided`, `action.updated`, `error`, `heartbeat`, `done`.

## 6. Agent runtime and Tool Gateway

Agents are **not** chat personas. Each is a registered LangGraph subgraph with a versioned
definition, typed input/output, an explicit tool allowlist, budgets and persisted runs
(`agent_runs`, `agent_tasks`, `tool_executions`). See
[`03-agent-responsibility-permission-matrix.md`](03-agent-responsibility-permission-matrix.md).

**Tool Gateway call path (backend-enforced):**

```text
agent code → gateway.invoke(ctx, tool_key, args, idempotency_key)
  1. authenticate ctx: valid agent_run_id, investigation_id, org_id, agent_key
  2. load agent definition + tool definition (versioned)
  3. DENY unless tool is in agent's allowlist and agent is in tool's allowed_agents
  4. validate args against tool input schema; normalize; reject oversized inputs
  5. enforce execution policy: AUTO | APPROVAL | DENY at tool level
     - APPROVAL tools cannot execute here; only propose_response_action is exposed
  6. check investigation budget, per-tool quota, org rate limit
  7. check cache and in-flight dedup
  8. execute adapter with timeout, retry policy and egress policy
  9. validate output schema; scrub secrets; cap stored payload
 10. persist tool_executions (redacted input, digest, status, timing, cost, error)
 11. persist evidence for evidence-bearing tools; emit event
 12. return ToolResult
```

The gateway is the only way agent code can reach a tool. Tools never accept raw SQL,
shell commands, arbitrary HTTP verbs/URLs or dynamic module names. Network egress is
available only through named tools implemented by sandbox services. Database access from
agent code goes through repositories scoped to the organization; agents have no database
credentials.

**Tool registry fields:** `key`, `version`, `description`, `input_schema`, `output_schema`,
`allowed_agents`, `execution_policy`, `timeout_s`, `max_attempts`, `cache_ttl_s`,
`evidence_policy`, `egress_class` (`none`, `sandbox_fetch`, `provider_api`), `handler`.

## 7. Detection engine

All detection modules follow one pattern: **validate → normalize → deterministic checks →
specialist evidence (TI/ML/sandbox) → evidence records**. They are usable directly by
scan endpoints and as tools inside agents. Shared canonicalization and indicator
normalization happen in `backend/detection/normalization.py`.

### 7.1 URL detection

- Canonicalization with WHATWG URL semantics; punycode/IDN handling; extraction of scheme,
  userinfo, host, registrable domain (Public Suffix List), port, path, query, fragment.
  Never auto-fetch URLs with embedded credentials; strip fragments for network access.
- Structural features: IP-literal hosts, abnormal ports, excessive subdomains/depth/length,
  encoded/obfuscated characters, suspicious keywords (versioned rule packs for common
  brands, credential terms and file extensions; multilingual keyword rules apply mainly to
  message/email text), suspicious TLD list from configuration, `@` userinfo tricks,
  open-redirect parameter patterns.
- Domain and infrastructure evidence: RDAP registration data (age, registrar, status,
  privacy), DNS records, TLS certificate issuer/validity/SANs via sandbox handshake,
  hosting ASN/country enrichment when a configured provider exists.
- Dynamic evidence: sandbox redirect chain, final URL, meta-refresh/JS redirects (only in
  render sandbox), login-form presence, brand asset similarity (context only; a login form
  is not proof of phishing), download responses (hash + file analysis handoff).
- Reputation via Agent 05; ML probability via Agent 06; brand similarity via Agent 07.
- HTTPS is never treated as a trust signal. Clean reputation never suppresses structural
  or content evidence; malicious reputation is strong but reliability-weighted.

### 7.2 Email detection

- Safe MIME parsing with streaming limits: max message size, part count, nesting depth,
  header count/length; no remote content fetch (tracking pixels blocked and links only
  extracted); HTML parsed with a non-executing parser; plain-text alternative preserved.
- Sender and routing: From/Return-Path/Reply-To/Message-ID mismatch, display-name
  impersonation, lookalike sender domain, Received-chain anomalies. `Authentication-Results`
  headers from untrusted or external senders are never authoritative; the platform computes
  SPF/DKIM/DMARC alignment from the raw message and DNS, and records when evidence is
  incomplete (e.g. missing connecting IP). DKIM canonicalization, body-hash verification
  and alignment are done with a maintained library; SPF evaluation uses the observed
  connecting IP when trustworthy. Untrusted header values are labeled with provenance.
- Content: urgency, credential requests, payment/invoice fraud, account-threat language,
  brand impersonation, language identification; multilingual rule packs plus NLP.
- Links: all HTTP(S) and relevant scheme links extracted, normalized and investigated by
  the URL pipeline with dedup. Attachments: hashed; filenames/extensions/MIME mismatches
  and macro/embedded-object indicators passed to file analysis. Files are never opened in
  email/agent workers.

### 7.3 SMS / messaging detection

- Normalize Unicode (NFKC), detect script/language (English, Hindi, Marathi; code-mixed
  text allowed), transliterate Devanagari to ITRANS/Latin only as an additional feature
  (never mutate stored evidence).
- Signals: urgency/threat/authority language, credential or OTP requests, fake KYC/refund/
  lottery/delivery/bank themes, UPI constructs (collect requests, `upi://pay` links,
  handles, incorrect "send money to receive money" framing), shortened URLs, sender ID
  oddities, phone numbers. These are evidence signals, not automatic verdicts.
- A message never proves a sender or account is fraudulent by itself; the output describes
  pattern matches, uncertainty and recommended verification steps for the user.
- Rule packs are versioned per language, editable by admins with validation; ML probability
  is separate from rule findings and both carry model/rule versions.

### 7.4 QR detection

- Accept PNG/JPEG/WebP up to a strict size and decoded-pixel limit (decompression-bomb
  protection); sniff real image type; reject SVG and animated/multi-frame abuse in v1.
- Decode with a sandboxed library; handle multiple codes, inverted/low-contrast images and
  report decode failures clearly. Decoded payload is classified: URL, UPI payment, WiFi,
  vCard, plain text, other.
- URL payloads are deduplicated and handed to the URL pipeline; UPI/payment payloads emit
  payment-pattern evidence and a warning. QR never fetches its payload directly.
- QR image can be embedded in an email attachment; it is then also processed as an image
  attachment. Obfuscated QR content is simply decoded text, not trusted instructions.

### 7.5 File detection

- Streaming SHA-256, size cap (default 25 MB, configurable), magic-byte type detection,
  extension/MIME mismatch; encrypted archives are reported as unanalyzable, not clean.
- Static PDF/Office analysis in `sandbox-file`: macros, embedded executables/objects,
  external template/relationships, JavaScript/action indicators, suspicious metadata.
  Archive inspection with entry count, depth and uncompressed-size caps (zip bombs → gap).
- Optional ClamAV signature scan and YARA rules are adapters; absence is `not_configured`.
- Deep detonation is a separate, isolated, network-disabled sandbox service. If unavailable,
  the result says static-only and lists dynamic behavior as missing evidence. No file is
  executed in API/agent workers and nothing is fetched from an attachment automatically.

### 7.6 Rule management

`detection_rules` holds system rules and organization rules. Kinds: `keyword`, `regex`,
`heuristic_weight`, `brand_term`, `allowlist` (for false-positive tuning with expiry and
reason). Every rule has `artifact_types`, language, severity, enabled flag, version,
author/approver and a compiled dialect. Regex rules are compiled with a size limit and
executed under time limits on bounded input; unsupported features are rejected. Saving a
rule runs it against sample text server-side and records the result. Organization rules
can add or tune signals but cannot disable mandatory safety controls or reputation
handling. Rule edits are audited and versioned; assessments record the rule-set version.

## 8. Risk scoring engine

The Risk Engine is a pure, deterministic, versioned service in `backend/detection/risk.py`.
It consumes structured findings (not free text) and outputs a `RiskAssessment`. LLMs
never write scores, weights or categories.

### 8.1 Inputs and evidence normalization

Each finding supplies: category `c`, severity `s ∈ [0,1]` ("how bad if true"), reliability
`r ∈ [0,1]` (source trust × method confidence), freshness factor `f ∈ [0,1]` (source
timestamp decay), source identifier, evidence ID and whether it is a positive finding, a
clean check or a coverage gap. Rule-derived, ML-derived and provider-derived findings
remain distinguishable in the breakdown. ML probability is stored separately and enters
the score only through the `ml_classifier` category as a calibrated probability, never as
the overall risk score.

### 8.2 Formula (v1)

Per artifact profile (URL, email, SMS, QR, file) a versioned weight table `W_c` sums to 1.0.

1. For each category with at least one applicable finding:
   `c_c = min(1, max_f(s_f × r_f × f_f))` — clean checks contribute `0` but mark the
   category present for coverage; coverage gaps do not.
2. Weighted score over present categories:
   `score = round(100 × Σ_present(W_c × c_c) / Σ_present(W_c))`.
3. Critical floors: a versioned rule may set a minimum score when a specific
   high-reliability finding exists (e.g. confirmed malware hash or active-feed match with
   high reliability). The applied floor and triggering evidence are recorded; a floor can
   raise but never lower a score.
4. Coverage `cov = Σ_present W_c` (denominator includes all profile categories).
5. Corroboration `cor = min(1, independent_present_sources / 3)`. Source reliability is
   registered per provider/tool and decays with stale timestamps.
6. Conflict ratio `k` = conflicting high-reliability category pairs divided by compared
   pairs. `conflict` exists when one present source is strongly positive (s≥0.7, r≥0.6)
   and another is clean/strongly negative (c≤0.2, r≥0.6) for the same category, or URL
   feed verdict conflicts with sandbox-observed outright malicious behavior.
7. Confidence index `ci = clamp(0.6×cov + 0.25×cor + 0.15×(1−k), 0, 1)`;
   `uncertainty = 1 − ci`.
8. Confidence band: `high` if `ci ≥ 0.75 && cov ≥ 0.65 && conflicts = 0`;
   `medium` if `ci ≥ 0.45 && cov ≥ 0.35`; else `low`.
9. Risk level from score: `low` 0–19, `guarded` 20–39, `suspicious` 40–64, `high` 65–84,
   `critical` 85–100. If `cov < 0.30` and no critical floor applies and score < 65, the
   level is `inconclusive` instead (a low score on thin evidence is not "safe").
   `provisional = cov < 0.60 || confidence == low || conflicts > 0`.

### 8.3 Default weights (v1, require calibration before production claims)

| Category | URL | Email | SMS | QR | File |
|----------|-----|-------|-----|----|------|
| `threat_intel` | 0.25 | 0.20 | 0.15 | 0.20 | 0.30 |
| `url_structure` | 0.15 | — | — | — | — |
| `domain_infrastructure` | 0.15 | — | — | — | — |
| `redirect_behavior` | 0.15 | — | — | 0.15 | — |
| `email_auth` | — | 0.20 | — | — | — |
| `content_social_engineering` | — | 0.15 | 0.25 | — | — |
| `payment_patterns` | — | — | 0.20 | — | — |
| `link_analysis` (folded URL subscore) | — | 0.15 | 0.20 | 0.25 | 0.10 |
| `brand_similarity` | 0.10 | 0.10 | — | 0.10 | — |
| `attachment_analysis` | — | 0.10 | — | — | — |
| `file_static` | — | — | — | — | 0.25 |
| `sandbox_behavior` | — | — | — | — | 0.20 |
| `decoded_payload` | — | — | — | 0.15 | — |
| `ml_classifier` | 0.20 | 0.10 | 0.20 | 0.15 | 0.15 |
| **Total** | **1.00** | **1.00** | **1.00** | **1.00** | **1.00** |

These are starting values for implementation and retrospective calibration, not validated
effectiveness claims. Changing any weight requires a new `weights_version` and regression
run against the golden evaluation set.

### 8.4 Output contract

Every assessment stores and returns: `score`, `risk_level`, `confidence` band,
`uncertainty`, `coverage`, `provisional`, `ml_probability` (+ model version, OOD flag),
`model_confidence`, `evidence_reliability`, per-category breakdown with evidence IDs,
`conflicts`, `missing_evidence`, `applied_floors`, `rules_version`, `weights_version`,
`model_versions`, `recommended_actions` and `created_at`. The narrative shown to users is
rendered from these fields and evidence; an optional LLM summary must cite evidence IDs
and is stored separately from the deterministic assessment.

## 9. Threat intelligence layer

```text
Agent 05 / tools → ProviderRegistry.resolve(indicator_type)
   → RateLimiter (Redis token bucket per provider key)
   → Cache lookup (Redis hot → threat_intelligence table → provider)
   → CircuitBreaker (per provider)
   → Adapter.lookup(normalized_indicator, timeout, ctx)
   → NormalizedProviderResult (validated, provenance attached)
   → persist threat_intelligence + evidence (raw_ref in S3) → event
```

**Provider adapter contract**

```text
key, display_name, supported_types, requires_credentials, license_status
lookup(indicator: NormalizedIndicator, ctx: ProviderContext) -> ProviderResult
ProviderResult:
  provider_key, provider_version, indicator_type, verdict:
    malicious | suspicious | clean | unknown | not_configured | error | rate_limited
  score 0..100 | null, reliability_hint 0..1, summary,
  details (normalized, provider-specific fields in bounded schema),
  source_url, source_reported_at, fetched_at, expires_at, raw_ref,
  rate_limit (remaining, reset_at), error_code
```

**Rules.** `not_configured` and `error` are never mapped to clean. Normalized verdicts
preserve the provider's original verdict and timestamp. A provider result is evidence;
Agent 05 does not decide risk. Provider reliability is registered centrally
(`providers.yaml`/DB, versioned) and can be tuned without changing adapters. Timeouts are
short (5–10 s). Retries only for idempotent lookups on timeout/429/5xx; respect
`Retry-After`; no retry on authentication/validation errors. Rate limits are shared across
all workers using atomic Redis counters. Cache TTLs are provider- and verdict-specific
with an upper bound (defaults: malicious 24 h, suspicious 6 h, clean 1 h or provider TTL if
shorter, unknown 15 min); cached results display their source timestamp and cache status.
See `§02.16` for enabled-by-default policy.

| Adapter | Indicator types | Credential | Default state | Notes / legal check before enablement |
|---------|-----------------|------------|---------------|----------------------------------------|
| VirusTotal | URL, domain, IP, file hash | API key | Disabled | API v3; quota tiers; redistribution/automation terms |
| URLhaus (abuse.ch) | URL, domain/host, file hash | Auth-Key (per current requirements) | Disabled | Confirm current acceptable-use/commercial terms |
| PhishTank | URL | App key | Disabled | Confirm API availability and commercial-use permission; no scraping |
| Google Web Risk | URL | Cloud project credentials | Disabled | Commercial API terms and billing |
| AbuseIPDB | IP | API key | Disabled | Plan quota and commercial-use terms |
| OpenPhish | URL/domain | API key or feed entitlement | Disabled | Confirm commercial license; no unlicensed scraping |
| RDAP | Domain | None | Disabled until endpoint policy configured | Bootstrap/registry endpoints; rate limits; caching per TTL; registration data availability varies |
| DNS | Domain/host | None | Disabled until resolver config | Resolver terms; DNSSEC-aware; separate resolver for sandbox pinning |

Because credentials and signed license confirmation are not available now, every external
adapter will ship behind a feature flag and report `not_configured` until enabled. Passing
adapter contract tests does not constitute a live integration verification.

## 10. ML subsystem

- **Tasks.** URL phishing (lexical, host, certificate-age, redirect-summary and optional
  HTML features), email phishing (text + header/auth meta features), SMS scam
  classification (multilingual transformer + engineered features), file risk (static
  features), and reusable content representations. QR uses the destination URL model plus
  payload-type evidence; no separate QR "vibe" classifier.
- **Pipeline.** Offline dataset snapshots with label provenance → deduplication by
  content/domain/family → temporal split (train older, validate newer, test latest unseen
  period) → preprocessing → training (scikit-learn baseline, XGBoost tabular, Hugging Face
  transformer where justified) → probability calibration (isotonic/Platt on validation)
  → threshold selection under a precision constraint → evaluation → registry entry.
- **Registry.** `model_versions` stores model key, semantic version, artifact URI and
  SHA-256, framework, feature-schema version, training cutoff, intended use, metrics,
  calibration method, threshold, active flag and approver. Workers load only active
  approved versions; every `ml_results`/`tool_executions` row records model name/version.
- **Inference.** Deterministic preprocessing shared between training and serving (single
  package). Features with missing values are imputed only where training defined it, and
  missingness itself is listed. Probability is calibrated; confidence reflects calibration
  quality and distance from threshold, not just probability magnitude.
- **Out-of-distribution (OOD) and abstention.** Schema/range violations, unknown language
  (outside en/hi/mr for SMS), rare token/character distributions beyond a learned
  percentile, or embedding-distance thresholds trigger `ood=true`; the model outputs
  `abstain` and the `ml_classifier` category becomes missing evidence. It never produces a
  low-risk ML signal when it cannot understand the input.
- **Explainability.** SHAP values for tree/linear models and token attribution for
  transformers, mapped to human feature labels and signed direction; explanations are
  attached as evidence-like findings with model version. They explain the model, not the
  world, and never replace source evidence.
- **Privacy.** Models train on licensed/public datasets; no customer artifacts are used for
  training without explicit opt-in and de-identification. No raw customer content leaves
  the deployment for training.
- **Evaluation.** Precision, recall, F1, FPR/TPR, AUROC/AUPRC, calibration error/Brier,
  per-language and per-segment slices, OOD abstention rate, latency, memory. Unseen
  time-separated test data is required before any model is marked active for production.

**Initial implementation choice.** Start with a robust URL XGBoost model plus TF-IDF +
logistic-regression/NBSVM email baseline and multilingual transformer for SMS when a
licensed, evaluated dataset is available. Until a model passes evaluation gates, the
`ml_classifier` category is recorded as missing evidence and the UI labels ML as
unavailable/not deployed — no random or heuristic "probability" is shown as ML.

## 11. Evidence, correlation, graph, campaigns, reports and response

**Evidence store.** Every finding is an immutable `evidence` row: type, title, summary,
normalized payload (redacted/bounded JSON), raw object reference, SHA-256, source
type/name/URL, source timestamp, collection timestamp, reliability, agent_run/tool IDs,
and schema version. Updates create new evidence; existing rows are never edited. Dedup
uses `(org_id, investigation_id, evidence_type, source_key, content_sha256)`. Evidence
types: `submission`, `parsed_observation`, `threat_intel_verdict`, `ml_prediction`,
`rule_match`, `sandbox_observation`, `domain_registration`, `tls_certificate`,
`brand_similarity`, `correlation_link`, `decision`, `coverage_gap`, `action_verification`.

**Correlation and campaigns (Agent 07).** Indicators are normalized (`url`, `domain`,
`ip`, `file_hash`, `email_address`, `phone_number`, `upi_id`, `certificate_fingerprint`,
`favicon_hash`, `qr_payload_hash`) and upserted per organization. Correlation links are
explicit, typed, scored and evidence-backed: shared registrable domain/subdomain,
resolving IP or hosting cluster, shared certificate/favicon hash, shared redirect chain,
same brand + template similarity, identical attachment hash/payload. Campaign clustering
is a deterministic graph/rule process (connected components with confidence thresholds and
time windows) first; any ML-assisted clustering comes later behind evaluation. It only
correlates data inside one organization by default; cross-organization sharing is out of
scope for v1 (global threat intelligence is ingested from external providers, not inferred
across tenants). Campaign IDs are org-scoped.

**Threat graph API.** Nodes: investigations, indicators (URL, domain, IP, file hash, email,
phone, UPI), campaigns, optionally incidents; edges: `resolves_to`, `contains`, `redirects_to`,
`related_to`, `impersonates`, `member_of`, `reported_by`. Every edge carries confidence,
evidence IDs and timestamps. Graph reads are bounded (default 150 nodes, 300 edges, max
degree cap) with pagination/expand endpoints for larger neighborhoods; the UI uses React
Flow with deterministic layout for evaluation-friendly rendering.

**Reports.** Authoritative report is structured JSON built from the decision, final risk
assessment, evidence list, timeline, missing evidence and recommended actions. HTML/PDF
exports (accessible headings, text alternatives, no script) are rendered in workers and
stored in object storage with signed short-lived download. An LLM narrative is optional,
stored as `narrative`, validated for evidence-ID citations, and clearly separated from
deterministic fields. Reports never fabricate actions taken or checks performed.

**Response catalogue.** Actions are concrete, versioned and mapped to approval policy.
Examples (connector availability decides whether an action can be executed; otherwise it is
a recommendation only):

| Action type | Target | Policy | Verification |
|-------------|--------|--------|--------------|
| `generate_report` | investigation | AUTO | object exists + report validated |
| `notify_internal` | org members/roles | AUTO | notification row created |
| `watchlist_add` (private) | org indicator | AUTO | indicator present in org watchlist |
| `watchlist_remove` | org indicator | AUTO (user-initiated) | removed |
| `incident_create` / `incident_update` | org incident | AUTO | row matches desired state |
| `ticket_create` | configured ITSM connector | AUTO if connector enabled and org policy allows, else APPROVAL | external read-back ID/status |
| `public_threat_report` | provider/community | APPROVAL | submission ID/status read-back |
| `domain_block` | org DNS/proxy connector | APPROVAL | connector read-back / policy list lookup |
| `dns_change` (e.g. sinkhole record) | org DNS connector | APPROVAL + recent step-up | zone read-back matches intended record |
| `firewall_change` | org firewall/security group connector | APPROVAL + recent step-up | rule lookup read-back |
| `mailbox_quarantine` / `mailbox_delete` | org mail connector | APPROVAL (+ step-up for delete) | mailbox/folder lookup |
| `account_disable` | org IdP connector | APPROVAL + recent step-up + second approver for org-wide scope | IdP status read-back |
| `external_communication` | email/webhook to outside party | APPROVAL | delivery receipt (not guaranteed proof of reading) |

Actions for which no organization connector is configured remain recommendations and are
labeled "connector not configured". The platform never simulates an action. Connectors
are provider-specific adapters using least-privilege scoped credentials stored encrypted
in the secrets manager; v1 ships interfaces plus a safe mock only in tests. Real connector
implementations are added only when the customer supplies an authorized integration.

**Action execution pipeline.** `proposed → awaiting_approval → approved → executing →
executed → verification_pending → verified | verification_failed | failed`, plus
`rejected`, `expired`, `cancelled`. Transitions use compare-and-set on status/version
inside a transaction. A Celery action job has an idempotency key; executors must be
idempotent or check existing state before mutating. Verification is a separate call that
reads back the connector's state; `executed` alone is not success. Retries are bounded;
failed verification raises an incident/notification and never flips to verified without
evidence. For actions with `required_approvals = 2` (e.g. org-wide account disable), the
service records one approved `approval_requests` row per eligible approver for the same
`action_version`, opens the next pending request until the required count is met, and
executes only when `approvals_received = required_approvals`. A target/policy/version
change invalidates prior approvals for that version and restarts the count.

## 12. Analytics, notifications and observability

**Analytics.** All dashboards query tenant-scoped aggregates from real records. Metric
definitions live in one module and are documented:

- Risk distribution: counts of final `risk_assessments` by level for completed
  investigations in the selected period; provisional counted separately.
- Volume and outcomes: investigations by day/week, artifact type, status; detection
  performance only where analysts have submitted `detection_feedback` labels
  (`confirmed_threat`, `benign`, `unsure`); coverage of labelled cases is shown so
  unlabelled detections are never presented as measured accuracy.
- Investigation metrics: completion rate, p50/p95 latency, budget-exhaustion rate,
  tool success rate, evidence coverage (`present weight / profile weight`), cost per
  investigation (from metered LLM/tool cost fields), approval turnaround, action
  verification rate. These are operational metrics from persisted executions, not
  estimates.
- Empty or low-sample states render explicit "not enough data yet" messaging. No
  placeholder charts or generated numbers.

**Notifications.** Created transactionally by domain events (investigation completed,
approval requested/decided/expiring, action verification failed, incident assigned, quota
threshold). In-app notifications are authoritative; email is an optional adapter. Users
control non-security-critical preferences; approval and security alerts cannot be silently
disabled for approvers.

**Observability.** Structured JSON logs with `request_id`, `trace_id`, `org_id`,
`investigation_id`, `agent_run_id`, `tool_key`; secrets and raw content excluded. Metrics:
API latency/error rate, queue depth and age, graph step latency, plan rounds, budget
exhaustion, tool success/latency by tool, provider error/rate-limit counts, circuit
breaker state, sandbox job outcomes, DB/Redis health. Traces span API → enqueue → graph →
tool. Alerts: queue age, failure rate, provider outage, approval backlog, verification
failures, RLS/DB errors. Audit logs are separate from application logs.

## 13. Performance and capacity targets (initial budgets, to be measured)

| Surface | Target |
|---------|--------|
| Auth and simple read APIs | p95 < 300 ms (excluding network) |
| Investigation list/history | p95 < 500 ms at 10k investigations/org with pagination |
| Submission acknowledgement | p95 < 800 ms (upload limits permitting), returns `202` quickly |
| URL/quick scan completion | median < 20 s, p95 < 60 s within budgets |
| Email/QR/file completion | median < 45 s, p95 < 3 min; deep sandbox can extend to deadline |
| SSE event delivery | p95 < 2 s after commit |
| Graph API | p95 < 800 ms for 150-node bounded graph |
| Frontend | LCP < 2.5 s on mid-tier mobile for landing/auth; workspace interactions < 100 ms; no layout shift on data load |

Techniques: cursor pagination, covering/composite indexes, aggregate queries bounded by
period, async I/O, parallel independent agent tasks, caching only for provider reads
(never for authorization decisions), object storage streaming, and graph caps. Load tests
in Phase 6 validate these targets.

## 14. Configuration and provider abstraction

All external dependencies sit behind interfaces with concrete adapters and a test fake
that is only enabled in test profiles: `LLMProvider`, `ThreatIntelProvider`,
`DnsResolver`, `RdapClient`, `SandboxClient`, `ObjectStorage`, `EmailSender`,
`ResponseConnector`, `CaptchaVerifier` (if abuse requires it). Configuration is validated
at startup with Pydantic Settings; missing optional providers disable the capability and
record `not_configured`. Secrets come from environment variables in local development and
a managed secret store in deployed environments. The frontend receives only public
configuration (`NEXT_PUBLIC_API_BASE_URL`, environment name), never provider keys.

## 15. Security summary

Detailed controls and tests are in [`06-security-threat-model.md`](06-security-threat-model.md).
Key architectural boundaries:

- Browser is untrusted; every request is authorized server-side with org membership,
  role/scopes and object ownership. Platform-admin access is separate, MFA-protected and
  audited.
- PostgreSQL RLS is enabled and forced on all tenant tables as defense in depth behind
  service-layer scoping. Workers set tenant context from trusted job records.
- Untrusted network access occurs only in sandbox services with SSRF/DNS-rebinding
  controls and an egress proxy.
- Untrusted files are parsed in `sandbox-file` with resource limits and no host mounts.
- Prompt injection is contained by treating all content as data, constrained tool
  selection, backend permission enforcement and absence of dangerous tools.
- Secrets never enter prompts, logs, SSE, frontend bundles or API responses.

## 16. Architecture decision record (summary)

| ADR | Decision | Rationale | Main alternative rejected | Consequence / revisit trigger |
|-----|----------|-----------|---------------------------|-------------------------------|
| ADR-001 | Modular monolith `backend/` with separate API, orchestrator and maintenance process roles; separate sandbox services | One transaction/policy boundary, faster delivery, simpler RLS and schema evolution | Microservices per agent | Revisit when a module needs independent scaling or isolation beyond sandbox |
| ADR-002 | One LangGraph investigation job per active investigation; Celery for delivery/recovery, not graph semantics | Avoids two competing orchestrators and lost updates; checkpoints are authoritative | Celery chord/chain driving agents; per-agent Celery jobs | Revisit if single-job concurrency becomes a bottleneck; keep one lease per investigation |
| ADR-003 | LangGraph `AsyncPostgresSaver` checkpointing with interrupt for approvals | Durable resume, no worker held during human wait, transactional approval checks | In-memory state, Redis-only checkpoint | Revisit on checkpoint volume; apply retention/cleanup of completed checkpoints |
| ADR-004 | LLM used only for bounded plan/tool proposals and optional grounded narrative | Reduces prompt-injection blast radius and nondeterminism; supports provider fallback | LLM autonomously calling tools/fetching URLs | No change without new threat-model review |
| ADR-005 | Deterministic, versioned risk engine separate from ML probability | Reproducible, explainable, auditable; satisfies "LLM never invents scores" | LLM scoring or single ML score | Weights recalibrated only via new version |
| ADR-006 | All untrusted network fetch and file parsing in isolated sandbox services | Strong SSRF/sandbox boundary; workers hold DB credentials and must never parse hostile artifacts deeply | Worker-side `requests`/`httpx` fetching arbitrary URLs | Revisit only with equivalent isolation |
| ADR-007 | PostgreSQL RLS plus service-layer scoping | Defense in depth against IDOR/query bugs; testable tenant isolation | App-only filtering | Revisit if connection pooling conflicts; transaction-local settings handle pooling |
| ADR-008 | Durable `investigation_events` outbox + Redis pub/sub for SSE | Replay on reconnect, Redis loss does not lose progress | Redis Streams only; polling only | Keep outbox; batch/partition events at scale |
| ADR-009 | Threat-intel adapters disabled by default with explicit `not_configured` | No credentials/licenses yet; no fake live checks | Stub providers returning sample data | Enable only after license confirmation and live smoke test |
| ADR-010 | Object storage for raw artifacts and large outputs; DB stores metadata + hashes + bounded redacted payloads | Keeps DB lean, supports retention/deletion, reduces blast radius of DB dumps | Bytea columns | Revisit none |
| ADR-011 | Tenant-scoped campaigns; no cross-tenant correlation in v1 | Avoids privacy/consent and data-leak risks | Global shared campaign graph from customer data | Revisit with explicit opt-in and legal review |
| ADR-012 | Same-site subdomains, access token in memory, rotating refresh cookie | Limits token theft/XSS persistence and CSRF surface | Long-lived JWT in localStorage | Revisit for third-party/API-key clients (use scoped API keys) |

## 17. Open decisions for architecture review

| # | Decision needed | Default proposed | Impact if changed |
|---|-----------------|------------------|-------------------|
| O-1 | Confirm missing original documentation and reconcile baseline | Treat brief as baseline until documents arrive | Could change UI, schema, scoring |
| O-2 | Deployment cloud and managed services (AWS reference vs GCP/Azure) | Cloud-neutral containers; AWS as reference (ECS/Fargate, RDS, ElastiCache, S3, KMS) | Affects IaC and connector specifics |
| O-3 | First LLM provider and data-processing posture | OpenAI adapter first, others behind interface; no customer raw content sent outside region unless org policy permits | Affects planning quality, cost, privacy review |
| O-4 | First response connectors actually implemented for beta | None live in v1 code until an authorized org connector is chosen; catalog + mock-tested adapters only | Affects Phase 5 acceptance and UI readiness |
| O-5 | Initial ML datasets and licenses | Time-separated public/licensed corpora; no model active until gates pass | Affects whether ML category is available at beta |
| O-6 | Retention defaults by plan | Raw artifacts 30 days, normalized evidence 180 days, audit 365 days, all org-configurable within bounds | Affects cost and privacy documentation |
| O-7 | Deep file detonation in beta | Static + ClamAV/YARA adapters; detonation later if isolation is validated | Scope/time of Phase 2/6 |
| O-8 | Billing/plan enforcement | Out of scope for private beta; quotas enforced as configurable limits | Needed for commercial launch |

## 18. Assumptions and risks

- **Assumption:** the brief's stack is accepted (Next.js, FastAPI, LangGraph, PostgreSQL, Redis, Celery, S3); no documented reason exists yet to deviate.
- **Risk — detection quality:** weights and models are unvalidated until datasets and retrospective labels exist. Mitigation: golden sets, calibration gates, ambiguous results shown as provisional.
- **Risk — provider availability/licensing:** providers may be unavailable, paid or restricted. Mitigation: disabled adapters, multi-provider design, license gate, honest UI.
- **Risk — sandbox escape / SSRF:** highest-severity technical risk. Mitigation: dedicated sandbox services, egress proxy, no credentials, pinned IPs, microVM/gVisor-class isolation in deployment, security tests.
- **Risk — prompt injection:** hostile content may try to steer an LLM. Mitigation: constrained tools, no dangerous tools, output schemas, deterministic evaluation, injection tests.
- **Risk — approval bypass or confused deputy:** mitigation: backend policy, database-backed approval verification, step-up MFA, separation of duties, idempotent executors, verification.
- **Risk — scope breadth:** nine agents and five scanners is large. Mitigation: phased gates; Phase 2/3 first deliver URL/email/QR flows end-to-end before SMS/file depth.
- **Risk — data protection:** emails/messages may contain sensitive personal data. Mitigation: minimization, redaction, region-aware LLM policy, retention controls, private buckets, RLS.
