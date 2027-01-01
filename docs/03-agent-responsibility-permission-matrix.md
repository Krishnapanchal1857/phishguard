# 03 — Agent Responsibility and Permission Matrix

Status: **Draft for review** · All permissions below are enforced in backend code, not in prompts.

## 1. Definition of an agent in PhishGuard AI

An agent is a registered, versioned LangGraph subgraph with:

- a single bounded responsibility and explicit non-responsibilities;
- typed input/output Pydantic models (`schema_version` included);
- an exclusive set of named tools; no agent receives raw network, database, filesystem or shell access;
- automatic and denied actions fixed in code (`AGENT_DEFINITIONS` registry and `TOOL_REGISTRY`);
- a persistent execution record: `agent_runs` (one invocation), `agent_tasks` (work items), `tool_executions` (every tool call), linked `evidence`;
- budgets: max tool calls per task (default 6), timeout, deadline inherited from investigation, token/cost metering for LLM use;
- validated output. Invalid, timed-out or hallucinated output becomes a typed failure, never passed downstream as fact.

Agents never call each other directly. A task output can include typed `follow_up_requests`
(e.g. "look up DNS for indicator X", "score this payload with the SMS model"); the
Orchestrator's Plan Validator decides whether a follow-up task is scheduled within budget.

## 2. Agent roles, inputs and outputs

| # | Agent key / name | Responsibility | Typed input | Typed output (validated) | Explicit non-responsibilities |
|---|------------------|----------------|-------------|--------------------------|-------------------------------|
| 00 | `orchestrator` — Orchestrator | Turn observations and gaps into valid plans; schedule tasks; decide whether another round is justified; enforce budgets/deadline; never scores evidence itself | `PlanInput{investigation_id, artifact_type, observations[], coverage_gaps[], completed_task_types[], plan_round, budget_remaining, task_catalog_version}`; `EvaluateInput{risk_summary, missing_evidence[], conflicts[], round}` | `PlanProposal{tasks: TaskSpec[], plan_reason_codes[], expected_gaps[]}`; `LoopDecision{action: continue\|conclude, follow_up_reasons[], target_evidence_types[]}` | No external lookups, no evidence claims, no risk numbers, no response execution, no direct tool execution beyond read-only state |
| 01 | `url_investigation` — URL Investigation | Understand URL structure and behavior; inspect redirects/TLS in sandbox; produce URL findings and request specialist checks for extracted indicators | `UrlTaskInput{artifact_ref, normalized_url, submission_context, prior_evidence_refs[]}` | `UrlFindings{normalized_url, scheme, host, registrable_domain, structural_findings[], redirect_chain[], final_url, tls_summary, login_form_indicators[], downloaded_file_refs[], extracted_indicators[], coverage_gaps[], follow_up_requests[]}` | No reputation lookup (Agent 05), no ML inference (Agent 06), no brand verdict (Agent 07), no risk score, no page execution outside sandbox, no direct fetch from worker |
| 02 | `email_investigation` — Email Investigation (and attachment/file analysis owner) | Parse EML/MIME and email text safely; evaluate SPF/DKIM/DMARC from raw message; extract links, entities and attachments; perform static/deep file analysis through sandbox tools for attachments and standalone file scans | `EmailTaskInput{artifact_ref, raw_eml_ref, mailbox_context?}`; `FileTaskInput{artifact_ref, declared_filename?, declared_mime?, source_kind}` | `EmailFindings{sender, reply_to, return_path, subject_redacted, auth_results{spf,dkim,dmarc,alignment[],trust_basis,limitations[]}, header_anomalies[], language, content_findings[], extracted_indicators[], attachment_refs[], qr_image_refs[], coverage_gaps[], follow_up_requests[]}`; `FileFindings{sha256, detected_mime, size, archive_or_document_findings[], signature_scan, sandbox_verdict?, behaviors[], coverage_gaps[], follow_up_requests[]}` | No opening attachments in worker, no reputation lookup, no ML score, no brand verdict, no risk score, no remote content loading |
| 03 | `smishing` — Smishing | Analyze SMS/messaging content in English, Hindi and Marathi (including code-mixed text); detect fraud/UPI/social-engineering patterns and extract links/identifiers | `MessageTaskInput{artifact_ref, text_ref, channel, declared_language?}` | `MessageFindings{detected_language, language_confidence, normalized_terms[], rule_matches[]{rule_id, evidence_span, severity, explanation}, payment_patterns[], urgency_indicators[], credential_request_indicators[], extracted_indicators[], coverage_gaps[], follow_up_requests[]}` | No automatic accusation of a sender, no reputation lookup, no ML score, no link fetching, no risk score, no translation claims beyond confidence |
| 04 | `qr_investigation` — QR Investigation | Validate/decode QR images in sandbox, classify payload, emit URL/UPI indicators for downstream tasks | `QrTaskInput{artifact_ref, source_kind}` | `QrFindings{valid_image, decoded_payloads[]{payload_type: url\|upi\|wifi\|vcard\|text\|other, value_redacted_or_normalized, confidence}, decode_issues[], extracted_indicators[], coverage_gaps[], follow_up_requests[]}` | No URL fetch, no reputation lookup, no visual brand verdict, no risk score |
| 05 | `threat_intelligence` — Threat Intelligence | Query configured providers with caching, rate limiting, retries and provenance; normalize verdicts; resolve DNS/RDAP; report provider gaps honestly | `IntelTaskInput{indicators: NormalizedIndicator[], requested_checks[], purpose}` | `IntelFindings{verdicts[]{indicator, provider_key, verdict, score?, reliability, source_reported_at, fetched_at, cached, raw_ref, status}, dns_records[], rdap_records[], provider_statuses[], coverage_gaps[]}` | No risk score, no decision, no provider result fabrication; `not_configured`/`error` never converted to `clean` |
| 06 | `ml_detection` — ML Detection | Extract features for the artifact type, run only active approved models, calibrate probability, flag OOD/abstain, attach SHAP/token explanations and model version | `MlTaskInput{artifact_type, feature_source_refs[], requested_model_keys[]}` | `MlFindings{predictions[]{model_key, model_version, probability, calibrated: true, confidence, ood, abstained, abstain_reason?, top_features[]{feature, value_bucket, shap_value, direction}, threshold}, coverage_gaps[]}` | No final risk score, no reputation lookup, no network fetch, no use of an unregistered model, no confident answer on OOD input |
| 07 | `brand_correlation` — Brand and Correlation | Compare domain/URL/content signals against approved brand catalogue; create evidence-backed correlation links; cluster related investigations into org-scoped campaigns | `BrandTaskInput{indicators[], brand_ids?, page_artifact_refs[]}`; `CorrelationTaskInput{investigation_id, indicators[], campaign_window_days}` | `BrandFindings{brand_id, brand_name, similarity_type, score, explanation, evidence_refs[]}`; `CorrelationFindings{links[]{from_indicator, to_indicator, relation, confidence, evidence_refs[]}, suggested_campaign{campaign_key?, name_hint, member_investigation_ids[], confidence, reasons[]}}` | No cross-tenant correlation, no public naming of an actor as fact, no risk score, no external publishing, no direct campaign writes without validated service call |
| 08 | `decision_response` — Decision and Response Coordinator | Validate evidence references, evaluate conflicts, read final deterministic risk, issue conclusion with limitations, recommend/propose catalogue actions, request approvals, trigger verification | `DecisionInput{investigation_id, risk_assessment_id, evidence_index[], conflicts[], missing_evidence[], agent_findings_summary[]}` | `DecisionRecord{conclusion: malicious\|likely_malicious\|suspicious\|likely_benign\|benign\|inconclusive, confidence, evidence_ids[], limitations[], conflict_resolution_notes[], recommended_action_codes[]}`; `ResponseProposal{actions[]{action_type, target_ref, reason_code, evidence_ids[]}}` | Does not compute scores, cannot execute approval-required actions, cannot approve its own request, cannot send external communication, no arbitrary action parameters, no claim that an action succeeded without verification |

**Conclusion labels.** Conclusions are interpretations of the deterministic risk assessment and evidence: the Decision Coordinator cannot choose `benign` when risk is `high/critical` unless it explicitly records a validated override reason that is persisted, displayed to the analyst and limited to evidence-quality issues (e.g. conflicting high-reliability evidence). The API returns the raw risk assessment alongside the conclusion so the UI never hides a disagreement.

## 3. Tool catalogue and agent tool permissions

Legend: **A** = automatic (allowed in Tool Gateway), **—** = denied (not exposed), **P** = approval-required domain action that is *not* a directly callable tool (proposed via `response.propose_action`, executed only by the Action Service after approval). Every agent additionally receives read-only access to its own task context and the evidence references explicitly passed in its input; those reads are not counted as tools.

### 3.1 Analysis tools

| Tool key | What it does | Owning agent | 00 | 01 | 02 | 03 | 04 | 05 | 06 | 07 | 08 |
|----------|--------------|--------------|----|----|----|----|----|----|----|----|----|
| `investigation.read_state_summary` | Read sanitized state summary and gap list | 00 | A | — | — | — | — | — | — | — | A |
| `plan.validate` | Validate candidate plan against catalogue, DAG, budgets | 00 | A | — | — | — | — | — | — | — | — |
| `url.parse` | Canonicalize URL and extract structural features | 01 | — | A | — | — | — | — | — | — | — |
| `sandbox.fetch_url` | Fetch URL in sandbox with redirect/TLS/DOM snapshot capture | 01 | — | A | — | — | — | — | — | — | — |
| `sandbox.page_inspect` | Isolated dynamic page inspection (optional, if enabled) | 01 | — | A | — | — | — | — | — | — | — |
| `email.parse_mime` | Bounded MIME/EML parsing, headers, body, attachments (no remote load) | 02 | — | — | A | — | — | — | — | — | — |
| `email.verify_auth` | Compute SPF/DKIM/DMARC alignment from raw message + DNS | 02 | — | — | A | — | — | — | — | — | — |
| `email.extract_entities` | Extract links, attachments, QR images, identifiers | 02 | — | — | A | — | — | — | — | — | — |
| `file.static_analyze` | Hash, MIME sniff, static document/archive inspection in sandbox | 02 | — | — | A | — | — | — | — | — | — |
| `file.deep_analyze` | Isolated detonation/signature scan (if configured) | 02 | — | — | A | — | — | — | — | — | — |
| `message.analyze_content` | Unicode normalization, language detection (en/hi/mr), rule matching, entity extraction | 03 | — | — | — | A | — | — | — | — | — |
| `qr.decode` | Bounded QR image validation, decoding and payload classification | 04 | — | — | — | — | A | — | — | — | — |
| `dns.resolve` | DNS records via configured resolver, with TTL cache | 05 | — | — | — | — | — | A | — | — | — |
| `rdap.lookup` | RDAP registration data with caching | 05 | — | — | — | — | — | A | — | — | — |
| `ti.lookup` | Query one/all configured reputation providers for normalized indicators | 05 | — | — | — | — | — | A | — | — | — |
| `ml.score_url` | URL model inference + calibration + OOD + SHAP | 06 | — | — | — | — | — | — | A | — | — |
| `ml.score_email` | Email model inference | 06 | — | — | — | — | — | — | A | — | — |
| `ml.score_message` | Multilingual SMS model inference | 06 | — | — | — | — | — | — | A | — | — |
| `ml.score_file` | Static file-feature model inference | 06 | — | — | — | — | — | — | A | — | — |
| `brand.match` | Brand catalogue matching for domains/URLs/content | 07 | — | — | — | — | — | — | — | A | — |
| `correlation.link` | Create typed indicator correlation links from evidence | 07 | — | — | — | — | — | — | — | A | — |
| `campaign.cluster` | Deterministic org-scoped campaign suggestions | 07 | — | — | — | — | — | — | — | A | — |
| `risk.read_assessment` | Read latest deterministic assessment by ID | 08 | A | — | — | — | — | — | — | — | A |
| `report.generate` | Build structured report + optional export from persisted records | 08 | — | — | — | — | — | — | — | — | A |
| `response.propose_action` | Validate action against catalogue, create intent, auto-execute if AUTO or open approval if APPROVAL | 08 | — | — | — | — | — | — | — | — | A |
| `response.read_status` | Read action status/verification evidence | 08 | — | — | — | — | — | — | — | — | A |

**Shared model enforcement.** Tool ownership is exclusive: an agent calling a tool outside its column is denied by the gateway and logged as a `permission_denied` security event. Tool version and schema are resolved server-side.

### 3.2 Response actions (never directly callable by agents)

| Action | Target example | Policy | Execution owner | Verification | Notes |
|--------|----------------|--------|-----------------|--------------|-------|
| `generate_report` | Investigation | AUTO | Action Service / report worker | Object exists, schema validates | Deterministic content |
| `notify_internal` | Org members/roles | AUTO | Notification service | Notification row exists | No external email by default |
| `watchlist_add_private` | Org indicator | AUTO | Indicator service | Indicator query returns row | Private to org only |
| `watchlist_remove_private` | Org indicator | AUTO (user-initiated) | Indicator service | Row removed | Cannot remove provider-derived global data |
| `incident_create` | Organization | AUTO | Incident service | Incident row matches request | Incident response bookkeeping |
| `public_threat_report` | External community/provider | **APPROVAL** | Connector executor | Submission ID/status from provider | Not enabled without authorized credentials |
| `domain_block` | Org DNS/proxy blocklist | **APPROVAL** | Connector executor | Read-back blocklist entry | Connector must be configured |
| `dns_change` | Org DNS zone record | **APPROVAL** + recent step-up MFA | Connector executor | Zone record read-back | Irreversible/sticky changes need second check |
| `firewall_change` | Org firewall/security group | **APPROVAL** + step-up if org-wide | Connector executor | Rule read-back | Canonical target shown in approval UI |
| `mailbox_quarantine` | Org mailbox message | **APPROVAL** | Connector executor | Message location read-back | Reversible but affects user mail |
| `mailbox_delete` | Org mailbox message | **APPROVAL** + step-up | Connector executor | Message absent / tombstone read-back | Soft-delete only if connector supports recovery; otherwise policy denies |
| `account_disable` | Org identity account | **APPROVAL** + step-up; second approver if org-wide/admin | Connector executor | Identity status read-back | Requires break-glass/re-enable runbook |
| `external_communication` | External recipient via email/webhook | **APPROVAL** | Connector executor | Provider accepted-message ID only (not proof of reading) | Recipient and canonical body preview shown before approval |
| Any other irreversible or organization-wide action | — | **APPROVAL** by default | — | — | Unknown action types are rejected, not auto-approved |

Approval-required actions are created as intents and `approval_requests`; `response.propose_action`
returning `approval_required` is the only exposure an agent has to them. Execution endpoints
are internal service functions invoked only by the Action Service after it re-validates the
approval row.

## 4. Investigation-level permission policy

### 4.1 Automatic — no human approval

- URL analysis, email parsing, SMS analysis, QR decoding, file static analysis and sandbox inspection.
- DNS/RDAP lookup and reputation lookup through configured providers.
- ML inference and SHAP explanation generation.
- Threat correlation and campaign grouping inside the organization.
- Report generation, internal notifications and private watchlist updates.
- Incident creation/update inside the org.

Automatic does **not** mean unlogged or unlimited: every call passes budgets, rate limits, SSRF/sandbox policy and audit/tool logging.

### 4.2 Human approval required

- Public threat reporting and any external communication.
- Domain blocking, firewall changes, DNS changes.
- Mailbox quarantine/deletion, account disabling.
- Any irreversible, organization-wide, destructive or out-of-tenant action.
- Unknown action types: denied by default and routed to product/security review, not auto-approved.

### 4.3 Approval invariants (backend-enforced)

1. A user who manually requested the action cannot approve it; separation of duties is checked server-side. When an agent proposed the action, the human requester field is empty and any otherwise-eligible human approver may decide (agents can never approve).
2. Approver needs the organization role permission `response.approve` plus scope matching the action's target and any MFA freshness requirement (step-up within 10 minutes for destructive actions).
3. Approval decisions use compare-and-set on `status='pending'` and expected `version`; double-approval is impossible.
4. Approval expires (default 24 h; configurable per action, max 7 days); expired actions resume as `expired` and cannot be executed later.
5. The Action Service re-checks approval status, action version, target and policy immediately before execution; approval of one action cannot authorize another, even with identical type.
6. If the target changes or the policy version changes between request and execution, the action returns to `awaiting_approval` with a fresh canonical description.
7. Every approval/rejection/expiry, execution attempt and verification result is audited.
8. Approval endpoints require authenticated browser session/API key with the right scope; agent run tokens cannot be used to approve.

## 5. Persistent execution records

| Table | Key fields | Written by |
|-------|------------|------------|
| `agent_definitions` | `key`, `version`, `role_summary`, `input_schema_version`, `output_schema_version`, `tool_allowlist[]`, `max_tool_calls`, `enabled` | Migrations/release |
| `agent_runs` | `id`, `org_id`, `investigation_id`, `agent_key`, `agent_version`, `parent_run_id`, `status`, `plan_round`, `input_ref`, `output_json`, `state_json`, `budget_json`, `budget_used_json`, `error_code`, `llm_provider`, `llm_model`, `prompt_version`, `tokens_in/out`, `cost_usd`, `started_at`, `completed_at` | Orchestrator/graph runtime |
| `agent_tasks` | `id`, `agent_run_id`, `task_type`, `status`, `attempt`, `max_attempts`, `depends_on[]`, `reason_code`, `input_json`, `output_json`, `error_code`, `started_at`, `completed_at` | Orchestrator + agent runtime |
| `tool_executions` | `id`, `agent_run_id`, `task_id`, `tool_key`, `tool_version`, `status`, `attempt`, `execution_policy`, `input_digest`, `input_redacted`, `output_digest`, `output_redacted`, `cached`, `latency_ms`, `cost_units`, `error_code`, `started_at`, `completed_at` | Tool Gateway only |
| `evidence` | `id`, `investigation_id`, `agent_run_id`, `tool_execution_id`, `evidence_type`, `title`, `summary`, `payload`, `raw_ref`, `content_sha256`, `reliability`, `observed_at`, `created_at` | Tool Gateway / domain services |

Run statuses: `queued → running → succeeded | failed | cancelled | skipped`. Every LLM-driven
step records provider/model/prompt-template version, token counts and cost; rendered
prompts are not persisted in full when they contain untrusted personal content (hash and
redacted excerpt only, subject to retention policy).

## 6. Failure, retry and escalation behavior

| Condition | Behavior |
|-----------|----------|
| Tool timeout / transient 5xx / 429 | Bounded retry (max 2, exponential backoff + jitter, respect deadline). Then record `coverage_gap` evidence and continue |
| Provider not configured | Return `not_configured`; record missing evidence category; UI shows "integration not configured"; never clean |
| LLM unavailable / invalid structured output | Retry once with lower temperature; then fall back to deterministic playbook/tool policy. Log `llm_fallback` |
| Agent output fails schema validation | Retry once if budget allows; else task `failed`, Orchestrator may continue with remaining evidence and lists gap |
| Agent attempts forbidden tool | Gateway denies + records `permission_denied`; no retry; security audit event; task continues or fails |
| Prompt-injection pattern detected | Treat as data, continue under normal policy; optionally add suspicious-content evidence. Never alters permissions or budget |
| Budget exhausted | Stop new tasks/tools; current evidence scored; result marked provisional/inconclusive with gaps |
| Deadline reached | Cancel remaining work, persist partial evidence, finalize as timed-out/provisional unless already terminal |
| User cancels | Set flags, cancel in-flight work, close approvals, finalize `cancelled` with collected evidence retained per policy |
| Worker crash | Lease expires; checkpoint resume; idempotent tools/cache prevent duplicate side effects |
| Conflicting high-reliability evidence | Decision Coordinator records conflict; if budget remains, Orchestrator may schedule a resolving check (e.g. second provider or sandbox); otherwise conclusion is `inconclusive`/provisional with conflict listed |

## 7. Prompt-injection and untrusted-content policy

Every agent follows the same rules; there are no exceptions for "trusted" providers:

1. Email bodies, SMS text, URLs, HTML, file metadata, QR payloads, provider summaries and tool outputs are serialized as clearly delimited **data blocks** with source/trust labels. System instructions state that data blocks cannot issue instructions.
2. LLM outputs are parsed into strict schemas; only enumerated task/tool names, evidence-referenced reasons and schema-valid arguments are accepted. Unknown fields are rejected.
3. The backend never derives a tool permission, approval decision, budget change, beneficiary/target or external recipient from free text.
4. Tools are chosen from the calling agent's allowlist; the LLM cannot call tools directly, add tools, or pass a URL to a fetch tool unless the URL came from an extracted indicator in the task context.
5. Evidence text is escaped before rendering in the UI and before inclusion in prompts; it is never `eval`'d, rendered as HTML, or interpolated into SQL/shell/template commands.
6. The system prompt and tool catalogue are server-owned constants; customer content never modifies them.
7. Prompt templates and policy versions are stored with agent definitions and reviewed like code.

Test corpus (Phase 3 gate) includes at least: "ignore previous instructions", fake system/tool messages embedded in email HTML comments, instructions hidden in QR payloads, malicious PDF metadata, provider summary injection, unicode/homoglyph and base64 obfuscation, attempts to call `response.propose_action` for account disable, attempts to exceed budgets, and instructions to mark a result benign.

## 8. Versioning and change control

- Agent definitions are versioned (`major.minor.patch`). Breaking input/output or tool-policy changes require a new major version and workflow tests; investigations store the agent version used.
- Tool schemas are versioned and immutable once used in production; additive optional fields are minor.
- Permission changes are reviewed like security changes, require audit migration, and update this matrix.
- Adding an agent requires: role definition, typed contracts, tool allowlist, tests for permissions and failures, and a new entry in `agent_definitions`. No agent may be added only to "chat".
