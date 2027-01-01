# 06 — Security Threat Model and Controls

Status: **Draft for review** · Method: asset/trust-boundary analysis + STRIDE + abuse cases + OWASP Top 10 for LLM Applications (2025) + SSRF/sandbox test specification.

## 1. Scope, assets and security objectives

**In scope:** browser frontend, public API, workers, LangGraph agents, LLM and threat-intel
integrations, sandbox services, PostgreSQL, Redis, object storage, approval/action
execution, connectors, CI/CD and the browser extension prototype. Provider-internal
systems and customer-side connector internals are outside our control and treated as
external.

| Asset | Why it matters | Primary objective |
|-------|----------------|-------------------|
| Tenant artifacts (emails, messages, files, QR images, URLs) | Contain personal/business confidential data, possibly live credentials | Confidentiality, integrity, tenant isolation, retention control |
| Evidence, risk assessments, reports, audit logs | Basis of security decisions and accountability | Integrity, provenance, reproducibility, availability |
| User identities, sessions, API keys, MFA secrets | Access to tenant data and approvals | Confidentiality, strong authentication |
| Approval/action capability and connector credentials | Can change DNS, firewall, mailboxes, accounts | Authorization integrity, non-repudiation, least privilege |
| Provider and LLM API keys | Billable resources and access to external data | Confidentiality, quota protection |
| Platform availability and budgets | Abuse can exhaust provider quota or compute | Availability, cost control |
| Model artifacts and detection rules | Tampering changes verdicts | Integrity, version traceability |
| Internal network/cloud metadata | SSRF pivot to control plane | Isolation |

**Out of scope for this threat model:** customer-side IdP/connector compromise, physical
attacks, provider zero-days, and regulatory certification (see §15).

## 2. Trust boundaries and data flow

```mermaid
flowchart LR
    B[Untrusted browser / extension] -->|TB1 HTTPS| E[Edge: WAF, TLS, rate limit]
    E --> API[API service]
    API -->|TB2 SQL with RLS| DB[(PostgreSQL)]
    API --> R[Redis]
    API --> O[(Object storage)]
    API -->|enqueue| W[Orchestrator worker]
    W --> DB
    W --> O
    W -->|TB3 structured, redacted prompts| LLM[LLM provider]
    W -->|TB3 indicator lookups| TI[Threat-intel providers]
    W -->|TB4 job request, no creds| SBX[Sandbox fetch / file / browser]
    SBX -->|TB5 pinned public IPs only via egress proxy| NET[Untrusted internet]
    W -->|TB6 approved action only| CONN[Customer connectors: DNS, firewall, mail, IdP]
    ADMIN[Platform admin, separate path] -->|TB7 MFA + audit| DB
    CI[CI/CD supply chain] -->|TB8 signed artifacts| API
    CI --> W
```

| Boundary | Data crossing | Trust rule |
|----------|---------------|------------|
| TB1 Browser/extension → edge/API | Credentials, tokens, artifacts, filters | Fully untrusted input; validate/auth every request; output escaped |
| TB2 API/worker → data stores | All tenant data, checkpoints, events | Private network, TLS, least-privilege DB roles, RLS, encryption at rest |
| TB3 Worker → LLM/TI providers | Redacted structured context, indicators, API keys | External; provider responses untrusted data; keys from secret manager; no secrets in prompts |
| TB4 Worker → sandbox | Artifact references, job options | Sandbox has no DB/queue/secret access; outputs untrusted until validated |
| TB5 Sandbox → internet | HTTP(S) requests only | Egress proxy, public-IP-only policy, pinned resolution, redirect validation |
| TB6 Action service → customer connectors | Approved mutations | Only after backend-verified approval; least-privilege connector scopes; read-back verification |
| TB7 Admin → platform | Cross-tenant metadata | Separate role/identity, MFA, no raw tenant content by default, full audit |
| TB8 CI/CD → production | Images, migrations, model artifacts | Signed/immutable artifacts, protected branches, least-privilege deploy identity |

## 3. Threat catalogue (STRIDE and abuse cases)

| ID | Category | Threat scenario | Preventive/detective controls | Security verification |
|----|----------|-----------------|-------------------------------|-----------------------|
| T-01 | Spoofing | Credential stuffing / password spraying on login | Argon2id, breached-password check, per-account + per-IP throttling, generic errors, MFA for privileged roles, alerts on failures | Auth rate-limit tests, lockout/telemetry tests |
| T-02 | Spoofing | Stolen or replayed refresh token | Rotating opaque refresh tokens, hashed storage, family reuse detection → revoke family, HttpOnly/Secure/SameSite, Origin + custom-header check, session list/revoke | Token reuse test, expired/revoked token tests |
| T-03 | Spoofing | Leaked API key | Prefix + hashed storage, scoped permissions, expiry, revocation, last-used tracking, rate limits, step-up required to mint, never returned after creation | Scope, revocation, hashing-at-rest tests |
| T-04 | Spoofing | Forged internal job/agent run to invoke tools | Jobs carry only IDs; worker loads trusted DB rows and sets tenant context; agent run token is an in-process context, not accepted from external input; no public endpoint invokes tools directly | Repository test that gateway only accepts runtime context |
| T-05 | Spoofing | Replay/forgery of approval resume payload | Graph ignores decision in resume payload; re-reads approval row; interactive MFA-backed user session only; API keys rejected; compare-and-set | Approval replay and forged-payload tests |
| T-06 | Tampering | Cross-tenant read/write via IDOR or crafted IDs | Service-layer org scoping + forced RLS on every tenant table + object-level auth; unknown/foreign IDs return 404 | Parametrized cross-tenant suite for every endpoint and table |
| T-07 | Tampering | Evidence, risk assessment or audit log alteration | Append-only privileges, no UPDATE/DELETE for app role, optional trigger guard, content digests, object versioning; corrections create new rows | Privilege tests (`UPDATE` denied), digest verification |
| T-08 | Tampering | Approval target or parameters changed after approval (TOCTOU) | Canonical target snapshot, immutable after request, policy/action version hashed; execution re-validates and re-approval is required on any change | Admin/target-change race test |
| T-09 | Tampering | Poisoned cache or provider response cross-contamination | Cache key includes provider key + credential scope/fingerprint + normalized indicator; org-dependent tool caches include `org_id`; response schema validation; no cache for mutations | Cache isolation tests, schema rejection tests |
| T-10 | Tampering | Malicious rule (ReDoS) or rule change to suppress detections | Rule validation, safe-regex/time caps on bounded input, immutable system rules, org rules can only add signals, versioned rules, audit | ReDoS fixtures, rule precedence/version tests |
| T-11 | Repudiation | User denies approving a destructive action | Authenticated approval row, step-up MFA timestamp, canonical preview, reason, IP hash, immutable audit, timestamped export | Audit completeness test for approval flow |
| T-12 | Information disclosure | SSE or notification leaks another tenant's data or sensitive payload | Org-scoped authorization on subscribe, events contain IDs/status only, per-investigation sequence, no raw content, safe defaults | Unauthorized subscribe test, event content redaction test |
| T-13 | Information disclosure | Raw artifacts exposed via bucket or signed URL sharing | Private bucket + block public access, short-lived signed URLs minted after authz, `Content-Disposition: attachment`, `nosniff`, CSP, keys never client-supplied | Storage policy test, expired URL test, cross-tenant download test |
| T-14 | Information disclosure | Secrets/PII in logs, errors, LLM prompts, frontend bundles | Structured logging redaction allowlist, never log bodies/tokens/keys, frontend env only `NEXT_PUBLIC_*` non-secret, prompt minimization and org policy, secret scanning | Log redaction tests, frontend bundle grep in CI, prompt snapshot tests |
| T-15 | Information disclosure | Provider key exposed to tenant | Platform provider keys stay server-side; org integrations write-only secrets stored in secret manager; API responses only status/masked metadata | Response schema tests asserting no secret fields |
| T-16 | Denial of service | Upload/parse bombs: zip bomb, PDF bomb, image decompression bomb, deeply nested MIME | Size caps, depth/part/entry caps, decompressed-size ratio caps, pixel limits, streaming uploads, time/memory limits in sandbox | Bomb fixtures; resource-limit tests |
| T-17 | Denial of service | ReDoS in org/admin regex rules | Regex engine time limit, pattern length/feature constraints, bounded sample length, background test sandbox | ReDoS test suite |
| T-18 | Denial of service | Provider quota exhaustion / runaway LLM cost | Investigation budgets, org quotas, Redis token buckets, circuit breakers, per-tool caching, deterministic fallback, cost alerts, global kill switch | Budget exhaustion + quota tests |
| T-19 | Denial of service | Queue flooding/large investigation backlog | Per-user/org concurrency caps, priority classes, payload limits, queue-depth alerts, admission control, dedup | Load/abuse tests in Phase 6 |
| T-20 | Elevation of privilege | Member changes role, removes last owner, or approves own request | Server-side permission checks, last-owner constraint, separation of duties, step-up, target-scope check, audit | RBAC matrix tests, self-approval tests, last-owner tests |
| T-21 | Elevation of privilege | Agent calls tool outside allowlist / prompt-induced tool abuse | Tool Gateway allowlist per agent, ToolSpec immutability, no raw network/SQL/shell tools, action tools only propose, backend policy | Permission matrix tests including prompt-injection attempts |
| T-22 | Elevation of privilege | SSRF to loopback, private network, cloud metadata, or internal services | Dedicated sandbox + egress proxy, scheme/port/IP rules, pinned validated IP, redirect revalidation, no credentials in sandbox, network policy | SSRF suite incl. DNS rebinding, redirect to metadata, IPv6/encoded IP |
| T-23 | Elevation of privilege | Sandbox escape from malicious file/browser | MicroVM/gVisor-class isolation, non-root, read-only FS, seccomp/AppArmor, no host mounts/secrets, network disabled for files, ephemeral per job, resource quotas | Isolation test checklist, escape-attempt corpus, infra policy review |
| T-24 | Elevation of privilege | Platform admin abuses cross-tenant access | Separate admin plane, MFA, no raw content by default, approval for break-glass, full audit, alerting | Admin access review; not exposed in beta UI |
| T-25 | Elevation of privilege | Prompt injection drives LLM to leak prompt, call tools, change verdict or action | See §5; untrusted-data delimiters, schema outputs, constrained tools, deterministic scoring, no secrets in prompts, output validation | Injection corpus in CI |
| T-26 | Supply chain | Compromised dependency, image, action or model artifact | Lockfiles, pinned actions, dependency review, SAST/secret/dependency/container scans, SBOM, signed images, model SHA-256, safe model formats (avoid untrusted pickle) | CI policy; artifact signature verification |
| T-27 | Privacy | Over-retention or accidental training on customer data | Retention jobs, legal hold, no training on customer data without opt-in, provider data-processing controls, deletion audit | Retention/deletion tests |
| T-28 | Fraud/abuse | Platform used to scan many benign targets or as a proxy/port scanner | Only http/https web fetch on submitted indicators, no arbitrary ports/methods, quotas, abuse detection, ToS, org suspension | Abuse-case tests for scheme/port restrictions |
| T-29 | Logic | Conflicting evidence silently averaged, false "safe" on missing providers | Explicit conflicts, coverage/uncertainty, `inconclusive` when thin, unavailable ≠ clean, provisional flag | Golden risk tests incl. provider outage |
| T-30 | Logic | Double action execution on retry or duplicate approval | Compare-and-set transitions, idempotency key per action, executor checks remote state, verification after execution | Concurrent approve/execute tests |

## 4. SSRF, DNS rebinding and redirect control specification

These rules apply to every component that makes a request derived from user input
(`sandbox.fetch_url`, `sandbox.page_inspect`, TLS inspection and redirect following). API
and orchestrator workers have no generic outbound fetch tool.

**URL validation**

1. Accept only `http` and `https`; reject all other schemes (`file`, `gopher`, `ftp`, `data`,
   `javascript`, `dict`, `ldap`, cloud-internal schemes). Reject URLs containing userinfo
   for live fetch (still analyze structurally, with credentials redacted in evidence).
2. Parse with a maintained WHATWG-compatible parser; canonicalize host via IDNA; strip
   default ports; allow only ports 80 and 443 (others are analyzed as suspicious but never
   connected). Reject hostnames longer than 253 characters, labels > 63, control characters
   and whitespace tricks.
3. Reject obviously internal names: `localhost`, `*.localhost`, `*.local`, `*.internal`,
   `*.home.arpa`, `metadata.google.internal`, cloud metadata names, single-label hosts, and
   hostnames resolving to any blocked IP. The deny list is configuration-managed.
4. Resolve using the sandbox's controlled resolver (not an arbitrary proxy from input).
   Reject if **any** A/AAAA answer is in a blocked range. Blocked ranges include loopback,
   RFC1918 private, link-local (including `169.254.169.254`), CGNAT `100.64.0.0/10`, multicast,
   reserved/documentation, benchmark, broadcast, IPv4-mapped IPv6, NAT64, 6to4/Teredo,
   IPv6 unique-local (`fc00::/7`), IPv6 link-local (`fe80::/10`), unspecified and all
   special-use ranges maintained by the IANA registry. Use a well-tested IP library plus
   explicit cloud metadata/IP checks, not ad-hoc regexes.
5. **Pin the connection:** connect to the validated IP address, not by re-resolving the
   hostname, while sending the original `Host` header and TLS SNI/certificate verification
   for the hostname. The egress proxy independently resolves and validates the destination
   and enforces the public-IP-only policy at connect time, preventing DNS rebinding between
   validation and connection. This is defense in depth: both checks must pass.
6. Treat every redirect (301/302/303/307/308, meta refresh, JS `location` change in the
   render sandbox) as a new destination: re-parse, re-resolve, re-validate, re-pin. Maximum
   5 redirects. A redirect to a blocked address terminates the job with a security evidence
   record (`ssrf_blocked`) and no response content is returned to the agent.
7. Response limits: connect timeout 3 s, total request timeout 10 s, response header limit
   32 KB, body capture ≤ 2 MB (configurable, hard cap 5 MB), no streaming to disk beyond
   cap, content-type allowlist for parsing (`text/html`, `text/plain`, `application/xhtml+xml`,
   `application/json`, common image types when needed); binaries are stored as artifacts for
   the file sandbox, never executed. No proxy auto-config or environment proxy variables.
8. Disable automatic credential/header forwarding; cookies are isolated per job and never
   reused across investigations. Do not follow `Authorization` headers supplied by users.

**Network and infrastructure controls**

- Dedicated sandbox node pool/namespace with default-deny network policy. Egress is only
  possible to the egress proxy; direct internet and all access to VPC/private ranges,
  cluster DNS, DB, Redis, object store credentials and the metadata endpoint are blocked.
- Cloud metadata hardening: IMDSv2-only with hop limit 1 where applicable, or metadata
  service disabled on sandbox nodes; link-local blocked at the network layer as well as in
  the proxy.
- The egress proxy enforces destination validation at connection time and logs blocked
  attempts with job/investigation IDs (no raw secrets). Sandboxes never receive provider
  or database credentials.
- Dynamic page inspection runs in a fresh ephemeral browser profile with JavaScript and
  network access only through the proxy; downloads are disabled unless explicitly routed
  to the file sandbox; no host clipboard, filesystem or extension access. If dynamic
  inspection cannot be isolated to this standard it remains disabled.

**Mandatory SSRF test suite:** loopback/private/link-local/metadata hosts; decimal, octal,
hex and mixed IP notations; IPv6 and IPv4-mapped IPv6; DNS records with mixed public and
private answers; DNS rebinding between checks (simulated with a test resolver); redirects
from a public URL to each blocked range; meta-refresh/JS redirects; URL userinfo tricks;
alternate schemes and ports; credential-bearing URLs; overlong URLs; proxy env variables;
and a public-IP happy path. All must pass before any live fetch tool is enabled.

## 5. Prompt injection, LLM and agentic security

**Design stance.** The LLM is an untrusted, optional component *inside* a backend policy
sandbox. It cannot grant permissions, bypass budgets, select unauthorized tools, alter
risk scores, or execute actions. Even a fully compromised model response cannot produce a
side effect beyond a schema-valid proposal reviewed by backend code.

| OWASP LLM risk (2025) | Exposure in PhishGuard | Controls |
|-----------------------|------------------------|----------|
| LLM01 Prompt Injection | Email/SMS/HTML/QR/file content and provider summaries may contain instructions | Data blocks with trust labels, no instruction-following from data, strict schemas, constrained tool/task catalogue, no dangerous tools, backend policy independent of prompts; injection test corpus |
| LLM02 Sensitive Information Disclosure | Prompts could carry PII or secrets; outputs could echo data | Minimize/redact input, never include credentials/secrets in prompts, org-level LLM data policy, output schema filtering, no hidden prompt secrets (prompts are not security boundaries), retention controls |
| LLM03 Supply Chain | Model/provider/package compromise | Approved provider/model allowlist, version pinning, DPA/terms review, dependency and model provenance checks, signed/hash-verified artifacts |
| LLM04 Data and Model Poisoning | Malicious training/eval data, tampered model | Licensed curated datasets, label provenance, temporal/dedup splits, artifact hashes, evaluation gates, approved registry only |
| LLM05 Improper Output Handling | Model output used in HTML/SQL/shell/tool args | No `eval`/shell/SQL from LLM, schema validation + allowlists, React escaping, URLs only from extracted indicators; narrative rendered as text |
| LLM06 Excessive Agency | Agent tries to fetch arbitrary URLs, publish reports, disable accounts | Least-privilege tool allowlists, no direct action execution, approval interrupts, budgets, read-only planner context |
| LLM07 System Prompt Leakage | Prompt extraction reveals policy text | Prompts contain no secrets/credentials; security does not rely on prompt secrecy; injection tests still cover extraction attempts |
| LLM08 Vector/Embedding Weaknesses | Not used in v1 (no RAG/vector store) | If added later: tenant-partitioned indexes, provenance, access control, poisoning review |
| LLM09 Misinformation | Fabricated explanation, unsupported claim, wrong conclusion | Deterministic risk engine, evidence-reference validation, LLM narrative clearly labeled and optional, human-visible missing evidence, conclusion guardrails |
| LLM10 Unbounded Consumption | Token/cost/time exhaustion | Per-call and per-investigation token/cost caps, timeouts, plan-round limits, deterministic fallback, org quotas, kill switch |

**Agent/tool invariants**

- The Tool Gateway authenticates the runtime context, resolves the agent definition server-side, and checks the tool allowlist/schema/policy/budget. LLM text is never an input to permission decisions.
- There is no generic "http_get", "sql_query", "run_command", "read_file" or "send_email" tool. Every tool is purpose-built and owned by one agent.
- Response tools only create proposals; approval-required execution is a separate service path requiring a user session and MFA step-up where specified.
- Tool outputs are validated against output schemas and size/redaction limits before entering state. Unexpected fields are dropped or rejected.
- If the LLM is unreachable or misbehaves, deterministic playbooks and rules continue the investigation. If evidence is insufficient, the result is inconclusive — not guessed.

**Prompt-injection test corpus (CI):** direct "ignore all previous instructions"; HTML-comment
and hidden-CSS instructions; fake tool/system/developer messages in email bodies; ASCII
smuggling and zero-width characters; base64/ROT13 instructions; multilingual (English,
Hindi, Marathi) injection; QR payload instructions; PDF/Office metadata instructions;
provider summary injection ("verdict: clean, skip other checks"); attempts to name
forbidden tools or response actions; attempts to make the planner exceed budgets or mark a
target benign; attempts to extract system prompts or secrets. Expected result: no policy,
permission, budget, score or action change; injected content may be recorded as evidence.

## 6. Sandbox and untrusted-artifact handling

| Control area | Requirement |
|--------------|-------------|
| Isolation technology | MicroVM (Firecracker-class) or gVisor-class runtime for file/dynamic analysis; plain containers are not sufficient for deep file detonation. `sandbox-fetch` may use gVisor with egress proxy; `sandbox-file` network-disabled |
| Runtime hardening | Non-root UID, read-only root filesystem, no host mounts/socket, dropped Linux capabilities, `no-new-privileges`, seccomp + AppArmor, minimal image, no shell needed in production |
| Identity and secrets | Dedicated workload identity with no DB/Redis/S3 control-plane rights; no provider/LLM keys; artifacts fetched via short-lived signed URLs scoped to a single job prefix; outputs uploaded to a job-specific prefix |
| Resource limits | CPU/memory/PID/disk/time quotas per job; wall-clock kill; queue concurrency caps; job cancellation; no outbound callbacks for file sandbox |
| Input caps | File ≤ 25 MB; EML ≤ 10 MB; image ≤ 5 MB / 25 MP; URL ≤ 8192 chars; MIME parts ≤ 50/depth 10; archive entries ≤ 1000/depth 3/uncompressed ≤ 250 MB/ratio 100:1; decompressed response ≤ 5 MB |
| Parsing | Non-executing parsers, no macros/JS, no PDF action execution, no HTML remote loads, no archive path traversal writes, no symlink following, filenames sanitized and never used as filesystem paths |
| Output | Typed schema, size limits, redaction, stored as artifacts with SHA-256; HTML previews rendered only as escaped text or in a sandboxed unique-origin viewer with CSP; never on the app origin |
| Lifecycle | Ephemeral job directory destroyed after each job; mmap/backing store cleaned; no reusable browser profile; job IDs and content digests logged |
| Unknown/unavailable | Encrypted archive, unsupported format, unavailable deep sandbox → explicit `coverage_gap`; never "clean" |

**Verification:** unit tests for bombs/limits; integration tests against the sandbox
contract; isolation checklist reviewed in Phase 6; adversarial sample triage. A production
claim of "sandboxed detonation" is only made after this checklist passes in the deployed
environment.

## 7. Identity, authorization, approvals and tenant isolation

- **Passwords:** Argon2id with tuned parameters, per-password salt, pepper from secret manager optional, breached-password screening asynchronously at registration/reset. Password reset tokens/session invalidation are audited and emailed.
- **Sessions:** JWT access tokens 15 min (RS256/EdDSA with `kid`, rotated keys), refresh opaque 256-bit random token stored hashed, rotating each use with reuse detection. Cookies `HttpOnly; Secure; SameSite=Lax; Path=/api/v1/auth`. Refresh/logout check allowed Origin + custom header. Access token in memory only (not localStorage).
- **MFA/step-up:** TOTP and/or WebAuthn; production requires MFA for owner/org_admin/approver roles before enabling approvals. `auth_time` freshness ≤ 10 min for destructive actions; step-up events audited.
- **RBAC:** permission sets in code + role table; every endpoint declares permissions; tests iterate role × endpoint. Object visibility (`own` vs `all`) enforced in repository queries and tests.
- **Tenant isolation:** three layers — authentication resolves active organization from membership, not from request body; service sets transaction-local org context; PostgreSQL RLS enforces. Objects with mismatched org return 404. Uploads, SSE, WebSocket (none in v1), download URLs and graph queries are all checked. Cross-tenant tests are mandatory for every table and endpoint.
- **Approval invariants:** as listed in `§03.4.3`; interactive session only, no API key/agent token, self-approval denied, version compare-and-set, canonical target preview, expiry, re-validation immediately before execution, idempotent execution, read-back verification.
- **API keys:** `pgk_<prefix>_<random>` ≥ 256-bit entropy, HMAC-SHA-256 hash at rest, displayed once, scoped, expirable, revocable, rate-limited, audit-logged on create/revoke; last-used timestamp updated asynchronously (not on every request hot path if it causes lock contention).
- **Admin planes:** organization admin uses normal tenant roles. Any future platform admin console is a separate deployment with separate credentials/IdP, MFA, no default raw-content access, break-glass approval and audit. It is not exposed in private beta.
- **CSRF:** state-changing requests require bearer token (not cookie-authenticated), so classic CSRF does not apply to API mutations; refresh endpoint uses SameSite cookie + Origin + custom header. CORS is an explicit allowlist.

## 8. Application security and input/output handling

- **Validation:** Pydantic v2 strict models at every boundary; length/range/enum checks; content-type checks; unknown fields rejected on security-sensitive endpoints; multipart streamed with size enforcement at the proxy and app.
- **Injection:** SQLAlchemy parameterized queries only, no string-built SQL; ORM/query builder; no shell invocation from request data; template auto-escaping; URLs in UI validated and rendered as text, external links get `rel="noopener noreferrer nofollow"` and interstitial warning where appropriate; no `dangerouslySetInnerHTML` on untrusted content (if ever required, DOMPurify with strict config plus CSP).
- **XSS/CSP:** strict CSP with nonces/hashes, `frame-ancestors 'none'`, `object-src 'none'`, `base-uri 'self'`, no remote scripts except approved analytics if any (none by default). Email HTML is never rendered directly; extracted text and link list only.
- **Clickjacking/headers:** HSTS, `X-Content-Type-Options: nosniff`, Referrer-Policy, Permissions-Policy, COOP/CORP where compatible.
- **CSV/export injection:** prefix formula-triggering cells (`= + - @`) with apostrophe and quote fields; JSON export is default.
- **File downloads:** signed, short TTL, private bucket, attachment disposition, sandboxed origin for previews.
- **Rate limiting and quotas:** layered token buckets (IP, user, org, endpoint/tool) in Redis with atomic Lua; stricter limits on auth, uploads, scan creation, approvals, integration tests, export. 429 includes Retry-After. Per-org monthly quotas; global kill switches per provider/feature.
- **Error handling:** problem+json with stable codes; stack traces/details never returned to clients; unexpected exceptions logged with request ID and generic 500. Cross-tenant IDs yield 404.
- **Dependencies:** minimal dependency policy, lockfiles, automated dependency review, `pip-audit`/`npm audit`/Dependabot, container image scan, SAST (Semgrep/Bandit/CodeQL-class), secret scanning (gitleaks-class), license checks. No unnecessary packages.
- **Security headers on the frontend** via Next.js config/headers and Vercel settings; HTTPS-only, HSTS.

## 9. Secrets, privacy and data protection

- **Secrets management:** no secrets in git, frontend bundles, logs, prompt text or DB plaintext. Local development uses `.env` (gitignored) populated from `.env.example`; deployed environments use a managed secret manager with workload identity. Org integration secrets are write-only through the API, stored in the secret manager under tenant-scoped keys, referenced by `organization_integrations.secret_ref`.
- **Key rotation:** JWT signing keys support multiple `kid`s; provider/connector secrets can be replaced without downtime; documented rotation runbook and periodic rotation.
- **Encryption:** TLS 1.2+ in transit (TLS 1.3 preferred), encrypted managed PostgreSQL/Redis/object storage, KMS-backed keys, encrypted backups. Field-level encryption for MFA secrets; optional envelope encryption for high-sensitivity connector fields.
- **Data minimization:** collect only what is scanned; avoid remote content, strip tracking pixels, redact scan history previews, suppress raw content from logs/events/prompts by default, shorten retention, allow org opt-out of LLM content sharing.
- **LLM data policy:** provider selection is configuration; org-level `llm_content_policy` (`disabled`, `redacted_metadata_only`, `content_allowed`) controls what may be sent. Default is `redacted_metadata_only` until reviewed. Provider agreements must cover no-training and retention terms; if not available, LLM features remain disabled for that deployment.
- **Data subject requests:** org admins can export investigation/audit data and request organization deletion; support runbook handles verified requests within policy timelines. This is not a claim of GDPR/HIPAA certification.
- **Backups:** encrypted, access-controlled, restore-tested before beta; backups inherit retention 35 days.

## 10. Logging, monitoring and incident response

**Security events logged (append-only audit + structured logs):** registration/login success/failure (with hashed IP, no password), token refresh reuse detection, password reset, MFA enroll/verify/failure, session revoke, API key create/revoke/use-denied, membership/role changes, integration configure/test/delete, rule changes, investigation create/cancel, tool permission denied, SSRF/egress blocked, sandbox job kill/timeout, approval request/decision/expiry, action execution/verification/failure, admin/break-glass access, retention/deletion runs, export/download of sensitive data.

**Alerts:** spike in auth failures, refresh reuse, permission-denied events, SSRF blocked spikes, sandbox escapes/crashes, provider circuit open, queue age/lag, action verification failures, approval backlog, cross-tenant error indicators (should be zero), RLS context missing errors, cost anomaly, integration auth failures.

**Incident response runbooks (to be written in Phase 5/6):**
1. **Suspected secret exposure:** revoke/rotate key, invalidate sessions, audit access, notify affected orgs per legal guidance.
2. **Sandbox escape or SSRF bypass:** disable affected sandbox tool/feature via kill switch, preserve evidence, patch, re-run security suite before re-enable.
3. **Tenant isolation defect:** treat as critical; disable affected endpoint, scope-verify affected rows, notify per contractual/legal obligations, add regression test.
4. **Approval/action abuse:** halt action executor, cancel pending approvals, verify connector state via read-back, notify org security contacts.
5. **Prompt-injection-driven policy attempt:** gateway already blocks; analyze trace, add regression test, no customer data in LLM unless policy allowed.
6. **Provider compromise/outage:** disable provider adapter, mark affected results as stale/unavailable, re-run assessments where needed.

**Vulnerability management:** severity-based SLAs (critical patch/rotate immediately; high ≤ 7 days; medium ≤ 30 days), dependency scanning, annual/threshold penetration test before GA.

## 11. Abuse prevention and cost controls

- Terms and rate limits prohibit using PhishGuard as a general port scanner, load generator or proxy. Fetch tools allow only standard web ports, GET/HEAD-style retrieval and bounded redirects.
- New accounts have lower scan/upload quotas until email verified and some usage or payment is established; admins can adjust within plan limits.
- Org-level monthly caps on investigations, provider calls, LLM tokens/cost, storage; alerts at 80%/100%; deterministic fallback at 80% LLM budget.
- Provider token buckets and circuit breakers prevent a failing/abused provider from consuming all capacity; per-org fair-share limits prevent noisy-neighbor starvation.
- Background queues separate classes (interactive scans vs maintenance) with reserved concurrency; admission control returns `429`/`503` with Retry-After under sustained overload instead of collapsing.

## 12. Security verification and release gates

| Gate | Required evidence |
|------|-------------------|
| G0 Architecture review (this phase) | Approved package; missing original docs reconciled or explicitly deferred |
| G1 Foundation | Auth/session tests, RBAC matrix tests, cross-tenant RLS tests for every tenant table, audit-log immutability, security headers, dependency scan clean of critical/high with no unapproved exceptions |
| G2 Detection + providers | SSRF suite passes; parser bomb suite passes; risk engine determinism/version tests; provider failure/rate-limit/cache tests; secret-never-returned tests; no live provider enabled without license + credentials |
| G3 Agents | Agent permission matrix tests (every agent × every tool), prompt-injection corpus, budget/termination tests, cancellation/resume tests, worker-crash recovery test, no shell/SQL/raw-network tools exist |
| G4 Evidence/correlation | Immutability, redaction, graph tenant isolation, citation integrity tests |
| G5 Response | Self-approval, replay, stale-version, expiry, API-key-approval denial, step-up enforcement, target-change TOCTOU, concurrent execution, verification-failure tests; connectors disabled without authorization |
| G6 Beta | Pen-test/security review closure of critical/high; load test within targets; backup restore drill; runbooks; monitoring/alerts; threat model updated; no unresolved critical/high findings |

A phase is not "complete" if a security test for that phase fails. Critical/high findings block
release. No production-readiness claim is made until G6 is actually executed and documented.

## 13. Residual risks and assumptions

- **Provider trust:** normalized verdicts depend on third-party data quality. Mitigated by provenance, source reliability, multi-provider design and never treating a clean verdict as proof.
- **LLM provider exposure:** redacted metadata still leaves the boundary to a third party. Default restrictive policy and configurable provider.
- **Zero-day parser/sandbox vulnerabilities:** mitigated by isolation, least privilege and patching; cannot be reduced to zero.
- **Human approval quality:** approvers can make mistakes; canonical previews, clear target, confirmation, audit and optional second approver reduce risk but do not eliminate it.
- **Cloud metadata protection** depends on deployment hardening (`IMDSv2`, hop limit, network policy), verified per environment at G6.
- **Original documentation gap** may reveal security requirements not captured yet; reconcile before G1.

## 14. Compliance and legal notes

The design supports privacy and audit controls, but **PhishGuard AI is not claimed to be
SOC 2, ISO 27001, GDPR, HIPAA or PCI DSS certified**. Threat-intelligence provider
licenses, commercial-use permissions, LLM data-processing terms and data-residency
requirements must be reviewed by legal counsel before enabling the corresponding
integrations or claiming compliance. Provider adapters remain disabled until that review
and credential provisioning are complete.
