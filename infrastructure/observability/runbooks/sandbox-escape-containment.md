# Runbook: Sandbox crash loop, SSRF attempts and sandbox-escape containment

**Alerts:** `PhishGuardSandboxCrashLoop`,
`PhishGuardSandboxJobFailureRateHigh`, `PhishGuardSsrfBlockedSpike`

**Severity:** warning (crash loop, failures, SSRF spikes) — escalate to critical
if containment is required

## Architecture reminder

- Sandboxes (`sandbox-fetch`, `sandbox-file`, `sandbox-qr`) run in a dedicated
  namespace (`phishguard-sandbox`), on a tainted node pool, with UID/GID
  `10002`, read-only root filesystem, all capabilities dropped, no service
  account token and **no credentials or data-store access**.
- NetworkPolicy is default-deny. Only `api`/`worker` pods may connect on
  8100/8200/8300. `sandbox-file` and `sandbox-qr` have no egress at all;
  `sandbox-fetch` may resolve DNS and reach only the allowlisting egress proxy
  (TCP 3128) — the current fetcher does not implement proxy protocol, so this
  is fail-closed until a transparent egress gateway or fetcher proxy support is
  in place. See `infrastructure/cloud/README.md` §6.
- Plain containers are **not** sufficient for deep file detonation; that must
  run in a microVM/gVisor-class deployment.

## SSRF blocked spike (warning)

1. SSRF-blocked events are a normal control working. A spike can be:
   - a user testing internal URLs (expected, rate-limited);
   - a campaign probing `169.254.169.254`, loopback, RFC1918, IPv6 tricks,
     redirects to private ranges, non-standard ports, DNS rebinding attempts;
   - a regression in the fetcher (e.g. a new redirect path bypassing checks).
2. Review `phishguard_ssrf_blocked_total` by reason label only. **Do not log
   or paste raw target URLs**; use investigation IDs to correlate.
3. If a single organisation dominates, apply tenant rate limits / temporary
   suspension of URL scans per policy and notify the tenant admin.
4. If blocks coincide with a deploy, compare the fetcher version and re-run the
   SSRF test suite (loopback, RFC1918, metadata, IPv4-mapped IPv6, redirects to
   private IPs, DNS rebinding) before continuing the rollout.

## Sandbox crash loop / job failure rate (warning)

1. Check which sandbox and the termination reason:
   `kubectl -n phishguard-sandbox get pods -o wide` and
   `kubectl -n phishguard-sandbox describe pod <pod>` (OOMKilled, exit code,
   readiness failures).
2. Confirm resource limits and node capacity on the sandbox pool; scale
   sandbox replicas if it is pure saturation.
3. If one artifact class reliably crashes a sandbox, the investigation result
   must show a **coverage gap / failed analysis**, never a clean verdict.
   Preserve only a hash/ID for debugging per retention policy; do not copy the
   artifact into tickets.
4. Verify the sandbox services are unauthenticated-open only in the accepted
   baseline: if the cluster network is shared with untrusted workloads, revisit
   the decision and introduce a narrowly scoped caller token (deployment
   contract §6).

## Suspected sandbox escape / compromise (escalate to critical)

Indicators: sandbox pod attempting connections to data stores, Kubernetes API,
cloud metadata, other sandbox pods, unexpected processes or binaries, network
policy deny logs from a sandbox source, host-level anomalies on the sandbox
node pool, or a container runtime advisory affecting the sandbox stack.

**Contain first:**

1. Isolate the node pool: cordon the sandbox nodes (`kubectl cordon <node>`),
   then scale the affected sandbox Deployment to zero
   (`kubectl -n phishguard-sandbox scale deployment/phishguard-sandbox-fetch
   --replicas=0`, similarly file/qr) to stop new work.
2. Preserve forensic evidence before deleting pods (node image/snapshot per
   cloud provider process; pod logs; audit logs). Do not run untrusted
   binaries on the node to "see what happened".
3. Apply a deny-all NetworkPolicy egress+ingress to `phishguard-sandbox`
   (default-deny already exists; confirm CNI enforcement and add temporary
   explicit deny rules at the cloud firewall/VPC layer as well).
4. Verify the data plane was not reached:
   - PostgreSQL/Redis/S3 access logs and audit logs for the affected window;
   - NetworkPolicy/CNI flow logs for sandbox sources;
   - confirm sandboxes had no credentials mounted (they should not).
5. Rotate any credentials that could possibly have been reachable from the
   node or cluster network (see `key-rotation.md`) — start with
   `INTERNAL_SERVICE_TOKEN`, database credentials, `S3_*`, provider keys, and
   review JWT signing keys.
6. Notify security on-call and incident commander. Treat as a security
   incident; involve legal/privacy if tenant data may have been exposed.

**Eradicate and recover:**

- Identify the root cause (fetcher validation bypass, file parser RCE in a
  sandbox library, runtime/kernel vuln, misconfigured NetworkPolicy/CNI).
- Patch libraries/runtime or move deep analysis to microVM/gVisor isolation
  before re-enabling.
- Rebuild nodes from a clean image; do not reuse the affected nodes for
  sandbox workloads.
- Re-enable sandboxes gradually, watching deny logs and job failure ratio.

## Close-out

- Root cause fixed, nodes replaced, credentials rotated, network policy verified
  by an egress test (metadata, RFC1918, internet-direct all denied).
- Post-incident review and updated threat-model controls.
