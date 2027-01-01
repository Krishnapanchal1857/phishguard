# Runbook: Tenant isolation / RLS violations

**Alerts:** `PhishGuardRlsContextErrors`, `PhishGuardTenantIsolationViolation`

**Severity:** critical (must stay at zero)

## What the alerts mean

- `phishguard_rls_context_errors_total`: an operation ran without a valid
  organisation context, or the database rejected a query because the RLS
  session variable was missing/invalid.
- `phishguard_tenant_isolation_violations_total`: an application-level
  indicator fired — e.g. a cross-organisation access check failed, a requested
  object belonged to another tenant, or a cache key/URL was found scoped to the
  wrong organisation.

Both are treated as potential cross-tenant data exposure (P0/P1 severity
depending on confirmation) and must be zero. A single increment requires
triage; do not silence the alert.

## Immediate containment (first 15 minutes)

1. Acknowledge and open an incident channel. Page the security on-call and the
   backend owner.
2. Identify the route/handler and organisation IDs involved from structured
   logs/traces (IDs only — never copy user content into the incident channel).
3. If the violation indicates **active data exposure**:
   - disable the affected endpoint/feature via configuration/feature flag or
     ingress rule (block only the route, not the whole service, if possible);
   - if the bug is general, take the API out of rotation and serve 503 from the
     ingress while investigating; keep audit logging intact.
4. Preserve evidence: relevant audit-log rows, deployment version, query
   fingerprints, trace IDs. Do not modify or delete audit records.

## Investigation

- **RLS context errors** are often fail-closed: the query was rejected before
  returning data. Find where the session variable was not set:
  - background tasks / workers missing `SET LOCAL app.current_org_id`;
  - connection pool reuse without resetting context;
  - migration scripts using the app role instead of the migration role;
  - a code path bypassing the repository layer.
- **Isolation violations** may indicate fail-open behaviour. Review the
  repository/query for the affected handler and confirm every query filters by
  organisation *and* relies on RLS as defence in depth. Check cache keys,
  object-storage keys and signed URLs include the organisation scope.
- Verify the database role used by API/worker is **not** superuser and has
  `NOBYPASSRLS` (RLS is ignored for table owners unless `FORCE ROW LEVEL
  SECURITY` is set, and bypass roles skip it entirely).
- Check whether a recent migration changed policies (`ENABLE`/`FORCE ROW LEVEL
  SECURITY`, policy `USING`/`WITH CHECK` clauses).

## Remediation

- Deploy a fix with a regression test reproducing the missing/wrong scope.
- Rotate any credentials or signed URLs that may have been exposed to the wrong
  tenant; invalidate cached objects for affected tenants if needed.
- If user data was actually disclosed, follow the organisation's breach
  notification process and legal/privacy counsel direction. Document which
  tenants, what data categories, and the time window.

## Close-out

- Alerts at zero, fix verified with audit-log evidence, and a post-incident
  review with concrete control improvements (tests, lint rules, RLS policy
  checks in CI).
