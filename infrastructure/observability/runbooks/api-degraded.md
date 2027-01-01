# Runbook: API degraded or error rate / latency alert

**Alerts:** `PhishGuardApiHighErrorRate`, `PhishGuardApiLatencyP95High`

**Severity:** critical (error rate) / warning (latency p95)

## Symptoms

- More than 5% of API responses are 5xx for 5 minutes, or
- API p95 latency is above 1 s for 10 minutes, or
- Users report failed scans, login errors or slow pages.

## First 5 minutes

1. Acknowledge the alert and open the **PhishGuard Overview** dashboard. Check the
   "API error ratio by status class" and "API p95 latency" panels to see whether
   this is an API-wide failure or a single route/status.
2. Confirm the scope from logs (structured JSON logs, request IDs only — never
   raw URLs, tokens or message bodies):
   - All routes failing → database, Redis or a bad rollout.
   - One route failing → recent deploy, provider call or sandbox call.
   - 429s dominating → rate limiting engaged (possibly abuse; see `auth-abuse.md`).
3. Check dependencies: `pg_up`, `redis_up`, database connection saturation,
   and the `phishguard-api` / `phishguard-workers` scrape targets in Prometheus.
4. Check recent changes: last image rollout (`kubectl -n phishguard rollout
   history deployment/phishguard-api`), ConfigMap/Secret rotations, migrations.

## Diagnosis by signal

| Signal | Likely cause | Action |
|--------|--------------|--------|
| 5xx spike starting at a rollout | Bad image/config | `kubectl -n phishguard rollout undo deployment/phishguard-api` (only if the schema is backward compatible; see §Rollback) |
| 5xx only on write endpoints | DB connection pool exhausted, disk/locks, Postgres down | Check PostgreSQL logs and connections; follow `database-restore.md` if `pg_up == 0` |
| p95 up, low errors | DB slow queries, Redis latency, worker backlog on sync paths | Compare with queue depth panels; scale API/worker via HPA or manual `kubectl scale` |
| 401/403 spike only | Auth outage or key rotation mistake | Check `AUTH_JWT_PUBLIC_KEY_B64`/key IDs and `INTERNAL_SERVICE_TOKEN`; see `key-rotation.md` |
| Sandbox route errors | Sandbox pod crash loop / egress proxy down | See `sandbox-escape-containment.md` and the egress-proxy health; degrade coverage explicitly, never fake a clean result |

## Mitigation

- **Rollback:** API rollback is safe only when the migration is
  expand/contract compatible. Never roll back the database with ad-hoc
  downgrades; use PITR/restore (`database-restore.md`).
- **Scale:** `kubectl -n phishguard scale deployment/phishguard-api --replicas=N`
  within node capacity, or rely on the HPA. Worker scale-out is the first fix
  when queue lag is the cause.
- **Shed load:** keep rate limits in place; if a single tenant is flooding,
  apply platform-level WAF/rate rules (do not disable auth to "reduce load").
- **Provider failures:** if the error source is an LLM/threat-intel provider,
  follow `provider-outage.md`; deterministic analyzers must keep working and
  disabled/unavailable providers must be reported as `not_configured` or
  explicit coverage gaps.

## Communication

- Status update to internal stakeholders within 15 minutes of a critical alert:
  what is affected (URL scans, email scans, file scans, logins, dashboard),
  current mitigation, next update time.
- No raw user URLs, email content, credentials or tokens in incident channels
  or tickets.

## Verification and close-out

- Error ratio below 1% and p95 within targets for 15 minutes; queue depth
  draining; workers updating checkpoints.
- Record timeline, root cause, customer impact and follow-up items (blameless
  post-incident review within 5 business days for critical alerts).

## Rollback caveat

The previous app version must remain able to serve the previous schema. If a
destructive migration has already been applied, roll forward or restore from a
verified backup/PITR instead of rolling back images.
