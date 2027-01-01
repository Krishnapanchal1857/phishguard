# Runbook: Stuck investigations, queue backlog and worker failures

**Alerts:** `PhishGuardInvestigationQueueBacklog`,
`PhishGuardQueueOldestJobAgeHigh`, `PhishGuardQueueOldestJobAgeCritical`,
`PhishGuardInvestigationStuck`, `PhishGuardWorkerTaskFailureRateHigh`,
`PhishGuardWorkersUnavailable`, `PhishGuardRedisDown`,
`PhishGuardToolFailureRateHigh`, `PhishGuardAgentFailureRateHigh`

**Severity:** critical (workers unavailable, Redis down, queue age > 7 min) /
warning (backlog, failure rates, stuck investigations)

## What healthy looks like

- URL quick scan: p50 < 20 s, p95 < 60 s.
- Email / QR / file scans: p95 < 3 min.
- Celery queues `investigations`, `actions`, `maintenance` drain continuously;
  the oldest pending job is typically seconds old.
- Progress is **checkpointed**: workers persist checkpoints, statuses and
  partial results so a lost task can resume or be cancelled without losing
  captured evidence.

## Triage order

1. **Is Redis reachable?** `redis_up == 0` → broker, result backend, rate
   limits and SSE fan-out are all affected. Check managed Redis status,
   TLS/auth credentials and private endpoint routing. Do not provision a local
   Redis as a prod substitute. When Redis returns, expect a burst of requeued
   tasks.
2. **Are workers running and registered?**
   - `kubectl -n phishguard get pods -l app.kubernetes.io/name=worker`
   - `kubectl -n phishguard logs -l app.kubernetes.io/name=worker --tail=100`
   - `kubectl -n phishguard exec deploy/phishguard-worker -- celery -A workers.celery_app inspect ping`
   - `kubectl -n phishguard exec deploy/phishguard-worker -- celery -A workers.celery_app inspect active_queues`
   If pods restart or never become ready, check image pull, Secret mounts
   (`phishguard-worker-secrets`), DB connectivity, and `--concurrency` vs
   worker memory limit.
3. **Is a queue starved or saturated?** Compare `phishguard_celery_queue_depth`
   and `phishguard_celery_queue_oldest_age_seconds` per queue.
   - `investigations` backlog → scale workers (`kubectl -n phishguard scale
     deployment/phishguard-worker --replicas=N`) up to node capacity.
   - `actions` backlog → urgent: response approval/execution is user-impacting;
     scale workers or temporarily dedicate a worker deployment with
     `-Q actions,maintenance`.
   - A single long task blocking one concurrency slot is expected; 100+ tasks
     waiting with idle workers means routing/prefetch or broker problems.
4. **Are tasks failing?** Inspect structured logs for task name, queue, and
   exception class (IDs only). Common causes:
   - Sandbox unavailable or timed out → see `sandbox-escape-containment.md`.
     Result must surface a coverage gap, never a clean verdict.
   - Provider circuit open → `provider-outage.md`.
   - Database role/permission/RLS error → check `phishguard_rls_context_errors_total`
     and follow `tenant-isolation.md`.
   - Poison message: a single artifact repeatedly crashes a worker. Identify by
     task/investigation ID (not content), mark the investigation failed with an
     explicit error and a coverage gap, and cancel remaining tasks.
5. **Stuck investigations** (`phishguard_investigations_stuck > 0`): active
   investigations whose deadlines passed their grace period. The maintenance
   queue should detect and cancel or requeue them via checkpoints. If the count
   only grows, verify the `maintenance` queue has a consumer (worker started
   with `-Q investigations,actions,maintenance`) and beat/scheduler
   configuration is healthy.

## Recovery actions

- Restarting a worker is safe: tasks are acknowledged late
  (`acks_late`) or reconciled by maintenance; in-flight work resumes from its
  last checkpoint.
- Never delete Redis keys manually to "clear" a queue without recording which
  investigations were affected; those investigations must be marked failed
  with a coverage gap and optionally re-submitted by the user.
- After an outage, verify a sample of investigations that were in-flight reach
  a terminal status (`completed`, `completed_with_gaps`, `failed`,
  `cancelled`) and report accurate coverage.

## Escalation

- Redis/data-store outage → platform/data on-call and the managed-service
  provider.
- Suspected poison artifact or sandbox compromise → security on-call,
  `sandbox-escape-containment.md`.
- After 30 minutes of critical backlog with no mitigation, notify the incident
  commander and post a status update.

## Close-out

- Backlog below threshold, oldest job age under 60 s, failure ratio under 2%
  for 30 minutes.
- Review whether autoscaling should be queue-depth driven (KEDA) and record
  follow-up actions.
