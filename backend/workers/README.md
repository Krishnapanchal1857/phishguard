# backend/workers

Planned Celery application, task definitions and recovery logic. **Status:** not started
(Phase 2–3).

Queues: `investigations` (LangGraph run/resume), `actions` (approved action execution),
`maintenance` (retention, expiry sweepers, exports, aggregates). Tasks are delivered with
IDs only; workers load trusted state from the database, set tenant context and acquire an
investigation lease before running. A recovery sweeper re-enqueues expired leases from the
latest LangGraph checkpoint. Redis is the broker, not the source of truth.
