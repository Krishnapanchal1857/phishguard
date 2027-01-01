# backend/database

Planned SQLAlchemy 2 models, tenant-scoped repositories, Alembic migrations, RLS policies,
DB role/grant setup and session helpers that set transaction-local `app.current_org_id`.
**Status:** not started (Phase 1).

Every tenant table has `org_id` + forced RLS; repositories are the only code that sets DB
context. Evidence, risk assessments, audit logs and investigation events are append-only
for the app role. Schema: `docs/04-data-model.md`. Tests run against real PostgreSQL.
