# backend/workflows

Planned LangGraph investigation workflow: versioned `InvestigationState`, nodes
(`intake`, `observe`, `plan`, `dispatch`, `collect`, `evaluate`, `decide`, `respond`,
`verify`, `finalize`), conditional edges, plan validation, budget/deadline enforcement,
PostgreSQL checkpointer, approval interrupts and the transactional event outbox.
**Status:** not started (Phase 3).

The graph is bounded by plan rounds and budgets; no unbounded agent loop exists.
See `docs/02-architecture.md` §5.
