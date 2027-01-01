# backend/agents

Planned registry and LangGraph subgraphs for Agents 00–08. **Status:** not started (Phase 3).

Each agent has typed inputs/outputs, a versioned definition, an explicit tool allowlist
enforced by the Tool Gateway, budgets and persisted runs. Agents never import provider
adapters or database models directly and never call each other; follow-up work goes through
the Orchestrator. Roles, schemas and permissions: `docs/03-agent-responsibility-permission-matrix.md`.
