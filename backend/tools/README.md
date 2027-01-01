# backend/tools

Planned Tool Gateway and tool implementations. **Status:** not started (Phase 2–3).

`registry.py` holds versioned tool definitions, schemas, owners and policies.
`gateway.py` is the only path for agent code to invoke a tool: runtime authentication,
allowlist check, schema validation, budget/rate check, policy (AUTO/APPROVAL/DENY), cache,
adapter execution, output validation, redaction and logging to `tool_executions`.
There are no raw HTTP, SQL, shell or filesystem tools.
