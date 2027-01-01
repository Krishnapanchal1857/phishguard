# backend/schemas

Planned shared Pydantic v2 models: API request/response schemas, agent input/output
contracts, tool input/output contracts, provider normalized results, risk assessment and
event payloads, each with an explicit `schema_version` where persisted. **Status:** not
started (Phase 1+).

Schemas are strict at trust boundaries, forbid unknown fields on security-sensitive
payloads, bound string/collection sizes and contain no provider-specific secrets.
OpenAPI/TypeScript types are generated from these contracts.
