# PhishGuard AI — Architecture Review Package

Status: **Draft for architectural review (Phase 0)** · Date: 2026-12-26

No application code exists yet. These documents define what will be built, why, and how
it will be verified. Approval of this package (or requested changes) is the gate to
Phase 1.

## Reading order

1. [Requirements traceability](01-requirements-traceability.md) — what must be built and how it is verified.
2. [Architecture](02-architecture.md) — system structure, autonomous investigation loop, risk engine, ML, providers, deployment.
3. [Agent responsibility and permission matrix](03-agent-responsibility-permission-matrix.md) — what each agent does and can never do.
4. [Data model](04-data-model.md) — tables, relationships, RLS, indexing, retention, ER diagram.
5. [API specification](05-api-specification.md) — versioned REST and SSE contracts.
6. [Security threat model](06-security-threat-model.md) — threats, controls, abuse cases and security tests.
7. [Development roadmap](07-development-roadmap.md) — phases, gates and definition of done.
8. [Repository structure](08-repository-structure.md) — physical layout and module boundaries.
9. [UI design system](09-ui-design-system.md) — glassmorphism tokens, typography, components, responsive and accessibility rules.

## Document conventions

- **MUST / MUST NOT** indicate mandatory design constraints. **SHOULD** indicates a strong default.
- Requirement IDs `FR-Bxx` are the original baseline listed in the brief; `FR-Exx` are expansions; `NFR-xx` are quality constraints.
- Every status in this package is a design status, not an implementation claim. All functional items are **Specified — not implemented**.
- Monetary and performance figures are starting budgets to be validated in Phase 6, not measured results.
- "Provider pending" means the adapter contract can be implemented and unit-tested, but the live integration is not configured, permitted or verified until licensing and credentials exist.

## Source-document gap

The task refers to "original project documentation" to be uploaded separately. On
2026-12-26 the workspace contained no files, so that material is not reflected in this
package. The requirements enumerated in the task brief were used as the original
baseline. When the missing documents arrive:

1. Extract each requirement into `docs/01-requirements-traceability.md` with a source section/page reference.
2. Mark conflicts with this baseline explicitly; do not silently overwrite either source.
3. Update the affected architecture decision records and re-request review if the change alters scope, data handling or a trust boundary.
