# Architecture Decision Records

Status: process defined; individual ADRs will be created as decisions are accepted.

The summary decision log is in `docs/02-architecture.md` §16 (ADR-001 … ADR-012). Before
Phase 1 implementation, each accepted decision gets a numbered file here using:

```text
adr-NNNN-short-title.md
Status: Proposed | Accepted | Superseded by ADR-NNNN
Date:
Context:
Decision:
Alternatives considered:
Consequences (positive, negative, follow-up):
Security / privacy impact:
Verification / revisit trigger:
```

Rules:
- Superseded ADRs are kept, not deleted.
- Changes affecting trust boundaries, permissions, sandbox isolation, data model/RLS or
  provider handling require an ADR and security review.
- The architecture document links to accepted ADRs; if they disagree, the newer accepted
  ADR wins and the architecture document is updated.
