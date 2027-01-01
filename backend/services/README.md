# backend/services

Planned domain services and transaction boundary: investigations, evidence, risk
finalization, correlation/campaigns, reports, actions/execution/verification, approvals,
notifications, audit, analytics, retention and object storage. **Status:** not started.

Services own business transactions and call repositories/adapters through interfaces.
Approval-required action execution lives here and is reachable only after the service
re-validates the persisted approval, never through an agent-callable tool. See
`docs/02-architecture.md` §11 and `docs/05-api-specification.md` §8.
