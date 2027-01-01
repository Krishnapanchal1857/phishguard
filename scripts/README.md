# scripts/

Planned developer and operations scripts: local bootstrap, local secret/key generation,
database seeding, migration checks, evaluation runs, fixture builders.

**Status:** not started. No scripts exist yet.

Rules: scripts must be safe by default, must never contain secrets, must not be required
for production runtime, and must not delete data without explicit confirmation.
