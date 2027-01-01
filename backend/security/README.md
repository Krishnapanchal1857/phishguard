# backend/security

Planned security primitives: Argon2id passwords, JWT access tokens, rotating refresh
tokens and reuse detection, MFA/step-up, RBAC and approval invariants, redaction,
prompt-safety wrappers, SSRF IP/redirect rules, rate-limit helpers and security event
logging. **Status:** not started (Phase 1–2).

Security decisions are enforced in backend code, never in prompts or frontend guards.
Controls and required tests: `docs/06-security-threat-model.md`.
