## Summary

<!-- What does this PR change and why? Link the requirement/traceability ID or issue. -->

-

## Workstream / scope

- [ ] Backend core / API
- [ ] Detection / risk / sandbox
- [ ] Intelligence / providers
- [ ] Workflow / agents / tools
- [ ] Frontend
- [ ] ML models
- [ ] Infrastructure / CI / scripts / browser extension
- [ ] Documentation

## Verification (required)

List the exact commands you ran and their results. Do not claim checks you did not run.

| Check | Command | Result |
|-------|---------|--------|
| Backend lint/tests | `ruff check .` / `pytest -q` (in `backend/`) | |
| Frontend typecheck/build | `npm run typecheck` / `npm run build` (in `frontend/`) | |
| Infra validation | `python scripts/validate_infra.py` / `python scripts/verify_no_secrets.py` | |
| Compose render | `docker compose ... config --quiet` | |
| Extension | `node --test browser-extension/tests/` | |

## Security and data checklist

- [ ] No secrets, real credentials, API keys or `.env` files in the diff; new configuration uses placeholders and `.env.example`.
- [ ] Tenant scoping / authorization (backend) or permission checks preserved; no client-side trust added.
- [ ] Untrusted input is validated/escaped at the boundary; no raw HTML/`innerHTML` from untrusted content; LLM output never treated as instructions, SQL, shell or permission.
- [ ] External/provider calls remain disabled by default and report `not_configured` until credentials and licence review exist.
- [ ] No fabricated data, fake success states, or simulated provider/connector results; unavailable features are labelled honestly.
- [ ] Logs/events/telemetry contain no raw artifacts, tokens or personal data.
- [ ] Retention/audit implications considered.

## Infrastructure / deployment notes (if applicable)

- [ ] Dockerfiles remain non-root, read-only-friendly and free of secrets; sandbox images contain no DB/Redis/client libraries.
- [ ] New environment variables are documented in `.env.example` and the compose files use `${VAR:?}` for secrets.
- [ ] Migrations are backward compatible or have a documented rollout plan.

## Screenshots / API examples (UI or API changes)

<!-- Real screenshots or redacted request/response examples only. -->

## Known gaps / follow-ups

<!-- Be explicit about anything unverified or deferred. -->
