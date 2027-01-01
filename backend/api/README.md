# backend/api

Planned FastAPI layer: app factory, routers under `/api/v1`, auth/org dependencies,
middleware (request ID, security headers, rate limiting), problem+json error handling, SSE
endpoint. **Status:** not started (Phase 1).

Routers validate/authorize and call services; they contain no SQL, provider SDK calls or
business logic. Permission checks and tenant context are established here and passed to
services. Endpoints follow `docs/05-api-specification.md`.
