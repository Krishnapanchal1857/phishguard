# backend/sandbox

Planned standalone, untrusted-content processing services: `fetch/` (pinned-IP HTTP fetch,
redirect/TLS capture via egress proxy), `file/` (static/deep file inspection), `qr/` (image
validation and decoding) and optional `browser/` (isolated dynamic page inspection).
**Status:** not started (Phase 2; deep isolation verified in Phase 6).

Rules: separate container images and minimal dependencies; no database, Redis or provider
credentials; file/browser sandboxes have no direct internet access; fetch only through the
egress proxy with public-IP-only rules; resource/time caps per job; outputs schema-validated
and treated as untrusted by workers. Controls: `docs/06-security-threat-model.md` §4, §6.
