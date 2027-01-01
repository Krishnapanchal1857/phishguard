# backend/intelligence

Planned provider framework and adapters: VirusTotal, URLhaus, PhishTank, Google Web Risk,
AbuseIPDB, OpenPhish, RDAP and DNS. **Status:** not started (Phase 2).

Responsibilities: provider registry, request/response normalization, provenance timestamps,
reliability hints, Redis/Postgres caching, shared rate limiting, retries, timeouts and
circuit breakers. Each provider is disabled by default and reports `not_configured` until
credentials and license confirmation exist. Unavailable/error is never converted to clean.
No provider-specific type leaks into agents or the risk engine.
