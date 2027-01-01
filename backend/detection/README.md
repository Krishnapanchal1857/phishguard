# backend/detection

Planned deterministic detection and risk-scoring modules: URL, email, SMS, QR, file,
rule compiler/executor, normalization, lexical/structural features and the versioned Risk
Engine. **Status:** not started (Phase 2).

Detection emits typed findings with severity/reliability/source; only the Risk Engine
computes scores, confidence, coverage and uncertainty. Rules and weights are versioned and
recorded in assessments. Untrusted content is parsed with bounded, non-executing parsers;
deep inspection delegates to `backend/sandbox` and intelligence lookups to `backend/intelligence`.
