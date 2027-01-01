# ml-models/

Planned home for ML dataset registry, feature specifications, training and evaluation code,
model cards and calibration/threshold configuration.

**Status:** not started (workstream begins in Phase 2). No models or datasets exist yet.

Rules:
- No customer data for training without explicit opt-in and de-identification.
- Every dataset has a license/provenance record and a time-separated split strategy.
- Model artifacts are stored in the model registry/object storage with SHA-256 and metrics;
  large binaries are not committed to git.
- A model is active only after evaluation gates pass (`docs/07-development-roadmap.md` §10).
- Until then, the `ml_classifier` evidence category is reported as missing; no placeholder
  probabilities are shown.
