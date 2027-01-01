# infrastructure/

Deployment, container, cloud and observability assets for PhishGuard AI. No
secrets are stored here; deployed environments pull secrets from a managed
secret manager (see `cloud/deployment-contract.md`).

## Map

| Path | Contents | Status |
|------|----------|--------|
| [`docker/`](docker/README.md) | Dockerfiles for API, worker, three sandbox services and frontend; `docker-compose.apps.yml` local full stack; `compose.env.example`. | Written and statically validated; `docker compose config` passes for both the root data compose and the apps compose. **No image builds or container runs were performed** (no Docker daemon available during authoring). |
| [`cloud/README.md`](cloud/README.md) | Provider-neutral deployment guide: topology, build/publish, managed services, sandbox pool/egress, secrets, migrations, backups, validation status. | Written. Cloud provider decision **O-2 remains open**; guidance is intentionally provider-neutral. |
| [`cloud/deployment-contract.md`](cloud/deployment-contract.md) | Runtime contract every environment must satisfy: commands, ports, health endpoints, users, env/secret matrix, egress matrix, migration and retention notes, accepted gaps. | Written. |
| [`cloud/k8s/`](cloud/k8s/kustomization.yaml) | Kustomize baseline: namespaces with restricted Pod Security Admission, ConfigMaps, API, worker, frontend, migrate Job, three sandbox Deployments/Services, default-deny NetworkPolicies. No Secret objects, no data stores, no egress-proxy workload. | YAML-parsed and policy-checked by `scripts/validate_infra.py`; **not applied to any cluster** (`kubectl`/`kustomize` not run). |
| [`observability/`](observability/README.md) | Prometheus alert rules, Grafana overview dashboard JSON, metric contract, SLOs and security/operations runbooks. | Written and statically validated; metric emission by the backend was not yet implemented/verified when authored. |
| `../scripts/` | Developer scripts (secret generation, bootstrap, smoke test, secret scan, infra validation). | See [`../scripts/README.md`](../scripts/README.md). |
| `../.github/` | CI workflow, Dependabot, CODEOWNERS, PR template. | YAML-validated; not executed on GitHub from here. |
| `../browser-extension/` | Manifest V3 URL-scanning prototype with unit tests. | Unit tests and static checks run locally; **not loaded in a real browser** here. |

Files outside the infra-extension workstream (`backend/`, `frontend/`,
`ml-models/`, `docs/`, root `docker-compose.yml`, `.env.example`, `.gitignore`)
are owned by other agents and were not modified.

## Quick start (local development)

```bash
python scripts/generate_local_secrets.py --write-env          # creates .env once with random local secrets
docker compose --env-file .env -f infrastructure/docker/docker-compose.apps.yml config --quiet
docker compose --env-file .env -f infrastructure/docker/docker-compose.apps.yml up -d --build
python scripts/smoke_test.py --base-url http://localhost:8000
```

The root `docker-compose.yml` still provides data services only and is
unchanged. The full-stack file is for local development and demos; production
uses managed data services, a secret manager, TLS, private networking and a
dedicated sandbox pool with egress proxy as described in
[`cloud/README.md`](cloud/README.md).

## Validation (what was actually run)

Run from the repository root; validation-only tooling (PyYAML) is needed for
`validate_infra.py`:

```bash
python -m py_compile scripts/*.py
python scripts/validate_infra.py           # needs PyYAML: python -m pip install pyyaml
python scripts/verify_no_secrets.py        # stdlib only; heuristic secret scan
ENV_FILE="$(mktemp)"; python scripts/generate_local_secrets.py --write-env --path "$ENV_FILE"
docker compose --env-file "$ENV_FILE" -f docker-compose.yml config --quiet
docker compose --env-file "$ENV_FILE" -f infrastructure/docker/docker-compose.apps.yml config --quiet
node --test browser-extension/tests/
```

`scripts/validate_infra.py` checks YAML/JSON parsing, Grafana panel
layout/IDs/targets, alert rule shape and runbook links, Compose secret
interpolation and sandbox isolation, Kubernetes restricted security contexts
and kustomization coverage, and MV3 manifest/permissions/icons plus
`node --check` on every extension JS file. It does **not** build or run
containers, apply Kubernetes manifests, or verify that the backend emits the
metrics named in the observability assets.

## Open items and known gaps

1. **Cloud provider (O-2)** is undecided. Kubernetes manifests are a portable
   baseline, not provider IaC; no Terraform/CDK/Pulumi or live environment is
   included. Non-Kubernetes runtimes are mapped conceptually in
   `cloud/README.md`.
2. **Container builds are unverified** locally (Docker daemon unavailable).
   Backend entrypoints (`api.main:app`, `workers.celery_app`,
   `alembic.ini`) and the extension/health contract must be reconciled when the
   backend lands; see `docker/README.md`.
3. **Sandbox egress proxy gap:** the current fetcher connects from a pinned
   socket directly and does not use an HTTP proxy. Compose permits local direct
   egress for `sandbox-fetch` only; Kubernetes NetworkPolicy is fail-closed
   (proxy-only) and needs a transparent egress gateway or fetcher proxy support
   before live fetches work there.
4. **Sandboxes receive no credentials** by design; the optional
   `INTERNAL_SERVICE_TOKEN` hardening is documented as an accepted-risk
   trade-off in `cloud/deployment-contract.md`.
5. **Observability emission:** dashboards and alerts are provisioned
   configuration; `backend/` did not yet emit these metrics (or run the
   OpenTelemetry exporter) when authored. Thresholds are initial values to
   calibrate after load tests and the G6 readiness gate.
6. **Browser extension** was not loaded in Chrome/Edge here; only pure-logic
   unit tests, manifest/icon checks and JS syntax checks were run. API key auth
   only (no interactive OAuth/SSO), and store publication steps remain.
