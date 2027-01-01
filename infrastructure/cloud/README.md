# infrastructure/cloud/

Provider-neutral deployment guidance for PhishGuard AI. Open decision **O-2
(cloud provider) is still pending**, so this directory deliberately contains no
provider-specific IaC and no live environment: no Terraform/CloudFormation/CDK,
no real hostnames or certificates, and no credentials. The Kubernetes manifests
in [`k8s/`](k8s/kustomization.yaml) are a portable baseline; everything else
here is the contract and checklist an environment must satisfy.

Companion documents:

- [`deployment-contract.md`](deployment-contract.md) — exact workload, secret,
  network and migration contract that images and manifests implement.
- [`../docker/README.md`](../docker/README.md) — image contents and local
  Compose usage.
- [`../observability/README.md`](../observability/README.md) — alerts, dashboard,
  metric contract, SLOs and runbooks.
- `docs/02-architecture.md` §4/§13 and `docs/06-security-threat-model.md` §4/§6 —
  architecture and security requirements this directory implements.

## 1. Reference topology

```text
                    Internet
                       │  TLS 1.3, WAF + rate limiting at the edge
             ┌─────────┴──────────┐
             │  Public edge/LB    │
             └───┬────────────┬───┘
                 │            │
     frontend (Vercel/CDN or   │  api Service (private subnet / cluster)
     optional container)       │  ┌───────────────────────────────────────┐
                               └─▶│ api pods (stateless, ≥ 2, autoscaled) │
                                  └───────┬───────────────┬───────────────┘
                                          │ private/VPC   │ enqueue/cancel
                                  ┌───────▼───────┐ ┌─────▼──────┐
                                  │ PostgreSQL 16 │ │ Redis 7    │◀── worker pods (≥ 2)
                                  │ (RLS, HA)     │ │ (TLS,AUTH) │    queues: investigations,
                                  └───────▲───────┘ └────────────┘    actions, maintenance
                                          │                         │  │
                                  ┌───────┴───────┐      private    │  │ public 443/587
                                  │ S3-compatible │◀────────────────┘  ▼ (only if enabled)
                                  │ object store  │          LLM / threat-intel APIs, SMTP relay
                                  └───────────────┘
   Sandbox pool (dedicated nodes, taint + PSA restricted, no credentials):
     sandbox-file (no egress)   sandbox-qr (no egress)
     sandbox-fetch ──▶ allowlisting egress proxy/gateway ──▶ public internet :80/:443 only
```

- **Frontend** stays on Vercel (reference) or a CDN; the container image is
  optional for platforms that prefer it.
- **API, worker, migrate** run the backend images from `infrastructure/docker/`
  on a container runtime with private networking.
- **Data services** are managed PostgreSQL 16+ (with `citext`/`pgcrypto`, RLS
  enforced), managed Redis 7+ with TLS/auth/persistence, and private
  S3-compatible object storage with encryption and versioning. They are not
  deployed by these manifests.
- **Sandboxes** run on a dedicated, tainted node pool with no route to data
  stores or credentials. Only `sandbox-fetch` may leave, through an allowlisting
  egress proxy/gateway; `sandbox-file` and `sandbox-qr` have no egress.
- **Secrets** come from a managed secret manager and are injected at runtime
  (External Secrets Operator, Secrets Store CSI driver, or equivalent).
- **Observability** (Prometheus/Grafana/Loki/Tempo or an OTLP SaaS) is external;
  the repo supplies alerts, dashboard, metric contract and runbooks.

## 2. Build, scan and publish images

Images are built from the Dockerfiles in [`../docker/`](../docker/README.md)
with build contexts `backend/` and `frontend/`. No build was executed while
authoring this directory because no Docker daemon was available locally.

Release pipeline (recommended, not yet automated beyond CI lint/test):

1. Build all five backend/sandbox images and the optional frontend image from a
   tagged commit.
2. Scan images (Trivy/Grype class) and generate an SBOM; fail on critical/high
   fixable vulnerabilities.
3. Sign images (Sigstore cosign keyless or KMS) and push to a private registry.
4. Deploy by **immutable digest** (`registry/api@sha256:...`). The manifests use
   `phishguard/*:0.1.0` as an obvious placeholder; replace every image and the
   migrate Job image (same digest as the API release) before applying.
5. Never bake `.env` files, secrets or build-time secrets into images.
   `NEXT_PUBLIC_*` build args for the frontend are public values only.

## 3. Provider mapping (conceptual, no provider selected)

| Concern | Kubernetes baseline (in repo) | Container-runtime equivalent (examples, not implemented) |
|---------|-------------------------------|-----------------------------------------------------------|
| API / worker / frontend | Deployments + Services + PDB/HPA | ECS/Fargate services + ALB; Cloud Run services; AKS/EKS/GKE |
| Migrations | `migrate-job.yaml` one-shot Job | ECS task / Cloud Run job / CI pipeline step before rollout |
| Sandboxes | separate namespace on tainted node pool | separate node group/task definitions with no data-subnet route |
| Config / secrets | ConfigMap + secretRef to manager-synced Secrets | task env/secrets referencing Secrets Manager/Key Vault/GCP SM; CSI/ESO |
| Network policy | default-deny NetworkPolicy + egress gateway | security groups / firewall rules / VPC egress proxy |
| Data stores | managed services outside cluster | managed equivalents |

Whatever the runtime, every item in `deployment-contract.md` applies.

## 4. Secrets management

Never commit a Secret manifest, `.env`, or a Terraform state containing
secrets. The `k8s/` directory intentionally contains **no Secret objects**;
`scripts/validate_infra.py` rejects literal `Secret.data`/`stringData` in
manifests.

The environment must provision three Kubernetes Secrets in namespace
`phishguard` (or the equivalent runtime secrets) from a managed secret store:

| Secret | Mounted into | Contents |
|--------|--------------|----------|
| `phishguard-api-secrets` | `api` Deployment | Runtime DB/Redis/S3 credentials, JWT key pair, peppers, MFA key, internal service token, SMTP credentials (see contract) |
| `phishguard-worker-secrets` | `worker` Deployment | Runtime DB/Redis/S3 credentials, internal service token, SMTP credentials, **only if enabled** provider API keys (OpenAI, VirusTotal, urlhaus, ...) |
| `phishguard-migrate-secrets` | `phishguard-migrate` Job | `DATABASE_MIGRATION_URL` (schema-owner credential) only |

- Sandboxes receive **no** Secret reference; only non-secret ConfigMap values.
- Use distinct least-privilege database roles: migration/owner role for
  migrations, non-superuser app role (`NOBYPASSRLS`) for API/worker runtime.
  Do not reuse the local Compose bootstrap superuser.
- Generate production values with your secret manager (never reuse values made
  by `scripts/generate_local_secrets.py`; those are local-development only).
- Rotation: see
  [`../observability/runbooks/key-rotation.md`](../observability/runbooks/key-rotation.md).
  JWT signing supports multiple `kid`s; keep the previous key available until
  access tokens have expired (15 min default).

## 5. Data services and backups

- **PostgreSQL 16+**: enforce TLS, automated backups + PITR, encryption at
  rest, private endpoint only. The API/worker connect as the RLS-enforced app
  role; the migration Job uses `DATABASE_MIGRATION_URL`. Verify RLS is not
  bypassed by the app role (no superuser, no `BYPASSRLS`).
- **Redis 7+**: TLS (`rediss://`) and AUTH, persistence for broker durability,
  private endpoint. Redis is not the source of truth: losing it may drop
  queued/in-flight tasks but PostgreSQL checkpoints/status enable recovery via
  maintenance jobs (verify with the drill in the runbooks).
- **Object storage**: private bucket, blocked public access, encryption at
  rest, versioning/lifecycle aligned with retention, short-TTL signed URLs.
- **Email**: SMTP relay with STARTTLS and credentials (in secrets) or provider
  workload identity if supported by the chosen adapter; never log message
  bodies.
- **Backups**: encrypted, access-controlled, retention per policy, and a
  restore drill must pass before beta (see
  [`runbooks/database-restore.md`](../observability/runbooks/database-restore.md)).
  Docs/06 states backups inherit the 35-day retention requirement; align the
  platform backup policy with security/legal review before beta.

## 6. Sandbox isolation and egress

Requirements (docs/06 §6, docs/02 §4):

- Dedicated node pool, taint `phishguard.io/sandbox=true:NoSchedule`, label
  `phishguard.io/pool=sandbox` (used by `sandbox-*.yaml`), Pod Security
  Admission `restricted` namespace, non-root UID/GID `10002`, read-only root
  filesystem, all capabilities dropped, `seccompProfile: RuntimeDefault`,
  no host mounts, no service-account token, no credentials.
- Run the pool with a gVisor/microVM-class runtime class for stronger
  isolation. Plain containers are **not sufficient** for deep file detonation;
  the deep sandbox adapter must use a separately isolated deployment.
- Network policy is **fail-closed** in `k8s/sandbox-network-policies.yaml`:
  default-deny ingress/egress; ingress only from app `api`/`worker` pods on
  8100/8200/8300; DNS only for `sandbox-fetch`; egress for `sandbox-fetch` only
  to the egress-proxy namespace on TCP 3128; no egress at all for file/qr.
- **Egress proxy requirement:** the proxy/gateway must allowlist public
  destinations, permit only TCP 80/443 for ordinary web fetching, block
  RFC1918, loopback, link-local (including `169.254.169.254` cloud metadata),
  CGNAT, multicast/reserved ranges and non-standard ports, and log blocked
  attempts without storing full sensitive URLs. Cloud metadata must use
  IMDSv2/hop-limit hardening regardless.
- **Known integration gap (blocking live fetch with the strict policy):**
  `backend/sandbox/fetch/fetcher.py` currently resolves, validates all answers
  as global unicast, and then connects directly from a pinned socket. It does
  **not** implement HTTP `CONNECT`/proxy protocol and ignores proxy environment
  variables, even though `SANDBOX_EGRESS_PROXY_URL` exists in configuration.
  With the strict NetworkPolicy applied, fetches fail closed (no route to
  arbitrary public IPs). Before enabling live fetches in a deployed
  environment, either:
  1. route `sandbox-fetch` through a transparent/forced egress gateway
     (network layer intercepts port 80/443 and enforces proxy allowlisting and
     private-range blocking), keeping the NetworkPolicy limited to that
     gateway; or
  2. add proxy-mode support to the fetcher (HTTP `CONNECT` with the same
     validation, TLS verification and redirect handling), then point
     `SANDBOX_EGRESS_PROXY_URL` at the proxy.
  Do not widen the NetworkPolicy to `0.0.0.0/0` to work around this.
  Local Compose (`infrastructure/docker/`) permits direct egress for
  `sandbox-fetch` only, relying on the in-process SSRF controls; that is a
  local-development posture, not a production one.
- **Sandbox authentication accepted risk:** the sandbox services authenticate
  callers only when `INTERNAL_SERVICE_TOKEN` is set; otherwise they run in
  local-dev open mode. To keep sandboxes secretless, this baseline does not
  mount that token into sandbox pods. Compensating controls are the internal
  network (Compose) / NetworkPolicy restricting ingress to `api`/`worker` pods
  (Kubernetes). If the cluster network is shared with untrusted workloads or
  the CNI cannot enforce NetworkPolicy, revisit this decision and deliver a
  narrowly scoped caller token from a dedicated secret instead.

## 7. Kubernetes baseline

`k8s/` is a Kustomize base:

```bash
kubectl kustomize infrastructure/cloud/k8s >/tmp/phishguard-rendered.yaml   # render only
kubectl apply -k infrastructure/cloud/k8s                                   # after the prerequisites below
```

Before applying to a real cluster:

1. CNI that **enforces NetworkPolicy** (Calico, Cilium, Antrea, ...). Without
   enforcement the default-deny policies have no effect.
2. Pod Security Admission `restricted` enforced on `phishguard` and
   `phishguard-sandbox` (already labelled in `namespace.yaml`).
3. Replace placeholders:
   - images `phishguard/*:0.1.0` with registry digests (API/worker sandbox
     images); the migrate Job must use the same digest as `api`;
   - `*.phishguard.example` hostnames, `S3_ENDPOINT_URL`, `S3_REGION`,
     `SMTP_HOST` in `configmap.yaml`;
   - `SANDBOX_EGRESS_PROXY_URL`, and the egress-proxy namespace/name, ingress
     namespace (`ingress-nginx`) and monitoring namespace (`monitoring`) in the
     NetworkPolicies;
   - private data CIDRs in `app-network-policies.yaml` for your VPC/private
     endpoints, or add CNI FQDN policies;
   - create the `phishguard-egress` namespace, the allowlisting egress proxy
     deployment and the node pool/taint (`phishguard.io/pool=sandbox`,
     `phishguard.io/sandbox=true:NoSchedule`). These are platform components
     outside this baseline; until the node pool exists, sandbox pods stay
     `Pending` by design.
4. Provision the three Secrets listed in section 4 (never commit them) and
   create the managed data stores. The app expects the stateful services to be
   reachable from the cluster. Each Deployment references its own Secret by
   name: `phishguard-api-secrets` (api), `phishguard-worker-secrets` (worker)
   and `phishguard-migrate-secrets` (migrate Job).
5. Run migrations before rolling the API/worker:
   ```bash
   kubectl -n phishguard delete job phishguard-migrate --ignore-not-found
   kubectl apply -f infrastructure/cloud/k8s/migrate-job.yaml
   kubectl -n phishguard wait --for=condition=complete job/phishguard-migrate --timeout=10m
   kubectl -n phishguard logs job/phishguard-migrate
   ```
   (Or wire the Job as a Helm pre-upgrade hook/CI step; delete/re-apply because
   Job pod templates are immutable.)
6. Apply the base and then roll Deployments. Terminate TLS at the ingress/LB;
   route only `/api/v1` (and `/health` for probes) to the `api` Service and
   `/` to the frontend. Do not expose Postgres, Redis, MinIO or sandboxes.
7. HPA objects use `autoscaling/v2` CPU targets as a baseline and need
   metrics-server (or KEDA for queue-depth scaling on workers). CPU scaling is
   not queue-aware; prefer KEDA Redis/Celery scalers once queue metrics exist.
8. Dashboard/alerts: see `../observability/README.md`; metrics scraping from
   the monitoring namespace is allowed on port 9464 (`api`, `worker`).

**Not in the baseline (intentionally):** Secrets, ingress/TLS resources, the
egress proxy workload, managed data stores (Postgres/Redis/S3), the sandbox
node pool/runtime class, Prometheus/Grafana/Loki, backup jobs and provider-
specific IaC. These are environment/platform responsibilities.

## 8. Migrations, rollout and rollback

- Migrations are one-shot via the `migrate` Job (Kubernetes) or the `migrate`
  service / `RUN_MIGRATIONS=1` (Compose, single replica only). Never run
  migrations from every API replica concurrently.
- Use expand/contract compatible migrations; take a verified backup/snapshot
  before destructive changes; set lock timeouts.
- Apply migrations, wait for success, then roll API and worker. Rollback of
  application code is safe only if migrations are backward compatible; database
  rollback uses PITR/restore (see runbook), not ad-hoc down-migrations.
- PodDisruptionBudgets (`api` minAvailable 1) and rolling-update settings are
  in `api.yaml`; worker `terminationGracePeriodSeconds: 90` allows in-flight
  work to checkpoint/requeue.

## 9. Verification performed vs. not performed

Performed locally while authoring (no cluster, no Docker daemon):

- All YAML in `k8s/` parsed; workload security contexts (non-root, read-only
  rootfs, dropped `ALL`, no privilege escalation, seccomp `RuntimeDefault`),
  resource requests/limits, absence of literal Secret data and kustomization
  coverage checked by `scripts/validate_infra.py`.
- Compose and Kubernetes probes/ports/commands cross-checked against the
  backend code available at the time (`sandbox/*/app.py`, `api/config.py`);
  API/worker entrypoints were still landing and are tracked as a gap.

Not performed here: `kubectl kustomize`/`kubectl apply`, server-side schema
validation, `kubeconform`/`kube-linter`, CNI policy enforcement, image builds,
load tests, backup restore drills, egress-proxy tests or any live environment
verification. Treat these as required environment acceptance steps before beta
(G6).
