#!/usr/bin/env python3
"""Static validation for PhishGuard AI infrastructure assets.

Checks (no network, no Docker daemon required):
  * JSON files parse: browser extension manifest/package, Grafana dashboards,
    frontend package.json when present.
  * YAML files parse (requires PyYAML - validation-only dependency): GitHub
    workflows, Dependabot config, compose files, Kubernetes manifests and
    observability alert rules.
  * Alert rules have the expected Prometheus rule shape; the Grafana dashboard
    has unique panel ids inside the 24-column grid with no overlapping panels.
  * Compose files require secrets via ${VAR:?} interpolation, and sandbox
    services do not receive application secrets in the local full-stack compose.
  * Browser extension: MV3 manifest shape, minimal permissions, referenced files
    exist, PNG icons are real PNGs with the declared dimensions, HTML pages have
    no inline scripts or inline event handlers, and every JS file passes
    `node --check` when Node.js is available.
  * Kubernetes manifests declare restricted security contexts for workloads
    (non-root, no privilege escalation, dropped capabilities, read-only rootfs,
    seccomp RuntimeDefault) and never embed literal Secret data.

Docker image builds and container runtime behaviour are NOT validated here.
Usage: python scripts/validate_infra.py
"""

from __future__ import annotations

import json
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

try:
    import yaml  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - environment dependent
    yaml = None

REPO_ROOT = Path(__file__).resolve().parent.parent

failures: list[str] = []
checks = 0


def ok(message: str) -> None:
    global checks
    checks += 1
    print(f"[ OK ] {message}")


def fail(message: str) -> None:
    global checks
    checks += 1
    failures.append(message)
    print(f"[FAIL] {message}")


def skip(message: str) -> None:
    print(f"[skip] {message}")


def load_yaml(path: Path):
    if yaml is None:
        raise RuntimeError("PyYAML is required (pip install pyyaml)")
    with path.open("r", encoding="utf-8") as handle:
        return yaml.safe_load(handle)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------

def check_json(path: Path):
    rel = path.relative_to(REPO_ROOT).as_posix()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001 - report parse failure
        fail(f"JSON parse: {rel}: {exc}")
        return None
    ok(f"JSON parse: {rel}")
    return data


def check_dashboard(path: Path) -> None:
    data = check_json(path)
    if not isinstance(data, dict):
        fail(f"dashboard {path.name}: top level must be an object")
        return
    panels = data.get("panels")
    if not isinstance(panels, list) or not panels:
        fail(f"dashboard {path.name}: no panels")
        return
    ids: set[int] = set()
    rects: list[tuple[int, str, int, int, int, int]] = []
    for panel in panels:
        if not isinstance(panel, dict):
            fail(f"dashboard {path.name}: panel is not an object")
            continue
        pid = panel.get("id")
        title = str(panel.get("title", "<untitled>"))
        if not isinstance(pid, int) or pid in ids:
            fail(f"dashboard {path.name}: missing or duplicate panel id for '{title}'")
            continue
        ids.add(pid)
        grid = panel.get("gridPos")
        if not isinstance(grid, dict):
            fail(f"dashboard {path.name}: panel '{title}' has no gridPos")
            continue
        try:
            x, y, w, h = (int(grid[k]) for k in ("x", "y", "w", "h"))
        except (KeyError, TypeError, ValueError):
            fail(f"dashboard {path.name}: panel '{title}' has invalid gridPos")
            continue
        if w <= 0 or h <= 0 or x < 0 or y < 0 or x + w > 24:
            fail(f"dashboard {path.name}: panel '{title}' gridPos outside 24-column grid")
            continue
        rects.append((pid, title, x, y, w, h))
        targets = panel.get("targets")
        if panel.get("type") not in ("row", "text") and (not isinstance(targets, list) or not targets):
            fail(f"dashboard {path.name}: panel '{title}' has no query targets")
        if isinstance(targets, list):
            for target in targets:
                expr = target.get("expr") if isinstance(target, dict) else None
                if not isinstance(expr, str) or not expr.strip():
                    fail(f"dashboard {path.name}: panel '{title}' has a target without expr")
    for i, a in enumerate(rects):
        for b in rects[i + 1 :]:
            _, ta, ax, ay, aw, ah = a
            _, tb, bx, by, bw, bh = b
            if ax < bx + bw and bx < ax + aw and ay < by + bh and by < ay + ah:
                fail(f"dashboard {path.name}: panels '{ta}' and '{tb}' overlap")
    ok(f"dashboard: {path.name} ({len(panels)} panels, ids unique, layout valid)")


# ---------------------------------------------------------------------------
# YAML
# ---------------------------------------------------------------------------

SECRET_ENV_KEYS = (
    "POSTGRES_PASSWORD",
    "REDIS_PASSWORD",
    "S3_SECRET_ACCESS_KEY",
    "AUTH_JWT_PRIVATE_KEY_B64",
    "API_KEY_HASH_PEPPER",
    "PASSWORD_PEPPER",
    "MFA_ENCRYPTION_KEY",
    "INTERNAL_SERVICE_TOKEN",
    "OPENAI_API_KEY",
)

REQUIRED_COMPOSE_VARS = (
    "POSTGRES_PASSWORD",
    "REDIS_PASSWORD",
    "S3_ACCESS_KEY_ID",
    "S3_SECRET_ACCESS_KEY",
    "AUTH_JWT_PRIVATE_KEY_B64",
    "AUTH_JWT_PUBLIC_KEY_B64",
    "API_KEY_HASH_PEPPER",
    "PASSWORD_PEPPER",
    "MFA_ENCRYPTION_KEY",
    "INTERNAL_SERVICE_TOKEN",
)


def check_yaml(path: Path):
    rel = path.relative_to(REPO_ROOT).as_posix()
    try:
        data = load_yaml(path)
    except Exception as exc:  # noqa: BLE001
        fail(f"YAML parse: {rel}: {exc}")
        return None
    if data is None:
        fail(f"YAML parse: {rel}: file is empty")
        return None
    ok(f"YAML parse: {rel}")
    return data


def check_compose(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(REPO_ROOT).as_posix()
    for var in REQUIRED_COMPOSE_VARS:
        if not re.search(r"\$\{" + re.escape(var) + r":\?", text):
            fail(f"{rel}: '{var}' is not required via ${{{var}:?...}} interpolation")
    data = check_yaml(path)
    if not isinstance(data, dict) or not isinstance(data.get("services"), dict):
        fail(f"{rel}: no services mapping")
        return
    services = data["services"]
    if "apps" in path.name:
        for name, service in services.items():
            if not isinstance(service, dict):
                continue
            env = service.get("environment") or {}
            if isinstance(env, dict) and name.startswith("sandbox-"):
                leaked = [k for k in env if k in SECRET_ENV_KEYS]
                if leaked:
                    fail(f"{rel}: sandbox service '{name}' receives secret env vars: {leaked}")
                if env.get("DATABASE_URL") or env.get("REDIS_URL") or env.get("S3_SECRET_ACCESS_KEY"):
                    fail(f"{rel}: sandbox service '{name}' receives data-store configuration")
                networks = set(service.get("networks") or [])
                if "data" in networks:
                    fail(f"{rel}: sandbox service '{name}' is attached to the internal data network")
            elif name in ("backend", "worker"):
                if not service.get("read_only"):
                    fail(f"{rel}: service '{name}' should use a read-only root filesystem")
                if "ALL" not in (service.get("cap_drop") or []):
                    fail(f"{rel}: service '{name}' should drop ALL capabilities")
                if not service.get("security_opt"):
                    fail(f"{rel}: service '{name}' should set no-new-privileges")
        for required in ("postgres", "redis", "backend", "worker", "sandbox-fetch", "sandbox-file", "sandbox-qr", "frontend"):
            if required not in services:
                fail(f"{rel}: missing expected service '{required}'")
        networks = data.get("networks") or {}
        for internal in ("data", "sandbox"):
            if not isinstance(networks.get(internal), dict) or not networks[internal].get("internal"):
                fail(f"{rel}: network '{internal}' must be internal: true")
        if set(services.get("sandbox-file", {}).get("networks") or []) != {"sandbox"}:
            fail(f"{rel}: sandbox-file must only be attached to the internal sandbox network")
        if set(services.get("sandbox-qr", {}).get("networks") or []) != {"sandbox"}:
            fail(f"{rel}: sandbox-qr must only be attached to the internal sandbox network")
        ok(f"compose posture checks: {rel}")


# ---------------------------------------------------------------------------
# Observability
# ---------------------------------------------------------------------------

def check_alerts(path: Path) -> None:
    data = check_yaml(path)
    if not isinstance(data, dict) or not isinstance(data.get("groups"), list) or not data["groups"]:
        fail(f"alerts {path.name}: expected top-level 'groups' list")
        return
    alerts = 0
    for group in data["groups"]:
        rules = group.get("rules") if isinstance(group, dict) else None
        if not isinstance(rules, list):
            fail(f"alerts {path.name}: group without rules")
            continue
        for rule in rules:
            if not isinstance(rule, dict):
                fail(f"alerts {path.name}: rule is not an object")
                continue
            alerts += 1
            for field in ("alert", "expr", "labels", "annotations"):
                if field not in rule:
                    fail(f"alerts {path.name}: rule {rule.get('alert', '<unnamed>')} missing '{field}'")
            labels = rule.get("labels") or {}
            if labels.get("severity") not in ("critical", "warning", "info"):
                fail(f"alerts {path.name}: rule {rule.get('alert')} has invalid severity")
            annotations = rule.get("annotations") or {}
            runbook = annotations.get("runbook")
            if not isinstance(runbook, str) or not (REPO_ROOT / "infrastructure" / "observability" / runbook).exists():
                fail(f"alerts {path.name}: rule {rule.get('alert')} runbook not found: {runbook!r}")
    if alerts == 0:
        fail(f"alerts {path.name}: no alert rules found")
    else:
        ok(f"alerts: {path.name} ({alerts} rules with labels and runbooks)")


# ---------------------------------------------------------------------------
# Kubernetes manifests
# ---------------------------------------------------------------------------

def walk_dicts(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk_dicts(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk_dicts(item)


def check_k8s_docs(path: Path, docs: list) -> None:
    rel = path.relative_to(REPO_ROOT).as_posix()
    if not docs:
        fail(f"k8s {rel}: no YAML documents")
        return
    for doc in docs:
        if not isinstance(doc, dict):
            fail(f"k8s {rel}: document is not a mapping")
            continue
        kind = doc.get("kind")
        if kind == "Secret":
            string_data = doc.get("stringData") or {}
            data = doc.get("data") or {}
            if string_data or data:
                fail(f"k8s {rel}: literal Secret data/stringData is not allowed; reference a secret manager")
        if kind == "List":
            continue
        if kind not in ("Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Service", "ConfigMap", "Namespace", "NetworkPolicy", "PodDisruptionBudget", "ServiceAccount", "Kustomization", "HorizontalPodAutoscaler", "Ingress"):
            fail(f"k8s {rel}: unexpected kind {kind!r}")
            continue
        name = (doc.get("metadata") or {}).get("name")
        if not name:
            fail(f"k8s {rel}: {kind} missing metadata.name")
        if kind in ("Deployment", "StatefulSet", "DaemonSet"):
            pod_spec = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
            containers = list(pod_spec.get("containers") or []) + list(pod_spec.get("initContainers") or [])
            if not containers:
                fail(f"k8s {rel}: {kind}/{name} has no containers")
            for container in containers:
                if not isinstance(container, dict):
                    continue
                cname = container.get("name", "?")
                sec = container.get("securityContext") or {}
                if sec.get("runAsNonRoot") is not True:
                    fail(f"k8s {rel}: {name}/{cname} must set runAsNonRoot: true")
                if sec.get("allowPrivilegeEscalation") is not False:
                    fail(f"k8s {rel}: {name}/{cname} must set allowPrivilegeEscalation: false")
                if sec.get("readOnlyRootFilesystem") is not True:
                    fail(f"k8s {rel}: {name}/{cname} must set readOnlyRootFilesystem: true")
                if "ALL" not in ((sec.get("capabilities") or {}).get("drop") or []):
                    fail(f"k8s {rel}: {name}/{cname} must drop ALL capabilities")
                if "runAsUser" not in sec and "runAsUser" not in (pod_spec.get("securityContext") or {}):
                    fail(f"k8s {rel}: {name}/{cname} must pin a non-root runAsUser")
                container_seccomp = sec.get("seccompProfile")
                pod_seccomp = (pod_spec.get("securityContext") or {}).get("seccompProfile")
                if not (
                    (isinstance(container_seccomp, dict) and container_seccomp.get("type") == "RuntimeDefault")
                    or (isinstance(pod_seccomp, dict) and pod_seccomp.get("type") == "RuntimeDefault")
                ):
                    fail(f"k8s {rel}: {name}/{cname} must set seccompProfile RuntimeDefault")
                if not container.get("resources"):
                    fail(f"k8s {rel}: {name}/{cname} must declare resource requests/limits")
                for env in container.get("env") or []:
                    if not isinstance(env, dict):
                        continue
                    env_name = str(env.get("name", ""))
                    if "value" in env and re.search(r"(?i)(password|secret|api[_-]?key|token|pepper)", env_name):
                        if env_name in ("AUTH_JWT_KEY_ID", "LLM_PROMPT_TEMPLATE_VERSION"):
                            continue
                        fail(f"k8s {rel}: {name}/{cname} env {env_name} must not inline a literal secret (use secretKeyRef)")
                    if "valueFrom" in env and not isinstance(env["valueFrom"], dict):
                        fail(f"k8s {rel}: {name}/{cname} env {env.get('name')} has invalid valueFrom")
                for source in container.get("envFrom") or []:
                    if isinstance(source, dict) and "secretRef" not in source and "configMapRef" not in source:
                        fail(f"k8s {rel}: {name}/{cname} envFrom must reference a ConfigMap or Secret")
        if kind == "NetworkPolicy":
            spec = doc.get("spec") or {}
            if not spec.get("podSelector"):
                fail(f"k8s {rel}: NetworkPolicy/{name} missing podSelector")
            if spec.get("policyTypes") not in (["Ingress"], ["Egress"], ["Ingress", "Egress"]):
                fail(f"k8s {rel}: NetworkPolicy/{name} policyTypes invalid")
    ok(f"k8s: {rel} ({len(docs)} document(s))")


# ---------------------------------------------------------------------------
# Browser extension
# ---------------------------------------------------------------------------

ALLOWED_PERMISSIONS = {"activeTab", "contextMenus", "storage"}
FORBIDDEN_PERMISSIONS = {"tabs", "history", "webRequest", "webRequestBlocking", "cookies", "scripting", "downloads", "management", "nativeMessaging", "declarativeNetRequest"}
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def png_size(path: Path) -> tuple[int, int] | None:
    data = path.read_bytes()
    if len(data) < 24 or data[:8] != PNG_SIGNATURE or data[12:16] != b"IHDR":
        return None
    width, height = struct.unpack(">II", data[16:24])
    return width, height


def check_extension() -> None:
    ext = REPO_ROOT / "browser-extension"
    manifest_path = ext / "manifest.json"
    if not manifest_path.exists():
        fail("browser-extension/manifest.json is missing")
        return
    manifest = check_json(manifest_path)
    if not isinstance(manifest, dict):
        return
    if manifest.get("manifest_version") != 3:
        fail("manifest: manifest_version must be 3")
    for field in ("name", "version", "description", "action", "background", "options_ui"):
        if field not in manifest:
            fail(f"manifest: missing '{field}'")
    permissions = set(manifest.get("permissions") or [])
    if not permissions <= ALLOWED_PERMISSIONS:
        fail(f"manifest: unexpected permissions {sorted(permissions - ALLOWED_PERMISSIONS)}")
    if permissions & FORBIDDEN_PERMISSIONS:
        fail(f"manifest: forbidden permissions present {sorted(permissions & FORBIDDEN_PERMISSIONS)}")
    if "content_scripts" in manifest:
        fail("manifest: content_scripts must not be declared in the prototype")
    host_permissions = manifest.get("host_permissions") or []
    for pattern in host_permissions:
        if not re.match(r"^http://(localhost|127\.0\.0\.1)/\*$", str(pattern)):
            fail(f"manifest: host_permissions must not include '{pattern}' (only local API default allowed)")
    optional = manifest.get("optional_host_permissions") or []
    if any("://*/*" not in str(p) for p in optional):
        fail("manifest: optional_host_permissions should be limited to scheme-wide https/http patterns")
    if manifest.get("web_accessible_resources"):
        fail("manifest: web_accessible_resources should not be declared")
    worker = manifest.get("background", {}).get("service_worker")
    popup = manifest.get("action", {}).get("default_popup")
    options = manifest.get("options_ui", {}).get("page")
    for rel in (worker, popup, options):
        if not isinstance(rel, str) or not (ext / rel).is_file():
            fail(f"manifest: referenced file missing: {rel!r}")
    icons = manifest.get("icons") or {}
    for size in ("16", "32", "48", "128"):
        rel = icons.get(size)
        if not isinstance(rel, str) or not (ext / rel).is_file():
            fail(f"manifest: icon {size} missing ({rel!r})")
            continue
        dimensions = png_size(ext / rel)
        if dimensions != (int(size), int(size)):
            fail(f"manifest: icon {rel} is not a {size}x{size} PNG (got {dimensions})")
    action_icons = manifest.get("action", {}).get("default_icon") or {}
    for size, rel in action_icons.items():
        if not (ext / rel).is_file():
            fail(f"manifest: action icon {size} missing ({rel!r})")
    ok(f"manifest: MV3, permissions {sorted(permissions)}, local-only host permission, icons valid")

    # HTML pages: no inline script blocks and no inline event handlers.
    for page in sorted((ext / "src").glob("*.html")):
        html = page.read_text(encoding="utf-8")
        if re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html, flags=re.IGNORECASE):
            fail(f"{page.relative_to(REPO_ROOT)}: inline <script> block found")
        if re.search(r"<[^>]+\son[a-z]+\s*=", html, flags=re.IGNORECASE):
            fail(f"{page.relative_to(REPO_ROOT)}: inline event handler found")
        ok(f"extension page: {page.relative_to(REPO_ROOT)} has no inline scripts/handlers")

    js_files = sorted(p for p in (ext / "src").rglob("*.js"))
    if not js_files:
        fail("browser-extension/src: no JavaScript files found")
    node = shutil.which("node")
    if node is None:
        skip("node not found; skipping JavaScript syntax checks")
    else:
        for js in js_files:
            result = subprocess.run([node, "--check", str(js)], capture_output=True, text=True, cwd=ext)
            if result.returncode != 0:
                fail(f"node --check {js.relative_to(REPO_ROOT)}: {result.stderr.strip().splitlines()[-1] if result.stderr else 'failed'}")
        ok(f"extension JS syntax: {len(js_files)} file(s) pass node --check")

    privacy = ext / "PRIVACY.md"
    readme = ext / "README.md"
    for doc in (privacy, readme):
        if not doc.is_file() or doc.stat().st_size < 200:
            fail(f"extension documentation missing or too short: {doc.name}")
    ok("extension README.md and PRIVACY.md present")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> int:
    if yaml is None:
        print(
            "[FAIL] PyYAML is required for validation (pip install pyyaml). "
            "It is a validation-only dependency, not a runtime dependency.",
            file=sys.stderr,
        )
        return 2

    # JSON files
    for rel in (
        "frontend/package.json",
        "frontend/tsconfig.json",
        "browser-extension/manifest.json",
        "browser-extension/package.json",
    ):
        path = REPO_ROOT / rel
        if path.is_file():
            check_json(path)
    dashboards = sorted((REPO_ROOT / "infrastructure" / "observability" / "dashboards").glob("*.json"))
    if not dashboards:
        fail("no Grafana dashboard JSON found")
    for dashboard in dashboards:
        check_dashboard(dashboard)

    # YAML files
    yaml_files: list[Path] = []
    for pattern in (
        ".github/workflows/*.yml",
        ".github/workflows/*.yaml",
        ".github/dependabot.yml",
        "infrastructure/**/*.yml",
        "infrastructure/**/*.yaml",
    ):
        yaml_files.extend(sorted(REPO_ROOT.glob(pattern)))
    if (REPO_ROOT / "docker-compose.yml").is_file():
        yaml_files.append(REPO_ROOT / "docker-compose.yml")
    if not yaml_files:
        fail("no YAML files found to validate")

    for path in yaml_files:
        rel = path.relative_to(REPO_ROOT).as_posix()
        if rel.startswith("infrastructure/cloud/k8s/"):
            try:
                docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
            except Exception as exc:  # noqa: BLE001
                fail(f"YAML parse: {rel}: {exc}")
                continue
            docs = [d for d in docs if d is not None]
            check_k8s_docs(path, docs)
        elif rel.startswith("infrastructure/docker/docker-compose.apps.yml"):
            check_compose(path)
        elif rel in ("docker-compose.yml",):
            check_yaml(path)
        elif rel.endswith("alerts.yml"):
            check_alerts(path)
        else:
            check_yaml(path)

    # Kustomization coverage: every manifest should be referenced somewhere.
    k8s_dir = REPO_ROOT / "infrastructure" / "cloud" / "k8s"
    if k8s_dir.is_dir():
        kustomization = k8s_dir / "kustomization.yaml"
        if kustomization.is_file():
            kustom = load_yaml(kustomization) or {}
            resources = set(kustom.get("resources") or [])
            on_disk = {p.name for p in k8s_dir.glob("*.y*ml") if p.name not in ("kustomization.yaml",)}
            missing = sorted(on_disk - resources)
            if missing:
                fail(f"kustomization.yaml does not reference: {missing}")
            unknown = sorted(resources - on_disk)
            if unknown:
                fail(f"kustomization.yaml references missing files: {unknown}")
            ok(f"kustomization coverage: {len(resources)} resource(s)")
        else:
            fail("infrastructure/cloud/k8s/kustomization.yaml is missing")

    check_extension()

    print()
    if failures:
        print(f"FAILED: {len(failures)} problem(s) across {checks} check(s).")
        for failure in failures:
            print(f"  - {failure}")
        return 1
    print(f"All {checks} static infrastructure checks passed (no container builds were run).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
