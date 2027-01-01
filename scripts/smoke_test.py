#!/usr/bin/env python3
"""Opt-in smoke test for a running PhishGuard AI API (local or staging).

Stdlib only (Python 3.12+). It never starts services, never writes files and
never prints passwords, API keys, bearer tokens or response bodies.

Examples
  # 1. Health check only (no credentials needed)
  python scripts/smoke_test.py --base-url http://localhost:8000

  # 2. Login + one URL scan (password from env avoids shell history)
  PHISHGUARD_SMOKE_PASSWORD='...' python scripts/smoke_test.py \\
      --email analyst@example.test --url https://example.com

  # 3. Scoped API key (org id required) without user login
  PHISHGUARD_SMOKE_API_KEY='pgk_...' python scripts/smoke_test.py \\
      --org-id <uuid> --url https://example.com --no-wait

Environment variables (used only when the matching flag is omitted):
  PHISHGUARD_SMOKE_PASSWORD, PHISHGUARD_SMOKE_API_KEY

Exit codes: 0 ok, 1 health/auth/scan failure or terminal failed/cancelled scan,
2 scan accepted but not terminal before --poll-timeout.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from typing import Any

TERMINAL_STATUSES = {"completed", "failed", "cancelled"}
DEFAULT_HEALTH_PATHS = ("/health", "/api/v1/health", "/healthz", "/api/v1/healthz")
MAX_RESPONSE_BYTES = 256 * 1024
UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)


@dataclass
class Response:
    status: int
    headers: dict[str, str]
    body: Any
    raw_text: str


def _parse_body(raw: bytes) -> tuple[Any, str]:
    text = raw.decode("utf-8", errors="replace")
    try:
        return json.loads(text), text
    except (ValueError, TypeError):
        return None, text


def http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    timeout: float = 15.0,
) -> Response:
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    request_headers = {"Accept": "application/json", "User-Agent": "phishguard-smoke-test/1.0"}
    if data is not None:
        request_headers["Content-Type"] = "application/json"
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            raw = resp.read(MAX_RESPONSE_BYTES)
            body, text = _parse_body(raw)
            return Response(resp.status, {k.lower(): v for k, v in resp.headers.items()}, body, text)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_RESPONSE_BYTES)
        except Exception:
            raw = b""
        body, text = _parse_body(raw)
        return Response(exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, body, text)


def problem_summary(resp: Response) -> str:
    """Safe, bounded summary of an error response: status + stable code/title only."""
    parts = [f"HTTP {resp.status}"]
    if isinstance(resp.body, dict):
        code = resp.body.get("code")
        title = resp.body.get("title")
        if isinstance(code, str) and code:
            parts.append(str(code)[:80])
        if isinstance(title, str) and title:
            parts.append(str(title).replace("\n", " ")[:100])
    return " - ".join(parts)


def strip_trailing_slash(url: str) -> str:
    return url.rstrip("/")


def check_health(base_url: str, health_path: str | None, timeout: float) -> bool:
    paths = [health_path] if health_path else list(DEFAULT_HEALTH_PATHS)
    if health_path and not health_path.startswith("/"):
        paths = ["/" + health_path]
    for path in paths:
        url = f"{base_url}{path}"
        try:
            resp = http_json("GET", url, timeout=timeout)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            print(f"[FAIL] health {path}: cannot reach {base_url} ({reason})")
            return False
        if resp.status == 200:
            print(f"[ OK ] health {path}: HTTP 200")
            return True
        if resp.status == 404 and health_path is None:
            continue
        if 200 <= resp.status < 300:
            print(f"[ OK ] health {path}: HTTP {resp.status}")
            return True
        if resp.status in (401, 403):
            print(f"[FAIL] health {path}: {problem_summary(resp)}")
            return False
        print(f"[warn] health {path}: {problem_summary(resp)}")
    print(f"[FAIL] health: none of {', '.join(paths)} returned 2xx on {base_url}")
    return False


def login(api_base: str, email: str, password: str, timeout: float) -> tuple[str, str] | None:
    try:
        resp = http_json("POST", f"{api_base}/auth/login", json_body={"email": email, "password": password}, timeout=timeout)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"[FAIL] login: request error ({getattr(exc, 'reason', exc)})")
        return None
    if resp.status != 200 or not isinstance(resp.body, dict):
        print(f"[FAIL] login: {problem_summary(resp)}")
        return None
    token = resp.body.get("access_token")
    organizations = resp.body.get("organizations") or []
    org_id = ""
    if isinstance(organizations, list) and organizations and isinstance(organizations[0], dict):
        candidate = organizations[0].get("id")
        if isinstance(candidate, str):
            org_id = candidate
    if not isinstance(token, str) or not token:
        print("[FAIL] login: response did not include an access token")
        return None
    print(f"[ OK ] login: authenticated (organizations returned: {len(organizations) if isinstance(organizations, list) else 0})")
    return token, org_id


def extract_investigation_id(resp: Response) -> str | None:
    if isinstance(resp.body, dict):
        candidate = resp.body.get("id")
        if isinstance(candidate, str) and candidate:
            return candidate
        investigation = resp.body.get("investigation")
        if isinstance(investigation, dict) and isinstance(investigation.get("id"), str):
            return investigation["id"]
    location = resp.headers.get("location", "")
    match = UUID_RE.search(location)
    if match:
        return match.group(0)
    return None


def poll_investigation(
    api_base: str,
    investigation_id: str,
    headers: dict[str, str],
    *,
    timeout: float,
    poll_interval: float,
) -> str:
    deadline = time.monotonic() + timeout
    last_status = ""
    last_phase = ""
    status_url = f"{api_base}/investigations/{urllib.parse.quote(investigation_id, safe='')}/status"
    while True:
        try:
            resp = http_json("GET", status_url, headers=headers, timeout=min(10.0, max(2.0, deadline - time.monotonic())))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"[warn] status poll failed: {getattr(exc, 'reason', exc)}")
            resp = None
        if resp is not None:
            if resp.status == 200 and isinstance(resp.body, dict):
                last_status = str(resp.body.get("status", ""))
                last_phase = str(resp.body.get("current_phase", "") or "")
                print(f"       investigation status={last_status or '?'} phase={last_phase or '-'}")
                if last_status in TERMINAL_STATUSES:
                    return last_status
            elif resp.status in (401, 403, 404, 409):
                print(f"[FAIL] status poll: {problem_summary(resp)}")
                return "poll_error"
            elif resp.status >= 500:
                print(f"[warn] status poll: {problem_summary(resp)}")
        if time.monotonic() >= deadline:
            return "timeout"
        time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Opt-in smoke test for a running PhishGuard AI API (health, login, optional URL scan).",
    )
    parser.add_argument("--base-url", default=os.environ.get("PHISHGUARD_SMOKE_BASE_URL", "http://localhost:8000"))
    parser.add_argument("--api-prefix", default="/api/v1", help="API path prefix (default: /api/v1).")
    parser.add_argument("--health-path", default=None, help="Explicit health path; default probes /health and /api/v1/health.")
    parser.add_argument("--timeout", type=float, default=15.0, help="Per-request timeout in seconds (default: 15).")
    parser.add_argument("--email", default=os.environ.get("PHISHGUARD_SMOKE_EMAIL"))
    parser.add_argument("--password", default=None, help="Prefer PHISHGUARD_SMOKE_PASSWORD env var to avoid shell history.")
    parser.add_argument("--api-key", default=None, help="Scoped API key (or PHISHGUARD_SMOKE_API_KEY). Password login is used if set.")
    parser.add_argument("--org-id", default=None, help="Organization UUID (defaults to first org from login response).")
    parser.add_argument("--url", default=None, help="If set, submit one URL scan via POST /scan/url.")
    parser.add_argument("--no-wait", action="store_true", help="Return after the scan is accepted; do not poll status.")
    parser.add_argument("--poll-timeout", type=float, default=90.0, help="Seconds to wait for terminal status (default: 90).")
    parser.add_argument("--poll-interval", type=float, default=2.0, help="Seconds between status polls (default: 2).")
    args = parser.parse_args(argv)

    base_url = strip_trailing_slash(args.base_url.strip())
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        print("--base-url must be an absolute http(s) URL, e.g. http://localhost:8000", file=sys.stderr)
        return 1
    api_prefix = "/" + args.api_prefix.strip("/") if args.api_prefix.strip("/") else ""
    api_base = f"{base_url}{api_prefix}"

    if not check_health(base_url, args.health_path, args.timeout):
        return 1

    password = args.password or os.environ.get("PHISHGUARD_SMOKE_PASSWORD")
    api_key = args.api_key or os.environ.get("PHISHGUARD_SMOKE_API_KEY")
    access_token: str | None = None
    org_id = (args.org_id or "").strip()

    if args.email and password:
        result = login(api_base, args.email, password, args.timeout)
        if result is None:
            return 1
        access_token, login_org = result
        org_id = org_id or login_org
    elif api_key:
        access_token = api_key
        print("[ OK ] auth: using scoped API key from arguments/environment")
    elif args.email or args.url:
        print(
            "[FAIL] auth: --url needs --email with a password (PHISHGUARD_SMOKE_PASSWORD) "
            "or an --api-key. Health check passed; nothing else was run.",
            file=sys.stderr,
        )
        return 1
    else:
        print("[ OK ] smoke: health check passed; no credentials supplied, skipping auth and scan.")
        return 0

    if not org_id:
        print("[FAIL] auth: no organization id available; pass --org-id.", file=sys.stderr)
        return 1

    if not args.url:
        print("[ OK ] smoke: authentication passed; no --url supplied, skipping scan.")
        return 0

    target_url = args.url.strip()
    if not target_url or any(ch in target_url for ch in "\r\n"):
        print("[FAIL] scan: --url must be a single-line URL.", file=sys.stderr)
        return 1

    headers = {
        "Authorization": f"Bearer {access_token}",
        "X-Organization-Id": org_id,
        "Idempotency-Key": str(uuid.uuid4()),
    }
    try:
        resp = http_json("POST", f"{api_base}/scan/url", headers=headers, json_body={"url": target_url}, timeout=args.timeout)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        print(f"[FAIL] scan: request error ({getattr(exc, 'reason', exc)})")
        return 1
    if resp.status not in (200, 202):
        print(f"[FAIL] scan: {problem_summary(resp)}")
        return 1

    investigation_id = extract_investigation_id(resp)
    if not investigation_id:
        print(f"[FAIL] scan: accepted with HTTP {resp.status} but no investigation id or Location header was returned")
        return 1
    reused = isinstance(resp.body, dict) and bool(resp.body.get("reused"))
    print(f"[ OK ] scan: HTTP {resp.status} investigation={investigation_id} reused={str(reused).lower()}")

    if args.no_wait:
        print(f"       not waiting (--no-wait). Open {base_url}/investigations/{investigation_id} in the web app.")
        return 0

    if args.poll_timeout <= 0:
        print("[FAIL] --poll-timeout must be positive", file=sys.stderr)
        return 1
    final = poll_investigation(
        api_base,
        investigation_id,
        {"Authorization": f"Bearer {access_token}", "X-Organization-Id": org_id},
        timeout=args.poll_timeout,
        poll_interval=max(0.2, args.poll_interval),
    )
    if final == "completed":
        print(f"[ OK ] smoke: investigation {investigation_id} completed")
        return 0
    if final == "timeout":
        print(f"[warn] smoke: investigation {investigation_id} not terminal after {args.poll_timeout:.0f}s")
        return 2
    if final == "poll_error":
        print(f"[FAIL] smoke: could not poll investigation {investigation_id}")
        return 1
    print(f"[FAIL] smoke: investigation {investigation_id} ended with status={final}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
