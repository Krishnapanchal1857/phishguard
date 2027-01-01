"""ASGI middleware: request IDs, security headers, cache policy and JSON body bound."""

from __future__ import annotations

import json
import re
import uuid
from typing import Any

from starlette.requests import Request
from starlette.responses import Response

from api.config import Settings, get_settings
from api.errors import PROBLEM_MEDIA_TYPE, problem_response

REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_.:\-]{1,64}$")

SECURITY_HEADERS: dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-site",
    "X-Permitted-Cross-Domain-Policies": "none",
}

API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
HSTS_VALUE = "max-age=63072000; includeSubDomains"


def sanitize_request_id(raw: str | None) -> str:
    value = (raw or "").strip()
    if value and REQUEST_ID_RE.match(value):
        return value
    return "req_" + uuid.uuid4().hex


def _apply_security_headers(headers: Any, *, is_html: bool, settings: Settings) -> None:
    for key, value in SECURITY_HEADERS.items():
        headers.setdefault(key, value)
    if not is_html:
        headers.setdefault("Content-Security-Policy", API_CSP)
    if settings.cookie_secure:
        headers.setdefault("Strict-Transport-Security", HSTS_VALUE)


class RequestContextMiddleware:
    """Pure ASGI middleware.

    * accepts or generates ``X-Request-Id`` and stores it in ``request.state.request_id``
    * echoes ``X-Request-Id`` on every response
    * adds conservative security headers and ``Cache-Control: no-store`` by default
    * rejects oversized JSON request bodies with ``413`` problem+json
    """

    def __init__(self, app: Any, settings: Settings | None = None) -> None:
        self.app = app
        self._settings = settings

    def _resolve_settings(self) -> Settings:
        return self._settings or get_settings()

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        settings = self._resolve_settings()
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        request_id = sanitize_request_id(headers.get("x-request-id"))
        state = scope.setdefault("state", {})
        state["request_id"] = request_id

        # Bound JSON request bodies before Pydantic parses them.
        if scope.get("method") in {"POST", "PUT", "PATCH"}:
            content_type = (headers.get("content-type") or "").lower()
            max_bytes = getattr(settings, "max_json_body_bytes", 1_048_576)
            try:
                content_length = int(headers.get("content-length") or "0")
            except ValueError:
                content_length = 0
            if content_type.startswith("application/json") and content_length > max_bytes:
                request = Request(scope)
                response = problem_response(
                    request,
                    status_code=413,
                    code="payload_too_large",
                    title="Payload too large",
                    detail=f"JSON request bodies are limited to {max_bytes} bytes.",
                )
                await response(scope, receive, send)
                return

        started = False

        async def send_wrapper(message: dict[str, Any]) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                raw_headers = list(message.get("headers", []))
                lower = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in raw_headers}
                if "x-request-id" not in lower:
                    raw_headers.append((b"x-request-id", request_id.encode("latin-1")))
                content_type = lower.get("content-type", "").lower()
                is_html = content_type.startswith("text/html")
                is_sse = content_type.startswith("text/event-stream")

                class _HeaderView:
                    def __init__(self) -> None:
                        self._items = raw_headers
                        self._lower = lower

                    def setdefault(self, key: str, value: str) -> None:
                        lk = key.lower()
                        if lk not in self._lower:
                            self._items.append((lk.encode("latin-1"), value.encode("latin-1")))
                            self._lower[lk] = value

                view = _HeaderView()
                _apply_security_headers(view, is_html=is_html, settings=settings)
                if not is_sse:
                    view.setdefault("Cache-Control", "no-store")
                message = {**message, "headers": view._items}
            await send(message)

        await self.app(scope, receive, send_wrapper)


def problem_body_for_413(detail: str) -> bytes:  # pragma: no cover - helper for custom servers
    return json.dumps(
        {"type": "https://phishguard.ai/problems/payload-too-large", "title": "Payload too large", "status": 413, "detail": detail},
        separators=(",", ":"),
    ).encode("utf-8")


class JsonResponseTooLarge(Response):
    media_type = PROBLEM_MEDIA_TYPE  # pragma: no cover - optional response helper
