"""RFC 9457 problem+json error handling (owned by backend-core)."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("phishguard.errors")

PROBLEM_MEDIA_TYPE = "application/problem+json"
PROBLEM_TYPE_BASE = "https://phishguard.ai/problems/"


class ProblemError(Exception):
    """Domain error rendered as an RFC 9457 problem+json response."""

    def __init__(
        self,
        status_code: int,
        code: str,
        title: str,
        detail: str | None = None,
        errors: list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(detail or title)
        self.status_code = int(status_code)
        self.code = code
        self.title = title
        self.detail = detail
        self.errors = list(errors) if errors else []
        self.headers = dict(headers) if headers else {}


def request_id_of(request: Request) -> str:
    rid = getattr(request.state, "request_id", None)
    if rid:
        return str(rid)
    return request.headers.get("x-request-id") or "req_unknown"


def problem_response(
    request: Request,
    *,
    status_code: int,
    code: str,
    title: str,
    detail: str | None = None,
    errors: list[dict[str, Any]] | None = None,
    headers: dict[str, str] | None = None,
    type_uri: str | None = None,
) -> JSONResponse:
    body: dict[str, Any] = {
        "type": type_uri or f"{PROBLEM_TYPE_BASE}{code.replace('_', '-')}",
        "title": title,
        "status": int(status_code),
        "instance": request.url.path,
        "code": code,
        "request_id": request_id_of(request),
        "errors": errors or [],
    }
    if detail is not None:
        body["detail"] = detail
    response_headers = dict(headers or {})
    return JSONResponse(
        status_code=int(status_code),
        content=jsonable_encoder(body),
        media_type=PROBLEM_MEDIA_TYPE,
        headers=response_headers or None,
    )


async def problem_error_handler(request: Request, exc: ProblemError) -> JSONResponse:
    response = problem_response(
        request,
        status_code=exc.status_code,
        code=exc.code,
        title=exc.title,
        detail=exc.detail,
        errors=exc.errors,
        headers=exc.headers,
    )
    return response


def _validation_errors(exc: RequestValidationError) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    for err in exc.errors():
        loc = [str(part) for part in err.get("loc", ())]
        if loc and loc[0] in {"body", "query", "path", "header", "cookie"} and len(loc) > 1:
            loc = loc[1:]
        field = ".".join(loc) if loc else "request"
        message = err.get("msg") or "Invalid value"
        ctx = err.get("ctx")
        if ctx:
            try:
                message = message.format(**{k: str(v) for k, v in ctx.items()})
            except Exception:  # pragma: no cover - defensive formatting
                pass
        issues.append(
            {
                "field": field,
                "code": str(err.get("type") or "validation_error"),
                "message": str(message),
            }
        )
    return issues


async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return problem_response(
        request,
        status_code=422,
        code="validation_error",
        title="Request validation failed",
        detail="One or more request fields are invalid.",
        errors=_validation_errors(exc),
    )


_HTTP_DEFAULTS: dict[int, tuple[str, str]] = {
    400: ("bad_request", "Bad request"),
    401: ("not_authenticated", "Authentication required"),
    403: ("forbidden", "Forbidden"),
    404: ("not_found", "Resource not found"),
    405: ("method_not_allowed", "Method not allowed"),
    409: ("conflict", "Conflict"),
    413: ("payload_too_large", "Payload too large"),
    415: ("unsupported_media_type", "Unsupported media type"),
    422: ("validation_error", "Request validation failed"),
    429: ("rate_limited", "Too many requests"),
    500: ("internal_error", "Internal server error"),
    503: ("service_unavailable", "Service unavailable"),
}


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code, title = _HTTP_DEFAULTS.get(exc.status_code, ("http_error", "Request failed"))
    detail = exc.detail if isinstance(exc.detail, str) and exc.detail else None
    if detail in {"Not Found", "Method Not Allowed"}:
        detail = None
    headers = dict(exc.headers or {})
    if exc.status_code == 401 and "WWW-Authenticate" not in headers:
        headers["WWW-Authenticate"] = "Bearer"
    return problem_response(
        request,
        status_code=exc.status_code,
        code=code,
        title=title,
        detail=detail,
        headers=headers,
    )


async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled error on %s %s (request_id=%s)", request.method, request.url.path, request_id_of(request))
    return problem_response(
        request,
        status_code=500,
        code="internal_error",
        title="Internal server error",
        detail="An unexpected error occurred. The request id can be used to correlate server logs.",
    )


def register_exception_handlers(app: FastAPI) -> None:
    app.add_exception_handler(ProblemError, problem_error_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(StarletteHTTPException, http_exception_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)
