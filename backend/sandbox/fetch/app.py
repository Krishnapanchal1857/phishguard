"""Optional FastAPI surface for the standalone fetch sandbox service.

Run with e.g. ``uvicorn sandbox.fetch.app:app --host 0.0.0.0 --port 8100`` from ``backend/``.

Auth: when ``INTERNAL_SERVICE_TOKEN`` is set, every route except ``/health`` requires
``X-Internal-Service-Token: <token>`` or ``Authorization: Bearer <token>`` (constant-time
comparison). When the variable is unset the service runs in local-dev open mode; production
deployments must set it. Request bodies are read with a hard byte cap before parsing.
"""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from .fetcher import (
    DEFAULT_MAX_BYTES,
    MAX_REDIRECTS,
    MAX_RESPONSE_BYTES,
    MAX_URL_LENGTH,
    Fetcher,
)

SERVICE_NAME = "sandbox-fetch"
SERVICE_VERSION = "1.0.0"
MAX_REQUEST_BODY_BYTES = 64 * 1024


class FetchRequestModel(BaseModel):
    """Request body for ``POST /fetch`` (equivalent to ``schemas.sandbox.FetchRequest``)."""

    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=MAX_URL_LENGTH)
    max_redirects: int = Field(default=MAX_REDIRECTS, ge=0, le=MAX_REDIRECTS)
    max_bytes: int = Field(default=DEFAULT_MAX_BYTES, ge=1, le=MAX_RESPONSE_BYTES)
    total_timeout_seconds: float = Field(default=10.0, gt=0, le=30.0)
    connect_timeout_seconds: float = Field(default=3.0, gt=0, le=10.0)


def _require_internal_token(request: Request) -> None:
    expected = os.environ.get("INTERNAL_SERVICE_TOKEN", "").strip()
    if not expected:
        return
    supplied = request.headers.get("x-internal-service-token", "").strip()
    if not supplied:
        authorization = request.headers.get("authorization", "")
        if authorization.lower().startswith("bearer "):
            supplied = authorization[7:].strip()
    if not supplied or not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(
            status_code=401,
            detail={"code": "unauthorized", "message": "missing or invalid internal service token"},
            headers={"WWW-Authenticate": "Bearer"},
        )


async def _read_bounded_body(request: Request, max_bytes: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            declared_length = int(declared)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail={"code": "invalid_content_length"}) from exc
        if declared_length < 0:
            raise HTTPException(status_code=400, detail={"code": "invalid_content_length"})
        if declared_length > max_bytes:
            raise HTTPException(
                status_code=413,
                detail={"code": "payload_too_large", "message": f"request body exceeds {max_bytes} bytes"},
            )
    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        if not chunk:
            continue
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=413,
                detail={"code": "payload_too_large", "message": f"request body exceeds {max_bytes} bytes"},
            )
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def create_app(fetcher: Fetcher | None = None) -> FastAPI:
    """Application factory; tests inject a ``Fetcher`` with fake resolver/connector."""
    service_fetcher = fetcher or Fetcher.from_env()
    application = FastAPI(
        title="PhishGuard Sandbox Fetch Service",
        version=SERVICE_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    application.state.fetcher = service_fetcher

    @application.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION}

    async def _handle_fetch(request: Request) -> JSONResponse:
        raw = await _read_bounded_body(request, MAX_REQUEST_BODY_BYTES)
        if not raw:
            raise HTTPException(status_code=422, detail={"code": "invalid_request", "message": "empty body"})
        try:
            payload = FetchRequestModel.model_validate_json(raw)
        except ValidationError as exc:
            issues = [
                {"loc": [str(part) for part in err.get("loc", ())], "msg": str(err.get("msg", ""))[:200]}
                for err in exc.errors()[:10]
            ]
            raise HTTPException(
                status_code=422,
                detail={"code": "invalid_request", "errors": issues},
            ) from exc
        result = await service_fetcher.fetch(
            payload.url,
            max_redirects=payload.max_redirects,
            max_bytes=payload.max_bytes,
            total_timeout=payload.total_timeout_seconds,
            connect_timeout=payload.connect_timeout_seconds,
        )
        return JSONResponse(content=result.to_dict())

    @application.post("/fetch", dependencies=[Depends(_require_internal_token)])
    async def fetch_route(request: Request) -> JSONResponse:
        return await _handle_fetch(request)

    @application.post("/v1/fetch", include_in_schema=False, dependencies=[Depends(_require_internal_token)])
    async def fetch_route_v1(request: Request) -> JSONResponse:
        return await _handle_fetch(request)

    return application


app = create_app()

__all__ = ["FetchRequestModel", "app", "create_app"]
