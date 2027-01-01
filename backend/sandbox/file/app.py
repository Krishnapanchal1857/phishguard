"""Optional FastAPI surface for the standalone file-inspection sandbox service.

Run with e.g. ``uvicorn sandbox.file.app:app --host 0.0.0.0 --port 8200`` from ``backend/``.

The raw request body is the file to inspect (no multipart dependency, nothing written to
disk). ``?filename=`` is optional metadata only and is never used as a filesystem path.
Auth and body caps follow the same rules as the fetch service.
"""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from .inspector import DEFAULT_MAX_BYTES, FileInspector

SERVICE_NAME = "sandbox-file"
SERVICE_VERSION = "1.0.0"
MAX_FILENAME_CHARS = 255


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
                detail={"code": "payload_too_large", "message": f"file exceeds {max_bytes} bytes"},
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
                detail={"code": "payload_too_large", "message": f"file exceeds {max_bytes} bytes"},
            )
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def create_app(inspector: FileInspector | None = None) -> FastAPI:
    """Application factory; tests may inject a custom ``FileInspector``."""
    service_inspector = inspector or FileInspector(max_bytes=DEFAULT_MAX_BYTES)
    application = FastAPI(
        title="PhishGuard Sandbox File Inspection Service",
        version=SERVICE_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    application.state.inspector = service_inspector

    @application.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION}

    async def _handle_inspect(request: Request, filename: str | None) -> JSONResponse:
        if filename is not None and len(filename) > MAX_FILENAME_CHARS:
            raise HTTPException(status_code=422, detail={"code": "invalid_filename", "message": "filename is too long"})
        raw = await _read_bounded_body(request, service_inspector.max_bytes)
        result = service_inspector.inspect(raw, filename)
        return JSONResponse(content=result)

    @application.post("/inspect", dependencies=[Depends(_require_internal_token)])
    async def inspect_route(request: Request, filename: str | None = None) -> JSONResponse:
        return await _handle_inspect(request, filename)

    @application.post("/v1/inspect", include_in_schema=False, dependencies=[Depends(_require_internal_token)])
    async def inspect_route_v1(request: Request, filename: str | None = None) -> JSONResponse:
        return await _handle_inspect(request, filename)

    return application


app = create_app()

__all__ = ["app", "create_app"]
