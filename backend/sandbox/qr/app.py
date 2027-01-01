"""Optional FastAPI surface for the standalone QR decoding sandbox service.

Run with e.g. ``uvicorn sandbox.qr.app:app --host 0.0.0.0 --port 8300`` from ``backend/``.

The raw request body is the image to validate/decode. Invalid images and an unavailable
decoder return HTTP 200 with ``valid_image``/``error_code`` populated (they are analysis
outcomes); only transport-level problems (auth, oversize body, bad request) use 4xx.
"""

from __future__ import annotations

import hmac
import os
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse

from .decoder import QrDecoder

SERVICE_NAME = "sandbox-qr"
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
                detail={"code": "payload_too_large", "message": f"image exceeds {max_bytes} bytes"},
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
                detail={"code": "payload_too_large", "message": f"image exceeds {max_bytes} bytes"},
            )
        chunks.append(bytes(chunk))
    return b"".join(chunks)


def create_app(decoder: QrDecoder | None = None) -> FastAPI:
    """Application factory; tests may inject a custom ``QrDecoder``."""
    service_decoder = decoder or QrDecoder.from_env()
    application = FastAPI(
        title="PhishGuard Sandbox QR Decoding Service",
        version=SERVICE_VERSION,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    application.state.decoder = service_decoder

    @application.get("/health")
    async def health() -> dict[str, Any]:
        return {"status": "ok", "service": SERVICE_NAME, "version": SERVICE_VERSION}

    async def _handle_decode(request: Request, filename: str | None) -> JSONResponse:
        if filename is not None and len(filename) > MAX_FILENAME_CHARS:
            raise HTTPException(status_code=422, detail={"code": "invalid_filename", "message": "filename is too long"})
        raw = await _read_bounded_body(request, service_decoder.max_bytes)
        result = service_decoder.decode(raw, filename)
        return JSONResponse(content=result)

    @application.post("/decode", dependencies=[Depends(_require_internal_token)])
    async def decode_route(request: Request, filename: str | None = None) -> JSONResponse:
        return await _handle_decode(request, filename)

    @application.post("/v1/decode", include_in_schema=False, dependencies=[Depends(_require_internal_token)])
    async def decode_route_v1(request: Request, filename: str | None = None) -> JSONResponse:
        return await _handle_decode(request, filename)

    return application


app = create_app()

__all__ = ["app", "create_app"]
