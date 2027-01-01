"""Caller-facing models for the standalone sandbox services.

The sandbox packages (``backend/sandbox/**``) do not import these schemas or any
backend core module; each service defines equivalent local dataclasses/Pydantic
models and returns the same field names so workers can validate responses with
these models.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

MAX_FETCH_BYTES_HARD_CAP = 5 * 1024 * 1024
DEFAULT_FETCH_BYTES = 2 * 1024 * 1024


# ---------------------------------------------------------------------------
# Fetch
# ---------------------------------------------------------------------------


class FetchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str = Field(min_length=1, max_length=8192)
    max_redirects: int = Field(default=5, ge=0, le=5)
    max_bytes: int = Field(default=DEFAULT_FETCH_BYTES, ge=1, le=MAX_FETCH_BYTES_HARD_CAP)
    timeout_seconds: float = Field(default=10.0, gt=0, le=30)
    connect_timeout_seconds: float = Field(default=3.0, gt=0, le=10)


class RedirectHop(BaseModel):
    model_config = ConfigDict(extra="forbid")

    url: str
    status_code: int
    location: str | None = None
    ip_address: str | None = None


class TlsInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    sans: list[str] = Field(default_factory=list)
    not_before: str | None = None
    not_after: str | None = None
    verified: bool = False


class FetchResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    success: bool
    error_code: str | None = None
    error_message: str | None = None
    requested_url: str | None = None
    final_url: str | None = None
    status_code: int | None = None
    redirects: list[RedirectHop] = Field(default_factory=list)
    headers: dict[str, str] = Field(default_factory=dict)
    tls: TlsInfo | None = None
    body_text_excerpt: str = ""
    body_sha256: str | None = None
    body_bytes: int = 0
    truncated: bool = False
    content_type: str | None = None
    ip_address: str | None = None
    elapsed_ms: int = 0


# ---------------------------------------------------------------------------
# File inspection
# ---------------------------------------------------------------------------


class ArchiveSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: str = "zip"
    entries: int = 0
    total_uncompressed_bytes: int = 0
    largest_entry_bytes: int = 0
    max_compression_ratio: float = 0.0
    encrypted: bool = False
    truncated: bool = False
    suspicious_paths: list[str] = Field(default_factory=list)
    sample_entries: list[str] = Field(default_factory=list)


class DocumentSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: str
    encrypted: bool = False
    macro_flags: list[str] = Field(default_factory=list)
    flags: list[str] = Field(default_factory=list)
    features: dict[str, Any] = Field(default_factory=dict)


class FileInspectionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sha256: str
    sha1: str
    md5: str
    size: int
    filename: str | None = None
    extension: str | None = None
    detected_type: str
    mime_guess: str
    magic_hex: str
    extension_mismatch: bool = False
    is_archive: bool = False
    archive: ArchiveSummary | None = None
    document: DocumentSummary | None = None
    macro_flags: list[str] = Field(default_factory=list)
    risk_flags: list[str] = Field(default_factory=list)
    coverage_gaps: list[str] = Field(default_factory=list)
    embedded_objects: int = 0
    analyzable: bool = True
    limits: dict[str, Any] = Field(default_factory=dict)


# ---------------------------------------------------------------------------
# QR decode
# ---------------------------------------------------------------------------

QrPayloadType = Literal["url", "upi", "wifi", "vcard", "text", "other"]


class DecodedQrPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: str
    payload_type: QrPayloadType
    length: int


class QrDecodeResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    valid_image: bool
    image_format: str | None = None
    width: int | None = None
    height: int | None = None
    decoded: list[DecodedQrPayload] = Field(default_factory=list)
    issues: list[str] = Field(default_factory=list)
    error_code: str | None = None
    error_message: str | None = None
    pillow_available: bool = False
    cv2_available: bool = False
    decode_engine: str | None = None


__all__ = [
    "ArchiveSummary",
    "DEFAULT_FETCH_BYTES",
    "DecodedQrPayload",
    "DocumentSummary",
    "FetchRequest",
    "FetchResult",
    "FileInspectionResult",
    "MAX_FETCH_BYTES_HARD_CAP",
    "QrDecodeResult",
    "QrPayloadType",
    "RedirectHop",
    "TlsInfo",
]
