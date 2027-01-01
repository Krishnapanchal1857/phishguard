"""Pydantic v2 contracts for deterministic detection results.

These models are the boundary between deterministic analyzers (``detection.*``) and
the risk engine / workflow. They are intentionally strict: findings are structured
evidence, never free text, and payloads must be bounded, JSON-safe dictionaries.
"""

from __future__ import annotations

import json
import math
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

#: Hard bound on a single finding payload (serialized JSON bytes).
MAX_PAYLOAD_BYTES = 64 * 1024

_INDICATOR_TYPES = frozenset(
    {
        "url",
        "domain",
        "ip",
        "file_hash",
        "email_address",
        "phone_number",
        "upi_id",
        "certificate_fingerprint",
        "favicon_hash",
        "qr_payload_hash",
    }
)


def _assert_json_safe(value: Any, *, depth: int = 0) -> None:
    """Reject non-JSON values, non-finite floats and unbounded nesting."""
    if depth > 12:
        raise ValueError("payload nesting exceeds maximum depth of 12")
    if value is None or isinstance(value, (bool, str, int)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("payload contains a non-finite float")
        return
    if isinstance(value, (list, tuple)):
        if len(value) > 500:
            raise ValueError("payload list exceeds maximum length of 500")
        for item in value:
            _assert_json_safe(item, depth=depth + 1)
        return
    if isinstance(value, dict):
        if len(value) > 200:
            raise ValueError("payload mapping exceeds maximum size of 200 keys")
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("payload keys must be strings")
            if len(key) > 200:
                raise ValueError("payload key exceeds maximum length of 200")
            _assert_json_safe(item, depth=depth + 1)
        return
    raise ValueError(f"payload contains non-JSON value of type {type(value).__name__}")


class Finding(BaseModel):
    """One structured piece of detection evidence.

    A finding is exactly one of: a positive finding (``is_positive=True``), a clean
    check (``is_clean_check=True``) or a coverage gap (``is_coverage_gap=True``).
    Coverage gaps are not evidence of safety or malice.
    """

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True, validate_assignment=True)

    category: str = Field(min_length=1, max_length=64, pattern=r"^[a-z][a-z0-9_]*$")
    severity: float = Field(ge=0.0, le=1.0, description="How bad if true (0..1)")
    reliability: float = Field(ge=0.0, le=1.0, description="Source trust x method confidence (0..1)")
    freshness: float = Field(ge=0.0, le=1.0, description="Timestamp decay factor (0..1)")
    source_name: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    summary: str = Field(default="", max_length=2000)
    evidence_type: str = Field(default="rule_match", min_length=1, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)
    is_positive: bool = True
    is_clean_check: bool = False
    is_coverage_gap: bool = False
    source_reported_at: datetime | None = None

    @field_validator("severity", "reliability", "freshness", mode="before")
    @classmethod
    def _finite_number(cls, value: Any) -> Any:
        if isinstance(value, bool):
            raise ValueError("numeric score must not be boolean")
        if isinstance(value, (int, float)) and not math.isfinite(float(value)):
            raise ValueError("numeric score must be finite")
        return value

    @field_validator("payload")
    @classmethod
    def _payload_json_safe(cls, value: dict[str, Any]) -> dict[str, Any]:
        _assert_json_safe(value)
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"payload exceeds {MAX_PAYLOAD_BYTES} bytes when serialized")
        return value

    @field_validator("evidence_type")
    @classmethod
    def _evidence_type_format(cls, value: str) -> str:
        if not value.replace("_", "").isalnum():
            raise ValueError("evidence_type must be snake_case alphanumeric")
        return value

    @field_validator("source_name")
    @classmethod
    def _no_control_chars(cls, value: str) -> str:
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("field must not contain control characters")
        return value


class ExtractedIndicator(BaseModel):
    """A normalized indicator extracted from an artifact (not a verdict)."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    indicator_type: str = Field(min_length=1, max_length=64)
    value: str = Field(min_length=1, max_length=8192)
    display_value: str | None = Field(default=None, max_length=8192)

    @field_validator("indicator_type")
    @classmethod
    def _known_type(cls, value: str) -> str:
        if value not in _INDICATOR_TYPES:
            raise ValueError(f"unsupported indicator_type: {value}")
        return value

    @field_validator("value", "display_value")
    @classmethod
    def _no_control_chars(cls, value: str | None) -> str | None:
        if value is None:
            return value
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError("indicator must not contain control characters")
        return value


class DetectionResult(BaseModel):
    """Output of one deterministic analyzer. Never contains a final risk score."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    artifact_type: str = Field(min_length=1, max_length=32, pattern=r"^[a-z][a-z0-9_]*$")
    normalized_artifact: dict[str, Any] = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list, max_length=500)
    extracted_indicators: list[ExtractedIndicator] = Field(default_factory=list, max_length=500)
    warnings: list[str] = Field(default_factory=list, max_length=100)
    module_versions: dict[str, str] = Field(default_factory=dict)

    @field_validator("normalized_artifact")
    @classmethod
    def _normalized_json_safe(cls, value: dict[str, Any]) -> dict[str, Any]:
        _assert_json_safe(value)
        encoded = json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
        if len(encoded.encode("utf-8")) > 256 * 1024:
            raise ValueError("normalized_artifact exceeds 256 KiB when serialized")
        return value

    @field_validator("warnings")
    @classmethod
    def _bounded_warning(cls, values: list[str]) -> list[str]:
        for warning in values:
            if len(warning) > 1000:
                raise ValueError("warning exceeds 1000 characters")
        return values


__all__ = [
    "DetectionResult",
    "ExtractedIndicator",
    "Finding",
    "MAX_PAYLOAD_BYTES",
]
