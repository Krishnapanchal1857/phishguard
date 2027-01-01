"""File analyzer facade (delegates to the bounded static file inspector)."""

from __future__ import annotations

from detection.file_analyzer import analyze_file as _analyze_file_impl
from schemas.detection import DetectionResult


def analyze_file(data: bytes, filename: str | None = None) -> DetectionResult:
    """Statically inspect file bytes without executing or extracting them."""
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("file data must be bytes")
    return _analyze_file_impl(bytes(data), filename)


__all__ = ["analyze_file"]
