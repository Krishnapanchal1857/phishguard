"""URL analyzer facade (delegates to the packed deterministic URL analyzer)."""

from __future__ import annotations

from detection.url_analyzer import analyze_url as _analyze_url_impl
from schemas.detection import DetectionResult


def analyze_url(url: str) -> DetectionResult:
    """Analyze one URL without network access. Raises ValueError on invalid input."""
    if not isinstance(url, str) or not url.strip():
        raise ValueError("URL must be a non-empty string")
    return _analyze_url_impl(url)


__all__ = ["analyze_url"]
