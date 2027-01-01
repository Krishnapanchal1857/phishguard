"""Shared helpers for deterministic artifact analyzers."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import urlparse

import detection.constants as C
from detection.normalization import (
    InvalidURLError,
    UnsupportedSchemeError,
    dedupe_indicators,
    make_indicator,
    positive_finding,
)
from detection.url_analyzer import analyze_url
from schemas.detection import DetectionResult, ExtractedIndicator, Finding

# Defanged + normal URL extraction. Trailing punctuation is trimmed.
_URL_RE = re.compile(
    r"(?i)(?:\b(?:https?|hxxps?)://|\bwww\.)[^\s<>\"'\]\)\}]+"
)
_BARE_DOMAIN_RE = re.compile(
    r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24})(?::\d{1,5})?(?:/[^\s<>\"'\]\)\}]*)?"
)
_UPI_RE = re.compile(r"(?i)\bupi://pay\?[^\s<>\"']+")
_VPA_RE = re.compile(r"(?i)\b[a-z0-9._-]{2,64}@[a-z][a-z0-9.\-]{1,40}\b")
_PHONE_RE = re.compile(r"(?<!\w)(?:\+?91[\s-]?)?[6-9]\d{9}(?!\w)")
_EMAIL_RE = re.compile(r"(?i)\b[a-z0-9._%+\-]{1,64}@[a-z0-9.\-]{2,253}\.[a-z]{2,24}\b")

_TRAILING = ".,;:!?)]}>'\"`"


def clean_url_candidate(raw: str) -> str:
    return raw.strip().rstrip(_TRAILING)


def extract_urls(text: str, *, limit: int = 25) -> list[str]:
    """Extract unique URL candidates from free text (first-seen order)."""
    if not text:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for match in _URL_RE.finditer(text):
        candidate = clean_url_candidate(match.group(0))
        low = candidate.lower()
        if low.startswith("www."):
            candidate = "http://" + candidate
        if candidate.lower() not in seen:
            seen.add(candidate.lower())
            found.append(candidate)
        if len(found) >= limit:
            return found
    for match in _BARE_DOMAIN_RE.finditer(text):
        candidate = clean_url_candidate(match.group(0))
        if not candidate or candidate.lower() in seen:
            continue
        # Skip plain filenames and e-mail domains without a scheme.
        host = candidate.split("/", 1)[0].split(":", 1)[0].lower()
        if host.endswith(tuple("." + ext for ext in C.DOCUMENT_LIKE_EXTENSIONS | C.IMAGE_EXTENSIONS)):
            continue
        if host in C.BRAND_DOMAINS.get("google", frozenset()):
            continue
        found.append("http://" + candidate)
        seen.add(candidate.lower())
        if len(found) >= limit:
            break
    return found


def extract_upi(text: str, *, limit: int = 10) -> list[str]:
    out: list[str] = []
    for match in _UPI_RE.finditer(text or ""):
        value = match.group(0).rstrip(_TRAILING)
        if value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def extract_emails(text: str, *, limit: int = 20) -> list[str]:
    out: list[str] = []
    for match in _EMAIL_RE.finditer(text or ""):
        value = match.group(0).rstrip(_TRAILING).lower()
        if value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def extract_phones(text: str, *, limit: int = 10) -> list[str]:
    out: list[str] = []
    for match in _PHONE_RE.finditer(text or ""):
        value = re.sub(r"[^\d+]", "", match.group(0))
        if value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def safe_analyze_url(url: str) -> DetectionResult | None:
    try:
        return analyze_url(url)
    except (InvalidURLError, UnsupportedSchemeError, ValueError):
        return None


def url_risk_signals(urls: list[str], *, limit: int = 15) -> dict[str, Any]:
    """Analyze each URL and aggregate positive findings by category for parent analyzers."""
    analyzed: list[dict[str, Any]] = []
    indicators: list[ExtractedIndicator] = []
    by_category: dict[str, list[Finding]] = {}
    for raw in urls[:limit]:
        result = safe_analyze_url(raw)
        if result is None:
            continue
        positives = [f for f in result.findings if f.is_positive and not f.is_clean_check and not f.is_coverage_gap]
        analyzed.append(
            {
                "url": raw,
                "positive_count": len(positives),
                "max_severity": max((float(f.severity) for f in positives), default=0.0),
                "categories": sorted({f.category for f in positives}),
                "brands": result.normalized_artifact.get("brands_referenced") or [],
            }
        )
        for finding in positives:
            by_category.setdefault(finding.category, []).append(finding)
        indicators.extend(result.extracted_indicators)
    return {"analyzed": analyzed, "indicators": indicators, "by_category": by_category}


def channel_script_profile(text: str) -> tuple[str, float, bool]:
    """Return (script family, confidence, low_confidence_flag) for message text."""
    devanagari = sum(1 for ch in text if 0x0900 <= ord(ch) <= 0x097F)
    latin = sum(1 for ch in text if ("a" <= ch.lower() <= "z"))
    arabic = sum(1 for ch in text if 0x0600 <= ord(ch) <= 0x06FF)
    cjk = sum(1 for ch in text if 0x4E00 <= ord(ch) <= 0x9FFF)
    total = max(1, devanagari + latin + arabic + cjk)
    if devanagari / total >= 0.2:
        return ("devanagari_latin_mix" if latin else "devanagari"), 0.85 if latin else 0.9, False
    if latin / total >= 0.6:
        return ("latin_latin_mix" if devanagari else "latin"), 0.85, False
    if arabic / total >= 0.5:
        return "arabic", 0.35, True
    if cjk / total >= 0.5:
        return "cjk", 0.35, True
    return "other", 0.3, True


def digest_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def domain_of(url_or_email: str) -> str | None:
    value = (url_or_email or "").strip().lower()
    if "@" in value and "://" not in value:
        host = value.rsplit("@", 1)[-1]
    else:
        try:
            host = urlparse(value if "://" in value else "http://" + value).hostname or ""
        except ValueError:
            return None
    host = host.strip("[]").rstrip(".")
    return host or None


__all__ = [
    "channel_script_profile",
    "clean_url_candidate",
    "digest_text",
    "domain_of",
    "extract_emails",
    "extract_phones",
    "extract_upi",
    "extract_urls",
    "make_indicator",
    "positive_finding",
    "safe_analyze_url",
    "url_risk_signals",
]
