"""Deterministic detection analyzers (public contract: docs/10 §2.5)."""

from __future__ import annotations

from detection.analyzers.email import analyze_email
from detection.analyzers.file import analyze_file
from detection.analyzers.message import analyze_message
from detection.analyzers.qr import analyze_qr
from detection.analyzers.url import analyze_url

__all__ = [
    "analyze_email",
    "analyze_file",
    "analyze_message",
    "analyze_qr",
    "analyze_url",
]
