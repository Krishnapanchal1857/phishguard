"""Small parsing helpers shared by provider adapters."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def safe_int(value: Any, default: int = 0) -> int:
    try:
        if isinstance(value, bool):
            return int(value)
        return int(float(value))
    except (TypeError, ValueError):
        return default


def safe_float(value: Any, default: float | None = None) -> float | None:
    try:
        if isinstance(value, bool):
            return default
        return float(value)
    except (TypeError, ValueError):
        return default


def parse_datetime(value: Any) -> datetime | None:
    """Parse epoch seconds, ISO-8601 or common provider timestamps into aware UTC."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.isdigit() and len(text) <= 12:
        try:
            return datetime.fromtimestamp(float(text), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    candidate = text
    if candidate.endswith("Z") or candidate.endswith("z"):
        candidate = candidate[:-1] + "+00:00"
    elif candidate.upper().endswith(" UTC"):
        candidate = candidate[:-4].rstrip() + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y/%m/%d %H:%M:%S", "%Y-%m-%d"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def bounded_string(value: Any, limit: int = 512) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    text = "".join(ch for ch in value if ch == "\n" or ch == "\t" or ord(ch) >= 0x20)
    text = text.strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def bounded_strings(values: Any, *, limit: int = 20, item_limit: int = 512) -> list[str]:
    if not isinstance(values, (list, tuple, set)):
        return []
    out: list[str] = []
    for item in values:
        text = bounded_string(item, item_limit)
        if text:
            out.append(text)
        if len(out) >= limit:
            break
    return out


__all__ = [
    "bounded_string",
    "bounded_strings",
    "iso",
    "parse_datetime",
    "safe_float",
    "safe_int",
]
