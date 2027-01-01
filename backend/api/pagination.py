"""Opaque offset cursors for list endpoints (docs/05 §1)."""

from __future__ import annotations

import base64
import binascii
import json
from typing import Any

from api.errors import ProblemError

MAX_LIMIT = 100
DEFAULT_LIMIT = 25


def clamp_limit(limit: int | None, default: int = DEFAULT_LIMIT, maximum: int = MAX_LIMIT) -> int:
    if limit is None:
        return default
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return default
    return max(1, min(maximum, value))

def normalize_limit(limit: int | None, default: int = DEFAULT_LIMIT, maximum: int = MAX_LIMIT) -> int:
    return clamp_limit(limit, default=default, maximum=maximum)


def encode_cursor(offset: int, **extra: Any) -> str:
    payload = {"o": max(0, int(offset)), **extra}
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str | None) -> dict[str, Any]:
    if not cursor:
        return {"o": 0}
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("o", 0), int) or data.get("o", 0) < 0:
            raise ValueError
        return data
    except (ValueError, binascii.Error, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProblemError(422, "invalid_cursor", "Invalid cursor", "The pagination cursor is invalid.") from exc


def page_payload(items: list[Any], *, offset: int, limit: int, total: int | None = None) -> dict[str, Any]:
    """Build ``{items, next_cursor, has_more}`` for an offset/limit slice."""
    has_more = (offset + len(items) < total) if total is not None else len(items) >= limit
    # When total is unknown the caller fetched limit+1 rows; handled by caller.
    next_cursor = encode_cursor(offset + len(items)) if has_more else None
    return {"items": items, "next_cursor": next_cursor, "has_more": has_more}
