"""Append-only, redacted audit logging helpers."""

from __future__ import annotations

import uuid
from datetime import date, datetime
from typing import Any

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import Settings, get_settings
from database.models import AuditLog
from security.redaction import hash_ip, redact_mapping


def client_ip(request: Request | None, settings: Settings | None = None) -> str | None:
    """Best-effort client IP; proxy headers are trusted only when explicitly enabled."""
    if request is None:
        return None
    settings = settings or get_settings()
    if settings.trust_proxy_headers:
        forwarded = (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
        if forwarded:
            return forwarded[:64]
    if request.client is not None and request.client.host:
        return str(request.client.host)[:64]
    return None


def request_ip_hash(request: Request | None, settings: Settings | None = None) -> str | None:
    ip = client_ip(request, settings)
    if not ip:
        return None
    return hash_ip(ip)


def _json_safe(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(v) for v in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, uuid.UUID):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)[:500]


def sanitize_metadata(metadata: dict[str, Any] | None) -> dict[str, Any]:
    """Redact secret-looking keys recursively and coerce to JSON-safe primitives."""
    if not metadata:
        return {}
    return _json_safe(redact_mapping(metadata))


def record_audit(
    db: AsyncSession,
    *,
    action: str,
    actor_type: str = "system",
    actor_id: uuid.UUID | None = None,
    org_id: uuid.UUID | None = None,
    resource_type: str | None = None,
    resource_id: uuid.UUID | None = None,
    metadata: dict[str, Any] | None = None,
    request_id: str | None = None,
    ip_hash: str | None = None,
) -> AuditLog:
    """Add an audit row to the session (caller commits). Metadata is always redacted."""
    entry = AuditLog(
        org_id=org_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        metadata_redacted=sanitize_metadata(metadata),
        request_id=request_id,
        ip_hash=ip_hash,
    )
    db.add(entry)
    return entry


def request_id_from(request: Request | None) -> str | None:
    if request is None:
        return None
    return getattr(request.state, "request_id", None)
