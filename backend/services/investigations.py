"""Investigation creation, serialization, dedup, cancellation and status snapshots."""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.config import Settings, get_settings
from api.errors import ProblemError
from database.models import (
    AgentRun,
    AgentTask,
    ApprovalRequest,
    Evidence,
    Investigation,
    InvestigationEvent,
    RiskAssessment,
    ScanHistory,
    SecurityEvent,
    ToolExecution,
    User,
)
from database.models.enums import InvestigationStatus
from services.evidence import record_event
from services.object_storage import get_object_storage, new_object_key

TERMINAL_STATUSES = frozenset(
    {
        InvestigationStatus.COMPLETED.value,
        InvestigationStatus.FAILED.value,
        InvestigationStatus.CANCELLED.value,
    }
)
ACTIVE_STATUSES = frozenset(
    {
        InvestigationStatus.QUEUED.value,
        InvestigationStatus.RUNNING.value,
        InvestigationStatus.AWAITING_APPROVAL.value,
    }
)
DEDUPE_WINDOW_SECONDS = 15 * 60

_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,10}$")
_DEFANG_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\bhxxps(?=://)"), "https"),
    (re.compile(r"(?i)\bhxxp(?=://)"), "http"),
    (re.compile(r"(?i)\[://\]|\(://\)|\{://\}"), "://"),
    (re.compile(r"(?i)\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"(?i)\[:]"), ":"),
    (re.compile(r"(?i)\[@\]"), "@"),
    (re.compile(r"(?i)\[/\]"), "/"),
)


def iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def utcnow() -> datetime:
    return datetime.now(UTC)


@dataclass
class NewArtifact:
    """Validated artifact ready to persist for an investigation."""

    artifact_type: str
    raw_bytes: bytes
    content_type: str
    filename: str | None = None
    title: str = ""
    preview: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    context: str | None = None
    object_suffix: str = ".txt"


def _clean_filename(filename: str | None) -> str | None:
    if not filename:
        return None
    name = filename.replace("\\", "/").rsplit("/", 1)[-1].strip()
    name = re.sub(r"[\x00-\x1f\x7f]", "", name)
    return name[:200] or None


def _safe_ext(filename: str | None) -> str:
    if not filename:
        return ""
    match = _EXT_RE.search(filename)
    return match.group(0).lower() if match else ""


def unescape_defanged(value: str) -> str:
    result = value.strip()
    for pattern, replacement in _DEFANG_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def normalize_scan_url(raw: str) -> tuple[str, dict[str, Any]]:
    """Validate and canonicalize a submitted URL; raises ProblemError(422)."""
    if not isinstance(raw, str) or not raw.strip():
        raise ProblemError(422, "invalid_url", "Invalid URL", "A URL is required.")
    candidate = unescape_defanged(raw.strip())
    if len(candidate) > 8192:
        raise ProblemError(422, "invalid_url", "Invalid URL", "URL exceeds 8192 characters.")
    if any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in candidate):
        raise ProblemError(422, "invalid_url", "Invalid URL", "URL must not contain whitespace or control characters.")
    meta: dict[str, Any] = {"defanged_input": candidate != raw.strip()}
    if "://" not in candidate:
        head = candidate.split("/", 1)[0]
        if "." not in head or head.startswith(".") or head.endswith("."):
            raise ProblemError(
                422,
                "invalid_url",
                "Invalid URL",
                "URL must include an http/https scheme or be a complete domain name.",
            )
        candidate = "http://" + candidate
        meta["scheme_assumed"] = True
    try:
        parts = urlsplit(candidate)
        hostname = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise ProblemError(422, "invalid_url", "Invalid URL", "The URL could not be parsed.") from exc
    scheme = (parts.scheme or "").lower()
    if scheme not in {"http", "https"}:
        raise ProblemError(
            422,
            "unsupported_url_scheme",
            "Unsupported URL scheme",
            "Only http and https URLs can be scanned.",
        )
    if not hostname:
        raise ProblemError(422, "invalid_url", "Invalid URL", "URL must include a hostname.")
    host = hostname.rstrip(".")
    normalized_host = host.encode("idna").decode("ascii").lower() if not host.isascii() else host.lower()
    if port is not None and not (1 <= port <= 65535):
        raise ProblemError(422, "invalid_url", "Invalid URL", "URL port is out of range.")
    has_userinfo = parts.username is not None or parts.password is not None
    if has_userinfo:
        meta["credentials_stripped"] = True
    netloc = normalized_host
    if ":" in netloc and not netloc.startswith("["):
        netloc = f"[{netloc}]"
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parts.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))
    if len(normalized) > 8192:
        raise ProblemError(422, "invalid_url", "Invalid URL", "URL exceeds 8192 characters.")
    meta["host"] = normalized_host
    return normalized, meta


def redacted_url(url: str, limit: int = 200) -> str:
    try:
        parts = urlsplit(url)
        netloc = parts.netloc.rsplit("@", 1)[-1]
        rebuilt = urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    except ValueError:
        rebuilt = url
    return rebuilt[:limit]


def _title_for_url(normalized: str) -> str:
    parts = urlsplit(normalized)
    host = (parts.hostname or "").lower()
    path = parts.path if parts.path not in {"", "/"} else ""
    return f"URL investigation · {(host + path)[:80]}"


def build_url_artifact(url: str, context: str | None) -> NewArtifact:
    normalized, meta = normalize_scan_url(url)
    return NewArtifact(
        artifact_type="url",
        raw_bytes=normalized.encode("utf-8"),
        content_type="text/plain; charset=utf-8",
        title=_title_for_url(normalized),
        preview=redacted_url(normalized),
        metadata=meta,
        context=context,
        object_suffix=".url.txt",
    )


def build_message_artifact(
    text: str, channel: str, sender_hint: str | None, context: str | None
) -> NewArtifact:
    if not isinstance(text, str) or not text.strip():
        raise ProblemError(422, "invalid_message", "Invalid message", "Message text is required.")
    if len(text) > 5000:
        raise ProblemError(422, "invalid_message", "Invalid message", "Message text exceeds 5000 characters.")
    channel_value = (channel or "sms").strip().lower()
    if channel_value not in {"sms", "whatsapp", "rcs", "other"}:
        raise ProblemError(422, "invalid_message", "Invalid message", "Unsupported message channel.")
    cleaned_sender = (sender_hint or "").strip()[:80] or None
    preview = re.sub(r"\s+", " ", text).strip()[:160]
    label = {"sms": "SMS", "whatsapp": "WhatsApp", "rcs": "RCS", "other": "Message"}[channel_value]
    return NewArtifact(
        artifact_type="message",
        raw_bytes=text.encode("utf-8"),
        content_type="text/plain; charset=utf-8",
        filename=None,
        title=f"{label} investigation · {preview[:60] or 'text message'}",
        preview=preview,
        metadata={"channel": channel_value, "sender_hint": cleaned_sender},
        context=context,
        object_suffix=".message.txt",
    )


def build_email_artifact(
    data: bytes, filename: str | None, context: str | None, settings: Settings | None = None
) -> NewArtifact:
    settings = settings or get_settings()
    limit = int(settings.upload_max_email_mb) * 1024 * 1024
    if len(data) > limit:
        raise ProblemError(
            413, "payload_too_large", "Email too large", f"Email uploads are limited to {settings.upload_max_email_mb} MB."
        )
    if not data.strip():
        raise ProblemError(422, "invalid_email", "Invalid email", "Email content is empty.")
    clean_name = _clean_filename(filename)
    if clean_name is not None:
        ext = _safe_ext(clean_name)
        if ext and ext not in {".eml", ".txt", ".msg", ".email"}:
            raise ProblemError(
                415,
                "unsupported_file_type",
                "Unsupported file type",
                "Email uploads must use the .eml extension (or a plain-text RFC 822 file).",
            )
    return NewArtifact(
        artifact_type="email",
        raw_bytes=bytes(data),
        content_type="message/rfc822",
        filename=clean_name,
        title=f"Email investigation · {clean_name or 'raw message'}",
        preview=(clean_name or "raw email message")[:160],
        metadata={"filename": clean_name},
        context=context,
        object_suffix=".eml",
    )


def build_qr_artifact(
    data: bytes, filename: str | None, content_type: str | None, context: str | None, settings: Settings | None = None
) -> NewArtifact:
    settings = settings or get_settings()
    limit = int(settings.upload_max_qr_mb) * 1024 * 1024
    if len(data) > limit:
        raise ProblemError(
            413, "payload_too_large", "Image too large", f"QR images are limited to {settings.upload_max_qr_mb} MB."
        )
    if not data:
        raise ProblemError(422, "invalid_image", "Invalid image", "The uploaded image is empty.")
    clean_name = _clean_filename(filename)
    declared = (content_type or "").split(";", 1)[0].strip().lower()
    ext = _safe_ext(clean_name)
    if declared == "image/svg+xml" or ext == ".svg" or b"<svg" in data[:1024].lower():
        raise ProblemError(
            415, "unsupported_file_type", "Unsupported image type", "SVG images are not accepted for QR decoding."
        )
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        detected, suffix, final_ct = "image/png", ".png", "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        detected, suffix, final_ct = "image/jpeg", ".jpg", "image/jpeg"
    elif data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        detected, suffix, final_ct = "image/webp", ".webp", "image/webp"
    else:
        raise ProblemError(
            415, "unsupported_file_type", "Unsupported image type", "QR uploads must be PNG, JPEG or WebP images."
        )
    return NewArtifact(
        artifact_type="qr",
        raw_bytes=bytes(data),
        content_type=final_ct,
        filename=clean_name,
        title=f"QR investigation · {clean_name or 'image'}",
        preview=(clean_name or detected)[:160],
        metadata={"filename": clean_name, "image_format": detected.split("/", 1)[1], "detected_content_type": detected},
        context=context,
        object_suffix=suffix,
    )


def build_file_artifact(
    data: bytes, filename: str | None, content_type: str | None, context: str | None, settings: Settings | None = None
) -> NewArtifact:
    settings = settings or get_settings()
    limit = int(settings.upload_max_file_mb) * 1024 * 1024
    if len(data) > limit:
        raise ProblemError(
            413, "payload_too_large", "File too large", f"File uploads are limited to {settings.upload_max_file_mb} MB."
        )
    if not data:
        raise ProblemError(422, "invalid_file", "Invalid file", "The uploaded file is empty.")
    clean_name = _clean_filename(filename) or "unnamed-file.bin"
    preview = f"{clean_name} ({len(data)} bytes)"
    return NewArtifact(
        artifact_type="file",
        raw_bytes=bytes(data),
        content_type=(content_type or "application/octet-stream")[:120],
        filename=clean_name,
        title=f"File investigation · {clean_name}"[:280],
        preview=preview[:160],
        metadata={"filename": clean_name, "size": len(data)},
        context=context,
        object_suffix=_safe_ext(clean_name) or ".bin",
    )


def dedup_fingerprint(artifact: NewArtifact) -> str:
    raw_sha = hashlib.sha256(artifact.raw_bytes).hexdigest()
    material = [artifact.artifact_type, raw_sha]
    if artifact.artifact_type == "message":
        material.append(str(artifact.metadata.get("channel") or ""))
        material.append(str(artifact.metadata.get("sender_hint") or "").lower())
    return hashlib.sha256(":".join(material).encode("utf-8")).hexdigest()


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


async def create_investigation(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    user_id: uuid.UUID | None,
    artifact: NewArtifact,
    force: bool = False,
    source: str = "api",
    settings: Settings | None = None,
) -> tuple[Investigation, bool]:
    """Persist a new investigation (or reuse a recent duplicate). Returns (row, reused)."""
    settings = settings or get_settings()
    fingerprint = dedup_fingerprint(artifact)
    now = datetime.now(UTC)
    if not force:
        cutoff = now - timedelta(seconds=DEDUPE_WINDOW_SECONDS)
        existing = (
            await session.execute(
                select(Investigation)
                .where(
                    Investigation.org_id == org_id,
                    Investigation.dedup_fingerprint == fingerprint,
                    Investigation.created_at >= cutoff,
                    Investigation.status.notin_([InvestigationStatus.FAILED.value, InvestigationStatus.CANCELLED.value]),
                )
                .order_by(Investigation.created_at.desc())
                .limit(1)
            )
        ).scalars().first()
        if existing is not None:
            return existing, True

    investigation_id = uuid.uuid4()
    raw_sha = hashlib.sha256(artifact.raw_bytes).hexdigest()
    storage = get_object_storage()
    object_key = new_object_key(
        f"orgs/{org_id.hex}/investigations/{investigation_id.hex}/raw", artifact.object_suffix
    )
    await storage.put_bytes(object_key, artifact.raw_bytes, artifact.content_type)

    deadline_seconds = int(settings.investigation_quick_deadline_seconds)
    investigation = Investigation(
        id=investigation_id,
        org_id=org_id,
        created_by=user_id,
        artifact_type=artifact.artifact_type,
        title=artifact.title[:300],
        status=InvestigationStatus.QUEUED.value,
        priority="normal",
        artifact_sha256=raw_sha,
        artifact_object_key=object_key,
        dedup_fingerprint=fingerprint,
        deadline_at=now + timedelta(seconds=deadline_seconds),
        version=1,
    )
    session.add(investigation)
    await session.flush()

    redacted_meta = {
        "artifact_type": artifact.artifact_type,
        "filename": artifact.filename,
        "channel": artifact.metadata.get("channel"),
        "sender_hint": artifact.metadata.get("sender_hint"),
        "size": len(artifact.raw_bytes),
        "sha256": raw_sha,
        "context": artifact.context,
        "defanged_input": artifact.metadata.get("defanged_input", False),
        "scheme_assumed": artifact.metadata.get("scheme_assumed", False),
        "credentials_stripped": artifact.metadata.get("credentials_stripped", False),
        "source": source,
    }
    session.add(
        SecurityEvent(
            org_id=org_id,
            investigation_id=investigation.id,
            created_by=user_id,
            event_type=f"{artifact.artifact_type}.submitted",
            source=source[:40],
            input_sha256=raw_sha,
            sanitized_payload={k: v for k, v in redacted_meta.items() if v is not None},
            occurred_at=now,
            received_at=now,
        )
    )
    if user_id is not None:
        session.add(
            ScanHistory(
                org_id=org_id,
                user_id=user_id,
                investigation_id=investigation.id,
                artifact_type=artifact.artifact_type,
                input_digest=raw_sha,
                input_preview_redacted=artifact.preview[:200],
                status=InvestigationStatus.QUEUED.value,
            )
        )
    await record_event(
        session,
        org_id=org_id,
        investigation_id=investigation.id,
        event_type="investigation.status",
        payload={
            "status": InvestigationStatus.QUEUED.value,
            "phase": None,
            "artifact_type": artifact.artifact_type,
            "summary_code": "investigation_queued",
        },
    )
    await session.flush()
    return investigation, False


async def get_submission_metadata(session: AsyncSession, investigation: Investigation) -> dict[str, Any]:
    """Return the original (redacted) submission metadata captured at creation."""
    if investigation.id is None:
        return {}
    event = (
        await session.execute(
            select(SecurityEvent)
            .where(SecurityEvent.investigation_id == investigation.id)
            .order_by(SecurityEvent.received_at.desc())
            .limit(1)
        )
    ).scalars().first()
    if event is None:
        return {}
    return dict(event.sanitized_payload or {})


async def latest_assessment(session: AsyncSession, investigation_id: uuid.UUID) -> RiskAssessment | None:
    row = (
        await session.execute(
            select(RiskAssessment)
            .where(RiskAssessment.investigation_id == investigation_id)
            .order_by(RiskAssessment.is_final.desc(), RiskAssessment.created_at.desc())
            .limit(1)
        )
    ).scalars().first()
    return row


async def pending_approval_count(session: AsyncSession, investigation_id: uuid.UUID) -> int:
    from database.models import ResponseAction

    count = (
        await session.execute(
            select(func.count(ApprovalRequest.id))
            .join(ResponseAction, ResponseAction.id == ApprovalRequest.response_action_id)
            .where(
                ResponseAction.investigation_id == investigation_id,
                ApprovalRequest.status == "pending",
            )
        )
    ).scalar_one()
    return int(count or 0)


def _risk_payload(row: RiskAssessment | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {
        "assessment_id": str(row.id),
        "score": float(row.score),
        "risk_level": row.risk_level,
        "confidence_band": row.confidence_band,
        "provisional": bool(row.provisional),
        "coverage": float(row.coverage) if row.coverage is not None else None,
        "evidence_reliability": float(row.evidence_reliability) if row.evidence_reliability is not None else None,
        "ml_probability": float(row.ml_probability) if row.ml_probability is not None else None,
        "ml_ood": row.ml_ood,
    }


async def serialize_investigation(
    session: AsyncSession, investigation: Investigation, *, reused: bool = False
) -> dict[str, Any]:
    creator: dict[str, Any] | None = None
    if investigation.created_by is not None:
        user = await session.get(User, investigation.created_by)
        if user is not None:
            creator = {
                "id": str(user.id),
                "display_name": (user.full_name or "").strip() or user.email,
                "email": user.email,
            }
        else:
            creator = {"id": str(investigation.created_by), "display_name": None, "email": None}
    assessment = await latest_assessment(session, investigation.id)
    if assessment is not None and assessment.is_final:
        risk = _risk_payload(assessment)
    elif assessment is not None:
        risk = _risk_payload(assessment)
    else:
        risk = None
    pending = await pending_approval_count(session, investigation.id)
    return {
        "id": str(investigation.id),
        "organization_id": str(investigation.org_id),
        "artifact_type": investigation.artifact_type,
        "title": investigation.title,
        "status": investigation.status,
        "priority": investigation.priority,
        "current_phase": investigation.current_phase,
        "plan_round": int(investigation.plan_round or 0),
        "reused": bool(reused),
        "created_by": creator,
        "created_at": iso(investigation.created_at),
        "started_at": iso(investigation.started_at),
        "completed_at": iso(investigation.completed_at),
        "deadline_at": iso(investigation.deadline_at),
        "risk": risk,
        "pending_approvals": pending,
        "report_available": bool(investigation.report_object_key),
        "event_stream_url": f"/api/v1/investigations/{investigation.id}/events",
        "version": int(investigation.version or 1),
        "artifact_sha256": investigation.artifact_sha256,
        "error_code": investigation.error_code,
    }


async def investigation_status(session: AsyncSession, investigation: Investigation) -> dict[str, Any]:
    inv_id = investigation.id
    runs = (
        await session.execute(
            select(AgentRun.agent_key, AgentRun.status).where(AgentRun.investigation_id == inv_id)
        )
    ).all()
    active_agents = sorted({row[0] for row in runs if row[0] and row[1] in {"queued", "running"}})

    task_rows = (
        await session.execute(
            select(AgentTask.status, func.count(AgentTask.id))
            .where(AgentTask.investigation_id == inv_id)
            .group_by(AgentTask.status)
        )
    ).all()
    task_counts = {"queued": 0, "running": 0, "succeeded": 0, "failed": 0, "skipped": 0, "cancelled": 0}
    total_tasks = 0
    for status_value, count in task_rows:
        task_counts[str(status_value)] = int(count)
        total_tasks += int(count)

    tool_rows = (
        await session.execute(
            select(ToolExecution.status, func.count(ToolExecution.id))
            .where(ToolExecution.investigation_id == inv_id)
            .group_by(ToolExecution.status)
        )
    ).all()
    tool_counts = {"queued": 0, "running": 0, "succeeded": 0, "failed": 0, "denied": 0, "cancelled": 0}
    total_tool_calls = 0
    for status_value, count in tool_rows:
        tool_counts[str(status_value)] = int(count)
        total_tool_calls += int(count)

    evidence_count = int(
        (
            await session.execute(
                select(func.count(Evidence.id)).where(Evidence.investigation_id == inv_id)
            )
        ).scalar_one()
        or 0
    )
    settings = get_settings()
    now = datetime.now(UTC)
    remaining: int | None = None
    deadline = _as_utc(investigation.deadline_at)
    if deadline is not None:
        remaining = max(0, int((deadline - now).total_seconds()))
    elif investigation.status in ACTIVE_STATUSES:
        remaining = int(settings.investigation_quick_deadline_seconds)
    return {
        "id": str(investigation.id),
        "status": investigation.status,
        "current_phase": investigation.current_phase,
        "plan_round": int(investigation.plan_round or 0),
        "active_agent_keys": active_agents,
        "task_counts": task_counts,
        "tool_call_counts": tool_counts,
        "evidence_count": evidence_count,
        "budget": {
            "plan_rounds": {"used": int(investigation.plan_round or 0), "limit": int(settings.investigation_max_plan_rounds)},
            "tasks": {"used": total_tasks, "limit": int(settings.investigation_max_tasks)},
            "tool_calls": {"used": total_tool_calls, "limit": int(settings.investigation_max_tool_calls)},
            "wall_clock_seconds_remaining": remaining,
        },
        "updated_at": iso(investigation.updated_at or investigation.created_at),
    }


async def set_phase(
    session: AsyncSession, investigation: Investigation, phase: str
) -> None:
    if investigation.current_phase == phase:
        return
    investigation.current_phase = phase
    await record_event(
        session,
        org_id=investigation.org_id,
        investigation_id=investigation.id,
        event_type="phase.changed",
        payload={"status": investigation.status, "phase": phase, "summary_code": f"phase_{phase}"},
    )
    await session.flush()


async def cancel_investigation(
    session: AsyncSession, investigation: Investigation, *, actor_user_id: uuid.UUID | None
) -> Investigation:
    now = datetime.now(UTC)
    if investigation.status in TERMINAL_STATUSES:
        raise ProblemError(
            409,
            "invalid_state_transition",
            "Invalid state transition",
            "A completed, failed or cancelled investigation cannot be cancelled.",
        )
    if investigation.status == InvestigationStatus.QUEUED.value:
        investigation.status = InvestigationStatus.CANCELLED.value
        investigation.completed_at = now
        investigation.cancel_requested_at = now
        # queued investigations have no pending approvals; nothing else to close
    else:
        investigation.cancel_requested_at = now
        # Cancelling while awaiting approval closes pending approvals/actions.
        from database.models import ResponseAction

        rows = (
            await session.execute(
                select(ApprovalRequest, ResponseAction)
                .join(ResponseAction, ResponseAction.id == ApprovalRequest.response_action_id)
                .where(
                    ResponseAction.investigation_id == investigation.id,
                    ApprovalRequest.status == "pending",
                )
            )
        ).all()
        for approval, action in rows:
            approval.status = "cancelled"
            approval.decided_at = now
            approval.decision_reason = "Investigation cancelled"
            approval.version = int(approval.version or 1) + 1
            if action.status in {"proposed", "awaiting_approval", "approved"}:
                action.status = "cancelled"
                action.failure_code = "investigation_cancelled"
                action.version = int(action.version or 1) + 1
        investigation.status = InvestigationStatus.CANCELLED.value
        investigation.completed_at = now
    decision = dict(investigation.decision_json or {})
    decision.update(
        {"cancelled": True, "actor_user_id": str(actor_user_id) if actor_user_id else None}
    )
    investigation.decision_json = decision
    investigation.version = int(investigation.version or 1) + 1
    await record_event(
        session,
        org_id=investigation.org_id,
        investigation_id=investigation.id,
        event_type="investigation.status",
        payload={"status": investigation.status, "cancelled": True, "summary_code": "investigation_cancelled"},
    )
    await session.flush()
    return investigation


def _viewer_scope_clause(ctx: Any, model: Any = Investigation):  # pragma: no cover - convenience typing
    return model


__all__ = [
    "ACTIVE_STATUSES",
    "DEDUPE_WINDOW_SECONDS",
    "NewArtifact",
    "TERMINAL_STATUSES",
    "build_email_artifact",
    "build_file_artifact",
    "build_message_artifact",
    "build_qr_artifact",
    "build_url_artifact",
    "cancel_investigation",
    "create_investigation",
    "dedup_fingerprint",
    "get_submission_metadata",
    "investigation_status",
    "iso",
    "latest_assessment",
    "normalize_scan_url",
    "pending_approval_count",
    "redacted_url",
    "serialize_investigation",
    "set_phase",
    "unescape_defanged",
    "utcnow",
]
