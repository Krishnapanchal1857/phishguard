"""Evidence, indicators and investigation event persistence helpers."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import Evidence, Indicator, InvestigationEvent
from schemas.detection import Finding


def _json_hash(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def normalize_indicator_value(indicator_type: str, value: str) -> str:
    text = (value or "").strip()
    if indicator_type in {"domain", "email_address", "file_hash", "ip"}:
        text = text.lower().rstrip(".")
    return text[:4096]


async def upsert_indicator(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    indicator_type: str,
    value: str,
    display_value: str | None = None,
) -> Indicator | None:
    normalized = normalize_indicator_value(indicator_type, value)
    if not normalized:
        return None
    digest = hashlib.sha256(normalized.encode("utf-8")).digest()
    row = (
        await session.execute(
            select(Indicator).where(
                Indicator.org_id == org_id,
                Indicator.indicator_type == indicator_type,
                Indicator.value_hash == digest,
            )
        )
    ).scalars().first()
    now = datetime.now(UTC)
    if row is not None:
        row.last_seen_at = now
        return row
    row = Indicator(
        org_id=org_id,
        indicator_type=indicator_type,
        value_normalized=normalized,
        value_hash=digest,
        display_value=(display_value or value or normalized)[:4096],
        first_seen_at=now,
        last_seen_at=now,
    )
    session.add(row)
    await session.flush()
    return row


async def add_evidence(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    investigation_id: uuid.UUID,
    evidence_type: str,
    title: str,
    summary: str = "",
    payload: dict[str, Any] | None = None,
    reliability: float | None = None,
    source_name: str = "",
    source_url: str | None = None,
    observed_at: datetime | None = None,
    agent_run_id: uuid.UUID | None = None,
    tool_execution_id: uuid.UUID | None = None,
    indicator_id: uuid.UUID | None = None,
    raw_object_key: str | None = None,
    dedupe: bool = True,
) -> Evidence:
    payload = payload or {}
    content_sha = _json_hash({"type": evidence_type, "title": title, "payload": payload})
    if dedupe:
        existing = (
            await session.execute(
                select(Evidence).where(
                    Evidence.investigation_id == investigation_id,
                    Evidence.evidence_type == evidence_type,
                    Evidence.source_name == source_name[:120],
                    Evidence.content_sha256 == content_sha,
                )
            )
        ).scalars().first()
        if existing is not None:
            return existing
    row = Evidence(
        org_id=org_id,
        investigation_id=investigation_id,
        indicator_id=indicator_id,
        agent_run_id=agent_run_id,
        tool_execution_id=tool_execution_id,
        evidence_type=evidence_type[:40],
        title=title[:300],
        summary=summary[:4000],
        payload=payload,
        raw_object_key=raw_object_key,
        content_sha256=content_sha,
        reliability=min(1.0, max(0.0, float(reliability))) if reliability is not None else None,
        source_name=source_name[:120],
        source_url=source_url,
        observed_at=observed_at or datetime.now(UTC),
        collected_at=datetime.now(UTC),
    )
    session.add(row)
    await session.flush()
    return row


async def finding_to_evidence(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    investigation_id: uuid.UUID,
    finding: Finding,
    index: int,
    indicator_id: uuid.UUID | None = None,
    tool_execution_id: uuid.UUID | None = None,
    agent_run_id: uuid.UUID | None = None,
    evidence_type: str | None = None,
) -> Evidence:
    kind = "positive" if (finding.is_positive and not finding.is_clean_check and not finding.is_coverage_gap) else ("clean" if finding.is_clean_check else ("coverage_gap" if finding.is_coverage_gap else "negative"))
    payload = dict(finding.payload or {})
    payload.setdefault("evidence_kind", kind)
    payload.setdefault("category", finding.category)
    payload.setdefault("finding_index", index)
    return await add_evidence(
        session,
        org_id=org_id,
        investigation_id=investigation_id,
        evidence_type=evidence_type or finding.category[:40],
        title=finding.title,
        summary=finding.summary,
        payload=payload,
        reliability=float(finding.reliability),
        source_name=finding.source_name,
        observed_at=finding.source_reported_at,
        agent_run_id=agent_run_id,
        tool_execution_id=tool_execution_id,
        indicator_id=indicator_id,
    )


async def record_event(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    investigation_id: uuid.UUID,
    event_type: str,
    payload: dict[str, Any] | None = None,
) -> InvestigationEvent:
    current = (
        await session.execute(
            select(func.max(InvestigationEvent.seq)).where(InvestigationEvent.investigation_id == investigation_id)
        )
    ).scalar_one_or_none()
    seq = int(current or 0) + 1
    body = dict(payload or {})
    body.setdefault("investigation_id", str(investigation_id))
    body["seq"] = seq
    body.setdefault("at", datetime.now(UTC).isoformat())
    row = InvestigationEvent(
        org_id=org_id,
        investigation_id=investigation_id,
        seq=seq,
        event_type=event_type,
        payload=body,
    )
    session.add(row)
    await session.flush()
    return row


def serialize_event(row: InvestigationEvent) -> dict[str, Any]:
    return {"id": row.seq, "seq": row.seq, "event": row.event_type, "data": row.payload, "created_at": row.created_at}


__all__ = [
    "add_evidence",
    "finding_to_evidence",
    "normalize_indicator_value",
    "record_event",
    "serialize_event",
    "upsert_indicator",
]
