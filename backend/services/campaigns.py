"""Deterministic, tenant-scoped campaign clustering (Agent 07).

A campaign is only suggested when an organization-scoped indicator has been observed in at
least two distinct investigations. No cross-tenant correlation or synthetic similarity is used.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import Campaign, CampaignIndicator, Evidence, Indicator, Investigation

TYPE_PRIORITY = ("domain", "url", "file_hash", "email_address", "upi_id", "phone_number")
MAX_CANDIDATES = 5
MAX_MEMBERS = 40


def _utcnow() -> datetime:
    return datetime.now(UTC)


async def cluster_investigation(session: AsyncSession, investigation: Investigation) -> dict[str, Any]:
    """Link indicators of an investigation to campaigns when shared infrastructure exists."""
    org_id = investigation.org_id
    rows = (
        await session.execute(
            select(Evidence.indicator_id, Indicator)
            .join(Indicator, Indicator.id == Evidence.indicator_id)
            .where(
                Evidence.investigation_id == investigation.id,
                Evidence.org_id == org_id,
                Evidence.indicator_id.is_not(None),
            )
        )
    ).all()
    by_indicator: dict[uuid.UUID, tuple[Indicator, list[uuid.UUID]]] = {}
    for evidence_id, indicator in rows:
        entry = by_indicator.get(indicator.id)
        if entry is None:
            by_indicator[indicator.id] = (indicator, [])
            entry = by_indicator[indicator.id]
        if evidence_id is not None and evidence_id not in entry[1]:
            entry[1].append(evidence_id)
    if not by_indicator:
        return {"campaign_ids": [], "candidates_checked": 0, "indicators_linked": 0, "reason_code": "no_indicators"}

    def _priority(item: Indicator) -> tuple[int, str]:
        try:
            return (TYPE_PRIORITY.index(item.indicator_type), item.value_normalized)
        except ValueError:
            return (len(TYPE_PRIORITY), item.value_normalized)

    candidates = sorted((ind for ind, _ev in by_indicator.values()), key=_priority)[:MAX_CANDIDATES]
    now = _utcnow()
    campaign_ids: list[str] = []
    indicators_linked = 0
    checked = 0

    for indicator in candidates:
        checked += 1
        other_investigations = int(
            (
                await session.execute(
                    select(func.count(func.distinct(Evidence.investigation_id))).where(
                        Evidence.org_id == org_id,
                        Evidence.indicator_id == indicator.id,
                        Evidence.investigation_id != investigation.id,
                    )
                )
            ).scalar_one()
            or 0
        )
        if other_investigations < 1:
            continue

        existing_link = (
            await session.execute(
                select(CampaignIndicator)
                .join(Campaign, Campaign.id == CampaignIndicator.campaign_id)
                .where(
                    CampaignIndicator.org_id == org_id,
                    CampaignIndicator.indicator_id == indicator.id,
                    CampaignIndicator.role == "primary",
                    Campaign.status != "closed",
                )
                .order_by(CampaignIndicator.created_at.desc())
                .limit(1)
            )
        ).scalars().first()
        campaign: Campaign | None = None
        if existing_link is not None:
            campaign = await session.get(Campaign, existing_link.campaign_id)
        if campaign is None:
            total = other_investigations + 1
            confidence = round(min(0.95, 0.55 + 0.1 * min(total, 4)), 3)
            campaign = Campaign(
                org_id=org_id,
                name=f"Shared infrastructure: {indicator.display_value[:150]}"[:200],
                status="open",
                confidence=confidence,
                first_seen_at=indicator.first_seen_at or now,
                last_seen_at=now,
                summary=(
                    f"The {indicator.indicator_type} indicator '{indicator.display_value[:160]}' was observed "
                    f"in {total} investigations in this organization. Membership is evidence-backed and "
                    "does not assert attribution."
                ),
            )
            session.add(campaign)
            await session.flush()

        primary_evidence = (by_indicator.get(indicator.id) or (None, []))[1]
        await _ensure_member(
            session,
            campaign=campaign,
            indicator=indicator,
            role="primary",
            confidence=float(campaign.confidence or 0.6),
            evidence_id=primary_evidence[0] if primary_evidence else None,
            first_seen_at=indicator.first_seen_at or now,
            now=now,
        )
        indicators_linked += 1
        campaign.last_seen_at = now
        campaign.last_seen_at = now

        members = sorted(
            (ind for ind, _ev in by_indicator.values() if ind.id != indicator.id),
            key=_priority,
        )[:MAX_MEMBERS]
        for member in members:
            member_evidence = (by_indicator.get(member.id) or (None, []))[1]
            await _ensure_member(
                session,
                campaign=campaign,
                indicator=member,
                role="member",
                confidence=float(campaign.confidence or 0.6),
                evidence_id=member_evidence[0] if member_evidence else None,
                first_seen_at=member.first_seen_at or now,
                now=now,
            )
            indicators_linked += 1
        campaign_ids.append(str(campaign.id))

    await session.flush()
    return {
        "campaign_ids": campaign_ids,
        "candidates_checked": checked,
        "indicators_linked": indicators_linked,
        "reason_code": "campaigns_suggested" if campaign_ids else "no_shared_infrastructure",
    }


async def _ensure_member(
    session: AsyncSession,
    *,
    campaign: Campaign,
    indicator: Indicator,
    role: str,
    confidence: float,
    evidence_id: uuid.UUID | None,
    first_seen_at: datetime,
    now: datetime,
) -> None:
    existing = (
        await session.execute(
            select(CampaignIndicator).where(
                CampaignIndicator.campaign_id == campaign.id,
                CampaignIndicator.indicator_id == indicator.id,
                CampaignIndicator.role == role,
            )
        )
    ).scalars().first()
    if existing is not None:
        existing.last_seen_at = now
        if existing.evidence_id is None and evidence_id is not None:
            existing.evidence_id = evidence_id
        return
    session.add(
        CampaignIndicator(
            org_id=campaign.org_id,
            campaign_id=campaign.id,
            indicator_id=indicator.id,
            role=role,
            confidence=round(max(0.0, min(1.0, confidence)), 3),
            evidence_id=evidence_id,
            first_seen_at=first_seen_at,
            last_seen_at=now,
        )
    )
    await session.flush()


__all__ = ["cluster_investigation"]
