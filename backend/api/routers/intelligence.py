"""Threat intelligence read endpoints (docs/05 §6)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import OrgContext, get_db, get_org_context, require_permission
from api.errors import ProblemError
from api.pagination import decode_cursor, encode_cursor, normalize_limit
from database.models import Campaign, CampaignIndicator, Evidence, Indicator, Investigation, ThreatIntelligence
from services.investigations import iso

router = APIRouter(tags=["intelligence"])


def _parse_uuid(value: str, name: str = "identifier") -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ProblemError(422, "invalid_identifier", "Invalid identifier", f"Invalid {name}.") from exc


def _page(items: list[dict], *, limit: int, cursor: str | None) -> dict:
    offset = 0
    if cursor:
        raw = decode_cursor(cursor)
        try:
            offset = max(0, int(raw.get("offset", 0)))
        except (TypeError, ValueError):
            offset = 0
    slice_items = items[offset : offset + limit]
    next_offset = offset + limit
    next_cursor = encode_cursor({"offset": next_offset}) if next_offset < len(items) else None
    return {"items": slice_items, "next_cursor": next_cursor, "has_more": next_cursor is not None}


@router.get("/intelligence/indicators")
async def list_indicators(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("intelligence.read")),
    db: AsyncSession = Depends(get_db),
    indicator_type: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=20),
    cursor: str | None = Query(default=None),
):
    limit = normalize_limit(limit)
    stmt = select(Indicator).where(Indicator.org_id == ctx.org_id)
    if indicator_type:
        stmt = stmt.where(Indicator.indicator_type == indicator_type)
    if q:
        like = f"%{q.strip().lower()[:200]}%"
        stmt = stmt.where(func.lower(Indicator.display_value).like(like))
    stmt = stmt.order_by(Indicator.last_seen_at.desc()).limit(500)
    rows = (await db.execute(stmt)).scalars().all()
    items = []
    for row in rows:
        verdict_count = int((await db.execute(select(func.count(ThreatIntelligence.id)).where(ThreatIntelligence.indicator_id == row.id))).scalar_one() or 0)
        latest = (
            await db.execute(
                select(ThreatIntelligence).where(ThreatIntelligence.indicator_id == row.id).order_by(ThreatIntelligence.fetched_at.desc()).limit(1)
            )
        ).scalars().first()
        items.append(
            {
                "id": str(row.id),
                "indicator_type": row.indicator_type,
                "value": row.display_value,
                "value_normalized": row.value_normalized,
                "first_seen_at": iso(row.first_seen_at),
                "last_seen_at": iso(row.last_seen_at),
                "provider_result_count": verdict_count,
                "latest_verdict": latest.verdict if latest else None,
                "latest_provider": latest.provider_key if latest else None,
            }
        )
    return _page(items, limit=limit, cursor=cursor)


@router.get("/intelligence/indicators/{indicator_id}")
async def get_indicator(
    indicator_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("intelligence.read")),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(Indicator, _parse_uuid(indicator_id, "indicator_id"))
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Indicator not found", "No indicator with this identifier exists in the active organization.")
    verdicts = (await db.execute(select(ThreatIntelligence).where(ThreatIntelligence.indicator_id == row.id).order_by(ThreatIntelligence.fetched_at.desc()).limit(100))).scalars().all()
    evidence_rows = (await db.execute(select(Evidence.investigation_id).where(Evidence.indicator_id == row.id).limit(100))).all()
    investigation_ids = sorted({str(r[0]) for r in evidence_rows if r[0]})
    campaigns = (
        await db.execute(
            select(Campaign)
            .join(CampaignIndicator, CampaignIndicator.campaign_id == Campaign.id)
            .where(CampaignIndicator.indicator_id == row.id, Campaign.org_id == ctx.org_id)
            .order_by(Campaign.last_seen_at.desc())
        )
    ).scalars().all()
    return {
        "id": str(row.id),
        "indicator_type": row.indicator_type,
        "value": row.display_value,
        "value_normalized": row.value_normalized,
        "first_seen_at": iso(row.first_seen_at),
        "last_seen_at": iso(row.last_seen_at),
        "provider_verdicts": [
            {
                "id": str(v.id),
                "provider_key": v.provider_key,
                "verdict": v.verdict,
                "status": v.status,
                "provider_score": float(v.provider_score) if v.provider_score is not None else None,
                "reliability": float(v.reliability) if v.reliability is not None else None,
                "source_url": v.source_url,
                "source_reported_at": iso(v.source_reported_at),
                "fetched_at": iso(v.fetched_at),
                "cached": bool(v.cache_hit),
                "error_code": v.error_code,
                "details": v.details or {},
            }
            for v in verdicts
        ],
        "related_investigation_ids": investigation_ids,
        "campaigns": [{"id": str(c.id), "name": c.name, "status": c.status} for c in campaigns],
    }


@router.get("/intelligence/campaigns")
async def list_campaigns(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("intelligence.read")),
    db: AsyncSession = Depends(get_db),
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=20),
    cursor: str | None = Query(default=None),
):
    limit = normalize_limit(limit)
    stmt = select(Campaign).where(Campaign.org_id == ctx.org_id)
    if status_filter:
        stmt = stmt.where(Campaign.status == status_filter)
    stmt = stmt.order_by(Campaign.last_seen_at.desc().nullslast(), Campaign.created_at.desc()).limit(500)
    rows = (await db.execute(stmt)).scalars().all()
    items = []
    for row in rows:
        indicator_count = int((await db.execute(select(func.count(CampaignIndicator.id)).where(CampaignIndicator.campaign_id == row.id))).scalar_one() or 0)
        items.append(
            {
                "id": str(row.id),
                "name": row.name,
                "status": row.status,
                "confidence": float(row.confidence) if row.confidence is not None else None,
                "indicator_count": indicator_count,
                "first_seen_at": iso(row.first_seen_at),
                "last_seen_at": iso(row.last_seen_at),
                "summary": row.summary,
            }
        )
    return _page(items, limit=limit, cursor=cursor)


@router.get("/intelligence/campaigns/{campaign_id}")
async def get_campaign(
    campaign_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("intelligence.read")),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(Campaign, _parse_uuid(campaign_id, "campaign_id"))
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Campaign not found", "No campaign with this identifier exists in the active organization.")
    members = (
        await db.execute(
            select(CampaignIndicator, Indicator)
            .join(Indicator, Indicator.id == CampaignIndicator.indicator_id)
            .where(CampaignIndicator.campaign_id == row.id)
            .order_by(CampaignIndicator.created_at.asc())
        )
    ).all()
    return {
        "id": str(row.id),
        "name": row.name,
        "status": row.status,
        "confidence": float(row.confidence) if row.confidence is not None else None,
        "first_seen_at": iso(row.first_seen_at),
        "last_seen_at": iso(row.last_seen_at),
        "summary": row.summary,
        "indicators": [
            {
                "id": str(ind.id),
                "indicator_type": ind.indicator_type,
                "value": ind.display_value,
                "role": link.role,
                "confidence": float(link.confidence) if link.confidence is not None else None,
                "evidence_id": str(link.evidence_id) if link.evidence_id else None,
            }
            for link, ind in members
        ],
    }


@router.patch("/intelligence/campaigns/{campaign_id}")
async def patch_campaign(
    campaign_id: str,
    body: dict,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("response.request")),
    db: AsyncSession = Depends(get_db),
):
    row = await db.get(Campaign, _parse_uuid(campaign_id, "campaign_id"))
    if row is None or row.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Campaign not found", "No campaign with this identifier exists in the active organization.")
    if "name" in body and isinstance(body["name"], str) and body["name"].strip():
        row.name = body["name"].strip()[:200]
    if "status" in body and body["status"] in {"open", "monitoring", "closed"}:
        row.status = body["status"]
    await db.flush()
    return await get_campaign(str(row.id), ctx=ctx, _=None, db=db)  # type: ignore[arg-type]


@router.get("/intelligence/graph/{root_id}")
async def get_graph(
    root_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("intelligence.read")),
    db: AsyncSession = Depends(get_db),
    depth: int = Query(default=2, ge=1, le=3),
    limit: int = Query(default=100, ge=1, le=150),
):
    # Root can be investigation or campaign. Resolve within org.
    root_uuid = _parse_uuid(root_id, "root_id")
    inv = await db.get(Investigation, root_uuid)
    campaign = None if inv is not None else await db.get(Campaign, root_uuid)
    if inv is not None and inv.org_id != ctx.org_id:
        inv = None
    if campaign is not None and campaign.org_id != ctx.org_id:
        campaign = None
    if inv is None and campaign is None:
        raise ProblemError(404, "not_found", "Graph root not found", "No investigation or campaign with this identifier exists in the active organization.")

    nodes: dict[str, dict] = {}
    edges: list[dict] = []

    def add_node(node_id: str, node_type: str, label: str, **meta):
        if node_id not in nodes and len(nodes) < limit:
            nodes[node_id] = {"id": node_id, "type": node_type, "label": label[:200], "meta": meta}

    def add_edge(source: str, target: str, edge_type: str, confidence: float | None = None, evidence_id: str | None = None):
        if len(edges) >= limit * 2:
            return
        edge_id = f"edge:{source}:{target}:{edge_type}"
        edges.append({"id": edge_id, "source": source, "target": target, "type": edge_type, "confidence": confidence, "evidence_ids": [evidence_id] if evidence_id else []})

    if inv is not None:
        add_node(f"investigation:{inv.id}", "investigation", inv.title, status=inv.status, artifact_type=inv.artifact_type)
        ev_rows = (await db.execute(select(Evidence).where(Evidence.investigation_id == inv.id, Evidence.indicator_id.is_not(None)).limit(limit))).scalars().all()
        for ev in ev_rows:
            ind = await db.get(Indicator, ev.indicator_id) if ev.indicator_id else None
            if ind is None:
                continue
            nid = f"indicator:{ind.id}"
            add_node(nid, ind.indicator_type, ind.display_value)
            add_edge(f"investigation:{inv.id}", nid, "contains", confidence=float(ev.reliability) if ev.reliability is not None else None, evidence_id=str(ev.id))
            if depth >= 2:
                camp_links = (await db.execute(select(CampaignIndicator, Campaign).join(Campaign, Campaign.id == CampaignIndicator.campaign_id).where(CampaignIndicator.indicator_id == ind.id, Campaign.org_id == ctx.org_id).limit(10))).all()
                for link, camp in camp_links:
                    cid = f"campaign:{camp.id}"
                    add_node(cid, "campaign", camp.name, status=camp.status)
                    add_edge(nid, cid, "member_of", confidence=float(link.confidence) if link.confidence is not None else None, evidence_id=str(link.evidence_id) if link.evidence_id else None)
    else:
        assert campaign is not None
        add_node(f"campaign:{campaign.id}", "campaign", campaign.name, status=campaign.status)
        members = (await db.execute(select(CampaignIndicator, Indicator).join(Indicator, Indicator.id == CampaignIndicator.indicator_id).where(CampaignIndicator.campaign_id == campaign.id).limit(limit))).all()
        for link, ind in members:
            nid = f"indicator:{ind.id}"
            add_node(nid, ind.indicator_type, ind.display_value)
            add_edge(f"campaign:{campaign.id}", nid, "has_indicator", confidence=float(link.confidence) if link.confidence is not None else None, evidence_id=str(link.evidence_id) if link.evidence_id else None)

    return {
        "root_id": str(root_id),
        "root_type": "investigation" if inv is not None else "campaign",
        "nodes": list(nodes.values()),
        "edges": edges,
        "truncated": len(nodes) >= limit,
        "generated_at": iso(datetime.now(UTC)),
    }


@router.get("/intelligence/graph/{root_id}/expand")
async def expand_graph(root_id: str, node_id: str = Query(...), ctx: OrgContext = Depends(get_org_context), _: object = Depends(require_permission("intelligence.read")), db: AsyncSession = Depends(get_db)):
    # Minimal expand: return the same root graph (safe, no fabricated edges).
    return await get_graph(root_id, ctx=ctx, _=None, db=db, depth=2, limit=100)  # type: ignore[arg-type]


@router.get("/providers")
async def list_providers(ctx: OrgContext = Depends(get_org_context), _: object = Depends(require_permission("integrations.manage")), db: AsyncSession = Depends(get_db)):
    try:
        from intelligence.registry import get_registry

        statuses = get_registry().list_statuses()
        return {"items": [s.model_dump(mode="json") for s in statuses]}
    except Exception:
        return {"items": []}
