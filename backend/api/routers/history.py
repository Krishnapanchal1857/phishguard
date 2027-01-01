"""Dashboard overview and scan history endpoints (docs/05 §9)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import OrgContext, get_db, get_org_context, require_permission
from api.pagination import decode_cursor, encode_cursor, normalize_limit
from database.models import ApprovalRequest, Incident, Investigation, ResponseAction, ScanHistory
from database.models.enums import InvestigationStatus
from services.investigations import iso, serialize_investigation

router = APIRouter(tags=["history"])


def _period_days(period: str) -> int:
    return {"7d": 7, "30d": 30, "90d": 90}.get(period, 30)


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


def _can_read_all(ctx: OrgContext) -> bool:
    return "investigations.read_all" in ctx.permissions


@router.get("/dashboard/overview")
async def dashboard_overview(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
    period: str = Query(default="30d", pattern="^(7d|30d|90d)$"),
):
    now = datetime.now(UTC)
    since = now - timedelta(days=_period_days(period))
    can_read_all = _can_read_all(ctx)
    base = select(Investigation).where(Investigation.org_id == ctx.org_id)
    if not can_read_all:
        if ctx.user_id is None:
            return {"period": period, "insufficient_data": True, "notes": ["No user identity available."]}
        base = base.where(Investigation.created_by == ctx.user_id)

    rows = (await db.execute(base.order_by(Investigation.created_at.desc()).limit(1000))).scalars().all()
    recent = rows[:20]
    in_period = [r for r in rows if r.created_at and (r.created_at.replace(tzinfo=UTC) if r.created_at.tzinfo is None else r.created_at) >= since]
    status_counts: dict[str, int] = {}
    risk_counts: dict[str, int] = {}
    for row in in_period:
        status_counts[row.status] = status_counts.get(row.status, 0) + 1
    for row in rows:
        # risk from denormalized history where possible
        pass

    # risk distribution from scan history (durable, cheap)
    hist_stmt = select(ScanHistory.risk_level, func.count(ScanHistory.id)).where(ScanHistory.org_id == ctx.org_id)
    if not can_read_all and ctx.user_id is not None:
        hist_stmt = hist_stmt.where(ScanHistory.user_id == ctx.user_id)
    hist_stmt = hist_stmt.where(ScanHistory.created_at >= since).group_by(ScanHistory.risk_level)
    for level, count in (await db.execute(hist_stmt)).all():
        if level:
            risk_counts[str(level)] = int(count)

    # daily volume
    day_counts: dict[str, int] = {}
    for row in in_period:
        day = (row.created_at.replace(tzinfo=UTC) if row.created_at.tzinfo is None else row.created_at).date().isoformat()
        day_counts[day] = day_counts.get(day, 0) + 1
    series = [{"date": day, "count": day_counts[day]} for day in sorted(day_counts.keys())]

    pending_approvals = int(
        (
            await db.execute(
                select(func.count(ApprovalRequest.id))
                .join(ResponseAction, ResponseAction.id == ApprovalRequest.response_action_id)
                .where(ResponseAction.org_id == ctx.org_id, ApprovalRequest.status == "pending")
            )
        ).scalar_one()
        or 0
    )
    open_incidents = int(
        (await db.execute(select(func.count(Incident.id)).where(Incident.org_id == ctx.org_id, Incident.status.notin_(["resolved", "closed"])))).scalar_one() or 0
    )
    active_investigations = sum(1 for r in rows if r.status in {"queued", "running", "awaiting_approval"})
    completed_in_period = sum(1 for r in in_period if r.status == "completed")

    recent_items = [await serialize_investigation(db, r) for r in recent[:8]]
    needs_attention = [item for item in recent_items if item.get("status") in {"awaiting_approval", "failed"} or ((item.get("risk") or {}).get("risk_level") in {"high", "critical"})]

    return {
        "period": period,
        "generated_at": iso(now),
        "active_investigations": active_investigations,
        "completed_in_period": completed_in_period,
        "pending_approvals": pending_approvals,
        "open_incidents": open_incidents,
        "total_in_period": len(in_period),
        "risk_distribution": [{"key": k, "label": k.replace("_", " ").title(), "count": v} for k, v in sorted(risk_counts.items())],
        "volume_series": series,
        "needs_attention": needs_attention[:6],
        "recent_investigations": recent_items,
        "has_any_data": len(rows) > 0,
        "sample_sizes": {"investigations_in_period": len(in_period), "investigations_total_loaded": len(rows)},
        "notes": [] if rows else ["No investigations yet. Submit a scan to generate real dashboard data."],
    }


@router.get("/scan-history")
async def scan_history(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
    artifact_type: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    risk_level: str | None = Query(default=None),
    from_: str | None = Query(default=None, alias="from"),
    to: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=20),
    cursor: str | None = Query(default=None),
):
    limit = normalize_limit(limit)
    can_read_all = _can_read_all(ctx)
    stmt = select(ScanHistory, Investigation).join(Investigation, Investigation.id == ScanHistory.investigation_id).where(ScanHistory.org_id == ctx.org_id)
    if not can_read_all:
        if ctx.user_id is None:
            return _page([], limit=limit, cursor=cursor)
        stmt = stmt.where(ScanHistory.user_id == ctx.user_id)
    if artifact_type:
        stmt = stmt.where(ScanHistory.artifact_type == artifact_type)
    if status_filter:
        stmt = stmt.where(ScanHistory.status == status_filter)
    if risk_level:
        stmt = stmt.where(ScanHistory.risk_level == risk_level)
    if q:
        like = f"%{q.strip().lower()[:200]}%"
        stmt = stmt.where(func.lower(Investigation.title).like(like))
    stmt = stmt.order_by(ScanHistory.created_at.desc()).limit(500)
    rows = (await db.execute(stmt)).all()
    items = []
    for hist, inv in rows:
        items.append(
            {
                "id": str(hist.id),
                "investigation_id": str(inv.id),
                "artifact_type": hist.artifact_type,
                "title": inv.title,
                "input_preview_redacted": hist.input_preview_redacted,
                "status": hist.status,
                "risk_level": hist.risk_level,
                "risk_score": float(hist.risk_score) if hist.risk_score is not None else None,
                "created_at": iso(hist.created_at),
            }
        )
    return _page(items, limit=limit, cursor=cursor)
