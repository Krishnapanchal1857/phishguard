"""In-app notifications for the authenticated user (docs/05 §9)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import get_current_principal, get_db
from api.errors import ProblemError
from api.pagination import clamp_limit, decode_cursor, page_payload
from database.models import Notification
from schemas.notification import NotificationOut, NotificationPage, UnreadCountResponse

router = APIRouter(prefix="/notifications", tags=["notifications"])


def _out(row: Notification) -> NotificationOut:
    return NotificationOut(
        id=row.id,
        org_id=row.org_id,
        notification_type=row.notification_type,
        title=row.title,
        body=row.body,
        link=row.link,
        read_at=row.read_at,
        created_at=row.created_at,
    )


@router.get("", response_model=NotificationPage)
async def list_notifications(
    unread_only: bool = Query(False),
    cursor: str | None = Query(None),
    limit: int | None = Query(None),
    principal=Depends(get_current_principal),
    db: AsyncSession = Depends(get_db),
) -> NotificationPage:
    if principal.user_id is None:
        return NotificationPage(items=[], next_cursor=None, has_more=False)
    lim = clamp_limit(limit)
    offset = int(decode_cursor(cursor).get("o", 0))
    stmt = select(Notification).where(Notification.user_id == principal.user_id)
    count_stmt = select(func.count(Notification.id)).where(Notification.user_id == principal.user_id)
    if unread_only:
        stmt = stmt.where(Notification.read_at.is_(None))
        count_stmt = count_stmt.where(Notification.read_at.is_(None))
    total = int((await db.execute(count_stmt)).scalar_one())
    rows = (
        await db.execute(
            stmt.order_by(Notification.created_at.desc(), Notification.id.desc()).offset(offset).limit(lim)
        )
    ).scalars().all()
    items = [_out(row) for row in rows]
    payload = page_payload(items, offset=offset, limit=lim, total=total)
    return NotificationPage(**payload)


@router.get("/unread-count", response_model=UnreadCountResponse)
async def unread_count(
    principal=Depends(get_current_principal), db: AsyncSession = Depends(get_db)
) -> UnreadCountResponse:
    if principal.user_id is None:
        return UnreadCountResponse(unread_count=0)
    count = int(
        (
            await db.execute(
                select(func.count(Notification.id)).where(
                    Notification.user_id == principal.user_id, Notification.read_at.is_(None)
                )
            )
        ).scalar_one()
    )
    return UnreadCountResponse(unread_count=count)


@router.post("/read-all", status_code=status.HTTP_204_NO_CONTENT)
async def read_all(
    principal=Depends(get_current_principal), db: AsyncSession = Depends(get_db)
) -> Response:
    if principal.user_id is not None:
        await db.execute(
            update(Notification)
            .where(Notification.user_id == principal.user_id, Notification.read_at.is_(None))
            .values(read_at=datetime.now(UTC))
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{notification_id}/read", status_code=status.HTTP_204_NO_CONTENT)
async def mark_read(
    notification_id: uuid.UUID,
    principal=Depends(get_current_principal),
    db: AsyncSession = Depends(get_db),
) -> Response:
    row = await db.get(Notification, notification_id)
    if row is None or row.user_id != principal.user_id:
        raise ProblemError(404, "notification_not_found", "Notification not found", "No such notification.")
    if row.read_at is None:
        row.read_at = datetime.now(UTC)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
