"""SSE event stream for investigations (docs/05 §11)."""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import AsyncIterator

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select

from api.deps import OrgContext, get_org_context, require_permission
from api.errors import ProblemError
from database.models import Investigation, InvestigationEvent
from database.session import get_sessionmaker
from services.evidence import serialize_event
from services.investigations import investigation_status

router = APIRouter(tags=["events"])


def _parse_uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ProblemError(422, "invalid_identifier", "Invalid identifier", "Invalid investigation identifier.") from exc


def _sse(event: str, data: dict, *, event_id: int | None = None) -> str:
    lines: list[str] = []
    if event_id is not None:
        lines.append(f"id: {event_id}")
    lines.append(f"event: {event}")
    lines.append("data: " + json.dumps(data, default=str, separators=(",", ":")))
    lines.append("")
    lines.append("")
    return "\n".join(lines)


@router.get("/investigations/{investigation_id}/events")
async def stream_investigation_events(
    investigation_id: str,
    request: Request,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    after: int | None = Query(default=None, alias="after"),
):
    inv_id = _parse_uuid(investigation_id)
    factory = get_sessionmaker()
    async with factory() as db:
        inv = await db.get(Investigation, inv_id)
        if inv is None or inv.org_id != ctx.org_id:
            raise ProblemError(404, "investigation_not_found", "Investigation not found", "No investigation with this identifier exists in the active organization.")
        can_read_all = "investigations.read_all" in ctx.permissions
        if not can_read_all and (ctx.user_id is None or inv.created_by != ctx.user_id):
            raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "You do not have access to this investigation.")

    last_event_id = after
    header_last = request.headers.get("last-event-id")
    if header_last is not None:
        try:
            last_event_id = int(header_last)
        except ValueError:
            pass
    if last_event_id is None:
        last_event_id = 0

    async def gen() -> AsyncIterator[str]:
        last = int(last_event_id)
        terminal = {"completed", "failed", "cancelled"}

        async with factory() as db:
            current = await db.get(Investigation, inv_id)
            if current is None:
                return
            snap = await investigation_status(db, current)
            yield _sse("snapshot", snap)
            rows = (
                await db.execute(
                    select(InvestigationEvent)
                    .where(InvestigationEvent.investigation_id == inv_id, InvestigationEvent.seq > last)
                    .order_by(InvestigationEvent.seq.asc())
                    .limit(5000)
                )
            ).scalars().all()
            for row in rows:
                last = row.seq
                yield _sse(row.event_type, row.payload or serialize_event(row), event_id=row.seq)
                if row.event_type == "done":
                    return
            if current.status in terminal and not rows:
                # Terminal but no explicit done row yet; still close after snapshot.
                return

        while True:
            if await request.is_disconnected():
                return
            await asyncio.sleep(1.0)
            async with factory() as db:
                current = await db.get(Investigation, inv_id)
                if current is None:
                    return
                rows = (
                    await db.execute(
                        select(InvestigationEvent)
                        .where(InvestigationEvent.investigation_id == inv_id, InvestigationEvent.seq > last)
                        .order_by(InvestigationEvent.seq.asc())
                        .limit(200)
                    )
                ).scalars().all()
                if not rows:
                    yield ": heartbeat\n\n"
                    if current.status in terminal:
                        return
                    continue
                for row in rows:
                    last = row.seq
                    yield _sse(row.event_type, row.payload or serialize_event(row), event_id=row.seq)
                    if row.event_type == "done":
                        return
                if current.status in terminal:
                    return

    return StreamingResponse(
        gen(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )
