"""Agent definitions and run traces (docs/05 §7)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import OrgContext, get_db, get_org_context, require_permission
from api.errors import ProblemError
from api.pagination import decode_cursor, encode_cursor, normalize_limit
from database.models import AgentDefinition, AgentRun, AgentTask, Evidence, Investigation, ToolExecution
from services.investigations import iso

router = APIRouter(tags=["agents"])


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


def _parse_uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise ProblemError(422, "invalid_identifier", "Invalid identifier", "Invalid identifier.") from exc


@router.get("/agents")
async def list_agents(
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    rows = (await db.execute(select(AgentDefinition).order_by(AgentDefinition.agent_key.asc()))).scalars().all()
    items = []
    for row in rows:
        last_run = (
            await db.execute(
                select(AgentRun)
                .where(AgentRun.org_id == ctx.org_id, AgentRun.agent_key == row.agent_key)
                .order_by(AgentRun.created_at.desc())
                .limit(1)
            )
        ).scalars().first()
        run_count = int(
            (await db.execute(select(func.count(AgentRun.id)).where(AgentRun.org_id == ctx.org_id, AgentRun.agent_key == row.agent_key))).scalar_one()
            or 0
        )
        items.append(
            {
                "agent_key": row.agent_key,
                "version": row.version,
                "role_summary": row.role_summary,
                "tool_allowlist": row.tool_allowlist or [],
                "max_tool_calls": row.max_tool_calls,
                "enabled": bool(row.enabled),
                "recent_run_count": run_count,
                "last_run_status": last_run.status if last_run else None,
                "last_run_at": iso(last_run.created_at) if last_run else None,
            }
        )
    return {"items": items}


@router.get("/agents/{agent_key}/runs")
async def list_agent_runs(
    agent_key: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
    status_filter: str | None = Query(default=None, alias="status"),
    investigation_id: str | None = Query(default=None),
    limit: int = Query(default=20),
    cursor: str | None = Query(default=None),
):
    limit = normalize_limit(limit)
    stmt = select(AgentRun).where(AgentRun.org_id == ctx.org_id, AgentRun.agent_key == agent_key)
    if status_filter:
        stmt = stmt.where(AgentRun.status == status_filter)
    if investigation_id:
        stmt = stmt.where(AgentRun.investigation_id == _parse_uuid(investigation_id))
    stmt = stmt.order_by(AgentRun.created_at.desc()).limit(500)
    rows = (await db.execute(stmt)).scalars().all()
    items = []
    for row in rows:
        # visibility: non-read_all only own investigations
        if "investigations.read_all" not in ctx.permissions:
            inv = await db.get(Investigation, row.investigation_id)
            if inv is None or inv.created_by != ctx.user_id:
                continue
        items.append(
            {
                "id": str(row.id),
                "investigation_id": str(row.investigation_id),
                "agent_key": row.agent_key,
                "agent_definition_id": str(row.agent_definition_id),
                "status": row.status,
                "plan_round": row.plan_round,
                "started_at": iso(row.started_at),
                "completed_at": iso(row.completed_at),
                "created_at": iso(row.created_at),
                "error_code": row.error_code,
            }
        )
    return _page(items, limit=limit, cursor=cursor)


@router.get("/agents/runs/{run_id}/trace")
async def get_agent_run_trace(
    run_id: str,
    ctx: OrgContext = Depends(get_org_context),
    _: object = Depends(require_permission("investigations.read_own")),
    db: AsyncSession = Depends(get_db),
):
    run = await db.get(AgentRun, _parse_uuid(run_id))
    if run is None or run.org_id != ctx.org_id:
        raise ProblemError(404, "not_found", "Run not found", "No agent run with this identifier exists in the active organization.")
    inv = await db.get(Investigation, run.investigation_id)
    if inv is None:
        raise ProblemError(404, "not_found", "Run not found", "The linked investigation was not found.")
    if "investigations.read_all" not in ctx.permissions and (ctx.user_id is None or inv.created_by != ctx.user_id):
        raise ProblemError(403, "insufficient_permission", "Insufficient permissions", "You do not have access to this run trace.")

    tasks = (await db.execute(select(AgentTask).where(AgentTask.agent_run_id == run.id).order_by(AgentTask.created_at.asc()))).scalars().all()
    tools = (await db.execute(select(ToolExecution).where(ToolExecution.agent_run_id == run.id).order_by(ToolExecution.created_at.asc()))).scalars().all()
    evidence = (await db.execute(select(Evidence.id).where(Evidence.agent_run_id == run.id))).scalars().all()
    return {
        "run": {
            "id": str(run.id),
            "investigation_id": str(run.investigation_id),
            "agent_key": run.agent_key,
            "status": run.status,
            "plan_round": run.plan_round,
            "input_json": run.input_json,
            "output_json": run.output_json,
            "budget_json": run.budget_json,
            "budget_used_json": run.budget_used_json,
            "llm_provider": run.llm_provider,
            "llm_model": run.llm_model,
            "prompt_version": run.prompt_version,
            "tokens_in": run.tokens_in,
            "tokens_out": run.tokens_out,
            "cost_usd": float(run.cost_usd or 0),
            "error_code": run.error_code,
            "started_at": iso(run.started_at),
            "completed_at": iso(run.completed_at),
            "created_at": iso(run.created_at),
        },
        "tasks": [
            {
                "id": str(t.id),
                "task_key": t.task_key,
                "task_type": t.task_type,
                "status": t.status,
                "attempt": t.attempt,
                "input_json": t.input_json,
                "output_json": t.output_json,
                "error_code": t.error_code,
                "started_at": iso(t.started_at),
                "completed_at": iso(t.completed_at),
            }
            for t in tasks
        ],
        "tool_executions": [
            {
                "id": str(t.id),
                "tool_key": t.tool_key,
                "tool_version": t.tool_version,
                "status": t.status,
                "execution_policy": t.execution_policy,
                "input_redacted": t.input_redacted,
                "output_redacted": t.output_redacted,
                "error_code": t.error_code,
                "latency_ms": t.latency_ms,
                "started_at": iso(t.started_at),
                "completed_at": iso(t.completed_at),
            }
            for t in tools
        ],
        "evidence_ids": [str(e) for e in evidence],
    }
