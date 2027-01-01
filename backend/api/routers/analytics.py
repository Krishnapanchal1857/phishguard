"""Analytics endpoints (docs/05 §9)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.deps import OrgContext, get_db, require_permission
from database.models import AgentRun, DetectionFeedback, Investigation, RiskAssessment, ScanHistory, ToolExecution
from services.investigations import iso

router = APIRouter(tags=["analytics"])


def _period_days(period: str) -> int:
    return {"7d": 7, "30d": 30, "90d": 90}.get(period, 30)


def _period_window(period: str) -> tuple[datetime, datetime]:
    end = datetime.now(UTC)
    return end - timedelta(days=_period_days(period)), end


def _base_payload(period: str, *, sample_size: int = 0, note: str | None = None) -> dict:
    start, end = _period_window(period)
    return {
        "period": period,
        "from": iso(start),
        "to": iso(end),
        "generated_at": iso(end),
        "sample_sizes": {"investigations": sample_size},
        "insufficient_data": sample_size == 0,
        "notes": [note] if note else ([] if sample_size else ["Not enough data yet for this period."]),
    }


@router.get("/organizations/{org_id}/analytics/overview")
async def analytics_overview(
    org_id: str,
    ctx: OrgContext = Depends(require_permission("analytics.read")),
    db: AsyncSession = Depends(get_db),
    period: str = Query(default="30d", pattern="^(7d|30d|90d)$"),
):
    start, end = _period_window(period)
    inv_rows = (
        await db.execute(
            select(Investigation).where(Investigation.org_id == ctx.org_id, Investigation.created_at >= start)
        )
    ).scalars().all()
    by_status: dict[str, int] = {}
    by_type: dict[str, int] = {}
    by_day: dict[str, int] = {}
    for inv in inv_rows:
        by_status[inv.status] = by_status.get(inv.status, 0) + 1
        by_type[inv.artifact_type] = by_type.get(inv.artifact_type, 0) + 1
        day = (inv.created_at.replace(tzinfo=UTC) if inv.created_at.tzinfo else inv.created_at).date().isoformat()
        by_day[day] = by_day.get(day, 0) + 1
    payload = _base_payload(period, sample_size=len(inv_rows))
    payload.update(
        {
            "metrics": [
                {"key": "total_investigations", "label": "Investigations", "value": len(inv_rows)},
                {"key": "completed", "label": "Completed", "value": by_status.get("completed", 0)},
                {"key": "failed", "label": "Failed", "value": by_status.get("failed", 0)},
                {"key": "awaiting_approval", "label": "Awaiting approval", "value": by_status.get("awaiting_approval", 0)},
            ],
            "series": [{"key": "volume", "label": "Scan volume", "points": [{"date": d, "count": by_day[d]} for d in sorted(by_day)]}],
            "breakdowns": [
                {"title": "By status", "rows": [{"key": k, "label": k.replace("_", " ").title(), "count": v} for k, v in sorted(by_status.items())]},
                {"title": "By artifact type", "rows": [{"key": k, "label": k.title(), "count": v} for k, v in sorted(by_type.items())]},
            ],
        }
    )
    return payload


@router.get("/organizations/{org_id}/analytics/detections")
async def analytics_detections(
    org_id: str,
    ctx: OrgContext = Depends(require_permission("analytics.read")),
    db: AsyncSession = Depends(get_db),
    period: str = Query(default="30d", pattern="^(7d|30d|90d)$"),
):
    start, _end = _period_window(period)
    rows = (
        await db.execute(
            select(DetectionFeedback, RiskAssessment)
            .join(RiskAssessment, RiskAssessment.investigation_id == DetectionFeedback.investigation_id)
            .where(
                DetectionFeedback.org_id == ctx.org_id,
                DetectionFeedback.created_at >= start,
                RiskAssessment.is_final.is_(True),
            )
        )
    ).all()
    labelled = len(rows)
    tp = fp = tn = fn = 0
    for feedback, assessment in rows:
        predicted_positive = assessment.risk_level in {"suspicious", "high", "critical"}
        if feedback.label == "confirmed_threat":
            if predicted_positive:
                tp += 1
            else:
                fn += 1
        elif feedback.label == "benign":
            if predicted_positive:
                fp += 1
            else:
                tn += 1
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)) if precision is not None and recall is not None and (precision + recall) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    accuracy = (tp + tn) / (tp + tn + fp + fn) if (tp + tn + fp + fn) else None
    payload = _base_payload(period, sample_size=labelled, note=None if labelled >= 10 else "Not enough labelled cases yet for reliable detection metrics.")
    payload.update(
        {
            "label_coverage": {"labelled_cases": labelled},
            "metrics": [
                {"key": "precision", "label": "Precision", "value": precision, "unit": "ratio"},
                {"key": "recall", "label": "Recall", "value": recall, "unit": "ratio"},
                {"key": "f1", "label": "F1 score", "value": f1, "unit": "ratio"},
                {"key": "false_positive_rate", "label": "False-positive rate", "value": fpr, "unit": "ratio"},
                {"key": "accuracy", "label": "Accuracy", "value": accuracy, "unit": "ratio"},
                {"key": "sample_size", "label": "Labelled cases", "value": labelled, "unit": "count"},
            ],
            "confusion": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        }
    )
    payload["insufficient_data"] = labelled < 10
    return payload


@router.get("/organizations/{org_id}/analytics/investigations")
async def analytics_investigations(
    org_id: str,
    ctx: OrgContext = Depends(require_permission("analytics.read")),
    db: AsyncSession = Depends(get_db),
    period: str = Query(default="30d", pattern="^(7d|30d|90d)$"),
):
    start, _end = _period_window(period)
    rows = (await db.execute(select(Investigation).where(Investigation.org_id == ctx.org_id, Investigation.created_at >= start))).scalars().all()
    completed = [r for r in rows if r.status == "completed" and r.completed_at and r.started_at]
    latencies = sorted([(r.completed_at - r.started_at).total_seconds() for r in completed if r.completed_at and r.started_at])
    p50 = latencies[len(latencies) // 2] if latencies else None
    p95 = latencies[int(len(latencies) * 0.95) - 1] if latencies else None
    payload = _base_payload(period, sample_size=len(rows))
    payload.update(
        {
            "metrics": [
                {"key": "completion_rate", "label": "Completion rate", "value": (sum(1 for r in rows if r.status == "completed") / len(rows)) if rows else None, "unit": "ratio"},
                {"key": "p50_latency_seconds", "label": "P50 latency (s)", "value": p50, "unit": "seconds"},
                {"key": "p95_latency_seconds", "label": "P95 latency (s)", "value": p95, "unit": "seconds"},
                {"key": "failed", "label": "Failed", "value": sum(1 for r in rows if r.status == "failed"), "unit": "count"},
                {"key": "cancelled", "label": "Cancelled", "value": sum(1 for r in rows if r.status == "cancelled"), "unit": "count"},
            ]
        }
    )
    return payload


@router.get("/organizations/{org_id}/analytics/agents")
async def analytics_agents(
    org_id: str,
    ctx: OrgContext = Depends(require_permission("analytics.read")),
    db: AsyncSession = Depends(get_db),
    period: str = Query(default="30d", pattern="^(7d|30d|90d)$"),
):
    start, _end = _period_window(period)
    runs = (await db.execute(select(AgentRun).where(AgentRun.org_id == ctx.org_id, AgentRun.created_at >= start))).scalars().all()
    tools = (await db.execute(select(ToolExecution).where(ToolExecution.org_id == ctx.org_id, ToolExecution.created_at >= start))).scalars().all()
    by_agent: dict[str, dict[str, int]] = {}
    for run in runs:
        key = run.agent_key or "unknown"
        bucket = by_agent.setdefault(key, {"runs": 0, "succeeded": 0, "failed": 0})
        bucket["runs"] += 1
        if run.status == "succeeded":
            bucket["succeeded"] += 1
        elif run.status == "failed":
            bucket["failed"] += 1
    tool_success = sum(1 for t in tools if t.status in {"succeeded", "cached"})
    payload = _base_payload(period, sample_size=len(runs))
    payload.update(
        {
            "metrics": [
                {"key": "agent_runs", "label": "Agent runs", "value": len(runs), "unit": "count"},
                {"key": "tool_calls", "label": "Tool calls", "value": len(tools), "unit": "count"},
                {"key": "tool_success_rate", "label": "Tool success rate", "value": (tool_success / len(tools)) if tools else None, "unit": "ratio"},
            ],
            "by_agent": [{"agent_key": k, **v} for k, v in sorted(by_agent.items())],
        }
    )
    return payload


@router.get("/organizations/{org_id}/usage")
async def org_usage(
    org_id: str,
    ctx: OrgContext = Depends(require_permission("analytics.read")),
    db: AsyncSession = Depends(get_db),
    period: str = Query(default="30d", pattern="^(7d|30d|90d)$"),
):
    from api.config import get_settings

    settings = get_settings()
    start, _end = _period_window(period)
    inv_count = int((await db.execute(select(func.count(Investigation.id)).where(Investigation.org_id == ctx.org_id, Investigation.created_at >= start))).scalar_one() or 0)
    tool_count = int((await db.execute(select(func.count(ToolExecution.id)).where(ToolExecution.org_id == ctx.org_id, ToolExecution.created_at >= start))).scalar_one() or 0)
    payload = _base_payload(period, sample_size=inv_count)
    payload.update(
        {
            "counters": [
                {"key": "investigations", "label": "Investigations", "used": inv_count, "limit": settings.usage_monthly_investigation_limit},
                {"key": "tool_calls", "label": "Tool calls", "used": tool_count, "limit": settings.usage_monthly_tool_call_limit},
                {"key": "provider_lookups", "label": "Provider lookups", "used": 0, "limit": settings.usage_monthly_provider_lookup_limit, "note": "Provider lookup metering is not yet persisted as a dedicated counter."},
                {"key": "llm_tokens", "label": "LLM tokens", "used": 0, "limit": settings.usage_monthly_llm_tokens_limit, "note": "LLM is disabled by default; no token usage recorded."},
            ]
        }
    )
    return payload
