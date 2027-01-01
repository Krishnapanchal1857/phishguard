"""Deterministic, bounded investigation runner (docs/02 §5, docs/10 §2.7).

The runner is intentionally a deterministic state machine rather than an unconstrained agent
loop. Every step persists durable records (agent runs, tasks, tool executions, evidence,
risk assessments, events, actions and approvals) so progress, budgets and provenance are real.
It is safe to call repeatedly: terminal investigations are ignored and approval-gated
investigations resume from persisted approval decisions.
"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from agents.registry import AGENT_SPECS, ensure_agent_definition
from api.config import Settings, get_settings
from database.models import (
    AgentRun,
    AgentTask,
    ApprovalRequest,
    DetectionRule,
    Evidence,
    Indicator,
    Investigation,
    ModelVersion,
    ResponseAction,
    RiskAssessment,
    ScanHistory,
    ToolExecution,
)
from database.models.enums import (
    AgentRunStatus,
    IndicatorType,
    InvestigationStatus,
    ResponseActionStatus,
    ToolExecutionStatus,
)
from database.session import get_sessionmaker, session_scope, set_tenant_context
from detection.normalization import brand_terms_in_text, gap_finding
from detection.risk.engine import assess
from schemas.detection import ExtractedIndicator, Finding
from schemas.risk import RiskAssessmentResult
from services.actions import (
    ACTION_CATALOGUE,
    execute_action,
    expire_due_approvals,
    request_action,
)
from services.evidence import add_evidence, finding_to_evidence, record_event, upsert_indicator
from services.intelligence_service import lookup_indicator
from services.investigations import (
    TERMINAL_STATUSES,
    get_submission_metadata,
    iso,
    latest_assessment,
    pending_approval_count,
    set_phase,
)
from services.notifications import create_notification, notify_org_members
from services.object_storage import get_object_storage
from services.reports import generate_and_store_report
from services.risk import persist_risk_assessment
from tools.registry import TOOL_CATALOGUE, is_tool_allowed
from workflows.tools import (
    MAX_TI_INDICATORS,
    PRIMARY_CATEGORY,
    TI_SUPPORTED_TYPES,
    SandboxUnavailable,
    ToolInputError,
    analyze_primary,
    decode_text,
    digest_json,
    evaluate_org_rules,
    run_sandbox_fetch,
)

logger = logging.getLogger("phishguard.workflow")

PRIMARY_TASKS: dict[str, tuple[str, str]] = {
    "url": ("url_investigation", "url.parse"),
    "email": ("email_investigation", "email.parse_mime"),
    "message": ("smishing", "message.analyze_content"),
    "qr": ("qr_investigation", "qr.decode"),
    "file": ("email_investigation", "file.static_analyze"),
}

TI_SUPPORTED = frozenset(TI_SUPPORTED_TYPES)
VALID_INDICATOR_TYPES = frozenset(item.value for item in IndicatorType)
MAX_INDICATORS_PER_INVESTIGATION = 120
MAX_RULES = 200
TOOL_VERSION = "1.0.0"
DECISION_POLICY_VERSION = "decision_v1"


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


@dataclass
class ToolOutcome:
    ok: bool
    status: str
    data: Any = None
    error_code: str | None = None
    execution: ToolExecution | None = None


@dataclass
class ActiveTask:
    run: AgentRun
    task: AgentTask


@dataclass
class RunnerState:
    findings: list[Finding] = field(default_factory=list)
    evidence_rows: list[Evidence] = field(default_factory=list)
    indicators: dict[str, Indicator] = field(default_factory=dict)
    tasks_used: int = 0
    tool_calls_used: int = 0


def conclusion_for(result: RiskAssessmentResult) -> str:
    level = result.risk_level
    if level in ("high", "critical"):
        return "likely_phishing"
    if level == "suspicious":
        return "suspicious"
    if level == "inconclusive":
        return "inconclusive"
    if result.provisional:
        return "inconclusive"
    if level == "guarded":
        return "weak_signals"
    return "no_phishing_evidence_detected"


def decision_summary(result: RiskAssessmentResult, conclusion: str) -> str:
    label = conclusion.replace("_", " ")
    parts = [
        f"Deterministic assessment: {label} (score {result.score}/100, risk level {result.risk_level}, "
        f"confidence {result.confidence_band}, coverage {result.coverage:.2f})."
    ]
    if result.provisional:
        parts.append("This assessment is provisional because coverage or confidence is limited.")
    if result.missing_evidence:
        parts.append(
            "Checks without usable evidence: " + ", ".join(result.missing_evidence[:12]) + "."
        )
    if result.conflicts:
        parts.append(f"{len(result.conflicts)} conflicting evidence pair(s) were disclosed.")
    parts.append("Risk is computed by the deterministic engine from evidence; it is not generated by an LLM.")
    return " ".join(parts)[:4000]


class InvestigationRunner:
    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        investigation: Investigation,
        *,
        raw_bytes: bytes | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.inv = investigation
        self.org_id = investigation.org_id
        self.raw_bytes = raw_bytes
        self.metadata: dict[str, Any] = {}
        self.state = RunnerState()
        self._plan_round = 0
        self._deadline: datetime | None = _aware(investigation.deadline_at)
        self._started = time.monotonic()
        self._suspended = False

    # ------------------------------------------------------------------ helpers
    @property
    def max_tasks(self) -> int:
        return max(1, int(self.settings.investigation_max_tasks))

    @property
    def max_tool_calls(self) -> int:
        return max(1, int(self.settings.investigation_max_tool_calls))

    @property
    def max_plan_rounds(self) -> int:
        return max(1, int(self.settings.investigation_max_plan_rounds))

    def _deadline_passed(self) -> bool:
        return self._deadline is not None and _utcnow() >= self._deadline

    def _budget_snapshot(self) -> dict[str, Any]:
        now = _utcnow()
        remaining = (
            max(0, int((self._deadline - now).total_seconds())) if self._deadline is not None else None
        )
        return {
            "plan_rounds": {"used": self._plan_round, "limit": self.max_plan_rounds},
            "tasks": {"used": self.state.tasks_used, "limit": self.max_tasks},
            "tool_calls": {"used": self.state.tool_calls_used, "limit": self.max_tool_calls},
            "wall_clock_seconds_remaining": remaining,
        }

    async def _event(self, event_type: str, payload: dict[str, Any] | None = None) -> None:
        await record_event(
            self.session,
            org_id=self.org_id,
            investigation_id=self.inv.id,
            event_type=event_type,
            payload=payload or {},
        )

    async def _refresh_cancel(self) -> bool:
        await self.session.refresh(self.inv)
        if self.inv.cancel_requested_at is not None and self.inv.status not in TERMINAL_STATUSES:
            await self._mark_cancelled()
            return True
        return self.inv.status in TERMINAL_STATUSES

    async def _mark_cancelled(self) -> None:
        now = _utcnow()
        self.inv.status = InvestigationStatus.CANCELLED.value
        self.inv.completed_at = now
        self.inv.version = int(self.inv.version or 1) + 1
        await self._update_scan_history()
        await self._event(
            "investigation.status",
            {"status": self.inv.status, "cancelled": True, "summary_code": "investigation_cancelled"},
        )
        await self.session.flush()

    async def _update_scan_history(self, assessment: RiskAssessment | None = None) -> None:
        rows = (
            await self.session.execute(
                select(ScanHistory).where(ScanHistory.investigation_id == self.inv.id)
            )
        ).scalars().all()
        if assessment is None:
            assessment = await latest_assessment(self.session, self.inv.id)
        for row in rows:
            row.status = self.inv.status
            if assessment is not None and assessment.is_final:
                row.risk_level = assessment.risk_level
                row.risk_score = float(assessment.score)

    async def _load_org_rules(self) -> list[dict[str, Any]]:
        rows = (
            await self.session.execute(
                select(DetectionRule)
                .where(DetectionRule.org_id == self.org_id, DetectionRule.enabled.is_(True))
                .order_by(DetectionRule.created_at.asc())
                .limit(MAX_RULES)
            )
        ).scalars().all()
        return [
            {
                "rule_key": row.rule_key,
                "rule_type": row.rule_type,
                "artifact_type": row.artifact_type,
                "definition": dict(row.definition or {}),
                "severity": float(row.severity if row.severity is not None else 0.5),
                "version": int(row.version or 1),
            }
            for row in rows
        ]

    # ------------------------------------------------------------ state helpers
    async def _record_finding(
        self,
        finding: Finding,
        *,
        run: AgentRun | None,
        execution: ToolExecution | None,
    ) -> Evidence:
        index = len(self.state.findings)
        self.state.findings.append(finding)
        if finding.is_coverage_gap:
            ev_type = "coverage_gap"
        elif finding.is_clean_check:
            ev_type = (finding.evidence_type or "clean_check")[:40]
        else:
            ev_type = (finding.evidence_type or finding.category)[:40]
        indicator_id: uuid.UUID | None = None
        raw_indicator_id = (finding.payload or {}).get("indicator_id")
        if isinstance(raw_indicator_id, str):
            try:
                indicator_id = uuid.UUID(raw_indicator_id)
            except (ValueError, TypeError):
                indicator_id = None
        row = await finding_to_evidence(
            self.session,
            org_id=self.org_id,
            investigation_id=self.inv.id,
            finding=finding,
            index=index,
            indicator_id=indicator_id,
            tool_execution_id=execution.id if execution is not None else None,
            agent_run_id=run.id if run is not None else None,
            evidence_type=ev_type,
        )
        self.state.evidence_rows.append(row)
        await self._event(
            "evidence.added",
            {
                "evidence_id": str(row.id),
                "evidence_type": row.evidence_type,
                "category": finding.category,
                "source_name": finding.source_name,
                "is_coverage_gap": bool(finding.is_coverage_gap),
                "summary_code": "evidence_recorded",
            },
        )
        return row

    async def _gap(
        self,
        *,
        category: str,
        source: str,
        title: str,
        summary: str,
        payload: dict[str, Any],
        run: AgentRun | None,
        execution: ToolExecution | None,
    ) -> Evidence:
        finding = gap_finding(
            category=category,
            reliability=0.9,
            source_name=source[:128],
            title=title[:256],
            summary=summary[:2000],
            payload=payload,
        )
        return await self._record_finding(finding, run=run, execution=execution)

    async def _register_indicator(self, indicator: ExtractedIndicator) -> Indicator | None:
        if indicator.indicator_type not in VALID_INDICATOR_TYPES:
            return None
        key = f"{indicator.indicator_type}:{str(indicator.value).lower()}"
        existing = self.state.indicators.get(key)
        if existing is not None:
            return existing
        if len(self.state.indicators) >= MAX_INDICATORS_PER_INVESTIGATION:
            return None
        row = await upsert_indicator(
            self.session,
            org_id=self.org_id,
            indicator_type=indicator.indicator_type,
            value=indicator.value,
            display_value=indicator.display_value,
        )
        if row is not None:
            self.state.indicators[key] = row
        return row

    # ------------------------------------------------------------ run lifecycle
    async def run(self) -> None:
        status = self.inv.status
        if status in TERMINAL_STATUSES:
            return
        if status == InvestigationStatus.AWAITING_APPROVAL.value:
            await self._resume_from_approval()
            return
        if status == InvestigationStatus.COMPLETED.value:
            return
        await self._run_fresh()

    async def _run_fresh(self) -> None:
        now = _utcnow()
        self.inv.status = InvestigationStatus.RUNNING.value
        if self.inv.started_at is None:
            self.inv.started_at = now
        self.inv.error_code = None
        self.inv.version = int(self.inv.version or 1) + 1
        await self._event(
            "investigation.status",
            {"status": self.inv.status, "summary_code": "investigation_started"},
        )
        await self.session.flush()

        await set_phase(self.session, self.inv, "observe")
        await self._observe()
        if await self._refresh_cancel():
            return

        rounds = 0
        while rounds < self.max_plan_rounds:
            rounds += 1
            self._plan_round = rounds
            self.inv.plan_round = rounds
            await set_phase(self.session, self.inv, "plan")
            if self._deadline_passed():
                break
            tasks = await self._plan_round_tasks(rounds, first=(rounds == 1))
            await self.session.flush()

            await set_phase(self.session, self.inv, "execute")
            for task_spec in tasks:
                if await self._refresh_cancel():
                    return
                if self._deadline_passed():
                    break
                if self.state.tasks_used >= self.max_tasks:
                    await self._event(
                        "error",
                        {
                            "code": "budget_exhausted",
                            "message": "Agent task budget exhausted; remaining plan steps were skipped.",
                            "retryable": False,
                            "summary_code": "task_budget_exhausted",
                        },
                    )
                    break
                await self._execute_plan_task(task_spec)
            await self.session.flush()

            await set_phase(self.session, self.inv, "collect")
            await set_phase(self.session, self.inv, "evaluate")
            assessment = await self._evaluate(rounds)
            await self._event(
                "risk.assessed",
                {
                    "assessment_id": str(assessment.id),
                    "risk_level": assessment.risk_level,
                    "score": float(assessment.score),
                    "coverage": float(assessment.coverage) if assessment.coverage is not None else None,
                    "provisional": bool(assessment.provisional),
                    "is_final": bool(assessment.is_final),
                    "summary_code": "assessment_updated",
                },
            )
            if await self._refresh_cancel():
                return
            break

        if await self._refresh_cancel():
            return
        await self._decide_and_respond()
        if self._suspended:
            return
        if await self._refresh_cancel():
            return
        await set_phase(self.session, self.inv, "verify")
        await self._verify_actions()
        await self._finalize()

    async def _resume_from_approval(self) -> None:
        self.inv.status = InvestigationStatus.RUNNING.value
        self.inv.version = int(self.inv.version or 1) + 1
        await self._event(
            "investigation.status",
            {"status": self.inv.status, "summary_code": "investigation_resumed"},
        )
        await self.session.flush()
        if await self._refresh_cancel():
            return
        await set_phase(self.session, self.inv, "verify")
        await expire_due_approvals(
            self.session, org_id=self.org_id, investigation_id=self.inv.id
        )
        pending = await pending_approval_count(self.session, self.inv.id)
        if pending > 0:
            await self._suspend_for_approval(pending)
            return
        await self._verify_actions()
        await self._finalize()

    async def _suspend_for_approval(self, pending: int) -> None:
        self.inv.status = InvestigationStatus.AWAITING_APPROVAL.value
        self.inv.version = int(self.inv.version or 1) + 1
        await self._update_scan_history()
        await self._event(
            "investigation.status",
            {
                "status": self.inv.status,
                "pending_approvals": pending,
                "summary_code": "awaiting_approval",
            },
        )
        await self.session.flush()
        self._suspended = True

    # ---------------------------------------------------------------- observe
    async def _observe(self) -> None:
        if self.raw_bytes is None:
            key = self.inv.artifact_object_key
            if key:
                try:
                    self.raw_bytes = await get_object_storage().get_bytes(key)
                except Exception as exc:  # noqa: BLE001 - missing raw artifact becomes an explicit gap
                    logger.warning("raw artifact unavailable for %s: %s", self.inv.id, exc)
                    self.raw_bytes = b""
            else:
                self.raw_bytes = b""
        self.metadata = await get_submission_metadata(self.session, self.inv)
        payload = {
            "artifact_type": self.inv.artifact_type,
            "artifact_sha256": self.inv.artifact_sha256,
            "size": len(self.raw_bytes or b""),
            "filename": self.metadata.get("filename"),
            "channel": self.metadata.get("channel"),
            "source": self.metadata.get("source") or "api",
        }
        await add_evidence(
            self.session,
            org_id=self.org_id,
            investigation_id=self.inv.id,
            evidence_type="submission",
            title=f"{self.inv.artifact_type} artifact submitted for investigation",
            summary=(
                f"The {self.inv.artifact_type} artifact ({len(self.raw_bytes or b'')} bytes) was stored as the "
                "immutable investigation input."
            ),
            payload={k: v for k, v in payload.items() if v is not None},
            reliability=1.0,
            source_name="submission",
            raw_object_key=self.inv.artifact_object_key,
        )
        await self._event(
            "phase.changed",
            {"phase": "observe", "summary_code": "observation_captured"},
        )

    # --------------------------------------------------------------- planning
    async def _plan_round_tasks(self, round_index: int, *, first: bool) -> list[dict[str, Any]]:
        agent_key = "orchestrator"
        active = await self._start_task(
            agent_key,
            task_type="plan",
            task_key=f"r{round_index}:plan",
            input_json={
                "artifact_type": self.inv.artifact_type,
                "artifact_sha256": self.inv.artifact_sha256,
                "plan_round": round_index,
                "budget": self._budget_snapshot(),
            },
        )
        if active is None:
            return []
        run, task = active.run, active.task

        async def read_state(execution: ToolExecution) -> dict[str, Any]:
            return {
                "investigation_id": str(self.inv.id),
                "artifact_type": self.inv.artifact_type,
                "round": round_index,
                "budget": self._budget_snapshot(),
                "policy": "deterministic_playbook",
            }

        await self._call_tool(
            run,
            task,
            "investigation.read_state_summary",
            {"investigation_id": str(self.inv.id), "round": round_index},
            read_state,
        )

        planned: list[dict[str, Any]]
        if first:
            planned = [
                {"task_type": "primary_analysis", "agent_key": PRIMARY_TASKS[self.inv.artifact_type][0]},
                {"task_type": "threat_intel", "agent_key": "threat_intelligence"},
                {"task_type": "correlation", "agent_key": "brand_correlation"},
            ]
        else:
            planned = []

        async def validate_plan(execution: ToolExecution) -> dict[str, Any]:
            return {"tasks": planned, "valid": True, "reason_code": "deterministic_playbook"}

        await self._call_tool(
            run,
            task,
            "plan.validate",
            {"round": round_index, "task_types": [p["task_type"] for p in planned]},
            validate_plan,
        )
        output = {"tasks": planned, "round": round_index, "reason_code": "deterministic_playbook"}
        task.output_json = output
        await self._finish_task(run, task, "succeeded", output=output)
        return planned

    async def _execute_plan_task(self, spec: dict[str, Any]) -> None:
        task_type = spec["task_type"]
        if task_type == "primary_analysis":
            await self._task_primary()
        elif task_type == "threat_intel":
            await self._task_threat_intel()
        elif task_type == "correlation":
            await self._task_correlation()

    # ---------------------------------------------------------- task lifecycle
    async def _start_task(
        self,
        agent_key: str,
        *,
        task_type: str,
        task_key: str,
        input_json: dict[str, Any],
    ) -> ActiveTask | None:
        if self.state.tasks_used >= self.max_tasks:
            return None
        definition = await ensure_agent_definition(self.session, agent_key)
        now = _utcnow()
        run = AgentRun(
            org_id=self.org_id,
            investigation_id=self.inv.id,
            agent_definition_id=definition.id,
            agent_key=agent_key,
            status=AgentRunStatus.RUNNING.value,
            plan_round=self._plan_round,
            state_json={"phase": self.inv.current_phase},
            input_json=digest_json(input_json)[1],
            budget_json=self._budget_snapshot(),
            started_at=now,
        )
        self.session.add(run)
        await self.session.flush()
        task = AgentTask(
            org_id=self.org_id,
            investigation_id=self.inv.id,
            agent_run_id=run.id,
            agent_key=agent_key,
            task_key=task_key,
            task_type=task_type,
            status="running",
            attempt=1,
            input_json=digest_json(input_json)[1],
            started_at=now,
        )
        self.session.add(task)
        await self.session.flush()
        self.state.tasks_used += 1
        await self._event(
            "agent.started",
            {
                "agent_key": agent_key,
                "agent_run_id": str(run.id),
                "task_id": str(task.id),
                "phase": self.inv.current_phase,
                "summary_code": f"{agent_key}_started",
            },
        )
        await self._event(
            "agent.task.updated",
            {
                "agent_key": agent_key,
                "task_id": str(task.id),
                "status": "running",
                "phase": self.inv.current_phase,
                "summary_code": "task_started",
            },
        )
        return ActiveTask(run=run, task=task)

    async def _finish_task(
        self,
        run: AgentRun,
        task: AgentTask,
        status: str,
        *,
        output: dict[str, Any] | None = None,
        error_code: str | None = None,
    ) -> None:
        now = _utcnow()
        task.status = status
        task.completed_at = now
        task.error_code = error_code
        task.output_json = digest_json(output or {"status": status})[1]
        run.status = (
            AgentRunStatus.SUCCEEDED.value
            if status == "succeeded"
            else (AgentRunStatus.CANCELLED.value if status == "cancelled" else AgentRunStatus.FAILED.value)
        )
        run.completed_at = now
        run.output_json = digest_json(output or {"status": status})[1]
        run.budget_used_json = self._budget_snapshot()
        run.error_code = error_code
        await self.session.flush()
        await self._event(
            "agent.task.updated",
            {
                "agent_key": run.agent_key,
                "task_id": str(task.id),
                "agent_run_id": str(run.id),
                "status": status,
                "phase": self.inv.current_phase,
                "error_code": error_code,
                "summary_code": f"task_{status}",
            },
        )
        await self._event(
            "agent.completed",
            {
                "agent_key": run.agent_key,
                "agent_run_id": str(run.id),
                "status": run.status,
                "summary_code": f"{run.agent_key}_{run.status}",
            },
        )

    async def _call_tool(
        self,
        run: AgentRun,
        task: AgentTask,
        tool_key: str,
        input_summary: dict[str, Any],
        fn: Any,
    ) -> ToolOutcome:
        """Execute one tool through the gateway-equivalent checks and persist provenance."""
        now = _utcnow()
        started_mono = time.monotonic()
        agent_key = run.agent_key or ""
        allowlist = list((AGENT_SPECS.get(agent_key) or {}).get("tools") or [])
        catalogued = tool_key in TOOL_CATALOGUE and is_tool_allowed(agent_key, tool_key, allowlist)
        input_digest, input_preview = digest_json(input_summary)

        async def record_denied(code: str, policy: str) -> ToolOutcome:
            row = ToolExecution(
                org_id=self.org_id,
                investigation_id=self.inv.id,
                agent_run_id=run.id,
                task_id=task.id,
                tool_key=tool_key,
                tool_version=TOOL_VERSION,
                status=ToolExecutionStatus.DENIED.value,
                attempt=1,
                execution_policy=policy,
                input_digest=input_digest,
                input_redacted=input_preview,
                error_code=code,
                latency_ms=0,
                started_at=now,
                completed_at=now,
            )
            self.session.add(row)
            await self.session.flush()
            await self._event(
                "tool.completed",
                {
                    "tool_key": tool_key,
                    "tool_execution_id": str(row.id),
                    "agent_key": agent_key,
                    "status": "denied",
                    "error_code": code,
                    "summary_code": "tool_denied",
                },
            )
            return ToolOutcome(ok=False, status="denied", error_code=code, execution=row)

        if not catalogued:
            return await record_denied("tool_not_allowed", "denied")
        if self.state.tool_calls_used >= self.max_tool_calls:
            return await record_denied("budget_exhausted", "budget")
        if self._deadline_passed():
            return await record_denied("deadline_exceeded", "deadline")

        row = ToolExecution(
            org_id=self.org_id,
            investigation_id=self.inv.id,
            agent_run_id=run.id,
            task_id=task.id,
            tool_key=tool_key,
            tool_version=TOOL_VERSION,
            status=ToolExecutionStatus.RUNNING.value,
            attempt=1,
            execution_policy="auto",
            input_digest=input_digest,
            input_redacted=input_preview,
            started_at=now,
        )
        self.session.add(row)
        await self.session.flush()
        self.state.tool_calls_used += 1
        await self._event(
            "tool.started",
            {
                "tool_key": tool_key,
                "tool_execution_id": str(row.id),
                "agent_key": agent_key,
                "summary_code": "tool_started",
            },
        )

        status_value = ToolExecutionStatus.SUCCEEDED.value
        error_code: str | None = None
        data: Any = None
        try:
            data = await fn(row)
        except ToolInputError as exc:
            status_value = ToolExecutionStatus.FAILED.value
            error_code = exc.code
            data = None
        except SandboxUnavailable as exc:
            status_value = ToolExecutionStatus.FAILED.value
            error_code = exc.code
            data = None
        except asyncio.TimeoutError:
            status_value = ToolExecutionStatus.TIMEOUT.value
            error_code = "tool_timeout"
            data = None
        except Exception as exc:  # noqa: BLE001 - tool failures become typed failed rows
            status_value = ToolExecutionStatus.FAILED.value
            error_code = f"tool_error:{type(exc).__name__}"[:80]
            data = None
            logger.warning("tool %s failed for %s: %s", tool_key, self.inv.id, exc)

        completed = _utcnow()
        row.status = status_value
        row.error_code = error_code
        row.completed_at = completed
        row.latency_ms = int((time.monotonic() - started_mono) * 1000)
        if status_value == ToolExecutionStatus.SUCCEEDED.value:
            output_payload = data if isinstance(data, dict) else {"result": data if isinstance(data, (list, str, int, float, bool)) or data is None else str(data)}
            try:
                output_digest, output_preview = digest_json(output_payload)
            except Exception:  # noqa: BLE001 - non-serialisable outputs are summarised safely
                output_digest, output_preview = digest_json({"note": "unserializable_output"})
            row.output_digest = output_digest
            row.output_redacted = output_preview
        await self.session.flush()
        await self._event(
            "tool.completed",
            {
                "tool_key": tool_key,
                "tool_execution_id": str(row.id),
                "agent_key": agent_key,
                "status": status_value,
                "error_code": error_code,
                "summary_code": "tool_succeeded" if error_code is None else "tool_failed",
            },
        )
        return ToolOutcome(
            ok=status_value == ToolExecutionStatus.SUCCEEDED.value,
            status=status_value,
            data=data if status_value == ToolExecutionStatus.SUCCEEDED.value else None,
            error_code=error_code,
            execution=row,
        )

    # ----------------------------------------------------------------- tasks
    async def _task_primary(self) -> None:
        artifact_type = self.inv.artifact_type
        agent_key, tool_key = PRIMARY_TASKS.get(artifact_type, (None, None))
        if agent_key is None or tool_key is None:
            await self._gap(
                category="decoded_payload",
                source="runner:dispatch",
                title="No analyzer is registered for this artifact type",
                summary=f"Artifact type '{artifact_type}' has no deterministic analyzer; no content checks ran.",
                payload={"check": "dispatch", "artifact_type": artifact_type},
                run=None,
                execution=None,
            )
            return
        active = await self._start_task(
            agent_key,
            task_type="primary_analysis",
            task_key=f"r{self._plan_round}:primary",
            input_json={
                "artifact_type": artifact_type,
                "artifact_sha256": self.inv.artifact_sha256,
                "size": len(self.raw_bytes or b""),
            },
        )
        if active is None:
            return
        run, task = active.run, active.task
        category = PRIMARY_CATEGORY.get(artifact_type, "decoded_payload")
        raw = self.raw_bytes or b""
        metadata = dict(self.metadata)

        async def run_primary(execution: ToolExecution) -> dict[str, Any]:
            bundle = analyze_primary(artifact_type, raw, metadata)
            return {
                "findings": bundle.findings,
                "indicators": bundle.indicators,
                "normalized": bundle.normalized,
                "warnings": bundle.warnings,
                "tools_used": bundle.tools_used,
            }

        output: dict[str, Any] = {}
        try:
            outcome = await self._call_tool(
                run,
                task,
                tool_key,
                {"artifact_type": artifact_type, "sha256": self.inv.artifact_sha256},
                run_primary,
            )
            if not outcome.ok or not isinstance(outcome.data, dict):
                await self._gap(
                    category=category,
                    source=f"tool:{tool_key}",
                    title=f"Primary analysis '{tool_key}' could not be completed",
                    summary=(
                        f"The deterministic analyzer failed ({outcome.error_code or 'unknown_error'}); "
                        "no content findings were produced by this step."
                    ),
                    payload={
                        "check": tool_key,
                        "error_code": outcome.error_code,
                        "artifact_type": artifact_type,
                    },
                    run=run,
                    execution=outcome.execution,
                )
                output = {"findings": 0, "error_code": outcome.error_code}
                task.output_json = output
                await self._finish_task(run, task, "failed", output=output, error_code=outcome.error_code)
                return

            bundle_findings: list[Finding] = list(outcome.data.get("findings") or [])
            bundle_indicators: list[ExtractedIndicator] = list(outcome.data.get("indicators") or [])
            normalized = outcome.data.get("normalized") or {}

            for indicator in bundle_indicators:
                await self._register_indicator(indicator)

            # Organization-defined rules are evaluated against the submitted text only.
            if artifact_type in ("url", "email", "message") and raw:
                rules = await self._load_org_rules()
                if rules:
                    rule_text = decode_text(raw)[:500_000]
                    try:
                        rule_findings = evaluate_org_rules(rules, artifact_type, rule_text)
                    except Exception as exc:  # noqa: BLE001 - rule failures are reported as gaps
                        rule_findings = []
                        await self._gap(
                            category=category,
                            source="rule:org",
                            title="Organization rules could not be evaluated",
                            summary=f"Rule evaluation failed ({type(exc).__name__}); no organization rule findings were produced.",
                            payload={"check": "org_rules", "error_type": type(exc).__name__},
                            run=run,
                            execution=outcome.execution,
                        )
                    bundle_findings.extend(rule_findings)

            for finding in bundle_findings:
                await self._record_finding(finding, run=run, execution=outcome.execution)

            output = {
                "findings": len(bundle_findings),
                "indicators": len(bundle_indicators),
                "normalized": normalized,
                "warnings": list(outcome.data.get("warnings") or [])[:10],
                "tools_used": list(outcome.data.get("tools_used") or []),
            }

            # Sandbox fetch for URL artifacts (bounded, SSRF-safe, never simulated).
            if artifact_type == "url":
                target_url = str(normalized.get("url") or decode_text(raw).strip())
                fetch_outcome = await self._call_tool(
                    run,
                    task,
                    "sandbox.fetch_url",
                    {"url": target_url[:2048]},
                    lambda execution: run_sandbox_fetch(target_url, self.settings),
                )
                if fetch_outcome.ok and isinstance(fetch_outcome.data, tuple) and len(fetch_outcome.data) == 3:
                    fetch_summary, fetch_findings, fetch_indicators = fetch_outcome.data
                    for indicator in fetch_indicators:
                        await self._register_indicator(indicator)
                    for finding in fetch_findings:
                        await self._record_finding(finding, run=run, execution=fetch_outcome.execution)
                    output["sandbox_fetch"] = {
                        "success": fetch_summary.get("success"),
                        "status_code": fetch_summary.get("status_code"),
                        "error_code": fetch_summary.get("error_code"),
                        "findings": len(fetch_findings),
                    }
                else:
                    await self._gap(
                        category="redirect_behavior",
                        source="tool:sandbox.fetch_url",
                        title="Live URL fetch was not executed",
                        summary=(
                            "The sandbox fetch did not run ("
                            + str(fetch_outcome.error_code or "unknown_error").replace("_", " ")
                            + "); live redirects, TLS certificate and page content were not inspected."
                        ),
                        payload={
                            "check": "sandbox_fetch",
                            "error_code": fetch_outcome.error_code,
                            "url": target_url[:500],
                        },
                        run=run,
                        execution=fetch_outcome.execution,
                    )
                    output["sandbox_fetch"] = {"success": False, "error_code": fetch_outcome.error_code}

            task.output_json = output
            await self._finish_task(run, task, "succeeded", output=output)
        except Exception as exc:  # noqa: BLE001 - unexpected task failures are persisted
            logger.exception("primary task failed for %s", self.inv.id)
            output["error_code"] = f"task_error:{type(exc).__name__}"[:80]
            task.output_json = output
            await self._finish_task(run, task, "failed", output=output, error_code=output["error_code"])

    async def _task_threat_intel(self) -> None:
        active = await self._start_task(
            "threat_intelligence",
            task_type="threat_intel",
            task_key=f"r{self._plan_round}:threat_intel",
            input_json={
                "indicator_count": len(self.state.indicators),
                "supported_types": sorted(TI_SUPPORTED),
            },
        )
        if active is None:
            return
        run, task = active.run, active.task
        candidates = [
            ind
            for ind in self.state.indicators.values()
            if ind.indicator_type in TI_SUPPORTED
        ][:MAX_TI_INDICATORS]
        if not candidates:
            output = {"skipped": True, "reason_code": "no_supported_indicators", "provider_results": 0}
            task.output_json = output
            await self._finish_task(run, task, "succeeded", output=output)
            return

        async def run_lookup(execution: ToolExecution) -> dict[str, Any]:
            registry = None
            registry_error: str | None = None
            try:
                from intelligence.registry import get_registry

                registry = get_registry()
            except Exception as exc:  # noqa: BLE001 - registry failure is an explicit gap
                registry_error = type(exc).__name__
            per_indicator: list[tuple[Indicator, list[Finding]]] = []
            for indicator in candidates:
                if registry is None:
                    per_indicator.append((indicator, []))
                    continue
                findings = await lookup_indicator(
                    self.session,
                    org_id=self.org_id,
                    investigation=self.inv,
                    indicator_type=indicator.indicator_type,
                    value=indicator.value_normalized,
                    display_value=indicator.display_value,
                    registry=registry,
                )
                per_indicator.append((indicator, findings))
            return {"per_indicator": per_indicator, "registry_error": registry_error}

        outcome = await self._call_tool(
            run,
            task,
            "ti.lookup",
            {
                "indicator_types": sorted({c.indicator_type for c in candidates}),
                "indicator_count": len(candidates),
            },
            run_lookup,
        )
        if not outcome.ok or not isinstance(outcome.data, dict):
            await self._gap(
                category="threat_intel",
                source="tool:ti.lookup",
                title="Threat-intelligence lookup could not be completed",
                summary=(
                    "The reputation lookup step failed ("
                    + str(outcome.error_code or "unknown_error").replace("_", " ")
                    + "); no provider verdicts were obtained."
                ),
                payload={"check": "ti_lookup", "error_code": outcome.error_code},
                run=run,
                execution=outcome.execution,
            )
            output = {"error_code": outcome.error_code, "findings": 0}
            task.output_json = output
            await self._finish_task(run, task, "failed", output=output, error_code=outcome.error_code)
            return

        per_indicator: list[tuple[Indicator, list[Finding]]] = list(outcome.data.get("per_indicator") or [])
        registry_error = outcome.data.get("registry_error")
        findings_count = 0
        verdict_counts: dict[str, int] = {}
        if registry_error:
            await self._gap(
                category="threat_intel",
                source="provider:registry",
                title="Threat-intelligence registry is unavailable",
                summary=f"The provider registry could not be initialised ({registry_error}); no reputation lookup was performed.",
                payload={"check": "registry_unavailable", "error_type": registry_error},
                run=run,
                execution=outcome.execution,
            )
        for _indicator, findings in per_indicator:
            for finding in findings:
                await self._record_finding(finding, run=run, execution=outcome.execution)
                findings_count += 1
                verdict = str((finding.payload or {}).get("verdict") or "gap")
                verdict_counts[verdict] = verdict_counts.get(verdict, 0) + 1
        output = {
            "indicator_count": len(per_indicator),
            "findings": findings_count,
            "verdict_counts": verdict_counts,
            "registry_error": registry_error,
        }
        task.output_json = output
        await self._finish_task(run, task, "succeeded", output=output)

    async def _task_correlation(self) -> None:
        active = await self._start_task(
            "brand_correlation",
            task_type="correlation",
            task_key=f"r{self._plan_round}:correlation",
            input_json={"indicator_count": len(self.state.indicators)},
        )
        if active is None:
            return
        run, task = active.run, active.task
        output: dict[str, Any] = {}
        text = ""
        if self.inv.artifact_type in ("url", "email", "message") and self.raw_bytes:
            text = decode_text(self.raw_bytes)[:200_000]

        async def brand_match(execution: ToolExecution) -> dict[str, Any]:
            brands = brand_terms_in_text(text) if text else []
            return {"brand_terms": brands[:25]}

        brand_outcome = await self._call_tool(
            run, task, "brand.match", {"artifact_type": self.inv.artifact_type, "text_length": len(text)}, brand_match
        )
        output["brand_terms"] = (
            list(brand_outcome.data.get("brand_terms") or []) if brand_outcome.ok and isinstance(brand_outcome.data, dict) else []
        )

        indicators = list(self.state.indicators.values())
        evidence_by_indicator: dict[str, uuid.UUID] = {}
        for row in self.state.evidence_rows:
            if row.indicator_id is not None:
                evidence_by_indicator.setdefault(str(row.indicator_id), row.id)

        async def correlation_links(execution: ToolExecution) -> dict[str, Any]:
            created = 0
            for ind in indicators[:60]:
                await add_evidence(
                    self.session,
                    org_id=self.org_id,
                    investigation_id=self.inv.id,
                    evidence_type="correlation_link",
                    title=f"Investigation contains {ind.indicator_type} indicator",
                    summary=f"The investigation produced the {ind.indicator_type} indicator '{ind.display_value[:120]}'.",
                    payload={
                        "link_type": "investigation_contains_indicator",
                        "indicator_id": str(ind.id),
                        "indicator_type": ind.indicator_type,
                        "indicator_value": ind.display_value[:300],
                        "confidence": 0.95,
                    },
                    reliability=0.95,
                    source_name="tool:correlation.link",
                    agent_run_id=run.id,
                    tool_execution_id=execution.id,
                    indicator_id=ind.id,
                )
                created += 1
            return {"links_created": created}

        link_outcome = await self._call_tool(
            run,
            task,
            "correlation.link",
            {"indicator_count": len(indicators)},
            correlation_links,
        )
        output["links_created"] = (
            int(link_outcome.data.get("links_created", 0)) if link_outcome.ok and isinstance(link_outcome.data, dict) else 0
        )

        async def campaign_cluster(execution: ToolExecution) -> dict[str, Any]:
            from services.campaigns import cluster_investigation

            summary = await cluster_investigation(self.session, self.inv)
            return summary

        campaign_outcome = await self._call_tool(
            run, task, "campaign.cluster", {"investigation_id": str(self.inv.id)}, campaign_cluster
        )
        output["campaigns"] = (
            dict(campaign_outcome.data) if campaign_outcome.ok and isinstance(campaign_outcome.data, dict) else {}
        )
        output["findings"] = len(self.state.findings)
        task.output_json = output
        await self._finish_task(run, task, "succeeded", output=output)

    # ---------------------------------------------------------------- evaluate
    async def _evaluate(self, round_index: int) -> RiskAssessment:
        result = assess(self.inv.artifact_type, self.state.findings)
        row = await persist_risk_assessment(
            self.session,
            org_id=self.org_id,
            investigation=self.inv,
            result=result,
            findings=self.state.findings,
            evidence_rows=self.state.evidence_rows,
            is_final=False,
        )
        await self.session.flush()
        return row

    # ---------------------------------------------------------- decide/respond
    def _risk_result_from_row(self, row: RiskAssessment) -> RiskAssessmentResult:
        # Re-assess from in-memory findings in a fresh run; on resume read persisted values.
        return assess(self.inv.artifact_type, self.state.findings)

    async def _propose_action(
        self,
        run: AgentRun,
        task: AgentTask,
        *,
        action_type: str,
        target_ref: str | None = None,
        parameters: dict[str, Any] | None = None,
        reason: str | None = None,
    ) -> tuple[ResponseAction | None, bool]:
        holder: dict[str, Any] = {}

        async def propose(execution: ToolExecution) -> dict[str, Any]:
            action, created = await request_action(
                self.session,
                org_id=self.org_id,
                investigation_id=self.inv.id,
                action_type=action_type,
                requested_by_agent_run_id=run.id,
                target_ref=target_ref,
                reason=reason,
                parameters=parameters,
                actor_user_id=None,
            )
            holder["action"] = action
            holder["created"] = created
            return {
                "action_id": str(action.id),
                "action_type": action.action_type,
                "status": action.status,
                "policy_mode": action.policy_mode,
                "created": created,
            }

        outcome = await self._call_tool(
            run,
            task,
            "response.propose_action",
            {
                "action_type": action_type,
                "target_type": (ACTION_CATALOGUE.get(action_type).target_type if action_type in ACTION_CATALOGUE else None),
                "target_ref": (target_ref or "")[:200] or None,
            },
            propose,
        )
        if not outcome.ok or "action" not in holder:
            return None, False
        return holder["action"], bool(holder.get("created"))

    async def _record_action_verification(self, action: ResponseAction) -> Evidence:
        label = ACTION_CATALOGUE[action.action_type].label if action.action_type in ACTION_CATALOGUE else action.action_type
        ok = action.status == ResponseActionStatus.VERIFIED.value
        if ok:
            title = f"Action verified: {label}"
            summary = f"Action '{action.action_type}' on {action.target_type} '{action.target_value[:160]}' was executed and independently verified."
        elif action.status == ResponseActionStatus.FAILED.value or action.status == ResponseActionStatus.VERIFICATION_FAILED.value:
            title = f"Action not verified: {label}"
            summary = f"Action '{action.action_type}' on {action.target_type} '{action.target_value[:160]}' was not completed ({(action.failure_code or action.status).replace('_', ' ')}); no success is claimed."
        else:
            title = f"Action status: {label}"
            summary = f"Action '{action.action_type}' is in status '{action.status}'."
        payload = {
            "action_id": str(action.id),
            "action_type": action.action_type,
            "status": action.status,
            "target_type": action.target_type,
            "target_value": action.target_value[:500],
            "approval_status": "approved" if action.approved_at else None,
            "required_approvals": int(action.required_approvals or 1),
            "approvals_received": int(action.approvals_received or 0),
            "executed_at": iso(action.executed_at),
            "verification_status": action.verification_status,
            "verification_details": action.verification_details,
            "failure_code": action.failure_code,
            "evidence_kind": "action_verification",
            "category": "action_verification",
        }
        row = await add_evidence(
            self.session,
            org_id=self.org_id,
            investigation_id=self.inv.id,
            evidence_type="action_verification",
            title=title,
            summary=summary,
            payload=payload,
            reliability=1.0,
            source_name=f"action:{action.action_type}"[:120],
            agent_run_id=action.requested_by_agent_run_id,
            indicator_id=None,
            dedupe=True,
        )
        await self._event(
            "action.updated",
            {
                "action_id": str(action.id),
                "action_type": action.action_type,
                "status": action.status,
                "verification_status": action.verification_status,
                "summary_code": "action_verified" if ok else "action_not_verified",
            },
        )
        return row

    async def _run_action(self, action: ResponseAction) -> None:
        try:
            await execute_action(self.session, action, actor_user_id=None)
        except Exception as exc:  # noqa: BLE001 - execution errors become explicit failed rows
            logger.warning("action %s execution error: %s", action.id, exc)
            action.status = ResponseActionStatus.FAILED.value
            action.failure_code = f"execution_error:{type(exc).__name__}"[:80]
            action.version = int(action.version or 1) + 1
            await self.session.flush()
        await self._record_action_verification(action)

    async def _decide_and_respond(self) -> None:
        final_row: RiskAssessment | None = None
        decision: dict[str, Any] = {}

        # ---- decide
        await set_phase(self.session, self.inv, "decide")
        active = await self._start_task(
            "decision_response",
            task_type="decide",
            task_key=f"r{self._plan_round}:decide",
            input_json={
                "artifact_type": self.inv.artifact_type,
                "evidence_count": len(self.state.evidence_rows),
                "finding_count": len(self.state.findings),
            },
        )
        if active is None:
            await self._finalize_without_decision()
            return
        run, task = active.run, active.task
        result = assess(self.inv.artifact_type, self.state.findings)
        try:
            final_row = await persist_risk_assessment(
                self.session,
                org_id=self.org_id,
                investigation=self.inv,
                result=result,
                findings=self.state.findings,
                evidence_rows=self.state.evidence_rows,
                is_final=True,
            )
        except Exception as exc:  # noqa: BLE001 - final persistence failures are surfaced
            logger.exception("failed to persist final risk assessment for %s", self.inv.id)
            await self._finish_task(
                run,
                task,
                "failed",
                output={"error_code": f"risk_persist_error:{type(exc).__name__}"},
                error_code="risk_persist_failed",
            )
            await self._finalize_without_decision()
            return

        conclusion = conclusion_for(result)
        summary = decision_summary(result, conclusion)
        limitations: list[str] = []
        if result.provisional:
            limitations.append("Assessment is provisional: coverage or confidence is below the non-provisional threshold.")
        if result.missing_evidence:
            limitations.append("Missing evidence: " + ", ".join(result.missing_evidence[:12]))
        if result.conflicts:
            limitations.append(f"{len(result.conflicts)} conflicting evidence pair(s) were disclosed.")
        limitations.append("External reputation, sandbox and ML checks only contribute when configured and available.")

        async def read_risk(execution: ToolExecution) -> dict[str, Any]:
            return {
                "assessment_id": str(final_row.id),
                "score": float(final_row.score),
                "risk_level": final_row.risk_level,
                "confidence_band": final_row.confidence_band,
                "provisional": bool(final_row.provisional),
                "coverage": float(final_row.coverage) if final_row.coverage is not None else None,
                "conclusion": conclusion,
            }

        await self._call_tool(
            run,
            task,
            "risk.read_assessment",
            {"investigation_id": str(self.inv.id), "assessment_id": str(final_row.id)},
            read_risk,
        )

        decision = {
            "conclusion": conclusion,
            "summary": summary,
            "risk_assessment_id": str(final_row.id),
            "risk_level": final_row.risk_level,
            "risk_score": float(final_row.score),
            "confidence_band": final_row.confidence_band,
            "provisional": bool(final_row.provisional),
            "coverage": float(final_row.coverage) if final_row.coverage is not None else None,
            "missing_evidence": list(result.missing_evidence),
            "conflicts": [c.description for c in result.conflicts],
            "limitations": limitations,
            "evidence_ids": [str(row.id) for row in self.state.evidence_rows[:100]],
            "recommended_actions": list(result.recommended_actions),
            "decided_at": iso(_utcnow()),
            "policy_version": DECISION_POLICY_VERSION,
            "artifact_type": self.inv.artifact_type,
        }
        self.inv.decision_json = decide_json = decision
        await self.session.flush()
        await self._event(
            "decision.made",
            {
                "conclusion": conclusion,
                "risk_level": final_row.risk_level,
                "risk_score": float(final_row.score),
                "provisional": bool(final_row.provisional),
                "summary": summary,
                "summary_code": f"decision_{conclusion}",
            },
        )
        task.output_json = {"conclusion": conclusion, "risk_level": final_row.risk_level}
        await self._finish_task(run, task, "succeeded", output=task.output_json)

        # ---- respond
        await set_phase(self.session, self.inv, "respond")
        active = await self._start_task(
            "decision_response",
            task_type="respond",
            task_key=f"r{self._plan_round}:respond",
            input_json={
                "risk_level": final_row.risk_level,
                "conclusion": conclusion,
                "artifact_type": self.inv.artifact_type,
            },
        )
        if active is None:
            await self._finalize()
            return
        run, task = active.run, active.task
        actions_summary: list[dict[str, Any]] = []

        # 1) Auto action: generate the grounded report.
        action, _created = await self._propose_action(
            run,
            task,
            action_type="generate_report",
            reason="Store the deterministic investigation report from persisted records.",
        )
        if action is not None and action.status == ResponseActionStatus.PROPOSED.value:
            await self._run_action(action)
            actions_summary.append({"action_type": action.action_type, "status": action.status})

        risk_level = final_row.risk_level
        candidate_indicators = list(self.state.indicators.values())
        domain_indicators = [ind for ind in candidate_indicators if ind.indicator_type == "domain"]
        preferred_indicator = next(
            (ind for ind in candidate_indicators if ind.indicator_type in ("domain", "url")),
            candidate_indicators[0] if candidate_indicators else None,
        )

        # 2) High/critical: notify internal responders.
        if risk_level in ("high", "critical"):
            action, _created = await self._propose_action(
                run,
                task,
                action_type="notify_internal",
                parameters={
                    "roles": ["owner", "org_admin", "security_manager"],
                    "title": f"{risk_level.title()} risk investigation requires attention"[:200],
                    "body": f"Investigation '{self.inv.title[:160]}' finished with {risk_level} risk. Review the report and any pending approvals.",
                },
                reason=f"Risk level {risk_level} warrants an internal notification.",
            )
            if action is not None and action.status == ResponseActionStatus.PROPOSED.value:
                await self._run_action(action)
                actions_summary.append({"action_type": action.action_type, "status": action.status})

        # 3) High/critical: add the primary indicator to the private organization watchlist.
        if risk_level in ("high", "critical") and preferred_indicator is not None:
            action, _created = await self._propose_action(
                run,
                task,
                action_type="watchlist_add_private",
                target_ref=str(preferred_indicator.id),
                parameters={
                    "indicator_id": str(preferred_indicator.id),
                    "indicator_type": preferred_indicator.indicator_type,
                    "value": preferred_indicator.value_normalized,
                },
                reason=f"Track the {preferred_indicator.indicator_type} indicator from this {risk_level}-risk investigation.",
            )
            if action is not None and action.status == ResponseActionStatus.PROPOSED.value:
                await self._run_action(action)
                actions_summary.append({"action_type": action.action_type, "status": action.status})

        # 4) High/critical: open an incident for tracking.
        if risk_level in ("high", "critical"):
            action, _created = await self._propose_action(
                run,
                task,
                action_type="incident_create",
                parameters={
                    "title": f"Respond to {self.inv.title}"[:200],
                    "severity": risk_level if risk_level in ("high", "critical") else "high",
                    "investigation_id": str(self.inv.id),
                },
                reason=f"Open an incident for the {risk_level}-risk investigation.",
            )
            if action is not None and action.status == ResponseActionStatus.PROPOSED.value:
                await self._run_action(action)
                actions_summary.append({"action_type": action.action_type, "status": action.status})

        # 5) Approval-gated action for risky URL artifacts with a domain indicator.
        if (
            self.inv.artifact_type == "url"
            and risk_level in ("high", "critical")
            and domain_indicators
        ):
            domain = domain_indicators[0]
            action, created = await self._propose_action(
                run,
                task,
                action_type="domain_block",
                target_ref=domain.value_normalized,
                parameters={
                    "domain": domain.value_normalized,
                    "indicator_id": str(domain.id),
                },
                reason=(
                    f"Block {domain.value_normalized} for the organization. Requires a different authorized "
                    f"approver with recent step-up authentication (risk level {risk_level})."
                ),
            )
            if action is not None:
                actions_summary.append({"action_type": action.action_type, "status": action.status})
                if created and action.status == ResponseActionStatus.AWAITING_APPROVAL.value:
                    spec = ACTION_CATALOGUE[action.action_type]
                    await notify_org_members(
                        self.session,
                        org_id=self.org_id,
                        notification_type="approval_requested",
                        title=f"Approval required: {spec.label}",
                        body=(
                            f"A response action on '{domain.value_normalized}' is awaiting approval for "
                            f"investigation '{self.inv.title[:140]}'."
                        ),
                        link=f"/response/actions/{action.id}",
                        permission="response.approve",
                    )

        output = {"actions": actions_summary, "pending_approval": False}
        task.output_json = output
        await self._finish_task(run, task, "succeeded", output=output)

        pending = await pending_approval_count(self.session, self.inv.id)
        if pending > 0:
            await self._suspend_for_approval(pending)
            # Keep a durable note in the decision record.
            current = dict(self.inv.decision_json or {})
            current["pending_approval_at_suspend"] = pending
            self.inv.decision_json = current
            await self.session.flush()

    async def _finalize_without_decision(self) -> None:
        """Fallback finalisation when the decision step could not run (still honest)."""
        await self._finalize()

    # ------------------------------------------------------------------ verify
    async def _verify_actions(self) -> None:
        """Execute approved actions after resume and refresh verification evidence."""
        actions = (
            await self.session.execute(
                select(ResponseAction)
                .where(ResponseAction.investigation_id == self.inv.id)
                .order_by(ResponseAction.created_at.asc())
            )
        ).scalars().all()
        for action in actions:
            if action.status == ResponseActionStatus.APPROVED.value:
                await self._run_action(action)
        # any action still absent a verification row for its final state is handled at execution time

    # ---------------------------------------------------------------- finalize
    async def _finalize(self) -> None:
        if self.inv.status in TERMINAL_STATUSES:
            return
        await set_phase(self.session, self.inv, "finalize")
        assessment = await latest_assessment(self.session, self.inv.id)
        if not self.inv.report_object_key:
            try:
                await generate_and_store_report(self.session, self.inv)
            except Exception as exc:  # noqa: BLE001 - report failure must not fabricate completion
                logger.exception("report generation failed for %s", self.inv.id)
                await self._event(
                    "error",
                    {
                        "code": "report_generation_failed",
                        "message": "The investigation report could not be generated.",
                        "error_type": type(exc).__name__,
                        "retryable": True,
                        "summary_code": "report_generation_failed",
                    },
                )
        now = _utcnow()
        self.inv.status = InvestigationStatus.COMPLETED.value
        self.inv.completed_at = now
        self.inv.error_code = None
        self.inv.version = int(self.inv.version or 1) + 1
        await self._update_scan_history(assessment)
        await self.session.flush()

        decision = dict(self.inv.decision_json or {})
        if assessment is not None:
            decision.setdefault("conclusion", conclusion_for_from_row(assessment))
            decision.setdefault(
                "summary",
                f"Deterministic assessment: {assessment.risk_level} risk (score {float(assessment.score):.0f}/100).",
            )
            decision["risk_assessment_id"] = decision.get("risk_assessment_id") or str(assessment.id)
            decision["risk_level"] = assessment.risk_level
            decision["risk_score"] = float(assessment.score)
            decision["provisional"] = bool(assessment.provisional)
        decision["finalized_at"] = iso(now)
        decision["report_object_key"] = self.inv.report_object_key
        self.inv.decision_json = decision

        await self._event(
            "investigation.status",
            {
                "status": self.inv.status,
                "phase": "finalize",
                "risk_level": assessment.risk_level if assessment is not None else None,
                "risk_score": float(assessment.score) if assessment is not None else None,
                "provisional": bool(assessment.provisional) if assessment is not None else None,
                "report_available": bool(self.inv.report_object_key),
                "summary_code": "investigation_completed",
            },
        )
        await self._event(
            "done",
            {"status": self.inv.status, "summary_code": "investigation_stream_complete"},
        )

        if self.inv.created_by is not None:
            risk_text = assessment.risk_level if assessment is not None else "unknown"
            note = create_notification(
                self.session,
                org_id=self.org_id,
                user_id=self.inv.created_by,
                notification_type="investigation_completed",
                title=f"Investigation completed: {risk_text} risk"[:200],
                body=decision.get("summary", "The investigation completed and its report is available.")[:1000],
                link=f"/investigations/{self.inv.id}",
            )
            self.session.add(note)
        await self.session.flush()

    # -------------------------------------------------------------- exceptions
    async def run_safe(self) -> None:
        try:
            await self.run()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("investigation %s failed unexpectedly", self.inv.id)
            raise


def conclusion_for_from_row(row: RiskAssessment) -> str:
    level = row.risk_level
    if level in ("high", "critical"):
        return "likely_phishing"
    if level == "suspicious":
        return "suspicious"
    if level == "inconclusive":
        return "inconclusive"
    if bool(row.provisional):
        return "inconclusive"
    if level == "guarded":
        return "weak_signals"
    return "no_phishing_evidence_detected"


async def _mark_failed(
    factory: async_sessionmaker[AsyncSession],
    investigation_id: uuid.UUID,
    org_id: uuid.UUID,
    exc: BaseException,
) -> None:
    error_code = f"runner_error:{type(exc).__name__}"[:80]
    try:
        async with factory() as session:
            await set_tenant_context(session, org_id)
            inv = await session.get(Investigation, investigation_id)
            if inv is None or inv.org_id != org_id or inv.status in TERMINAL_STATUSES:
                return
            inv.status = InvestigationStatus.FAILED.value
            inv.error_code = error_code
            inv.completed_at = _utcnow()
            inv.version = int(inv.version or 1) + 1
            rows = (
                await session.execute(
                    select(ScanHistory).where(ScanHistory.investigation_id == investigation_id)
                )
            ).scalars().all()
            for row in rows:
                row.status = inv.status
            await record_event(
                session,
                org_id=org_id,
                investigation_id=investigation_id,
                event_type="investigation.status",
                payload={
                    "status": inv.status,
                    "error_code": error_code,
                    "summary_code": "investigation_failed",
                },
            )
            await record_event(
                session,
                org_id=org_id,
                investigation_id=investigation_id,
                event_type="error",
                payload={
                    "code": "runner_error",
                    "message": "The investigation runner encountered an unrecoverable error.",
                    "error_type": type(exc).__name__,
                    "retryable": False,
                },
            )
            await session.commit()
    except Exception:  # pragma: no cover - best-effort failure recording
        logger.exception("could not persist failure state for investigation %s", investigation_id)


async def run_investigation(
    investigation_id: uuid.UUID,
    org_id: uuid.UUID,
    *,
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
    settings: Settings | None = None,
) -> None:
    """Run (or resume) one investigation within its own transaction/session."""
    settings = settings or get_settings()
    factory = sessionmaker or get_sessionmaker()
    try:
        async with factory() as session:
            await set_tenant_context(session, org_id)
            inv = await session.get(Investigation, investigation_id)
            if inv is None or inv.org_id != org_id:
                logger.warning("run_investigation: investigation %s not found in org %s", investigation_id, org_id)
                return
            # Idempotent/defensive: only queued/awaiting_approval (or stale running) are runnable.
            stale_cutoff = datetime.now(UTC) - timedelta(minutes=15)
            runnable = {InvestigationStatus.QUEUED.value, InvestigationStatus.AWAITING_APPROVAL.value}
            if inv.status not in runnable:
                # Allow reclaim of stale running investigations (crashed worker recovery).
                if inv.status == InvestigationStatus.RUNNING.value and inv.updated_at and inv.updated_at < stale_cutoff:
                    pass
                else:
                    return
            # Atomic claim for queued/stale-running work to reduce duplicate background delivery.
            if inv.status in {InvestigationStatus.QUEUED.value, InvestigationStatus.RUNNING.value}:
                claimed = await session.execute(
                    update(Investigation)
                    .where(
                        Investigation.id == investigation_id,
                        Investigation.org_id == org_id,
                        Investigation.status == inv.status,
                    )
                    .values(status=InvestigationStatus.RUNNING.value, started_at=inv.started_at or datetime.now(UTC), updated_at=datetime.now(UTC))
                )
                await session.commit()
                if not claimed.rowcount:
                    return
                await session.refresh(inv)
            runner = InvestigationRunner(session, settings, inv)
            await runner.run_safe()
            await session.commit()
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - persist failure and do not crash the worker loop
        logger.exception("run_investigation failed for %s", investigation_id)
        await _mark_failed(factory, investigation_id, org_id, exc)


__all__ = ["InvestigationRunner", "conclusion_for", "run_investigation"]
