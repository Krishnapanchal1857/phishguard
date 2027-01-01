"""Investigations, agents, evidence and risk tables (docs/04 §2.2)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from database.base import (
    BIGINT_PK,
    GUID,
    Base,
    CreatedAtMixin,
    TZDateTime,
    TimestampMixin,
    UUIDPrimaryKeyMixin,
    json_type,
    utcnow,
)
from database.models.enums import (
    AgentRunStatus,
    ArtifactType,
    ConfidenceBand,
    FeedbackLabel,
    IndicatorType,
    InvestigationPhase,
    InvestigationPriority,
    InvestigationStatus,
    ProviderVerdict,
    RiskLevel,
    ToolExecutionStatus,
    check_in,
)


class Investigation(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "investigations"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    artifact_type: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=InvestigationStatus.QUEUED.value)
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default=InvestigationPriority.NORMAL.value)
    current_phase: Mapped[str | None] = mapped_column(String(20), nullable=True)
    artifact_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    artifact_object_key: Mapped[str | None] = mapped_column(String(500), nullable=True)
    dedup_fingerprint: Mapped[str | None] = mapped_column(String(128), nullable=True)
    plan_round: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    # Deferred FK to risk_assessments.id (added in the PostgreSQL migration to avoid a table cycle).
    final_risk_assessment_id: Mapped[uuid.UUID | None] = mapped_column(GUID, nullable=True)
    decision_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    report_object_key: Mapped[str | None] = mapped_column(String(500), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    deadline_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    cancel_requested_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)

    __table_args__ = (
        CheckConstraint(check_in("artifact_type", ArtifactType), name="artifact_type_valid"),
        CheckConstraint(check_in("status", InvestigationStatus), name="status_valid"),
        CheckConstraint(check_in("priority", InvestigationPriority), name="priority_valid"),
        CheckConstraint(
            "current_phase IS NULL OR " + check_in("current_phase", InvestigationPhase),
            name="current_phase_valid",
        ),
        Index("ix_investigations_org_created", "org_id", "created_at"),
        Index("ix_investigations_org_status", "org_id", "status"),
        Index("ix_investigations_org_artifact_created", "org_id", "artifact_type", "created_at"),
        Index("ix_investigations_org_dedup_created", "org_id", "dedup_fingerprint", "created_at"),
        Index(
            "ix_investigations_running_deadline",
            "deadline_at",
            postgresql_where=text("status = 'running'"),
            sqlite_where=text("status = 'running'"),
        ),
    )


class SecurityEvent(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "security_events"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=True
    )
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=True
    )
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    source: Mapped[str] = mapped_column(String(40), nullable=False, default="api")
    input_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sanitized_payload: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)
    received_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        Index("ix_security_events_org_received", "org_id", "received_at"),
        Index("ix_security_events_investigation", "investigation_id"),
    )


class AgentDefinition(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "agent_definitions"

    agent_key: Mapped[str] = mapped_column(String(60), nullable=False)
    version: Mapped[str] = mapped_column(String(20), nullable=False, default="1.0.0")
    role_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    tool_allowlist: Mapped[list[str]] = mapped_column(json_type(), nullable=False, default=list)
    max_tool_calls: Mapped[int] = mapped_column(Integer, nullable=False, default=6)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    input_schema_version: Mapped[str] = mapped_column(String(20), nullable=False, default="1.0")
    output_schema_version: Mapped[str] = mapped_column(String(20), nullable=False, default="1.0")

    __table_args__ = (
        UniqueConstraint("agent_key", "version", name="uq_agent_definitions_key_version"),
        Index(
            "uq_agent_definitions_active_key",
            "agent_key",
            unique=True,
            postgresql_where=text("enabled"),
            sqlite_where=text("enabled = 1"),
        ),
    )


class AgentRun(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "agent_runs"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    agent_definition_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("agent_definitions.id", ondelete="RESTRICT"), nullable=False
    )
    parent_run_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("agent_runs.id", ondelete="RESTRICT"), nullable=True
    )
    agent_key: Mapped[str | None] = mapped_column(String(60), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default=AgentRunStatus.QUEUED.value)
    plan_round: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    state_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    input_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    output_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    budget_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    budget_used_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    llm_provider: Mapped[str | None] = mapped_column(String(40), nullable=True)
    llm_model: Mapped[str | None] = mapped_column(String(80), nullable=True)
    prompt_version: Mapped[str | None] = mapped_column(String(40), nullable=True)
    tokens_in: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[float] = mapped_column(Numeric(12, 6, asdecimal=False), nullable=False, default=0)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint(check_in("status", AgentRunStatus), name="status_valid"),
        Index("ix_agent_runs_org_investigation_started", "org_id", "investigation_id", "started_at"),
        Index("ix_agent_runs_org_key_created", "org_id", "agent_key", "created_at"),
        Index(
            "ix_agent_runs_running_investigation",
            "investigation_id",
            postgresql_where=text("status = 'running'"),
            sqlite_where=text("status = 'running'"),
        ),
    )

    definition: Mapped[AgentDefinition] = relationship("AgentDefinition")
    investigation: Mapped[Investigation] = relationship("Investigation")


class AgentTask(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "agent_tasks"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    agent_run_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("agent_runs.id", ondelete="RESTRICT"), nullable=False
    )
    agent_key: Mapped[str] = mapped_column(String(60), nullable=False)
    task_key: Mapped[str | None] = mapped_column(String(80), nullable=True)
    task_type: Mapped[str] = mapped_column(String(80), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="queued")
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    depends_on: Mapped[list[uuid.UUID]] = mapped_column(json_type(), nullable=False, default=list)
    reason_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    input_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    output_json: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        UniqueConstraint("agent_run_id", "task_key", name="uq_agent_tasks_run_task_key"),
        Index("ix_agent_tasks_run_status", "agent_run_id", "status"),
        Index("ix_agent_tasks_org_investigation_status", "org_id", "investigation_id", "status"),
    )

    run: Mapped[AgentRun] = relationship("AgentRun")


class ToolExecution(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "tool_executions"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    agent_run_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("agent_runs.id", ondelete="RESTRICT"), nullable=True
    )
    task_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("agent_tasks.id", ondelete="RESTRICT"), nullable=True
    )
    tool_key: Mapped[str] = mapped_column(String(80), nullable=False)
    tool_version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, default=ToolExecutionStatus.QUEUED.value
    )
    attempt: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    execution_policy: Mapped[str | None] = mapped_column(String(20), nullable=True)
    input_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    input_redacted: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    output_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    output_redacted: Mapped[dict[str, Any] | None] = mapped_column(json_type(), nullable=True)
    cached: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cost_units: Mapped[float] = mapped_column(Numeric(12, 4, asdecimal=False), nullable=False, default=0)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)

    __table_args__ = (
        CheckConstraint(check_in("status", ToolExecutionStatus), name="status_valid"),
        Index("ix_tool_executions_org_investigation_started", "org_id", "investigation_id", "started_at"),
        Index("ix_tool_executions_org_tool_status_started", "org_id", "tool_key", "status", "started_at"),
        Index("ix_tool_executions_agent_run", "agent_run_id"),
    )


class Evidence(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "evidence"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    indicator_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("indicators.id", ondelete="RESTRICT"), nullable=True
    )
    agent_run_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("agent_runs.id", ondelete="RESTRICT"), nullable=True
    )
    tool_execution_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("tool_executions.id", ondelete="RESTRICT"), nullable=True
    )
    supersedes_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("evidence.id", ondelete="RESTRICT"), nullable=True
    )
    evidence_type: Mapped[str] = mapped_column(String(40), nullable=False)
    title: Mapped[str] = mapped_column(String(300), nullable=False, default="")
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    payload: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    raw_object_key: Mapped[str | None] = mapped_column(String(500), nullable=True)
    content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    reliability: Mapped[float | None] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=True)
    source_name: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    collected_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)
    schema_version: Mapped[str] = mapped_column(String(20), nullable=False, default="1.0")

    __table_args__ = (
        CheckConstraint(
            "reliability IS NULL OR (reliability >= 0 AND reliability <= 1)",
            name="reliability_range",
        ),
        Index("ix_evidence_org_investigation_created", "org_id", "investigation_id", "created_at"),
        Index("ix_evidence_indicator", "indicator_id"),
        Index("ix_evidence_agent_run", "agent_run_id"),
        Index(
            "uq_evidence_dedup_content",
            "investigation_id",
            "evidence_type",
            "source_name",
            "content_sha256",
            unique=True,
            postgresql_where=text("content_sha256 IS NOT NULL"),
            sqlite_where=text("content_sha256 IS NOT NULL"),
        ),
    )

    indicator: Mapped[Indicator | None] = relationship("Indicator")
    agent_run: Mapped[AgentRun | None] = relationship("AgentRun")
    tool_execution: Mapped[ToolExecution | None] = relationship("ToolExecution")


class Indicator(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "indicators"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    indicator_type: Mapped[str] = mapped_column(String(30), nullable=False)
    value_normalized: Mapped[str] = mapped_column(Text, nullable=False)
    value_hash: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    display_value: Mapped[str] = mapped_column(Text, nullable=False)
    first_seen_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)

    __table_args__ = (
        CheckConstraint(check_in("indicator_type", IndicatorType), name="indicator_type_valid"),
        UniqueConstraint("org_id", "indicator_type", "value_hash", name="uq_indicators_org_type_hash"),
        Index("ix_indicators_org_last_seen", "org_id", "last_seen_at"),
    )


class ThreatIntelligence(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "threat_intelligence"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=True
    )
    indicator_id: Mapped[uuid.UUID | None] = mapped_column(
        GUID, ForeignKey("indicators.id", ondelete="RESTRICT"), nullable=True
    )
    provider_key: Mapped[str] = mapped_column(String(80), nullable=False)
    verdict: Mapped[str | None] = mapped_column(String(20), nullable=True)
    provider_score: Mapped[float | None] = mapped_column(Numeric(5, 2, asdecimal=False), nullable=True)
    reliability: Mapped[float | None] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    raw_object_key: Mapped[str | None] = mapped_column(String(500), nullable=True)
    source_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    source_reported_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False, default=utcnow)
    expires_at: Mapped[datetime | None] = mapped_column(TZDateTime(), nullable=True)
    cache_hit: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str | None] = mapped_column(String(30), nullable=True)
    error_code: Mapped[str | None] = mapped_column(String(80), nullable=True)

    __table_args__ = (
        CheckConstraint(
            "verdict IS NULL OR " + check_in("verdict", ProviderVerdict), name="verdict_valid"
        ),
        Index(
            "ix_threat_intel_org_indicator_provider_fetched",
            "org_id",
            "indicator_id",
            "provider_key",
            "fetched_at",
        ),
        Index("ix_threat_intel_org_provider_fetched", "org_id", "provider_key", "fetched_at"),
        Index("ix_threat_intel_expires", "expires_at"),
    )


class RiskAssessment(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "risk_assessments"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    artifact_type: Mapped[str] = mapped_column(String(20), nullable=False)
    score: Mapped[float] = mapped_column(Numeric(5, 2, asdecimal=False), nullable=False)
    risk_level: Mapped[str] = mapped_column(String(20), nullable=False)
    confidence_band: Mapped[str] = mapped_column(String(10), nullable=False)
    uncertainty: Mapped[float | None] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=True)
    coverage: Mapped[float | None] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=True)
    provisional: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    ml_probability: Mapped[float | None] = mapped_column(Numeric(5, 4, asdecimal=False), nullable=True)
    ml_confidence: Mapped[float | None] = mapped_column(Numeric(4, 3, asdecimal=False), nullable=True)
    ml_ood: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    evidence_reliability: Mapped[float | None] = mapped_column(
        Numeric(4, 3, asdecimal=False), nullable=True
    )
    weights_version: Mapped[str] = mapped_column(String(20), nullable=False, default="v1")
    rules_version: Mapped[str] = mapped_column(String(20), nullable=False, default="v1")
    model_versions: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    factors: Mapped[list[Any]] = mapped_column(json_type(), nullable=False, default=list)
    conflicts: Mapped[list[Any]] = mapped_column(json_type(), nullable=False, default=list)
    missing_evidence: Mapped[list[Any]] = mapped_column(json_type(), nullable=False, default=list)
    recommended_actions: Mapped[list[Any]] = mapped_column(json_type(), nullable=False, default=list)
    applied_floors: Mapped[list[Any]] = mapped_column(json_type(), nullable=False, default=list)
    is_final: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    __table_args__ = (
        CheckConstraint("score >= 0 AND score <= 100", name="score_range"),
        CheckConstraint(check_in("risk_level", RiskLevel), name="risk_level_valid"),
        CheckConstraint(check_in("confidence_band", ConfidenceBand), name="confidence_band_valid"),
        CheckConstraint(
            "coverage IS NULL OR (coverage >= 0 AND coverage <= 1)", name="coverage_range"
        ),
        CheckConstraint(
            "uncertainty IS NULL OR (uncertainty >= 0 AND uncertainty <= 1)", name="uncertainty_range"
        ),
        Index("ix_risk_assessments_org_created", "org_id", "created_at"),
        Index("ix_risk_assessments_investigation", "investigation_id"),
        Index(
            "uq_risk_assessments_final_per_investigation",
            "investigation_id",
            unique=True,
            postgresql_where=text("is_final"),
            sqlite_where=text("is_final = 1"),
        ),
    )


class ModelVersion(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "model_versions"

    model_key: Mapped[str] = mapped_column(String(80), nullable=False)
    version: Mapped[str] = mapped_column(String(40), nullable=False)
    artifact_uri: Mapped[str | None] = mapped_column(Text, nullable=True)
    artifact_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    framework: Mapped[str | None] = mapped_column(String(40), nullable=True)
    feature_schema_version: Mapped[str | None] = mapped_column(String(20), nullable=True)
    training_cutoff: Mapped[datetime] = mapped_column(TZDateTime(), nullable=False)
    metrics: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)
    calibration_method: Mapped[str | None] = mapped_column(String(40), nullable=True)
    decision_threshold: Mapped[float | None] = mapped_column(
        Numeric(5, 4, asdecimal=False), nullable=True
    )
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)

    __table_args__ = (
        UniqueConstraint("model_key", "version", name="uq_model_versions_key_version"),
        Index(
            "uq_model_versions_active_per_key",
            "model_key",
            unique=True,
            postgresql_where=text("is_active"),
            sqlite_where=text("is_active = 1"),
        ),
    )


class InvestigationEvent(CreatedAtMixin, Base):
    __tablename__ = "investigation_events"

    # Non-UUID surrogate key: monotonically increasing BIGINT for ordered event replay.
    id: Mapped[int] = mapped_column(BIGINT_PK, primary_key=True, autoincrement=True)
    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    seq: Mapped[int] = mapped_column(BigInteger, nullable=False)
    event_type: Mapped[str] = mapped_column(String(60), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(json_type(), nullable=False, default=dict)

    __table_args__ = (
        UniqueConstraint("investigation_id", "seq", name="uq_investigation_events_investigation_seq"),
        Index("ix_investigation_events_org_investigation_seq", "org_id", "investigation_id", "seq"),
    )


class ScanHistory(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "scan_history"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    artifact_type: Mapped[str] = mapped_column(String(20), nullable=False)
    input_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    input_preview_redacted: Mapped[str | None] = mapped_column(String(200), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default=InvestigationStatus.QUEUED.value)
    risk_level: Mapped[str | None] = mapped_column(String(20), nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Numeric(5, 2, asdecimal=False), nullable=True)

    __table_args__ = (
        UniqueConstraint("user_id", "investigation_id", name="uq_scan_history_user_investigation"),
        Index("ix_scan_history_org_created", "org_id", "created_at"),
        Index("ix_scan_history_org_user_created", "org_id", "user_id", "created_at"),
        Index("ix_scan_history_org_risk_level", "org_id", "risk_level"),
    )


class DetectionFeedback(UUIDPrimaryKeyMixin, CreatedAtMixin, Base):
    __tablename__ = "detection_feedback"

    org_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("organizations.id", ondelete="RESTRICT"), nullable=False
    )
    investigation_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("investigations.id", ondelete="RESTRICT"), nullable=False
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        GUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    label: Mapped[str] = mapped_column(String(20), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    __table_args__ = (
        CheckConstraint(check_in("label", FeedbackLabel), name="label_valid"),
        Index("ix_detection_feedback_org_investigation", "org_id", "investigation_id"),
        Index("ix_detection_feedback_org_label_created", "org_id", "label", "created_at"),
    )
