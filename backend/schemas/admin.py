"""Admin, detection-rule, integration, API-key, audit and health schemas (docs/05 §10)."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from schemas.common import ORMModel, StrictModel

RULE_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]{1,79}$")
PROVIDER_KEY_RE = re.compile(r"^[a-z0-9][a-z0-9_\-]{1,59}$")


class DetectionRuleCreateRequest(StrictModel):
    rule_key: str = Field(min_length=2, max_length=80)
    rule_type: Literal["keyword", "regex", "heuristic_weight", "brand_term", "allowlist"]
    artifact_type: Literal["url", "email", "message", "qr", "file"]
    language: str = Field(default="en", min_length=2, max_length=10)
    definition: dict[str, Any] = Field(default_factory=dict)
    severity: float = Field(default=0.5, ge=0, le=1)
    enabled: bool = True

    @field_validator("rule_key")
    @classmethod
    def _valid_key(cls, value: str) -> str:
        if not RULE_KEY_RE.match(value):
            raise ValueError("must be 2-80 chars of lowercase letters, digits, '_', '-', '.'")
        return value


class DetectionRuleUpdateRequest(StrictModel):
    definition: dict[str, Any] | None = None
    severity: float | None = Field(default=None, ge=0, le=1)
    enabled: bool | None = None
    language: str | None = Field(default=None, min_length=2, max_length=10)

    @model_validator(mode="after")
    def _require_change(self) -> DetectionRuleUpdateRequest:
        if all(v is None for v in (self.definition, self.severity, self.enabled, self.language)):
            raise ValueError("At least one of definition, severity, enabled or language is required.")
        return self


class DetectionRuleTestRequest(StrictModel):
    rule_type: Literal["keyword", "regex", "heuristic_weight", "brand_term", "allowlist"]
    artifact_type: Literal["url", "email", "message", "qr", "file"] = "message"
    language: str = Field(default="en", min_length=2, max_length=10)
    definition: dict[str, Any] = Field(default_factory=dict)
    sample_text: str = Field(min_length=1, max_length=20000)


class DetectionRuleOut(StrictModel):
    id: uuid.UUID
    org_id: uuid.UUID | None = None
    rule_key: str
    rule_type: str
    artifact_type: str
    language: str
    definition: dict[str, Any]
    severity: float
    enabled: bool
    version: int
    is_system: bool = False
    created_by_user_id: uuid.UUID | None = None
    created_at: datetime
    updated_at: datetime


class DetectionRuleListResponse(StrictModel):
    items: list[DetectionRuleOut] = []


class RuleMatchOut(StrictModel):
    term: str | None = None
    pattern: str | None = None
    start: int
    end: int
    excerpt: str


class DetectionRuleTestResponse(StrictModel):
    rule_type: str
    artifact_type: str
    matched: bool
    match_count: int
    matches: list[RuleMatchOut] = []
    score: float | None = None
    duration_ms: float
    truncated: bool = False


class IntegrationUpdateRequest(StrictModel):
    config: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)
    enabled: bool | None = True

    @field_validator("secrets")
    @classmethod
    def _bound_secrets(cls, value: dict[str, str]) -> dict[str, str]:
        if len(value) > 20:
            raise ValueError("At most 20 secret fields may be supplied at once.")
        cleaned: dict[str, str] = {}
        for key, secret in value.items():
            if not re.match(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$", key):
                raise ValueError(f"Invalid secret field name: {key!r}")
            if not isinstance(secret, str) or not secret.strip():
                raise ValueError(f"Secret field {key!r} must be a non-empty string.")
            if len(secret) > 4096:
                raise ValueError(f"Secret field {key!r} is too long.")
            cleaned[key] = secret.strip()
        return cleaned

    @field_validator("config")
    @classmethod
    def _bound_config(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > 40:
            raise ValueError("At most 40 config fields may be supplied.")
        for key in value:
            if not re.match(r"^[a-zA-Z][a-zA-Z0-9_]{0,63}$", str(key)):
                raise ValueError(f"Invalid config field name: {key!r}")
        return value


class IntegrationTestResult(StrictModel):
    ok: bool
    status: str
    latency_ms: int = 0
    message: str = ""
    tested_at: datetime | None = None


class IntegrationOut(StrictModel):
    provider_key: str
    display_name: str
    category: str = "threat_intelligence"
    provider_version: str | None = None
    status: Literal["not_configured", "configured", "error", "disabled"]
    platform_status: str | None = None
    org_status: str | None = None
    requires_credentials: bool = False
    required_fields: list[str] = []
    configured_fields: list[str] = []
    missing_fields: list[str] = []
    config: dict[str, Any] = {}
    enabled: bool = True
    last_tested_at: datetime | None = None
    last_test: IntegrationTestResult | None = None
    notes: str = ""


class IntegrationListResponse(StrictModel):
    items: list[IntegrationOut] = []


class ApiKeyCreateRequest(StrictModel):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(min_length=1, max_length=20)
    expires_at: datetime | None = None

    @field_validator("name")
    @classmethod
    def _clean_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("must not be blank")
        return cleaned


class ApiKeyOut(StrictModel):
    id: uuid.UUID
    name: str
    key_prefix: str
    scopes: list[str]
    status: str
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    created_by_user_id: uuid.UUID | None = None
    created_at: datetime
    last_used_at: datetime | None = None


class ApiKeyCreateResponse(ApiKeyOut):
    api_key: str


class ApiKeyListResponse(StrictModel):
    items: list[ApiKeyOut] = []


class AuditLogOut(StrictModel):
    id: uuid.UUID
    org_id: uuid.UUID | None = None
    actor_type: str
    actor_id: uuid.UUID | None = None
    action: str
    resource_type: str | None = None
    resource_id: uuid.UUID | None = None
    metadata_redacted: dict[str, Any] = {}
    request_id: str | None = None
    created_at: datetime


class AuditLogListResponse(StrictModel):
    items: list[AuditLogOut] = []
    next_cursor: str | None = None
    has_more: bool = False


class ComponentHealth(StrictModel):
    status: Literal["ok", "degraded", "error", "disabled"]
    enabled: bool = True
    latency_ms: int | None = None
    detail: str | None = None


class ProviderHealth(StrictModel):
    provider_key: str
    status: str
    enabled: bool = False
    configured: bool = False


class SystemHealthResponse(StrictModel):
    status: Literal["ok", "degraded"]
    checked_at: datetime
    environment: str
    components: dict[str, ComponentHealth] = {}
    providers: list[ProviderHealth] = []
    last_maintenance_at: datetime | None = None


class UsageCounter(StrictModel):
    used: int
    limit: int
    remaining: int


class UsageResponse(StrictModel):
    org_id: uuid.UUID
    generated_at: datetime
    period_start: datetime
    period_end: datetime
    reset_at: datetime
    counters: dict[str, UsageCounter] = {}
