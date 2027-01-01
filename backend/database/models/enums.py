"""String enumerations mirrored by named CHECK constraints in the schema."""

from __future__ import annotations

from enum import StrEnum


class OrgStatus(StrEnum):
    ACTIVE = "active"
    SUSPENDED = "suspended"
    PENDING_DELETION = "pending_deletion"


class UserStatus(StrEnum):
    ACTIVE = "active"
    DISABLED = "disabled"
    PENDING_DELETION = "pending_deletion"


class MemberStatus(StrEnum):
    ACTIVE = "active"
    INVITED = "invited"
    SUSPENDED = "suspended"


class IntegrationStatus(StrEnum):
    NOT_CONFIGURED = "not_configured"
    CONFIGURED = "configured"
    ERROR = "error"
    DISABLED = "disabled"


class DetectionRuleType(StrEnum):
    KEYWORD = "keyword"
    REGEX = "regex"
    HEURISTIC_WEIGHT = "heuristic_weight"
    BRAND_TERM = "brand_term"
    ALLOWLIST = "allowlist"


class ActorType(StrEnum):
    USER = "user"
    API_KEY = "api_key"
    AGENT = "agent"
    SYSTEM = "system"
    PLATFORM_ADMIN = "platform_admin"


class ArtifactType(StrEnum):
    URL = "url"
    EMAIL = "email"
    MESSAGE = "message"
    QR = "qr"
    FILE = "file"


class InvestigationStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_INVESTIGATION_STATUSES = frozenset(
    {InvestigationStatus.COMPLETED, InvestigationStatus.FAILED, InvestigationStatus.CANCELLED}
)


class InvestigationPriority(StrEnum):
    LOW = "low"
    NORMAL = "normal"
    HIGH = "high"
    URGENT = "urgent"


class InvestigationPhase(StrEnum):
    OBSERVE = "observe"
    PLAN = "plan"
    EXECUTE = "execute"
    COLLECT = "collect"
    EVALUATE = "evaluate"
    DECIDE = "decide"
    RESPOND = "respond"
    VERIFY = "verify"
    FINALIZE = "finalize"


class AgentRunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"


class ToolExecutionStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    TIMEOUT = "timeout"
    DENIED = "denied"
    CANCELLED = "cancelled"
    CACHED = "cached"


class IndicatorType(StrEnum):
    URL = "url"
    DOMAIN = "domain"
    IP = "ip"
    FILE_HASH = "file_hash"
    EMAIL_ADDRESS = "email_address"
    PHONE_NUMBER = "phone_number"
    UPI_ID = "upi_id"
    CERTIFICATE_FINGERPRINT = "certificate_fingerprint"
    FAVICON_HASH = "favicon_hash"
    QR_PAYLOAD = "qr_payload"


class ProviderVerdict(StrEnum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    UNKNOWN = "unknown"
    NOT_CONFIGURED = "not_configured"
    ERROR = "error"
    RATE_LIMITED = "rate_limited"


class RiskLevel(StrEnum):
    LOW = "low"
    GUARDED = "guarded"
    SUSPICIOUS = "suspicious"
    HIGH = "high"
    CRITICAL = "critical"
    INCONCLUSIVE = "inconclusive"


class ConfidenceBand(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FeedbackLabel(StrEnum):
    CONFIRMED_THREAT = "confirmed_threat"
    BENIGN = "benign"
    UNSURE = "unsure"


class CampaignStatus(StrEnum):
    OPEN = "open"
    MONITORING = "monitoring"
    CLOSED = "closed"


class IncidentSeverity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class IncidentStatus(StrEnum):
    OPEN = "open"
    INVESTIGATING = "investigating"
    CONTAINED = "contained"
    RESOLVED = "resolved"
    CLOSED = "closed"


class ActionPolicyMode(StrEnum):
    AUTO = "auto"
    APPROVAL = "approval"


class ResponseActionStatus(StrEnum):
    PROPOSED = "proposed"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    EXECUTING = "executing"
    EXECUTED = "executed"
    VERIFICATION_PENDING = "verification_pending"
    VERIFIED = "verified"
    VERIFICATION_FAILED = "verification_failed"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    FAILED = "failed"


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


def check_in(column: str, enum_cls: type[StrEnum]) -> str:
    """SQL CHECK expression for a string enum column."""
    values = ", ".join(f"'{member.value}'" for member in enum_cls)
    return f"{column} IN ({values})"
