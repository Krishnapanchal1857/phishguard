"""All SQLAlchemy 2 models for PhishGuard AI (docs/04).

``database.models.__all__`` lists every ORM model class. Importing this package registers all
tables on ``database.base.Base.metadata``.
"""

from database.models.identity import (
    ApiKey,
    AuditLog,
    DetectionRule,
    EmailVerificationToken,
    Organization,
    OrganizationIntegration,
    OrganizationMember,
    OrgInvitation,
    PasswordResetToken,
    RefreshToken,
    Role,
    User,
)
from database.models.investigations import (
    AgentDefinition,
    AgentRun,
    AgentTask,
    DetectionFeedback,
    Evidence,
    Indicator,
    Investigation,
    InvestigationEvent,
    ModelVersion,
    RiskAssessment,
    ScanHistory,
    SecurityEvent,
    ThreatIntelligence,
    ToolExecution,
)
from database.models.response import (
    ApprovalRequest,
    Campaign,
    CampaignIndicator,
    Incident,
    Notification,
    ResponseAction,
    WatchlistEntry,
)

__all__ = [
    # Identity and tenancy
    "Organization",
    "User",
    "Role",
    "OrganizationMember",
    "OrgInvitation",
    "EmailVerificationToken",
    "PasswordResetToken",
    "RefreshToken",
    "ApiKey",
    "OrganizationIntegration",
    "DetectionRule",
    "AuditLog",
    # Investigations, agents and evidence
    "Investigation",
    "SecurityEvent",
    "AgentDefinition",
    "AgentRun",
    "AgentTask",
    "ToolExecution",
    "Evidence",
    "Indicator",
    "ThreatIntelligence",
    "RiskAssessment",
    "ModelVersion",
    "InvestigationEvent",
    "ScanHistory",
    "DetectionFeedback",
    # Correlation, response and notifications
    "Campaign",
    "CampaignIndicator",
    "WatchlistEntry",
    "Incident",
    "ResponseAction",
    "ApprovalRequest",
    "Notification",
]
