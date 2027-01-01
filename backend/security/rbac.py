"""Role-based access control matrix from docs/05 §2 (server-side source of truth)."""

from __future__ import annotations

from collections.abc import Iterable

ROLE_OWNER = "owner"
ROLE_ORG_ADMIN = "org_admin"
ROLE_SECURITY_MANAGER = "security_manager"
ROLE_ANALYST = "analyst"
ROLE_APPROVER = "approver"
ROLE_MEMBER = "member"
ROLE_VIEWER = "viewer"

ROLE_KEYS: tuple[str, ...] = (
    ROLE_OWNER,
    ROLE_ORG_ADMIN,
    ROLE_SECURITY_MANAGER,
    ROLE_ANALYST,
    ROLE_APPROVER,
    ROLE_MEMBER,
    ROLE_VIEWER,
)

ROLE_NAMES: dict[str, str] = {
    ROLE_OWNER: "Owner",
    ROLE_ORG_ADMIN: "Organization Admin",
    ROLE_SECURITY_MANAGER: "Security Manager",
    ROLE_ANALYST: "Analyst",
    ROLE_APPROVER: "Approver",
    ROLE_MEMBER: "Member",
    ROLE_VIEWER: "Viewer",
}

PERM_INVESTIGATIONS_CREATE = "investigations.create"
PERM_INVESTIGATIONS_READ_ALL = "investigations.read_all"
PERM_INVESTIGATIONS_READ_OWN = "investigations.read_own"
PERM_FEEDBACK_SUBMIT = "feedback.submit"
PERM_INTELLIGENCE_READ = "intelligence.read"
PERM_RESPONSE_READ = "response.read"
PERM_RESPONSE_REQUEST = "response.request"
PERM_RESPONSE_APPROVE = "response.approve"
PERM_RULES_MANAGE = "rules.manage"
PERM_INTEGRATIONS_MANAGE = "integrations.manage"
PERM_MEMBERS_MANAGE = "members.manage"
PERM_ORG_MANAGE = "org.manage"
PERM_API_KEYS_MANAGE = "api_keys.manage"
PERM_AUDIT_READ = "audit.read"
PERM_ANALYTICS_READ = "analytics.read"

ALL_PERMISSIONS: tuple[str, ...] = (
    PERM_INVESTIGATIONS_CREATE,
    PERM_INVESTIGATIONS_READ_ALL,
    PERM_INVESTIGATIONS_READ_OWN,
    PERM_FEEDBACK_SUBMIT,
    PERM_INTELLIGENCE_READ,
    PERM_RESPONSE_READ,
    PERM_RESPONSE_REQUEST,
    PERM_RESPONSE_APPROVE,
    PERM_RULES_MANAGE,
    PERM_INTEGRATIONS_MANAGE,
    PERM_MEMBERS_MANAGE,
    PERM_ORG_MANAGE,
    PERM_API_KEYS_MANAGE,
    PERM_AUDIT_READ,
    PERM_ANALYTICS_READ,
)

_ALL = frozenset(ALL_PERMISSIONS)

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    ROLE_OWNER: _ALL,
    ROLE_ORG_ADMIN: _ALL,
    ROLE_SECURITY_MANAGER: frozenset(
        {
            PERM_INVESTIGATIONS_CREATE,
            PERM_INVESTIGATIONS_READ_ALL,
            PERM_INVESTIGATIONS_READ_OWN,
            PERM_FEEDBACK_SUBMIT,
            PERM_INTELLIGENCE_READ,
            PERM_RESPONSE_READ,
            PERM_RESPONSE_REQUEST,
            PERM_RESPONSE_APPROVE,
            PERM_RULES_MANAGE,
            PERM_INTEGRATIONS_MANAGE,
            PERM_AUDIT_READ,
            PERM_ANALYTICS_READ,
        }
    ),
    ROLE_ANALYST: frozenset(
        {
            PERM_INVESTIGATIONS_CREATE,
            PERM_INVESTIGATIONS_READ_ALL,
            PERM_INVESTIGATIONS_READ_OWN,
            PERM_FEEDBACK_SUBMIT,
            PERM_INTELLIGENCE_READ,
            PERM_RESPONSE_READ,
            PERM_ANALYTICS_READ,
        }
    ),
    ROLE_APPROVER: frozenset(
        {
            PERM_INVESTIGATIONS_READ_ALL,
            PERM_INVESTIGATIONS_READ_OWN,
            PERM_FEEDBACK_SUBMIT,
            PERM_INTELLIGENCE_READ,
            PERM_RESPONSE_READ,
            PERM_RESPONSE_APPROVE,
            PERM_ANALYTICS_READ,
        }
    ),
    ROLE_MEMBER: frozenset(
        {
            PERM_INVESTIGATIONS_CREATE,
            PERM_INVESTIGATIONS_READ_OWN,
            PERM_FEEDBACK_SUBMIT,
        }
    ),
    ROLE_VIEWER: frozenset(
        {
            PERM_INVESTIGATIONS_READ_ALL,
            PERM_INVESTIGATIONS_READ_OWN,
            PERM_INTELLIGENCE_READ,
            PERM_RESPONSE_READ,
            PERM_ANALYTICS_READ,
        }
    ),
}

# Roles that require MFA enrollment when REQUIRE_PRIVILEGED_MFA is enabled.
PRIVILEGED_MFA_ROLES: frozenset[str] = frozenset({ROLE_OWNER, ROLE_ORG_ADMIN, ROLE_APPROVER})

# Approval endpoints require an interactive user session with auth_time fresher than this.
STEP_UP_MAX_AGE_SECONDS = 600

# Scopes an API key may hold. Approval decisions are never available to machine credentials.
API_KEY_FORBIDDEN_SCOPES: frozenset[str] = frozenset({PERM_RESPONSE_APPROVE})
API_KEY_ALLOWED_SCOPES: frozenset[str] = frozenset(ALL_PERMISSIONS) - API_KEY_FORBIDDEN_SCOPES


def permissions_for_role(role_key: str | None) -> frozenset[str]:
    if not role_key:
        return frozenset()
    return ROLE_PERMISSIONS.get(role_key, frozenset())


def role_has_permission(role_key: str | None, permission: str) -> bool:
    return permission in permissions_for_role(role_key)


def sanitize_permissions(permissions: Iterable[str] | None) -> frozenset[str]:
    """Keep only known permission names."""
    if not permissions:
        return frozenset()
    return frozenset(p for p in permissions if p in _ALL)


def role_definitions() -> list[dict[str, object]]:
    """Seed rows for the roles table (derived from the in-code matrix)."""
    return [
        {
            "key": key,
            "name": ROLE_NAMES[key],
            "permissions": sorted(ROLE_PERMISSIONS[key]),
            "is_system": True,
        }
        for key in ROLE_KEYS
    ]


def is_valid_role(role_key: str | None) -> bool:
    return bool(role_key) and role_key in ROLE_PERMISSIONS
