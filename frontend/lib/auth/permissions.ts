import type { Permission, Role } from "@/lib/api/types";

/**
 * UI permission hints derived from the role matrix in docs/05 §2. These are convenience only:
 * the backend re-checks every permission, separation-of-duties and MFA freshness rule.
 */

const ALL_PERMISSIONS: Permission[] = [
  "investigations.create",
  "investigations.read_all",
  "investigations.read_own",
  "feedback.submit",
  "intelligence.read",
  "response.read",
  "response.request",
  "response.approve",
  "rules.manage",
  "integrations.manage",
  "members.manage",
  "org.manage",
  "apikeys.manage",
  "audit.read",
  "analytics.read",
];

export const ROLE_PERMISSIONS: Record<Role, Permission[]> = {
  owner: [...ALL_PERMISSIONS],
  org_admin: [...ALL_PERMISSIONS],
  security_manager: [
    "investigations.create",
    "investigations.read_all",
    "investigations.read_own",
    "feedback.submit",
    "intelligence.read",
    "response.read",
    "response.request",
    "response.approve",
    "rules.manage",
    "integrations.manage",
    "audit.read",
    "analytics.read",
  ],
  analyst: [
    "investigations.create",
    "investigations.read_all",
    "investigations.read_own",
    "feedback.submit",
    "intelligence.read",
    "response.read",
    "response.request",
    "analytics.read",
  ],
  approver: [
    "investigations.read_all",
    "investigations.read_own",
    "feedback.submit",
    "intelligence.read",
    "response.read",
    "response.approve",
    "analytics.read",
  ],
  member: ["investigations.create", "investigations.read_own", "feedback.submit"],
  viewer: ["investigations.read_all", "investigations.read_own", "intelligence.read", "response.read", "analytics.read"],
};

export const ROLE_ORDER: Role[] = ["owner", "org_admin", "security_manager", "analyst", "approver", "member", "viewer"];

export const ROLE_DESCRIPTIONS: Record<Role, string> = {
  owner: "Full control, including organization-wide settings and deletion. Owner is the only role that can grant owner.",
  org_admin: "Administers members, integrations, rules, API keys and organization settings, and can approve response actions.",
  security_manager: "Runs investigations, manages detection rules and integrations, reads audit logs and approves response actions.",
  analyst: "Creates investigations and scans, reads organization investigations and intelligence, requests response actions and views analytics.",
  approver: "Reviews and approves or rejects requested response actions. Cannot create investigations.",
  member: "Creates scans and investigations and sees only the investigations they created.",
  viewer: "Read-only access to organization investigations, intelligence, incidents and analytics.",
};

const ROLE_ALIASES: Record<string, Role> = {
  owner: "owner",
  org_admin: "org_admin",
  organization_admin: "org_admin",
  admin: "org_admin",
  security_manager: "security_manager",
  manager: "security_manager",
  analyst: "analyst",
  approver: "approver",
  member: "member",
  viewer: "viewer",
};

export function normalizeRole(role: unknown): Role | null {
  if (typeof role !== "string") return null;
  return ROLE_ALIASES[role.trim().toLowerCase()] ?? null;
}

export function permissionsForRole(role: unknown): Permission[] {
  const normalized = normalizeRole(role);
  if (!normalized) return [];
  return ROLE_PERMISSIONS[normalized];
}

export function hasPermission(role: unknown, permission: Permission): boolean {
  return permissionsForRole(role).includes(permission);
}

export function hasAnyPermission(role: unknown, permissions: Permission[]): boolean {
  const owned = permissionsForRole(role);
  return permissions.some((permission) => owned.includes(permission));
}

export function hasAllPermissions(role: unknown, permissions: Permission[]): boolean {
  const owned = permissionsForRole(role);
  return permissions.every((permission) => owned.includes(permission));
}

/** Permission hint for an approval action requirement label. */
export function permissionLabel(permission: Permission): string {
  return permission;
}
