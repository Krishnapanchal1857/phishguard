"use client";

import { createContext, useCallback, useContext, useMemo, type ReactNode } from "react";
import { useAuth } from "@/lib/auth/auth-context";
import { hasAllPermissions, hasAnyPermission, hasPermission, permissionsForRole } from "@/lib/auth/permissions";
import type { OrganizationMembership, Permission } from "@/lib/api/types";

export interface OrgContextValue {
  organizations: OrganizationMembership[];
  selectedOrg: OrganizationMembership | null;
  selectedOrgId: string | null;
  orgId: string | null;
  role: string | null;
  permissions: Permission[];
  hasOrg: boolean;
  selectOrg: (orgId: string) => void;
  can: (permission: Permission) => boolean;
  canAny: (permissions: Permission[]) => boolean;
  canAll: (permissions: Permission[]) => boolean;
}

const OrgContext = createContext<OrgContextValue | null>(null);

/**
 * Organization + role context for the selected membership. Permission checks here only shape
 * the UI (navigation, buttons, explanations). The backend remains the authority for every
 * action, separation-of-duties rule and MFA freshness check.
 */
export function OrgProvider({ children }: { children: ReactNode }) {
  const { organizations, selectedOrg, selectedOrgId, selectOrg } = useAuth();
  const role = selectedOrg?.role ?? null;
  const permissions = useMemo(() => permissionsForRole(role), [role]);

  const can = useCallback((permission: Permission) => hasPermission(role, permission), [role]);
  const canAny = useCallback((list: Permission[]) => hasAnyPermission(role, list), [role]);
  const canAll = useCallback((list: Permission[]) => hasAllPermissions(role, list), [role]);

  const value = useMemo<OrgContextValue>(
    () => ({
      organizations,
      selectedOrg,
      selectedOrgId,
      orgId: selectedOrg?.id ?? null,
      role,
      permissions,
      hasOrg: Boolean(selectedOrg),
      selectOrg,
      can,
      canAny,
      canAll,
    }),
    [organizations, selectedOrg, selectedOrgId, role, permissions, selectOrg, can, canAny, canAll],
  );

  return <OrgContext.Provider value={value}>{children}</OrgContext.Provider>;
}

export function useOrg(): OrgContextValue {
  const ctx = useContext(OrgContext);
  if (!ctx) throw new Error("useOrg must be used inside OrgProvider");
  return ctx;
}
