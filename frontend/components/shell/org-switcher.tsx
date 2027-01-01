"use client";

import { Building2, Check, ChevronsUpDown } from "lucide-react";
import { cn } from "@/lib/cn";
import { useOrg } from "@/lib/org/org-context";
import { statusLabel } from "@/lib/format";
import { GlassDropdown, type GlassDropdownEntry } from "@/components/glass/glass-dropdown";

export interface OrgSwitcherProps {
  collapsed?: boolean;
  className?: string;
}

/**
 * Labelled menu button that switches the active organization. Every request then carries
 * X-Organization-Id for the selection, and pages refetch because their loaders depend on it.
 */
export function OrgSwitcher({ collapsed = false, className }: OrgSwitcherProps) {
  const { organizations, selectedOrg, selectedOrgId, selectOrg } = useOrg();

  if (organizations.length === 0) {
    return (
      <div className={cn("rounded-control border border-dashed border-line px-3 py-2 text-xs text-fg-3", className)}>
        {collapsed ? "No org" : "No organization yet — verify your email or accept an invitation."}
      </div>
    );
  }

  if (organizations.length === 1 && selectedOrg) {
    return (
      <div className={cn("flex min-w-0 items-center gap-2 rounded-control border border-line bg-glass-1 px-2.5 py-2", className)} title={`${selectedOrg.name} — ${statusLabel(selectedOrg.role)}`}>
        <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-bold text-accent-text">
          {selectedOrg.name.slice(0, 2).toUpperCase()}
        </span>
        {!collapsed ? (
          <span className="min-w-0">
            <span className="block truncate text-[13px] font-semibold text-fg">{selectedOrg.name}</span>
            <span className="block truncate text-[11px] text-fg-3">Your role: {statusLabel(selectedOrg.role)}</span>
          </span>
        ) : null}
      </div>
    );
  }

  const entries: GlassDropdownEntry[] = [
    { type: "label", key: "label", label: "Switch organization" },
    ...organizations.map<GlassDropdownEntry>((org) => ({
      key: org.id,
      label: org.name,
      description: statusLabel(org.role),
      icon: Building2,
      checked: org.id === selectedOrgId,
      onSelect: () => selectOrg(org.id),
    })),
  ];

  return (
    <GlassDropdown
      trigger={
        <span className={cn("flex min-w-0 items-center gap-2", collapsed ? "justify-center" : "w-full")}>
          <span className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-bold text-accent-text">
            {selectedOrg ? selectedOrg.name.slice(0, 2).toUpperCase() : "OR"}
          </span>
          {!collapsed ? (
            <>
              <span className="min-w-0 flex-1 text-left">
                <span className="block truncate text-[13px] font-semibold text-fg">{selectedOrg?.name ?? "Select organization"}</span>
                <span className="block truncate text-[11px] font-normal text-fg-3">
                  {selectedOrg ? statusLabel(selectedOrg.role) : "No active organization"}
                </span>
              </span>
              <ChevronsUpDown aria-hidden="true" className="h-4 w-4 shrink-0 text-fg-3" />
            </>
          ) : null}
        </span>
      }
      triggerAriaLabel={`Organization: ${selectedOrg?.name ?? "none"}. Switch organization`}
      triggerClassName={cn(
        "min-h-11 w-full justify-start rounded-control border border-line bg-glass-1 px-2 py-1.5 text-left hover:bg-glass-2",
        className,
      )}
      align="start"
      width={268}
      items={entries}
      menuLabel="Organizations"
    />
  );
}

export function OrgSwitcherHint() {
  return (
    <span className="inline-flex items-center gap-1 text-xs text-fg-3">
      <Check aria-hidden="true" className="h-3 w-3" />
      Data is scoped to the selected organization
    </span>
  );
}
