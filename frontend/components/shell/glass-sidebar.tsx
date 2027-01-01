"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { PanelLeftClose, PanelLeftOpen, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/cn";
import { useOrg } from "@/lib/org/org-context";
import { useAuth } from "@/lib/auth/auth-context";
import { usePendingApprovalCount } from "@/lib/hooks/use-counts";
import { NAV_GROUPS, isNavItemActive } from "./nav-config";
import { OrgSwitcher } from "./org-switcher";

export interface GlassSidebarProps {
  collapsed?: boolean;
  onToggleCollapsed?: () => void;
  /** Called after a nav link is activated (closes the mobile drawer). */
  onNavigate?: () => void;
  /** `mobile` renders inside the More sheet without collapse controls. */
  variant?: "desktop" | "mobile";
  className?: string;
}

/**
 * Primary navigation. Desktop: expanded 264 px or icon rail 80 px (labels via tooltip +
 * aria-label). Mobile: rendered inside a drawer with full labels. Active item uses
 * aria-current="page". Role-gated items are omitted, never shown as dead ends.
 */
export function GlassSidebar({
  collapsed = false,
  onToggleCollapsed,
  onNavigate,
  variant = "desktop",
  className,
}: GlassSidebarProps) {
  const pathname = usePathname();
  const { canAny, can } = useOrg();
  const { status } = useAuth();
  const collapsedRail = variant === "desktop" && collapsed;
  const { count: pendingCount, hasMore } = usePendingApprovalCount(status === "authenticated" && can("response.read"), pathname ?? "");

  return (
    <div className={cn("flex h-full min-h-0 flex-col", className)}>
      <div className={cn("flex items-center gap-2.5 px-4 pt-4 pb-3", collapsedRail && "justify-center px-2")}>
        <Link
          href="/overview"
          onClick={onNavigate}
          className="inline-flex items-center gap-2.5 rounded-control focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          aria-label="PhishGuard AI — go to overview"
          title={collapsedRail ? "PhishGuard AI" : undefined}
        >
          <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-[12px] bg-accent text-on-accent shadow-[var(--shadow-sm)]">
            <ShieldCheck aria-hidden="true" className="h-5 w-5" />
          </span>
          {!collapsedRail ? (
            <span className="leading-tight">
              <span className="block text-[15px] font-bold tracking-tight text-fg">PhishGuard</span>
              <span className="block text-[11px] font-medium tracking-wide text-fg-3">AI investigation platform</span>
            </span>
          ) : null}
        </Link>
      </div>

      <div className={cn("px-3 pb-3", collapsedRail && "px-2")}>
        <OrgSwitcher collapsed={collapsedRail} />
      </div>

      <nav aria-label="Primary" className={cn("min-h-0 flex-1 overflow-y-auto overscroll-contain px-3 pb-4", collapsedRail && "px-2")}>
        {NAV_GROUPS.map((group) => {
          const items = group.items.filter((item) => !item.anyOf || canAny(item.anyOf));
          if (items.length === 0) return null;
          return (
            <div key={group.id} className="mb-4 last:mb-0">
              {!collapsedRail ? (
                <p className="px-2.5 pb-1.5 text-[11px] font-semibold tracking-wider text-fg-3 uppercase">{group.label}</p>
              ) : (
                <div className="mx-auto mb-2 h-px w-8 bg-line" aria-hidden="true" />
              )}
              <ul className="flex flex-col gap-0.5">
                {items.map((item) => {
                  const active = isNavItemActive(pathname, item);
                  const Icon = item.icon;
                  const badge =
                    item.approvalsBadge && pendingCount !== null && pendingCount > 0
                      ? `${pendingCount}${hasMore ? "+" : ""}`
                      : null;
                  return (
                    <li key={item.href}>
                      <Link
                        href={item.href}
                        onClick={onNavigate}
                        aria-current={active ? "page" : undefined}
                        aria-label={collapsedRail ? item.label : undefined}
                        title={collapsedRail ? item.label : undefined}
                        className={cn(
                          "group relative flex min-h-10 items-center gap-2.5 rounded-control px-2.5 py-2 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)]",
                          collapsedRail && "justify-center px-0",
                          active ? "bg-accent-soft text-fg" : "text-fg-2 hover:bg-glass-1 hover:text-fg",
                        )}
                      >
                        {active ? <span aria-hidden="true" className="absolute left-0 top-1/2 h-5 w-[3px] -translate-y-1/2 rounded-r-full bg-accent" /> : null}
                        <Icon aria-hidden="true" className={cn("h-[18px] w-[18px] shrink-0", active ? "text-accent-text" : "text-fg-3 group-hover:text-fg-2")} />
                        {!collapsedRail ? (
                          <>
                            <span className="min-w-0 flex-1 truncate">{item.label}</span>
                            {badge ? (
                              <span className="tabular inline-flex min-w-5 items-center justify-center rounded-full border border-[color:color-mix(in_srgb,var(--warning)_40%,transparent)] bg-[var(--warning-soft)] px-1.5 py-0.5 text-[11px] font-semibold leading-none text-[var(--warning-text)]">
                                {badge}
                                <span className="sr-only"> pending approvals</span>
                              </span>
                            ) : null}
                          </>
                        ) : null}
                        {collapsedRail && badge ? (
                          <span className="absolute right-1 top-1 inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-[var(--warning-soft)] px-1 text-[10px] font-bold leading-none text-[var(--warning-text)]">
                            {badge}
                            <span className="sr-only"> pending approvals</span>
                          </span>
                        ) : null}
                      </Link>
                    </li>
                  );
                })}
              </ul>
            </div>
          );
        })}
      </nav>

      {variant === "desktop" && onToggleCollapsed ? (
        <div className={cn("border-t border-line px-3 py-3", collapsedRail && "px-2")}>
          <button
            type="button"
            onClick={onToggleCollapsed}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            aria-pressed={collapsed}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className={cn(
              "flex min-h-10 w-full items-center gap-2 rounded-control px-2.5 text-[13px] font-medium text-fg-2 hover:bg-glass-1 hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)]",
              collapsedRail && "justify-center px-0",
            )}
          >
            {collapsed ? <PanelLeftOpen aria-hidden="true" className="h-4 w-4" /> : <PanelLeftClose aria-hidden="true" className="h-4 w-4" />}
            {!collapsedRail ? <span>Collapse sidebar</span> : null}
          </button>
        </div>
      ) : null}
    </div>
  );
}
