"use client";

import { useRef, type KeyboardEvent, type ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import { cn } from "@/lib/cn";

export interface GlassTabItem {
  key: string;
  label: ReactNode;
  count?: number;
  icon?: LucideIcon;
  disabled?: boolean;
}

export interface GlassTabsProps {
  tabs: GlassTabItem[];
  value: string;
  onChange: (key: string) => void;
  /** Accessible name for the tab list, e.g. "Intelligence views". */
  ariaLabel: string;
  /** Prefix for tab/panel ids. Panels use `${idPrefix}-panel-${key}`. */
  idPrefix: string;
  variant?: "underline" | "pill";
  className?: string;
}

/**
 * Accessible tab list with roving tabindex and Arrow/Home/End navigation (automatic
 * activation). Render the active panel with <GlassTabPanel> using the same idPrefix.
 */
export function GlassTabs({ tabs, value, onChange, ariaLabel, idPrefix, variant = "underline", className }: GlassTabsProps) {
  const listRef = useRef<HTMLDivElement>(null);

  const focusTab = (index: number) => {
    const enabled = tabs.filter((tab) => !tab.disabled);
    if (enabled.length === 0) return;
    const bounded = ((index % enabled.length) + enabled.length) % enabled.length;
    const target = enabled[bounded];
    onChange(target.key);
    window.setTimeout(() => {
      listRef.current?.querySelector<HTMLButtonElement>(`#${CSS.escape(`${idPrefix}-tab-${target.key}`)}`)?.focus();
    }, 0);
  };

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const enabled = tabs.filter((tab) => !tab.disabled).map((tab) => tab.key);
    const currentIndex = enabled.indexOf(value);
    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      event.preventDefault();
      focusTab(currentIndex + 1);
    } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      event.preventDefault();
      focusTab(currentIndex - 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      focusTab(0);
    } else if (event.key === "End") {
      event.preventDefault();
      focusTab(enabled.length - 1);
    }
  };

  return (
    <div className={cn("max-w-full", className)}>
      <div
        ref={listRef}
        role="tablist"
        aria-label={ariaLabel}
        aria-orientation="horizontal"
        onKeyDown={onKeyDown}
        className={cn(
          "flex max-w-full items-center overflow-x-auto",
          variant === "underline"
            ? "gap-1 border-b border-line"
            : "w-max max-w-full gap-1 rounded-control border border-line bg-glass-1 p-1",
        )}
      >
        {tabs.map((tab) => {
          const selected = tab.key === value;
          const Icon = tab.icon;
          return (
            <button
              key={tab.key}
              id={`${idPrefix}-tab-${tab.key}`}
              type="button"
              role="tab"
              aria-selected={selected}
              aria-controls={selected ? `${idPrefix}-panel-${tab.key}` : undefined}
              tabIndex={selected ? 0 : -1}
              disabled={tab.disabled}
              onClick={() => onChange(tab.key)}
              className={cn(
                "inline-flex min-h-11 shrink-0 items-center gap-2 whitespace-nowrap rounded-t-[10px] px-3.5 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)] disabled:opacity-45",
                variant === "underline"
                  ? selected
                    ? "-mb-px border-b-2 border-[var(--accent)] text-fg"
                    : "border-b-2 border-transparent text-fg-3 hover:text-fg"
                  : cn("min-h-9 rounded-[10px] px-3.5 max-sm:min-h-11", selected ? "bg-accent font-semibold text-on-accent shadow-[var(--shadow-sm)]" : "text-fg-2 hover:bg-glass-2 hover:text-fg"),
              )}
            >
              {Icon ? <Icon aria-hidden="true" className="h-4 w-4 shrink-0" /> : null}
              <span>{tab.label}</span>
              {typeof tab.count === "number" ? (
                <span
                  className={cn(
                    "tabular rounded-full px-1.5 py-0.5 text-xs leading-none",
                    selected
                      ? variant === "pill"
                        ? "bg-black/15 text-on-accent"
                        : "bg-accent-soft text-accent-text"
                      : "bg-glass-1 text-fg-3",
                  )}
                >
                  {tab.count}
                </span>
              ) : null}
            </button>
          );
        })}
      </div>
    </div>
  );
}

export interface GlassTabPanelProps {
  idPrefix: string;
  tabKey: string;
  active: boolean;
  children: ReactNode;
  className?: string;
}

/** Tab panel wired to GlassTabs ids. Inactive panels are not mounted (children stay lazy). */
export function GlassTabPanel({ idPrefix, tabKey, active, children, className }: GlassTabPanelProps) {
  if (!active) return null;
  return (
    <div
      id={`${idPrefix}-panel-${tabKey}`}
      role="tabpanel"
      aria-labelledby={`${idPrefix}-tab-${tabKey}`}
      tabIndex={0}
      className={cn("mt-5 rounded-control focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[var(--focus-ring)]", className)}
    >
      {children}
    </div>
  );
}
