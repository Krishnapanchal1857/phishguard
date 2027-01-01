"use client";

import { useState, type ReactNode } from "react";
import { ListFilter, X } from "lucide-react";
import { cn } from "@/lib/cn";
import { GlassBadge } from "./glass-badge";
import { GlassButton } from "./glass-button";
import { GlassDrawer } from "./glass-drawer";

export interface ActiveFilterChip {
  key: string;
  /** e.g. "Risk level" */
  label: string;
  /** e.g. "High risk" */
  valueLabel: string;
  onRemove: () => void;
}

export interface FilterBarProps {
  /** Desktop filter controls (inputs/selects). */
  children?: ReactNode;
  activeFilters: ActiveFilterChip[];
  onClearAll?: () => void;
  /** Sheet title on mobile. */
  title?: string;
  className?: string;
  /** Extra controls aligned right on desktop (e.g. result count). */
  meta?: ReactNode;
}

/**
 * Filter controls: inline on desktop, inside a bottom-sheet GlassDrawer on mobile, with active
 * filter chips (each with a named remove button) and "Clear filters" beneath in both layouts.
 */
export function FilterBar({ children, activeFilters, onClearAll, title = "Filters", className, meta }: FilterBarProps) {
  const [sheetOpen, setSheetOpen] = useState(false);
  return (
    <div className={className}>
      {children ? (
        <div className="hidden flex-wrap items-end gap-x-3 gap-y-2 md:flex">
          {children}
          {meta ? <div className="ml-auto flex items-center gap-2 pb-1">{meta}</div> : null}
        </div>
      ) : null}

      <div className={cn("flex items-center gap-2", children ? "mt-1 md:hidden" : undefined)}>
        {children ? (
          <GlassButton
            variant="secondary"
            size="sm"
            leftIcon={<ListFilter aria-hidden="true" className="h-4 w-4" />}
            onClick={() => setSheetOpen(true)}
          >
            {title}
            {activeFilters.length > 0 ? ` (${activeFilters.length})` : ""}
          </GlassButton>
        ) : null}
        {meta ? <div className="ml-auto flex items-center gap-2">{meta}</div> : null}
      </div>

      {activeFilters.length > 0 ? (
        <div className="mt-2.5 flex flex-wrap items-center gap-1.5" aria-label="Active filters">
          {activeFilters.map((filter) => (
            <GlassBadge
              key={filter.key}
              tone="accent"
              size="sm"
              removable
              onRemove={filter.onRemove}
              removeLabel={`Remove filter: ${filter.label} ${filter.valueLabel}`}
            >
              {filter.label}: {filter.valueLabel}
            </GlassBadge>
          ))}
          {onClearAll ? (
            <button
              type="button"
              onClick={onClearAll}
              className="inline-flex min-h-7 items-center gap-1 rounded-full px-2 text-xs font-semibold text-accent-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
            >
              <X aria-hidden="true" className="h-3.5 w-3.5" />
              Clear filters
            </button>
          ) : null}
        </div>
      ) : null}

      {children ? (
        <GlassDrawer
          open={sheetOpen}
          onClose={() => setSheetOpen(false)}
          title={title}
          width={420}
          footer={
            <>
              {onClearAll && activeFilters.length > 0 ? (
                <GlassButton
                  variant="ghost"
                  onClick={() => {
                    onClearAll();
                  }}
                >
                  Clear filters
                </GlassButton>
              ) : null}
              <GlassButton variant="primary" onClick={() => setSheetOpen(false)}>
                Show results
              </GlassButton>
            </>
          }
        >
          <div className="flex flex-col gap-4">{children}</div>
        </GlassDrawer>
      ) : null}
    </div>
  );
}
