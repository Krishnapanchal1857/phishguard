"use client";

import { ChevronLeft, ChevronRight } from "lucide-react";
import { cn } from "@/lib/cn";
import { GlassButton } from "./glass-button";

export interface PaginationProps {
  hasPrevious: boolean;
  hasNext: boolean;
  onPrevious: () => void;
  onNext: () => void;
  /** e.g. "Page 2" or "Showing 25 per page". */
  label?: string;
  loading?: boolean;
  className?: string;
}

/** Cursor pagination controls (Previous / Next) built on the API's next_cursor envelope. */
export function Pagination({ hasPrevious, hasNext, onPrevious, onNext, label, loading = false, className }: PaginationProps) {
  if (!hasPrevious && !hasNext) {
    return label ? <p className={cn("text-[13px] text-fg-3", className)}>{label}</p> : null;
  }
  return (
    <nav aria-label="Pagination" className={cn("flex flex-wrap items-center justify-between gap-3", className)}>
      <p className="text-[13px] text-fg-3" aria-live="polite">
        {loading ? "Loading…" : label}
      </p>
      <div className="flex items-center gap-2">
        <GlassButton
          variant="secondary"
          size="sm"
          onClick={onPrevious}
          disabled={!hasPrevious || loading}
          leftIcon={<ChevronLeft className="h-4 w-4" />}
        >
          Previous
        </GlassButton>
        <GlassButton
          variant="secondary"
          size="sm"
          onClick={onNext}
          disabled={!hasNext || loading}
          rightIcon={<ChevronRight className="h-4 w-4" />}
        >
          Next
        </GlassButton>
      </div>
    </nav>
  );
}
