import { cn } from "@/lib/cn";

export type SkeletonVariant = "card" | "chart" | "table" | "timeline" | "inline" | "list" | "page" | "kpi";

export interface LoadingSkeletonProps {
  variant?: SkeletonVariant;
  rows?: number;
  /** Visually hidden status text announced to assistive tech. */
  label?: string;
  className?: string;
}

/** Decorative skeleton block (hidden from assistive tech; pair with a role=status message). */
export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn("skeleton-block h-4 w-full", className)} />;
}

function SkeletonLines({ widths = ["w-full", "w-11/12", "w-3/4"] }: { widths?: string[] }) {
  return (
    <div className="space-y-2.5">
      {widths.map((width, index) => (
        <Skeleton key={index} className={cn("h-3.5", width)} />
      ))}
    </div>
  );
}

/**
 * Layout-matched loading placeholder. The wrapper exposes role=status + aria-busy; the
 * skeleton shapes themselves are aria-hidden. No fake numbers or realistic content.
 */
export function LoadingSkeleton({ variant = "card", rows = 4, label = "Loading…", className }: LoadingSkeletonProps) {
  return (
    <div role="status" aria-busy="true" aria-live="polite" className={cn("w-full", className)}>
      <span className="sr-only">{label}</span>
      <div aria-hidden="true">
        {variant === "inline" && <Skeleton className="h-4 w-full max-w-sm" />}

        {variant === "card" && (
          <div className="glass-1 rounded-card p-5 sm:p-6">
            <Skeleton className="h-5 w-40" />
            <div className="mt-2.5">
              <Skeleton className="h-3.5 w-64 max-w-full" />
            </div>
            <div className="mt-5">
              <SkeletonLines />
            </div>
          </div>
        )}

        {variant === "kpi" && (
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {Array.from({ length: rows }).map((_, index) => (
              <div key={index} className="glass-1 rounded-card p-4">
                <Skeleton className="h-3 w-24" />
                <Skeleton className="mt-3 h-8 w-16" />
                <Skeleton className="mt-3 h-3 w-28" />
              </div>
            ))}
          </div>
        )}

        {variant === "chart" && (
          <div className="glass-1 rounded-card p-5 sm:p-6">
            <Skeleton className="h-5 w-44" />
            <Skeleton className="mt-2 h-3.5 w-72 max-w-full" />
            <div className="mt-5 flex h-56 items-end gap-2.5 rounded-control border border-line p-3" aria-hidden="true">
              {[38, 62, 48, 76, 55, 84, 66, 44, 72, 58, 80, 50].map((height, index) => (
                <div key={index} className="skeleton-block flex-1 rounded-sm" style={{ height: `${height}%` }} />
              ))}
            </div>
            <div className="mt-3 flex gap-4">
              <Skeleton className="h-3 w-20" />
              <Skeleton className="h-3 w-20" />
              <Skeleton className="h-3 w-20" />
            </div>
          </div>
        )}

        {variant === "table" && (
          <div className="glass-1 overflow-hidden rounded-card">
            <div className="flex items-center gap-4 border-b border-line px-4 py-3.5">
              <Skeleton className="h-3.5 w-28" />
              <Skeleton className="h-3.5 w-24" />
              <Skeleton className="h-3.5 w-32" />
              <Skeleton className="h-3.5 w-20" />
            </div>
            {Array.from({ length: rows }).map((_, index) => (
              <div key={index} className="flex items-center gap-4 border-b border-line/60 px-4 py-4 last:border-b-0">
                <div className="flex-1 space-y-2">
                  <Skeleton className="h-3.5 w-2/3" />
                  <Skeleton className="h-3 w-1/3" />
                </div>
                <Skeleton className="h-5 w-20 rounded-full" />
                <Skeleton className="h-5 w-16 rounded-full" />
                <Skeleton className="h-7 w-16" />
              </div>
            ))}
          </div>
        )}

        {variant === "list" && (
          <div className="space-y-2.5">
            {Array.from({ length: rows }).map((_, index) => (
              <div key={index} className="glass-1 flex items-center gap-3 rounded-control p-4">
                <Skeleton className="h-9 w-9 shrink-0 rounded-full" />
                <div className="flex-1 space-y-2">
                  <Skeleton className="h-3.5 w-1/2" />
                  <Skeleton className="h-3 w-1/3" />
                </div>
                <Skeleton className="h-5 w-20 shrink-0 rounded-full" />
              </div>
            ))}
          </div>
        )}

        {variant === "timeline" && (
          <div className="space-y-5">
            {Array.from({ length: rows }).map((_, index) => (
              <div key={index} className="flex gap-3">
                <Skeleton className="mt-1 h-7 w-7 shrink-0 rounded-full" />
                <div className="flex-1 space-y-2 pt-0.5">
                  <Skeleton className="h-3.5 w-1/3" />
                  <Skeleton className="h-3 w-3/4" />
                </div>
                <Skeleton className="h-3 w-16 shrink-0" />
              </div>
            ))}
          </div>
        )}

        {variant === "page" && (
          <div className="space-y-6">
            <div className="space-y-2.5">
              <Skeleton className="h-7 w-64 max-w-full" />
              <Skeleton className="h-4 w-96 max-w-full" />
            </div>
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              {Array.from({ length: 4 }).map((_, index) => (
                <div key={index} className="glass-1 rounded-card p-4">
                  <Skeleton className="h-3 w-24" />
                  <Skeleton className="mt-3 h-8 w-16" />
                </div>
              ))}
            </div>
            <div className="glass-1 rounded-card p-5">
              <Skeleton className="h-5 w-44" />
              <div className="mt-4 h-48 skeleton-block" />
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
