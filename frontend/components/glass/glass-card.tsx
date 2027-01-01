"use client";

import { forwardRef, useId, type HTMLAttributes, type ReactNode } from "react";
import { cn } from "@/lib/cn";

export type GlassCardTint = "info" | "success" | "warning" | "critical" | "violet";

const TINT_CLASS: Record<GlassCardTint, string> = {
  info: "glass-card-tint-info",
  success: "glass-card-tint-success",
  warning: "glass-card-tint-warning",
  critical: "glass-card-tint-critical",
  violet: "glass-card-tint-violet",
};

export interface GlassCardProps extends Omit<HTMLAttributes<HTMLDivElement>, 'title'> {
  /** `interactive` adds hover treatment only — the card itself is not made focusable. */
  variant?: "default" | "interactive" | "selected";
  tint?: GlassCardTint;
  title?: ReactNode;
  subtitle?: ReactNode;
  action?: ReactNode;
  footer?: ReactNode;
  headingLevel?: 2 | 3 | 4;
  padded?: boolean;
}

/**
 * Tier-1 glass container for one coherent unit. `selected` uses a visible ring plus
 * aria-current/aria-pressed at the call site; `tint` stays below 8% color.
 */
export const GlassCard = forwardRef<HTMLDivElement, GlassCardProps>(function GlassCard(
  {
    variant = "default",
    tint,
    title,
    subtitle,
    action,
    footer,
    headingLevel = 3,
    padded = true,
    className,
    children,
    ...rest
  },
  ref,
) {
  const autoId = useId();
  const titleId = title ? `${autoId}-title` : undefined;
  const Heading = `h${headingLevel}` as "h2" | "h3" | "h4";
  const hasHeader = Boolean(title || subtitle || action);

  return (
    <div
      ref={ref}
      className={cn(
        "glass-1 relative rounded-card",
        variant === "interactive" && "glass-card-interactive",
        variant === "selected" && "border-[var(--accent)] ring-1 ring-[var(--accent)]",
        tint && TINT_CLASS[tint],
        className,
      )}
      aria-labelledby={titleId}
      {...rest}
    >
      {hasHeader ? (
        <div className={cn("flex items-start justify-between gap-3", padded ? "px-5 pt-5 sm:px-6 sm:pt-5" : "px-5 pt-5")}>
          <div className="min-w-0">
            {title ? (
              <Heading id={titleId} className={cn(headingLevel === 3 ? "type-title" : headingLevel === 2 ? "type-h3" : "type-label text-fg")}>
                {title}
              </Heading>
            ) : null}
            {subtitle ? <p className="mt-1 text-[13px] leading-5 text-fg-2">{subtitle}</p> : null}
          </div>
          {action ? <div className="flex shrink-0 flex-wrap items-center justify-end gap-2">{action}</div> : null}
        </div>
      ) : null}
      <div className={cn(padded ? "px-5 py-4 sm:px-6" : "", hasHeader && padded ? "pt-3 sm:pt-4" : "")}>{children}</div>
      {footer ? (
        <div className={cn("border-t border-line", padded ? "px-5 py-3.5 sm:px-6" : "px-5 py-3.5")}>{footer}</div>
      ) : null}
    </div>
  );
});
