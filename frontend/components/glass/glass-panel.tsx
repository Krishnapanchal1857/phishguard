"use client";

import { forwardRef, useId, type HTMLAttributes, type ReactNode } from "react";
import { cn } from "@/lib/cn";

export interface GlassPanelProps extends Omit<HTMLAttributes<HTMLElement>, 'title'> {
  title?: ReactNode;
  subtitle?: ReactNode;
  /** Right-aligned controls in the panel header. */
  toolbar?: ReactNode;
  footer?: ReactNode;
  /** `flush` removes body padding (tables/lists edge-to-edge); `inspector` is a narrower aside. */
  variant?: "default" | "flush" | "inspector";
  headingLevel?: 2 | 3;
  /** Constrain the body and make it keyboard-scrollable (tabIndex=0 + region name). */
  scrollable?: boolean;
  maxBodyHeight?: number | string;
  bodyClassName?: string;
  /** Used when no visible title is supplied. */
  ariaLabel?: string;
}

/**
 * Large tier-1 section/aside surface with optional header toolbar, footer and keyboard-
 * accessible scroll body. Scrollable regions are focusable and labelled so keyboard users
 * can read long content (WCAG 2.1.1).
 */
export const GlassPanel = forwardRef<HTMLElement, GlassPanelProps>(function GlassPanel(
  {
    title,
    subtitle,
    toolbar,
    footer,
    variant = "default",
    headingLevel = 2,
    scrollable = false,
    maxBodyHeight,
    bodyClassName,
    ariaLabel,
    className,
    children,
    ...rest
  },
  ref,
) {
  const autoId = useId();
  const titleId = title ? `${autoId}-title` : undefined;
  const Heading = `h${headingLevel}` as "h2" | "h3";
  const hasHeader = Boolean(title || subtitle || toolbar);
  const flush = variant === "flush";

  return (
    <section
      ref={ref}
      aria-labelledby={titleId}
      aria-label={titleId ? undefined : ariaLabel ?? "Panel"}
      className={cn("glass-1 relative rounded-card", variant === "inspector" && "sm:rounded-card", className)}
      {...rest}
    >
      {hasHeader ? (
        <div className={cn("flex flex-wrap items-start justify-between gap-3", flush ? "px-4 pt-4 sm:px-5 sm:pt-5" : "px-5 pt-5 sm:px-6", subtitle ? "pb-1" : undefined)}>
          <div className="min-w-0">
            {title ? (
              <Heading id={titleId} className={headingLevel === 2 ? "type-h3" : "type-title"}>
                {title}
              </Heading>
            ) : null}
            {subtitle ? <p className="mt-1 text-[13px] leading-5 text-fg-2">{subtitle}</p> : null}
          </div>
          {toolbar ? <div className="flex flex-wrap items-center justify-end gap-2">{toolbar}</div> : null}
        </div>
      ) : null}
      <div
        className={cn(
          "min-w-0",
          flush ? (hasHeader ? "mt-3 pb-1" : "py-0") : hasHeader ? "px-5 pt-3 pb-5 sm:px-6" : "p-5 sm:p-6",
          scrollable && "overflow-auto overscroll-contain focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)]",
          bodyClassName,
        )}
        style={scrollable && maxBodyHeight !== undefined ? { maxHeight: typeof maxBodyHeight === "number" ? `${maxBodyHeight}px` : maxBodyHeight } : undefined}
        {...(scrollable
          ? {
              tabIndex: 0,
              role: "region",
              "aria-label": `${typeof title === "string" ? title : ariaLabel ?? "Panel"} scrollable content`,
            }
          : {})}
      >
        {children}
      </div>
      {footer ? (
        <div className={cn("border-t border-line", flush ? "px-4 py-3.5 sm:px-5" : "px-5 py-3.5 sm:px-6")}>{footer}</div>
      ) : null}
    </section>
  );
});
