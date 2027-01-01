"use client";

import type { ReactNode } from "react";
import { X, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/cn";
import { TONE_CLASS, type Tone } from "@/lib/tone";

export interface GlassBadgeProps {
  tone?: Tone;
  size?: "sm" | "md";
  icon?: LucideIcon;
  children: ReactNode;
  removable?: boolean;
  onRemove?: () => void;
  removeLabel?: string;
  className?: string;
  title?: string;
}

/**
 * Compact status/label. Text is always present (never dot-only, never color-only); icons are
 * decorative because the label carries the meaning.
 */
export function GlassBadge({
  tone = "neutral",
  size = "md",
  icon: Icon,
  children,
  removable = false,
  onRemove,
  removeLabel,
  className,
  title,
}: GlassBadgeProps) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex max-w-full items-center gap-1.5 rounded-full border font-medium leading-none whitespace-nowrap",
        TONE_CLASS[tone],
        size === "sm" ? "min-h-5 px-2 py-0.5 text-xs" : "min-h-6 px-2.5 py-1 text-[13px]",
        className,
      )}
    >
      {Icon ? <Icon aria-hidden="true" className={cn("shrink-0", size === "sm" ? "h-3 w-3" : "h-3.5 w-3.5")} /> : null}
      <span className="truncate">{children}</span>
      {removable ? (
        <button
          type="button"
          onClick={onRemove}
          aria-label={removeLabel ?? (typeof children === "string" ? `Remove ${children}` : "Remove")}
          className="-mr-1 inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full hover:bg-black/20 focus-visible:outline-2 focus-visible:outline-offset-1"
        >
          <X aria-hidden="true" className="h-3 w-3" />
        </button>
      ) : null}
    </span>
  );
}
