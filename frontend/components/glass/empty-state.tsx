import type { ReactNode } from "react";
import { Inbox, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/cn";
import { TONE_CLASS, type Tone } from "@/lib/tone";

export interface EmptyStateProps {
  icon?: LucideIcon;
  title: string;
  description?: ReactNode;
  action?: ReactNode;
  secondaryAction?: ReactNode;
  tone?: Tone;
  compact?: boolean;
  headingLevel?: 2 | 3 | 4;
  className?: string;
}

/**
 * Honest empty / filtered-empty / not-configured state with a clear next action. It is not
 * a live region on initial load; dynamic emptiness should be announced by the calling region.
 */
export function EmptyState({
  icon: Icon = Inbox,
  title,
  description,
  action,
  secondaryAction,
  tone = "neutral",
  compact = false,
  headingLevel = 3,
  className,
}: EmptyStateProps) {
  const Heading = `h${headingLevel}` as "h2" | "h3" | "h4";
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center rounded-card border border-dashed border-line-strong/70 bg-glass-1 text-center",
        compact ? "gap-2 px-4 py-6" : "gap-3 px-6 py-10 sm:py-12",
        className,
      )}
    >
      <span className={cn("inline-flex items-center justify-center rounded-full border", TONE_CLASS[tone], compact ? "h-9 w-9" : "h-12 w-12")}>
        <Icon aria-hidden="true" className={compact ? "h-4 w-4" : "h-5 w-5"} />
      </span>
      <Heading className={cn(compact ? "type-title" : "type-h3", "text-fg")}>{title}</Heading>
      {description ? <div className={cn("prose-readable text-fg-2", compact ? "text-[13px] leading-5" : "text-sm leading-6")}>{description}</div> : null}
      {action || secondaryAction ? (
        <div className="mt-2 flex flex-col items-center justify-center gap-2 sm:flex-row">
          {action}
          {secondaryAction}
        </div>
      ) : null}
    </div>
  );
}
