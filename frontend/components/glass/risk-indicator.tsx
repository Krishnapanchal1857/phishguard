"use client";

import { CircleHelp, OctagonAlert, Shield, ShieldAlert, ShieldCheck, ShieldX, TriangleAlert, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/cn";
import { RISK_META, type RiskLevelKey } from "@/lib/risk";
import { GlassBadge } from "./glass-badge";
import { InfoTip } from "./glass-tooltip";

const RISK_ICONS: Record<RiskLevelKey, LucideIcon> = {
  low: ShieldCheck,
  guarded: Shield,
  suspicious: TriangleAlert,
  high: OctagonAlert,
  critical: ShieldX,
  inconclusive: CircleHelp,
};

// Re-export for other modules that need a consistent icon per level.
export const RISK_ICON_BY_LEVEL = RISK_ICONS;
export { ShieldAlert as ShieldAlertIcon };

export interface RiskIndicatorProps {
  level: RiskLevelKey | null | undefined;
  score?: number | null;
  provisional?: boolean;
  size?: "sm" | "md" | "lg";
  /** Show the one-line plain-language meaning under the indicator. */
  showMeaning?: boolean;
  /** Extra context for the tooltip (e.g. why provisional). */
  hint?: string;
  className?: string;
}

function announceText(meta: (typeof RISK_META)[RiskLevelKey], score: number | null | undefined, provisional: boolean): string {
  if (meta.key === "inconclusive") {
    return `Inconclusive risk${provisional ? ", provisional" : ""}${score !== undefined && score !== null ? `, score ${Math.round(score)} of 100` : ""}`;
  }
  return `${meta.label}${score !== undefined && score !== null ? `, score ${Math.round(score)} of 100` : ""}${provisional ? ", provisional" : ""}`;
}

/**
 * Risk level with icon + text label + numeric score (never color alone). Screen readers get a
 * single combined sentence; "Why this score" content is available via the InfoTip.
 */
export function RiskIndicator({ level, score, provisional = false, size = "md", showMeaning = false, hint, className }: RiskIndicatorProps) {
  if (!level) {
    return (
      <GlassBadge tone="neutral" size={size === "lg" ? "md" : size} icon={CircleHelp}>
        Not assessed yet
      </GlassBadge>
    );
  }
  const meta = RISK_META[level];
  const Icon = RISK_ICONS[level];
  const toneClass =
    meta.tone === "success"
      ? "tone-success"
      : meta.tone === "info"
        ? "tone-info"
        : meta.tone === "warning"
          ? "tone-warning"
          : meta.tone === "high"
            ? "tone-high"
            : meta.tone === "critical"
              ? "tone-critical"
              : "tone-violet";
  const iconSize = size === "sm" ? "h-3.5 w-3.5" : size === "md" ? "h-4 w-4" : "h-5 w-5";
  const textSize = size === "sm" ? "text-xs min-h-5 px-2 py-0.5" : size === "md" ? "text-[13px] min-h-6 px-2.5 py-1" : "text-sm min-h-8 px-3 py-1.5";
  const scoreText = score !== undefined && score !== null && Number.isFinite(score) ? `${Math.round(score)}` : null;
  const spoken = announceText(meta, score, provisional);

  return (
    <span className={cn("inline-flex max-w-full flex-col gap-1.5", className)}>
      <span className="inline-flex flex-wrap items-center gap-1.5">
        <span
          className={cn(
            "inline-flex items-center gap-1.5 rounded-full border font-semibold leading-none whitespace-nowrap",
            toneClass,
            textSize,
          )}
        >
          <Icon aria-hidden="true" className={cn("shrink-0", iconSize)} />
          <span>
            <span className="sr-only">{spoken}</span>
            <span aria-hidden="true">{meta.label}</span>
          </span>
          {scoreText ? (
            <span aria-hidden="true" className="tabular border-l border-current/25 pl-1.5 text-[0.92em] font-bold">
              {scoreText}
              <span className="font-medium opacity-75">/100</span>
            </span>
          ) : null}
        </span>
        {provisional ? (
          <GlassBadge tone="violet" size="sm" title="Some checks were skipped or unavailable, so this result may change.">
            Provisional
          </GlassBadge>
        ) : null}
        {hint || meta.meaning ? (
          <InfoTip
            label={meta.key === "inconclusive" ? "Why this result is inconclusive" : "Why this score"}
            content={
              <span>
                <span className="block font-semibold text-fg">{meta.label}</span>
                <span className="mt-1 block">{hint ?? meta.meaning}</span>
                <span className="mt-1.5 block text-xs text-fg-3">Score band for this level: {meta.scoreRange}.</span>
              </span>
            }
          />
        ) : null}
      </span>
      {showMeaning ? (
        <span className={cn("prose-readable block text-fg-2", size === "sm" ? "text-xs" : "text-sm leading-6")}>
          {provisional ? meta.provisionalMeaning : meta.meaning}
        </span>
      ) : null}
    </span>
  );
}
