"use client";

import { CircleAlert, CircleCheck, CircleHelp, Gauge, GitBranch, Info, Sparkles, TriangleAlert } from "lucide-react";
import { cn } from "@/lib/cn";
import { mlStatusLabel, type RiskView } from "@/lib/api/adapters";
import { formatPercent } from "@/lib/format";
import { RISK_META } from "@/lib/risk";
import { GlassBadge } from "./glass-badge";
import { InfoTip } from "./glass-tooltip";
import { RISK_ICON_BY_LEVEL, RiskIndicator } from "./risk-indicator";

export interface ThreatScoreCardProps {
  risk: RiskView;
  title?: string;
  /** Compact variant used in side panels / lists. */
  compact?: boolean;
  /** The investigation is still running and has no assessment yet. */
  pending?: boolean;
  /** Called when a factor's evidence reference is activated. */
  onShowEvidence?: (evidenceId: string) => void;
  headingLevel?: 2 | 3;
  className?: string;
}

/**
 * Final risk assessment: large deterministic score, level label + meaning, confidence,
 * coverage, provisional flag, separate ML probability (or honest unavailability), missing
 * evidence, and contributing factors linked to evidence. Never animates the score.
 */
export function ThreatScoreCard({ risk, title = "Risk assessment", compact = false, pending = false, onShowEvidence, headingLevel = 3, className }: ThreatScoreCardProps) {
  const Heading = `h${headingLevel}` as "h2" | "h3";

  if (!risk.present) {
    return (
      <section aria-label={title} className={cn("rounded-card border border-line bg-glass-1 p-5", className)}>
        <Heading className="type-title text-fg">{title}</Heading>
        <div className="mt-3 flex items-start gap-3">
          <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-line bg-glass-1 text-fg-3">
            <Gauge aria-hidden="true" className="h-5 w-5" />
          </span>
          <div className="min-w-0">
            <p className="text-sm font-medium text-fg">{pending ? "Assessment not ready yet" : "No assessment available yet"}</p>
            <p className="mt-1 text-sm leading-6 text-fg-2">
              {pending
                ? "The investigation is still running. The risk score appears here after the evidence has been evaluated — nothing is estimated in the meantime."
                : "This investigation finished without a usable risk assessment. Open the timeline or evidence to see what happened."}
            </p>
          </div>
        </div>
      </section>
    );
  }

  const level = risk.level;
  const meta = level ? RISK_META[level] : null;
  const Icon = level ? RISK_ICON_BY_LEVEL[level] : CircleHelp;
  const scoreText = risk.score !== null ? String(Math.max(0, Math.min(100, Math.round(risk.score)))) : "—";
  const toneText =
    meta?.tone === "success"
      ? "text-[var(--success-text)]"
      : meta?.tone === "info"
        ? "text-[var(--info-text)]"
        : meta?.tone === "warning"
          ? "text-[var(--warning-text)]"
          : meta?.tone === "high"
            ? "text-[var(--high-text)]"
            : meta?.tone === "critical"
              ? "text-[var(--critical-text)]"
              : "text-[var(--violet-text)]";
  const meterPct = risk.score !== null ? Math.max(0, Math.min(100, risk.score)) : 0;
  const meterColor = meta?.colorVar ?? "var(--text-3)";

  return (
    <section
      aria-label={title}
      className={cn(
        "glass-1 relative overflow-hidden rounded-card",
        compact ? "p-4" : "p-5 sm:p-6",
        risk.provisional && "border-[color:color-mix(in_srgb,var(--violet)_38%,transparent)]",
        className,
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <Heading className="type-title text-fg">{title}</Heading>
        {risk.provisional ? (
          <GlassBadge tone="violet" size="sm" icon={TriangleAlert}>
            Provisional result
          </GlassBadge>
        ) : null}
      </div>

      {/* Verdict first: level + score + meaning */}
      <div className={cn("mt-3 flex flex-wrap items-center gap-x-4 gap-y-2", compact && "mt-2.5")}>
        <div className="flex items-baseline gap-1">
          <span className={cn("type-score-xl tabular", toneText)} aria-hidden="true">
            {scoreText}
          </span>
          <span className="text-sm font-medium text-fg-3" aria-hidden="true">
            /100
          </span>
        </div>
        <div className="min-w-0">
          <p className={cn("flex items-center gap-1.5 font-semibold text-fg", compact ? "text-sm" : "text-base")}>
            <Icon aria-hidden="true" className={cn("h-5 w-5 shrink-0", toneText)} />
            <span>
              {meta?.label ?? "Risk level unavailable"}
              <span className="sr-only">, risk score {scoreText} of 100{risk.provisional ? ", provisional" : ""}</span>
            </span>
          </p>
          <p className="mt-0.5 text-xs text-fg-3">
            Deterministic risk score (0–100), not a probability.{" "}
            <InfoTip term="risk_score" label="What does the risk score mean?" />
          </p>
        </div>
      </div>

      {risk.score !== null ? (
        <div
          className="mt-3 h-2 w-full overflow-hidden rounded-full bg-glass-inset"
          role="meter"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={meterPct}
          aria-valuetext={`Risk score ${scoreText} of 100, ${meta?.label ?? "unrated"}`}
        >
          <div className="h-full rounded-full" style={{ width: `${meterPct}%`, backgroundColor: meterColor }} />
        </div>
      ) : (
        <div className="mt-3 rounded-control border border-dashed border-line px-3 py-2 text-[13px] text-fg-2">
          The backend returned a level without a numeric score.
        </div>
      )}

      {risk.meaning ? (
        <p className="mt-3 rounded-control border border-line bg-glass-1 px-3.5 py-3 text-sm leading-6 text-fg">
          <span className="font-semibold">What this means: </span>
          {risk.meaning}
        </p>
      ) : risk.level === null ? (
        <p className="mt-3 rounded-control border border-line bg-glass-1 px-3.5 py-3 text-sm leading-6 text-fg-2">
          The assessment didn&apos;t include a recognized risk level. Treat it as inconclusive until reviewed.
        </p>
      ) : null}

      {risk.summary ? (
        <p className="mt-3 text-sm leading-6 text-fg-2">
          <span className="font-semibold text-fg">Summary: </span>
          {risk.summary}
        </p>
      ) : null}

      {/* Confidence, coverage, reliability, ML */}
      <dl className={cn("mt-4 grid gap-2.5", compact ? "grid-cols-1" : "sm:grid-cols-2")}>
        <div className="rounded-control border border-line bg-glass-1 px-3.5 py-3">
          <dt className="flex items-center gap-1 text-xs font-semibold tracking-wide text-fg-3">
            Confidence
            <InfoTip term="confidence" label="What does confidence mean here?" />
          </dt>
          <dd className="mt-1 text-sm font-semibold text-fg">{risk.confidenceLabel ?? "Not provided"}</dd>
          {risk.evidenceReliability ? (
            <dd className="mt-0.5 text-xs text-fg-3">Evidence reliability: {risk.evidenceReliability}</dd>
          ) : null}
        </div>
        <div className="rounded-control border border-line bg-glass-1 px-3.5 py-3">
          <dt className="flex items-center gap-1 text-xs font-semibold tracking-wide text-fg-3">
            Evidence coverage
            <InfoTip term="coverage" label="What is evidence coverage?" />
          </dt>
          <dd className="mt-1 text-sm font-semibold text-fg">
            {risk.coveragePct !== null ? formatPercent(risk.coveragePct, risk.coveragePct < 100 ? 1 : 0) : "Not provided"}
          </dd>
          <dd className="mt-0.5 text-xs text-fg-3">Share of planned checks that completed</dd>
        </div>
        <div className="rounded-control border border-line bg-glass-1 px-3.5 py-3 sm:col-span-2">
          <dt className="flex items-center gap-1 text-xs font-semibold tracking-wide text-fg-3">
            <Sparkles aria-hidden="true" className="h-3.5 w-3.5" />
            Machine-learning signal
            <InfoTip term="ml_probability" label="About the ML probability" />
          </dt>
          <dd className="mt-1 text-sm text-fg">
            {risk.mlStatus === "available" && risk.mlProbabilityPct !== null ? (
              <>
                <span className="font-semibold">{mlStatusLabel(risk.mlStatus)}:</span>{" "}
                <span className="tabular font-semibold">{formatPercent(risk.mlProbabilityPct, 1)}</span>{" "}
                <span className="text-fg-2">estimated likelihood of phishing. Kept separate from the rule-based score and never decides actions.</span>
              </>
            ) : (
              <span className="text-fg-2">
                <span className="font-semibold text-fg">{mlStatusLabel(risk.mlStatus)}</span>
                {risk.mlStatus === "ood"
                  ? " — this artifact is unlike the cases the model was trained on, so no probability is shown."
                  : " — no machine-learning estimate is included for this investigation."}
              </span>
            )}
          </dd>
        </div>
      </dl>

      {/* What we couldn't check — never hidden */}
      <div className="mt-4">
        <h4 className="flex items-center gap-1.5 text-sm font-semibold text-fg">
          {risk.missingEvidence.length > 0 ? (
            <TriangleAlert aria-hidden="true" className="h-4 w-4 text-[var(--warning-text)]" />
          ) : (
            <CircleCheck aria-hidden="true" className="h-4 w-4 text-[var(--success-text)]" />
          )}
          What we couldn&apos;t check
        </h4>
        {risk.missingEvidence.length > 0 ? (
          <ul className="mt-2 flex flex-col gap-1.5 rounded-control border border-[color:color-mix(in_srgb,var(--warning)_30%,transparent)] bg-[var(--warning-soft)] px-3.5 py-3 text-[13px] leading-5 text-fg">
            {risk.missingEvidence.map((item, index) => (
              <li key={`${item.code ?? "gap"}-${index}`} className="flex items-start gap-2">
                <CircleAlert aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-[var(--warning-text)]" />
                <span>{item.message}</span>
              </li>
            ))}
          </ul>
        ) : (
          <p className="mt-1.5 text-[13px] leading-5 text-fg-2">
            No skipped or unavailable checks were reported for this assessment.
          </p>
        )}
      </div>

      {risk.conflicts.length > 0 ? (
        <div className="mt-4">
          <h4 className="flex items-center gap-1.5 text-sm font-semibold text-fg">
            <GitBranch aria-hidden="true" className="h-4 w-4 text-[var(--violet-text)]" />
            Conflicting signals
          </h4>
          <ul className="mt-2 flex list-disc flex-col gap-1 pl-5 text-[13px] leading-5 text-fg-2">
            {risk.conflicts.map((conflict, index) => (
              <li key={index}>{conflict}</li>
            ))}
          </ul>
        </div>
      ) : null}

      {/* Top factors */}
      {risk.factors.length > 0 ? (
        <div className="mt-4">
          <h4 className="text-sm font-semibold text-fg">What contributed to this score</h4>
          <ul className="mt-2.5 flex flex-col gap-3">
            {risk.factors.slice(0, compact ? 4 : 8).map((factor, index) => (
              <li key={`${factor.label}-${index}`}>
                <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                  <span className="text-sm font-medium text-fg">{factor.label}</span>
                  {factor.weightPct !== undefined ? (
                    <span className="tabular text-xs font-semibold text-fg-2">
                      {Math.round(factor.weightPct)}% {factor.direction === "mitigating" ? "mitigating" : factor.direction === "neutral" ? "neutral" : "of weight"}
                    </span>
                  ) : null}
                </div>
                {factor.weightPct !== undefined ? (
                  <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-glass-inset" aria-hidden="true">
                    <div
                      className="h-full rounded-full"
                      style={{
                        width: `${Math.max(2, factor.weightPct)}%`,
                        backgroundColor: factor.direction === "mitigating" ? "var(--success)" : "var(--accent)",
                      }}
                    />
                  </div>
                ) : null}
                {factor.detail ? <p className="mt-1 text-[13px] leading-5 text-fg-2">{factor.detail}</p> : null}
                {factor.evidenceIds.length > 0 && onShowEvidence ? (
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {factor.evidenceIds.slice(0, 4).map((id) => (
                      <button
                        key={id}
                        type="button"
                        onClick={() => onShowEvidence(id)}
                        className="rounded-full border border-line px-2 py-0.5 text-xs font-medium text-accent-text underline-offset-2 hover:bg-glass-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
                      >
                        View evidence
                      </button>
                    ))}
                  </div>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <p className="mt-4 flex items-start gap-1.5 text-[13px] leading-5 text-fg-3">
          <Info aria-hidden="true" className="mt-0.5 h-3.5 w-3.5 shrink-0" />
          The assessment didn&apos;t include a factor breakdown.
        </p>
      )}

      {risk.decision ? (
        <p className="mt-4 border-t border-line pt-3 text-[13px] leading-5 text-fg-2">
          <span className="font-semibold text-fg">Decision: </span>
          {risk.decision}
        </p>
      ) : null}
    </section>
  );
}

/** Small labelled risk summary used in list cards. */
export function RiskSummaryInline({ level, score, provisional }: { level: RiskView["level"]; score: number | null; provisional?: boolean }) {
  return <RiskIndicator level={level} score={score} provisional={provisional} size="sm" />;
}
