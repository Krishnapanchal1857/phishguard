"use client";

import { useId, useState } from "react";
import { ChevronDown, ChevronUp, Clock, Database, Download, FileText, Link2, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/cn";
import { formatDateTime, statusLabel, timeAgo } from "@/lib/format";
import { humanizeKey, prettyJson } from "@/lib/api/normalize";
import type { EvidenceRecord } from "@/lib/api/types";
import type { DownloadResult } from "@/lib/api/client";
import { GlassBadge, type GlassBadgeProps } from "./glass-badge";
import { CopyButton } from "./copy-button";
import { GlassButton } from "./glass-button";
import { InfoTip } from "./glass-tooltip";

export interface EvidenceCardProps {
  evidence: EvidenceRecord;
  compact?: boolean;
  highlighted?: boolean;
  /** Fetches the full record when expanded (list payloads may omit payload). */
  onLoadFull?: (evidenceId: string) => Promise<EvidenceRecord>;
  /** Downloads the raw artifact when the backend reports it is available. */
  onDownloadRaw?: (evidenceId: string) => Promise<DownloadResult>;
  className?: string;
}

const TYPE_ICON: Record<string, GlassBadgeProps["icon"]> = {
  header: FileText,
  headers: FileText,
  body: FileText,
  url: Link2,
  domain: Link2,
  redirect: Link2,
  dns: Database,
  spf: ShieldCheck,
  dkim: ShieldCheck,
  dmarc: ShieldCheck,
  attachment: FileText,
  file: FileText,
  qr: Database,
  ml: ShieldCheck,
};

function reliabilityBand(value: unknown): { label: string; pct: number | null } {
  if (typeof value === "number" && Number.isFinite(value)) {
    const pct = value <= 1 ? Math.round(value * 100) : Math.round(Math.min(100, value));
    return { label: pct >= 75 ? "High" : pct >= 50 ? "Medium" : "Low", pct };
  }
  if (typeof value === "string" && value.trim()) {
    const numeric = Number(value);
    if (Number.isFinite(numeric)) {
      const pct = numeric <= 1 ? Math.round(numeric * 100) : Math.round(Math.min(100, numeric));
      return { label: pct >= 75 ? "High" : pct >= 50 ? "Medium" : "Low", pct };
    }
    return { label: statusLabel(value), pct: null };
  }
  return { label: "Not reported", pct: null };
}

/**
 * Evidence summary with provenance, reliability, expandable structured payload (escaped
 * text only — never rendered as HTML) and raw download when the backend permits it.
 */
export function EvidenceCard({ evidence, compact = false, highlighted = false, onLoadFull, onDownloadRaw, className }: EvidenceCardProps) {
  const [expanded, setExpanded] = useState(false);
  const [full, setFull] = useState<EvidenceRecord | null>(null);
  const [loadingFull, setLoadingFull] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [downloadNote, setDownloadNote] = useState<string | null>(null);
  const panelId = useId();

  const typeKey = (evidence.evidence_type ?? evidence.category ?? "evidence").toLowerCase();
  const Icon = TYPE_ICON[typeKey] ?? Database;
  const reliability = evidence.reliability_label && !evidence.reliability_label.match(/^\d/) ? { label: evidence.reliability_label, pct: null } : reliabilityBand(evidence.reliability ?? evidence.reliability_label);
  const source =
    evidence.source_name ??
    (typeof evidence.source === "string" ? evidence.source : evidence.source && typeof evidence.source === "object" ? String((evidence.source as Record<string, unknown>).name ?? (evidence.source as Record<string, unknown>).provider_key ?? "") : "");
  const observed = evidence.observed_at ?? evidence.created_at;
  const collected = evidence.collected_at ?? evidence.created_at;
  const payload = full?.payload ?? evidence.payload;
  const cited = evidence.cited_in_decision ?? evidence.cited ?? false;
  const rawAvailable = Boolean(evidence.raw_available);

  const toggle = async () => {
    const next = !expanded;
    setExpanded(next);
    if (next && !full && onLoadFull && payload === undefined && !loadingFull) {
      setLoadingFull(true);
      setLoadError(null);
      try {
        setFull(await onLoadFull(evidence.id));
      } catch (error) {
        setLoadError(error instanceof Error ? error.message : "Could not load the full evidence record.");
      } finally {
        setLoadingFull(false);
      }
    }
  };

  const download = async () => {
    if (!onDownloadRaw) return;
    setDownloading(true);
    setDownloadNote(null);
    try {
      const result = await onDownloadRaw(evidence.id);
      if (result.kind === "pending") setDownloadNote(result.message);
    } catch (error) {
      setDownloadNote(error instanceof Error ? error.message : "The raw file could not be downloaded.");
    } finally {
      setDownloading(false);
    }
  };

  const hasPayload = payload !== undefined && payload !== null && payload !== "";
  const payloadText = typeof payload === "string" ? payload : prettyJson(payload);

  return (
    <article
      id={`evidence-${evidence.id}`}
      aria-label={`Evidence: ${evidence.title ?? humanizeKey(typeKey)}`}
      className={cn(
        "rounded-card border bg-glass-1 transition-colors",
        highlighted ? "border-[var(--accent)] ring-1 ring-[var(--accent)]" : "border-line",
        compact ? "p-3.5" : "p-4 sm:p-5",
        className,
      )}
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-1.5">
            <GlassBadge tone="neutral" size="sm" icon={Icon}>
              {humanizeKey(evidence.evidence_type ?? evidence.category ?? "evidence")}
            </GlassBadge>
            {cited ? (
              <GlassBadge tone="accent" size="sm" icon={ShieldCheck} title="The final decision cites this evidence.">
                Cited in decision
              </GlassBadge>
            ) : null}
            {evidence.raw_available === false || evidence.raw_available === undefined ? null : (
              <GlassBadge tone="info" size="sm">
                Raw file available
              </GlassBadge>
            )}
          </div>
          <h3 className={cn("mt-2 font-semibold text-fg", compact ? "text-sm" : "text-[15px]")}>{evidence.title ?? "Untitled evidence"}</h3>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {rawAvailable && onDownloadRaw ? (
            <GlassButton
              variant="ghost"
              size="sm"
              loading={downloading}
              loadingLabel="Preparing…"
              onClick={() => void download()}
              leftIcon={<Download aria-hidden="true" className="h-3.5 w-3.5" />}
            >
              Raw file
            </GlassButton>
          ) : null}
        </div>
      </div>

      {evidence.summary ? <p className="mt-2 text-sm leading-6 text-fg-2">{evidence.summary}</p> : null}

      <dl className="mt-3 grid grid-cols-1 gap-x-4 gap-y-2 text-[13px] sm:grid-cols-2">
        <div className="flex min-w-0 items-start gap-2">
          <dt className="shrink-0 text-fg-3">Source</dt>
          <dd className="min-w-0 break-words font-medium text-fg-2">{source || "Not reported"}</dd>
        </div>
        <div className="flex min-w-0 items-start gap-2">
          <dt className="shrink-0 text-fg-3">
            <span className="inline-flex items-center gap-1">
              <Clock aria-hidden="true" className="h-3.5 w-3.5" />
              Observed
            </span>
          </dt>
          <dd className="min-w-0 text-fg-2" title={formatDateTime(observed, { seconds: true })}>
            {observed ? (
              <>
                {timeAgo(observed)}
                <span className="block text-xs text-fg-3">{formatDateTime(observed)}</span>
              </>
            ) : (
              "Not reported"
            )}
          </dd>
        </div>
        <div className="flex min-w-0 items-start gap-2">
          <dt className="flex shrink-0 items-center gap-1 text-fg-3">
            Reliability
            <InfoTip content="How trustworthy this evidence source is considered to be. Low-reliability evidence carries less weight in the assessment." label="About evidence reliability" />
          </dt>
          <dd className="min-w-0 flex-1 text-fg-2">
            <span className="font-medium">{reliability.label}</span>
            {reliability.pct !== null ? (
              <span className="ml-2 inline-flex items-center gap-1.5 align-middle">
                <span className="inline-block h-1.5 w-16 overflow-hidden rounded-full bg-glass-inset" aria-hidden="true">
                  <span
                    className="block h-full rounded-full"
                    style={{
                      width: `${reliability.pct}%`,
                      backgroundColor: reliability.pct >= 75 ? "var(--success)" : reliability.pct >= 50 ? "var(--warning)" : "var(--critical)",
                    }}
                  />
                </span>
                <span className="tabular text-xs text-fg-3">{reliability.pct}%</span>
              </span>
            ) : null}
          </dd>
        </div>
        <div className="flex min-w-0 items-start gap-2">
          <dt className="shrink-0 text-fg-3">Collected</dt>
          <dd className="min-w-0 text-fg-2" title={formatDateTime(collected, { seconds: true })}>
            {collected ? formatDateTime(collected) : "Not reported"}
            {evidence.agent_key || evidence.tool_key ? (
              <span className="block text-xs text-fg-3">
                via {[evidence.agent_key, evidence.tool_key].filter(Boolean).join(" · ")}
              </span>
            ) : null}
          </dd>
        </div>
      </dl>

      {downloadNote ? (
        <p role="status" className="mt-3 rounded-control border border-line bg-glass-2 px-3 py-2 text-[13px] text-fg-2">
          {downloadNote}
        </p>
      ) : null}

      <div className="mt-3 border-t border-line pt-2.5">
        <button
          type="button"
          onClick={() => void toggle()}
          aria-expanded={expanded}
          aria-controls={panelId}
          className="inline-flex min-h-9 items-center gap-1.5 rounded-control px-1 text-[13px] font-semibold text-accent-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
        >
          {expanded ? <ChevronUp aria-hidden="true" className="h-4 w-4" /> : <ChevronDown aria-hidden="true" className="h-4 w-4" />}
          {expanded ? "Hide details" : "Show details"}
        </button>
        {expanded ? (
          <div id={panelId} className="mt-2 rounded-control border border-line bg-glass-inset p-3">
            {loadingFull ? (
              <p role="status" className="text-[13px] text-fg-3">
                Loading the full evidence record…
              </p>
            ) : loadError ? (
              <p role="alert" className="text-[13px] text-[var(--critical-text)]">
                {loadError}
              </p>
            ) : hasPayload ? (
              <>
                <div className="mb-2 flex items-center justify-between gap-2">
                  <p className="text-xs font-semibold tracking-wide text-fg-3">Structured payload (text only)</p>
                  <CopyButton value={payloadText} label="Copy payload" iconOnly />
                </div>
                <pre className="mono max-h-72 overflow-auto overscroll-contain whitespace-pre-wrap break-words text-xs leading-5 text-fg-2" tabIndex={0} aria-label="Evidence payload">
                  {payloadText}
                </pre>
              </>
            ) : (
              <p className="text-[13px] text-fg-3">This evidence record has no structured payload to show.</p>
            )}
          </div>
        ) : null}
      </div>
    </article>
  );
}
