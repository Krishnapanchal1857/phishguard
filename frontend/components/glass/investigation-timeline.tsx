"use client";

import { useId, useMemo, useState } from "react";
import {
  Activity,
  Bot,
  ChevronDown,
  ChevronUp,
  CircleAlert,
  CircleCheck,
  Clock,
  Filter,
  Flag,
  Gavel,
  Search,
  Wrench,
} from "lucide-react";
import { cn } from "@/lib/cn";
import { formatDateTime, statusLabel, timeAgo } from "@/lib/format";
import { prettyJson } from "@/lib/api/normalize";
import type { TimelineEventView } from "@/lib/api/adapters";
import { GlassBadge } from "./glass-badge";
import { GlassButton } from "./glass-button";
import { GlassCheckbox } from "./glass-input";

export interface InvestigationTimelineProps {
  events: TimelineEventView[];
  loading?: boolean;
  /** True when connected to the live event stream (new items arrive appended). */
  live?: boolean;
  /** True when replaying events and more history exists (e.g. N events shown). */
  hasEarlier?: boolean;
  onLoadEarlier?: () => void;
  loadingEarlier?: boolean;
  emptyTitle?: string;
  emptyText?: string;
  className?: string;
}

function eventIcon(event: TimelineEventView) {
  if (event.isError) return CircleAlert;
  const type = (event.type ?? "").toLowerCase();
  if (type.includes("decision") || type.includes("assess")) return Gavel;
  if (type.includes("tool")) return Wrench;
  if (type.includes("agent") || type.includes("task")) return Bot;
  if (type.includes("final") || type.includes("complete")) return Flag;
  if (type.includes("evidence")) return Search;
  return Activity;
}

const ICON_TONE: Record<string, string> = {
  error: "border-[color:color-mix(in_srgb,var(--critical)_40%,transparent)] bg-[var(--critical-soft)] text-[var(--critical-text)]",
  success: "border-[color:color-mix(in_srgb,var(--success)_35%,transparent)] bg-[var(--success-soft)] text-[var(--success-text)]",
  info: "border-[color:color-mix(in_srgb,var(--info)_35%,transparent)] bg-[var(--info-soft)] text-[var(--info-text)]",
};

/**
 * Chronological investigation timeline: semantic ordered list, grouped by phase when the
 * backend reports phases, filterable (phase / agent / errors only), expandable details, with
 * absolute + relative timestamps. Live additions are announced politely, not per heartbeat.
 */
export function InvestigationTimeline({
  events,
  loading = false,
  live = false,
  hasEarlier = false,
  onLoadEarlier,
  loadingEarlier = false,
  emptyTitle = "No events yet",
  emptyText = "Timeline events will appear here as the investigation progresses.",
  className,
}: InvestigationTimelineProps) {
  const [errorsOnly, setErrorsOnly] = useState(false);
  const [phase, setPhase] = useState("all");
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const filterId = useId();

  const phases = useMemo(() => {
    const set = new Set<string>();
    for (const event of events) if (event.phase) set.add(event.phase);
    return Array.from(set);
  }, [events]);

  const filtered = useMemo(
    () =>
      events.filter((event) => {
        if (errorsOnly && !event.isError) return false;
        if (phase !== "all" && event.phase !== phase) return false;
        return true;
      }),
    [events, errorsOnly, phase],
  );

  // Group consecutive events by phase when phases are reported.
  const groups = useMemo(() => {
    if (phases.length === 0) return [{ phase: null as string | null, events: filtered }];
    const result: Array<{ phase: string | null; events: TimelineEventView[] }> = [];
    for (const event of filtered) {
      const key = event.phase ?? "other";
      const last = result[result.length - 1];
      if (last && last.phase === key) last.events.push(event);
      else result.push({ phase: key, events: [event] });
    }
    return result;
  }, [filtered, phases.length]);

  if (loading && events.length === 0) {
    return (
      <div role="status" aria-busy="true" className={cn("space-y-4", className)}>
        <span className="sr-only">Loading timeline…</span>
        {Array.from({ length: 4 }).map((_, index) => (
          <div key={index} className="flex gap-3" aria-hidden="true">
            <div className="skeleton-block h-7 w-7 shrink-0 rounded-full" />
            <div className="flex-1 space-y-2 pt-0.5">
              <div className="skeleton-block h-3.5 w-1/3" />
              <div className="skeleton-block h-3 w-3/4" />
            </div>
          </div>
        ))}
      </div>
    );
  }

  if (events.length === 0) {
    return (
      <div className={cn("rounded-card border border-dashed border-line-strong/70 bg-glass-1 px-5 py-8 text-center", className)}>
        <Clock aria-hidden="true" className="mx-auto h-5 w-5 text-fg-3" />
        <p className="mt-2 text-sm font-semibold text-fg">{emptyTitle}</p>
        <p className="mx-auto mt-1 max-w-[52ch] text-[13px] leading-5 text-fg-2">{emptyText}</p>
      </div>
    );
  }

  return (
    <div className={className}>
      <div className="mb-3 flex flex-wrap items-end gap-x-4 gap-y-2">
        <GlassCheckbox
          id={`${filterId}-errors`}
          label="Errors only"
          checked={errorsOnly}
          onChange={(event) => setErrorsOnly(event.target.checked)}
          containerClassName="min-h-9 justify-center"
        />
        {phases.length > 1 ? (
          <label className="flex items-center gap-2 text-[13px] text-fg-2">
            <Filter aria-hidden="true" className="h-4 w-4 text-fg-3" />
            <span>Phase</span>
            <select
              value={phase}
              onChange={(event) => setPhase(event.target.value)}
              className="field-control h-9 min-h-9 w-auto py-1 pr-8 text-[13px]"
              aria-label="Filter timeline by phase"
            >
              <option value="all">All phases</option>
              {phases.map((item) => (
                <option key={item} value={item}>
                  {statusLabel(item)}
                </option>
              ))}
            </select>
          </label>
        ) : null}
        <p className="ml-auto text-xs text-fg-3" role="status" aria-live="polite">
          {filtered.length === events.length ? `${events.length} event${events.length === 1 ? "" : "s"}` : `${filtered.length} of ${events.length} events`}
          {live ? " · live updates on" : ""}
        </p>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-card border border-dashed border-line px-4 py-6 text-center text-[13px] text-fg-2">
          No events match these filters.{" "}
          <button
            type="button"
            className="font-semibold text-accent-text underline underline-offset-2"
            onClick={() => {
              setErrorsOnly(false);
              setPhase("all");
            }}
          >
            Clear timeline filters
          </button>
        </div>
      ) : (
        <div aria-live={live ? "polite" : undefined} aria-relevant="additions">
          {groups.map((group, groupIndex) => (
            <div key={`${group.phase ?? "all"}-${groupIndex}`}>
              {group.phase ? (
                <h4 className="mt-4 first:mt-0 mb-2 flex items-center gap-2 text-xs font-semibold tracking-wide text-fg-3">
                  <span className="h-px flex-1 bg-line" aria-hidden="true" />
                  <span className="rounded-full border border-line bg-glass-1 px-2.5 py-0.5">{statusLabel(group.phase)}</span>
                  <span className="h-px flex-1 bg-line" aria-hidden="true" />
                </h4>
              ) : null}
              <ol className="relative flex flex-col gap-3 border-l border-line pl-4 sm:pl-5">
                {group.events.map((event) => {
                  const Icon = eventIcon(event);
                  const tone = event.isError ? ICON_TONE.error : /succeed|complete|approv|pass/i.test(event.status ?? "") ? ICON_TONE.success : ICON_TONE.info;
                  const isOpen = Boolean(expanded[event.id]);
                  const detailsText =
                    event.details !== undefined
                      ? typeof event.details === "string"
                        ? event.details
                        : prettyJson(event.details)
                      : null;
                  return (
                    <li key={event.id} className="relative">
                      <span
                        aria-hidden="true"
                        className={cn(
                          "absolute -left-[30px] top-0.5 inline-flex h-7 w-7 items-center justify-center rounded-full border sm:-left-[34px]",
                          tone,
                        )}
                      >
                        <Icon className="h-3.5 w-3.5" />
                      </span>
                      <div
                        className={cn(
                          "rounded-control border bg-glass-1 px-3.5 py-3",
                          event.isError ? "border-[color:color-mix(in_srgb,var(--critical)_35%,transparent)]" : "border-line",
                        )}
                      >
                        <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
                          <p className="min-w-0 text-sm font-semibold text-fg">
                            {event.title}
                            {event.isError ? <span className="sr-only"> (error)</span> : null}
                          </p>
                          {event.timestamp ? (
                            <time
                              dateTime={event.timestamp}
                              title={formatDateTime(event.timestamp, { seconds: true })}
                              className="shrink-0 text-xs text-fg-3"
                            >
                              {formatDateTime(event.timestamp)}
                              <span className="block text-right">{timeAgo(event.timestamp)}</span>
                            </time>
                          ) : null}
                        </div>
                        {event.description ? <p className="mt-1 text-[13px] leading-5 text-fg-2">{event.description}</p> : null}
                        <div className="mt-2 flex flex-wrap items-center gap-1.5">
                          {event.agent ? <GlassBadge tone="neutral" size="sm" icon={Bot}>{event.agent}</GlassBadge> : null}
                          {event.tool ? <GlassBadge tone="neutral" size="sm" icon={Wrench}>{event.tool}</GlassBadge> : null}
                          {event.status ? (
                            <GlassBadge tone={event.isError ? "critical" : "success"} size="sm" icon={event.isError ? CircleAlert : CircleCheck}>
                              {statusLabel(event.status)}
                            </GlassBadge>
                          ) : null}
                          {detailsText ? (
                            <button
                              type="button"
                              onClick={() => setExpanded((previous) => ({ ...previous, [event.id]: !previous[event.id] }))}
                              aria-expanded={isOpen}
                              className="ml-auto inline-flex min-h-8 items-center gap-1 rounded-control px-1.5 text-xs font-semibold text-accent-text hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
                            >
                              {isOpen ? <ChevronUp aria-hidden="true" className="h-3.5 w-3.5" /> : <ChevronDown aria-hidden="true" className="h-3.5 w-3.5" />}
                              {isOpen ? "Hide details" : "Details"}
                            </button>
                          ) : null}
                        </div>
                        {isOpen && detailsText ? (
                          <pre className="mono mt-2 max-h-64 overflow-auto overscroll-contain whitespace-pre-wrap break-words rounded-control border border-line bg-glass-inset p-2.5 text-xs leading-5 text-fg-2" tabIndex={0}>
                            {detailsText}
                          </pre>
                        ) : null}
                      </div>
                    </li>
                  );
                })}
              </ol>
            </div>
          ))}
        </div>
      )}

      {hasEarlier && onLoadEarlier ? (
        <div className="mt-4 flex justify-center">
          <GlassButton variant="secondary" size="sm" onClick={onLoadEarlier} loading={loadingEarlier} loadingLabel="Loading earlier events…">
            Load earlier events
          </GlassButton>
        </div>
      ) : null}
    </div>
  );
}
