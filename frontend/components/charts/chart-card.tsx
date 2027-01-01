"use client";

import { useId, useState, type ReactNode } from "react";
import { BarChart3, Table2 } from "lucide-react";
import { cn } from "@/lib/cn";
import { GlassTabs } from "@/components/glass/glass-tabs";
import { GlassTabPanel } from "@/components/glass/glass-tabs";

export interface ChartCardProps {
  title: string;
  description?: ReactNode;
  /** Sample size / period context, e.g. "Period: last 30 days · 42 investigations". */
  context?: ReactNode;
  /** Chart visual. */
  chart: ReactNode;
  /** Accessible table alternative (required — the chart is never the only representation). */
  table: ReactNode;
  /** Short text summary for screen readers / reduced-data mode. */
  summary?: string;
  footer?: ReactNode;
  loading?: boolean;
  error?: ReactNode;
  empty?: ReactNode;
  minHeight?: number;
  className?: string;
}

/**
 * Card wrapper for every chart (docs/09 §7): title, one-line description, sample size/period,
 * and a "View as table" toggle. The chart and table are both real, data-derived renderings.
 */
export function ChartCard({
  title,
  description,
  context,
  chart,
  table,
  summary,
  footer,
  loading = false,
  error,
  empty,
  minHeight = 240,
  className,
}: ChartCardProps) {
  const [view, setView] = useState<"chart" | "table">("chart");
  const idPrefix = useId().replace(/[:]/g, "");
  const titleId = `${idPrefix}-title`;

  return (
    <section aria-labelledby={titleId} className={cn("glass-1 rounded-card", className)}>
      <div className="flex flex-wrap items-start justify-between gap-3 px-5 pt-5 sm:px-6">
        <div className="min-w-0">
          <h3 id={titleId} className="type-title text-fg">
            {title}
          </h3>
          {description ? <p className="mt-1 max-w-[62ch] text-[13px] leading-5 text-fg-2">{description}</p> : null}
          {context ? <p className="mt-1.5 text-xs text-fg-3">{context}</p> : null}
        </div>
        {!loading && !error && !empty ? (
          <GlassTabs
            ariaLabel={`${title} view`}
            idPrefix={idPrefix}
            value={view}
            onChange={(key) => setView(key as "chart" | "table")}
            variant="pill"
            tabs={[
              { key: "chart", label: "Chart", icon: BarChart3 },
              { key: "table", label: "Table", icon: Table2 },
            ]}
          />
        ) : null}
      </div>

      <div className="px-5 py-4 sm:px-6 sm:pb-5">
        {summary ? <p className="sr-only">{summary}</p> : null}
        {loading ? (
          <div role="status" aria-busy="true" style={{ minHeight }} className="flex items-center justify-center rounded-control border border-line bg-glass-1 text-sm text-fg-3">
            <span className="skeleton-block h-4 w-40" />
            <span className="sr-only">Loading chart…</span>
          </div>
        ) : error ? (
          error
        ) : empty ? (
          empty
        ) : (
          <>
            <GlassTabPanel idPrefix={idPrefix} tabKey="chart" active={view === "chart"} className="mt-0">
              <div style={{ minHeight }} aria-hidden={summary ? "false" : undefined}>
                {chart}
              </div>
            </GlassTabPanel>
            <GlassTabPanel idPrefix={idPrefix} tabKey="table" active={view === "table"} className="mt-0">
              <div className="max-h-[420px] overflow-auto overscroll-contain rounded-control border border-line" tabIndex={0} role="region" aria-label={`${title} data table`}>
                {table}
              </div>
            </GlassTabPanel>
          </>
        )}
        {footer ? <div className="mt-3 text-xs leading-5 text-fg-3">{footer}</div> : null}
      </div>
    </section>
  );
}

export interface ChartTableProps {
  columns: string[];
  rows: Array<Array<string | number>>;
  caption: string;
}

/** Minimal semantic table used as the chart's table alternative. */
export function ChartTable({ columns, rows, caption }: ChartTableProps) {
  return (
    <table className="w-full border-collapse text-left text-sm">
      <caption className="sr-only">{caption}</caption>
      <thead>
        <tr>
          {columns.map((column, index) => (
            <th
              key={`${column}-${index}`}
              scope="col"
              className={cn(
                "whitespace-nowrap border-b border-line bg-[var(--bg-solid)] px-3.5 py-2.5 text-xs font-semibold tracking-wide text-fg-3",
                index > 0 && "text-right",
              )}
            >
              {column}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, rowIndex) => (
          <tr key={rowIndex} className="border-b border-line/60 last:border-b-0">
            {row.map((cell, cellIndex) => (
              <td
                key={cellIndex}
                className={cn("px-3.5 py-2.5 text-fg-2", cellIndex === 0 ? "font-medium text-fg" : "tabular text-right")}
              >
                {cell}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
