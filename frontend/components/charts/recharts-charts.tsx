"use client";

import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

export interface ChartDatum {
  label: string;
  value: number;
  color?: string;
}

const AXIS_TICK = { fill: "var(--text-3)", fontSize: 12 };
const TOOLTIP_STYLE: React.CSSProperties = {
  backgroundColor: "var(--bg-solid)",
  border: "1px solid var(--border-strong)",
  borderRadius: 12,
  color: "var(--text-1)",
  fontSize: 13,
  boxShadow: "var(--shadow-lg)",
  padding: "8px 12px",
};

function shortDate(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return value;
  try {
    return new Intl.DateTimeFormat(undefined, { day: "2-digit", month: "short", timeZone: "UTC" }).format(date);
  } catch {
    return value.slice(5, 10);
  }
}

export interface RiskDistributionChartProps {
  data: ChartDatum[];
  ariaLabel: string;
}

/** Horizontal bar chart: risk levels (or similar ordered categories), direct count labels. */
export function RiskDistributionChart({ data, ariaLabel }: RiskDistributionChartProps) {
  const height = Math.max(180, data.length * 42 + 24);
  return (
    <div role="img" aria-label={ariaLabel} style={{ width: "100%", height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 36, bottom: 4, left: 4 }} barCategoryGap={8}>
          <CartesianGrid horizontal={false} stroke="var(--border)" strokeDasharray="3 3" />
          <XAxis type="number" allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} />
          <YAxis type="category" dataKey="label" width={98} tick={{ ...AXIS_TICK, fill: "var(--text-2)" }} axisLine={false} tickLine={false} />
          <Tooltip
            cursor={{ fill: "var(--surface-2)" }}
            contentStyle={TOOLTIP_STYLE}
            formatter={(value) => [String(value), "Investigations"]}
          />
          <Bar dataKey="value" radius={[0, 6, 6, 0]} maxBarSize={22} isAnimationActive={false}>
            {data.map((entry) => (
              <Cell key={entry.label} fill={entry.color ?? "var(--accent)"} />
            ))}
            <LabelList dataKey="value" position="right" fill="var(--text-2)" fontSize={12} fontWeight={600} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export interface VolumeChartProps {
  data: Array<{ date: string; count: number }>;
  ariaLabel: string;
  seriesLabel?: string;
}

/** Time-series area chart with org-timezone-agnostic UTC date labels (dates are days). */
export function VolumeChart({ data, ariaLabel, seriesLabel = "Investigations" }: VolumeChartProps) {
  return (
    <div role="img" aria-label={ariaLabel} style={{ width: "100%", height: 260 }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 8, right: 12, bottom: 4, left: -12 }}>
          <defs>
            <linearGradient id="pg-volume-fill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--accent)" stopOpacity={0.35} />
              <stop offset="100%" stopColor="var(--accent)" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 3" />
          <XAxis
            dataKey="date"
            tickFormatter={shortDate}
            tick={AXIS_TICK}
            axisLine={{ stroke: "var(--border)" }}
            tickLine={false}
            minTickGap={24}
          />
          <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} width={44} />
          <Tooltip
            contentStyle={TOOLTIP_STYLE}
            labelFormatter={(label) => shortDate(String(label))}
            formatter={(value) => [String(value), seriesLabel]}
          />
          <Area
            type="monotone"
            dataKey="count"
            name={seriesLabel}
            stroke="var(--accent)"
            strokeWidth={2}
            fill="url(#pg-volume-fill)"
            dot={data.length <= 31 ? { r: 2.5, fill: "var(--accent)", strokeWidth: 0 } : false}
            activeDot={{ r: 4 }}
            isAnimationActive={false}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export interface HBarsChartProps {
  data: ChartDatum[];
  ariaLabel: string;
  valueLabel?: string;
}

/** Generic horizontal bars for breakdowns (status, failure categories, tool success, …). */
export function HBarsChart({ data, ariaLabel, valueLabel = "Count" }: HBarsChartProps) {
  const height = Math.max(160, data.length * 38 + 20);
  return (
    <div role="img" aria-label={ariaLabel} style={{ width: "100%", height }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} layout="vertical" margin={{ top: 4, right: 36, bottom: 4, left: 4 }} barCategoryGap={8}>
          <CartesianGrid horizontal={false} stroke="var(--border)" strokeDasharray="3 3" />
          <XAxis type="number" allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} />
          <YAxis type="category" dataKey="label" width={130} tick={{ ...AXIS_TICK, fill: "var(--text-2)" }} axisLine={false} tickLine={false} />
          <Tooltip cursor={{ fill: "var(--surface-2)" }} contentStyle={TOOLTIP_STYLE} formatter={(value) => [String(value), valueLabel]} />
          <Bar dataKey="value" radius={[0, 6, 6, 0]} maxBarSize={20} isAnimationActive={false}>
            {data.map((entry) => (
              <Cell key={entry.label} fill={entry.color ?? "var(--accent)"} />
            ))}
            <LabelList dataKey="value" position="right" fill="var(--text-2)" fontSize={12} fontWeight={600} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

export interface VerticalBarsChartProps {
  data: ChartDatum[];
  ariaLabel: string;
  valueLabel?: string;
}

/** Vertical bars for a handful of categories. */
export function VerticalBarsChart({ data, ariaLabel, valueLabel = "Count" }: VerticalBarsChartProps) {
  return (
    <div role="img" aria-label={ariaLabel} style={{ width: "100%", height: 260 }}>
      <ResponsiveContainer width="100%" height="100%">
        <BarChart data={data} margin={{ top: 16, right: 12, bottom: 4, left: -12 }} barCategoryGap={12}>
          <CartesianGrid vertical={false} stroke="var(--border)" strokeDasharray="3 3" />
          <XAxis dataKey="label" tick={{ ...AXIS_TICK, fill: "var(--text-2)" }} axisLine={{ stroke: "var(--border)" }} tickLine={false} interval={0} />
          <YAxis allowDecimals={false} tick={AXIS_TICK} axisLine={false} tickLine={false} width={44} />
          <Tooltip cursor={{ fill: "var(--surface-2)" }} contentStyle={TOOLTIP_STYLE} formatter={(value) => [String(value), valueLabel]} />
          <Bar dataKey="value" radius={[6, 6, 0, 0]} maxBarSize={44} isAnimationActive={false}>
            {data.map((entry) => (
              <Cell key={entry.label} fill={entry.color ?? "var(--accent)"} />
            ))}
            <LabelList dataKey="value" position="top" fill="var(--text-2)" fontSize={12} fontWeight={600} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}
