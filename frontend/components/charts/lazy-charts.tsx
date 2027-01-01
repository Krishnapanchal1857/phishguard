"use client";

import dynamic from "next/dynamic";

function ChartSkeleton() {
  return (
    <div role="status" aria-busy="true" className="flex h-[240px] items-center justify-center rounded-control border border-line bg-glass-1">
      <span className="skeleton-block h-4 w-40" />
      <span className="sr-only">Loading chart…</span>
    </div>
  );
}

/** Recharts is heavy: load it only in the browser, on demand. */
export const RiskDistributionChart = dynamic(() => import("./recharts-charts").then((m) => m.RiskDistributionChart), {
  ssr: false,
  loading: () => <ChartSkeleton />,
});

export const VolumeChart = dynamic(() => import("./recharts-charts").then((m) => m.VolumeChart), {
  ssr: false,
  loading: () => <ChartSkeleton />,
});

export const HBarsChart = dynamic(() => import("./recharts-charts").then((m) => m.HBarsChart), {
  ssr: false,
  loading: () => <ChartSkeleton />,
});

export const VerticalBarsChart = dynamic(() => import("./recharts-charts").then((m) => m.VerticalBarsChart), {
  ssr: false,
  loading: () => <ChartSkeleton />,
});
