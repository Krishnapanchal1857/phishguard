"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { RiskIndicator } from "@/components/glass/risk-indicator";
import { getDashboardOverview, type OverviewView } from "@/lib/api/endpoints";
import { useOrg } from "@/lib/org/org-context";

function StatCard({ label, value }: { label: string; value: number | string | null }) {
  return (
    <GlassCard className="p-4">
      <p className="text-xs font-medium uppercase tracking-wide text-fg-3">{label}</p>
      <p className="mt-2 text-2xl font-semibold text-fg">{value ?? "—"}</p>
    </GlassCard>
  );
}

export default function OverviewPage() {
  const { orgId } = useOrg();
  const [data, setData] = useState<OverviewView | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      setData(await getDashboardOverview("30d"));
    } catch (e) {
      setError(e);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
  }, [orgId]);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Workspace</p>
          <h1 className="type-h1 mt-2 text-fg">Security overview</h1>
          <p className="mt-2 max-w-2xl text-sm leading-6 text-fg-2">Real investigation and response signals for the active organization. No placeholder metrics.</p>
        </div>
        <div className="flex gap-2">
          <Link href="/scanners/url"><GlassButton variant="primary">New scan</GlassButton></Link>
          <GlassButton variant="secondary" onClick={() => void load()}>Refresh</GlassButton>
        </div>
      </div>

      {loading ? <LoadingSkeleton variant="page" /> : error ? <ErrorState error={error} onRetry={() => void load()} /> : data ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatCard label="Active investigations" value={data.activeInvestigations} />
            <StatCard label="Completed (30d)" value={data.completedInPeriod} />
            <StatCard label="Pending approvals" value={data.pendingApprovals} />
            <StatCard label="Open incidents" value={data.openIncidents} />
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            <GlassCard className="p-5">
              <h2 className="text-base font-semibold text-fg">Needs attention</h2>
              <p className="mt-1 text-sm text-fg-3">Investigations that are awaiting approval, failed, or high risk.</p>
              <div className="mt-4 space-y-3">
                {data.needsAttention.length === 0 ? (
                  <EmptyState title="Nothing needs attention" description="New high-risk or approval-blocked investigations will appear here." />
                ) : data.needsAttention.map((inv) => (
                  <Link key={inv.id} href={`/investigations/${inv.id}`} className="block rounded-control border border-line bg-glass-1 p-3 hover:bg-glass-2">
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-fg">{inv.title || inv.id}</p>
                        <p className="mt-1 text-xs text-fg-3">{inv.status} · {inv.artifact_type}</p>
                      </div>
                      <RiskIndicator score={inv.risk?.score ?? null} level={(inv.risk?.risk_level as any) ?? null} provisional={inv.risk?.provisional} />
                    </div>
                  </Link>
                ))}
              </div>
            </GlassCard>

            <GlassCard className="p-5">
              <h2 className="text-base font-semibold text-fg">Recent investigations</h2>
              <p className="mt-1 text-sm text-fg-3">Latest scans in this organization.</p>
              <div className="mt-4 space-y-3">
                {data.recentInvestigations.length === 0 ? (
                  <EmptyState title="No investigations yet" description="Run a URL, email, message, QR, or file scan to create your first investigation." action={<Link href="/scanners/url"><GlassButton variant="primary">Start a scan</GlassButton></Link>} />
                ) : data.recentInvestigations.map((inv) => (
                  <Link key={inv.id} href={`/investigations/${inv.id}`} className="block rounded-control border border-line bg-glass-1 p-3 hover:bg-glass-2">
                    <div className="flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium text-fg">{inv.title || inv.id}</p>
                        <p className="mt-1 text-xs text-fg-3">{inv.created_at ? new Date(inv.created_at).toLocaleString() : "—"}</p>
                      </div>
                      <span className="text-xs text-fg-3">{inv.status}</span>
                    </div>
                  </Link>
                ))}
              </div>
            </GlassCard>
          </div>
        </>
      ) : null}
    </div>
  );
}
