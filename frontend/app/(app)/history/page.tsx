"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { RiskIndicator } from "@/components/glass/risk-indicator";
import { listInvestigations } from "@/lib/api/endpoints";

export default function HistoryPage() {
  const [items, setItems] = useState<any[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const res = await listInvestigations({ limit: 50 });
      setItems(res.items || []);
    } catch (e) { setError(e); } finally { setLoading(false); }
  }

  useEffect(() => { void load(); }, []);

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Workspace</p>
        <h1 className="type-h1 mt-2 text-fg">Scan history</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Investigations created in the active organization.</p>
      </div>
      <GlassCard className="p-5">
        {loading ? <LoadingSkeleton variant="table" rows={6} /> : error ? <ErrorState error={error} onRetry={() => void load()} /> : items.length === 0 ? (
          <EmptyState title="No scans yet" description="Submitted scans and investigations will appear here." />
        ) : (
          <div className="overflow-x-auto">
            <table className="min-w-full text-sm">
              <thead>
                <tr className="border-b border-line text-left text-fg-3">
                  <th className="py-2 pr-4 font-medium">Investigation</th>
                  <th className="py-2 pr-4 font-medium">Type</th>
                  <th className="py-2 pr-4 font-medium">Status</th>
                  <th className="py-2 pr-4 font-medium">Risk</th>
                  <th className="py-2 font-medium">Created</th>
                </tr>
              </thead>
              <tbody>
                {items.map((inv) => (
                  <tr key={inv.id} className="border-b border-line/60 align-top">
                    <td className="py-3 pr-4"><Link className="font-medium text-fg hover:text-accent-text" href={`/investigations/${inv.id}`}>{inv.title || inv.id}</Link></td>
                    <td className="py-3 pr-4 text-fg-3">{inv.artifact_type}</td>
                    <td className="py-3 pr-4 text-fg-3">{inv.status}</td>
                    <td className="py-3 pr-4"><RiskIndicator score={inv.risk?.score ?? null} level={(inv.risk?.risk_level as any) ?? null} provisional={inv.risk?.provisional} /></td>
                    <td className="py-3 text-fg-3">{inv.created_at ? new Date(inv.created_at).toLocaleString() : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </GlassCard>
    </div>
  );
}
