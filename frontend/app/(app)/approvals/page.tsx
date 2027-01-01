"use client";

import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { approveResponseAction, listResponseActions, rejectResponseAction } from "@/lib/api/endpoints";

export default function ApprovalsPage() {
  const [items, setItems] = useState<any[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState<string | null>(null);

  async function load() { setLoading(true); setError(null); try { const res = await listResponseActions({ status: "awaiting_approval", limit: 50 }); setItems(res.items || []); } catch (e) { setError(e); } finally { setLoading(false); } }
  useEffect(() => { void load(); }, []);

  async function act(id: string, kind: "approve" | "reject", version: number) {
    setBusy(id + kind);
    try {
      if (kind === "approve") await approveResponseAction(id, version);
      else await rejectResponseAction(id, version, "Rejected from approvals page");
      await load();
    } catch (e) { setError(e); } finally { setBusy(null); }
  }

  return (
    <div className="space-y-6">
      <div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Respond</p><h1 className="type-h1 mt-2 text-fg">Approvals</h1><p className="mt-2 text-sm leading-6 text-fg-2">Approval-gated actions require an authorized human decision. Approval does not mean execution succeeded.</p></div>
      <GlassCard className="p-5">
        {loading ? <LoadingSkeleton variant="list" rows={6} /> : error ? <ErrorState error={error} onRetry={() => void load()} /> : items.length === 0 ? <EmptyState title="No pending approvals" description="Actions that need human approval will appear here." /> : (
          <div className="space-y-3">
            {items.map((a) => (
              <div key={a.id} className="rounded-control border border-line bg-glass-1 p-4">
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div>
                    <p className="text-sm font-medium text-fg">{a.label || a.action_type}</p>
                    <p className="mt-1 text-xs text-fg-3">Target: {a.target?.type} {a.target?.value} · status {a.status} · version {a.version}</p>
                  </div>
                  <div className="flex gap-2">
                    <GlassButton variant="primary" size="sm" loading={busy===a.id+"approve"} onClick={() => void act(a.id, "approve", a.version)}>Approve</GlassButton>
                    <GlassButton variant="secondary" size="sm" loading={busy===a.id+"reject"} onClick={() => void act(a.id, "reject", a.version)}>Reject</GlassButton>
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </GlassCard>
    </div>
  );
}
