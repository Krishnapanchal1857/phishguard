"use client";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { listIncidents, listResponseActions } from "@/lib/api/endpoints";

export default function ResponsePage() {
  const [actions, setActions] = useState<any[]>([]);
  const [incidents, setIncidents] = useState<any[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => { (async () => { try { const [a, i] = await Promise.all([listResponseActions({ limit: 25 }), listIncidents({ limit: 25 })]); setActions(a.items||[]); setIncidents(i.items||[]);} catch(e){setError(e);} finally{setLoading(false);} })(); }, []);
  return <div className="space-y-6"><div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Respond</p><h1 className="type-h1 mt-2 text-fg">Response center</h1><p className="mt-2 text-sm leading-6 text-fg-2">Track response actions, approvals, and incidents. Actions are only marked successful when verified.</p></div>
  {loading ? <LoadingSkeleton variant="list" rows={6} /> : error ? <ErrorState error={error}/> : <div className="grid gap-4 xl:grid-cols-2"><GlassCard className="p-5"><h2 className="text-base font-semibold text-fg">Recent actions</h2><div className="mt-4 space-y-3">{actions.length===0?<EmptyState title="No actions yet" description="Response actions proposed by the system or users will appear here."/>:actions.map(a=><div key={a.id} className="rounded-control border border-line bg-glass-1 p-3"><p className="text-sm font-medium text-fg">{a.label||a.action_type}</p><p className="mt-1 text-xs text-fg-3">{a.status} · {a.target?.type} {a.target?.value}</p></div>)}</div></GlassCard><GlassCard className="p-5"><h2 className="text-base font-semibold text-fg">Incidents</h2><div className="mt-4 space-y-3">{incidents.length===0?<EmptyState title="No incidents" description="Incidents opened from investigations will appear here."/>:incidents.map(i=><div key={i.id} className="rounded-control border border-line bg-glass-1 p-3"><p className="text-sm font-medium text-fg">{i.title}</p><p className="mt-1 text-xs text-fg-3">{i.severity} · {i.status}</p></div>)}</div></GlassCard></div>}
  </div>;
}
