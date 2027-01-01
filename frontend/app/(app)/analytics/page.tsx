"use client";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { getAnalyticsOverview } from "@/lib/api/endpoints";
import { useOrg } from "@/lib/org/org-context";

export default function AnalyticsPage() {
  const { orgId } = useOrg();
  const [data,setData]=useState<any>(null); const [error,setError]=useState<unknown>(null); const [loading,setLoading]=useState(true);
  useEffect(()=>{ if(!orgId) { setLoading(false); return; } (async()=>{setLoading(true); try{setData(await getAnalyticsOverview(orgId,'30d'));}catch(e){setError(e);}finally{setLoading(false);}})(); },[orgId]);
  return <div className="space-y-6"><div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Respond</p><h1 className="type-h1 mt-2 text-fg">Analytics</h1><p className="mt-2 text-sm leading-6 text-fg-2">Operational metrics from real investigation records.</p></div>
  <GlassCard className="p-5">{loading?<LoadingSkeleton variant="list" rows={6} />:error?<ErrorState error={error}/>:<div className="space-y-4">{data?.insufficient_data ? <p className="text-sm text-fg-3">Not enough data yet for this period.</p> : null}<div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{(data?.metrics||[]).map((m:any)=><div key={m.key} className="rounded-control border border-line bg-glass-1 p-4"><p className="text-xs uppercase tracking-wide text-fg-3">{m.label}</p><p className="mt-2 text-2xl font-semibold text-fg">{m.value ?? '—'}</p></div>)}</div></div>}</GlassCard></div>;
}
