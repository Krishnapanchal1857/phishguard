"use client";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { listCampaigns, listIndicators } from "@/lib/api/endpoints";

export default function IntelligencePage() {
  const [indicators,setIndicators]=useState<any[]>([]); const [campaigns,setCampaigns]=useState<any[]>([]); const [error,setError]=useState<unknown>(null); const [loading,setLoading]=useState(true);
  useEffect(()=>{(async()=>{try{const [i,c]=await Promise.all([listIndicators({limit:25}), listCampaigns({limit:25})]); setIndicators(i.items||[]); setCampaigns(c.items||[]);}catch(e){setError(e);}finally{setLoading(false);}})();},[]);
  return <div className="space-y-6"><div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Investigate</p><h1 className="type-h1 mt-2 text-fg">Threat intelligence</h1><p className="mt-2 text-sm leading-6 text-fg-2">Indicators and campaigns observed in this organization.</p></div>
  {loading?<LoadingSkeleton variant="list" rows={6} />:error?<ErrorState error={error}/>:<div className="grid gap-4 xl:grid-cols-2"><GlassCard className="p-5"><h2 className="text-base font-semibold text-fg">Indicators</h2><div className="mt-4 space-y-3">{indicators.length===0?<EmptyState title="No indicators yet" description="Indicators extracted from investigations will appear here."/>:indicators.map(i=><div key={i.id} className="rounded-control border border-line bg-glass-1 p-3"><p className="text-sm font-medium text-fg">{i.value}</p><p className="mt-1 text-xs text-fg-3">{i.indicator_type} · {i.latest_verdict || 'no verdict'}</p></div>)}</div></GlassCard><GlassCard className="p-5"><h2 className="text-base font-semibold text-fg">Campaigns</h2><div className="mt-4 space-y-3">{campaigns.length===0?<EmptyState title="No campaigns yet" description="Campaigns are suggested only when evidence links shared infrastructure across investigations."/>:campaigns.map(c=><div key={c.id} className="rounded-control border border-line bg-glass-1 p-3"><p className="text-sm font-medium text-fg">{c.name}</p><p className="mt-1 text-xs text-fg-3">{c.status} · {c.indicator_count ?? 0} indicators</p></div>)}</div></GlassCard></div>}</div>;
}
