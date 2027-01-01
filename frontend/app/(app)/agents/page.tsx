"use client";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { listAgents } from "@/lib/api/endpoints";

export default function AgentsPage() {
  const [items, setItems] = useState<any[]>([]); const [error,setError]=useState<unknown>(null); const [loading,setLoading]=useState(true);
  useEffect(()=>{(async()=>{try{const r=await listAgents(); setItems(Array.isArray(r)?r:(r as any).items||[]);}catch(e){setError(e);}finally{setLoading(false);}})();},[]);
  return <div className="space-y-6"><div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Investigate</p><h1 className="type-h1 mt-2 text-fg">Agents</h1><p className="mt-2 text-sm leading-6 text-fg-2">Registered agent definitions and recent run activity.</p></div>
  <GlassCard className="p-5">{loading?<LoadingSkeleton variant="list" rows={6} />:error?<ErrorState error={error}/>:<div className="space-y-3">{items.map(a=><div key={a.agent_key} className="rounded-control border border-line bg-glass-1 p-4"><div className="flex items-center justify-between gap-3"><div><p className="text-sm font-medium text-fg">{a.agent_key}</p><p className="mt-1 text-sm text-fg-2">{a.role_summary}</p></div><span className="text-xs text-fg-3">{a.last_run_status || 'no runs'}</span></div></div>)}</div>}</GlassCard></div>;
}
