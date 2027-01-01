"use client";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { useOrg } from "@/lib/org/org-context";
import { listAuditLogs } from "@/lib/api/endpoints";

export default function AdminLogsPage() {
  const { orgId } = useOrg();
  const [items, setItems] = useState<any[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => { if(!orgId){setLoading(false);return;} (async()=>{setLoading(true); try{ const r=await listAuditLogs(orgId,{limit:50}); setItems(r.items||[]);}catch(e){setError(e);}finally{setLoading(false);} })(); }, [orgId]);
  return <div className="space-y-6"><div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Administration</p><h1 className="type-h1 mt-2 text-fg">Audit logs</h1><p className="mt-2 text-sm leading-6 text-fg-2">Security-relevant actions recorded for this organization.</p></div>
  <GlassCard className="p-5">{loading?<LoadingSkeleton variant="table" rows={8}/>:error?<ErrorState error={error}/>:items.length===0?<EmptyState title="No audit events" description="Audit events will appear as users and systems act."/>:<div className="overflow-x-auto"><table className="min-w-full text-sm"><thead><tr className="border-b border-line text-left text-fg-3"><th className="py-2 pr-4 font-medium">Time</th><th className="py-2 pr-4 font-medium">Action</th><th className="py-2 pr-4 font-medium">Actor</th><th className="py-2 font-medium">Target</th></tr></thead><tbody>{items.map((e:any)=><tr key={e.id} className="border-b border-line/60"><td className="py-2 pr-4 text-fg-3">{e.created_at?new Date(e.created_at).toLocaleString():"?"}</td><td className="py-2 pr-4 text-fg">{e.action}</td><td className="py-2 pr-4 text-fg-3">{e.actor?.email || e.actor?.id || "system"}</td><td className="py-2 text-fg-3">{e.target_type || "?"} {e.target_id || ""}</td></tr>)}</tbody></table></div>}</GlassCard></div>;
}
