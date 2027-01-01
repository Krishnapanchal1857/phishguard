"use client";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { useOrg } from "@/lib/org/org-context";
import { listMembers } from "@/lib/api/endpoints";

export default function AdminMembersPage() {
  const { orgId } = useOrg();
  const [items, setItems] = useState<any[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => { if(!orgId){setLoading(false);return;} (async()=>{setLoading(true); try{ const r=await listMembers(orgId,{limit:50}); setItems(r.items||[]);}catch(e){setError(e);}finally{setLoading(false);} })(); }, [orgId]);
  return <div className="space-y-6"><div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Administration</p><h1 className="type-h1 mt-2 text-fg">Members</h1><p className="mt-2 text-sm leading-6 text-fg-2">Organization members and roles.</p></div>
  <GlassCard className="p-5">{loading?<LoadingSkeleton variant="table" rows={6}/>:error?<ErrorState error={error}/>:items.length===0?<EmptyState title="No members found" description="Members will appear here."/>:<div className="overflow-x-auto"><table className="min-w-full text-sm"><thead><tr className="border-b border-line text-left text-fg-3"><th className="py-2 pr-4 font-medium">Name</th><th className="py-2 pr-4 font-medium">Email</th><th className="py-2 pr-4 font-medium">Role</th><th className="py-2 font-medium">Status</th></tr></thead><tbody>{items.map((m:any)=><tr key={m.id || m.user_id} className="border-b border-line/60"><td className="py-2 pr-4 text-fg">{m.user?.full_name || m.full_name || "?"}</td><td className="py-2 pr-4 text-fg-3">{m.user?.email || m.email || "?"}</td><td className="py-2 pr-4 text-fg-3">{m.role?.key || m.role || "?"}</td><td className="py-2 text-fg-3">{m.status || "?"}</td></tr>)}</tbody></table></div>}</GlassCard></div>;
}
