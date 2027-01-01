"use client";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { useOrg } from "@/lib/org/org-context";
import { getOrganization } from "@/lib/api/endpoints";

export default function AdminOrganizationPage() {
  const { orgId } = useOrg();
  const [org, setOrg] = useState<any>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  useEffect(() => { if(!orgId){setLoading(false);return;} (async()=>{setLoading(true); try{ setOrg(await getOrganization(orgId)); }catch(e){setError(e);}finally{setLoading(false);} })(); }, [orgId]);
  return <div className="space-y-6"><div><p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Administration</p><h1 className="type-h1 mt-2 text-fg">Organization</h1><p className="mt-2 text-sm leading-6 text-fg-2">Organization profile and status.</p></div>
  <GlassCard className="p-5">{loading?<LoadingSkeleton variant="card" rows={4}/>:error?<ErrorState error={error}/>:org?<dl className="space-y-2 text-sm"><div className="flex justify-between gap-3"><dt className="text-fg-3">Name</dt><dd className="text-fg">{org.name}</dd></div><div className="flex justify-between gap-3"><dt className="text-fg-3">Slug</dt><dd className="text-fg">{org.slug}</dd></div><div className="flex justify-between gap-3"><dt className="text-fg-3">Status</dt><dd className="text-fg">{org.status || "active"}</dd></div><div className="flex justify-between gap-3"><dt className="text-fg-3">Created</dt><dd className="text-fg">{org.created_at ? new Date(org.created_at).toLocaleString() : "?"}</dd></div></dl>:<p className="text-sm text-fg-3">No organization selected.</p>}</GlassCard></div>;
}
