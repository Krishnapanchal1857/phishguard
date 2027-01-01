"use client";

import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { EmptyState } from "@/components/glass/empty-state";
import { useOrg } from "@/lib/org/org-context";
import { getOrganization, listApiKeys, listDetectionRules, listIntegrations } from "@/lib/api/endpoints";

export default function SettingsPage() {
  const { orgId } = useOrg();
  const [org, setOrg] = useState<any>(null);
  const [integrations, setIntegrations] = useState<any[]>([]);
  const [rules, setRules] = useState<any[]>([]);
  const [apiKeys, setApiKeys] = useState<any[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    if (!orgId) { setLoading(false); return; }
    setLoading(true); setError(null);
    try {
      const [o, integ, r, k] = await Promise.all([
        getOrganization(orgId),
        listIntegrations(orgId).catch(() => ({ providers: [] as any[], raw: {} })),
        listDetectionRules(orgId).catch(() => [] as any[]),
        listApiKeys(orgId).catch(() => ({ items: [] as any[], next_cursor: null })),
      ]);
      setOrg(o);
      setIntegrations((integ as any).providers || []);
      setRules(Array.isArray(r) ? r : []);
      setApiKeys((k as any).items || []);
    } catch (e) { setError(e); }
    finally { setLoading(false); }
  }

  useEffect(() => { void load(); }, [orgId]);

  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Administration</p>
        <h1 className="type-h1 mt-2 text-fg">Settings</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Organization configuration, integrations, detection rules, and API keys. Sensitive actions remain backend-enforced.</p>
      </div>
      {loading ? <LoadingSkeleton variant="page" /> : error ? <ErrorState error={error} onRetry={() => void load()} /> : (
        <div className="grid gap-4 xl:grid-cols-2">
          <GlassCard className="p-5">
            <h2 className="text-base font-semibold text-fg">Organization</h2>
            {org ? (
              <dl className="mt-4 space-y-2 text-sm">
                <div className="flex justify-between gap-3"><dt className="text-fg-3">Name</dt><dd className="text-fg">{org.name}</dd></div>
                <div className="flex justify-between gap-3"><dt className="text-fg-3">Slug</dt><dd className="text-fg">{org.slug}</dd></div>
                <div className="flex justify-between gap-3"><dt className="text-fg-3">Status</dt><dd className="text-fg">{org.status || "active"}</dd></div>
                <div className="flex justify-between gap-3"><dt className="text-fg-3">ID</dt><dd className="text-fg break-all">{org.id}</dd></div>
              </dl>
            ) : <p className="mt-3 text-sm text-fg-3">No organization selected.</p>}
          </GlassCard>

          <GlassCard className="p-5">
            <h2 className="text-base font-semibold text-fg">Integrations</h2>
            <div className="mt-4 space-y-2">
              {integrations.length === 0 ? <EmptyState title="No integrations reported" description="Connector status appears here when configured." /> : integrations.map((p: any) => (
                <div key={p.key || p.provider_key || p.name} className="flex items-center justify-between gap-3 rounded-control border border-line bg-glass-1 px-3 py-2 text-sm">
                  <span className="text-fg">{p.name || p.key || p.provider_key}</span>
                  <span className="text-fg-3">{p.configured ? (p.enabled ? "enabled" : "configured") : "not configured"}</span>
                </div>
              ))}
            </div>
          </GlassCard>

          <GlassCard className="p-5">
            <h2 className="text-base font-semibold text-fg">Detection rules</h2>
            <div className="mt-4 space-y-2">
              {rules.length === 0 ? <EmptyState title="No rules" description="Organization detection rules will appear here." /> : rules.map((r: any) => (
                <div key={r.id} className="rounded-control border border-line bg-glass-1 px-3 py-2 text-sm">
                  <div className="flex items-center justify-between gap-3"><span className="font-medium text-fg">{r.name}</span><span className="text-fg-3">{r.enabled ? "enabled" : "disabled"}</span></div>
                  <p className="mt-1 text-xs text-fg-3">{r.scope} ? {r.type} ? {r.action}</p>
                </div>
              ))}
            </div>
          </GlassCard>

          <GlassCard className="p-5">
            <h2 className="text-base font-semibold text-fg">API keys</h2>
            <div className="mt-4 space-y-2">
              {apiKeys.length === 0 ? <EmptyState title="No API keys" description="API keys created for this organization will appear here." /> : apiKeys.map((k: any) => (
                <div key={k.id} className="rounded-control border border-line bg-glass-1 px-3 py-2 text-sm">
                  <div className="flex items-center justify-between gap-3"><span className="font-medium text-fg">{k.name}</span><span className="text-fg-3">{k.revoked_at ? "revoked" : "active"}</span></div>
                  <p className="mt-1 text-xs text-fg-3">Prefix: {k.prefix || "?"}</p>
                </div>
              ))}
            </div>
          </GlassCard>
        </div>
      )}
    </div>
  );
}
