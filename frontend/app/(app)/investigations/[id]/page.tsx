"use client";

import { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { LoadingSkeleton } from "@/components/glass/loading-skeleton";
import { ErrorState } from "@/components/glass/error-state";
import { RiskIndicator } from "@/components/glass/risk-indicator";
import { getInvestigation, getInvestigationReport, getInvestigationStatus, listInvestigationEvidence } from "@/lib/api/endpoints";

export default function InvestigationDetailPage() {
  const params = useParams<{ id: string }>();
  const id = params.id;
  const [inv, setInv] = useState<any>(null);
  const [status, setStatus] = useState<any>(null);
  const [evidence, setEvidence] = useState<any[]>([]);
  const [report, setReport] = useState<any>(null);
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);

  async function load(all = true) {
    if (!id) return;
    if (all) setLoading(true);
    setError(null);
    try {
      const [invRes, statusRes, evRes] = await Promise.all([
        getInvestigation(id),
        getInvestigationStatus(id),
        listInvestigationEvidence(id, { limit: 100 }),
      ]);
      setInv(invRes);
      setStatus(statusRes);
      setEvidence(evRes.items || []);
      if (invRes?.report_available || invRes?.status === "completed") {
        try { setReport(await getInvestigationReport(id)); } catch { /* report may not be ready */ }
      }
    } catch (e) {
      setError(e);
    } finally {
      if (all) setLoading(false);
    }
  }

  useEffect(() => { void load(true); }, [id]);
  useEffect(() => {
    if (!inv) return;
    if (["completed", "failed", "cancelled"].includes(inv.status)) return;
    const t = setInterval(() => { void load(false); }, 3000);
    return () => clearInterval(t);
  }, [id, inv?.status]);

  if (loading) return <LoadingSkeleton variant="page" />;
  if (error) return <ErrorState error={error} onRetry={() => void load(true)} />;
  if (!inv) return null;

  const risk = inv.risk || report?.risk;
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Investigation</p>
          <h1 className="type-h1 mt-2 text-fg">{inv.title || inv.id}</h1>
          <p className="mt-2 text-sm text-fg-2">Status: <span className="font-medium text-fg">{inv.status}</span>{status?.current_phase ? ` · phase ${status.current_phase}` : ""}</p>
        </div>
        <div className="flex items-center gap-3">
          <RiskIndicator score={risk?.score ?? null} level={risk?.risk_level ?? null} provisional={risk?.provisional} />
          <GlassButton variant="secondary" onClick={() => void load(true)}>Refresh</GlassButton>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-3">
        <GlassCard className="p-5 lg:col-span-2">
          <h2 className="text-base font-semibold text-fg">Decision</h2>
          <p className="mt-3 text-sm leading-6 text-fg-2">{inv.decision?.summary || "No final decision yet. The report will appear when the investigation completes."}</p>
          {inv.decision?.limitations?.length ? (
            <div className="mt-4">
              <p className="text-xs font-semibold uppercase tracking-wide text-fg-3">Limitations</p>
              <ul className="mt-2 list-disc space-y-1 pl-5 text-sm text-fg-2">
                {inv.decision.limitations.map((item: string, i: number) => <li key={i}>{item}</li>)}
              </ul>
            </div>
          ) : null}
        </GlassCard>
        <GlassCard className="p-5">
          <h2 className="text-base font-semibold text-fg">Progress</h2>
          <dl className="mt-3 space-y-2 text-sm">
            <div className="flex justify-between gap-3"><dt className="text-fg-3">Phase</dt><dd className="text-fg">{status?.current_phase || "—"}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-fg-3">Plan round</dt><dd className="text-fg">{status?.plan_round ?? inv.plan_round ?? 0}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-fg-3">Evidence</dt><dd className="text-fg">{status?.evidence_count ?? evidence.length}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-fg-3">Tasks</dt><dd className="text-fg">{status?.task_counts ? Object.values(status.task_counts).reduce((a: number, b: any) => a + Number(b || 0), 0) : "—"}</dd></div>
            <div className="flex justify-between gap-3"><dt className="text-fg-3">Tool calls</dt><dd className="text-fg">{status?.tool_call_counts ? Object.values(status.tool_call_counts).reduce((a: number, b: any) => a + Number(b || 0), 0) : "—"}</dd></div>
          </dl>
        </GlassCard>
      </div>

      <GlassCard className="p-5">
        <h2 className="text-base font-semibold text-fg">Evidence ({evidence.length})</h2>
        <div className="mt-4 space-y-3">
          {evidence.length === 0 ? <p className="text-sm text-fg-3">No evidence recorded yet.</p> : evidence.map((item) => (
            <div key={item.id} className="rounded-control border border-line bg-glass-1 p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm font-medium text-fg">{item.title || item.evidence_type}</p>
                <span className="text-xs text-fg-3">{item.evidence_type}{item.category ? ` · ${item.category}` : ""}</span>
              </div>
              {item.summary ? <p className="mt-2 text-sm leading-6 text-fg-2">{item.summary}</p> : null}
              <p className="mt-2 text-xs text-fg-3">Source: {item.source_name || "unknown"}{item.reliability != null ? ` · reliability ${Math.round(item.reliability * 100)}%` : ""}</p>
            </div>
          ))}
        </div>
      </GlassCard>

      {report ? (
        <GlassCard className="p-5">
          <h2 className="text-base font-semibold text-fg">Report summary</h2>
          <p className="mt-2 text-sm text-fg-3">Generated at {report.generated_at || "—"}. Grounded in persisted evidence and deterministic risk.</p>
          <pre className="mt-4 max-h-[420px] overflow-auto rounded-control bg-[color:color-mix(in_srgb,var(--glass-2)_70%,transparent)] p-3 text-xs text-fg-2">{JSON.stringify(report, null, 2)}</pre>
        </GlassCard>
      ) : null}
    </div>
  );
}
