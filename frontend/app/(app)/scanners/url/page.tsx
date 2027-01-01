"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { GlassInput } from "@/components/glass/glass-input";
import { scanUrl } from "@/lib/api/endpoints";

export default function UrlScannerPage() {
  const router = useRouter();
  const [url, setUrl] = useState("");
  const [context, setContext] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      const result = await scanUrl({ url: url.trim(), context: context.trim() || undefined });
      router.push(`/investigations/${result.investigation.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan failed.");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Scanner</p>
        <h1 className="type-h1 mt-2 text-fg">URL scanner</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Submit a suspicious link for deterministic analysis. PhishGuard stores evidence, runs bounded checks, and never fabricates provider verdicts.</p>
      </div>
      <GlassCard className="p-6">
        <form className="space-y-4" onSubmit={onSubmit}>
          <GlassInput label="URL" placeholder="https://example.com/login" value={url} onChange={(e) => setUrl(e.target.value)} required />
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium text-fg">Context (optional)</span>
            <textarea className="glass-input min-h-28 w-full rounded-control px-3 py-2 text-sm text-fg" value={context} onChange={(e) => setContext(e.target.value)} placeholder="Where did you receive this link? What happened?" />
          </label>
          {error ? <p role="alert" className="text-sm text-[var(--danger-text)]">{error}</p> : null}
          <div className="flex gap-2">
            <GlassButton type="submit" variant="primary" loading={pending} disabled={pending}>Start investigation</GlassButton>
          </div>
        </form>
      </GlassCard>
    </div>
  );
}
