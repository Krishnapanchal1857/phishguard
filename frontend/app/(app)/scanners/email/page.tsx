"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { scanEmailFile } from "@/lib/api/endpoints";

export default function EmailScannerPage() {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    setError(null); setPending(true);
    try {
      const result = await scanEmailFile(file);
      router.push(`/investigations/${result.investigation.id}`);
    } catch (err) { setError(err instanceof Error ? err.message : "Scan failed."); }
    finally { setPending(false); }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Scanner</p>
        <h1 className="type-h1 mt-2 text-fg">Email scanner</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Upload a `.eml` file for header, content, link, and attachment analysis.</p>
      </div>
      <GlassCard className="p-6">
        <form className="space-y-4" onSubmit={onSubmit}>
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium text-fg">Email file (.eml)</span>
            <input className="block w-full text-sm text-fg" type="file" accept=".eml,message/rfc822" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
          </label>
          {error ? <p role="alert" className="text-sm text-[var(--danger-text)]">{error}</p> : null}
          <GlassButton type="submit" variant="primary" loading={pending} disabled={pending || !file}>Start investigation</GlassButton>
        </form>
      </GlassCard>
    </div>
  );
}
