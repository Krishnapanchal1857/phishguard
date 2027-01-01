"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { scanQrImage } from "@/lib/api/endpoints";

export default function QrScannerPage() {
  const router = useRouter();
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!file) return;
    setError(null); setPending(true);
    try {
      const result = await scanQrImage(file);
      router.push(`/investigations/${result.investigation.id}`);
    } catch (err) { setError(err instanceof Error ? err.message : "Scan failed."); }
    finally { setPending(false); }
  }

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Scanner</p>
        <h1 className="type-h1 mt-2 text-fg">QR scanner</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Upload a QR image. Decoding happens in a bounded sandbox and the decoded payload is analyzed as evidence.</p>
      </div>
      <GlassCard className="p-6">
        <form className="space-y-4" onSubmit={onSubmit}>
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium text-fg">QR image (PNG/JPG/WebP)</span>
            <input className="block w-full text-sm text-fg" type="file" accept="image/png,image/jpeg,image/webp" onChange={(e) => setFile(e.target.files?.[0] ?? null)} required />
          </label>
          {error ? <p role="alert" className="text-sm text-[var(--danger-text)]">{error}</p> : null}
          <GlassButton type="submit" variant="primary" loading={pending} disabled={pending || !file}>Start investigation</GlassButton>
        </form>
      </GlassCard>
    </div>
  );
}
