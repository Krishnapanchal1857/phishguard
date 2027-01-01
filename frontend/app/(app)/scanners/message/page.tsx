"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { GlassInput } from "@/components/glass/glass-input";
import { scanMessage } from "@/lib/api/endpoints";

export default function MessageScannerPage() {
  const router = useRouter();
  const [text, setText] = useState("");
  const [channel, setChannel] = useState<"sms" | "whatsapp" | "rcs" | "other">("sms");
  const [senderHint, setSenderHint] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      const result = await scanMessage({ text, channel, sender_hint: senderHint.trim() || undefined });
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
        <h1 className="type-h1 mt-2 text-fg">Message scanner</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Analyze SMS/WhatsApp/RCS messages for phishing, payment fraud, and social-engineering signals.</p>
      </div>
      <GlassCard className="p-6">
        <form className="space-y-4" onSubmit={onSubmit}>
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium text-fg">Channel</span>
            <select className="glass-input w-full rounded-control px-3 py-2 text-sm text-fg" value={channel} onChange={(e) => setChannel(e.target.value as any)}>
              <option value="sms">SMS</option>
              <option value="whatsapp">WhatsApp</option>
              <option value="rcs">RCS</option>
              <option value="other">Other</option>
            </select>
          </label>
          <GlassInput label="Sender hint (optional)" value={senderHint} onChange={(e) => setSenderHint(e.target.value)} placeholder="+91..., sender name, or short code" />
          <label className="block">
            <span className="mb-1.5 block text-sm font-medium text-fg">Message text</span>
            <textarea className="glass-input min-h-40 w-full rounded-control px-3 py-2 text-sm text-fg" value={text} onChange={(e) => setText(e.target.value)} required />
          </label>
          {error ? <p role="alert" className="text-sm text-[var(--danger-text)]">{error}</p> : null}
          <GlassButton type="submit" variant="primary" loading={pending} disabled={pending}>Start investigation</GlassButton>
        </form>
      </GlassCard>
    </div>
  );
}
