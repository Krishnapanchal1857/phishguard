import { GlassCard } from "@/components/glass/glass-card";

const TIPS = [
  { title: "Check the real destination", body: "Inspect the full URL/domain before clicking. Lookalikes and extra subdomains are common phishing tricks." },
  { title: "Do not share OTPs or passwords", body: "Legitimate services and banks do not ask for OTPs, passwords, or remote access over unexpected messages." },
  { title: "Verify urgent requests", body: "Treat urgency, threats, and payment requests as a signal to verify through an official channel." },
  { title: "Report suspicious messages", body: "Use the scanner to preserve evidence and notify your security team before deleting the message." },
];

export default function AwarenessPage() {
  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Workspace</p>
        <h1 className="type-h1 mt-2 text-fg">Awareness center</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Practical guidance for spotting phishing and responding safely.</p>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        {TIPS.map((tip) => (
          <GlassCard key={tip.title} className="p-5">
            <h2 className="text-base font-semibold text-fg">{tip.title}</h2>
            <p className="mt-2 text-sm leading-6 text-fg-2">{tip.body}</p>
          </GlassCard>
        ))}
      </div>
    </div>
  );
}
