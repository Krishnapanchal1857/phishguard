import Link from "next/link";
import { GlassCard } from "@/components/glass/glass-card";

const links = [
  { href: "/admin/organization", title: "Organization", desc: "Profile and status." },
  { href: "/admin/members", title: "Members", desc: "Users and roles." },
  { href: "/admin/logs", title: "Audit logs", desc: "Security-relevant activity." },
  { href: "/settings", title: "Settings", desc: "Integrations, rules, API keys." },
];

export default function AdminPage() {
  return (
    <div className="space-y-6">
      <div>
        <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">Administration</p>
        <h1 className="type-h1 mt-2 text-fg">Admin</h1>
        <p className="mt-2 text-sm leading-6 text-fg-2">Manage organization access and configuration.</p>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        {links.map((l) => (
          <Link key={l.href} href={l.href}>
            <GlassCard className="p-5 hover:bg-glass-2">
              <h2 className="text-base font-semibold text-fg">{l.title}</h2>
              <p className="mt-2 text-sm text-fg-2">{l.desc}</p>
            </GlassCard>
          </Link>
        ))}
      </div>
    </div>
  );
}
