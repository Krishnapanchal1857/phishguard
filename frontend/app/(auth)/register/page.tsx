"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { GlassInput } from "@/components/glass/glass-input";
import { registerAccount } from "@/lib/api/endpoints";
import { useAuth } from "@/lib/auth/auth-context";

export default function RegisterPage() {
  const router = useRouter();
  const { login } = useAuth();
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      const normalizedEmail = email.trim();
      const res = await registerAccount({ email: normalizedEmail, password, full_name: fullName.trim() });
      const needsVerification = (res as { verification_required?: boolean }).verification_required !== false;
      if (!needsVerification) {
        await login(normalizedEmail, password);
        router.replace("/overview");
        return;
      }
      const devToken = (res as { dev_verification_token?: string | null }).dev_verification_token;
      setDone(devToken ? `Account created. Local dev verification token: ${devToken}` : "Account created. Check your email for a verification link.");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Registration failed.");
    } finally {
      setPending(false);
    }
  }

  return (
    <GlassCard className="w-full p-6 sm:p-8">
      <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">PhishGuard AI</p>
      <h1 className="type-h2 mt-2 text-fg">Create account</h1>
      <p className="mt-2 text-sm leading-6 text-fg-2">Create a workspace account. Email verification may be required before full access.</p>
      <form className="mt-6 space-y-4" onSubmit={onSubmit}>
        <GlassInput label="Full name" value={fullName} onChange={(e) => setFullName(e.target.value)} required />
        <GlassInput label="Email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <GlassInput label="Password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        {error ? <p role="alert" className="text-sm text-[var(--danger-text)]">{error}</p> : null}
        {done ? <p role="status" className="text-sm text-[var(--safe-text)]">{done}</p> : null}
        <GlassButton type="submit" variant="primary" className="w-full" loading={pending} disabled={pending}>Create account</GlassButton>
      </form>
      <p className="mt-5 text-sm text-fg-3">Already have an account? <Link href="/login" className="text-accent-text hover:underline">Sign in</Link></p>
    </GlassCard>
  );
}
