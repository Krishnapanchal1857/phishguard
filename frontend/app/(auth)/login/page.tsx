"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { GlassCard } from "@/components/glass/glass-card";
import { GlassButton } from "@/components/glass/glass-button";
import { GlassInput } from "@/components/glass/glass-input";
import { useAuth } from "@/lib/auth/auth-context";

export default function LoginPage() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const next = searchParams.get("next") || "/overview";
  const { status, login } = useAuth();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  useEffect(() => {
    if (status === "authenticated") router.replace(next);
  }, [status, router, next]);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setPending(true);
    try {
      await login(email.trim(), password);
      router.replace(next);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Sign-in failed.";
      setError(message);
    } finally {
      setPending(false);
    }
  }

  return (
    <GlassCard className="w-full p-6 sm:p-8">
      <p className="text-xs font-semibold uppercase tracking-[0.18em] text-accent-text">PhishGuard AI</p>
      <h1 className="type-h2 mt-2 text-fg">Sign in</h1>
      <p className="mt-2 text-sm leading-6 text-fg-2">Use your work account to access investigations, approvals, and security signals.</p>

      <form className="mt-6 space-y-4" onSubmit={onSubmit}>
        <GlassInput label="Email" type="email" autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
        <GlassInput label="Password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        {error ? <p role="alert" className="text-sm text-[var(--danger-text)]">{error}</p> : null}
        <GlassButton type="submit" variant="primary" className="w-full" loading={pending} disabled={pending}>
          Sign in
        </GlassButton>
      </form>

      <div className="mt-5 flex items-center justify-between gap-3 text-sm">
        <Link href="/register" className="text-accent-text hover:underline">Create account</Link>
        <Link href="/forgot-password" className="text-fg-3 hover:text-fg hover:underline">Forgot password?</Link>
      </div>
    </GlassCard>
  );
}
