"use client";

import { useState } from "react";
import Link from "next/link";
import { Menu, ShieldCheck } from "lucide-react";
import { GlassButton } from "@/components/glass/glass-button";
import { GlassDrawer } from "@/components/glass/glass-drawer";

const LINKS = [
  { href: "#capabilities", label: "Capabilities" },
  { href: "#how-it-works", label: "How it works" },
  { href: "#security", label: "Security" },
  { href: "#learn", label: "Learn" },
];

/** Sticky public header: inline anchors on desktop, menu sheet with full-width CTAs on mobile. */
export function LandingHeader() {
  const [open, setOpen] = useState(false);
  return (
    <header className="glass-navbar sticky top-0 z-[var(--z-navbar)] border-b border-line">
      <div className="mx-auto flex h-16 w-full max-w-[1200px] items-center gap-3 px-4 sm:px-6">
        <Link href="/" className="inline-flex items-center gap-2.5 rounded-control focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]" aria-label="PhishGuard AI home">
          <span className="inline-flex h-9 w-9 items-center justify-center rounded-[12px] bg-accent text-on-accent shadow-[var(--shadow-sm)]">
            <ShieldCheck aria-hidden="true" className="h-5 w-5" />
          </span>
          <span className="text-[15px] font-bold tracking-tight text-fg">PhishGuard AI</span>
        </Link>

        <nav aria-label="Landing sections" className="ml-6 hidden items-center gap-1 md:flex">
          {LINKS.map((link) => (
            <a
              key={link.href}
              href={link.href}
              className="rounded-control px-3 py-2 text-sm font-medium text-fg-2 hover:bg-glass-1 hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
            >
              {link.label}
            </a>
          ))}
        </nav>

        <div className="ml-auto hidden items-center gap-2 md:flex">
          <Link href="/login" className="inline-flex min-h-10 items-center rounded-control px-4 text-sm font-medium text-fg-2 hover:bg-glass-1 hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]">
            Sign in
          </Link>
          <Link
            href="/register"
            className="inline-flex min-h-10 items-center rounded-control bg-accent px-4 text-sm font-semibold text-on-accent shadow-[var(--shadow-sm)] hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          >
            Create account
          </Link>
        </div>

        <div className="ml-auto flex items-center gap-2 md:hidden">
          <Link href="/login" className="inline-flex min-h-11 items-center rounded-control px-3 text-sm font-medium text-fg-2 hover:bg-glass-1">
            Sign in
          </Link>
          <button
            type="button"
            onClick={() => setOpen(true)}
            aria-label="Open menu"
            aria-haspopup="dialog"
            aria-expanded={open}
            className="inline-flex h-11 w-11 items-center justify-center rounded-control text-fg-2 hover:bg-glass-1 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          >
            <Menu aria-hidden="true" className="h-5 w-5" />
          </button>
        </div>
      </div>

      <GlassDrawer open={open} onClose={() => setOpen(false)} title="Menu" width={360}>
        <nav aria-label="Landing sections" className="flex flex-col gap-1">
          {LINKS.map((link) => (
            <a
              key={link.href}
              href={link.href}
              onClick={() => setOpen(false)}
              className="flex min-h-12 items-center rounded-control px-3 text-base font-medium text-fg hover:bg-glass-1"
            >
              {link.label}
            </a>
          ))}
        </nav>
        <div className="mt-5 flex flex-col gap-2.5 border-t border-line pt-5">
          <Link href="/register" onClick={() => setOpen(false)} className="inline-flex min-h-12 w-full items-center justify-center rounded-control bg-accent px-4 text-sm font-semibold text-on-accent">
            Create account
          </Link>
          <Link href="/login" onClick={() => setOpen(false)} className="inline-flex min-h-12 w-full items-center justify-center rounded-control border border-line-strong bg-glass-1 px-4 text-sm font-medium text-fg">
            Sign in
          </Link>
        </div>
      </GlassDrawer>
    </header>
  );
}
