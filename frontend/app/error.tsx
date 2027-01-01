"use client";

import { useEffect } from "react";
import Link from "next/link";
import { RefreshCw, TriangleAlert } from "lucide-react";

export default function GlobalRouteError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  useEffect(() => {
    // Surface the error for local debugging without exposing internals to the user.
    console.error("Unhandled route error", error);
  }, [error]);

  return (
    <div className="flex min-h-[70dvh] items-center justify-center px-4 py-12">
      <div role="alert" className="glass-1 w-full max-w-lg rounded-card p-6 text-center sm:p-8">
        <span className="mx-auto inline-flex h-12 w-12 items-center justify-center rounded-full border border-[color:color-mix(in_srgb,var(--critical)_36%,transparent)] bg-[var(--critical-soft)] text-[var(--critical-text)]">
          <TriangleAlert aria-hidden="true" className="h-5 w-5" />
        </span>
        <h1 className="type-h2 mt-4 text-fg">Something went wrong on this page</h1>
        <p className="prose-readable mx-auto mt-2 max-w-[48ch] text-sm leading-6 text-fg-2">
          The page couldn&apos;t be displayed. Your data is safe — nothing on screen was replaced with placeholder or
          stale content. Try again, or return to the Overview.
        </p>
        {error.digest ? (
          <p className="mt-3 text-xs text-fg-3">
            Error reference: <code className="mono rounded bg-glass-1 px-1.5 py-0.5">{error.digest}</code>
          </p>
        ) : null}
        <div className="mt-6 flex flex-col justify-center gap-2 sm:flex-row">
          <button
            type="button"
            onClick={reset}
            className="inline-flex min-h-11 items-center justify-center gap-2 rounded-control bg-accent px-5 text-sm font-semibold text-on-accent hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          >
            <RefreshCw aria-hidden="true" className="h-4 w-4" />
            Try again
          </button>
          <Link
            href="/overview"
            className="inline-flex min-h-11 items-center justify-center rounded-control border border-line-strong bg-glass-1 px-5 text-sm font-medium text-fg hover:bg-glass-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          >
            Go to Overview
          </Link>
        </div>
      </div>
    </div>
  );
}
