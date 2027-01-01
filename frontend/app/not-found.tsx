import Link from "next/link";
import { Compass, Home } from "lucide-react";

export default function NotFound() {
  return (
    <div className="flex min-h-dvh items-center justify-center px-4 py-12">
      <div className="glass-1 w-full max-w-lg rounded-card p-6 text-center sm:p-8">
        <span className="mx-auto inline-flex h-12 w-12 items-center justify-center rounded-full border border-line bg-glass-2 text-accent-text">
          <Compass aria-hidden="true" className="h-5 w-5" />
        </span>
        <p className="mt-4 text-xs font-semibold tracking-wider text-fg-3">404</p>
        <h1 className="type-h2 mt-1 text-fg">We couldn&apos;t find that page</h1>
        <p className="prose-readable mx-auto mt-2 max-w-[46ch] text-sm leading-6 text-fg-2">
          The address may be mistyped, or the item may have been removed or belong to a different organization. No
          placeholder data is shown in its place.
        </p>
        <div className="mt-6 flex flex-col justify-center gap-2 sm:flex-row">
          <Link
            href="/overview"
            className="inline-flex min-h-11 items-center justify-center gap-2 rounded-control bg-accent px-5 text-sm font-semibold text-on-accent hover:brightness-110 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          >
            Go to Overview
          </Link>
          <Link
            href="/"
            className="inline-flex min-h-11 items-center justify-center gap-2 rounded-control border border-line-strong bg-glass-1 px-5 text-sm font-medium text-fg hover:bg-glass-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          >
            <Home aria-hidden="true" className="h-4 w-4" />
            Home
          </Link>
        </div>
      </div>
    </div>
  );
}
