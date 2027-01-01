"use client";

import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { ArrowRight, CornerDownLeft, FileSearch, LoaderCircle, Search, ShieldAlert } from "lucide-react";
import { cn } from "@/lib/cn";
import { listInvestigations } from "@/lib/api/endpoints";
import { formatDateTime, statusLabel, statusTone } from "@/lib/format";
import { useAuth } from "@/lib/auth/auth-context";
import { useOrg } from "@/lib/org/org-context";
import { GlassBadge } from "@/components/glass/glass-badge";
import { GlassModal } from "@/components/glass/glass-modal";
import { BOTTOM_NAV_ITEMS, MOBILE_MORE_ITEMS, NAV_GROUPS, SCANNER_ITEMS, type NavItem } from "./nav-config";

interface SearchEntry {
  id: string;
  kind: "page" | "investigation";
  label: string;
  sublabel?: string;
  href: string;
  group: string;
  icon?: React.ComponentType<{ className?: string; "aria-hidden"?: boolean | "true" }>;
  badge?: { label: string; tone: ReturnType<typeof statusTone> };
}

const EXTRA_PAGES: Array<{ href: string; label: string; group: string; icon: React.ComponentType<{ className?: string }> }> = [
  { href: "/overview", label: "Overview", group: "Pages", icon: Search },
  { href: "/history", label: "Scan history", group: "Pages", icon: Search },
  { href: "/awareness", label: "Awareness center", group: "Pages", icon: Search },
  { href: "/settings", label: "Settings — integrations, rules, API keys", group: "Pages", icon: Search },
  { href: "/mfa", label: "Multi-factor authentication", group: "Pages", icon: ShieldAlert },
];

function canSee(item: Pick<NavItem, "anyOf">, canAny: (permissions: NonNullable<NavItem["anyOf"]>) => boolean): boolean {
  return !item.anyOf || item.anyOf.length === 0 || canAny(item.anyOf);
}

/**
 * Command palette (Ctrl/⌘+K) with static page links and — when the organization has
 * investigations — a debounced server search over GET /investigations?q=… . Results respect
 * role permissions; nothing is pre-filled with fake entries.
 */
export function GlobalSearch() {
  const router = useRouter();
  const { canAny, orgId } = useOrg();
  const { status } = useAuth();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const [results, setResults] = useState<SearchEntry[]>([]);
  const [searching, setSearching] = useState(false);
  const [searchError, setSearchError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const listId = useId();
  const optionPrefix = useId().replace(/[:]/g, "");

  // Global keyboard shortcut.
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen((previous) => !previous);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (!open) {
      setQuery("");
      setSearchError(null);
      setActiveIndex(0);
    }
  }, [open]);

  const pageEntries = useMemo<SearchEntry[]>(() => {
    const entries: SearchEntry[] = [];
    const seen = new Set<string>();
    const push = (href: string, label: string, group: string, description?: string) => {
      if (seen.has(href)) return;
      seen.add(href);
      entries.push({ id: `page-${href}`, kind: "page", label, sublabel: description, href, group });
    };
    for (const group of NAV_GROUPS) {
      for (const item of group.items) {
        if (canSee(item, canAny)) push(item.href, item.label, "Pages", item.description);
      }
    }
    for (const scanner of SCANNER_ITEMS) push(scanner.href, scanner.label, "Scanners", scanner.description);
    for (const item of MOBILE_MORE_ITEMS) if (canSee(item, canAny)) push(item.href, item.label, "Pages");
    for (const item of BOTTOM_NAV_ITEMS) if (canSee(item, canAny)) push(item.href, item.label, "Pages");
    for (const extra of EXTRA_PAGES) push(extra.href, extra.label, extra.group);
    push("/intelligence/campaigns", "Campaigns", "Pages", "Grouped indicators and linked investigations");
    return entries;
  }, [canAny]);

  const normalizedQuery = query.trim().toLowerCase();

  const filteredPages = useMemo(() => {
    if (!normalizedQuery) return pageEntries;
    const terms = normalizedQuery.split(/\s+/).filter(Boolean);
    return pageEntries.filter((entry) => {
      const haystack = `${entry.label} ${entry.sublabel ?? ""} ${entry.href}`.toLowerCase();
      return terms.every((term) => haystack.includes(term));
    });
  }, [pageEntries, normalizedQuery]);

  // Debounced server search for investigations.
  useEffect(() => {
    if (!open || normalizedQuery.length < 2 || status !== "authenticated" || !orgId) {
      setResults([]);
      setSearching(false);
      setSearchError(null);
      return;
    }
    let cancelled = false;
    setSearching(true);
    const timer = setTimeout(() => {
      listInvestigations({ q: normalizedQuery, limit: 6 })
        .then((page) => {
          if (cancelled) return;
          setResults(
            page.items.slice(0, 6).map((investigation) => ({
              id: `inv-${investigation.id}`,
              kind: "investigation" as const,
              label: investigation.title ?? `Investigation ${investigation.id.slice(0, 8)}`,
              sublabel: `${investigation.artifact_type ? `${investigation.artifact_type.toUpperCase()} · ` : ""}${formatDateTime(investigation.created_at)}`,
              href: `/investigations/${investigation.id}`,
              group: "Investigations",
              badge: {
                label: statusLabel(investigation.status),
                tone: statusTone(investigation.status),
              },
              icon: FileSearch,
            })),
          );
          setSearchError(null);
        })
        .catch((error: unknown) => {
          if (cancelled) return;
          setResults([]);
          setSearchError(error instanceof Error ? error.message : "Search is unavailable right now.");
        })
        .finally(() => {
          if (!cancelled) setSearching(false);
        });
    }, 280);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [open, normalizedQuery, status, orgId]);

  const flatEntries = useMemo(() => {
    const pageSlice = filteredPages.slice(0, normalizedQuery ? 10 : 8);
    return [...pageSlice, ...results];
  }, [filteredPages, results, normalizedQuery]);

  useEffect(() => {
    setActiveIndex(0);
  }, [normalizedQuery, results.length]);

  const go = useCallback(
    (href: string) => {
      setOpen(false);
      router.push(href);
    },
    [router],
  );

  const grouped = useMemo(() => {
    const groups: Array<{ group: string; entries: Array<{ entry: SearchEntry; index: number }> }> = [];
    flatEntries.forEach((entry, index) => {
      const last = groups[groups.length - 1];
      if (last && last.group === entry.group) last.entries.push({ entry, index });
      else groups.push({ group: entry.group, entries: [{ entry, index }] });
    });
    return groups;
  }, [flatEntries]);

  const onInputKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      setActiveIndex((index) => (flatEntries.length === 0 ? 0 : (index + 1) % flatEntries.length));
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      setActiveIndex((index) => (flatEntries.length === 0 ? 0 : (index - 1 + flatEntries.length) % flatEntries.length));
    } else if (event.key === "Enter") {
      event.preventDefault();
      const entry = flatEntries[activeIndex];
      if (entry) go(entry.href);
    }
  };

  const activeEntry = flatEntries[activeIndex];

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Search pages and investigations"
        aria-keyshortcuts="Control+K Meta+K"
        className="hidden h-10 min-w-[200px] items-center gap-2 rounded-control border border-line bg-glass-1 px-3 text-left text-sm text-fg-3 transition-colors hover:border-line-strong hover:text-fg-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)] md:inline-flex lg:min-w-[260px]"
      >
        <Search aria-hidden="true" className="h-4 w-4 shrink-0" />
        <span className="flex-1 truncate">Search pages and investigations…</span>
        <kbd className="mono rounded border border-line bg-glass-2 px-1.5 py-0.5 text-[11px] leading-none text-fg-3">Ctrl K</kbd>
      </button>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Search"
        className="inline-flex h-10 w-10 items-center justify-center rounded-[10px] text-fg-2 hover:bg-glass-1 hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)] md:hidden"
      >
        <Search aria-hidden="true" className="h-[18px] w-[18px]" />
      </button>

      <GlassModal open={open} onClose={() => setOpen(false)} title="Search PhishGuard" size="md" hideCloseButton className="sm:max-w-[600px]">
        <div className="-mt-1">
          <div className="relative">
            <Search aria-hidden="true" className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-3" />
            <input
              ref={inputRef}
              data-autofocus
              type="text"
              role="combobox"
              aria-expanded="true"
              aria-controls={listId}
              aria-autocomplete="list"
              aria-activedescendant={activeEntry ? `${optionPrefix}-${activeIndex}` : undefined}
              aria-label="Search pages and investigations"
              placeholder="Type a page name, action, or investigation title…"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              onKeyDown={onInputKeyDown}
              autoComplete="off"
              spellCheck={false}
              className="field-control pl-10"
            />
            {searching ? (
              <LoaderCircle aria-hidden="true" className="spin absolute right-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-3" />
            ) : null}
          </div>

          <div id={listId} role="listbox" aria-label="Search results" className="mt-3 max-h-[56dvh] overflow-y-auto overscroll-contain pr-1">
            {flatEntries.length === 0 && !searching ? (
              <p className="rounded-control border border-dashed border-line px-4 py-6 text-center text-sm text-fg-2">
                {normalizedQuery ? (
                  <>
                    No pages match &ldquo;{query.trim()}&rdquo;{normalizedQuery.length >= 2 && !searchError ? " and no investigations were found." : "."}
                  </>
                ) : (
                  "No destinations available for your role."
                )}
              </p>
            ) : null}
            {searchError && normalizedQuery.length >= 2 ? (
              <p className="mb-2 rounded-control border border-line bg-glass-1 px-3 py-2 text-xs text-fg-3">
                Investigation search is unavailable right now. Page shortcuts still work.
              </p>
            ) : null}
            {grouped.map(({ group, entries }) => (
              <div key={group} className="mb-2 last:mb-0">
                <p className="px-2 pt-1.5 pb-1 text-xs font-semibold tracking-wide text-fg-3">{group}</p>
                {entries.map(({ entry, index }) => {
                  const Icon = entry.icon;
                  const selected = index === activeIndex;
                  return (
                    <button
                      key={entry.id}
                      id={`${optionPrefix}-${index}`}
                      type="button"
                      role="option"
                      aria-selected={selected}
                      tabIndex={-1}
                      onMouseEnter={() => setActiveIndex(index)}
                      onClick={() => go(entry.href)}
                      className={cn(
                        "flex min-h-11 w-full items-center gap-2.5 rounded-control px-2.5 py-2 text-left text-sm",
                        selected ? "bg-accent-soft text-fg" : "text-fg-2 hover:bg-glass-2",
                      )}
                    >
                      {Icon ? <Icon aria-hidden="true" className="h-4 w-4 shrink-0 text-fg-3" /> : <Search aria-hidden="true" className="h-4 w-4 shrink-0 text-fg-3" />}
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-medium text-fg">{entry.label}</span>
                        {entry.sublabel ? <span className="block truncate text-xs text-fg-3">{entry.sublabel}</span> : null}
                      </span>
                      {entry.badge ? (
                        <GlassBadge tone={entry.badge.tone} size="sm">
                          {entry.badge.label}
                        </GlassBadge>
                      ) : null}
                      {selected ? <ArrowRight aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-fg-3" /> : null}
                    </button>
                  );
                })}
              </div>
            ))}
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line pt-3 text-xs text-fg-3">
            <span className="inline-flex items-center gap-1">
              <kbd className="mono rounded border border-line bg-glass-2 px-1.5 py-0.5">↑</kbd>
              <kbd className="mono rounded border border-line bg-glass-2 px-1.5 py-0.5">↓</kbd>
              to move
            </span>
            <span className="inline-flex items-center gap-1">
              <kbd className="mono rounded border border-line bg-glass-2 px-1.5 py-0.5">
                <CornerDownLeft aria-hidden="true" className="inline h-3 w-3" />
              </kbd>
              to open
            </span>
            <span className="inline-flex items-center gap-1">
              <kbd className="mono rounded border border-line bg-glass-2 px-1.5 py-0.5">Esc</kbd>
              to close
            </span>
          </div>
        </div>
      </GlassModal>
    </>
  );
}
