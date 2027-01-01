"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Bell, BellOff, CheckCheck, ChevronRight, CircleUser, KeyRound, LogOut, Menu, Palette, ShieldCheck, WifiOff } from "lucide-react";
import { cn } from "@/lib/cn";
import { useAuth } from "@/lib/auth/auth-context";
import { listNotifications, markAllNotificationsRead, markNotificationRead } from "@/lib/api/endpoints";
import { errorMessage } from "@/lib/api/errors";
import { formatDateTime, initials, safeInternalPath, statusLabel, timeAgo } from "@/lib/format";
import type { NotificationItem } from "@/lib/api/types";
import { GlassDropdown, type GlassDropdownEntry } from "@/components/glass/glass-dropdown";
import { GlassButton } from "@/components/glass/glass-button";
import { ThemeToggle } from "@/components/glass/theme-toggle";
import { useUnreadNotifications } from "@/lib/hooks/use-counts";
import { GlobalSearch } from "./global-search";
import { pageTitleFor } from "./nav-config";

export interface GlassNavbarProps {
  onOpenMobileNav: () => void;
  mobileNavOpen?: boolean;
  offline?: boolean;
  className?: string;
}

function NotificationPanel({ onUnreadChange }: { onUnreadChange: (count: number | null) => void }) {
  const router = useRouter();
  const [items, setItems] = useState<NotificationItem[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(() => {
    setLoading(true);
    listNotifications({ limit: 8 })
      .then((page) => {
        setItems(page.items);
        setError(null);
        onUnreadChange(page.items.filter((item) => !item.read).length);
      })
      .catch((err: unknown) => {
        setError(errorMessage(err));
        setItems(null);
      })
      .finally(() => setLoading(false));
  }, [onUnreadChange]);

  useEffect(() => {
    load();
  }, [load]);

  const markOne = (item: NotificationItem) => {
    setBusyId(item.id);
    markNotificationRead(item.id)
      .then(() => {
        setItems((previous) => (previous ?? []).map((entry) => (entry.id === item.id ? { ...entry, read: true } : entry)));
        onUnreadChange(null);
      })
      .catch((err: unknown) => setError(errorMessage(err)))
      .finally(() => setBusyId(null));
  };

  const markAll = () => {
    setBusyId("all");
    markAllNotificationsRead()
      .then(() => {
        setItems((previous) => (previous ?? []).map((entry) => ({ ...entry, read: true })));
        onUnreadChange(0);
      })
      .catch((err: unknown) => setError(errorMessage(err)))
      .finally(() => setBusyId(null));
  };

  const open = (item: NotificationItem) => {
    const href = item.link
      ? safeInternalPath(item.link, item.investigation_id ? `/investigations/${item.investigation_id}` : "/overview")
      : item.investigation_id
        ? `/investigations/${item.investigation_id}`
        : null;
    if (!item.read) markOne(item);
    if (href) router.push(href);
  };

  return (
    <div className="w-[min(360px,calc(100vw-40px))]">
      <div className="flex items-center justify-between gap-2 border-b border-line px-3 py-2.5">
        <p className="text-sm font-semibold text-fg">Notifications</p>
        <GlassButton
          variant="ghost"
          size="sm"
          onClick={markAll}
          loading={busyId === "all"}
          disabled={!items || items.every((item) => item.read)}
          leftIcon={<CheckCheck aria-hidden="true" className="h-4 w-4" />}
        >
          Mark all read
        </GlassButton>
      </div>
      {error ? (
        <p role="alert" className="mx-3 mt-2 rounded-control border border-[color:color-mix(in_srgb,var(--critical)_35%,transparent)] bg-[var(--critical-soft)] px-2.5 py-2 text-xs text-[var(--critical-text)]">
          {error}
        </p>
      ) : null}
      <div className="max-h-[50dvh] overflow-y-auto overscroll-contain p-1.5">
        {loading && !items ? (
          <div role="status" aria-busy="true" className="space-y-2 p-2">
            <span className="sr-only">Loading notifications…</span>
            {[0, 1, 2].map((index) => (
              <div key={index} className="skeleton-block h-12 rounded-control" />
            ))}
          </div>
        ) : items && items.length === 0 ? (
          <div className="flex flex-col items-center gap-1.5 px-3 py-7 text-center">
            <BellOff aria-hidden="true" className="h-5 w-5 text-fg-3" />
            <p className="text-sm font-medium text-fg">You&apos;re all caught up</p>
            <p className="text-xs leading-5 text-fg-3">Approval requests, incident updates and finished investigations appear here.</p>
          </div>
        ) : (
          <ul className="flex flex-col gap-0.5">
            {(items ?? []).map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => open(item)}
                  disabled={busyId === item.id}
                  className={cn(
                    "flex w-full items-start gap-2.5 rounded-control px-2.5 py-2 text-left hover:bg-glass-2 focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)]",
                    !item.read && "bg-accent-soft/60",
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn("mt-1.5 h-2 w-2 shrink-0 rounded-full", item.read ? "bg-transparent" : "bg-[var(--accent)]")}
                  />
                  <span className="min-w-0 flex-1">
                    <span className="flex items-start justify-between gap-2">
                      <span className={cn("line-clamp-2 text-[13px] text-fg", !item.read && "font-semibold")}>{item.title ?? "Notification"}</span>
                      {!item.read ? <span className="sr-only">Unread</span> : null}
                    </span>
                    {item.body ?? item.message ? <span className="mt-0.5 line-clamp-2 block text-xs leading-5 text-fg-2">{item.body ?? item.message}</span> : null}
                    <span className="mt-1 block text-[11px] text-fg-3" title={formatDateTime(item.created_at)}>
                      {item.severity || item.type ? `${statusLabel(item.severity ?? item.type)} · ` : ""}
                      {timeAgo(item.created_at)}
                    </span>
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

/**
 * Top bar: mobile nav trigger, breadcrumbs, global search (Ctrl/⌘+K), theme toggle,
 * notifications and the user menu. Offline state is announced in a banner slot below.
 */
export function GlassNavbar({ onOpenMobileNav, mobileNavOpen = false, offline = false, className }: GlassNavbarProps) {
  const pathname = usePathname();
  const router = useRouter();
  const { user, logout } = useAuth();
  const { count, setCount, reload } = useUnreadNotifications(true);
  const [signingOut, setSigningOut] = useState(false);
  const title = pageTitleFor(pathname);
  const displayName = user?.full_name ?? user?.fullName ?? user?.display_name ?? user?.email ?? "Account";

  const onSignOut = async () => {
    setSigningOut(true);
    await logout();
    router.replace("/login");
  };

  const userEntries: GlassDropdownEntry[] = [
    {
      key: "mfa",
      label: "Security & MFA",
      description: "Step-up verification and authenticator app",
      icon: KeyRound,
      onSelect: () => router.push("/mfa"),
    },
    {
      key: "appearance",
      label: "Appearance",
      description: "Theme, visual effects and density",
      icon: Palette,
      onSelect: () => router.push("/settings?tab=appearance"),
    },
    { type: "separator", key: "sep" },
    {
      key: "signout",
      label: signingOut ? "Signing out…" : "Sign out",
      icon: LogOut,
      danger: true,
      disabled: signingOut,
      onSelect: () => void onSignOut(),
    },
  ];

  return (
    <>
      <header className={cn("glass-navbar sticky top-0 z-[var(--z-navbar)] border-b border-line", className)}>
        <div className="flex h-16 items-center gap-2 px-3 sm:gap-3 sm:px-4 lg:px-6">
          <button
            type="button"
            onClick={onOpenMobileNav}
            aria-label="Open navigation menu"
            aria-expanded={mobileNavOpen}
            aria-controls="mobile-nav-drawer"
            className="inline-flex h-11 w-11 shrink-0 items-center justify-center rounded-control text-fg-2 hover:bg-glass-1 hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)] lg:hidden"
          >
            <Menu aria-hidden="true" className="h-5 w-5" />
          </button>

          <Link href="/overview" className="inline-flex items-center gap-2 lg:hidden" aria-label="PhishGuard AI — overview">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-[10px] bg-accent text-on-accent">
              <ShieldCheck aria-hidden="true" className="h-4 w-4" />
            </span>
          </Link>

          <nav aria-label="Breadcrumb" className="hidden min-w-0 items-center gap-1.5 text-sm lg:flex">
            <Link href="/overview" className="rounded-sm text-fg-3 hover:text-fg hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]">
              Workspace
            </Link>
            <ChevronRight aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-fg-3" />
            <span aria-current="page" className="truncate font-semibold text-fg">
              {title}
            </span>
          </nav>
          <p className="min-w-0 flex-1 truncate text-sm font-semibold text-fg lg:hidden" aria-hidden="true">
            {title}
          </p>

          <div className="ml-auto flex items-center gap-0.5 sm:gap-1.5">
            <GlobalSearch />
            <ThemeToggle />

            <GlassDropdown
              trigger={<Bell aria-hidden="true" className="h-[18px] w-[18px]" />}
              triggerAriaLabel={count && count > 0 ? `Notifications, ${count} unread` : "Notifications"}
              triggerClassName="relative h-10 w-10 px-0"
              align="end"
              width={360}
              menuLabel="Notifications"
              children={() => <NotificationPanel onUnreadChange={(next) => (next === null ? reload() : setCount(next))} />}
            />
            {count !== null && count > 0 ? (
              <span className="tabular pointer-events-none -ml-3 -mt-4 inline-flex h-5 min-w-5 items-center justify-center rounded-full bg-[var(--critical)] px-1 text-[11px] font-bold leading-none text-white shadow-[var(--shadow-sm)]" aria-hidden="true">
                {count > 99 ? "99+" : count}
              </span>
            ) : null}

            <GlassDropdown
              trigger={<CircleUser aria-hidden="true" className="h-[18px] w-[18px]" />}
              triggerAriaLabel={`Account menu for ${displayName}`}
              triggerClassName="h-10 w-10 px-0"
              align="end"
              width={256}
              items={userEntries}
              menuLabel="Account menu"
              header={
                <div className="flex items-center gap-2.5">
                  <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full bg-accent-soft text-xs font-bold text-accent-text">
                    {initials(user?.full_name ?? user?.fullName ?? user?.display_name, user?.email)}
                  </span>
                  <span className="min-w-0">
                    <span className="block truncate text-sm font-semibold text-fg">{displayName}</span>
                    <span className="block truncate text-xs text-fg-3">{user?.email}</span>
                  </span>
                </div>
              }
            />
          </div>
        </div>

        {offline ? (
          <div role="status" className="flex items-center justify-center gap-2 border-t border-[color:color-mix(in_srgb,var(--warning)_35%,transparent)] bg-[var(--warning-soft)] px-4 py-2 text-[13px] font-medium text-[var(--warning-text)]">
            <WifiOff aria-hidden="true" className="h-4 w-4 shrink-0" />
            You&apos;re offline. Items already on screen may be out of date, and actions will fail until the connection returns.
          </div>
        ) : null}
      </header>
    </>
  );
}
