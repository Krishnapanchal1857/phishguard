"use client";

import { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { Ellipsis, LogOut, Moon, Sun } from "lucide-react";
import { cn } from "@/lib/cn";
import { useAuth } from "@/lib/auth/auth-context";
import { useOrg } from "@/lib/org/org-context";
import { useTheme } from "@/lib/theme/theme-context";
import { usePendingApprovalCount } from "@/lib/hooks/use-counts";
import { GlassDrawer } from "@/components/glass/glass-drawer";
import { GlassButton } from "@/components/glass/glass-button";
import { GlassSidebar } from "./glass-sidebar";
import { GlassNavbar } from "./glass-navbar";
import { BOTTOM_NAV_ITEMS, MOBILE_MORE_ITEMS, isNavItemActive } from "./nav-config";
import { OrgSwitcher } from "./org-switcher";

const COLLAPSE_KEY = "phishguard.sidebarCollapsed";
const UNAUTHENTICATED_VIEWS = new Set(["/login", "/register", "/forgot-password", "/reset-password", "/verify-email"]);

function ShellLoading() {
  return (
    <div className="flex min-h-dvh" role="status" aria-busy="true">
      <span className="sr-only">Loading your workspace…</span>
      <div className="glass-sidebar hidden w-[264px] shrink-0 lg:block" aria-hidden="true">
        <div className="p-4">
          <div className="skeleton-block h-9 w-40" />
          <div className="mt-4 skeleton-block h-11 w-full rounded-control" />
          <div className="mt-6 space-y-2.5">
            {Array.from({ length: 8 }).map((_, index) => (
              <div key={index} className="skeleton-block h-9 w-full rounded-control" />
            ))}
          </div>
        </div>
      </div>
      <div className="min-w-0 flex-1" aria-hidden="true">
        <div className="glass-navbar h-16 border-b border-line" />
        <div className="mx-auto w-full max-w-[1440px] space-y-6 p-4 sm:p-6 lg:p-8">
          <div className="skeleton-block h-8 w-56" />
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            {Array.from({ length: 4 }).map((_, index) => (
              <div key={index} className="glass-1 rounded-card p-4">
                <div className="skeleton-block h-3 w-24" />
                <div className="mt-3 skeleton-block h-8 w-16" />
              </div>
            ))}
          </div>
          <div className="glass-1 rounded-card p-5">
            <div className="skeleton-block h-5 w-44" />
            <div className="mt-4 skeleton-block h-48 w-full" />
          </div>
        </div>
      </div>
    </div>
  );
}

function NoOrganization({ onSignOut }: { onSignOut: () => void }) {
  const { user } = useAuth();
  return (
    <div className="mx-auto flex min-h-[60dvh] max-w-xl flex-col items-center justify-center px-4 py-10 text-center">
      <div className="glass-1 w-full rounded-card p-6 sm:p-8">
        <h1 className="type-h2 text-fg">Your account isn&apos;t in an organization yet</h1>
        <p className="prose-readable mx-auto mt-2 max-w-[52ch] text-sm leading-6 text-fg-2">
          Signed in as <span className="font-medium text-fg">{user?.email}</span>. PhishGuard works inside an organization —
          accept an invitation from your admin, or verify your email address so your personal workspace is created.
        </p>
        <div className="mt-5 flex flex-wrap justify-center gap-2">
          <Link href="/verify-email" className="inline-flex min-h-10 items-center justify-center rounded-control bg-accent px-4 text-sm font-semibold text-on-accent hover:brightness-110">
            Verify email
          </Link>
          <GlassButton variant="secondary" onClick={onSignOut}>
            Sign out
          </GlassButton>
        </div>
      </div>
    </div>
  );
}

/**
 * Authenticated application frame: skip target, desktop sidebar, navbar, content region,
 * mobile bottom navigation and drawers. Handles loading, session-expired redirect,
 * service-unavailable and no-organization states honestly.
 */
export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const { status, sessionError, retryBootstrap, logout } = useAuth();
  const { hasOrg, canAny, can } = useOrg();
  const { theme, toggleTheme } = useTheme();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [offline, setOffline] = useState(false);
  const { count: pendingCount } = usePendingApprovalCount(status === "authenticated" && can("response.read"), pathname ?? "");

  useEffect(() => {
    try {
      setCollapsed(window.localStorage.getItem(COLLAPSE_KEY) === "true");
    } catch {
      // preference unavailable — default expanded
    }
  }, []);

  useEffect(() => {
    setMobileNavOpen(false);
    setMoreOpen(false);
  }, [pathname]);

  useEffect(() => {
    const update = () => setOffline(typeof navigator !== "undefined" && navigator.onLine === false);
    update();
    window.addEventListener("online", update);
    window.addEventListener("offline", update);
    return () => {
      window.removeEventListener("online", update);
      window.removeEventListener("offline", update);
    };
  }, []);

  const toggleCollapsed = useCallback(() => {
    setCollapsed((previous) => {
      const next = !previous;
      try {
        window.localStorage.setItem(COLLAPSE_KEY, String(next));
      } catch {
        // ignore
      }
      return next;
    });
  }, []);

  // Redirect signed-out users to /login, preserving where they were headed.
  useEffect(() => {
    if (status !== "unauthenticated") return;
    if (pathname && UNAUTHENTICATED_VIEWS.has(pathname)) return;
    const next = pathname || "/overview";
    router.replace(`/login?next=${encodeURIComponent(next)}`);
  }, [status, pathname, router]);

  if (status === "loading") return <ShellLoading />;

  if (status === "unavailable") {
    return (
      <div className="flex min-h-dvh items-center justify-center px-4">
        <div role="alert" className="glass-1 w-full max-w-lg rounded-card p-6 text-center sm:p-8">
          <p className="mx-auto inline-flex h-12 w-12 items-center justify-center rounded-full border border-[color:color-mix(in_srgb,var(--critical)_36%,transparent)] bg-[var(--critical-soft)] text-[var(--critical-text)]">
            <span className="text-xl font-bold" aria-hidden="true">!</span>
          </p>
          <h1 className="type-h2 mt-4 text-fg">We couldn&apos;t check your session</h1>
          <p className="prose-readable mx-auto mt-2 max-w-[50ch] text-sm leading-6 text-fg-2">
            {sessionError?.detail ?? "PhishGuard can't reach the API right now to restore your session. Nothing is being shown in place of real data."}
          </p>
          {sessionError?.requestId ? (
            <p className="mt-2 text-xs text-fg-3">
              Request ID: <code className="mono rounded bg-glass-1 px-1.5 py-0.5">{sessionError.requestId}</code>
            </p>
          ) : null}
          <div className="mt-5 flex justify-center">
            <GlassButton variant="primary" onClick={retryBootstrap}>
              Try again
            </GlassButton>
          </div>
        </div>
      </div>
    );
  }

  if (status === "unauthenticated") return <ShellLoading />;

  const sidebarWidth = collapsed ? "lg:pl-20" : "lg:pl-[264px]";

  return (
    <div className="relative min-h-dvh">
      <a href="#main" className="skip-link">
        Skip to main content
      </a>

      {/* Desktop sidebar */}
      <aside
        className={cn(
          "glass-sidebar fixed inset-y-0 left-0 z-40 hidden flex-col border-r border-line transition-[width] duration-150 lg:flex",
          collapsed ? "w-20" : "w-[264px]",
        )}
        aria-label="Sidebar"
      >
        <GlassSidebar collapsed={collapsed} onToggleCollapsed={toggleCollapsed} variant="desktop" />
      </aside>

      <div className={cn("flex min-h-dvh min-w-0 flex-col", sidebarWidth)}>
        <GlassNavbar onOpenMobileNav={() => setMobileNavOpen(true)} mobileNavOpen={mobileNavOpen} offline={offline} />
        <main id="main" tabIndex={-1} className="min-w-0 flex-1 px-4 pt-5 pb-[calc(var(--bottomnav-h)+env(safe-area-inset-bottom)+28px)] outline-none sm:px-6 sm:pt-6 md:pb-8 lg:px-8 lg:pt-8">
          <div className="mx-auto w-full max-w-[1440px]">
            {hasOrg ? children : <NoOrganization onSignOut={() => void logout().then(() => router.replace("/login"))} />}
          </div>
        </main>
      </div>

      {/* Mobile bottom navigation (< md) */}
      <nav
        aria-label="Primary mobile"
        className="glass-navbar fixed inset-x-0 bottom-0 z-[var(--z-navbar)] border-t border-line pb-[env(safe-area-inset-bottom)] md:hidden"
        style={{ minHeight: "var(--bottomnav-h)" }}
      >
        <ul className="grid h-[var(--bottomnav-h)] grid-cols-5">
          {BOTTOM_NAV_ITEMS.map((item) => {
            const active = isNavItemActive(pathname, item);
            const Icon = item.icon;
            const badge = item.href === "/approvals" && pendingCount !== null && pendingCount > 0 ? pendingCount : null;
            return (
              <li key={item.href}>
                <Link
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "relative flex h-full flex-col items-center justify-center gap-1 px-1 text-[11px] font-medium focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)]",
                    active ? "text-accent-text" : "text-fg-3 hover:text-fg",
                  )}
                >
                  <span className="relative">
                    <Icon aria-hidden="true" className="h-5 w-5" />
                    {badge ? (
                      <span className="tabular absolute -right-2.5 -top-1.5 inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-[var(--warning-soft)] px-1 text-[10px] font-bold leading-none text-[var(--warning-text)]">
                        {badge > 9 ? "9+" : badge}
                        <span className="sr-only"> pending approvals</span>
                      </span>
                    ) : null}
                  </span>
                  <span>{item.label}</span>
                </Link>
              </li>
            );
          })}
          <li>
            <button
              type="button"
              onClick={() => setMoreOpen(true)}
              aria-haspopup="dialog"
              aria-expanded={moreOpen}
              className="flex h-full w-full flex-col items-center justify-center gap-1 px-1 text-[11px] font-medium text-fg-3 hover:text-fg focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)]"
            >
              <Ellipsis aria-hidden="true" className="h-5 w-5" />
              <span>More</span>
            </button>
          </li>
        </ul>
      </nav>

      {/* Mobile navigation drawer */}
      <GlassDrawer open={mobileNavOpen} onClose={() => setMobileNavOpen(false)} title={<span className="sr-only">Navigation</span>} width={320}>
        <div className="-mx-5 -my-4 h-[calc(100%+2rem)] sm:-mx-6">
          <GlassSidebar variant="mobile" onNavigate={() => setMobileNavOpen(false)} />
        </div>
      </GlassDrawer>

      {/* Mobile "More" sheet */}
      <GlassDrawer open={moreOpen} onClose={() => setMoreOpen(false)} title="More" description="All sections available to your role" width={380}>
        <div className="flex flex-col gap-4">
          <OrgSwitcher />
          <nav aria-label="More sections">
            <ul className="flex flex-col gap-0.5">
              {MOBILE_MORE_ITEMS.filter((item) => !item.anyOf || canAny(item.anyOf)).map((item) => {
                const active = isNavItemActive(pathname, item);
                const Icon = item.icon;
                return (
                  <li key={item.href}>
                    <Link
                      href={item.href}
                      onClick={() => setMoreOpen(false)}
                      aria-current={active ? "page" : undefined}
                      className={cn(
                        "flex min-h-11 items-center gap-3 rounded-control px-3 py-2 text-sm font-medium focus-visible:outline-2 focus-visible:outline-offset-[-2px] focus-visible:outline-[var(--focus-ring)]",
                        active ? "bg-accent-soft text-fg" : "text-fg-2 hover:bg-glass-1 hover:text-fg",
                      )}
                    >
                      <Icon aria-hidden="true" className={cn("h-[18px] w-[18px]", active ? "text-accent-text" : "text-fg-3")} />
                      {item.label}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </nav>
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-4">
            <GlassButton
              variant="secondary"
              size="sm"
              onClick={toggleTheme}
              leftIcon={theme === "dark" ? <Sun aria-hidden="true" className="h-4 w-4" /> : <Moon aria-hidden="true" className="h-4 w-4" />}
            >
              {theme === "dark" ? "Light theme" : "Dark theme"}
            </GlassButton>
            <GlassButton
              variant="ghost"
              size="sm"
              leftIcon={<LogOut aria-hidden="true" className="h-4 w-4" />}
              onClick={() => void logout().then(() => router.replace("/login"))}
            >
              Sign out
            </GlassButton>
          </div>
        </div>
      </GlassDrawer>
    </div>
  );
}
