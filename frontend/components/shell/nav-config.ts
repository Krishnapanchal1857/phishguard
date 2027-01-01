import {
  BarChart3,
  Bot,
  Building2,
  ClipboardCheck,
  FileSearch,
  GraduationCap,
  History,
  LayoutDashboard,
  Link2,
  Mail,
  MessageSquare,
  QrCode,
  Radar,
  ScrollText,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Users,
  Waypoints,
  type LucideIcon,
} from "lucide-react";
import type { Permission } from "@/lib/api/types";

export interface NavItem {
  href: string;
  label: string;
  icon: LucideIcon;
  /** Exact match only (used for /overview, /admin, /intelligence). */
  exact?: boolean;
  /** Any one of these permissions makes the item visible. Omit for always-visible items. */
  anyOf?: Permission[];
  description?: string;
  /** Show a live pending-approvals count badge. */
  approvalsBadge?: boolean;
}

export interface NavGroup {
  id: string;
  label: string;
  items: NavItem[];
}

export const SCANNER_ITEMS: Array<{ href: string; label: string; description: string; icon: LucideIcon }> = [
  { href: "/scanners/url", label: "URL scanner", description: "Check a link or domain for phishing signals", icon: Link2 },
  { href: "/scanners/email", label: "Email scanner", description: "Upload a .eml file or paste email content", icon: Mail },
  { href: "/scanners/message", label: "Message scanner", description: "Check an SMS, WhatsApp or RCS message", icon: MessageSquare },
  { href: "/scanners/qr", label: "QR scanner", description: "Upload or photograph a QR code image", icon: QrCode },
  { href: "/scanners/file", label: "File analysis", description: "Inspect a suspicious attachment or file", icon: FileSearch },
];

export const NAV_GROUPS: NavGroup[] = [
  {
    id: "workspace",
    label: "Workspace",
    items: [
      { href: "/overview", label: "Overview", icon: LayoutDashboard, exact: true, description: "Security overview and what needs attention" },
      { href: "/scanners/url", label: "New scan", icon: FileSearch, description: "Start a URL, email, message, QR or file investigation" },
      { href: "/history", label: "Scan history", icon: History, description: "Past scans and investigations" },
      { href: "/awareness", label: "Awareness center", icon: GraduationCap, description: "Learn to spot phishing and what to do if hooked" },
    ],
  },
  {
    id: "investigate",
    label: "Investigate",
    items: [
      { href: "/intelligence", label: "Threat intelligence", icon: Radar, exact: true, anyOf: ["intelligence.read"], description: "Indicators, campaigns and provider coverage" },
      { href: "/intelligence/graph", label: "Relationship graph", icon: Waypoints, anyOf: ["intelligence.read"], description: "Explore evidence-backed links between investigations and indicators" },
      { href: "/agents", label: "Agents", icon: Bot, description: "Agent definitions, recent runs and traces" },
    ],
  },
  {
    id: "respond",
    label: "Respond",
    items: [
      { href: "/response", label: "Response center", icon: ShieldAlert, anyOf: ["response.read"], description: "Incidents, response actions and verification" },
      { href: "/approvals", label: "Approvals", icon: ClipboardCheck, anyOf: ["response.read"], approvalsBadge: true, description: "Review requested response actions" },
      { href: "/analytics", label: "Analytics", icon: BarChart3, anyOf: ["analytics.read"], description: "Detection performance and operational metrics" },
    ],
  },
  {
    id: "admin",
    label: "Administration",
    items: [
      {
        href: "/admin",
        label: "Admin overview",
        icon: ShieldCheck,
        exact: true,
        anyOf: ["members.manage", "org.manage", "integrations.manage", "rules.manage", "apikeys.manage", "audit.read"],
        description: "Organization administration summary",
      },
      { href: "/admin/members", label: "Members", icon: Users, anyOf: ["members.manage"], description: "Members, roles and invitations" },
      { href: "/admin/logs", label: "Logs", icon: ScrollText, anyOf: ["audit.read", "analytics.read"], description: "Detection and audit logs" },
      { href: "/admin/organization", label: "Organization", icon: Building2, anyOf: ["org.manage"], description: "Organization profile, retention and deletion" },
      { href: "/settings", label: "Settings", icon: Settings, description: "Integrations, detection rules, API keys and appearance" },
    ],
  },
];

export const MOBILE_MORE_ITEMS: NavItem[] = [
  { href: "/intelligence", label: "Threat intelligence", icon: Radar, exact: true, anyOf: ["intelligence.read"] },
  { href: "/intelligence/graph", label: "Relationship graph", icon: Waypoints, anyOf: ["intelligence.read"] },
  { href: "/agents", label: "Agents", icon: Bot },
  { href: "/response", label: "Response center", icon: ShieldAlert, anyOf: ["response.read"] },
  { href: "/analytics", label: "Analytics", icon: BarChart3, anyOf: ["analytics.read"] },
  { href: "/awareness", label: "Awareness center", icon: GraduationCap },
  { href: "/admin", label: "Admin overview", icon: ShieldCheck, exact: true, anyOf: ["members.manage", "org.manage", "integrations.manage", "rules.manage", "apikeys.manage", "audit.read"] },
  { href: "/admin/members", label: "Members", icon: Users, anyOf: ["members.manage"] },
  { href: "/admin/logs", label: "Logs", icon: ScrollText, anyOf: ["audit.read", "analytics.read"] },
  { href: "/admin/organization", label: "Organization", icon: Building2, anyOf: ["org.manage"] },
  { href: "/settings", label: "Settings", icon: Settings },
];

/** Bottom navigation (mobile/tablet < md): 5 slots with a More button as the last slot. */
export const BOTTOM_NAV_ITEMS: Array<{ href: string; label: string; icon: LucideIcon; exact?: boolean; anyOf?: Permission[] }> = [
  { href: "/overview", label: "Overview", icon: LayoutDashboard, exact: true },
  { href: "/scanners/url", label: "Scan", icon: FileSearch },
  { href: "/history", label: "History", icon: History },
  { href: "/approvals", label: "Approvals", icon: ClipboardCheck, anyOf: ["response.read"] },
];

export function isNavItemActive(pathname: string | null, item: Pick<NavItem, "href" | "exact">): boolean {
  if (!pathname) return false;
  if (item.href === "/scanners/url") {
    return pathname === "/scanners/url";
  }
  if (item.exact) return pathname === item.href;
  if (item.href === "/intelligence") return pathname === "/intelligence" || pathname.startsWith("/intelligence/campaigns");
  if (item.href === "/admin") return pathname === "/admin";
  return pathname === item.href || pathname.startsWith(`${item.href}/`);
}

export const PAGE_TITLES: Array<{ pattern: RegExp; title: string; href?: string }> = [
  { pattern: /^\/overview$/, title: "Overview" },
  { pattern: /^\/scanners\/url$/, title: "URL scanner" },
  { pattern: /^\/scanners\/email$/, title: "Email scanner" },
  { pattern: /^\/scanners\/message$/, title: "Message scanner" },
  { pattern: /^\/scanners\/qr$/, title: "QR scanner" },
  { pattern: /^\/scanners\/file$/, title: "File analysis" },
  { pattern: /^\/investigations\/[^/]+$/, title: "Investigation", href: "/history" },
  { pattern: /^\/intelligence$/, title: "Threat intelligence" },
  { pattern: /^\/intelligence\/graph$/, title: "Relationship graph", href: "/intelligence" },
  { pattern: /^\/intelligence\/campaigns$/, title: "Campaigns", href: "/intelligence" },
  { pattern: /^\/intelligence\/campaigns\/[^/]+$/, title: "Campaign", href: "/intelligence/campaigns" },
  { pattern: /^\/agents$/, title: "Agents" },
  { pattern: /^\/agents\/runs\/[^/]+$/, title: "Run trace", href: "/agents" },
  { pattern: /^\/response$/, title: "Response center" },
  { pattern: /^\/approvals$/, title: "Approvals" },
  { pattern: /^\/history$/, title: "Scan history" },
  { pattern: /^\/analytics$/, title: "Analytics" },
  { pattern: /^\/admin$/, title: "Admin overview" },
  { pattern: /^\/admin\/members$/, title: "Members", href: "/admin" },
  { pattern: /^\/admin\/organization$/, title: "Organization", href: "/admin" },
  { pattern: /^\/admin\/logs$/, title: "Logs", href: "/admin" },
  { pattern: /^\/settings$/, title: "Settings" },
  { pattern: /^\/awareness$/, title: "Awareness center" },
  { pattern: /^\/mfa$/, title: "Multi-factor authentication", href: "/settings" },
];

export function pageTitleFor(pathname: string | null): string {
  if (!pathname) return "PhishGuard";
  return PAGE_TITLES.find((entry) => entry.pattern.test(pathname))?.title ?? "PhishGuard";
}
