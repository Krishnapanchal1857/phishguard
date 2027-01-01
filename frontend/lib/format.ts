import { humanizeKey } from "@/lib/api/normalize";
import type { Tone } from "@/lib/tone";

const EMPTY = "—";

function toDate(value: unknown): Date | null {
  if (!value) return null;
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  if (typeof value !== "string" && typeof value !== "number") return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** Absolute timestamp in the viewer's locale with timezone abbreviation (never raw ISO). */
export function formatDateTime(value: unknown, options: { timeZone?: string; seconds?: boolean } = {}): string {
  const date = toDate(value);
  if (!date) return EMPTY;
  try {
    return new Intl.DateTimeFormat(undefined, {
      day: "2-digit",
      month: "short",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      ...(options.seconds ? { second: "2-digit" } : {}),
      timeZoneName: "short",
      timeZone: options.timeZone,
    }).format(date);
  } catch {
    return date.toLocaleString();
  }
}

export function formatDate(value: unknown, options: { timeZone?: string } = {}): string {
  const date = toDate(value);
  if (!date) return EMPTY;
  try {
    return new Intl.DateTimeFormat(undefined, {
      day: "2-digit",
      month: "short",
      year: "numeric",
      timeZone: options.timeZone,
    }).format(date);
  } catch {
    return date.toLocaleDateString();
  }
}

export function formatTime(value: unknown, options: { timeZone?: string } = {}): string {
  const date = toDate(value);
  if (!date) return EMPTY;
  try {
    return new Intl.DateTimeFormat(undefined, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      timeZoneName: "short",
      timeZone: options.timeZone,
    }).format(date);
  } catch {
    return date.toLocaleTimeString();
  }
}

/** Relative "time ago" label; falls back to absolute date beyond 30 days. */
export function timeAgo(value: unknown): string {
  const date = toDate(value);
  if (!date) return EMPTY;
  const diffMs = date.getTime() - Date.now();
  const abs = Math.abs(diffMs);
  const formatter = typeof Intl !== "undefined" && "RelativeTimeFormat" in Intl
    ? new Intl.RelativeTimeFormat(undefined, { numeric: "auto" })
    : null;
  const fmt = (n: number, unit: Intl.RelativeTimeFormatUnit) =>
    formatter ? formatter.format(n, unit) : `${Math.abs(n)} ${unit}${Math.abs(n) === 1 ? "" : "s"} ${n < 0 ? "ago" : "from now"}`;
  if (abs < 45_000) return "just now";
  if (abs < 3_600_000) return fmt(Math.round(diffMs / 60_000), "minute");
  if (abs < 86_400_000) return fmt(Math.round(diffMs / 3_600_000), "hour");
  if (abs < 30 * 86_400_000) return fmt(Math.round(diffMs / 86_400_000), "day");
  return formatDate(date);
}

const FUTURE_UNITS: Array<[Intl.RelativeTimeFormatUnit, number]> = [
  ["day", 86_400],
  ["hour", 3_600],
  ["minute", 60],
  ["second", 1],
];

export interface RemainingTime {
  expired: boolean;
  text: string;
  ms: number;
}

/** Human "in 4 minutes" / "expired 2 hours ago" from an ISO timestamp. */
export function timeRemaining(expiresAt: unknown, now: number = Date.now()): RemainingTime | null {
  const date = toDate(expiresAt);
  if (!date) return null;
  const diffMs = date.getTime() - now;
  const expired = diffMs <= 0;
  const absSec = Math.abs(diffMs) / 1000;
  const formatter = typeof Intl !== "undefined" && "RelativeTimeFormat" in Intl
    ? new Intl.RelativeTimeFormat(undefined, { numeric: "auto" })
    : null;
  let text: string;
  const unit = FUTURE_UNITS.find(([, sec]) => absSec >= sec);
  if (!unit) {
    text = expired ? "just expired" : "in under a second";
  } else {
    const [name, sec] = unit;
    const value = Math.floor(absSec / sec) * (expired ? -1 : 1);
    text = formatter ? formatter.format(value, name) : `${Math.abs(value)} ${name}${Math.abs(value) === 1 ? "" : "s"} ${expired ? "ago" : "from now"}`;
  }
  return { expired, text, ms: diffMs };
}

/** Duration from milliseconds. */
export function formatDurationMs(ms: unknown): string {
  if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) return EMPTY;
  if (ms < 1_000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1_000).toFixed(ms < 10_000 ? 2 : 1)} s`;
  const minutes = Math.floor(ms / 60_000);
  const seconds = Math.round((ms % 60_000) / 1_000);
  if (minutes < 60) return `${minutes} min ${seconds} s`;
  const hours = Math.floor(minutes / 60);
  return `${hours} h ${minutes % 60} min`;
}

/** Duration between two timestamps (completed or now). */
export function durationBetween(start: unknown, end: unknown): string {
  const s = toDate(start);
  if (!s) return EMPTY;
  const e = toDate(end) ?? new Date();
  return formatDurationMs(Math.max(0, e.getTime() - s.getTime()));
}

export function formatNumber(value: unknown, maximumFractionDigits = 0): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return EMPTY;
  return new Intl.NumberFormat(undefined, { maximumFractionDigits }).format(value);
}

/** `value` is a 0..1 ratio. Returns "—" for null/undefined. */
export function formatRatio(value: unknown, digits = 0): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return EMPTY;
  const pct = Math.max(0, Math.min(100, value * 100));
  return `${pct.toFixed(digits)}%`;
}

/** `value` is already a 0..100 percentage. */
export function formatPercent(value: unknown, digits = 0): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return EMPTY;
  return `${Math.max(0, Math.min(100, value)).toFixed(digits)}%`;
}

export function formatCurrency(value: unknown, currency = "USD"): string {
  if (typeof value !== "number" || !Number.isFinite(value)) return EMPTY;
  try {
    return new Intl.NumberFormat(undefined, {
      style: "currency",
      currency,
      maximumFractionDigits: value < 1 ? 4 : 2,
    }).format(value);
  } catch {
    return `$${value.toFixed(2)}`;
  }
}

export function initials(name?: string | null, email?: string | null): string {
  const source = (name || email || "").trim();
  if (!source) return "?";
  const parts = source.split(/[\s._-]+/).filter(Boolean);
  if (parts.length === 0) return "?";
  if (parts.length === 1) return parts[0].slice(0, 2).toUpperCase();
  return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase();
}

export const ARTIFACT_TYPE_LABELS: Record<string, string> = {
  url: "URL",
  email: "Email",
  message: "Message",
  sms: "SMS",
  qr: "QR code",
  file: "File",
};

export function artifactTypeLabel(type?: string | null): string {
  if (!type) return "Artifact";
  return ARTIFACT_TYPE_LABELS[String(type).toLowerCase()] ?? humanizeKey(String(type));
}

const STATUS_TONES: Record<string, Tone> = {
  // Investigation lifecycle
  queued: "neutral",
  pending: "neutral",
  proposed: "neutral",
  running: "info",
  in_progress: "info",
  investigating: "info",
  executing: "info",
  verification_pending: "info",
  awaiting_approval: "warning",
  waiting: "warning",
  paused: "warning",
  completed: "success",
  succeeded: "success",
  success: "success",
  verified: "success",
  approved: "success",
  executed: "success",
  contained: "success",
  resolved: "success",
  closed: "neutral",
  active: "success",
  enabled: "success",
  configured: "success",
  ok: "success",
  failed: "critical",
  error: "critical",
  verification_failed: "critical",
  rejected: "critical",
  denied: "critical",
  cancelled: "neutral",
  canceled: "neutral",
  expired: "neutral",
  skipped: "neutral",
  disabled: "neutral",
  revoked: "neutral",
  not_configured: "neutral",
  open: "warning",
  acknowledged: "info",
  draft: "neutral",
  archived: "neutral",
};

export function statusTone(status?: string | null): Tone {
  if (!status) return "neutral";
  return STATUS_TONES[String(status).toLowerCase()] ?? "neutral";
}

export function statusLabel(status?: string | null): string {
  if (!status) return "Unknown";
  const key = String(status).toLowerCase();
  const special: Record<string, string> = {
    awaiting_approval: "Awaiting approval",
    verification_pending: "Verification pending",
    verification_failed: "Verification failed",
    not_configured: "Not configured",
    in_progress: "In progress",
    queued: "Queued",
    succeeded: "Succeeded",
    revoked: "Revoked",
    org_admin: "Organization admin",
    security_manager: "Security manager",
    analyst: "Analyst",
    approver: "Approver",
    member: "Member",
    viewer: "Viewer",
    owner: "Owner",
  };
  return special[key] ?? humanizeKey(key);
}

export function errorCodeLabel(code?: string | null): string {
  if (!code) return "Unknown error";
  return humanizeKey(code.replace(/^err[_:]/i, ""));
}

/** Strip obviously unsafe characters from an API-provided internal link before client navigation. */
export function safeInternalPath(value: unknown, fallback = "/overview"): string {
  if (typeof value !== "string") return fallback;
  if (!value.startsWith("/") || value.startsWith("//")) return fallback;
  return value;
}
