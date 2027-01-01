import type { Tone } from "@/lib/tone";

/**
 * Risk level copy and mapping (docs/09 §2.1 and §6). Severity is always rendered with
 * icon + text label + color; copy never claims a result is "safe" or "guaranteed".
 */

export type RiskLevelKey = "low" | "guarded" | "suspicious" | "high" | "critical" | "inconclusive";

export const RISK_ORDER: RiskLevelKey[] = ["low", "guarded", "suspicious", "high", "critical", "inconclusive"];

export interface RiskMeta {
  key: RiskLevelKey;
  label: string;
  shortLabel: string;
  tone: Tone;
  colorVar: string;
  /** Plain-language one-line meaning (docs/09 §6). */
  meaning: string;
  /** Meaning used when some checks were skipped/unavailable (provisional). */
  provisionalMeaning: string;
  scoreRange: string;
  iconKey: "shield-check" | "shield" | "triangle-alert" | "octagon-alert" | "shield-x" | "circle-help";
}

export const RISK_META: Record<RiskLevelKey, RiskMeta> = {
  low: {
    key: "low",
    label: "Low risk",
    shortLabel: "Low",
    tone: "success",
    colorVar: "var(--success)",
    meaning: "No strong phishing signals were found in the checks completed.",
    provisionalMeaning: "Some checks were skipped or unavailable. No strong phishing signals were found in the checks that completed, but this result is provisional.",
    scoreRange: "0–19",
    iconKey: "shield-check",
  },
  guarded: {
    key: "guarded",
    label: "Guarded",
    shortLabel: "Guarded",
    tone: "info",
    colorVar: "var(--info)",
    meaning: "A few weak warning signs were found. Stay cautious and verify the sender or site independently.",
    provisionalMeaning: "A few weak warning signs were found, and some checks were skipped or unavailable. Stay cautious and verify the sender or site independently.",
    scoreRange: "20–39",
    iconKey: "shield",
  },
  suspicious: {
    key: "suspicious",
    label: "Suspicious",
    shortLabel: "Suspicious",
    tone: "warning",
    colorVar: "var(--warning)",
    meaning: "Several warning signs were found. Avoid sharing information or making payments until verified.",
    provisionalMeaning: "Several warning signs were found, though some checks were skipped or unavailable. Avoid sharing information or making payments until verified.",
    scoreRange: "40–64",
    iconKey: "triangle-alert",
  },
  high: {
    key: "high",
    label: "High risk",
    shortLabel: "High",
    tone: "high",
    colorVar: "var(--high)",
    meaning: "Strong signs of phishing were found. Do not interact with this content.",
    provisionalMeaning: "Strong signs of phishing were found, and some checks were skipped or unavailable. Do not interact with this content.",
    scoreRange: "65–84",
    iconKey: "octagon-alert",
  },
  critical: {
    key: "critical",
    label: "Critical risk",
    shortLabel: "Critical",
    tone: "critical",
    colorVar: "var(--critical)",
    meaning: "Severe or confirmed malicious indicators were found. Do not interact; follow the recommended response steps.",
    provisionalMeaning: "Severe or confirmed malicious indicators were found, though some checks were skipped or unavailable. Do not interact; follow the recommended response steps.",
    scoreRange: "85–100",
    iconKey: "shield-x",
  },
  inconclusive: {
    key: "inconclusive",
    label: "Inconclusive",
    shortLabel: "Inconclusive",
    tone: "violet",
    colorVar: "var(--violet)",
    meaning: "There is not enough reliable evidence yet. Do not treat this as safe.",
    provisionalMeaning: "There is not enough reliable evidence yet, and several checks were skipped or unavailable. Do not treat this as safe.",
    scoreRange: "Any score with low coverage",
    iconKey: "circle-help",
  },
};

const LEVEL_ALIASES: Record<string, RiskLevelKey> = {
  low: "low",
  low_risk: "low",
  none: "low",
  benign: "low",
  guarded: "guarded",
  info: "guarded",
  informational: "guarded",
  suspicious: "suspicious",
  medium: "suspicious",
  moderate: "suspicious",
  high: "high",
  high_risk: "high",
  critical: "critical",
  severe: "critical",
  malicious: "critical",
  inconclusive: "inconclusive",
  unknown: "inconclusive",
  insufficient: "inconclusive",
  insufficient_evidence: "inconclusive",
  needs_more_evidence: "inconclusive",
};

/** Map an API-provided level string to a known key. Returns null for missing/blank values. */
export function normalizeRiskLevel(value: unknown): RiskLevelKey | null {
  if (typeof value !== "string") return null;
  const key = value.trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (!key) return null;
  return LEVEL_ALIASES[key] ?? null;
}

/** Deterministic score band from docs/09 §2.1. */
export function riskLevelFromScore(score: number): RiskLevelKey {
  if (!Number.isFinite(score)) return "inconclusive";
  if (score < 20) return "low";
  if (score < 40) return "guarded";
  if (score < 65) return "suspicious";
  if (score < 85) return "high";
  return "critical";
}

/**
 * Resolve the effective risk level from assessment fields. Prefers an explicit level from the
 * backend (it owns the inconclusive/coverage rule); falls back to the score band when absent.
 */
export function resolveRiskLevel(level: unknown, score?: number | null): RiskLevelKey | null {
  const explicit = normalizeRiskLevel(level);
  if (explicit) return explicit;
  if (typeof score === "number" && Number.isFinite(score)) return riskLevelFromScore(score);
  return null;
}

/** Plain-language meaning, adjusted for provisional results. */
export function riskMeaning(
  level: RiskLevelKey,
  options: { provisional?: boolean } = {},
): string {
  const meta = RISK_META[level];
  return options.provisional ? meta.provisionalMeaning : meta.meaning;
}

/**
 * Interpret the coverage value, which may be a 0..1 ratio, a 0..100 percentage, or an object.
 * Returns a percentage 0..100 or null.
 */
export function normalizeCoverage(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) {
    return value <= 1 ? Math.round(value * 1000) / 10 : Math.round(value * 10) / 10;
  }
  if (value && typeof value === "object") {
    const record = value as Record<string, unknown>;
    for (const key of ["percent", "percentage", "pct"]) {
      const candidate = record[key];
      if (typeof candidate === "number" && Number.isFinite(candidate)) return Math.max(0, Math.min(100, candidate));
    }
    for (const key of ["ratio", "value", "coverage"]) {
      const candidate = record[key];
      if (typeof candidate === "number" && Number.isFinite(candidate)) {
        return candidate <= 1 ? Math.round(candidate * 1000) / 10 : Math.max(0, Math.min(100, candidate));
      }
    }
  }
  return null;
}

/** Interpret the ML probability (0..1 ratio, occasionally 0..100). */
export function normalizeProbability(value: unknown): number | null {
  if (typeof value !== "number" || !Number.isFinite(value)) return null;
  if (value < 0) return null;
  return value <= 1 ? value : Math.min(1, value / 100);
}
