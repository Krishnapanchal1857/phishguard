export type Tone = "neutral" | "info" | "accent" | "success" | "warning" | "high" | "critical" | "violet";

export const TONE_CLASS: Record<Tone, string> = {
  neutral: "tone-neutral",
  info: "tone-info",
  accent: "tone-accent",
  success: "tone-success",
  warning: "tone-warning",
  high: "tone-high",
  critical: "tone-critical",
  violet: "tone-violet",
};

/** CSS custom property that holds the strong tone color (for icons, chart marks, borders). */
export const TONE_VAR: Record<Tone, string> = {
  neutral: "var(--text-3)",
  info: "var(--info)",
  accent: "var(--accent)",
  success: "var(--success)",
  warning: "var(--warning)",
  high: "var(--high)",
  critical: "var(--critical)",
  violet: "var(--violet)",
};

export const TONE_TEXT_VAR: Record<Tone, string> = {
  neutral: "var(--text-2)",
  info: "var(--info-text)",
  accent: "var(--accent-text)",
  success: "var(--success-text)",
  warning: "var(--warning-text)",
  high: "var(--high-text)",
  critical: "var(--critical-text)",
  violet: "var(--violet-text)",
};
