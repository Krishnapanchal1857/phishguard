import { artifactTypeLabel, statusLabel } from "@/lib/format";
import {
  normalizeCoverage,
  normalizeProbability,
  resolveRiskLevel,
  riskMeaning,
  type RiskLevelKey,
} from "@/lib/risk";
import {
  asArray,
  asNumber,
  asRecord,
  asString,
  humanizeKey,
  isRecord,
  normalizePage,
  pick,
  pickArray,
  pickBool,
  pickNumber,
  pickRecord,
  pickString,
} from "./normalize";
import type {
  AgentDefinition,
  AgentRun,
  AgentRunTrace,
  ApiKey,
  AuditLogEntry,
  Campaign,
  DetectionLogEntry,
  DetectionRule,
  EvidenceRecord,
  Incident,
  Indicator,
  Invitation,
  Investigation,
  InvestigationPerson,
  InvestigationStatus,
  Member,
  NotificationItem,
  ProviderStatus,
  ResponseAction,
  RiskAssessment,
  ScanHistoryItem,
} from "./types";

/* ------------------------------- people ---------------------------------- */

function normalizePerson(raw: unknown): InvestigationPerson | string | null {
  if (typeof raw === "string") return raw;
  if (!isRecord(raw)) return null;
  const id = pickString(raw, "id", "user_id");
  const name = pickString(raw, "display_name", "full_name", "name", "email");
  return { ...raw, id, display_name: name };
}

export function personName(person: InvestigationPerson | string | null | undefined, fallback = "Unknown"): string {
  if (!person) return fallback;
  if (typeof person === "string") return person;
  return person.display_name || person.full_name || person.email || fallback;
}

/* ----------------------------- investigation ----------------------------- */

export function normalizeInvestigation(raw: unknown): Investigation {
  const r = asRecord(raw);
  const id = pickString(r, "id", "investigation_id") ?? "";
  const artifactType = pickString(r, "artifact_type", "artifactType");
  const riskRaw = pick(r, "risk", "risk_assessment", "assessment", "final_assessment");
  const risk = isRecord(riskRaw) ? (riskRaw as RiskAssessment) : null;
  const createdByRaw = pick(r, "created_by", "createdBy", "requested_by");
  return {
    ...r,
    id,
    artifact_type: artifactType,
    title: pickString(r, "title", "name", "summary") ?? `${artifactTypeLabel(artifactType)} investigation`,
    status: pickString(r, "status", "state"),
    priority: pickString(r, "priority"),
    current_phase: pickString(r, "current_phase", "phase"),
    plan_round: pickNumber(r, "plan_round", "planRound"),
    reused: pickBool(r, "reused"),
    created_by: isRecord(createdByRaw) || typeof createdByRaw === "string" ? normalizePerson(createdByRaw) : null,
    created_at: pickString(r, "created_at", "createdAt"),
    started_at: pickString(r, "started_at", "startedAt"),
    completed_at: pickString(r, "completed_at", "completedAt"),
    deadline_at: pickString(r, "deadline_at", "deadlineAt"),
    risk,
    pending_approvals: pickNumber(r, "pending_approvals", "pendingApprovals") ?? 0,
    report_available: pickBool(r, "report_available", "reportAvailable") ?? false,
    event_stream_url: pickString(r, "event_stream_url"),
    active_agent_keys: pickArray<string>(r, "active_agent_keys", "agent_keys").filter((k) => typeof k === "string"),
  };
}

export function normalizeInvestigationPage(payload: unknown) {
  return normalizePage(payload, normalizeInvestigation);
}

export function normalizeInvestigationStatus(raw: unknown): InvestigationStatus {
  const r = asRecord(raw);
  return {
    ...r,
    id: pickString(r, "id", "investigation_id"),
    status: pickString(r, "status", "state"),
    current_phase: pickString(r, "current_phase", "phase"),
    plan_round: pickNumber(r, "plan_round", "planRound"),
    active_agent_keys: pickArray<string>(r, "active_agent_keys").filter((k) => typeof k === "string"),
    task_counts: Object.fromEntries(Object.entries(pickRecord(r, "task_counts", "tasks")).map(([k,v]) => [k, typeof v === 'number' ? v : Number(v) || 0])) as Record<string, number>,
    tool_call_counts: Object.fromEntries(Object.entries(pickRecord(r, "tool_call_counts", "tool_calls")).map(([k,v]) => [k, typeof v === 'number' ? v : Number(v) || 0])) as Record<string, number>,
    evidence_count: pickNumber(r, "evidence_count", "evidenceCount"),
    budget: isRecord(r.budget) ? (r.budget as InvestigationStatus["budget"]) : undefined,
    updated_at: pickString(r, "updated_at", "updatedAt"),
  };
}

/* ------------------------------ risk view -------------------------------- */

export type MlStatus = "available" | "ood" | "not_available" | "disabled";

export interface FactorView {
  label: string;
  detail?: string;
  weightPct?: number;
  rawValue?: string;
  evidenceIds: string[];
  direction: "risk" | "mitigating" | "neutral";
}

export interface MissingEvidenceView {
  code?: string;
  message: string;
}

export interface RiskView {
  present: boolean;
  score: number | null;
  level: RiskLevelKey | null;
  provisional: boolean;
  confidenceLabel: string | null;
  coveragePct: number | null;
  evidenceReliability: string | null;
  mlStatus: MlStatus;
  mlProbabilityPct: number | null;
  missingEvidence: MissingEvidenceView[];
  factors: FactorView[];
  conflicts: string[];
  summary: string | null;
  decision: string | null;
  recommendedActions: string[];
  meaning: string | null;
  raw: RiskAssessment | null;
}

function formatConfidence(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) return humanizeKey(value);
  if (typeof value === "number" && Number.isFinite(value)) {
    if (value >= 0 && value <= 1) return `${Math.round(value * 100)}%`;
    return `${Math.round(value)}%`;
  }
  return null;
}

function formatReliability(value: unknown): string | null {
  if (typeof value === "string" && value.trim()) {
    const numeric = Number(value);
    if (Number.isFinite(numeric) && value.trim() !== "") {
      return numeric <= 1 ? `${Math.round(numeric * 100)}%` : `${Math.round(numeric)}%`;
    }
    return humanizeKey(value);
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    return value <= 1 ? `${Math.round(value * 100)}%` : `${Math.round(value)}%`;
  }
  return null;
}

function normalizeMissingEvidence(raw: unknown): MissingEvidenceView[] {
  const list = Array.isArray(raw) ? raw : [];
  const seen = new Set<string>();
  const result: MissingEvidenceView[] = [];
  for (const item of list) {
    let message = "";
    let code: string | undefined;
    if (typeof item === "string") message = humanizeKey(item);
    else if (isRecord(item)) {
      code = pickString(item, "code", "key", "id");
      message =
        pickString(item, "message", "detail", "summary", "description", "label", "title") ??
        (code ? humanizeKey(code) : "");
    }
    if (!message || seen.has(message)) continue;
    seen.add(message);
    result.push({ code, message });
  }
  return result;
}

function normalizeFactors(raw: unknown): FactorView[] {
  const list = Array.isArray(raw) ? raw.filter(isRecord) : [];
  const weights = list.map((item) =>
    pickNumber(item, "contribution_pct", "percent", "pct", "weight_pct", "contribution", "weight", "points", "weighted_score", "score", "value"),
  );
  const maxWeight = Math.max(0, ...weights.map((w) => (typeof w === "number" ? w : 0)));
  return list.map((item, index) => {
    const rawLabel = pickString(item, "label", "name", "title", "factor", "description");
    const category = pickString(item, "category", "code");
    const label = rawLabel ?? (category ? humanizeKey(category) : `Factor ${index + 1}`);
    const weight = weights[index];
    let weightPct: number | undefined;
    if (typeof weight === "number" && Number.isFinite(weight)) {
      if (maxWeight > 100) weightPct = (weight / maxWeight) * 100;
      else if (Math.abs(weight) <= 1 && maxWeight <= 1) weightPct = Math.abs(weight) * 100;
      else weightPct = Math.abs(weight);
      weightPct = Math.max(0, Math.min(100, Math.round(weightPct * 10) / 10));
    }
    const evidenceRaw = pick(item, "evidence_ids", "evidence_refs", "evidence");
    const evidenceIds = Array.isArray(evidenceRaw)
      ? evidenceRaw
          .map((entry) => (typeof entry === "string" ? entry : isRecord(entry) ? pickString(entry, "id", "evidence_id") : undefined))
          .filter((entry): entry is string => Boolean(entry))
      : [];
    const directionRaw = (pickString(item, "direction", "effect", "polarity") ?? "").toLowerCase();
    const direction: FactorView["direction"] =
      ["mitigating", "protective", "reduces", "decrease", "negative", "clean"].includes(directionRaw)
        ? "mitigating"
        : ["neutral", "informational"].includes(directionRaw)
          ? "neutral"
          : "risk";
    return {
      label,
      detail: pickString(item, "summary", "explanation", "detail", "description"),
      weightPct,
      rawValue: typeof weight === "number" ? (weightPct !== undefined ? `${Math.round(weightPct)}%` : String(weight)) : undefined,
      evidenceIds,
      direction,
    };
  });
}

function normalizeStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  const result: string[] = [];
  for (const item of raw) {
    if (typeof item === "string" && item.trim()) result.push(item);
    else if (isRecord(item)) {
      const text = pickString(item, "action", "label", "title", "summary", "description", "message", "text");
      if (text) result.push(text);
    }
  }
  return result;
}

export function normalizeRiskView(raw: unknown): RiskView {
  const r = asRecord(raw);
  const present = Object.keys(r).length > 0;
  const score = pickNumber(r, "score", "risk_score", "value");
  const level = resolveRiskLevel(pick(r, "risk_level", "riskLevel", "level", "band"), score);
  const provisional = pickBool(r, "provisional", "is_provisional", "isProvisional") ?? false;
  const confidenceRaw = pick(r, "confidence_band", "confidenceBand", "confidence", "confidence_label");
  const coveragePct = normalizeCoverage(pick(r, "coverage", "evidence_coverage", "coverage_pct", "coverage_percent"));
  const evidenceReliability = formatReliability(pick(r, "evidence_reliability", "evidenceReliability", "reliability"));
  const mlProbability = normalizeProbability(pick(r, "ml_probability", "mlProbability", "ml_score"));
  const mlOod = pickBool(r, "ml_ood", "mlOod", "ood") === true;
  const mlStatusRaw = (pickString(r, "ml_status", "mlStatus", "ml_state") ?? "").toLowerCase();
  let mlStatus: MlStatus;
  if (mlOod || ["ood", "out_of_scope", "out_of_distribution", "out-of-scope"].includes(mlStatusRaw)) mlStatus = "ood";
  else if (mlProbability !== null && !["disabled", "not_deployed", "unavailable"].includes(mlStatusRaw)) mlStatus = "available";
  else if (["disabled", "not_deployed", "deployed"].includes(mlStatusRaw) && mlProbability === null) mlStatus = "disabled";
  else mlStatus = "not_available";

  const factorsRaw = pick(r, "factors", "contributing_factors", "top_factors", "factor_breakdown", "top_contributors");
  const missingRaw = pick(r, "missing_evidence", "missingEvidence", "could_not_check", "gaps");
  const conflictsRaw = pickArray(r, "conflicts", "risk_conflicts", "conflict_notes");

  return {
    present,
    score: score ?? null,
    level,
    provisional,
    confidenceLabel: formatConfidence(confidenceRaw),
    coveragePct,
    evidenceReliability,
    mlStatus,
    mlProbabilityPct: mlProbability !== null ? Math.round(mlProbability * 1000) / 10 : null,
    missingEvidence: normalizeMissingEvidence(missingRaw),
    factors: normalizeFactors(factorsRaw),
    conflicts: normalizeStringList(conflictsRaw),
    summary: pickString(r, "summary", "narrative", "tldr", "tl_dr", "explanation", "decision_summary", "why") ?? null,
    decision: pickString(r, "decision", "conclusion", "verdict") ?? null,
    recommendedActions: normalizeStringList(pick(r, "recommended_actions", "recommendations", "next_steps", "actions")),
    meaning: level ? riskMeaning(level, { provisional }) : null,
    raw: present ? (r as RiskAssessment) : null,
  };
}

export function mlStatusLabel(status: MlStatus): string {
  switch (status) {
    case "available":
      return "ML probability";
    case "ood":
      return "Out of scope (out-of-distribution)";
    case "disabled":
      return "ML check disabled";
    default:
      return "ML check not available";
  }
}

/* --------------------------------- evidence ------------------------------- */

export function normalizeEvidence(raw: unknown): EvidenceRecord {
  const r = asRecord(raw);
  const id = pickString(r, "id", "evidence_id") ?? "";
  const sourceRaw = pick(r, "source_name", "source", "provider_key", "tool_key");
  const source = typeof sourceRaw === "string" ? sourceRaw : isRecord(sourceRaw) ? pickString(sourceRaw, "name", "provider_key", "title") : undefined;
  const evidenceType = pickString(r, "evidence_type", "type", "category");
  return {
    ...r,
    id,
    evidence_type: evidenceType,
    category: pickString(r, "category", "evidence_category") ?? evidenceType,
    title: pickString(r, "title", "name", "label", "summary") ?? (evidenceType ? humanizeKey(evidenceType) : "Evidence"),
    summary: pickString(r, "summary", "description", "detail", "text"),
    source_name: source,
    reliability: pick(r, "reliability", "reliability_score", "reliability_label"),
    reliability_label: pickString(r, "reliability_label", "reliability_band"),
    observed_at: pickString(r, "observed_at", "observedAt", "source_reported_at"),
    collected_at: pickString(r, "collected_at", "collectedAt", "created_at", "createdAt"),
    payload: pick(r, "payload", "details", "data", "content", "redacted_payload"),
    raw_available: pickBool(r, "raw_available", "rawAvailable", "has_raw", "download_available"),
    download_url: pickString(r, "download_url", "raw_url"),
    cited_in_decision: pickBool(r, "cited_in_decision", "citedInDecision", "cited", "used_in_decision", "is_cited"),
    agent_key: pickString(r, "agent_key", "agent"),
    tool_key: pickString(r, "tool_key", "tool"),
  } as EvidenceRecord;
}

export function normalizeEvidencePage(payload: unknown) {
  return normalizePage(payload, normalizeEvidence);
}

/* -------------------------------- timeline -------------------------------- */

export interface TimelineEventView {
  id: string;
  type?: string;
  title: string;
  description?: string;
  timestamp?: string;
  agent?: string;
  tool?: string;
  phase?: string;
  status?: string;
  isError: boolean;
  details?: unknown;
}

export function normalizeTimelineEvent(raw: unknown, index = 0): TimelineEventView {
  const r = asRecord(raw);
  const seq = pick(r, "seq", "sequence");
  const id = pickString(r, "id", "event_id") ?? (seq !== undefined ? `seq-${String(seq)}` : `event-${index}`);
  const type = pickString(r, "event_type", "type", "event");
  const title =
    pickString(r, "title", "label", "summary", "message", "summary_code") ?? (type ? humanizeKey(type) : "Event");
  const description = pickString(r, "description", "detail", "text", "long_summary");
  const timestamp = pickString(r, "timestamp", "created_at", "at", "occurred_at", "time");
  const agent = pickString(r, "agent_key", "agent", "agent_name");
  const tool = pickString(r, "tool_key", "tool", "tool_name");
  const phase = pickString(r, "phase", "current_phase");
  const status = pickString(r, "status", "outcome");
  const isError =
    type === "error" ||
    pickBool(r, "is_error") === true ||
    ["failed", "error", "denied"].includes((status ?? "").toLowerCase());
  const detailsRaw = pick(r, "payload", "details", "data", "metadata", "error", "detail_data");
  const details =
    detailsRaw !== undefined && detailsRaw !== null && (!isRecord(detailsRaw) || Object.keys(detailsRaw).length > 0)
      ? detailsRaw
      : undefined;
  return { id: `${id}-${index}`, type, title, description, timestamp, agent, tool, phase, status, isError, details };
}

export function normalizeTimeline(raw: unknown): TimelineEventView[] {
  let list: unknown[] = [];
  if (Array.isArray(raw)) list = raw;
  else if (isRecord(raw)) list = normalizePage(raw).items;
  const events = list.map((item, index) => normalizeTimelineEvent(item, index));
  const hasTimestamps = events.every((event) => event.timestamp && !Number.isNaN(Date.parse(event.timestamp)));
  if (hasTimestamps) {
    return events
      .map((event, index) => ({ event, index }))
      .sort((a, b) => {
        const diff = Date.parse(a.event.timestamp as string) - Date.parse(b.event.timestamp as string);
        return diff !== 0 ? diff : a.index - b.index;
      })
      .map((entry) => entry.event);
  }
  return events;
}

/* --------------------------------- agents --------------------------------- */

export function normalizeAgent(raw: unknown): AgentDefinition {
  const r = asRecord(raw);
  const key = pickString(r, "agent_key", "key", "id") ?? "agent";
  const toolsRaw = pickArray(r, "allowed_tools", "allowed_tool_keys", "tools");
  return {
    ...r,
    agent_key: key,
    name: pickString(r, "name", "display_name", "title") ?? humanizeKey(key),
    version: pickString(r, "version", "agent_version"),
    role_summary: pickString(r, "role_summary", "description", "role", "purpose"),
    allowed_tools: toolsRaw.map((tool) => (typeof tool === "string" ? tool : isRecord(tool) ? pickString(tool, "tool_key", "key", "name") ?? "" : "")).filter(Boolean),
    last_run_status: pickString(r, "last_run_status", "last_status"),
    last_run_at: pickString(r, "last_run_at", "last_run", "last_active_at"),
  } as AgentDefinition;
}

export function normalizeRun(raw: unknown): AgentRun {
  const r = asRecord(raw);
  return {
    ...r,
    id: pickString(r, "id", "run_id") ?? "",
    agent_key: pickString(r, "agent_key", "agent"),
    investigation_id: pickString(r, "investigation_id", "investigationId"),
    status: pickString(r, "status", "state"),
    started_at: pickString(r, "started_at", "startedAt"),
    completed_at: pickString(r, "completed_at", "completedAt"),
    created_at: pickString(r, "created_at", "createdAt"),
    duration_ms: pickNumber(r, "duration_ms", "durationMs", "latency_ms"),
    tokens: pickNumber(r, "tokens", "total_tokens", "tokens_used"),
    cost_usd: pickNumber(r, "cost_usd", "costUsd", "cost"),
    error_code: pickString(r, "error_code", "failure_code", "error"),
    error_summary: pickString(r, "error_summary", "error_message", "failure_reason"),
    failure_category: pickString(r, "failure_category", "failure_type", "category"),
  } as AgentRun;
}

export function normalizeRunPage(payload: unknown) {
  return normalizePage(payload, normalizeRun);
}

export function normalizeRunTrace(raw: unknown, runId?: string): AgentRunTrace {
  const r = asRecord(raw);
  const runRaw = pick(r, "run", "agent_run", "metadata");
  const run = { ...normalizeRun(runRaw), ...(runId ? { id: pickString(runRaw, "id", "run_id") ?? runId } : {}) };
  const tasksRaw = pickArray(r, "tasks", "agent_tasks");
  const toolsRaw = pickArray(r, "tool_executions", "tools", "tool_calls");
  const evidenceRaw = pickArray(r, "evidence_refs", "evidence_references", "evidence");
  const eventsRaw = pickArray(r, "events", "related_events", "timeline");
  return {
    ...r,
    run,
    tasks: tasksRaw.map((task) => {
      const t = asRecord(task);
      return {
        ...t,
        id: pickString(t, "id", "task_id"),
        title: pickString(t, "title", "name", "label", "task_key", "description"),
        description: pickString(t, "description", "summary", "detail"),
        status: pickString(t, "status", "state"),
        agent_key: pickString(t, "agent_key", "agent"),
        started_at: pickString(t, "started_at", "startedAt"),
        completed_at: pickString(t, "completed_at", "completedAt"),
        error_summary: pickString(t, "error_summary", "error_message", "error"),
      };
    }),
    tool_executions: toolsRaw.map((tool) => {
      const t = asRecord(tool);
      return {
        ...t,
        id: pickString(t, "id", "tool_execution_id", "execution_id"),
        tool_key: pickString(t, "tool_key", "tool_name", "tool", "name"),
        status: pickString(t, "status", "state", "outcome"),
        started_at: pickString(t, "started_at", "startedAt"),
        completed_at: pickString(t, "completed_at", "completedAt"),
        duration_ms: pickNumber(t, "duration_ms", "durationMs", "latency_ms"),
        cache_hit: pickBool(t, "cache_hit", "cacheHit", "cached"),
        error_code: pickString(t, "error_code", "error_code_name", "error"),
        error_summary: pickString(t, "error_summary", "error_message"),
        redacted_args: pick(t, "redacted_args", "args", "arguments", "input"),
        redacted_result: pick(t, "redacted_result", "result", "output"),
      };
    }),
    evidence_refs: evidenceRaw,
    events: eventsRaw,
    llm_usage: isRecord(r.llm_usage) ? r.llm_usage : isRecord(r.llm) ? r.llm : undefined,
  } as AgentRunTrace;
}

/* ------------------------------ response actions -------------------------- */

export function normalizeResponseAction(raw: unknown): ResponseAction {
  const r = asRecord(raw);
  const requestedByRaw = pick(r, "requested_by", "requester", "created_by");
  const approvalRaw = pickRecord(r, "approval");
  const approvals = pickArray<Record<string, unknown>>(r, "approvals");
  return {
    ...r,
    id: pickString(r, "id", "action_id") ?? "",
    investigation_id: pickString(r, "investigation_id", "investigationId"),
    incident_id: pickString(r, "incident_id", "incidentId"),
    action_type: pickString(r, "action_type", "actionType", "type"),
    status: pickString(r, "status", "state"),
    policy_mode: pickString(r, "policy_mode", "approval_policy", "policy"),
    reason: pickString(r, "reason", "justification", "why"),
    version: pickNumber(r, "version", "expected_version", "record_version"),
    requested_by: isRecord(requestedByRaw) || typeof requestedByRaw === "string" ? normalizePerson(requestedByRaw) : null,
    requested_at: pickString(r, "requested_at", "created_at", "createdAt"),
    created_at: pickString(r, "created_at", "createdAt"),
    updated_at: pickString(r, "updated_at", "updatedAt"),
    expires_at: pickString(r, "expires_at", "expiresAt", "approval_expires_at") ?? pickString(approvalRaw, "expires_at"),
    approval: Object.keys(approvalRaw).length > 0 ? approvalRaw : undefined,
    approvals: approvals.length > 0 ? approvals : undefined,
    execution: isRecord(r.execution) ? (r.execution as Record<string, unknown>) : undefined,
    requires_step_up: pickBool(r, "requires_step_up", "step_up_required", "requires_mfa") ?? pickBool(approvalRaw, "requires_step_up", "step_up_required"),
  };
}

export function normalizeResponseActionPage(payload: unknown) {
  return normalizePage(payload, normalizeResponseAction);
}

/* -------------------------------- incidents ------------------------------- */

export function normalizeIncident(raw: unknown): Incident {
  const r = asRecord(raw);
  const assigneeRaw = pick(r, "assignee", "assigned_to");
  const assigneeId = pickString(r, "assignee_id", "assigneeId");
  return {
    ...r,
    id: pickString(r, "id", "incident_id") ?? "",
    title: pickString(r, "title", "name", "summary") ?? "Incident",
    summary: pickString(r, "summary", "description", "detail"),
    status: pickString(r, "status", "state"),
    severity: pickString(r, "severity", "priority"),
    version: pickNumber(r, "version", "record_version"),
    assignee_id: assigneeId ?? (isRecord(assigneeRaw) ? pickString(assigneeRaw, "id") : undefined) ?? null,
    assignee: isRecord(assigneeRaw) || typeof assigneeRaw === "string" ? normalizePerson(assigneeRaw) : null,
    investigation_id: pickString(r, "investigation_id", "investigationId"),
    campaign_id: pickString(r, "campaign_id", "campaignId"),
    created_at: pickString(r, "created_at", "createdAt", "opened_at"),
    updated_at: pickString(r, "updated_at", "updatedAt"),
    response_actions: pickArray(r, "response_actions", "actions").map(normalizeResponseAction),
  } as Incident;
}

export function normalizeIncidentPage(payload: unknown) {
  return normalizePage(payload, normalizeIncident);
}

/* ------------------------------- intelligence ----------------------------- */

export function normalizeIndicator(raw: unknown): Indicator {
  const r = asRecord(raw);
  return {
    ...r,
    id: pickString(r, "id", "indicator_id") ?? "",
    indicator_type: pickString(r, "indicator_type", "type", "kind"),
    value: pickString(r, "value", "indicator_value", "normalized_value", "display_value"),
    verdict: pickString(r, "verdict", "latest_verdict", "risk_level", "assessment"),
    source_count: pickNumber(r, "source_count", "sources_count", "num_sources") ?? (Array.isArray(r.sources) ? r.sources.length : undefined),
    campaign_id: pickString(r, "campaign_id", "campaignId") ?? null,
    last_seen: pickString(r, "last_seen", "last_seen_at", "updated_at", "lastSeen"),
    first_seen: pickString(r, "first_seen", "first_seen_at", "created_at"),
  } as Indicator;
}

export function normalizeIndicatorPage(payload: unknown) {
  return normalizePage(payload, normalizeIndicator);
}

export function normalizeCampaign(raw: unknown): Campaign {
  const r = asRecord(raw);
  return {
    ...r,
    id: pickString(r, "id", "campaign_id") ?? "",
    name: pickString(r, "name", "title") ?? "Unnamed campaign",
    status: pickString(r, "status", "state"),
    confidence: pick(r, "confidence", "confidence_score", "confidence_band"),
    indicator_count: pickNumber(r, "indicator_count", "indicators_count") ?? (Array.isArray(r.indicators) ? r.indicators.length : undefined),
    first_seen: pickString(r, "first_seen", "first_seen_at", "created_at"),
    last_seen: pickString(r, "last_seen", "last_seen_at", "updated_at"),
    description: pickString(r, "description", "summary"),
  } as Campaign;
}

export function normalizeCampaignPage(payload: unknown) {
  return normalizePage(payload, normalizeCampaign);
}

/* --------------------------------- history -------------------------------- */

export function normalizeScanHistoryItem(raw: unknown): ScanHistoryItem {
  const r = asRecord(raw);
  const riskRaw = pick(r, "risk", "risk_assessment");
  const riskRecord = asRecord(riskRaw);
  const artifactRaw = asRecord(pick(r, "artifact"));
  const preview =
    pickString(r, "artifact_preview", "preview", "artifact_summary", "summary", "target", "value", "artifact_value") ??
    pickString(artifactRaw, "preview", "value", "url", "subject", "filename", "text_preview") ??
    pickString(r, "title", "name");
  return {
    ...r,
    id: pickString(r, "id", "scan_id", "history_id") ?? "",
    investigation_id: pickString(r, "investigation_id", "investigationId") ?? pickString(riskRecord, "investigation_id"),
    artifact_type: pickString(r, "artifact_type", "artifactType", "type"),
    preview,
    artifact_preview: preview,
    status: pickString(r, "status", "state"),
    risk_level: pickString(r, "risk_level", "riskLevel", "verdict") ?? pickString(riskRecord, "risk_level", "level"),
    created_at: pickString(r, "created_at", "createdAt", "timestamp", "scanned_at"),
    completed_at: pickString(r, "completed_at", "completedAt"),
  };
}

export function normalizeScanHistoryPage(payload: unknown) {
  return normalizePage(payload, normalizeScanHistoryItem);
}

/* -------------------------------- providers ------------------------------- */

export function normalizeProvider(raw: unknown, index = 0): ProviderStatus {
  const r = asRecord(raw);
  const key = pickString(r, "provider_key", "key", "id", "slug") ?? `provider-${index}`;
  return {
    ...r,
    provider_key: key,
    name: pickString(r, "name", "display_name", "label", "title") ?? humanizeKey(key),
    category: pickString(r, "category", "group", "type", "kind"),
    status: pickString(r, "status", "state"),
    last_check: pickString(r, "last_check", "last_checked_at", "last_check_at", "checked_at"),
  };
}

export function normalizeProviders(payload: unknown): ProviderStatus[] {
  if (Array.isArray(payload)) return payload.map(normalizeProvider);
  if (!isRecord(payload)) return [];
  const direct = pick(payload, "items", "providers", "integrations");
  if (Array.isArray(direct)) return direct.map(normalizeProvider);
  // grouped shape: { threat_intelligence: [...], llm: [...], email: [...], response: [...] }
  const grouped: ProviderStatus[] = [];
  for (const [group, value] of Object.entries(payload)) {
    if (Array.isArray(value)) {
      value.forEach((item, index) => {
        const provider = normalizeProvider(item, index);
        if (!provider.category) provider.category = group;
        grouped.push(provider);
      });
    }
  }
  return grouped;
}

/* ----------------------------------- admin -------------------------------- */

export function normalizeMember(raw: unknown): Member {
  const r = asRecord(raw);
  const userRaw = asRecord(pick(r, "user"));
  const id = pickString(r, "user_id", "id", "membership_id");
  const email = pickString(r, "email") ?? pickString(userRaw, "email");
  const name = pickString(r, "full_name", "name", "display_name") ?? pickString(userRaw, "full_name", "name", "display_name") ?? email;
  return {
    ...r,
    id,
    user_id: pickString(r, "user_id") ?? pickString(userRaw, "id") ?? id,
    email,
    full_name: name,
    role: pickString(r, "role", "membership_role") ?? pickString(userRaw, "role"),
    status: pickString(r, "status", "state") ?? pickString(userRaw, "status"),
    mfa_enabled: pickBool(r, "mfa_enabled", "mfaEnabled") ?? pickBool(userRaw, "mfa_enabled", "mfaEnabled"),
    last_active_at: pickString(r, "last_active_at", "last_active", "last_seen_at", "last_login_at"),
    created_at: pickString(r, "created_at", "joined_at"),
  };
}

export function normalizeMemberPage(payload: unknown) {
  return normalizePage(payload, normalizeMember);
}

export function normalizeInvitation(raw: unknown): Invitation {
  const r = asRecord(raw);
  return {
    ...r,
    id: pickString(r, "id", "invitation_id") ?? "",
    email: pickString(r, "email", "invitee_email"),
    role: pickString(r, "role"),
    status: pickString(r, "status", "state"),
    created_at: pickString(r, "created_at", "createdAt"),
    expires_at: pickString(r, "expires_at", "expiresAt"),
  };
}

export function normalizeInvitationPage(payload: unknown) {
  return normalizePage(payload, normalizeInvitation);
}

export function normalizeRule(raw: unknown): DetectionRule {
  const r = asRecord(raw);
  const isSystem = pickBool(r, "is_system", "system", "read_only", "readOnly", "builtin") ?? false;
  return {
    ...r,
    id: pickString(r, "id", "rule_id") ?? "",
    name: pickString(r, "name", "title", "rule_key") ?? "Unnamed rule",
    description: pickString(r, "description", "summary"),
    rule_type: pickString(r, "rule_type", "type", "kind"),
    artifact_type: pickString(r, "artifact_type", "artifact"),
    is_system: isSystem,
    read_only: pickBool(r, "read_only", "readOnly") ?? isSystem,
    enabled: pickBool(r, "enabled", "is_enabled", "active") ?? true,
    version: pickNumber(r, "version"),
    pattern: pickString(r, "pattern", "regex", "expression", "condition"),
    keywords: Array.isArray(r.keywords) ? (r.keywords as unknown[]).map(String) : undefined,
    created_at: pickString(r, "created_at"),
    updated_at: pickString(r, "updated_at"),
  };
}

export function normalizeRulePage(payload: unknown) {
  return normalizePage(payload, normalizeRule);
}

export function normalizeApiKey(raw: unknown): ApiKey {
  const r = asRecord(raw);
  const prefix = pickString(r, "prefix", "key_prefix", "masked_key", "redacted_key");
  return {
    ...r,
    id: pickString(r, "id", "api_key_id", "key_id") ?? "",
    name: pickString(r, "name", "label") ?? "Unnamed key",
    prefix,
    scopes: Array.isArray(r.scopes) ? (r.scopes as unknown[]).map(String) : undefined,
    created_at: pickString(r, "created_at", "createdAt"),
    last_used_at: pickString(r, "last_used_at", "last_used", "lastUsedAt") ?? null,
    expires_at: pickString(r, "expires_at", "expiresAt") ?? null,
    revoked_at: pickString(r, "revoked_at", "revokedAt") ?? null,
    status: pickString(r, "status", "state"),
  };
}

export function normalizeApiKeyPage(payload: unknown) {
  return normalizePage(payload, normalizeApiKey);
}

export function normalizeNotification(raw: unknown): NotificationItem {
  const r = asRecord(raw);
  return {
    ...r,
    id: pickString(r, "id", "notification_id") ?? "",
    title: pickString(r, "title", "subject") ?? "Notification",
    body: pickString(r, "body", "message", "summary", "detail"),
    severity: pickString(r, "severity", "priority", "level"),
    type: pickString(r, "type", "category", "kind"),
    read: pickBool(r, "read", "is_read", "read_flag") ?? Boolean(pickString(r, "read_at")),
    read_at: pickString(r, "read_at") ?? null,
    created_at: pickString(r, "created_at", "createdAt", "timestamp"),
    link: pickString(r, "link", "url", "href", "action_url"),
    investigation_id: pickString(r, "investigation_id"),
  };
}

export function normalizeNotificationPage(payload: unknown) {
  return normalizePage(payload, normalizeNotification);
}

export function normalizeAuditLog(raw: unknown): AuditLogEntry {
  const r = asRecord(raw);
  const actorRaw = pick(r, "actor", "user");
  return {
    ...r,
    id: pickString(r, "id", "audit_id", "log_id") ?? "",
    action: pickString(r, "action", "event_type", "event"),
    actor: isRecord(actorRaw) || typeof actorRaw === "string" ? (isRecord(actorRaw) ? normalizePerson(actorRaw) ?? undefined : (actorRaw as string)) : undefined,
    actor_email: pickString(r, "actor_email") ?? (isRecord(actorRaw) ? pickString(actorRaw, "email") : undefined),
    resource_type: pickString(r, "resource_type", "resourceType", "target_type"),
    resource_id: pickString(r, "resource_id", "resourceId", "target_id"),
    outcome: pickString(r, "outcome", "result", "status"),
    ip_address: pickString(r, "ip_address", "ip"),
    created_at: pickString(r, "created_at", "createdAt", "timestamp", "time"),
  };
}

export function normalizeAuditLogPage(payload: unknown) {
  return normalizePage(payload, normalizeAuditLog);
}

export function normalizeDetectionLog(raw: unknown): DetectionLogEntry {
  const r = asRecord(raw);
  return {
    ...r,
    id: pickString(r, "id", "log_id", "detection_log_id") ?? "",
    timestamp: pickString(r, "timestamp", "created_at", "at", "time"),
    investigation_id: pickString(r, "investigation_id", "investigationId"),
    artifact_type: pickString(r, "artifact_type", "artifactType"),
    source_type: pickString(r, "source_type", "source", "sourceType", "component"),
    outcome_code: pickString(r, "outcome_code", "outcome", "code", "result_code"),
    risk_level: pickString(r, "risk_level", "riskLevel"),
    latency_ms: pickNumber(r, "latency_ms", "latencyMs", "duration_ms"),
    status: pickString(r, "status", "state"),
  };
}

export function normalizeDetectionLogPage(payload: unknown) {
  return normalizePage(payload, normalizeDetectionLog);
}

/* -------------------------- loose json normalisation ----------------------- */

/** Normalise list payloads of plain records, keeping all fields. */
export function normalizeRecordPage<T extends Record<string, unknown> = Record<string, unknown>>(payload: unknown) {
  const page = normalizePage(payload);
  const items = page.items.filter(isRecord) as T[];
  return { ...page, items };
}

/** Read a label/value summary from arbitrary keyed counters. */
export function countEntries(value: unknown): Array<{ key: string; count: number }> {
  const record = asRecord(value);
  return Object.entries(record)
    .map(([key, raw]) => ({ key, count: asNumber(raw) ?? 0 }))
    .filter((entry) => entry.count > 0 || true);
}

export { asString, pickArray, pickRecord };
