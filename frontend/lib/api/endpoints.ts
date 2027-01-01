import {
  apiDelete,
  apiGet,
  apiPatch,
  apiPost,
  apiPut,
  apiRequest,
  buildUrl,
  downloadWithAuth,
  newIdempotencyKey,
  uploadWithProgress,
  type DownloadResult,
  type QueryParams,
} from "./client";
import { getAccessToken } from "./token";
import {
  countEntries,
  normalizeAgent,
  normalizeApiKey,
  normalizeApiKeyPage,
  normalizeAuditLogPage,
  normalizeCampaign,
  normalizeCampaignPage,
  normalizeDetectionLogPage,
  normalizeEvidence,
  normalizeEvidencePage,
  normalizeIncident,
  normalizeIncidentPage,
  normalizeIndicatorPage,
  normalizeInvitationPage,
  normalizeInvestigation,
  normalizeInvestigationPage,
  normalizeInvestigationStatus,
  normalizeMember,
  normalizeMemberPage,
  normalizeNotificationPage,
  normalizeProvider,
  normalizeProviders,
  normalizeResponseAction,
  normalizeResponseActionPage,
  normalizeRiskView,
  normalizeRule,
  normalizeRulePage,
  normalizeRun,
  normalizeRunPage,
  normalizeRunTrace,
  normalizeScanHistoryPage,
  normalizeTimeline,
  type RiskView,
  type TimelineEventView,
} from "./adapters";
import { isRecord, normalizePage, pick, pickBool, pickNumber, pickString } from "./normalize";
import type {
  AgentDefinition,
  AgentRun,
  AgentRunTrace,
  ApiKey,
  AuditLogEntry,
  AuthTokenResponse,
  Campaign,
  DetectionLogEntry,
  DetectionRule,
  EvidenceRecord,
  Incident,
  Indicator,
  Invitation,
  Investigation,
  InvestigationStatus,
  Member,
  NotificationItem,
  Paginated,
  ProviderStatus,
  RegisterResponse,
  ResponseAction,
  ScanHistoryItem,
  ThreatGraph,
} from "./types";

const enc = encodeURIComponent;

/* ---------------------------------- auth ---------------------------------- */

export function registerAccount(body: { email: string; password: string; full_name: string; organization_name?: string }) {
  return apiPost<RegisterResponse>("/auth/register", body, { auth: false });
}

export function verifyEmailToken(token: string) {
  return apiPost<AuthTokenResponse>("/auth/verify-email", { token }, { auth: false });
}

export function resendVerification(email: string) {
  return apiPost<unknown>("/auth/resend-verification", { email }, { auth: false });
}

export function forgotPassword(email: string) {
  return apiPost<Record<string, unknown>>("/auth/forgot-password", { email }, { auth: false });
}

export function resetPassword(token: string, newPassword: string) {
  return apiPost<Record<string, unknown>>("/auth/reset-password", { token, new_password: newPassword }, { auth: false });
}

export interface TotpEnrollment {
  otp_auth_url?: string;
  secret?: string;
  recovery_codes: string[];
}

export function enrollTotp() {
  return apiPost<unknown>("/auth/mfa/totp/enroll", {}).then((raw): TotpEnrollment => {
    const r = isRecord(raw) ? raw : {};
    const codes = pick(r, "recovery_codes", "codes");
    return {
      otp_auth_url: pickString(r, "otp_auth_url", "otpauth_url", "uri", "qr_code_url"),
      secret: pickString(r, "secret", "manual_entry_key"),
      recovery_codes: Array.isArray(codes) ? codes.map(String) : [],
    };
  });
}

export function verifyTotp(code: string) {
  return apiPost<unknown>("/auth/mfa/totp/verify", { code });
}

export interface StepUpResponse {
  access_token: string;
  expires_in?: number;
  auth_time?: string;
}

export async function stepUp(password: string, mfaFactor?: string): Promise<StepUpResponse> {
  const body: Record<string, unknown> = { password };
  if (mfaFactor) body.mfa_factor = mfaFactor;
  const raw = await apiPost<unknown>("/auth/step-up", body);
  const r = isRecord(raw) ? raw : {};
  const token = pickString(r, "access_token", "token");
  if (!token) {
    throw new Error("The API did not return a fresh session token for step-up verification.");
  }
  return { access_token: token, expires_in: pickNumber(r, "expires_in"), auth_time: pickString(r, "auth_time") };
}

export interface SessionInfo {
  id: string;
  device?: string;
  user_agent?: string;
  ip_address?: string;
  created_at?: string;
  last_used_at?: string;
  current?: boolean;
}

export function getSessions() {
  return apiGet<unknown>("/auth/sessions").then((raw): SessionInfo[] => {
    const list = Array.isArray(raw) ? raw : isRecord(raw) && Array.isArray(raw.items) ? raw.items : [];
    return list.filter(isRecord).map((r, index) => ({
      id: pickString(r, "id", "session_id") ?? `session-${index}`,
      device: pickString(r, "device", "device_name", "device_label"),
      user_agent: pickString(r, "user_agent"),
      ip_address: pickString(r, "ip_address", "ip"),
      created_at: pickString(r, "created_at"),
      last_used_at: pickString(r, "last_used_at", "last_active_at"),
      current: pickBool(r, "current", "is_current") ?? false,
    }));
  });
}

export function revokeSession(sessionId: string) {
  return apiDelete<unknown>(`/auth/sessions/${enc(sessionId)}`);
}

export function updateMe(body: { full_name?: string; preferences?: Record<string, unknown> }) {
  return apiPatch<unknown>("/users/me", body);
}

export function getNotificationPreferences() {
  return apiGet<unknown>("/users/me/notification-preferences").then((raw) => (isRecord(raw) ? raw : {}));
}

export function putNotificationPreferences(preferences: Record<string, unknown>) {
  return apiPut<unknown>("/users/me/notification-preferences", preferences).then((raw) => (isRecord(raw) ? raw : preferences));
}

/* ------------------------------ investigations ---------------------------- */

export interface InvestigationQuery {
  status?: string;
  artifact_type?: string;
  risk_level?: string;
  created_by?: string;
  from?: string;
  to?: string;
  q?: string;
  cursor?: string;
  limit?: number;
}

export async function listInvestigations(query: InvestigationQuery = {}): Promise<Paginated<Investigation>> {
  const raw = await apiGet<unknown>("/investigations", query as QueryParams);
  return normalizeInvestigationPage(raw);
}

export async function getInvestigation(id: string): Promise<Investigation> {
  return normalizeInvestigation(await apiGet<unknown>(`/investigations/${enc(id)}`));
}

export async function getInvestigationStatus(id: string): Promise<InvestigationStatus> {
  return normalizeInvestigationStatus(await apiGet<unknown>(`/investigations/${enc(id)}/status`));
}

export async function listInvestigationEvidence(
  id: string,
  query: { evidence_type?: string; category?: string; cursor?: string; limit?: number } = {},
): Promise<Paginated<EvidenceRecord>> {
  return normalizeEvidencePage(await apiGet<unknown>(`/investigations/${enc(id)}/evidence`, query as QueryParams));
}

export async function getEvidence(id: string): Promise<EvidenceRecord> {
  return normalizeEvidence(await apiGet<unknown>(`/evidence/${enc(id)}`));
}

export function downloadEvidenceRaw(evidenceId: string) {
  return downloadWithAuth(`/evidence/${enc(evidenceId)}/download`, undefined, `evidence-${evidenceId}`);
}

export async function getInvestigationReport(id: string): Promise<Record<string, unknown>> {
  const raw = await apiGet<unknown>(`/investigations/${enc(id)}/report`);
  return isRecord(raw) ? raw : {};
}

export function exportInvestigationReport(id: string, format: "pdf" | "json") {
  return downloadWithAuth(`/investigations/${enc(id)}/report/export`, { format }, `investigation-${id}-report.${format}`);
}

export async function cancelInvestigation(id: string): Promise<Investigation> {
  return normalizeInvestigation(await apiPost<unknown>(`/investigations/${enc(id)}/cancel`, {}));
}

export async function rescanInvestigation(id: string): Promise<Investigation> {
  return normalizeInvestigation(await apiPost<unknown>(`/investigations/${enc(id)}/rescan`, {}, { idempotencyKey: newIdempotencyKey() }));
}

export type FeedbackLabel = "confirmed_threat" | "benign" | "unsure";

export function submitFeedback(id: string, label: FeedbackLabel, notes?: string) {
  return apiPost<unknown>(`/investigations/${enc(id)}/feedback`, notes ? { label, notes } : { label });
}

export async function getInvestigationTimeline(id: string): Promise<TimelineEventView[]> {
  // The spec has no dedicated REST timeline endpoint; events are delivered over SSE. The
  // status/evidence data covers progress, so a 404/405 is treated as "no timeline available".
  const raw = await apiGet<unknown>(`/investigations/${enc(id)}/events`, { format: "json" });
  return normalizeTimeline(raw);
}

/* --------------------------------- scans ---------------------------------- */

export interface ScanSubmitResult {
  investigation: Investigation;
}

function parseScanResponse(raw: unknown): ScanSubmitResult {
  return { investigation: normalizeInvestigation(raw) };
}

export async function scanUrl(body: { url: string; context?: string; force?: boolean }) {
  return parseScanResponse(await apiPost<unknown>("/scan/url", body, { idempotencyKey: newIdempotencyKey() }));
}

export async function scanMessage(body: {
  text: string;
  channel: "sms" | "whatsapp" | "rcs" | "other";
  sender_hint?: string;
  context?: string;
  force?: boolean;
}) {
  return parseScanResponse(await apiPost<unknown>("/scan/message", body, { idempotencyKey: newIdempotencyKey() }));
}

function appendOptional(form: FormData, key: string, value: string | boolean | undefined) {
  if (value === undefined || value === "") return;
  form.append(key, String(value));
}

export async function scanEmailFile(
  file: File,
  options: { context?: string; force?: boolean; onProgress?: (percent: number) => void; signal?: AbortSignal } = {},
) {
  const form = new FormData();
  form.append("file", file, file.name);
  appendOptional(form, "context", options.context);
  appendOptional(form, "force", options.force);
  const raw = await uploadWithProgress<unknown>("/scan/email", {
    formData: form,
    onProgress: options.onProgress,
    signal: options.signal,
    idempotencyKey: newIdempotencyKey(),
  });
  return parseScanResponse(raw);
}

export async function scanEmailRaw(body: { raw_email: string; context?: string; force?: boolean }) {
  return parseScanResponse(await apiPost<unknown>("/scan/email", body, { idempotencyKey: newIdempotencyKey() }));
}

export async function scanQrImage(
  image: File,
  options: { context?: string; force?: boolean; onProgress?: (percent: number) => void; signal?: AbortSignal } = {},
) {
  const form = new FormData();
  form.append("image", image, image.name);
  appendOptional(form, "context", options.context);
  appendOptional(form, "force", options.force);
  const raw = await uploadWithProgress<unknown>("/scan/qr", {
    formData: form,
    onProgress: options.onProgress,
    signal: options.signal,
    idempotencyKey: newIdempotencyKey(),
  });
  return parseScanResponse(raw);
}

export async function scanFileUpload(
  file: File,
  options: { context?: string; force?: boolean; onProgress?: (percent: number) => void; signal?: AbortSignal } = {},
) {
  const form = new FormData();
  form.append("file", file, file.name);
  appendOptional(form, "context", options.context);
  appendOptional(form, "force", options.force);
  const raw = await uploadWithProgress<unknown>("/scan/file", {
    formData: form,
    onProgress: options.onProgress,
    signal: options.signal,
    idempotencyKey: newIdempotencyKey(),
  });
  return parseScanResponse(raw);
}

/* ------------------------------ intelligence ------------------------------ */

export interface IndicatorQuery {
  indicator_type?: string;
  q?: string;
  verdict?: string;
  campaign_id?: string;
  from?: string;
  to?: string;
  cursor?: string;
  limit?: number;
}

export async function listIndicators(query: IndicatorQuery = {}): Promise<Paginated<Indicator>> {
  return normalizeIndicatorPage(await apiGet<unknown>("/intelligence/indicators", query as QueryParams));
}

export async function getIndicator(id: string): Promise<Indicator & { raw: Record<string, unknown> }> {
  const raw = await apiGet<unknown>(`/intelligence/indicators/${enc(id)}`);
  const page = normalizeIndicatorPage(raw);
  const base = page.items[0] ?? { id };
  return { ...base, ...(isRecord(raw) ? raw : {}), raw: isRecord(raw) ? raw : {} } as Indicator & { raw: Record<string, unknown> };
}

export interface CampaignQuery {
  status?: string;
  from?: string;
  to?: string;
  cursor?: string;
  limit?: number;
}

export async function listCampaigns(query: CampaignQuery = {}): Promise<Paginated<Campaign>> {
  return normalizeCampaignPage(await apiGet<unknown>("/intelligence/campaigns", query as QueryParams));
}

export async function getCampaign(id: string): Promise<Campaign & { raw: Record<string, unknown> }> {
  const raw = await apiGet<unknown>(`/intelligence/campaigns/${enc(id)}`);
  return { ...normalizeCampaign(raw), ...(isRecord(raw) ? raw : {}), raw: isRecord(raw) ? raw : {} } as Campaign & { raw: Record<string, unknown> };
}

export async function patchCampaign(id: string, body: { name?: string; status?: string }): Promise<Campaign> {
  return normalizeCampaign(await apiPatch<unknown>(`/intelligence/campaigns/${enc(id)}`, body));
}

export async function getThreatGraph(
  rootId: string,
  query: { depth?: number; limit?: number; include_incidents?: boolean } = {},
): Promise<ThreatGraph> {
  const raw = await apiGet<unknown>(`/intelligence/graph/${enc(rootId)}`, query as QueryParams);
  return normalizeGraph(raw);
}

export async function expandThreatGraph(
  rootId: string,
  nodeId: string,
  query: { depth?: number; limit?: number; include_incidents?: boolean } = {},
): Promise<ThreatGraph> {
  const raw = await apiGet<unknown>(`/intelligence/graph/${enc(rootId)}/expand`, { node_id: nodeId, ...query } as QueryParams);
  return normalizeGraph(raw);
}

function normalizeGraph(raw: unknown): ThreatGraph {
  const r = isRecord(raw) ? raw : {};
  const nodesRaw = Array.isArray(r.nodes) ? r.nodes : [];
  const edgesRaw = Array.isArray(r.edges) ? r.edges : [];
  const nodes = nodesRaw.filter(isRecord).map((node, index) => ({
    ...node,
    id: pickString(node, "id", "node_id") ?? `node-${index}`,
    type: pickString(node, "type", "node_type"),
    label: pickString(node, "label", "name", "title") ?? `Node ${index + 1}`,
    risk_level: pickString(node, "risk_level", "riskLevel", "risk"),
    meta: isRecord(node.meta) ? node.meta : isRecord(node.metadata) ? node.metadata : {},
  }));
  const edges = edgesRaw
    .filter(isRecord)
    .map((edge, index) => ({
      ...edge,
      id: pickString(edge, "id", "edge_id") ?? `edge-${index}`,
      source: pickString(edge, "source", "from") ?? "",
      target: pickString(edge, "target", "to") ?? "",
      type: pickString(edge, "type", "label", "relation"),
      confidence: pickNumber(edge, "confidence"),
      evidence_ids: Array.isArray(edge.evidence_ids) ? (edge.evidence_ids as unknown[]).map(String) : undefined,
    }))
    .filter((edge) => edge.source && edge.target);
  return {
    root_id: pickString(r, "root_id", "rootId"),
    root_type: pickString(r, "root_type", "rootType"),
    nodes,
    edges,
    truncated: pickBool(r, "truncated") ?? false,
    generated_at: pickString(r, "generated_at", "generatedAt"),
  };
}

/** Provider catalogue. Prefer the org integrations endpoint (richer); 404/403 falls back to /providers. */
export async function listProviderStatuses(orgId: string): Promise<ProviderStatus[]> {
  try {
    const raw = await apiGet<unknown>(`/organizations/${enc(orgId)}/integrations`);
    return normalizeProviders(raw).map((provider, index) => normalizeProvider(provider, index));
  } catch (error) {
    const status = (error as { status?: number }).status;
    if (status === 403 || status === 404 || status === 405) {
      const raw = await apiGet<unknown>("/providers");
      return normalizeProviders(raw);
    }
    throw error;
  }
}

/* ---------------------------------- agents -------------------------------- */

export async function listAgents(): Promise<AgentDefinition[]> {
  const raw = await apiGet<unknown>("/agents");
  const list = Array.isArray(raw) ? raw : isRecord(raw) && Array.isArray(raw.items) ? raw.items : isRecord(raw) && Array.isArray(raw.agents) ? raw.agents : [];
  return list.filter(isRecord).map(normalizeAgent);
}

export interface AgentRunQuery {
  status?: string;
  investigation_id?: string;
  from?: string;
  to?: string;
  cursor?: string;
  limit?: number;
}

export async function listAgentRuns(agentKey: string, query: AgentRunQuery = {}): Promise<Paginated<AgentRun>> {
  return normalizeRunPage(await apiGet<unknown>(`/agents/${enc(agentKey)}/runs`, query as QueryParams));
}

export async function getRunTrace(runId: string): Promise<AgentRunTrace> {
  return normalizeRunTrace(await apiGet<unknown>(`/agents/runs/${enc(runId)}/trace`), runId);
}

/* --------------------------------- response ------------------------------- */

export interface ResponseActionQuery {
  status?: string;
  approval_status?: string;
  action_type?: string;
  investigation_id?: string;
  incident_id?: string;
  cursor?: string;
  limit?: number;
}

export async function listResponseActions(query: ResponseActionQuery = {}): Promise<Paginated<ResponseAction>> {
  return normalizeResponseActionPage(await apiGet<unknown>("/response/actions", query as QueryParams));
}

export async function getResponseAction(id: string): Promise<ResponseAction> {
  return normalizeResponseAction(await apiGet<unknown>(`/response/actions/${enc(id)}`));
}

export async function createResponseAction(body: {
  investigation_id: string;
  action_type: string;
  target_ref?: string;
  reason: string;
  parameters?: Record<string, unknown>;
}): Promise<ResponseAction> {
  return normalizeResponseAction(await apiPost<unknown>("/response/actions", body, { idempotencyKey: newIdempotencyKey() }));
}

export async function approveResponseAction(id: string, expectedVersion: number, reason?: string): Promise<ResponseAction> {
  return normalizeResponseAction(
    await apiPost<unknown>(`/response/actions/${enc(id)}/approve`, reason ? { expected_version: expectedVersion, reason } : { expected_version: expectedVersion }),
  );
}

export async function rejectResponseAction(id: string, expectedVersion: number, reason: string): Promise<ResponseAction> {
  return normalizeResponseAction(await apiPost<unknown>(`/response/actions/${enc(id)}/reject`, { expected_version: expectedVersion, reason }));
}

export async function cancelResponseAction(id: string): Promise<ResponseAction> {
  return normalizeResponseAction(await apiPost<unknown>(`/response/actions/${enc(id)}/cancel`, {}));
}

export interface IncidentQuery {
  status?: string;
  severity?: string;
  assignee_id?: string;
  investigation_id?: string;
  campaign_id?: string;
  cursor?: string;
  limit?: number;
}

export async function listIncidents(query: IncidentQuery = {}): Promise<Paginated<Incident>> {
  return normalizeIncidentPage(await apiGet<unknown>("/incidents", query as QueryParams));
}

export async function getIncident(id: string): Promise<Incident> {
  return normalizeIncident(await apiGet<unknown>(`/incidents/${enc(id)}`));
}

export async function createIncident(body: {
  title: string;
  severity: string;
  investigation_id?: string;
  campaign_id?: string;
  assignee_id?: string;
}): Promise<Incident> {
  const payload: Record<string, unknown> = { title: body.title, severity: body.severity };
  if (body.investigation_id) payload.investigation_id = body.investigation_id;
  if (body.campaign_id) payload.campaign_id = body.campaign_id;
  if (body.assignee_id) payload.assignee_id = body.assignee_id;
  return normalizeIncident(await apiPost<unknown>("/incidents", payload, { idempotencyKey: newIdempotencyKey() }));
}

export async function patchIncident(
  id: string,
  body: { expected_version: number; title?: string; severity?: string; status?: string; assignee_id?: string | null },
): Promise<Incident> {
  return normalizeIncident(await apiPatch<unknown>(`/incidents/${enc(id)}`, body));
}

export async function getIncidentTimeline(id: string): Promise<TimelineEventView[]> {
  return normalizeTimeline(await apiGet<unknown>(`/incidents/${enc(id)}/timeline`));
}

/* --------------------------- dashboard / history -------------------------- */

export type Period = "7d" | "30d" | "90d";

export interface NamedCount {
  key: string;
  label: string;
  count: number;
}

export interface DailyPoint {
  date: string;
  count: number;
}

export interface OverviewView {
  activeInvestigations: number | null;
  completedInPeriod: number | null;
  pendingApprovals: number | null;
  openIncidents: number | null;
  totalInPeriod: number | null;
  riskDistribution: NamedCount[];
  volumeSeries: DailyPoint[];
  needsAttention: Investigation[];
  recentInvestigations: Investigation[];
  hasAnyData: boolean;
  raw: Record<string, unknown>;
}

function toCount(value: unknown): number | null {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (isRecord(value)) {
    const n = pickNumber(value, "count", "total", "value");
    return n ?? null;
  }
  return null;
}

function toNamedCounts(raw: unknown): NamedCount[] {
  if (Array.isArray(raw)) {
    return raw.filter(isRecord).map((item) => {
      const key = pickString(item, "key", "level", "risk_level", "status", "label", "name") ?? "unknown";
      return {
        key,
        label: pickString(item, "label", "name") ?? key.replace(/_/g, " "),
        count: pickNumber(item, "count", "value", "total") ?? 0,
      };
    });
  }
  if (isRecord(raw)) {
    return countEntries(raw).map(({ key, count }) => ({ key, label: key.replace(/_/g, " "), count }));
  }
  return [];
}

function toSeries(raw: unknown): DailyPoint[] {
  const list = Array.isArray(raw) ? raw : [];
  return list
    .filter(isRecord)
    .map((point) => ({
      date: pickString(point, "date", "day", "bucket", "timestamp") ?? "",
      count: pickNumber(point, "count", "value", "total") ?? 0,
    }))
    .filter((point) => point.date);
}

export async function getDashboardOverview(period: Period): Promise<OverviewView> {
  const raw = await apiGet<unknown>("/dashboard/overview", { period });
  const r = isRecord(raw) ? raw : {};
  const kpis = isRecord(r.kpis) ? r.kpis : r;
  const counts = isRecord(r.counts) ? r.counts : r;
  const byStatus = isRecord(r.by_status) ? r.by_status : isRecord(r.counts_by_status) ? r.counts_by_status : r.countsByStatus;
  const recentRaw = pick(r, "recent_investigations", "recentInvestigations", "recent");
  const attentionRaw = pick(r, "needs_attention", "needsAttention", "attention");
  const riskRaw = pick(r, "risk_distribution", "riskDistribution", "by_risk", "byRisk", "risk_levels");
  const seriesRaw = pick(r, "scan_volume_series", "scanVolumeSeries", "volume_series", "volumeSeries", "scan_volume", "timeseries", "series", "daily");
  const recent = normalizeInvestigationPage(recentRaw).items;
  const attention = normalizeInvestigationPage(attentionRaw).items;
  const activeInvestigationCount = normalizeInvestigationPage(isRecord(r.active_investigations) ? r.active_investigations : undefined).items.length;
  const riskDistribution = toNamedCounts(riskRaw);
  if (riskDistribution.length === 0 && byStatus === undefined) {
    // no alternatives available
  }
  return {
    activeInvestigations: toCount(pick(kpis, "active_investigations", "activeInvestigations")) ?? (isRecord(r.active_investigations) ? normalizeInvestigationPage(r.active_investigations).items.length : null) ?? (activeInvestigationCount || null),
    completedInPeriod: toCount(pick(kpis, "completed_in_period", "completedInPeriod", "completed", "investigations_completed")),
    pendingApprovals: toCount(pick(kpis, "pending_approvals", "pendingApprovals", "open_approvals", "awaiting_approval")),
    openIncidents: toCount(pick(kpis, "open_incidents", "openIncidents", "incidents_open")),
    totalInPeriod: toCount(pick(counts, "investigations", "total_investigations", "totalInvestigations", "total")),
    riskDistribution,
    volumeSeries: toSeries(seriesRaw),
    needsAttention: attention,
    recentInvestigations: recent,
    hasAnyData: Object.keys(r).length > 0,
    raw: r,
  };
}

export interface ScanHistoryQuery {
  artifact_type?: string;
  status?: string;
  risk_level?: string;
  from?: string;
  to?: string;
  q?: string;
  cursor?: string;
  limit?: number;
}

export async function listScanHistory(query: ScanHistoryQuery = {}): Promise<Paginated<ScanHistoryItem>> {
  return normalizeScanHistoryPage(await apiGet<unknown>("/scan-history", query as QueryParams));
}

export interface DetectionLogQuery {
  investigation_id?: string;
  source_type?: string;
  status?: string;
  from?: string;
  to?: string;
  cursor?: string;
  limit?: number;
}

export async function listDetectionLogs(orgId: string, query: DetectionLogQuery = {}): Promise<Paginated<DetectionLogEntry>> {
  return normalizeDetectionLogPage(await apiGet<unknown>(`/organizations/${enc(orgId)}/detection-logs`, query as QueryParams));
}

export interface NotificationQuery {
  unread_only?: boolean;
  cursor?: string;
  limit?: number;
}

export async function listNotifications(query: NotificationQuery = {}): Promise<Paginated<NotificationItem>> {
  return normalizeNotificationPage(await apiGet<unknown>("/notifications", query as QueryParams));
}

export async function getUnreadCount(): Promise<number> {
  const raw = await apiGet<unknown>("/notifications/unread-count");
  if (isRecord(raw)) return pickNumber(raw, "unread_count", "unreadCount", "count") ?? 0;
  return typeof raw === "number" ? raw : 0;
}

export function markNotificationRead(id: string) {
  return apiPost<unknown>(`/notifications/${enc(id)}/read`, {});
}

export function markAllNotificationsRead() {
  return apiPost<unknown>("/notifications/read-all", {});
}

/* --------------------------------- analytics ------------------------------- */

export interface AnalyticsMetric {
  key: string;
  label: string;
  value: number | null;
  unit?: string;
  hint?: string;
}

export interface AnalyticsSeries {
  key: string;
  label: string;
  points: DailyPoint[];
}

export interface AnalyticsView {
  insufficient: boolean;
  sampleSize: number | null;
  labelCoverage: number | null;
  note: string | null;
  metrics: AnalyticsMetric[];
  series: AnalyticsSeries[];
  breakdown: Array<{ title: string; rows: NamedCount[] }>;
  raw: Record<string, unknown>;
}

const ANALYTICS_LABELS: Record<string, string> = {
  precision: "Precision",
  recall: "Recall",
  f1: "F1 score",
  f1_score: "F1 score",
  false_positive_rate: "False-positive rate",
  fpr: "False-positive rate",
  true_positive_rate: "True-positive rate",
  accuracy: "Accuracy",
  n: "Labelled cases",
  sample_size: "Sample size",
  labelled_cases: "Labelled cases",
  labeled_cases: "Labelled cases",
  label_coverage: "Label coverage",
  completion_rate: "Completion rate",
  success_rate: "Success rate",
  failure_rate: "Failure rate",
  p50_latency_ms: "Median latency (p50)",
  p95_latency_ms: "95th percentile latency (p95)",
  p95_duration_ms: "95th percentile duration (p95)",
  budget_exhaustion_rate: "Budget exhaustion rate",
  cost_per_investigation_usd: "Cost per investigation",
  tool_success_rate: "Tool success rate",
  evidence_coverage: "Evidence coverage",
  total_runs: "Agent runs",
  runs: "Runs",
  failed_runs: "Failed runs",
  avg_latency_ms: "Average latency",
  total_cost_usd: "Total cost",
  per_day: "Per day",
  per_investigation: "Per investigation",
  investigations: "Investigations",
  average: "Average",
  approval_turnaround_seconds: "Average approval turnaround",
  verification_rate: "Verification pass rate",
  latency_ms: "Latency",
};

function metricLabel(key: string): string {
  return (
    ANALYTICS_LABELS[key] ??
    key
      .replace(/[_-]+/g, " ")
      .replace(/\b\w/g, (c) => c.toUpperCase())
  );
}

function collectMetrics(source: Record<string, unknown>): AnalyticsMetric[] {
  const metrics: AnalyticsMetric[] = [];
  for (const [key, value] of Object.entries(source)) {
    if (typeof value === "number" && Number.isFinite(value)) {
      metrics.push({ key, label: metricLabel(key), value });
    } else if (isRecord(value)) {
      const nested = pickNumber(value, "value", "rate", "count", "p50", "p95", "amount");
      if (nested !== undefined) {
        metrics.push({
          key,
          label: metricLabel(key),
          value: nested,
          unit: pickString(value, "unit"),
          hint: pickString(value, "note", "hint", "description"),
        });
      }
    }
  }
  return metrics;
}

function collectSeries(source: Record<string, unknown>): AnalyticsSeries[] {
  const result: AnalyticsSeries[] = [];
  for (const [key, value] of Object.entries(source)) {
    const candidate = Array.isArray(value) ? value : isRecord(value) ? pick(value, "series", "points", "items") : undefined;
    if (Array.isArray(candidate) && candidate.length > 0 && candidate.every((p) => isRecord(p) && (p.date !== undefined || p.day !== undefined || p.bucket !== undefined))) {
      result.push({ key, label: metricLabel(key), points: toSeries(candidate) });
    }
  }
  return result;
}

function collectBreakdowns(source: Record<string, unknown>): Array<{ title: string; rows: NamedCount[] }> {
  const skip = /^(precision|recall|f1|f1_score|false_positive_rate|fpr|accuracy|n|sample_size|labelled_cases|labeled_cases|label_coverage|insufficient_data|note|notes|period|generated_at)$/i;
  const result: Array<{ title: string; rows: NamedCount[] }> = [];
  for (const [key, value] of Object.entries(source)) {
    if (skip.test(key)) continue;
    if (Array.isArray(value) && value.length > 0 && value.every((item) => isRecord(item))) {
      const rows = toNamedCounts(value);
      if (rows.some((row) => row.count > 0)) result.push({ title: metricLabel(key), rows });
    } else if (isRecord(value) && !collectMetrics({ v: value }).length && !Array.isArray(pick(value, "series", "points", "items"))) {
      const entries = Object.entries(value).filter(([, v]) => typeof v === "number");
      if (entries.length > 0 && entries.length <= 20) {
        result.push({ title: metricLabel(key), rows: entries.map(([k, v]) => ({ key: k, label: metricLabel(k), count: v as number })) });
      }
    }
  }
  return result;
}

function normalizeAnalytics(raw: unknown): AnalyticsView {
  const r = isRecord(raw) ? raw : {};
  const metricsSource = isRecord(r.metrics) ? r.metrics : r;
  const sampleSize =
    pickNumber(r, "sample_size", "sampleSize", "n", "labelled_cases", "labeled_cases") ??
    (isRecord(r.metrics) ? pickNumber(r.metrics, "n", "sample_size", "labelled_cases") : undefined) ??
    null;
  const labelCoverageRaw = pick(r, "label_coverage", "labelCoverage");
  let labelCoverage: number | null = null;
  if (typeof labelCoverageRaw === "number" && Number.isFinite(labelCoverageRaw)) {
    labelCoverage = labelCoverageRaw <= 1 ? Math.round(labelCoverageRaw * 1000) / 10 : Math.round(labelCoverageRaw * 10) / 10;
  }
  const insufficientRaw = pick(r, "insufficient_data", "insufficientData");
  const metrics = collectMetrics(metricsSource).filter((metric) => !["sample_size", "labelled_cases", "labeled_cases"].includes(metric.key));
  const insufficient = insufficientRaw === true || (isRecord(insufficientRaw) && Object.keys(insufficientRaw).length > 0);
  return {
    insufficient: insufficient || (metrics.length === 0 && Object.keys(r).length === 0),
    sampleSize,
    labelCoverage,
    note: pickString(r, "note", "notes", "message", "description") ?? (isRecord(insufficientRaw) ? pickString(insufficientRaw, "message", "reason", "detail") : undefined) ?? null,
    metrics,
    series: collectSeries(r),
    breakdown: collectBreakdowns(r),
    raw: r,
  };
}

async function analyticsGet(orgId: string, section: string, period: Period): Promise<AnalyticsView> {
  const raw = await apiGet<unknown>(`/organizations/${enc(orgId)}/analytics/${section}`, { period });
  return normalizeAnalytics(raw);
}

export const getAnalyticsOverview = (orgId: string, period: Period) => analyticsGet(orgId, "overview", period);
export const getAnalyticsDetections = (orgId: string, period: Period) => analyticsGet(orgId, "detections", period);
export const getAnalyticsInvestigations = (orgId: string, period: Period) => analyticsGet(orgId, "investigations", period);
export const getAnalyticsAgents = (orgId: string, period: Period) => analyticsGet(orgId, "agents", period);
/** Optional endpoint (not in the fixed docs/05 list). 404/405 surfaces as ApiError for an honest state. */
export const getAnalyticsOperations = (orgId: string, period: Period) => analyticsGet(orgId, "operations", period);

export interface UsageView {
  counters: Array<{ key: string; label: string; used: number | null; limit: number | null; unit?: string; resetsAt?: string }>;
  plan: string | null;
  raw: Record<string, unknown>;
}

export async function getUsage(orgId: string): Promise<UsageView> {
  const raw = await apiGet<unknown>(`/organizations/${enc(orgId)}/usage`);
  const r = isRecord(raw) ? raw : {};
  const source = isRecord(r.counters) ? r.counters : isRecord(r.usage) ? r.usage : r;
  const counters: UsageView["counters"] = [];
  for (const [key, value] of Object.entries(source)) {
    if (["plan", "plan_name", "period", "resets_at", "reset_at", "organization_id"].includes(key)) continue;
    if (typeof value === "number") {
      counters.push({ key, label: metricLabel(key), used: value, limit: null });
    } else if (isRecord(value)) {
      const used = pickNumber(value, "used", "current", "count");
      const limit = pickNumber(value, "limit", "quota", "max");
      if (used !== undefined || limit !== undefined) {
        counters.push({
          key,
          label: pickString(value, "label") ?? metricLabel(key),
          used: used ?? null,
          limit: limit ?? null,
          unit: pickString(value, "unit"),
          resetsAt: pickString(value, "resets_at", "reset_at", "reset_date"),
        });
      }
    }
  }
  return { counters, plan: pickString(r, "plan", "plan_name") ?? null, raw: r };
}

/* ------------------------------ organizations ------------------------------ */

export interface OrganizationDetail {
  id: string;
  name: string;
  slug?: string;
  timezone?: string;
  retention_days?: number | null;
  deletion_scheduled_at?: string | null;
  deletion_requested_at?: string | null;
  notification_defaults?: Record<string, unknown>;
  [key: string]: unknown;
}

export async function getOrganization(orgId: string): Promise<OrganizationDetail> {
  const raw = getOrganizationRaw(await apiGet<unknown>(`/organizations/${enc(orgId)}`));
  return raw;
}

function getOrganizationRaw(raw: unknown): OrganizationDetail {
  const r = isRecord(raw) ? raw : {};
  const nested = isRecord(r.organization) ? r.organization : r;
  const retention = pick(nested, "retention_days", "data_retention_days", "retention");
  const deletion = pick(nested, "deletion", "pending_deletion");
  return {
    ...nested,
    id: pickString(nested, "id", "organization_id") ?? "",
    name: pickString(nested, "name") ?? "Organization",
    slug: pickString(nested, "slug"),
    timezone: pickString(nested, "timezone"),
    retention_days: typeof retention === "number" ? retention : null,
    deletion_scheduled_at:
      pickString(nested, "deletion_scheduled_at", "deletion_effective_at", "scheduled_deletion_at") ??
      (isRecord(deletion) ? pickString(deletion, "scheduled_at", "effective_at", "delete_after") : undefined) ??
      null,
    notification_defaults: isRecord(pick(nested, "notification_defaults", "notifications")) ? (pick(nested, "notification_defaults", "notifications") as Record<string, unknown>) : undefined,
  };
}

export async function patchOrganization(
  orgId: string,
  body: { name?: string; timezone?: string; retention_days?: number; notification_defaults?: Record<string, unknown> },
): Promise<OrganizationDetail> {
  return getOrganizationRaw(await apiPatch<unknown>(`/organizations/${enc(orgId)}`, body));
}

export async function scheduleOrganizationDeletion(orgId: string, confirmation: string) {
  return apiRequestDelete(`/organizations/${enc(orgId)}`, { confirmation });
}

async function apiRequestDelete(path: string, body: unknown) {
  // DELETE with a JSON body (typed confirmation / step-up token).
  return apiRequest<unknown>(path, { method: "DELETE", body });
}

export function cancelOrganizationDeletion(orgId: string) {
  return apiPost<unknown>(`/organizations/${enc(orgId)}/deletion/cancel`, {});
}

/* ---------------------------------- members -------------------------------- */

export async function listMembers(orgId: string, query: { cursor?: string; limit?: number; q?: string; role?: string } = {}): Promise<Paginated<Member>> {
  return normalizeMemberPage(await apiGet<unknown>(`/organizations/${enc(orgId)}/members`, query as QueryParams));
}

export async function patchMember(
  orgId: string,
  userId: string,
  body: { role: string; expected_version?: number },
): Promise<Member> {
  return normalizeMember(await apiPatch<unknown>(`/organizations/${enc(orgId)}/members/${enc(userId)}`, body));
}

export function removeMember(orgId: string, userId: string) {
  return apiDelete<unknown>(`/organizations/${enc(orgId)}/members/${enc(userId)}`);
}

export async function listInvitations(orgId: string): Promise<Paginated<Invitation>> {
  return normalizeInvitationPage(await apiGet<unknown>(`/organizations/${enc(orgId)}/invitations`));
}

export async function createInvitation(orgId: string, body: { email: string; role: string }): Promise<Invitation> {
  const raw = await apiPost<unknown>(`/organizations/${enc(orgId)}/invitations`, body, { idempotencyKey: newIdempotencyKey() });
  return normalizeInvitationPage(raw).items[0] ?? normalizeInvitationPage([raw]).items[0] ?? { id: "", ...body };
}

export function revokeInvitation(orgId: string, invitationId: string) {
  return apiDelete<unknown>(`/organizations/${enc(orgId)}/invitations/${enc(invitationId)}`);
}

export function acceptInvitation(token: string) {
  return apiPost<unknown>("/invitations/accept", { token });
}

/* ----------------------------------- rules --------------------------------- */

export async function listDetectionRules(
  orgId: string,
  query: { artifact_type?: string; rule_type?: string; enabled?: boolean } = {},
): Promise<DetectionRule[]> {
  const raw = await apiGet<unknown>(`/organizations/${enc(orgId)}/detection-rules`, query as QueryParams);
  return normalizeRulePage(raw).items;
}

export async function createDetectionRule(orgId: string, body: Record<string, unknown>): Promise<DetectionRule> {
  return normalizeRule(await apiPost<unknown>(`/organizations/${enc(orgId)}/detection-rules`, body));
}

export async function updateDetectionRule(orgId: string, ruleId: string, body: Record<string, unknown>): Promise<DetectionRule> {
  return normalizeRule(await apiPatch<unknown>(`/organizations/${enc(orgId)}/detection-rules/${enc(ruleId)}`, body));
}

export function deleteDetectionRule(orgId: string, ruleId: string) {
  return apiDelete<unknown>(`/organizations/${enc(orgId)}/detection-rules/${enc(ruleId)}`);
}

export interface RuleTestResult {
  matched: boolean;
  matches: Array<{ start?: number; end?: number; text?: string; group?: string }>;
  durationMs?: number;
  raw: Record<string, unknown>;
}

export async function testDetectionRule(orgId: string, body: Record<string, unknown>): Promise<RuleTestResult> {
  const raw = await apiPost<unknown>(`/organizations/${enc(orgId)}/detection-rules/test`, body);
  const r = isRecord(raw) ? raw : {};
  const matchesRaw = Array.isArray(r.matches) ? r.matches : [];
  return {
    matched: pickBool(r, "matched", "matches_found") ?? matchesRaw.length > 0,
    matches: matchesRaw.filter(isRecord).map((m) => ({
      start: pickNumber(m, "start", "start_index"),
      end: pickNumber(m, "end", "end_index"),
      text: pickString(m, "text", "match", "value"),
      group: pickString(m, "group", "name"),
    })),
    durationMs: pickNumber(r, "duration_ms", "durationMs", "timing_ms", "latency_ms", "elapsed_ms"),
    raw: r,
  };
}

/* -------------------------------- integrations ------------------------------ */

export interface ProviderConfigField {
  key: string;
  label: string;
  type: "text" | "password" | "url" | "number" | "select" | "boolean";
  required?: boolean;
  secret?: boolean;
  placeholder?: string;
  hint?: string;
  options?: string[];
  value?: unknown;
  configured?: boolean;
}

export function providerFields(provider: ProviderStatus): ProviderConfigField[] {
  const raw = pick(provider, "config_fields", "fields", "schema");
  if (Array.isArray(raw)) {
    return raw.filter(isRecord).map((field, index) => {
      const key = pickString(field, "key", "name", "id") ?? `field_${index + 1}`;
      const typeRaw = (pickString(field, "type", "input_type", "kind") ?? "text").toLowerCase();
      const secret = pickBool(field, "secret", "write_only", "sensitive", "is_secret") ?? ["password", "secret"].includes(typeRaw);
      const type: ProviderConfigField["type"] = secret
        ? "password"
        : typeRaw === "url" || typeRaw === "number" || typeRaw === "select" || typeRaw === "boolean"
          ? (typeRaw as ProviderConfigField["type"])
          : "text";
      const optionsRaw = pick(field, "options", "choices", "enum");
      return {
        key,
        label: pickString(field, "label", "title", "name") ?? metricLabel(key),
        type,
        required: pickBool(field, "required") ?? false,
        secret,
        placeholder: pickString(field, "placeholder"),
        hint: pickString(field, "hint", "help", "description"),
        options: Array.isArray(optionsRaw) ? optionsRaw.map(String) : undefined,
        value: pick(field, "value", "default"),
        configured: pickBool(field, "configured", "is_set", "has_value"),
      };
    });
  }
  const config = provider.config;
  if (isRecord(config)) {
    return Object.entries(config).map(([key, value]) => ({
      key,
      label: metricLabel(key),
      type: typeof value === "boolean" ? "boolean" : "text",
      value,
    }));
  }
  return [];
}

export interface IntegrationListResult {
  providers: ProviderStatus[];
  raw: Record<string, unknown>;
}

export async function listIntegrations(orgId: string): Promise<IntegrationListResult> {
  const raw = await apiGet<unknown>(`/organizations/${enc(orgId)}/integrations`);
  return { providers: normalizeProviders(raw), raw: isRecord(raw) ? raw : {} };
}

export function saveIntegration(
  orgId: string,
  providerKey: string,
  body: { enabled?: boolean; config?: Record<string, unknown>; secrets?: Record<string, unknown> },
) {
  return apiPut<unknown>(`/organizations/${enc(orgId)}/integrations/${enc(providerKey)}`, body);
}

export interface IntegrationTestResult {
  ok: boolean;
  status?: string;
  latencyMs?: number;
  message?: string;
}

export async function testIntegration(orgId: string, providerKey: string): Promise<IntegrationTestResult> {
  const raw = await apiPost<unknown>(`/organizations/${enc(orgId)}/integrations/${enc(providerKey)}/test`, {});
  const r = isRecord(raw) ? raw : {};
  return {
    ok: pickBool(r, "ok", "success") ?? false,
    status: pickString(r, "status"),
    latencyMs: pickNumber(r, "latency_ms", "latencyMs"),
    message: pickString(r, "message", "detail"),
  };
}

export function disconnectIntegration(orgId: string, providerKey: string) {
  return apiDelete<unknown>(`/organizations/${enc(orgId)}/integrations/${enc(providerKey)}`);
}

/* ----------------------------------- audit ---------------------------------- */

export interface AuditLogQuery {
  action?: string;
  actor_id?: string;
  resource_type?: string;
  resource_id?: string;
  from?: string;
  to?: string;
  cursor?: string;
  limit?: number;
}

export async function listAuditLogs(orgId: string, query: AuditLogQuery = {}): Promise<Paginated<AuditLogEntry>> {
  return normalizeAuditLogPage(await apiGet<unknown>(`/organizations/${enc(orgId)}/audit-logs`, query as QueryParams));
}

export function exportAuditLogs(orgId: string, query: { format?: "csv" | "jsonl"; from?: string; to?: string } = {}): Promise<DownloadResult> {
  return downloadWithAuth(
    `/organizations/${enc(orgId)}/audit-logs/export`,
    { format: "csv", ...query },
    `audit-logs.${query.format ?? "csv"}`,
  );
}

/* ---------------------------------- api keys -------------------------------- */

export async function listApiKeys(orgId: string): Promise<Paginated<ApiKey>> {
  return normalizeApiKeyPage(await apiGet<unknown>(`/organizations/${enc(orgId)}/api-keys`));
}

export interface CreatedApiKey {
  key: ApiKey;
  secret: string | null;
}

export async function createApiKey(
  orgId: string,
  body: { name: string; scopes: string[]; expires_at?: string },
  stepUpToken?: string,
): Promise<CreatedApiKey> {
  const raw = await apiPost<unknown>(`/organizations/${enc(orgId)}/api-keys`, body, {
    ...(stepUpToken ? { headers: { Authorization: `Bearer ${stepUpToken}` } } : {}),
  });
  const r = isRecord(raw) ? raw : {};
  const secret = pickString(r, "secret", "api_key", "key", "token", "plaintext_key");
  return { key: normalizeApiKey(raw), secret: secret ?? null };
}

export function revokeApiKey(orgId: string, keyId: string) {
  return apiDelete<unknown>(`/organizations/${enc(orgId)}/api-keys/${enc(keyId)}`);
}

/* -------------------------------- system health ----------------------------- */

export interface SystemHealthView {
  overall: string | null;
  components: Array<{ key: string; label: string; status?: string; detail?: string; checkedAt?: string }>;
  lastMaintenanceRun?: string | null;
  raw: Record<string, unknown>;
}

export async function getSystemHealth(orgId: string): Promise<SystemHealthView> {
  const raw = await apiGet<unknown>(`/organizations/${enc(orgId)}/system-health`);
  const r = isRecord(raw) ? raw : {};
  const components: SystemHealthView["components"] = [];
  const source = pick(r, "components", "dependencies", "services", "checks");
  if (Array.isArray(source)) {
    source.filter(isRecord).forEach((item, index) => {
      const key = pickString(item, "key", "name", "component") ?? `component-${index}`;
      components.push({
        key,
        label: pickString(item, "label", "name") ?? metricLabel(key),
        status: pickString(item, "status", "state", "health"),
        detail: pickString(item, "detail", "message", "note"),
        checkedAt: pickString(item, "checked_at", "last_checked_at", "heartbeat_at"),
      });
    });
  } else if (isRecord(source)) {
    for (const [key, value] of Object.entries(source)) {
      if (isRecord(value)) {
        components.push({
          key,
          label: metricLabel(key),
          status: pickString(value, "status", "state"),
          detail: pickString(value, "detail", "message", "note"),
          checkedAt: pickString(value, "checked_at", "last_checked_at", "heartbeat_at"),
        });
      } else if (typeof value === "string") {
        components.push({ key, label: metricLabel(key), status: value });
      }
    }
  }
  return {
    overall: pickString(r, "status", "overall", "overall_status") ?? null,
    components,
    lastMaintenanceRun: pickString(r, "last_maintenance_run", "last_maintenance_at", "maintenance_last_run") ?? null,
    raw: r,
  };
}

/* ----------------------------- session freshness --------------------------- */

/** Decode `exp` from a JWT access token (client-side hint only; API still enforces). */
export function tokenExpiresAt(token: string | null): number | null {
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length < 2) return null;
  try {
    const payload = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const decoded = JSON.parse(atob(payload)) as { exp?: unknown };
    return typeof decoded.exp === "number" ? decoded.exp * 1000 : null;
  } catch {
    return null;
  }
}

export function currentToken(): string | null {
  return getAccessToken();
}

export { buildUrl };
