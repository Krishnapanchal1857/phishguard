/**
 * PhishGuard AI — API domain types.
 *
 * These types mirror docs/05-api-specification.md. Fields that the specification does not
 * pin down are optional and consumed through the defensive adapters in `lib/api/adapters.ts`.
 */

export type Role =
  | "owner"
  | "org_admin"
  | "security_manager"
  | "analyst"
  | "approver"
  | "member"
  | "viewer";

export type Permission =
  | "investigations.create"
  | "investigations.read_all"
  | "investigations.read_own"
  | "feedback.submit"
  | "intelligence.read"
  | "response.read"
  | "response.request"
  | "response.approve"
  | "rules.manage"
  | "integrations.manage"
  | "members.manage"
  | "org.manage"
  | "apikeys.manage"
  | "audit.read"
  | "analytics.read";

export type RiskLevel = "low" | "guarded" | "suspicious" | "high" | "critical" | "inconclusive";

export type ArtifactType = "url" | "email" | "message" | "qr" | "file" | string;

export interface OrganizationMembership {
  id: string;
  name: string;
  slug?: string;
  role: Role | string;
  timezone?: string;
  [key: string]: unknown;
}

export interface User {
  id: string;
  email: string;
  full_name?: string;
  fullName?: string;
  display_name?: string;
  status?: string;
  mfa_enabled?: boolean;
  email_verified?: boolean;
  preferences?: Record<string, unknown>;
  organizations?: OrganizationMembership[];
  [key: string]: unknown;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type?: string;
  expires_in?: number;
  auth_time?: string;
  refresh_cookie_set?: boolean;
  user?: User;
  organizations?: OrganizationMembership[];
  organization?: OrganizationMembership;
  [key: string]: unknown;
}

export interface RegisterResponse {
  user_id?: string;
  verification_required?: boolean;
  dev_verification_token?: string;
  [key: string]: unknown;
}

export interface Paginated<T> {
  items: T[];
  next_cursor: string | null;
  has_more: boolean;
}

export interface BudgetUsage {
  plan_rounds?: { used?: number; limit?: number };
  tasks?: { used?: number; limit?: number };
  tool_calls?: { used?: number; limit?: number };
  llm_tokens?: { used?: number; limit?: number };
  cost_usd?: { used?: number; limit?: number };
  wall_clock_seconds_remaining?: number;
  [key: string]: unknown;
}

export interface InvestigationCounts {
  tasks?: Record<string, number>;
  tool_calls?: Record<string, number>;
  [key: string]: unknown;
}

export interface RiskAssessment {
  assessment_id?: string;
  score?: number;
  risk_level?: RiskLevel | string;
  confidence_band?: string;
  confidence?: number | string;
  provisional?: boolean;
  coverage?: number | { percent?: number; ratio?: number; [key: string]: unknown };
  evidence_reliability?: number | string;
  ml_probability?: number | null;
  ml_ood?: boolean;
  ml_status?: string;
  missing_evidence?: Array<string | Record<string, unknown>>;
  factors?: Array<Record<string, unknown>>;
  contributing_factors?: Array<Record<string, unknown>>;
  top_factors?: Array<Record<string, unknown>>;
  conflicts?: Array<Record<string, unknown> | string>;
  why_flagged?: Array<string | Record<string, unknown>>;
  summary?: string;
  decision?: string;
  recommended_actions?: Array<string | Record<string, unknown>>;
  model_version?: string;
  [key: string]: unknown;
}

export interface InvestigationPerson {
  id?: string;
  display_name?: string;
  full_name?: string;
  email?: string;
  [key: string]: unknown;
}

export interface Investigation {
  id: string;
  organization_id?: string;
  artifact_type?: ArtifactType;
  title?: string;
  status?: string;
  priority?: string;
  current_phase?: string;
  plan_round?: number;
  reused?: boolean;
  created_by?: InvestigationPerson | string | null;
  created_at?: string;
  started_at?: string | null;
  completed_at?: string | null;
  deadline_at?: string | null;
  risk?: RiskAssessment | null;
  pending_approvals?: number;
  report_available?: boolean;
  event_stream_url?: string;
  active_agent_keys?: string[];
  [key: string]: unknown;
}

export interface InvestigationStatus {
  id?: string;
  status?: string;
  current_phase?: string;
  plan_round?: number;
  active_agent_keys?: string[];
  task_counts?: Record<string, number>;
  tool_call_counts?: Record<string, number>;
  evidence_count?: number;
  budget?: BudgetUsage;
  updated_at?: string;
  [key: string]: unknown;
}

export interface EvidenceRecord {
  id: string;
  investigation_id?: string;
  evidence_type?: string;
  category?: string;
  title?: string;
  summary?: string;
  source_name?: string;
  source?: string | Record<string, unknown>;
  reliability?: number | string;
  reliability_label?: string;
  observed_at?: string;
  collected_at?: string;
  created_at?: string;
  payload?: unknown;
  raw_available?: boolean;
  download_url?: string;
  cited_in_decision?: boolean;
  cited?: boolean;
  agent_key?: string;
  tool_key?: string;
  [key: string]: unknown;
}

export interface AgentDefinition {
  agent_key?: string;
  key?: string;
  name?: string;
  display_name?: string;
  version?: string;
  role_summary?: string;
  description?: string;
  allowed_tools?: string[];
  allowed_tool_keys?: string[];
  recent_run_counts?: Record<string, number>;
  last_run_status?: string;
  last_run_at?: string;
  [key: string]: unknown;
}

export interface AgentRun {
  id: string;
  agent_key?: string;
  investigation_id?: string;
  status?: string;
  started_at?: string;
  completed_at?: string;
  created_at?: string;
  duration_ms?: number;
  tokens?: number;
  input_tokens?: number;
  output_tokens?: number;
  cost_usd?: number;
  error_code?: string;
  error_summary?: string;
  failure_category?: string;
  [key: string]: unknown;
}

export interface AgentTask {
  id?: string;
  task_key?: string;
  title?: string;
  description?: string;
  status?: string;
  agent_key?: string;
  started_at?: string;
  completed_at?: string;
  error_summary?: string;
  [key: string]: unknown;
}

export interface ToolExecution {
  id?: string;
  tool_key?: string;
  tool_name?: string;
  status?: string;
  started_at?: string;
  completed_at?: string;
  duration_ms?: number;
  latency_ms?: number;
  cache_hit?: boolean;
  error_code?: string;
  error_summary?: string;
  args?: unknown;
  redacted_args?: unknown;
  result?: unknown;
  redacted_result?: unknown;
  [key: string]: unknown;
}

export interface AgentRunTrace {
  run?: AgentRun;
  agent_run?: AgentRun;
  tasks?: AgentTask[];
  tool_executions?: ToolExecution[];
  tools?: ToolExecution[];
  evidence_refs?: Array<Record<string, unknown> | string>;
  evidence?: Array<Record<string, unknown> | string>;
  llm?: Record<string, unknown>;
  llm_usage?: Record<string, unknown>;
  events?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface ResponseAction {
  id: string;
  investigation_id?: string;
  incident_id?: string;
  action_type?: string;
  status?: string;
  policy_mode?: string;
  target?: unknown;
  canonical_target?: unknown;
  canonical_body?: unknown;
  parameters?: Record<string, unknown>;
  reason?: string;
  version?: number;
  requested_by?: InvestigationPerson | string | null;
  requested_at?: string;
  created_at?: string;
  updated_at?: string;
  expires_at?: string;
  approval?: Record<string, unknown>;
  approvals?: Array<Record<string, unknown>>;
  execution?: Record<string, unknown>;
  verification?: unknown;
  evidence_summary?: unknown;
  evidence_ids?: string[];
  requires_step_up?: boolean;
  message?: string;
  [key: string]: unknown;
}

export interface Incident {
  id: string;
  title?: string;
  summary?: string;
  status?: string;
  severity?: string;
  version?: number;
  assignee_id?: string | null;
  assignee?: InvestigationPerson | string | null;
  investigation_id?: string;
  campaign_id?: string;
  created_at?: string;
  updated_at?: string;
  response_actions?: ResponseAction[];
  indicators?: Array<Record<string, unknown>>;
  timeline?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface Indicator {
  id: string;
  indicator_type?: string;
  type?: string;
  value?: string;
  verdict?: string;
  latest_verdict?: string;
  source_count?: number;
  sources?: number;
  campaign_id?: string | null;
  last_seen?: string;
  first_seen?: string;
  updated_at?: string;
  provider_verdicts?: Array<Record<string, unknown>>;
  provider_statuses?: Array<Record<string, unknown>>;
  related_investigations?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface Campaign {
  id: string;
  name?: string;
  status?: string;
  confidence?: number | string;
  indicator_count?: number;
  first_seen?: string;
  last_seen?: string;
  description?: string;
  summary?: string;
  indicators?: Array<Record<string, unknown>>;
  linked_investigations?: Array<Record<string, unknown>>;
  linked_incidents?: Array<Record<string, unknown>>;
  related_evidence?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface GraphNode {
  id: string;
  type?: string;
  label?: string;
  risk_level?: string;
  meta?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface GraphEdge {
  id?: string;
  source: string;
  target: string;
  type?: string;
  confidence?: number;
  evidence_ids?: string[];
  [key: string]: unknown;
}

export interface ThreatGraph {
  root_id?: string;
  root_type?: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
  truncated?: boolean;
  generated_at?: string;
  [key: string]: unknown;
}

export interface ScanHistoryItem {
  id: string;
  investigation_id?: string;
  artifact_type?: string;
  artifact_preview?: string;
  preview?: string;
  title?: string;
  status?: string;
  risk_level?: string;
  created_at?: string;
  completed_at?: string;
  [key: string]: unknown;
}

export interface ProviderStatus {
  provider_key?: string;
  key?: string;
  name?: string;
  display_name?: string;
  category?: string;
  group?: string;
  status?: string;
  configured?: boolean;
  last_check?: string;
  last_checked_at?: string;
  description?: string;
  license_note?: string;
  note?: string;
  config?: Record<string, unknown>;
  config_fields?: Array<Record<string, unknown>>;
  fields?: Array<Record<string, unknown>>;
  missing_credentials?: string[];
  missing_fields?: string[];
  enabled?: boolean;
  [key: string]: unknown;
}

export interface Member {
  id?: string;
  user_id?: string;
  email?: string;
  full_name?: string;
  name?: string;
  display_name?: string;
  role?: Role | string;
  status?: string;
  mfa_enabled?: boolean;
  last_active_at?: string | null;
  last_login_at?: string | null;
  created_at?: string;
  joined_at?: string;
  [key: string]: unknown;
}

export interface Invitation {
  id: string;
  email?: string;
  role?: string;
  status?: string;
  created_at?: string;
  expires_at?: string;
  invited_by?: string | InvestigationPerson;
  [key: string]: unknown;
}

export interface DetectionRule {
  id: string;
  name?: string;
  description?: string;
  rule_type?: string;
  artifact_type?: string;
  is_system?: boolean;
  system?: boolean;
  read_only?: boolean;
  enabled?: boolean;
  version?: number;
  pattern?: string;
  keywords?: string[];
  severity?: string;
  created_at?: string;
  updated_at?: string;
  [key: string]: unknown;
}

export interface ApiKey {
  id: string;
  name?: string;
  prefix?: string;
  key_prefix?: string;
  scopes?: string[];
  created_at?: string;
  last_used_at?: string | null;
  expires_at?: string | null;
  revoked_at?: string | null;
  status?: string;
  [key: string]: unknown;
}

export interface NotificationItem {
  id: string;
  title?: string;
  body?: string;
  message?: string;
  type?: string;
  category?: string;
  severity?: string;
  read?: boolean;
  read_at?: string | null;
  created_at?: string;
  link?: string;
  investigation_id?: string;
  [key: string]: unknown;
}

export interface AuditLogEntry {
  id: string;
  action?: string;
  actor_id?: string;
  actor?: string | InvestigationPerson;
  actor_email?: string;
  resource_type?: string;
  resource_id?: string;
  outcome?: string;
  ip_address?: string;
  created_at?: string;
  metadata?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface DetectionLogEntry {
  id: string;
  timestamp?: string;
  created_at?: string;
  investigation_id?: string;
  artifact_type?: string;
  source_type?: string;
  source?: string;
  outcome_code?: string;
  risk_level?: string;
  latency_ms?: number;
  status?: string;
  [key: string]: unknown;
}
