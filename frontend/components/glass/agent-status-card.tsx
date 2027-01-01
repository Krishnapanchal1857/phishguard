"use client";

import Link from "next/link";
import { ArrowUpRight, Bot, CircleAlert, Wrench } from "lucide-react";
import { cn } from "@/lib/cn";
import { statusLabel, statusTone } from "@/lib/format";
import { formatCurrency, formatDurationMs, formatNumber, timeAgo } from "@/lib/format";
import { humanizeKey } from "@/lib/api/normalize";
import type { AgentDefinition, BudgetUsage } from "@/lib/api/types";
import { GlassBadge } from "./glass-badge";
import { InfoTip } from "./glass-tooltip";

export interface AgentStatusCardProps {
  agent: AgentDefinition;
  /** Effective status for this context: a live investigation status, or the agent's last run status. */
  status?: string | null;
  active?: boolean;
  currentTask?: string;
  planRound?: number;
  /** Investigation-wide budget; shown when the card is used in a Command Center rail. */
  budget?: BudgetUsage;
  /** Optional single usage pair, e.g. tool calls used by this agent. */
  usage?: { label: string; used?: number; limit?: number };
  errorSummary?: string;
  errorCode?: string;
  traceHref?: string;
  compact?: boolean;
  className?: string;
}

function BudgetRow({ label, used, limit, hint }: { label: string; used?: number; limit?: number; hint?: string }) {
  const hasNumbers = typeof used === "number" && typeof limit === "number" && limit > 0;
  const pct = hasNumbers ? Math.max(0, Math.min(100, ((used as number) / (limit as number)) * 100)) : null;
  return (
    <div>
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className="flex items-center gap-1 text-fg-2">
          {label}
          {hint ? <InfoTip content={hint} label={`About ${label}`} /> : null}
        </span>
        <span className="tabular font-medium text-fg">
          {typeof used === "number" ? formatNumber(used) : "—"}
          {typeof limit === "number" ? ` / ${formatNumber(limit)}` : ""}
        </span>
      </div>
      {pct !== null ? (
        <div className="mt-1 h-1.5 w-full overflow-hidden rounded-full bg-glass-inset" aria-hidden="true">
          <div
            className="h-full rounded-full"
            style={{ width: `${pct}%`, backgroundColor: pct >= 90 ? "var(--critical)" : pct >= 70 ? "var(--warning)" : "var(--accent)" }}
          />
        </div>
      ) : null}
    </div>
  );
}

/**
 * One agent's state: name, key/version, status badge, current task, plan round, budget usage,
 * latest error and trace link. Running uses a pulse dot that is accompanied by text and turned
 * off under reduced motion / reduced-effects preference.
 */
export function AgentStatusCard({
  agent,
  status,
  active = false,
  currentTask,
  planRound,
  budget,
  usage,
  errorSummary,
  errorCode,
  traceHref,
  compact = false,
  className,
}: AgentStatusCardProps) {
  const key = agent.agent_key ?? agent.key ?? "agent";
  const name = agent.name ?? agent.display_name ?? humanizeKey(key);
  const effectiveStatus = status ?? agent.last_run_status ?? null;
  const normalized = (effectiveStatus ?? "").toLowerCase();
  const running = active || normalized === "running" || normalized === "in_progress";
  const failed = normalized === "failed" || normalized === "error";
  const waiting = normalized === "awaiting_approval" || normalized === "waiting";
  const headingId = `agent-${key}-${compact ? "compact" : "full"}`;
  const tools = agent.allowed_tools ?? agent.allowed_tool_keys ?? [];
  const recentCounts = agent.recent_run_counts;

  return (
    <article
      aria-labelledby={headingId}
      className={cn(
        "rounded-card border bg-glass-1",
        running ? "border-[color:color-mix(in_srgb,var(--accent)_45%,transparent)]" : failed ? "border-[color:color-mix(in_srgb,var(--critical)_35%,transparent)]" : "border-line",
        compact ? "p-3.5" : "p-4 sm:p-5",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex min-w-0 items-start gap-2.5">
          <span className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-line bg-glass-2 text-fg-2">
            <Bot aria-hidden="true" className="h-4 w-4" />
          </span>
          <div className="min-w-0">
            <h3 id={headingId} className="text-sm font-semibold text-fg">
              {name}
            </h3>
            <p className="mono mt-0.5 truncate text-xs text-fg-3">
              {key}
              {agent.version ? ` · v${String(agent.version).replace(/^v/i, "")}` : ""}
            </p>
          </div>
        </div>
        <div className="flex shrink-0 flex-col items-end gap-1">
          {effectiveStatus ? (
            <GlassBadge
              tone={running ? "info" : statusTone(effectiveStatus)}
              size="sm"
              icon={failed ? CircleAlert : undefined}
            >
              {running ? (
                <span className="inline-flex items-center gap-1.5">
                  <span className={cn("live-dot", waiting && "opacity-0")} aria-hidden="true" />
                  {active ? "Active now" : statusLabel(effectiveStatus)}
                </span>
              ) : (
                statusLabel(effectiveStatus)
              )}
            </GlassBadge>
          ) : active ? (
            <GlassBadge tone="info" size="sm">
              <span className="inline-flex items-center gap-1.5">
                <span className="live-dot" aria-hidden="true" />
                Active now
              </span>
            </GlassBadge>
          ) : (
            <GlassBadge tone="neutral" size="sm">
              No runs recorded
            </GlassBadge>
          )}
          {agent.last_run_at && !active ? <span className="text-xs text-fg-3">Last run {timeAgo(agent.last_run_at)}</span> : null}
        </div>
      </div>

      {agent.role_summary || agent.description ? (
        <p className={cn("mt-2.5 text-[13px] leading-5 text-fg-2", compact && "line-clamp-3")}>{agent.role_summary ?? agent.description}</p>
      ) : null}

      {currentTask || planRound !== undefined ? (
        <dl className="mt-3 space-y-1.5 text-[13px]">
          {currentTask ? (
            <div className="flex items-start gap-2">
              <dt className="shrink-0 text-fg-3">Current task</dt>
              <dd className="min-w-0 text-fg-2">{currentTask}</dd>
            </div>
          ) : null}
          {planRound !== undefined ? (
            <div className="flex items-start gap-2">
              <dt className="shrink-0 text-fg-3">Plan round</dt>
              <dd className="tabular text-fg-2">
                {planRound}
                {budget?.plan_rounds?.limit ? ` of ${budget.plan_rounds.limit}` : ""}
              </dd>
            </div>
          ) : null}
        </dl>
      ) : null}

      {failed || errorSummary || errorCode ? (
        <p className="mt-3 flex items-start gap-2 rounded-control border border-[color:color-mix(in_srgb,var(--critical)_35%,transparent)] bg-[var(--critical-soft)] px-3 py-2 text-[13px] leading-5 text-[var(--critical-text)]">
          <CircleAlert aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
          <span>
            {errorSummary ?? "The last run failed."}
            {errorCode ? <code className="mono ml-1.5 rounded bg-black/10 px-1 py-0.5 text-[11px]">{errorCode}</code> : null}
          </span>
        </p>
      ) : null}

      {usage || budget ? (
        <div className="mt-3 space-y-2.5 rounded-control border border-line bg-glass-1 p-3">
          {usage ? <BudgetRow label={usage.label} used={usage.used} limit={usage.limit} /> : null}
          {budget ? (
            <>
              {budget.plan_rounds ? <BudgetRow label="Plan rounds" used={budget.plan_rounds.used} limit={budget.plan_rounds.limit} /> : null}
              {budget.tasks ? <BudgetRow label="Tasks" used={budget.tasks.used} limit={budget.tasks.limit} /> : null}
              {budget.tool_calls ? <BudgetRow label="Tool calls" used={budget.tool_calls.used} limit={budget.tool_calls.limit} /> : null}
              {budget.llm_tokens ? <BudgetRow label="LLM tokens" used={budget.llm_tokens.used} limit={budget.llm_tokens.limit} /> : null}
              {budget.cost_usd ? (
                <div className="flex items-baseline justify-between text-xs">
                  <span className="text-fg-2">Cost</span>
                  <span className="tabular font-medium text-fg">
                    {formatCurrency(budget.cost_usd.used)} / {formatCurrency(budget.cost_usd.limit)}
                  </span>
                </div>
              ) : null}
              {typeof budget.wall_clock_seconds_remaining === "number" ? (
                <div className="flex items-baseline justify-between text-xs">
                  <span className="text-fg-2">Time remaining</span>
                  <span className="tabular font-medium text-fg">{formatDurationMs(budget.wall_clock_seconds_remaining * 1000)}</span>
                </div>
              ) : null}
            </>
          ) : null}
        </div>
      ) : null}

      {!compact && tools.length > 0 ? (
        <div className="mt-3">
          <p className="flex items-center gap-1.5 text-xs font-semibold tracking-wide text-fg-3">
            <Wrench aria-hidden="true" className="h-3.5 w-3.5" />
            Allowed tools ({tools.length})
          </p>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {tools.slice(0, 8).map((tool) => (
              <GlassBadge key={tool} tone="neutral" size="sm">
                {tool}
              </GlassBadge>
            ))}
            {tools.length > 8 ? (
              <GlassBadge tone="neutral" size="sm" title={tools.slice(8).join(", ")}>
                +{tools.length - 8} more
              </GlassBadge>
            ) : null}
          </div>
        </div>
      ) : null}

      {!compact && recentCounts && Object.keys(recentCounts).length > 0 ? (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {Object.entries(recentCounts).map(([statusKey, count]) => (
            <GlassBadge key={statusKey} tone={statusTone(statusKey)} size="sm">
              {statusLabel(statusKey)}: {formatNumber(count)}
            </GlassBadge>
          ))}
        </div>
      ) : null}

      {traceHref ? (
        <div className="mt-3 border-t border-line pt-2.5">
          <Link
            href={traceHref}
            className="inline-flex items-center gap-1 rounded-control text-[13px] font-semibold text-accent-text underline-offset-2 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]"
          >
            View {name} trace
            <ArrowUpRight aria-hidden="true" className="h-3.5 w-3.5" />
          </Link>
        </div>
      ) : null}
    </article>
  );
}
