"use client";

import { Circle, CircleCheck, CircleDot, CircleX, MinusCircle } from "lucide-react";
import { cn } from "@/lib/cn";

export const INVESTIGATION_PHASES = ["observe", "plan", "execute", "collect", "evaluate", "decide", "respond", "verify", "finalize"] as const;

const PHASE_COPY: Record<string, { label: string; hint: string }> = {
  observe: { label: "Observe", hint: "Identify the artifact and its context" },
  plan: { label: "Plan", hint: "Choose the checks and agents to run" },
  execute: { label: "Execute", hint: "Run allowed tools and collect signals" },
  collect: { label: "Collect", hint: "Record evidence with provenance" },
  evaluate: { label: "Evaluate", hint: "Weigh the evidence against each other" },
  decide: { label: "Decide", hint: "Produce the risk assessment and explanation" },
  respond: { label: "Respond", hint: "Propose response actions if needed" },
  verify: { label: "Verify", hint: "Check outcomes of executed actions" },
  finalize: { label: "Finalize", hint: "Write the report and close the run" },
};

function phaseLabel(phase: string): string {
  return PHASE_COPY[phase]?.label ?? phase.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export interface PhaseStepperProps {
  currentPhase?: string | null;
  status?: string | null;
  className?: string;
  compact?: boolean;
}

/**
 * Nine-phase investigation stepper. State is conveyed by icon + text (not color alone);
 * each step is a labelled list item with a visually hidden state word.
 */
export function PhaseStepper({ currentPhase, status, className, compact = false }: PhaseStepperProps) {
  const normalizedStatus = (status ?? "").toLowerCase();
  const terminalFailed = normalizedStatus === "failed";
  const terminalCancelled = normalizedStatus === "cancelled";
  const terminalDone = normalizedStatus === "completed";
  const current = (currentPhase ?? "").toLowerCase();
  const currentIndex = INVESTIGATION_PHASES.indexOf(current as (typeof INVESTIGATION_PHASES)[number]);

  return (
    <div className={className}>
      {!current ? (
        <p className="text-[13px] text-fg-3">
          {normalizedStatus === "queued" ? "Queued — the phase steps appear once the investigation starts." : "No phase has been reported yet."}
        </p>
      ) : null}
      <ol
        aria-label="Investigation phases"
        className={cn(
          "grid gap-x-2 gap-y-3",
          compact ? "grid-cols-3 sm:grid-cols-5 lg:grid-cols-9" : "grid-cols-3 sm:grid-cols-5 lg:grid-cols-9",
        )}
      >
        {INVESTIGATION_PHASES.map((phase, index) => {
          const isCurrent = phase === current && !(terminalFailed || terminalCancelled || terminalDone);
          const isDone = terminalDone || (currentIndex > index && !terminalFailed && !terminalCancelled) || (phase === current && (terminalFailed || terminalCancelled || terminalDone) && false);
          const isFailedHere = terminalFailed && phase === current;
          const isCancelledHere = terminalCancelled && phase === current;
          const isPending = !isCurrent && !isDone;
          const copy = PHASE_COPY[phase];
          return (
            <li
              key={phase}
              aria-current={isCurrent ? "step" : undefined}
              className={cn(
                "relative flex min-w-0 flex-col gap-1 rounded-control border px-2.5 py-2",
                isCurrent && "border-[var(--accent)] bg-accent-soft",
                isDone && "border-[color:color-mix(in_srgb,var(--success)_30%,transparent)] bg-[var(--success-soft)]",
                isFailedHere && "border-[color:color-mix(in_srgb,var(--critical)_40%,transparent)] bg-[var(--critical-soft)]",
                isCancelledHere && "border-line bg-glass-1",
                isPending && "border-line bg-transparent",
              )}
              title={copy?.hint}
            >
              <span className="flex items-center gap-1.5">
                {isFailedHere ? (
                  <CircleX aria-hidden="true" className="h-4 w-4 shrink-0 text-[var(--critical-text)]" />
                ) : isCancelledHere ? (
                  <MinusCircle aria-hidden="true" className="h-4 w-4 shrink-0 text-fg-3" />
                ) : isDone ? (
                  <CircleCheck aria-hidden="true" className="h-4 w-4 shrink-0 text-[var(--success-text)]" />
                ) : isCurrent ? (
                  <CircleDot aria-hidden="true" className="h-4 w-4 shrink-0 text-accent-text" />
                ) : (
                  <Circle aria-hidden="true" className="h-4 w-4 shrink-0 text-fg-3 opacity-60" />
                )}
                <span
                  className={cn(
                    "truncate text-xs font-semibold",
                    isCurrent ? "text-fg" : isDone ? "text-fg" : isFailedHere ? "text-[var(--critical-text)]" : "text-fg-3",
                  )}
                >
                  {phaseLabel(phase)}
                </span>
              </span>
              <span className="text-[11px] leading-4 text-fg-3">
                <span className="sr-only">Step {index + 1} of {INVESTIGATION_PHASES.length}, </span>
                {isFailedHere ? "Failed here" : isCancelledHere ? "Cancelled here" : isDone ? "Completed" : isCurrent ? "In progress" : "Not started"}
              </span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
