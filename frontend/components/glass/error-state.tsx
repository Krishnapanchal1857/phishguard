"use client";

import { CircleAlert, RefreshCw, SearchX, ShieldAlert, Timer, WifiOff, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { isApiError, toApiError, type ApiError } from "@/lib/api/errors";
import { cn } from "@/lib/cn";
import { GlassButton } from "./glass-button";

export interface ErrorStateProps {
  error?: unknown;
  title?: string;
  description?: ReactNode;
  onRetry?: () => void;
  retryLabel?: string;
  compact?: boolean;
  className?: string;
}

interface ErrorCopy {
  icon: LucideIcon;
  heading: string;
  detail: string;
}

/** Turn an ApiError into honest, plain-language copy. Exported for inline alerts. */
export function describeApiError(error: ApiError): ErrorCopy {
  switch (error.status) {
    case 401:
      return {
        icon: ShieldAlert,
        heading: "Your session has expired",
        detail: "Sign in again to continue. Your place is preserved wherever it is safe to do so.",
      };
    case 403:
      return {
        icon: ShieldAlert,
        heading: "You don't have permission to do that",
        detail:
          error.detail ||
          "Your role in the selected organization doesn't include this access. Ask an organization owner or admin if you need it.",
      };
    case 404:
      return {
        icon: SearchX,
        heading: "We couldn't find that",
        detail: error.detail || "It may have been removed, or it belongs to a different organization than the one selected.",
      };
    case 409:
      return {
        icon: CircleAlert,
        heading: "This changed while you were looking",
        detail: error.detail || "The item was updated by someone else. Refresh to see the latest state.",
      };
    case 413:
      return {
        icon: CircleAlert,
        heading: "That file is too large",
        detail: error.detail || "Reduce the file size or split the content, then try again.",
      };
    case 422:
    case 400:
      return {
        icon: CircleAlert,
        heading: "Some details need attention",
        detail: error.detail || "Check the highlighted fields and try again.",
      };
    case 429:
      return {
        icon: Timer,
        heading: "Too many requests",
        detail: error.retryAfter
          ? `Please wait about ${error.retryAfter} seconds before trying again.`
          : error.detail || "Please wait a moment before trying again.",
      };
    case 0:
    case 502:
    case 503:
    case 504:
      return {
        icon: WifiOff,
        heading: "Service unavailable",
        detail: error.detail || "PhishGuard can't reach the API right now. Nothing is being shown in place of real data — try again shortly.",
      };
    default:
      if (error.status >= 500) {
        return {
          icon: WifiOff,
          heading: "Service unavailable",
          detail: error.detail || "The API ran into a problem on its side. Try again shortly.",
        };
      }
      return {
        icon: CircleAlert,
        heading: error.title || "Something went wrong",
        detail: error.detail || "The request could not be completed.",
      };
  }
}

/**
 * Inline error state with retry and request ID. Never substitutes fabricated data for a
 * failed request.
 */
export function ErrorState({ error, title, description, onRetry, retryLabel = "Try again", compact = false, className }: ErrorStateProps) {
  const apiError = error === undefined ? null : toApiError(error);
  const copy: ErrorCopy = apiError
    ? describeApiError(apiError)
    : { icon: CircleAlert, heading: "Something went wrong", detail: "The request could not be completed." };
  const Icon = copy.icon;
  const heading = title ?? copy.heading;
  const detail = description ?? copy.detail;
  const requestId = apiError?.requestId;

  return (
    <div
      role="alert"
      className={cn(
        "flex flex-col items-start gap-3 rounded-card border border-[color:color-mix(in_srgb,var(--critical)_35%,transparent)] bg-glass-1",
        compact ? "p-4" : "p-5 sm:flex-row sm:items-start sm:gap-4 sm:p-6",
        className,
      )}
    >
      <span className="inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-full border border-[color:color-mix(in_srgb,var(--critical)_36%,transparent)] bg-[var(--critical-soft)] text-[var(--critical-text)]">
        <Icon aria-hidden="true" className="h-5 w-5" />
      </span>
      <div className="min-w-0 flex-1">
        <p className={cn("font-semibold text-fg", compact ? "type-title" : "type-h3")}>{heading}</p>
        <div className="mt-1 max-w-[68ch] text-sm leading-6 text-fg-2">{detail}</div>
        {requestId ? (
          <p className="mt-2 text-xs text-fg-3">
            Request ID: <code className="mono rounded bg-glass-1 px-1.5 py-0.5 text-fg-2">{requestId}</code>
          </p>
        ) : null}
        {onRetry ? (
          <div className="mt-3">
            <GlassButton variant="secondary" size="sm" onClick={onRetry} leftIcon={<RefreshCw className="h-4 w-4" />}>
              {retryLabel}
            </GlassButton>
          </div>
        ) : null}
      </div>
    </div>
  );
}

/** True when the error is a forbidden/no-access problem (used to show permission-specific copy). */
export function isForbiddenError(error: unknown): boolean {
  return isApiError(error) && error.status === 403;
}
