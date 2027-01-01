"use client";

import type { ReactNode } from "react";
import { RefreshCw, ShieldAlert, WifiOff } from "lucide-react";
import { useOrg } from "@/lib/org/org-context";
import { cn } from "@/lib/cn";
import { statusLabel } from "@/lib/format";
import type { Permission } from "@/lib/api/types";
import { GlassButton } from "./glass-button";
import { InfoTip } from "./glass-tooltip";

export interface PermissionGateProps {
  permission?: Permission;
  anyOf?: Permission[];
  allOf?: Permission[];
  fallback?: ReactNode;
  children: ReactNode;
}

/** UI convenience only — hides controls the selected role can't use. Backend stays authority. */
export function PermissionGate({ permission, anyOf, allOf, fallback, children }: PermissionGateProps) {
  const { can, canAny, canAll } = useOrg();
  const allowed =
    (permission ? can(permission) : true) &&
    (anyOf && anyOf.length > 0 ? canAny(anyOf) : true) &&
    (allOf && allOf.length > 0 ? canAll(allOf) : true);
  if (!allowed) return <>{fallback ?? null}</>;
  return <>{children}</>;
}

export interface PermissionDeniedProps {
  title?: string;
  description?: ReactNode;
  /** Permission(s) that would unlock the area (for explanation only). */
  required?: Permission | Permission[];
  role?: string | null;
  compact?: boolean;
  className?: string;
}

/** Explain which role/permission is required without leaking any data. */
export function PermissionDenied({
  title = "You don't have permission to view this",
  description,
  required,
  role,
  compact = false,
  className,
}: PermissionDeniedProps) {
  const requiredList = required ? (Array.isArray(required) ? required : [required]) : [];
  const roleText = role ? statusLabel(role) : null;
  return (
    <div
      className={cn(
        "glass-1 flex flex-col items-center justify-center gap-3 rounded-card px-6 text-center",
        compact ? "py-7" : "py-12",
        className,
      )}
    >
      <span className="inline-flex h-12 w-12 items-center justify-center rounded-full border border-[color:color-mix(in_srgb,var(--warning)_36%,transparent)] bg-[var(--warning-soft)] text-[var(--warning-text)]">
        <ShieldAlert aria-hidden="true" className="h-5 w-5" />
      </span>
      <h2 className="type-h3 text-fg">{title}</h2>
      <div className="prose-readable text-sm leading-6 text-fg-2">
        {description ?? (
          <>
            {roleText ? `Your role (${roleText})` : "Your role"} doesn&apos;t include access to this area
            {requiredList.length > 0 ? (
              <>
                {" "}
                — it needs the{" "}
                {requiredList.map((permission, index) => (
                  <span key={permission}>
                    {index > 0 ? " and " : ""}
                    <code className="mono rounded bg-glass-1 px-1.5 py-0.5 text-[12px] text-fg">{permission}</code>
                  </span>
                ))}{" "}
                permission.
              </>
            ) : (
              "."
            )}{" "}
            Ask an organization owner or admin if you need access.
          </>
        )}
      </div>
    </div>
  );
}

export interface ServiceUnavailableProps {
  title?: string;
  description?: ReactNode;
  requestId?: string;
  onRetry?: () => void;
  className?: string;
}

/** Honest full-surface state when the API cannot be reached. Never shows stand-in data. */
export function ServiceUnavailable({
  title = "Service unavailable",
  description = "PhishGuard can't reach the API right now. Nothing is being shown in place of real data. Check your connection and try again.",
  requestId,
  onRetry,
  className,
}: ServiceUnavailableProps) {
  return (
    <div role="alert" className={cn("flex min-h-[60dvh] items-center justify-center px-4 py-10", className)}>
      <div className="glass-1 w-full max-w-lg rounded-card p-6 text-center sm:p-8">
        <span className="mx-auto inline-flex h-12 w-12 items-center justify-center rounded-full border border-[color:color-mix(in_srgb,var(--critical)_36%,transparent)] bg-[var(--critical-soft)] text-[var(--critical-text)]">
          <WifiOff aria-hidden="true" className="h-5 w-5" />
        </span>
        <h1 className="type-h3 mt-4 text-fg">{title}</h1>
        <div className="mx-auto mt-2 max-w-[52ch] text-sm leading-6 text-fg-2">{description}</div>
        {requestId ? (
          <p className="mt-3 text-xs text-fg-3">
            Request ID: <code className="mono rounded bg-glass-1 px-1.5 py-0.5 text-fg-2">{requestId}</code>
          </p>
        ) : null}
        {onRetry ? (
          <div className="mt-5 flex justify-center">
            <GlassButton variant="primary" onClick={onRetry} leftIcon={<RefreshCw aria-hidden="true" className="h-4 w-4" />}>
              Try again
            </GlassButton>
          </div>
        ) : null}
      </div>
    </div>
  );
}

export interface PageHeaderProps {
  title: ReactNode;
  description?: ReactNode;
  /** Small context label above the title (e.g. artifact type or section). */
  eyebrow?: ReactNode;
  actions?: ReactNode;
  /** Optional row rendered under the title/description (e.g. filter chips). */
  meta?: ReactNode;
  className?: string;
  /** Helper text for the page title (InfoTip etc.). */
  titleHint?: ReactNode;
}

/** Standard app page header: one h1, optional description, actions right (stacked on mobile). */
export function PageHeader({ title, description, eyebrow, actions, meta, className, titleHint }: PageHeaderProps) {
  return (
    <div className={cn("flex flex-col gap-4 lg:flex-row lg:items-end lg:justify-between", className)}>
      <div className="min-w-0">
        {eyebrow ? <div className="mb-1.5 text-xs font-semibold tracking-wide text-fg-3">{eyebrow}</div> : null}
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="type-h1 text-fg">{title}</h1>
          {titleHint ? <InfoTip content={titleHint} label="About this page" /> : null}
        </div>
        {description ? <div className="prose-readable mt-1.5 text-sm leading-6 text-fg-2">{description}</div> : null}
        {meta ? <div className="mt-3">{meta}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2 lg:shrink-0 lg:justify-end">{actions}</div> : null}
    </div>
  );
}
