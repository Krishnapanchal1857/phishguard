"use client";

import { useEffect, useId, useState, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { cn } from "@/lib/cn";
import { useDialogBehavior } from "./use-dialog-behavior";

export interface GlassModalProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  /** 400 / 560 / 720 px max widths. */
  size?: "sm" | "md" | "lg";
  variant?: "default" | "confirm" | "destructive";
  /** Disables close affordances and Escape while a request is in flight. */
  busy?: boolean;
  hideCloseButton?: boolean;
  initialFocusRef?: RefObject<HTMLElement | null>;
  className?: string;
}

const SIZE_CLASS: Record<NonNullable<GlassModalProps["size"]>, string> = {
  sm: "sm:max-w-[400px]",
  md: "sm:max-w-[560px]",
  lg: "sm:max-w-[720px]",
};

/**
 * Centered glass dialog on desktop, bottom sheet on mobile. Focus is trapped and restored;
 * Escape closes unless busy; destructive variants should focus Cancel first via
 * `initialFocusRef` or `data-autofocus`.
 */
export function GlassModal({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = "md",
  variant = "default",
  busy = false,
  hideCloseButton = false,
  initialFocusRef,
  className,
}: GlassModalProps) {
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  const titleId = useId();
  const descriptionId = useId();
  const dialogRef = useDialogBehavior<HTMLDivElement>({ open, onClose, busy, initialFocusRef });

  if (!open || !mounted) return null;

  return createPortal(
    <div className="fixed inset-0 z-[var(--z-modal)] flex items-end justify-center sm:items-center sm:p-4">
      <div
        aria-hidden="true"
        className="glass-scrim absolute inset-0 animate-pg-fade"
        onClick={busy ? undefined : onClose}
      />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descriptionId : undefined}
        tabIndex={-1}
        className={cn(
          "glass-modal mobile-sheet relative flex max-h-[92dvh] w-full flex-col overflow-hidden rounded-t-[28px] sm:rounded-card sm:animate-pg-modal animate-pg-sheet focus-visible:outline-none",
          SIZE_CLASS[size],
          variant === "destructive" && "border-[color:color-mix(in_srgb,var(--critical)_45%,transparent)]",
          className,
        )}
      >
        <div className="flex items-start justify-between gap-4 px-5 pt-5 pb-3 sm:px-6 sm:pt-6">
          <div className="min-w-0">
            <h2 id={titleId} className="type-h3 text-fg">
              {title}
            </h2>
            {description ? (
              <div id={descriptionId} className="mt-1.5 text-sm leading-6 text-fg-2">
                {description}
              </div>
            ) : null}
          </div>
          {!hideCloseButton ? (
            <button
              type="button"
              onClick={busy ? undefined : onClose}
              disabled={busy}
              aria-label="Close dialog"
              className="-mt-1 -mr-1 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px] text-fg-3 hover:bg-glass-2 hover:text-fg disabled:opacity-40 max-sm:h-11 max-sm:w-11"
            >
              <X aria-hidden="true" className="h-5 w-5" />
            </button>
          ) : null}
        </div>
        {children ? (
          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-2 text-sm leading-6 text-fg-2 sm:px-6">
            {children}
          </div>
        ) : null}
        {footer ? (
          <div className="flex flex-col-reverse gap-2 border-t border-line px-5 py-4 pb-[max(1rem,env(safe-area-inset-bottom))] sm:flex-row sm:flex-wrap sm:justify-end sm:px-6 sm:pb-4">
            {footer}
          </div>
        ) : (
          <div className="h-4 sm:h-5" />
        )}
      </div>
    </div>,
    document.body,
  );
}
