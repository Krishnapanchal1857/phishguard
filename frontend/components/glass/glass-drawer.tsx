"use client";

import { useEffect, useId, useState, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { cn } from "@/lib/cn";
import { useDialogBehavior } from "./use-dialog-behavior";

export interface GlassDrawerProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  /** Desktop panel width in px (right-side drawer). Mobile is always a full-height sheet. */
  width?: number;
  busy?: boolean;
  initialFocusRef?: RefObject<HTMLElement | null>;
  /** Optional custom header content rendered under the title. */
  headerExtra?: ReactNode;
}

/**
 * Detail inspector / form sheet: right-side glass drawer on desktop, bottom sheet on mobile.
 * Same focus contract as GlassModal (trap, Escape, restore, scroll lock).
 */
export function GlassDrawer({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  width = 460,
  busy = false,
  initialFocusRef,
  headerExtra,
}: GlassDrawerProps) {
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  const titleId = useId();
  const descriptionId = useId();
  const dialogRef = useDialogBehavior<HTMLDivElement>({ open, onClose, busy, initialFocusRef });

  if (!open || !mounted) return null;

  return createPortal(
    <div className="fixed inset-0 z-[var(--z-modal)]">
      <div aria-hidden="true" className="glass-scrim absolute inset-0 animate-pg-fade" onClick={busy ? undefined : onClose} />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={description ? descriptionId : undefined}
        tabIndex={-1}
        style={{ ["--drawer-w" as string]: `${width}px` }}
        className={cn(
          "glass-drawer fixed right-0 top-0 flex h-dvh w-full flex-col overflow-hidden border-l border-line-strong animate-pg-drawer focus-visible:outline-none",
          "sm:w-[var(--drawer-w)] sm:max-w-[100vw]",
          "max-sm:top-auto max-sm:bottom-0 max-sm:h-[92dvh] max-sm:rounded-t-[28px] max-sm:border-l-0 max-sm:border-t max-sm:animate-pg-sheet",
        )}
      >
        <div className="flex items-start justify-between gap-4 border-b border-line px-5 py-4 sm:px-6 sm:py-5">
          <div className="min-w-0">
            <h2 id={titleId} className="type-h3 text-fg">
              {title}
            </h2>
            {description ? (
              <div id={descriptionId} className="mt-1 text-sm leading-6 text-fg-2">
                {description}
              </div>
            ) : null}
            {headerExtra ? <div className="mt-2">{headerExtra}</div> : null}
          </div>
          <button
            type="button"
            onClick={busy ? undefined : onClose}
            disabled={busy}
            aria-label="Close panel"
            className="-mt-1 -mr-1 inline-flex h-10 w-10 shrink-0 items-center justify-center rounded-[10px] text-fg-3 hover:bg-glass-2 hover:text-fg disabled:opacity-40 max-sm:h-11 max-sm:w-11"
          >
            <X aria-hidden="true" className="h-5 w-5" />
          </button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-4 text-sm leading-6 text-fg-2 sm:px-6">
          {children}
        </div>
        {footer ? (
          <div className="flex flex-col-reverse gap-2 border-t border-line px-5 py-4 pb-[max(1rem,env(safe-area-inset-bottom))] sm:flex-row sm:flex-wrap sm:justify-end sm:px-6 sm:pb-4">
            {footer}
          </div>
        ) : null}
      </div>
    </div>,
    document.body,
  );
}
