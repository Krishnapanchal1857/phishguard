"use client";

import { useEffect, useRef, type RefObject } from "react";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "area[href]",
  "button:not([disabled])",
  'input:not([disabled]):not([type="hidden"])',
  "select:not([disabled])",
  "textarea:not([disabled])",
  "iframe",
  '[tabindex]:not([tabindex="-1"])',
  '[contenteditable="true"]',
].join(",");

/** Module-level stack so nested overlays only trap keys for the top-most dialog. */
const dialogStack: symbol[] = [];

function getFocusable(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((element) => {
    if (element.hasAttribute("disabled")) return false;
    if (element.getAttribute("aria-hidden") === "true") return false;
    return element.getClientRects().length > 0;
  });
}

export interface DialogBehaviorOptions {
  open: boolean;
  onClose: () => void;
  /** While busy, Escape and close requests are ignored. */
  busy?: boolean;
  initialFocusRef?: RefObject<HTMLElement | null>;
  /** Prevent closing on Escape (e.g. while a destructive request is in flight). */
  disableEscape?: boolean;
}

/**
 * Shared dialog behaviour for GlassModal and GlassDrawer:
 * - moves focus into the dialog on open (initialFocusRef → [data-autofocus] → first focusable)
 * - traps Tab / Shift+Tab inside the dialog
 * - closes on Escape unless busy, only for the top-most dialog
 * - locks background scroll and restores it on close
 * - restores focus to the previously focused trigger on close
 */
export function useDialogBehavior<T extends HTMLElement>({
  open,
  onClose,
  busy = false,
  initialFocusRef,
  disableEscape = false,
}: DialogBehaviorOptions): RefObject<T | null> {
  const dialogRef = useRef<T | null>(null);
  const onCloseRef = useRef(onClose);
  const busyRef = useRef(busy);
  const escapeRef = useRef(disableEscape);
  const initialFocus = useRef(initialFocusRef);
  onCloseRef.current = onClose;
  busyRef.current = busy;
  escapeRef.current = disableEscape;
  initialFocus.current = initialFocusRef;

  useEffect(() => {
    if (!open) return;
    const dialog = dialogRef.current;
    if (!dialog) return;

    const token = Symbol("dialog");
    dialogStack.push(token);

    const previouslyFocused = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    const focusTimer = window.setTimeout(() => {
      if (!dialogRef.current) return;
      const explicit = initialFocus.current?.current;
      const preferred = explicit ?? dialogRef.current.querySelector<HTMLElement>("[data-autofocus]");
      const focusables = getFocusable(dialogRef.current);
      const target = preferred ?? focusables[0] ?? dialogRef.current;
      target.focus({ preventScroll: true });
    }, 0);

    const handleKeyDown = (event: KeyboardEvent) => {
      if (dialogStack[dialogStack.length - 1] !== token) return;
      const current = dialogRef.current;
      if (!current) return;

      if (event.key === "Escape") {
        if (escapeRef.current || busyRef.current) return;
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
        return;
      }

      if (event.key === "Tab") {
        const focusables = getFocusable(current);
        if (focusables.length === 0) {
          event.preventDefault();
          current.focus({ preventScroll: true });
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement;
        const inside = active instanceof Node && current.contains(active);
        if (event.shiftKey) {
          if (!inside || active === first) {
            event.preventDefault();
            last.focus();
          }
        } else if (!inside || active === last) {
          event.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener("keydown", handleKeyDown, true);

    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener("keydown", handleKeyDown, true);
      const index = dialogStack.indexOf(token);
      if (index !== -1) dialogStack.splice(index, 1);
      document.body.style.overflow = previousOverflow;
      if (previouslyFocused && previouslyFocused.isConnected) {
        previouslyFocused.focus({ preventScroll: true });
      }
    };
  }, [open]);

  return dialogRef;
}
