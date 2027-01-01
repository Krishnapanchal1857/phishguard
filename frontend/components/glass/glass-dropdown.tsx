"use client";

import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { Check, type LucideIcon } from "lucide-react";
import { cn } from "@/lib/cn";
import { buttonClasses } from "./glass-button";

export interface GlassDropdownMenuItem {
  type?: "item";
  key: string;
  label: ReactNode;
  description?: ReactNode;
  icon?: LucideIcon;
  onSelect: () => void;
  disabled?: boolean;
  danger?: boolean;
  /** When defined, item renders as menuitemradio with a check indicator. */
  checked?: boolean;
  hint?: ReactNode;
}

export interface GlassDropdownSeparator {
  type: "separator";
  key?: string;
}

export interface GlassDropdownLabel {
  type: "label";
  key?: string;
  label: ReactNode;
}

export type GlassDropdownEntry = GlassDropdownMenuItem | GlassDropdownSeparator | GlassDropdownLabel;

export interface GlassDropdownProps {
  /** Content inside the trigger button. */
  trigger: ReactNode;
  /** Accessible name when the trigger is icon-only. */
  triggerAriaLabel?: string;
  triggerClassName?: string;
  triggerTitle?: string;
  align?: "start" | "end";
  /** Minimum menu width in px (never narrower than the trigger). */
  width?: number;
  items?: GlassDropdownEntry[];
  /** Custom popover content (e.g. notifications). Rendered alongside optional items. */
  children?: (close: (returnFocus?: boolean) => void) => ReactNode;
  header?: ReactNode;
  footer?: ReactNode;
  menuLabel?: string;
  disabled?: boolean;
}

function isMenuItem(entry: GlassDropdownEntry): entry is GlassDropdownMenuItem {
  return (entry.type ?? "item") === "item";
}

/**
 * Accessible menu / popover anchored to a trigger. Implemented as a fixed-position portal so
 * it is never clipped by scrollable sidebars. Keyboard: Enter/Space/ArrowDown opens,
 * ArrowUp/Down/Home/End move, typeahead jumps, Escape closes and returns focus to trigger.
 */
export function GlassDropdown({
  trigger,
  triggerAriaLabel,
  triggerClassName,
  triggerTitle,
  align = "end",
  width = 240,
  items,
  children,
  header,
  footer,
  menuLabel = "Menu",
  disabled = false,
}: GlassDropdownProps) {
  const [open, setOpen] = useState(false);
  const [position, setPosition] = useState<{ top: number; left: number; width: number; ready: boolean }>({
    top: 0,
    left: 0,
    width,
    ready: false,
  });
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();
  const pendingFocus = useRef<"first" | "last" | null>(null);
  const typeahead = useRef<{ buffer: string; timer: ReturnType<typeof setTimeout> | null }>({ buffer: "", timer: null });

  const close = useCallback((returnFocus = true) => {
    setOpen(false);
    setPosition((previous) => ({ ...previous, ready: false }));
    if (returnFocus) {
      window.setTimeout(() => triggerRef.current?.focus({ preventScroll: true }), 0);
    }
  }, []);

  const getItems = useCallback((): HTMLElement[] => {
    if (!menuRef.current) return [];
    return Array.from(menuRef.current.querySelectorAll<HTMLElement>('[data-dropdown-item="true"]:not([aria-disabled="true"])'));
  }, []);

  const focusItem = useCallback(
    (index: number | "first" | "last") => {
      const list = getItems();
      if (list.length === 0) return;
      if (index === "first") list[0].focus({ preventScroll: false });
      else if (index === "last") list[list.length - 1].focus({ preventScroll: false });
      else list[Math.max(0, Math.min(list.length - 1, index))].focus({ preventScroll: false });
    },
    [getItems],
  );

  const updatePosition = useCallback(() => {
    const triggerEl = triggerRef.current;
    if (!triggerEl) return;
    const rect = triggerEl.getBoundingClientRect();
    const viewportW = window.innerWidth;
    const viewportH = window.innerHeight;
    const resolvedWidth = Math.min(Math.max(width, rect.width), viewportW - 16);
    let left = align === "end" ? rect.right - resolvedWidth : rect.left;
    left = Math.min(Math.max(8, left), viewportW - resolvedWidth - 8);
    let top = rect.bottom + 6;
    const menuEl = menuRef.current;
    if (menuEl) {
      const menuHeight = menuEl.offsetHeight;
      if (top + menuHeight > viewportH - 8 && rect.top - menuHeight - 6 >= 8) {
        top = rect.top - menuHeight - 6;
      }
    }
    setPosition({ top, left, width: resolvedWidth, ready: true });
  }, [align, width]);

  // Position after the menu mounts, then again after measurement.
  useLayoutEffect(() => {
    if (!open) return;
    updatePosition();
    const frame = requestAnimationFrame(() => updatePosition());
    return () => cancelAnimationFrame(frame);
  }, [open, updatePosition, items?.length]);

  // Move focus into the menu when opened via keyboard (or always, per menu-button pattern).
  useEffect(() => {
    if (!open) return;
    const frame = window.setTimeout(() => {
      const list = getItems();
      if (list.length === 0) {
        menuRef.current?.focus({ preventScroll: true });
        return;
      }
      if (pendingFocus.current === "last") focusItem("last");
      else focusItem("first");
      pendingFocus.current = null;
    }, 0);
    return () => window.clearTimeout(frame);
  }, [open, focusItem, getItems]);

  // Outside click, resize and scroll handling while open.
  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (!target) return;
      if (menuRef.current?.contains(target)) return;
      if (triggerRef.current?.contains(target)) return;
      close(false);
    };
    const onResize = () => updatePosition();
    const onScroll = (event: Event) => {
      const target = event.target as Node | null;
      if (target && menuRef.current?.contains(target)) return;
      updatePosition();
    };
    document.addEventListener("pointerdown", onPointerDown, true);
    window.addEventListener("resize", onResize);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      window.removeEventListener("resize", onResize);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [open, close, updatePosition]);

  useEffect(
    () => () => {
      if (typeahead.current.timer) clearTimeout(typeahead.current.timer);
    },
    [],
  );

  const onTriggerClick = () => {
    if (disabled) return;
    if (open) close(false);
    else {
      pendingFocus.current = "first";
      setPosition((previous) => ({ ...previous, ready: false }));
      setOpen(true);
    }
  };

  const onTriggerKeyDown = (event: ReactKeyboardEvent<HTMLButtonElement>) => {
    if (disabled) return;
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      pendingFocus.current = event.key === "ArrowDown" ? "first" : "last";
      setPosition((previous) => ({ ...previous, ready: false }));
      setOpen(true);
    }
  };

  const onMenuKeyDown = (event: ReactKeyboardEvent<HTMLDivElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      close(true);
      return;
    }
    if (event.key === "Tab") {
      close(false);
      return;
    }
    const list = getItems();
    if (list.length === 0) return;
    const activeIndex = list.indexOf(document.activeElement as HTMLElement);
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusItem(activeIndex < 0 ? 0 : (activeIndex + 1) % list.length);
    } else if (event.key === "ArrowUp") {
      event.preventDefault();
      focusItem(activeIndex <= 0 ? list.length - 1 : activeIndex - 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      focusItem(0);
    } else if (event.key === "End") {
      event.preventDefault();
      focusItem(list.length - 1);
    } else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
      const char = event.key.toLowerCase();
      if (typeahead.current.timer) clearTimeout(typeahead.current.timer);
      typeahead.current.buffer += char;
      typeahead.current.timer = setTimeout(() => {
        typeahead.current.buffer = "";
      }, 500);
      const buffer = typeahead.current.buffer;
      const matchIndex = list.findIndex((element) => (element.textContent ?? "").trim().toLowerCase().startsWith(buffer));
      const repeatedIndex = list.findIndex((element) => (element.textContent ?? "").trim().toLowerCase().startsWith(char));
      const target = matchIndex >= 0 ? matchIndex : buffer.length === 1 ? repeatedIndex : -1;
      if (target >= 0) {
        event.preventDefault();
        focusItem(target);
      }
    }
  };

  const hasItems = Boolean(items && items.some(isMenuItem));

  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        className={cn(buttonClasses({ variant: "ghost", size: "sm" }), triggerClassName)}
        aria-haspopup={hasItems ? "menu" : "dialog"}
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={triggerAriaLabel}
        title={triggerTitle}
        disabled={disabled}
        onClick={onTriggerClick}
        onKeyDown={onTriggerKeyDown}
      >
        {trigger}
      </button>
      {open
        ? createPortal(
            <div
              ref={menuRef}
              id={menuId}
              role={hasItems ? "menu" : "dialog"}
              aria-label={menuLabel}
              tabIndex={-1}
              onKeyDown={onMenuKeyDown}
              className={cn(
                "glass-popover fixed z-[var(--z-dropdown)] flex max-h-[min(72dvh,460px)] flex-col overflow-hidden rounded-control focus-visible:outline-none animate-pg-fade",
              )}
              style={{
                top: position.top,
                left: position.left,
                width: position.width,
                visibility: position.ready ? "visible" : "hidden",
              }}
            >
              {header ? <div className="shrink-0 border-b border-line px-3 py-2.5">{header}</div> : null}
              <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain p-1.5">
                {children ? children(close) : null}
                {items?.map((entry, index) => {
                  const key = entry.key ?? `entry-${index}`;
                  if (entry.type === "separator") {
                    return <div key={key} role="separator" className="my-1.5 h-px bg-line" />;
                  }
                  if (entry.type === "label") {
                    return (
                      <div key={key} role="presentation" className="px-2.5 pt-2 pb-1 text-xs font-semibold tracking-wide text-fg-3">
                        {entry.label}
                      </div>
                    );
                  }
                  const Icon = entry.icon;
                  const radio = entry.checked !== undefined;
                  return (
                    <button
                      key={key}
                      type="button"
                      role={radio ? "menuitemradio" : "menuitem"}
                      aria-checked={radio ? Boolean(entry.checked) : undefined}
                      aria-disabled={entry.disabled || undefined}
                      disabled={entry.disabled}
                      data-dropdown-item="true"
                      tabIndex={-1}
                      onClick={() => {
                        if (entry.disabled) return;
                        entry.onSelect();
                        close(true);
                      }}
                      className={cn(
                        "flex min-h-10 w-full items-center gap-2.5 rounded-[10px] px-2.5 py-2 text-left text-sm outline-none transition-colors",
                        entry.danger
                          ? "text-[var(--critical-text)] hover:bg-[var(--critical-soft)] focus-visible:bg-[var(--critical-soft)]"
                          : "text-fg hover:bg-glass-2 focus-visible:bg-glass-2",
                        entry.disabled && "cursor-not-allowed opacity-50",
                      )}
                    >
                      {Icon ? <Icon aria-hidden="true" className="h-4 w-4 shrink-0 opacity-90" /> : null}
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-medium">{entry.label}</span>
                        {entry.description ? <span className="mt-0.5 block text-xs font-normal leading-4 text-fg-3">{entry.description}</span> : null}
                      </span>
                      {entry.hint ? <span className="shrink-0 text-xs text-fg-3">{entry.hint}</span> : null}
                      {radio ? (
                        <Check aria-hidden="true" className={cn("h-4 w-4 shrink-0 text-accent-text", entry.checked ? "opacity-100" : "opacity-0")} />
                      ) : null}
                    </button>
                  );
                })}
              </div>
              {footer ? <div className="shrink-0 border-t border-line px-3 py-2">{footer}</div> : null}
            </div>,
            document.body,
          )
        : null}
    </>
  );
}
