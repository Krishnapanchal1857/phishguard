"use client";

import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { CircleHelp } from "lucide-react";
import { cn } from "@/lib/cn";
import { GLOSSARY } from "@/lib/glossary";

interface HintPopoverProps {
  open: boolean;
  onClose: () => void;
  triggerRef: React.RefObject<HTMLButtonElement | null>;
  id: string;
  content: ReactNode;
  href?: string;
  width?: number;
}

function HintPopover({ open, onClose, triggerRef, id, content, href, width = 300 }: HintPopoverProps) {
  const popRef = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState<{ top: number; left: number; ready: boolean }>({ top: 0, left: 0, ready: false });

  const update = useCallback(() => {
    const trigger = triggerRef.current;
    const pop = popRef.current;
    if (!trigger || !pop) return;
    const rect = trigger.getBoundingClientRect();
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const popW = Math.min(width, vw - 16);
    const popH = pop.offsetHeight;
    let left = rect.left + rect.width / 2 - popW / 2;
    left = Math.min(Math.max(8, left), vw - popW - 8);
    let top = rect.top - popH - 8;
    if (top < 8) top = Math.min(vh - popH - 8, rect.bottom + 8);
    setPos({ top, left, ready: true });
  }, [triggerRef, width]);

  useLayoutEffect(() => {
    if (!open) return;
    update();
    const frame = requestAnimationFrame(update);
    return () => cancelAnimationFrame(frame);
  }, [open, update, content]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (!target) return;
      if (popRef.current?.contains(target) || triggerRef.current?.contains(target)) return;
      onClose();
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        onClose();
        triggerRef.current?.focus({ preventScroll: true });
      }
    };
    const onReposition = () => update();
    document.addEventListener("pointerdown", onPointerDown, true);
    document.addEventListener("keydown", onKey);
    window.addEventListener("resize", onReposition);
    window.addEventListener("scroll", onReposition, true);
    return () => {
      document.removeEventListener("pointerdown", onPointerDown, true);
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("resize", onReposition);
      window.removeEventListener("scroll", onReposition, true);
    };
  }, [open, onClose, triggerRef, update]);

  if (!open || typeof document === "undefined") return null;

  return createPortal(
    <div
      ref={popRef}
      id={id}
      role="tooltip"
      className="glass-popover fixed z-[var(--z-tooltip)] rounded-control p-3 text-[13px] leading-5 text-fg-2 shadow-[var(--shadow-lg)] animate-pg-fade"
      style={{ top: pos.top, left: pos.left, width: `min(${width}px, calc(100vw - 16px))`, visibility: pos.ready ? "visible" : "hidden" }}
    >
      {content}
      {href ? (
        <a href={href} className="mt-2 inline-block text-[13px] font-medium text-accent-text underline underline-offset-2">
          Learn more
        </a>
      ) : null}
    </div>,
    document.body,
  );
}

interface HintTriggerProps {
  term?: string;
  /** Overrides glossary lookup for `term`. */
  content?: ReactNode;
  href?: string;
  label?: string;
  className?: string;
  children?: ReactNode;
  width?: number;
}

function HintTrigger({ term, content, href, label, className, children, width = 300 }: HintTriggerProps) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverId = useId();
  const closeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const entry = term ? GLOSSARY[term] : undefined;
  const resolvedContent = content ?? entry?.definition ?? null;
  const resolvedHref = href ?? entry?.learnMoreHref;
  const accessibleLabel = label ?? (term ? `What does ${entry?.term ?? term} mean?` : "More information");

  useEffect(
    () => () => {
      if (closeTimer.current) clearTimeout(closeTimer.current);
    },
    [],
  );

  const scheduleClose = () => {
    if (closeTimer.current) clearTimeout(closeTimer.current);
    closeTimer.current = setTimeout(() => setOpen(false), 140);
  };
  const cancelClose = () => {
    if (closeTimer.current) clearTimeout(closeTimer.current);
  };

  if (!resolvedContent) return null;

  return (
    <span
      className="relative inline-flex align-middle"
      onMouseEnter={() => {
        cancelClose();
        setOpen(true);
      }}
      onMouseLeave={scheduleClose}
    >
      <button
        ref={triggerRef}
        type="button"
        aria-label={accessibleLabel}
        aria-expanded={open}
        aria-describedby={open ? popoverId : undefined}
        aria-haspopup="true"
        onClick={() => setOpen((previous) => !previous)}
        onFocus={() => setOpen(true)}
        onBlur={(event) => {
          if (!event.currentTarget.parentElement?.contains(event.relatedTarget as Node | null)) scheduleClose();
        }}
        onKeyDown={(event) => {
          if (event.key === "Escape") {
            event.stopPropagation();
            setOpen(false);
          }
        }}
        className={cn(
          "inline-flex items-center justify-center rounded-full text-fg-3 transition-colors hover:text-accent-text focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]",
          children ? className : cn("h-6 w-6 -m-0.5", className),
        )}
      >
        {children ?? <CircleHelp aria-hidden="true" className="h-4 w-4" />}
      </button>
      <HintPopover
        open={open}
        onClose={() => setOpen(false)}
        triggerRef={triggerRef}
        id={popoverId}
        content={resolvedContent}
        href={resolvedHref}
        width={width}
      />
    </span>
  );
}

export interface InfoTipProps extends Omit<HintTriggerProps, "children"> {}

/** Glossary / explanation icon. Opens on hover, focus, tap; closes with Escape or outside click. */
export function InfoTip(props: InfoTipProps) {
  return <HintTrigger {...props} />;
}

export interface GlassTooltipProps extends Omit<HintTriggerProps, "children"> {
  children: ReactNode;
}

/** Inline text trigger (dotted underline) that reveals an explanation popover. */
export function GlassTooltip({ children, className, ...rest }: GlassTooltipProps) {
  return (
    <HintTrigger {...rest} className={cn("underline decoration-dotted decoration-1 underline-offset-[3px]", className)}>
      {children}
    </HintTrigger>
  );
}
