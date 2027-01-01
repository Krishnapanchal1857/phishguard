"use client";

import { useEffect, useId, useRef } from "react";
import { CircleAlert } from "lucide-react";
import { cn } from "@/lib/cn";

export interface ErrorSummaryItem {
  /** Human label for the field or step, e.g. "URL". */
  label?: string;
  message: string;
  /** Optional element id to focus when the link is activated. */
  fieldId?: string;
}

export interface FormErrorSummaryProps {
  items: ErrorSummaryItem[];
  title?: string;
  className?: string;
}

/**
 * Error summary placed at the top of a form (docs/09 §5 forms). Receives focus when new errors
 * appear and lists every problem with a link to the offending field.
 */
export function FormErrorSummary({ items, title = "There is a problem with the form", className }: FormErrorSummaryProps) {
  const ref = useRef<HTMLDivElement>(null);
  const headingId = useId();
  const signature = items.map((item) => `${item.fieldId ?? ""}:${item.message}`).join("|");
  const previous = useRef("");

  useEffect(() => {
    if (items.length > 0 && signature !== previous.current) {
      previous.current = signature;
      ref.current?.focus();
    }
    if (items.length === 0) previous.current = "";
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signature]);

  if (items.length === 0) return null;

  return (
    <div
      ref={ref}
      role="alert"
      tabIndex={-1}
      aria-labelledby={headingId}
      className={cn(
        "rounded-control border border-[color:color-mix(in_srgb,var(--critical)_45%,transparent)] bg-[var(--critical-soft)] p-4 text-sm focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)]",
        className,
      )}
    >
      <p id={headingId} className="flex items-center gap-2 font-semibold text-[var(--critical-text)]">
        <CircleAlert aria-hidden="true" className="h-4 w-4 shrink-0" />
        {title}
      </p>
      <ul className="mt-2 list-disc space-y-1 pl-9 text-fg">
        {items.map((item, index) => (
          <li key={`${item.fieldId ?? "item"}-${index}`}>
            {item.fieldId ? (
              <a
                href={`#${item.fieldId}`}
                className="text-fg underline decoration-[var(--critical)] underline-offset-2 hover:decoration-2"
                onClick={(event) => {
                  const target = document.getElementById(item.fieldId as string);
                  if (target) {
                    event.preventDefault();
                    target.focus();
                    target.scrollIntoView({ block: "center" });
                  }
                }}
              >
                {item.label ? <span className="font-medium">{item.label}: </span> : null}
                {item.message}
              </a>
            ) : (
              <span>
                {item.label ? <span className="font-medium">{item.label}: </span> : null}
                {item.message}
              </span>
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
