"use client";

import { useEffect, useRef, useState } from "react";
import { Check, Copy } from "lucide-react";
import { GlassButton } from "./glass-button";

async function writeToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // fall through to the legacy path
    }
  }
  try {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-1000px";
    area.style.opacity = "0";
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand("copy");
    area.remove();
    return ok;
  } catch {
    return false;
  }
}

export interface CopyButtonProps {
  value: string;
  /** Visible label; hidden when iconOnly. */
  label?: string;
  copiedLabel?: string;
  iconOnly?: boolean;
  ariaLabel?: string;
  className?: string;
}

/** Copies text and announces the result via a visually hidden live region. */
export function CopyButton({ value, label = "Copy", copiedLabel = "Copied", iconOnly = false, ariaLabel, className }: CopyButtonProps) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(
    () => () => {
      if (timer.current) clearTimeout(timer.current);
    },
    [],
  );

  const onCopy = async () => {
    const ok = await writeToClipboard(value);
    setState(ok ? "copied" : "failed");
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 2_000);
  };

  return (
    <>
      <GlassButton
        variant="ghost"
        size="sm"
        iconOnly={iconOnly}
        className={className}
        onClick={() => void onCopy()}
        aria-label={ariaLabel ?? (iconOnly ? label : undefined)}
        title={iconOnly ? label : undefined}
        leftIcon={iconOnly ? undefined : state === "copied" ? <Check aria-hidden="true" className="h-4 w-4" /> : <Copy aria-hidden="true" className="h-4 w-4" />}
      >
        {iconOnly ? (
          state === "copied" ? (
            <Check aria-hidden="true" className="h-4 w-4" />
          ) : (
            <Copy aria-hidden="true" className="h-4 w-4" />
          )
        ) : state === "copied" ? (
          copiedLabel
        ) : state === "failed" ? (
          "Press Ctrl+C to copy"
        ) : (
          label
        )}
      </GlassButton>
      <span role="status" aria-live="polite" className="sr-only">
        {state === "copied" ? "Copied to clipboard" : state === "failed" ? "Copy failed. Select the text and copy manually." : ""}
      </span>
    </>
  );
}
