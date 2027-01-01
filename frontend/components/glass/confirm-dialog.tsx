"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { AlertCircle } from "lucide-react";
import { GlassButton } from "./glass-button";
import { GlassCheckbox, GlassInput } from "./glass-input";
import { GlassModal } from "./glass-modal";

export interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: () => void | Promise<void>;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  /** Label that says what happens, e.g. "Block domain" or "Remove member" — never "Yes". */
  confirmLabel: string;
  cancelLabel?: string;
  tone?: "default" | "destructive";
  /** True while the confirmed request is running; disables closing. */
  busy?: boolean;
  /** For irreversible/org-wide actions: require typing this exact phrase. */
  requireTypedConfirmation?: string;
  /** Require ticking an explicit acknowledgement checkbox. */
  requireCheckbox?: string;
  /** Error from the failed request, shown inside the dialog. */
  error?: string | null;
}

/**
 * Confirmation dialog built on GlassModal. Explains consequences, focuses Cancel first for
 * destructive actions, optionally requires typed confirmation / acknowledgement checkbox.
 */
export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  children,
  confirmLabel,
  cancelLabel = "Cancel",
  tone = "default",
  busy = false,
  requireTypedConfirmation,
  requireCheckbox,
  error,
}: ConfirmDialogProps) {
  const [typed, setTyped] = useState("");
  const [checked, setChecked] = useState(false);
  const cancelRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (open) {
      setTyped("");
      setChecked(false);
    }
  }, [open]);

  const typedOk = !requireTypedConfirmation || typed.trim() === requireTypedConfirmation;
  const checkedOk = !requireCheckbox || checked;
  const canConfirm = typedOk && checkedOk && !busy;

  return (
    <GlassModal
      open={open}
      onClose={onClose}
      title={title}
      description={description}
      variant={tone === "destructive" ? "destructive" : "confirm"}
      size="sm"
      busy={busy}
      initialFocusRef={cancelRef}
      footer={
        <>
          <GlassButton ref={cancelRef} variant="secondary" onClick={onClose} disabled={busy}>
            {cancelLabel}
          </GlassButton>
          <GlassButton
            variant={tone === "destructive" ? "destructive" : "primary"}
            onClick={() => void onConfirm()}
            loading={busy}
            loadingLabel="Working…"
            disabled={!canConfirm}
          >
            {confirmLabel}
          </GlassButton>
        </>
      }
    >
      <div className="space-y-4">
        {children}
        {requireTypedConfirmation ? (
          <GlassInput
            label={`Type "${requireTypedConfirmation}" to confirm`}
            value={typed}
            onChange={(event) => setTyped(event.target.value)}
            autoComplete="off"
            spellCheck={false}
            hint="This action affects the whole organization and needs explicit confirmation."
          />
        ) : null}
        {requireCheckbox ? (
          <GlassCheckbox label={requireCheckbox} checked={checked} onChange={(event) => setChecked(event.target.checked)} />
        ) : null}
        {error ? (
          <p role="alert" className="flex items-start gap-2 rounded-control border border-[color:color-mix(in_srgb,var(--critical)_40%,transparent)] bg-[var(--critical-soft)] px-3 py-2.5 text-[13px] leading-5 text-[var(--critical-text)]">
            <AlertCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
            <span>{error}</span>
          </p>
        ) : null}
      </div>
    </GlassModal>
  );
}
