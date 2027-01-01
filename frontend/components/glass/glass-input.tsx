"use client";

import {
  forwardRef,
  useId,
  useState,
  type InputHTMLAttributes,
  type ReactNode,
  type SelectHTMLAttributes,
  type TextareaHTMLAttributes,
} from "react";
import { AlertCircle, Eye, EyeOff } from "lucide-react";
import { cn } from "@/lib/cn";

interface FieldChromeProps {
  id: string;
  label: string;
  required?: boolean;
  optional?: boolean;
  hint?: string;
  error?: string;
  containerClassName?: string;
  hideLabel?: boolean;
  children: (aria: { describedBy?: string; invalid: boolean }) => ReactNode;
}

function FieldChrome({ id, label, required, optional, hint, error, containerClassName, hideLabel, children }: FieldChromeProps) {
  const hintId = hint ? `${id}-hint` : undefined;
  const errorId = error ? `${id}-error` : undefined;
  const describedBy = [hintId, errorId].filter(Boolean).join(" ") || undefined;
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", containerClassName)}>
      <label htmlFor={id} className={cn("type-label text-fg", hideLabel && "sr-only")}>
        {label}
        {required ? (
          <span aria-hidden="true" className="text-[var(--critical-text)]">
            {" "}
            *
          </span>
        ) : null}
        {optional ? <span className="ml-1 font-normal text-fg-3">(optional)</span> : null}
      </label>
      {children({ describedBy, invalid: Boolean(error) })}
      {hint && !error ? (
        <p id={hintId} className="text-[13px] leading-5 text-fg-3">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} className="flex items-start gap-1.5 text-[13px] leading-5 font-medium text-[var(--critical-text)]">
          <AlertCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </p>
      ) : null}
    </div>
  );
}

export interface GlassInputProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'prefix'> {
  label: string;
  hint?: string;
  error?: string;
  optional?: boolean;
  containerClassName?: string;
  hideLabel?: boolean;
  prefix?: ReactNode;
  suffix?: ReactNode;
}

/** Text-like input with persistent visible label, helper/error wiring and password reveal. */
export const GlassInput = forwardRef<HTMLInputElement, GlassInputProps>(function GlassInput(
  { id, label, hint, error, optional, containerClassName, hideLabel, prefix, suffix, className, type = "text", required, ...rest },
  ref,
) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const [revealed, setRevealed] = useState(false);
  const isPassword = type === "password";
  const inputType = isPassword && revealed ? "text" : type;
  const hasTrailing = Boolean(suffix) || isPassword;

  return (
    <FieldChrome
      id={fieldId}
      label={label}
      required={required}
      optional={optional}
      hint={hint}
      error={error}
      containerClassName={containerClassName}
      hideLabel={hideLabel}
    >
      {({ describedBy, invalid }) => (
        <div className="relative flex items-center">
          {prefix ? (
            <span aria-hidden="true" className="pointer-events-none absolute left-3 inline-flex items-center text-fg-3">
              {prefix}
            </span>
          ) : null}
          <input
            ref={ref}
            id={fieldId}
            type={inputType}
            required={required}
            aria-invalid={invalid || undefined}
            aria-describedby={describedBy}
            className={cn("field-control", prefix ? "pl-10" : undefined, hasTrailing ? "pr-12" : undefined, className)}
            {...rest}
          />
          {hasTrailing ? (
            <span className="absolute right-1 inline-flex items-center gap-0.5">
              {suffix}
              {isPassword ? (
                <button
                  type="button"
                  onClick={() => setRevealed((previous) => !previous)}
                  aria-label={revealed ? "Hide password" : "Show password"}
                  aria-pressed={revealed}
                  title={revealed ? "Hide password" : "Show password"}
                  className="inline-flex h-10 w-10 items-center justify-center rounded-[10px] text-fg-3 hover:bg-glass-1 hover:text-fg max-sm:h-11 max-sm:w-11"
                >
                  {revealed ? <EyeOff aria-hidden="true" className="h-4 w-4" /> : <Eye aria-hidden="true" className="h-4 w-4" />}
                </button>
              ) : null}
            </span>
          ) : null}
        </div>
      )}
    </FieldChrome>
  );
});

export interface GlassTextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label: string;
  hint?: string;
  error?: string;
  optional?: boolean;
  containerClassName?: string;
  hideLabel?: boolean;
  /** Shows "n / maxLength" when maxLength is set and the textarea is controlled. */
  showCount?: boolean;
}

export const GlassTextarea = forwardRef<HTMLTextAreaElement, GlassTextareaProps>(function GlassTextarea(
  { id, label, hint, error, optional, containerClassName, hideLabel, showCount = true, className, maxLength, required, value, ...rest },
  ref,
) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const currentLength = typeof value === "string" ? value.length : 0;
  const countId = maxLength && showCount ? `${fieldId}-count` : undefined;

  return (
    <FieldChrome
      id={fieldId}
      label={label}
      required={required}
      optional={optional}
      hint={hint}
      error={error}
      containerClassName={containerClassName}
      hideLabel={hideLabel}
    >
      {({ describedBy, invalid }) => (
        <div className="flex flex-col gap-1">
          <textarea
            ref={ref}
            id={fieldId}
            required={required}
            maxLength={maxLength}
            value={value}
            aria-invalid={invalid || undefined}
            aria-describedby={[describedBy, countId].filter(Boolean).join(" ") || undefined}
            className={cn("field-control min-h-24", className)}
            {...rest}
          />
          {countId ? (
            <p id={countId} className={cn("self-end text-xs tabular text-fg-3", maxLength !== undefined && currentLength > maxLength && "text-[var(--critical-text)]")}>
              {currentLength} / {maxLength} characters
            </p>
          ) : null}
        </div>
      )}
    </FieldChrome>
  );
});

export interface GlassSelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface GlassSelectProps extends Omit<SelectHTMLAttributes<HTMLSelectElement>, "children"> {
  label: string;
  options: GlassSelectOption[];
  hint?: string;
  error?: string;
  optional?: boolean;
  placeholder?: string;
  containerClassName?: string;
  hideLabel?: boolean;
}

/**
 * Native <select> styled as a glass field. Native semantics give reliable keyboard, screen
 * reader and mobile picker behaviour (including typeahead) without custom combobox risk.
 */
export const GlassSelect = forwardRef<HTMLSelectElement, GlassSelectProps>(function GlassSelect(
  { id, label, options, hint, error, optional, placeholder, containerClassName, hideLabel, className, required, ...rest },
  ref,
) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  return (
    <FieldChrome
      id={fieldId}
      label={label}
      required={required}
      optional={optional}
      hint={hint}
      error={error}
      containerClassName={containerClassName}
      hideLabel={hideLabel}
    >
      {({ describedBy, invalid }) => (
        <select
          ref={ref}
          id={fieldId}
          required={required}
          aria-invalid={invalid || undefined}
          aria-describedby={describedBy}
          className={cn("field-control", className)}
          {...rest}
        >
          {placeholder !== undefined ? (
            <option value="" disabled={Boolean(required)}>
              {placeholder}
            </option>
          ) : null}
          {options.map((option) => (
            <option key={option.value} value={option.value} disabled={option.disabled}>
              {option.label}
            </option>
          ))}
        </select>
      )}
    </FieldChrome>
  );
});

export interface CheckboxFieldProps extends Omit<InputHTMLAttributes<HTMLInputElement>, "type"> {
  label: ReactNode;
  hint?: string;
  error?: string;
  containerClassName?: string;
}

/** Labelled checkbox with optional hint/error wiring. */
export const GlassCheckbox = forwardRef<HTMLInputElement, CheckboxFieldProps>(function GlassCheckbox(
  { id, label, hint, error, containerClassName, className, ...rest },
  ref,
) {
  const autoId = useId();
  const fieldId = id ?? autoId;
  const hintId = hint ? `${fieldId}-hint` : undefined;
  const errorId = error ? `${fieldId}-error` : undefined;
  return (
    <div className={cn("flex flex-col gap-1", containerClassName)}>
      <label htmlFor={fieldId} className="flex cursor-pointer items-start gap-2.5 text-sm leading-5 text-fg">
        <input
          ref={ref}
          id={fieldId}
          type="checkbox"
          aria-invalid={error ? true : undefined}
          aria-describedby={[hintId, errorId].filter(Boolean).join(" ") || undefined}
          className={cn("mt-0.5 shrink-0", className)}
          {...rest}
        />
        <span>{label}</span>
      </label>
      {hint && !error ? (
        <p id={hintId} className="pl-7 text-[13px] leading-5 text-fg-3">
          {hint}
        </p>
      ) : null}
      {error ? (
        <p id={errorId} className="flex items-start gap-1.5 pl-7 text-[13px] leading-5 font-medium text-[var(--critical-text)]">
          <AlertCircle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{error}</span>
        </p>
      ) : null}
    </div>
  );
});
