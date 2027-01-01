"use client";

import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from "react";
import { LoaderCircle } from "lucide-react";
import { cn } from "@/lib/cn";

export type GlassButtonVariant = "primary" | "secondary" | "ghost" | "destructive" | "link";
export type GlassButtonSize = "sm" | "md" | "lg";

export interface ButtonStyleOptions {
  variant?: GlassButtonVariant;
  size?: GlassButtonSize;
  fullWidth?: boolean;
  iconOnly?: boolean;
  className?: string;
}

const BASE =
  "inline-flex items-center justify-center gap-2 rounded-control font-medium whitespace-nowrap select-none transition-[background-color,border-color,color,filter] duration-[120ms] focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--focus-ring)] disabled:opacity-55 disabled:cursor-not-allowed disabled:hover:brightness-100";

const VARIANTS: Record<GlassButtonVariant, string> = {
  primary:
    "bg-accent text-on-accent font-semibold shadow-[var(--shadow-sm)] hover:brightness-110 active:brightness-95 border border-transparent",
  secondary:
    "bg-glass-1 text-fg border border-line-strong hover:bg-glass-2 hover:border-[var(--accent)]/50 active:bg-glass-3",
  ghost: "bg-transparent text-fg-2 border border-transparent hover:bg-glass-1 hover:text-fg active:bg-glass-2",
  destructive:
    "bg-critical-fill text-white font-semibold border border-transparent hover:brightness-110 active:brightness-95 shadow-[var(--shadow-sm)]",
  link: "bg-transparent text-accent-text underline underline-offset-2 decoration-1 hover:decoration-2 border-0 rounded-sm px-0 min-h-0",
};

const SIZES: Record<GlassButtonSize, string> = {
  sm: "min-h-9 px-3 text-[13px] leading-5 gap-1.5 max-sm:min-h-11",
  md: "min-h-10 px-4 text-sm max-sm:min-h-11",
  lg: "min-h-12 px-5 text-[15px]",
};

const ICON_SIZES: Record<GlassButtonSize, string> = {
  sm: "h-9 w-9 p-0 max-sm:h-11 max-sm:w-11",
  md: "h-10 w-10 p-0 max-sm:h-11 max-sm:w-11",
  lg: "h-12 w-12 p-0",
};

/** Class recipe for links that should look like buttons. */
export function buttonClasses(options: ButtonStyleOptions = {}): string {
  const { variant = "secondary", size = "md", fullWidth, iconOnly, className } = options;
  return cn(
    BASE,
    VARIANTS[variant],
    variant === "link" ? (size === "sm" ? "text-[13px]" : size === "lg" ? "text-[15px]" : "text-sm") : iconOnly ? ICON_SIZES[size] : SIZES[size],
    fullWidth && "w-full",
    className,
  );
}

export interface GlassButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: GlassButtonVariant;
  size?: GlassButtonSize;
  loading?: boolean;
  loadingLabel?: string;
  iconOnly?: boolean;
  fullWidth?: boolean;
  leftIcon?: ReactNode;
  rightIcon?: ReactNode;
}

/**
 * Action control. Loading disables the button and announces `aria-busy`, preventing double
 * submits. Icon-only buttons must receive an accessible `aria-label`.
 */
export const GlassButton = forwardRef<HTMLButtonElement, GlassButtonProps>(function GlassButton(
  {
    variant = "secondary",
    size = "md",
    loading = false,
    loadingLabel = "Working…",
    iconOnly = false,
    fullWidth = false,
    leftIcon,
    rightIcon,
    className,
    children,
    disabled,
    type = "button",
    ...rest
  },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      className={buttonClasses({ variant, size, fullWidth, iconOnly, className })}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? (
        <>
          <LoaderCircle aria-hidden="true" className="spin h-4 w-4 shrink-0" />
          {iconOnly ? null : <span>{loadingLabel}</span>}
        </>
      ) : (
        <>
          {leftIcon ? <span aria-hidden="true" className="inline-flex shrink-0 items-center">{leftIcon}</span> : null}
          {children}
          {rightIcon ? <span aria-hidden="true" className="inline-flex shrink-0 items-center">{rightIcon}</span> : null}
        </>
      )}
    </button>
  );
});
