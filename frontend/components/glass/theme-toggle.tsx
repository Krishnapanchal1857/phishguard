"use client";

import { Moon, Sun } from "lucide-react";
import { useTheme } from "@/lib/theme/theme-context";
import { GlassButton } from "./glass-button";

export interface ThemeToggleProps {
  className?: string;
  /** Render as a text button (used on the Appearance settings tab / user menu). */
  showLabel?: boolean;
}

/**
 * Switches between dark (default) and light themes. The choice is persisted to localStorage
 * and applied to <html data-theme> without a flash on the next load.
 */
export function ThemeToggle({ className, showLabel = false }: ThemeToggleProps) {
  const { theme, toggleTheme } = useTheme();
  const nextTheme = theme === "dark" ? "light" : "dark";
  const label = nextTheme === "light" ? "Switch to light theme" : "Switch to dark theme";
  const Icon = theme === "dark" ? Sun : Moon;

  if (showLabel) {
    return (
      <GlassButton
        variant="secondary"
        size="sm"
        className={className}
        onClick={toggleTheme}
        aria-label={label}
        leftIcon={<Icon aria-hidden="true" className="h-4 w-4" />}
      >
        {nextTheme === "light" ? "Light theme" : "Dark theme"}
      </GlassButton>
    );
  }

  return (
    <GlassButton
      variant="ghost"
      size="md"
      iconOnly
      className={className}
      onClick={toggleTheme}
      aria-label={label}
      title={label}
    >
      <Icon aria-hidden="true" className="h-[18px] w-[18px]" />
    </GlassButton>
  );
}
