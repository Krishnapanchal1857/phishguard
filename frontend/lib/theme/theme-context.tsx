"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";

export type ThemeName = "dark" | "light";
export type Density = "comfortable" | "compact";

export const THEME_STORAGE_KEYS = {
  theme: "phishguard.theme",
  reduceEffects: "phishguard.reduceEffects",
  density: "phishguard.density",
} as const;

/**
 * Inline script for <head>: sets data-theme (default dark) and visual preferences before
 * first paint so there is no hydration flash. Keep in sync with ThemeProvider.
 */
export const THEME_INIT_SCRIPT = `(function(){try{var d=document.documentElement;var t=null;try{t=window.localStorage.getItem('phishguard.theme')}catch(e){}d.setAttribute('data-theme',t==='light'?'light':'dark');var r=null;try{r=window.localStorage.getItem('phishguard.reduceEffects')}catch(e){}if(r==='true'){d.setAttribute('data-reduce-effects','true')}var den=null;try{den=window.localStorage.getItem('phishguard.density')}catch(e){}if(den==='compact'){d.setAttribute('data-density','compact')}}catch(e){d.setAttribute('data-theme','dark')}})();`;

interface ThemeContextValue {
  theme: ThemeName;
  setTheme: (theme: ThemeName) => void;
  toggleTheme: () => void;
  reduceEffects: boolean;
  setReduceEffects: (value: boolean) => void;
  density: Density;
  setDensity: (density: Density) => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

function readStorage(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeStorage(key: string, value: string | null): void {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    // Preference still applies for this page view.
  }
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setThemeState] = useState<ThemeName>("dark");
  const [reduceEffects, setReduceEffectsState] = useState(false);
  const [density, setDensityState] = useState<Density>("comfortable");

  // Sync React state with whatever the pre-paint inline script applied.
  useEffect(() => {
    const root = document.documentElement;
    const initialTheme: ThemeName = root.getAttribute("data-theme") === "light" ? "light" : "dark";
    setThemeState(initialTheme);
    setReduceEffectsState(root.getAttribute("data-reduce-effects") === "true" || readStorage(THEME_STORAGE_KEYS.reduceEffects) === "true");
    setDensityState(root.getAttribute("data-density") === "compact" || readStorage(THEME_STORAGE_KEYS.density) === "compact" ? "compact" : "comfortable");

    const onStorage = (event: StorageEvent) => {
      if (event.key === THEME_STORAGE_KEYS.theme) {
        const next: ThemeName = event.newValue === "light" ? "light" : "dark";
        root.setAttribute("data-theme", next);
        setThemeState(next);
      } else if (event.key === THEME_STORAGE_KEYS.reduceEffects) {
        const next = event.newValue === "true";
        root.setAttribute("data-reduce-effects", String(next));
        setReduceEffectsState(next);
      } else if (event.key === THEME_STORAGE_KEYS.density) {
        const next: Density = event.newValue === "compact" ? "compact" : "comfortable";
        root.setAttribute("data-density", next);
        setDensityState(next);
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setTheme = useCallback((next: ThemeName) => {
    document.documentElement.setAttribute("data-theme", next);
    writeStorage(THEME_STORAGE_KEYS.theme, next);
    setThemeState(next);
  }, []);

  const toggleTheme = useCallback(() => {
    setTheme(document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light");
  }, [setTheme]);

  const setReduceEffects = useCallback((value: boolean) => {
    document.documentElement.setAttribute("data-reduce-effects", String(value));
    writeStorage(THEME_STORAGE_KEYS.reduceEffects, String(value));
    setReduceEffectsState(value);
  }, []);

  const setDensity = useCallback((value: Density) => {
    document.documentElement.setAttribute("data-density", value);
    writeStorage(THEME_STORAGE_KEYS.density, value);
    setDensityState(value);
  }, []);

  const value = useMemo<ThemeContextValue>(
    () => ({ theme, setTheme, toggleTheme, reduceEffects, setReduceEffects, density, setDensity }),
    [theme, setTheme, toggleTheme, reduceEffects, setReduceEffects, density, setDensity],
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error("useTheme must be used inside ThemeProvider");
  return ctx;
}
