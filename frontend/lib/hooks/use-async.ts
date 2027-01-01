"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { toApiError, type ApiError } from "@/lib/api/errors";

export interface UseAsyncResult<T> {
  data: T | undefined;
  error: ApiError | null;
  loading: boolean;
  /** True while reloading with previously loaded data still displayed. */
  refreshing: boolean;
  reload: () => void;
  setData: (updater: T | ((previous: T | undefined) => T | undefined)) => void;
}

/**
 * Run an async loader whenever `deps` change or `reload()` is called. Stale responses are
 * ignored; errors are normalised to ApiError; no fake fallback data is produced.
 */
export function useAsync<T>(
  loader: () => Promise<T>,
  deps: unknown[],
  options: { enabled?: boolean } = {},
): UseAsyncResult<T> {
  const enabled = options.enabled !== false;
  const [data, setDataState] = useState<T | undefined>(undefined);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState<boolean>(enabled);
  const [refreshing, setRefreshing] = useState(false);
  const [nonce, setNonce] = useState(0);
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const hasDataRef = useRef(false);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      setRefreshing(false);
      return;
    }
    let cancelled = false;
    if (hasDataRef.current) setRefreshing(true);
    else setLoading(true);
    setError(null);
    loaderRef
      .current()
      .then((result) => {
        if (cancelled) return;
        hasDataRef.current = true;
        setDataState(result);
        setError(null);
        setLoading(false);
        setRefreshing(false);
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setError(toApiError(err));
        setLoading(false);
        setRefreshing(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, enabled, nonce]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);

  const setData = useCallback((updater: T | ((previous: T | undefined) => T | undefined)) => {
    setDataState((previous) => {
      const next = typeof updater === "function" ? (updater as (p: T | undefined) => T | undefined)(previous) : updater;
      if (next !== undefined) hasDataRef.current = true;
      return next;
    });
  }, []);

  return { data, error, loading, refreshing, reload, setData };
}

/** Track a CSS media query (client-only; returns false during SSR). */
export function useMediaQuery(query: string): boolean {
  const [matches, setMatches] = useState(false);
  useEffect(() => {
    if (typeof window === "undefined" || !window.matchMedia) return;
    const mql = window.matchMedia(query);
    const update = () => setMatches(mql.matches);
    update();
    mql.addEventListener("change", update);
    return () => mql.removeEventListener("change", update);
  }, [query]);
  return matches;
}

/** Ticking clock for countdowns; returns the current timestamp, updated every `intervalMs`. */
export function useNow(intervalMs = 30_000, enabled = true): number {
  const [now, setNow] = useState<number>(() => Date.now());
  useEffect(() => {
    if (!enabled) return;
    const timer = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(timer);
  }, [intervalMs, enabled]);
  return now;
}

/** Read/write JSON-serialisable local state (device-local preferences only). */
export function useLocalStorageState<T>(key: string, initial: T): [T, (value: T | ((previous: T) => T)) => void, boolean] {
  const [value, setValue] = useState<T>(initial);
  const [loaded, setLoaded] = useState(false);
  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(key);
      if (raw !== null) setValue(JSON.parse(raw) as T);
    } catch {
      // ignore malformed / unavailable storage
    }
    setLoaded(true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  const update = useCallback(
    (next: T | ((previous: T) => T)) => {
      setValue((previous) => {
        const resolved = typeof next === "function" ? (next as (p: T) => T)(previous) : next;
        try {
          window.localStorage.setItem(key, JSON.stringify(resolved));
        } catch {
          // ignore storage quota/unavailability
        }
        return resolved;
      });
    },
    [key],
  );
  return [value, update, loaded];
}
