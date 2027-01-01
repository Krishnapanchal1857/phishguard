"use client";

import { useCallback, useEffect, useState } from "react";
import { getUnreadCount, listResponseActions } from "@/lib/api/endpoints";

/** Count of pending approvals derived from the first page (bounded; `hasMore` says if capped). */
export function usePendingApprovalCount(enabled: boolean, refreshKey: string) {
  const [state, setState] = useState<{ count: number | null; hasMore: boolean }>({ count: null, hasMore: false });
  const [nonce, setNonce] = useState(0);
  const reload = useCallback(() => setNonce((n) => n + 1), []);

  useEffect(() => {
    if (!enabled) {
      setState({ count: null, hasMore: false });
      return;
    }
    let cancelled = false;
    listResponseActions({ status: "awaiting_approval", limit: 50 })
      .then((page) => {
        if (!cancelled) setState({ count: page.items.length, hasMore: page.has_more });
      })
      .catch(() => {
        if (!cancelled) setState({ count: null, hasMore: false });
      });
    return () => {
      cancelled = true;
    };
  }, [enabled, refreshKey, nonce]);

  useEffect(() => {
    if (!enabled) return;
    const onFocus = () => reload();
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [enabled, reload]);

  return { ...state, reload };
}

/** Unread notifications for the current user, refreshed periodically and on focus. */
export function useUnreadNotifications(enabled: boolean) {
  const [count, setCount] = useState<number | null>(null);
  const [nonce, setNonce] = useState(0);
  const reload = useCallback(() => setNonce((n) => n + 1), []);

  useEffect(() => {
    if (!enabled) {
      setCount(null);
      return;
    }
    let cancelled = false;
    const load = () => {
      getUnreadCount()
        .then((value) => {
          if (!cancelled) setCount(value);
        })
        .catch(() => {
          if (!cancelled) setCount(null);
        });
    };
    load();
    const timer = setInterval(load, 60_000);
    const onFocus = () => load();
    window.addEventListener("focus", onFocus);
    return () => {
      cancelled = true;
      clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [enabled, nonce]);

  return { count, reload, setCount };
}
