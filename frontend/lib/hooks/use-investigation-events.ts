"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { streamInvestigationEvents, type SseMessage } from "@/lib/api/sse";
import { isApiError } from "@/lib/api/errors";

export type LiveUpdatesState = "connecting" | "live" | "reconnecting" | "polling" | "off" | "finished";

export interface UseInvestigationEventsOptions {
  investigationId: string | undefined;
  /** Stream only while the investigation is active. */
  enabled: boolean;
  /** Re-fetch investigation data. Called debounced after relevant events and on polling ticks. */
  onRefresh: () => void | Promise<void>;
  /** Receives `snapshot` events (status resource) from the stream. */
  onSnapshot?: (snapshot: unknown) => void;
  /** Polling interval used when SSE is unavailable. Default 5000 ms. */
  pollIntervalMs?: number;
}

export interface UseInvestigationEventsResult {
  state: LiveUpdatesState;
  attempt: number;
  lastEventAt: number | null;
  lastEventType: string | null;
  detail: string | null;
  refreshNow: () => void;
}

const REFRESH_EVENTS = new Set([
  "snapshot",
  "investigation.status",
  "phase.changed",
  "agent.started",
  "agent.task.updated",
  "agent.completed",
  "tool.started",
  "tool.completed",
  "evidence.added",
  "risk.assessed",
  "decision.made",
  "approval.requested",
  "approval.decided",
  "action.updated",
  "error",
  "done",
]);

/**
 * Live investigation updates: SSE first (fetch streaming), automatic reconnect with
 * Last-Event-ID, and an honest polling fallback when streaming is unavailable.
 */
export function useInvestigationEvents({
  investigationId,
  enabled,
  onRefresh,
  onSnapshot,
  pollIntervalMs = 5_000,
}: UseInvestigationEventsOptions): UseInvestigationEventsResult {
  const [state, setState] = useState<LiveUpdatesState>(enabled ? "connecting" : "off");
  const [attempt, setAttempt] = useState(0);
  const [lastEventAt, setLastEventAt] = useState<number | null>(null);
  const [lastEventType, setLastEventType] = useState<string | null>(null);
  const [detail, setDetail] = useState<string | null>(null);

  const refreshRef = useRef(onRefresh);
  const snapshotRef = useRef(onSnapshot);
  refreshRef.current = onRefresh;
  snapshotRef.current = onSnapshot;

  const refreshTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const scheduleRefresh = useCallback((delay = 600) => {
    if (refreshTimer.current) clearTimeout(refreshTimer.current);
    refreshTimer.current = setTimeout(() => {
      refreshTimer.current = null;
      void refreshRef.current();
    }, delay);
  }, []);

  const refreshNow = useCallback(() => {
    void refreshRef.current();
  }, []);

  useEffect(() => {
    if (!investigationId || !enabled) {
      setState("off");
      setDetail(null);
      setAttempt(0);
      return;
    }

    let disposed = false;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let stopStream: (() => void) | null = null;

    const startPolling = (reason: string) => {
      if (disposed || pollTimer) return;
      setState("polling");
      setDetail(reason);
      void refreshRef.current();
      pollTimer = setInterval(() => {
        void refreshRef.current();
      }, pollIntervalMs);
    };

    const stopPolling = () => {
      if (pollTimer) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const handleEvent = (message: SseMessage) => {
      if (disposed) return;
      setLastEventAt(Date.now());
      setLastEventType(message.event);
      if (message.event === "snapshot") {
        snapshotRef.current?.(message.data);
        scheduleRefresh(150);
        return;
      }
      if (REFRESH_EVENTS.has(message.event)) {
        scheduleRefresh(message.event === "done" ? 100 : 600);
      }
    };

    setState("connecting");
    setDetail(null);
    setAttempt(0);

    stopStream = streamInvestigationEvents(investigationId, {
      onEvent: handleEvent,
      onState: (sseState, info) => {
        if (disposed) return;
        if (sseState === "live") {
          stopPolling();
          setState("live");
          setAttempt(0);
          setDetail(null);
        } else if (sseState === "connecting") {
          setState("connecting");
        } else if (sseState === "reconnecting") {
          setState("reconnecting");
          setAttempt(info?.attempt ?? 1);
          setDetail(info?.detail ?? null);
        }
      },
      onUnavailable: (error) => {
        if (disposed) return;
        // Terminal investigation or permission errors also fall back to polling so the page
        // stays honest and usable; the refresh handler decides what to render.
        const reason = isApiError(error) ? error.detail || error.title : "Live stream unavailable.";
        startPolling(reason);
      },
    });

    return () => {
      disposed = true;
      stopPolling();
      if (refreshTimer.current) {
        clearTimeout(refreshTimer.current);
        refreshTimer.current = null;
      }
      stopStream?.();
    };
  }, [investigationId, enabled, pollIntervalMs, scheduleRefresh]);

  return { state, attempt, lastEventAt, lastEventType, detail, refreshNow };
}
