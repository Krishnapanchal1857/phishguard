import { ApiError, problemToApiError } from "./errors";
import { buildUrl, refreshAccessToken } from "./client";
import { getAccessToken, getActiveOrgId } from "./token";

/**
 * Fetch-based Server-Sent Events reader (docs/05 §11).
 *
 * Native EventSource cannot attach `Authorization`, so we stream the response with fetch +
 * ReadableStream. Supports Last-Event-ID reconnects, id-based deduplication, backoff and a
 * caller-provided polling fallback when streaming is not available.
 */

export interface SseMessage {
  id?: string;
  event: string;
  data: unknown;
}

export type SseState = "connecting" | "live" | "reconnecting" | "closed";

export interface SseStreamHandlers {
  onEvent: (message: SseMessage) => void;
  onState?: (state: SseState, info?: { attempt?: number; detail?: string }) => void;
  /** Called when streaming cannot continue (non-retryable HTTP error or retries exhausted). */
  onUnavailable?: (error: ApiError) => void;
}

export interface SseFrame {
  id?: string;
  event: string;
  data: string;
}

/** Pure SSE frame parser: feed text chunks, receive complete frames. */
export function createSseParser(onFrame: (frame: SseFrame) => void): (chunk: string) => void {
  let buffer = "";
  return (chunk: string) => {
    buffer += chunk;
    buffer = buffer.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    let separator = buffer.indexOf("\n\n");
    while (separator !== -1) {
      const rawFrame = buffer.slice(0, separator);
      buffer = buffer.slice(separator + 2);
      const frame = parseFrame(rawFrame);
      if (frame) onFrame(frame);
      separator = buffer.indexOf("\n\n");
    }
  };
}

function parseFrame(rawFrame: string): SseFrame | null {
  let event = "message";
  let id: string | undefined;
  const dataLines: string[] = [];
  for (const line of rawFrame.split("\n")) {
    if (!line || line.startsWith(":")) continue;
    const colon = line.indexOf(":");
    const field = colon === -1 ? line : line.slice(0, colon);
    let value = colon === -1 ? "" : line.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") event = value || "message";
    else if (field === "data") dataLines.push(value);
    else if (field === "id") {
      if (!value.includes("\0")) id = value;
    }
    // `retry` is intentionally ignored: reconnect backoff is controlled by this client.
  }
  if (dataLines.length === 0) return null;
  return { id, event, data: dataLines.join("\n") };
}

function parseData(raw: string): unknown {
  if (raw === "") return null;
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function abortableDelay(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal.aborted) {
      reject(new DOMException("Aborted", "AbortError"));
      return;
    }
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

const MAX_RETRIES = 4;
const MAX_BACKOFF_MS = 12_000;

/**
 * Stream investigation events until the returned stop function is invoked or the signal aborts.
 * Returns a stop function.
 */
export function streamInvestigationEvents(
  investigationId: string,
  handlers: SseStreamHandlers,
  externalSignal?: AbortSignal,
): () => void {
  const controller = new AbortController();
  const signal = controller.signal;
  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort();
    else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }

  const path = `/investigations/${encodeURIComponent(investigationId)}/events`;
  let lastEventId: string | null = null;
  const seenIds: string[] = [];
  const seenSet = new Set<string>();
  let finished = false;

  const rememberId = (id: string) => {
    lastEventId = id;
    if (seenSet.has(id)) return false;
    seenSet.add(id);
    seenIds.push(id);
    if (seenIds.length > 400) {
      const oldest = seenIds.shift();
      if (oldest) seenSet.delete(oldest);
    }
    return true;
  };

  const finishUnavailable = (error: ApiError) => {
    if (finished) return;
    finished = true;
    handlers.onUnavailable?.(error);
  };

  const run = async () => {
    let attempt = 0;
    let refreshedOnce = false;

    while (!signal.aborted && !finished) {
      if (attempt > 0) {
        const backoff = Math.min(MAX_BACKOFF_MS, 1_200 * 2 ** (attempt - 1));
        handlers.onState?.("reconnecting", { attempt, detail: "Connection lost. Reconnecting to the live event stream." });
        try {
          await abortableDelay(backoff, signal);
        } catch {
          break;
        }
      } else {
        handlers.onState?.("connecting", { attempt: 0 });
      }

      const headers: Record<string, string> = {
        Accept: "text/event-stream",
        "Cache-Control": "no-cache",
      };
      const token = getAccessToken();
      if (token) headers.Authorization = `Bearer ${token}`;
      const orgId = getActiveOrgId();
      if (orgId) headers["X-Organization-Id"] = orgId;
      if (lastEventId) headers["Last-Event-ID"] = lastEventId;

      let response: Response;
      try {
        response = await fetch(buildUrl(path), {
          method: "GET",
          headers,
          signal,
          cache: "no-store",
          credentials: "omit",
        });
      } catch (error) {
        if (signal.aborted) break;
        attempt += 1;
        if (attempt > MAX_RETRIES) {
          finishUnavailable(
            new ApiError({
              status: 0,
              code: "sse_unreachable",
              title: "Live updates unavailable",
              detail: "The live event stream could not be reached. Falling back to periodic refresh.",
            }),
          );
          break;
        }
        continue;
      }

      if (response.status === 401 && !refreshedOnce) {
        refreshedOnce = true;
        try {
          await refreshAccessToken();
          continue;
        } catch {
          finishUnavailable(
            new ApiError({ status: 401, code: "unauthenticated", title: "Session expired", detail: "Sign in again to resume live updates." }),
          );
          break;
        }
      }

      if (!response.ok) {
        let error: ApiError;
        try {
          const text = await response.text();
          let body: unknown = text;
          try {
            body = JSON.parse(text);
          } catch {
            /* keep text */
          }
          error = problemToApiError(body, response.status, response.headers.get("X-Request-Id"));
        } catch {
          error = new ApiError({ status: response.status, title: "Live updates unavailable" });
        }
        if (response.status >= 500 && attempt < MAX_RETRIES) {
          attempt += 1;
          continue;
        }
        finishUnavailable(error);
        break;
      }

      const contentType = response.headers.get("Content-Type") ?? "";
      if (!response.body || (contentType && !contentType.includes("text/event-stream"))) {
        finishUnavailable(
          new ApiError({
            status: 501,
            code: "sse_unsupported",
            title: "Live updates unavailable",
            detail: "This API deployment did not return an event stream. Using periodic refresh instead.",
          }),
        );
        break;
      }

      attempt = 0;
      refreshedOnce = false;
      handlers.onState?.("live", { attempt: 0 });

      const reader = response.body.getReader();
      const decoder = new TextDecoder();
      const feed = createSseParser((frame) => {
        if (frame.id && !rememberId(frame.id)) return;
        const event = frame.event || "message";
        if (event === "heartbeat") return;
        const data = parseData(frame.data);
        handlers.onEvent({ id: frame.id, event, data });
        if (event === "done") {
          finished = true;
        }
      });

      try {
        while (!signal.aborted && !finished) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) feed(decoder.decode(value, { stream: true }));
        }
      } catch {
        // Stream interrupted: fall through to reconnect unless aborted.
      } finally {
        try {
          await reader.cancel();
        } catch {
          /* already closed */
        }
      }

      if (finished || signal.aborted) break;
      // Server closed the stream (15-minute lifetime or restart): reconnect using Last-Event-ID.
      attempt = 1;
    }

    if (!finished) handlers.onState?.("closed");
  };

  void run();

  return () => {
    finished = true;
    externalSignal?.removeEventListener("abort", onExternalAbort);
    controller.abort();
  };
}
