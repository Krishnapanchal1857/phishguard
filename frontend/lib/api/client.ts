import { ApiError, problemToApiError, toApiError } from "./errors";
import { getAccessToken, getActiveOrgId, setAccessToken } from "./token";

/**
 * Typed fetch client for the PhishGuard API (docs/05-api-specification.md).
 *
 * - Base URL: NEXT_PUBLIC_API_BASE_URL (default http://localhost:8000/api/v1)
 * - Access token is held in memory only and sent as `Authorization: Bearer`.
 * - `X-Organization-Id` is attached to organization-scoped routes from the selected org.
 * - A 401 triggers a single-flight `POST /auth/refresh` (HttpOnly cookie + X-Requested-With)
 *   and one retry. Refresh never resets auth_time and never uses API keys.
 * - Failures are normalised to `ApiError` (RFC 9457 problem+json).
 */

export const API_BASE_URL = (process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000/api/v1").replace(/\/+$/, "");
export const UNAUTHORIZED_EVENT = "phishguard:unauthorized";
export const DEFAULT_TIMEOUT_MS = 30_000;

export type QueryValue = string | number | boolean | null | undefined;
export type QueryParams = Record<string, QueryValue>;

export function buildUrl(path: string, query?: QueryParams): string {
  const base = /^https?:\/\//i.test(path)
    ? path
    : `${API_BASE_URL}${path.startsWith("/") ? path : `/${path}`}`;
  if (!query) return base;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === null || value === "") continue;
    params.append(key, String(value));
  }
  const qs = params.toString();
  if (!qs) return base;
  return `${base}${base.includes("?") ? "&" : "?"}${qs}`;
}

/** Auth/user-only routes do not take an organization header. */
export function isOrgScopedPath(path: string): boolean {
  if (/^\/(auth|users|notifications)(\/|$)/.test(path)) return false;
  if (/^\/organizations\/?(\?.*)?$/.test(path)) return false;
  return true;
}

function authHeaders(path: string, opts: { auth?: boolean } = {}): Record<string, string> {
  const headers: Record<string, string> = {};
  if (opts.auth === false) return headers;
  const token = getAccessToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const orgId = getActiveOrgId();
  if (orgId && isOrgScopedPath(path)) headers["X-Organization-Id"] = orgId;
  return headers;
}

function dispatchUnauthorized(): void {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
  }
}

let refreshPromise: Promise<string> | null = null;

/**
 * Refresh the access token. Concurrent callers share one in-flight request so rotating refresh
 * tokens are never replayed concurrently (reuse would revoke the whole token family).
 */
export function refreshAccessToken(): Promise<string> {
  if (refreshPromise) return refreshPromise;

  refreshPromise = (async () => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 20_000);
    let response: Response;
    try {
      response = await fetch(buildUrl("/auth/refresh"), {
        method: "POST",
        credentials: "include",
        headers: {
          Accept: "application/json",
          "X-Requested-With": "XMLHttpRequest",
        },
        signal: controller.signal,
        cache: "no-store",
      });
    } catch (error) {
      if (controller.signal.aborted) {
        throw new ApiError({
          status: 0,
          code: "timeout",
          title: "Service unavailable",
          detail: "The session refresh timed out. Check your connection and try again.",
        });
      }
      throw new ApiError({
        status: 0,
        code: "network_unreachable",
        title: "Service unavailable",
        detail: "PhishGuard could not reach the API to refresh your session. Check your connection and try again.",
      });
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      const problem = await parseProblem(response);
      if (response.status === 401 || response.status === 403) {
        setAccessToken(null);
        dispatchUnauthorized();
      }
      throw problem;
    }

    let data: unknown;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    const token =
      typeof data === "object" && data !== null && typeof (data as { access_token?: unknown }).access_token === "string"
        ? (data as { access_token: string }).access_token
        : null;
    if (!token) {
      throw new ApiError({
        status: 502,
        code: "invalid_refresh_response",
        title: "Service unavailable",
        detail: "The API returned an unexpected session refresh response.",
      });
    }
    setAccessToken(token);
    return token;
  })().finally(() => {
    refreshPromise = null;
  });

  return refreshPromise;
}

async function readBody(response: Response): Promise<unknown> {
  if (response.status === 204 || response.status === 205) return undefined;
  const text = await response.text();
  if (!text) return undefined;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function parseProblem(response: Response): Promise<ApiError> {
  let body: unknown = undefined;
  try {
    const text = await response.text();
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = text;
      }
    }
  } catch {
    body = undefined;
  }
  const requestId = response.headers.get("X-Request-Id");
  const error = problemToApiError(body, response.status, requestId);
  const retryAfter = Number(response.headers.get("Retry-After"));
  if (Number.isFinite(retryAfter) && retryAfter > 0) {
    return new ApiError({
      status: error.status,
      code: error.code,
      title: error.title,
      detail: error.detail,
      requestId: error.requestId,
      errors: error.errors,
      instance: error.instance,
      type: error.type,
      retryAfter,
    });
  }
  if (typeof body === "string" && body.trim() && !error.detail && body.length < 300) {
    return new ApiError({
      status: error.status,
      code: error.code,
      title: error.title,
      detail: body.trim(),
      requestId: error.requestId,
      errors: error.errors,
    });
  }
  return error;
}

export interface ApiRequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** JSON-serialisable request body. Use `uploadWithProgress` for multipart uploads. */
  body?: unknown;
  query?: QueryParams;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  /** Set to false for public/auth endpoints (no bearer token, no refresh retry). */
  auth?: boolean;
  /** Internal: prevents infinite refresh loops. */
  _retried?: boolean;
  timeoutMs?: number;
  /** Adds an Idempotency-Key header (POST). */
  idempotencyKey?: string;
  accept?: string;
}

export async function apiRequest<T = unknown>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const {
    method = "GET",
    body,
    query,
    headers: extraHeaders,
    signal,
    auth = true,
    _retried = false,
    timeoutMs = DEFAULT_TIMEOUT_MS,
    idempotencyKey,
    accept = "application/json",
  } = options;

  const url = buildUrl(path, query);
  const headers: Record<string, string> = {
    Accept: accept,
    ...authHeaders(path, { auth }),
    ...extraHeaders,
  };

  let requestBody: BodyInit | undefined;
  if (body !== undefined) {
    if (typeof FormData !== "undefined" && body instanceof FormData) {
      requestBody = body;
    } else {
      headers["Content-Type"] = headers["Content-Type"] ?? "application/json";
      requestBody = JSON.stringify(body);
    }
  }
  if (idempotencyKey) headers["Idempotency-Key"] = idempotencyKey;

  const controller = new AbortController();
  let timedOut = false;
  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);
  const onExternalAbort = () => controller.abort();
  if (signal) {
    if (signal.aborted) controller.abort();
    else signal.addEventListener("abort", onExternalAbort, { once: true });
  }

  let response: Response;
  try {
    response = await fetch(url, {
      method,
      headers,
      body: requestBody,
      signal: controller.signal,
      cache: "no-store",
      credentials: "omit",
      redirect: "follow",
    });
  } catch (error) {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onExternalAbort);
    if (timedOut) {
      throw new ApiError({
        status: 0,
        code: "timeout",
        title: "Request timed out",
        detail: "The API took too long to respond. Try again in a moment.",
      });
    }
    if (signal?.aborted) {
      const abort = new DOMException("The request was cancelled.", "AbortError");
      throw abort;
    }
    throw toApiError(error);
  }
  clearTimeout(timer);
  signal?.removeEventListener("abort", onExternalAbort);

  // 401 → single-flight refresh + one retry (never for /auth/* endpoints).
  if (response.status === 401 && auth !== false && !_retried && !path.startsWith("/auth/")) {
    try {
      await refreshAccessToken();
    } catch (refreshError) {
      if (refreshError instanceof ApiError && refreshError.isUnavailable) throw refreshError;
      // Session is no longer valid; surface the original unauthenticated problem.
      throw await parseProblem(response);
    }
    return apiRequest<T>(path, { ...options, _retried: true });
  }

  if (!response.ok) {
    throw await parseProblem(response);
  }

  if (response.status === 204 || response.status === 205) return undefined as T;
  const payload = await readBody(response);
  return payload as T;
}

export function apiGet<T = unknown>(path: string, query?: QueryParams, options: Omit<ApiRequestOptions, "method" | "query"> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: "GET", query });
}

export function apiPost<T = unknown>(path: string, body?: unknown, options: Omit<ApiRequestOptions, "method" | "body"> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: "POST", body: body === undefined ? {} : body });
}

export function apiPatch<T = unknown>(path: string, body: unknown, options: Omit<ApiRequestOptions, "method" | "body"> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: "PATCH", body });
}

export function apiPut<T = unknown>(path: string, body: unknown, options: Omit<ApiRequestOptions, "method" | "body"> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: "PUT", body });
}

export function apiDelete<T = unknown>(path: string, options: Omit<ApiRequestOptions, "method"> = {}): Promise<T> {
  return apiRequest<T>(path, { ...options, method: "DELETE" });
}

export function newIdempotencyKey(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `idem-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/* -------------------------------------------------------------------------- */
/* Multipart upload with progress (XHR)                                        */
/* -------------------------------------------------------------------------- */

export interface UploadOptions {
  method?: "POST" | "PUT";
  formData: FormData;
  onProgress?: (percent: number) => void;
  signal?: AbortSignal;
  idempotencyKey?: string;
}

function xhrUploadOnce<T>(path: string, options: UploadOptions): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    if (typeof XMLHttpRequest === "undefined") {
      reject(new ApiError({ status: 0, code: "unsupported", title: "Upload unavailable", detail: "File uploads require a browser environment." }));
      return;
    }
    const xhr = new XMLHttpRequest();
    xhr.open(options.method ?? "POST", buildUrl(path), true);
    xhr.responseType = "text";
    const headers = authHeaders(path);
    xhr.setRequestHeader("Accept", "application/json");
    for (const [key, value] of Object.entries(headers)) xhr.setRequestHeader(key, value);
    if (options.idempotencyKey) xhr.setRequestHeader("Idempotency-Key", options.idempotencyKey);

    const onAbort = () => xhr.abort();
    if (options.signal) {
      if (options.signal.aborted) {
        reject(new DOMException("The upload was cancelled.", "AbortError"));
        return;
      }
      options.signal.addEventListener("abort", onAbort, { once: true });
    }
    const cleanup = () => options.signal?.removeEventListener("abort", onAbort);

    xhr.upload.onprogress = (event) => {
      if (event.lengthComputable && options.onProgress) {
        options.onProgress(Math.min(100, Math.round((event.loaded / event.total) * 100)));
      }
    };
    xhr.onerror = () => {
      cleanup();
      reject(
        new ApiError({
          status: 0,
          code: "network_unreachable",
          title: "Upload failed",
          detail: "PhishGuard could not reach the API. Check your connection and try again.",
        }),
      );
    };
    xhr.onabort = () => {
      cleanup();
      reject(new DOMException("The upload was cancelled.", "AbortError"));
    };
    xhr.onload = () => {
      cleanup();
      const status = xhr.status;
      let parsed: unknown = undefined;
      const text = xhr.responseText;
      if (text) {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = text;
        }
      }
      if (status >= 200 && status < 300) {
        options.onProgress?.(100);
        resolve(parsed as T);
      } else {
        const error = problemToApiError(parsed, status, xhr.getResponseHeader("X-Request-Id"));
        if (typeof parsed === "string" && parsed.trim() && !error.detail && parsed.length < 300) {
          reject(new ApiError({ status, code: error.code, title: error.title, detail: parsed.trim(), requestId: error.requestId }));
        } else {
          reject(error);
        }
      }
    };
    xhr.send(options.formData);
  });
}

/** Upload multipart form data with progress reporting, auth refresh retry and cancellation. */
export async function uploadWithProgress<T = unknown>(path: string, options: UploadOptions): Promise<T> {
  try {
    return await xhrUploadOnce<T>(path, options);
  } catch (error) {
    const apiError = toApiError(error);
    if (apiError.status === 401 && !path.startsWith("/auth/")) {
      await refreshAccessToken();
      return xhrUploadOnce<T>(path, options);
    }
    throw error;
  }
}

/* -------------------------------------------------------------------------- */
/* Authenticated downloads / exports                                           */
/* -------------------------------------------------------------------------- */

export type DownloadResult =
  | { kind: "file"; blob: Blob; filename: string }
  | { kind: "pending"; message: string };

function filenameFromDisposition(header: string | null, fallback: string): string {
  if (!header) return fallback;
  const utf8 = /filename\*=UTF-8''([^;]+)/i.exec(header);
  if (utf8?.[1]) {
    try {
      return decodeURIComponent(utf8[1]);
    } catch {
      return utf8[1];
    }
  }
  const plain = /filename="?([^";]+)"?/i.exec(header);
  return plain?.[1] ?? fallback;
}

/**
 * Download a report/export/raw evidence file. Handles synchronous file responses, 302 signed
 * URLs (followed by fetch) and 202 "still preparing" responses.
 */
export async function downloadWithAuth(path: string, query?: QueryParams, fallbackName = "download"): Promise<DownloadResult> {
  const response = await fetch(buildUrl(path, query), {
    method: "GET",
    headers: { ...authHeaders(path), Accept: "*/*" },
    cache: "no-store",
    credentials: "omit",
    redirect: "follow",
  });
  if (response.status === 202) {
    let message = "The export is being prepared. Try again in a few moments.";
    try {
      const data = (await response.json()) as Record<string, unknown>;
      if (typeof data.message === "string" && data.message) message = data.message;
      else if (typeof data.detail === "string" && data.detail) message = data.detail;
    } catch {
      // keep default message
    }
    return { kind: "pending", message };
  }
  if (!response.ok) {
    const problem = await parseProblem(response);
    throw problem;
  }
  const blob = await response.blob();
  const filename = filenameFromDisposition(response.headers.get("Content-Disposition"), fallbackName);
  return { kind: "file", blob, filename };
}

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5_000);
}
