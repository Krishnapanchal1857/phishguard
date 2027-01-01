import { asRecord, asString } from "./normalize";

export interface ProblemIssue {
  field?: string;
  code?: string;
  message?: string;
}

export interface ApiErrorInit {
  status: number;
  code?: string;
  title?: string;
  detail?: string;
  requestId?: string;
  errors?: ProblemIssue[];
  retryAfter?: number;
  instance?: string;
  type?: string;
}

/**
 * Error raised by the API client. Mirrors RFC 9457 problem+json plus transport failures.
 * `status === 0` means the API could not be reached at all.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly title: string;
  readonly detail?: string;
  readonly requestId?: string;
  readonly errors: ProblemIssue[];
  readonly retryAfter?: number;
  readonly instance?: string;
  readonly type?: string;

  constructor(init: ApiErrorInit) {
    const message = init.detail || init.title || "The request could not be completed.";
    super(message);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code || (init.status === 0 ? "service_unavailable" : "request_failed");
    this.title = init.title || (init.status === 0 ? "Service unavailable" : "Request failed");
    this.detail = init.detail;
    this.requestId = init.requestId;
    this.errors = init.errors ?? [];
    this.retryAfter = init.retryAfter;
    this.instance = init.instance;
    this.type = init.type;
  }

  /** Network failure, timeout, or 5xx response. */
  get isUnavailable(): boolean {
    return this.status === 0 || this.status >= 500;
  }

  get isUnauthenticated(): boolean {
    return this.status === 401;
  }

  get isForbidden(): boolean {
    return this.status === 403;
  }

  get isNotFound(): boolean {
    return this.status === 404;
  }

  get isValidation(): boolean {
    return this.status === 422 || this.status === 400;
  }

  get isConflict(): boolean {
    return this.status === 409;
  }

  get isRateLimited(): boolean {
    return this.status === 429;
  }

  /** Field-level validation issues keyed by field name (first issue wins). */
  fieldErrors(): Record<string, string> {
    const result: Record<string, string> = {};
    for (const issue of this.errors) {
      if (issue.field && issue.message && !(issue.field in result)) {
        result[issue.field] = issue.message;
      }
    }
    return result;
  }
}

export function isApiError(error: unknown): error is ApiError {
  return error instanceof ApiError;
}

export function toApiError(error: unknown): ApiError {
  if (error instanceof ApiError) return error;
  if (error instanceof DOMException && error.name === "AbortError") {
    return new ApiError({ status: 0, code: "request_aborted", title: "Request cancelled", detail: "The request was cancelled before it completed." });
  }
  if (error instanceof TypeError) {
    return new ApiError({
      status: 0,
      code: "network_unreachable",
      title: "Service unavailable",
      detail: "PhishGuard could not reach the API. Check your connection or try again shortly.",
    });
  }
  return new ApiError({
    status: 0,
    code: "unexpected_client_error",
    title: "Something went wrong",
    detail: error instanceof Error ? error.message : "An unexpected error occurred.",
  });
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.detail || error.title || "The request could not be completed.";
  }
  if (error instanceof Error) return error.message;
  return "Something went wrong. Please try again.";
}

export function errorTitle(error: unknown): string {
  if (error instanceof ApiError) return error.title;
  return "Something went wrong";
}

/** Build an ApiError from a parsed problem+json (or best-effort) response body. */
export function problemToApiError(body: unknown, status: number, fallbackRequestId?: string | null): ApiError {
  const record = asRecord(body);
  const nested = asRecord(record.error);
  const source = Object.keys(record).length > 0 ? record : nested;
  const errorsRaw = Array.isArray(source.errors) ? source.errors : [];
  const errors: ProblemIssue[] = errorsRaw.map((raw) => {
    const item = asRecord(raw);
    return {
      field: asString(item.field),
      code: asString(item.code),
      message: asString(item.message) ?? asString(item.detail),
    };
  });
  return new ApiError({
    status,
    code: asString(source.code) ?? asString(record.code),
    title: asString(source.title) ?? asString(record.message) ?? undefined,
    detail: asString(source.detail) ?? asString(source.message) ?? undefined,
    requestId: asString(source.request_id) ?? asString(source.requestId) ?? fallbackRequestId ?? undefined,
    errors,
    instance: asString(source.instance),
    type: asString(source.type),
  });
}

/** True when a 403 problem indicates a step-up (fresh MFA) is required. */
export function isStepUpRequired(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false;
  if (error.status !== 403) return false;
  const haystack = `${error.code} ${error.detail ?? ""} ${error.title}`.toLowerCase();
  return /step.?up|auth_time|mfa|re-?authenticate|fresh.*(auth|session)|insufficient_step/.test(haystack);
}

/** True when a 403 problem indicates the caller's API key/session type is not allowed. */
export function isApprovalForbidden(error: unknown): boolean {
  if (!(error instanceof ApiError)) return false;
  return error.status === 403 && (error.code === "approval_forbidden" || /approval_forbidden/.test(error.code));
}
