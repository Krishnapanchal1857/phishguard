/**
 * In-memory session material. The access token is NEVER written to localStorage or cookies;
 * the refresh token lives in an HttpOnly cookie managed by the API and is only used by the
 * single-flight refresh call in `client.ts`.
 */

let accessToken: string | null = null;
let activeOrgId: string | null = null;

export const ORG_STORAGE_KEY = "phishguard.selectedOrgId";

export function getAccessToken(): string | null {
  return accessToken;
}

export function setAccessToken(token: string | null): void {
  accessToken = token;
}

export function getActiveOrgId(): string | null {
  return activeOrgId;
}

export function setActiveOrgId(orgId: string | null): void {
  activeOrgId = orgId;
  if (typeof window === "undefined") return;
  try {
    if (orgId) window.localStorage.setItem(ORG_STORAGE_KEY, orgId);
    else window.localStorage.removeItem(ORG_STORAGE_KEY);
  } catch {
    // Storage can be unavailable (private mode / disabled). Org selection still works in-memory.
  }
}

export function readStoredOrgId(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(ORG_STORAGE_KEY);
  } catch {
    return null;
  }
}
