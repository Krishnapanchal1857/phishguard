"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { apiGet, apiPost, refreshAccessToken, UNAUTHORIZED_EVENT } from "@/lib/api/client";
import { ApiError, toApiError } from "@/lib/api/errors";
import { isRecord, pickBool, pickString } from "@/lib/api/normalize";
import { readStoredOrgId, setAccessToken, setActiveOrgId } from "@/lib/api/token";
import type { AuthTokenResponse, OrganizationMembership, User } from "@/lib/api/types";

export type AuthStatus = "loading" | "authenticated" | "unauthenticated" | "unavailable";

export function normalizeUser(raw: unknown): User | null {
  if (!isRecord(raw)) return null;
  const nested = isRecord(raw.user) ? raw.user : raw;
  const id = pickString(nested, "id", "user_id");
  const email = pickString(nested, "email");
  if (!id || !email) return null;
  const user: User = { ...nested, id, email };
  if (user.full_name === undefined) {
    user.full_name = pickString(nested, "fullName", "name", "display_name");
  }
  user.mfa_enabled = pickBool(nested, "mfa_enabled", "mfaEnabled");
  if (user.status === undefined) user.status = pickString(nested, "status", "state");
  return user;
}

export function normalizeOrganizations(raw: unknown): OrganizationMembership[] {
  let list: unknown[] = [];
  if (Array.isArray(raw)) list = raw;
  else if (isRecord(raw) && Array.isArray(raw.items)) list = raw.items;
  else if (isRecord(raw) && Array.isArray(raw.organizations)) list = raw.organizations;
  const result: OrganizationMembership[] = [];
  const seen = new Set<string>();
  for (const item of list) {
    if (!isRecord(item)) continue;
    const id = pickString(item, "id", "organization_id", "org_id");
    if (!id || seen.has(id)) continue;
    seen.add(id);
    result.push({
      ...item,
      id,
      name: pickString(item, "name", "organization_name") ?? "Organization",
      slug: pickString(item, "slug"),
      role: pickString(item, "role", "membership_role", "user_role") ?? "",
    });
  }
  return result;
}

function orgsFromAuthPayload(payload: AuthTokenResponse | null | undefined): OrganizationMembership[] {
  if (!payload) return [];
  const list = normalizeOrganizations(payload.organizations);
  if (list.length > 0) return list;
  if (payload.organization) {
    const single = normalizeOrganizations([payload.organization]);
    if (single.length > 0) return single;
  }
  if (payload.user) return normalizeOrganizations(payload.user.organizations);
  return [];
}

interface AuthState {
  status: AuthStatus;
  user: User | null;
  organizations: OrganizationMembership[];
  selectedOrgId: string | null;
  sessionError: ApiError | null;
}

export interface AuthContextValue extends Omit<AuthState, "sessionError"> {
  sessionError: ApiError | null;
  selectedOrg: OrganizationMembership | null;
  login: (email: string, password: string) => Promise<void>;
  completeAuth: (payload: AuthTokenResponse) => Promise<void>;
  logout: () => Promise<void>;
  selectOrg: (orgId: string) => void;
  refreshUser: () => Promise<void>;
  retryBootstrap: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const INITIAL_STATE: AuthState = {
  status: "loading",
  user: null,
  organizations: [],
  selectedOrgId: null,
  sessionError: null,
};

const UNAUTHENTICATED: AuthState = {
  status: "unauthenticated",
  user: null,
  organizations: [],
  selectedOrgId: null,
  sessionError: null,
};

async function fetchMe(): Promise<User> {
  const raw = await apiGet<unknown>("/users/me");
  const user = normalizeUser(raw);
  if (!user) {
    throw new ApiError({
      status: 502,
      code: "invalid_user_response",
      title: "Unexpected response",
      detail: "The API returned a user profile in an unexpected format.",
    });
  }
  return user;
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const [state, setState] = useState<AuthState>(INITIAL_STATE);
  const bootstrapped = useRef(false);

  const applySession = useCallback(
    (user: User, organizations: OrganizationMembership[]) => {
      const stored = readStoredOrgId();
      const selected = organizations.find((org) => org.id === stored)?.id ?? organizations[0]?.id ?? null;
      setActiveOrgId(selected);
      setState({
        status: "authenticated",
        user,
        organizations,
        selectedOrgId: selected,
        sessionError: null,
      });
    },
    [],
  );

  const bootstrap = useCallback(async () => {
    setState((previous) => ({ ...previous, status: "loading", sessionError: null }));
    try {
      await refreshAccessToken();
    } catch (error) {
      const apiError = toApiError(error);
      if (apiError.status === 401 || apiError.status === 403) {
        setAccessToken(null);
        setState(UNAUTHENTICATED);
        return;
      }
      setState({ ...UNAUTHENTICATED, status: "unavailable", sessionError: apiError });
      return;
    }
    try {
      const user = await fetchMe();
      applySession(user, normalizeOrganizations(user.organizations));
    } catch (error) {
      const apiError = toApiError(error);
      if (apiError.status === 401 || apiError.status === 403) {
        setAccessToken(null);
        setState(UNAUTHENTICATED);
      } else {
        setState({ ...UNAUTHENTICATED, status: "unavailable", sessionError: apiError });
      }
    }
  }, [applySession]);

  useEffect(() => {
    if (bootstrapped.current) return;
    bootstrapped.current = true;
    void bootstrap();
  }, [bootstrap]);

  useEffect(() => {
    const onUnauthorized = () => {
      setAccessToken(null);
      setActiveOrgId(null);
      setState(UNAUTHENTICATED);
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  const login = useCallback(
    async (email: string, password: string) => {
      const payload = await apiPost<AuthTokenResponse>("/auth/login", { email, password }, { auth: false });
      if (!payload || typeof payload.access_token !== "string") {
        throw new ApiError({
          status: 401,
          code: "invalid_credentials",
          title: "Sign-in failed",
          detail: "The API did not return a session. Check your email and password and try again.",
        });
      }
      setAccessToken(payload.access_token);
      let user = normalizeUser(payload.user);
      let organizations = orgsFromAuthPayload(payload);
      if (!user || organizations.length === 0) {
        try {
          const me = await fetchMe();
          user = user ?? me;
          if (organizations.length === 0) organizations = normalizeOrganizations(me.organizations);
        } catch (error) {
          if (!user) {
            setAccessToken(null);
            throw toApiError(error);
          }
        }
      }
      applySession(user, organizations);
    },
    [applySession],
  );

  const completeAuth = useCallback(
    async (payload: AuthTokenResponse) => {
      if (!payload || typeof payload.access_token !== "string") {
        throw new ApiError({
          status: 502,
          code: "invalid_auth_response",
          title: "Unexpected response",
          detail: "The API did not return a session for this sign-in step.",
        });
      }
      setAccessToken(payload.access_token);
      let user = normalizeUser(payload.user);
      let organizations = orgsFromAuthPayload(payload);
      if (!user || organizations.length === 0) {
        try {
          const me = await fetchMe();
          user = user ?? me;
          if (organizations.length === 0) organizations = normalizeOrganizations(me.organizations);
        } catch (error) {
          if (!user) {
            setAccessToken(null);
            throw toApiError(error);
          }
        }
      }
      applySession(user, organizations);
    },
    [applySession],
  );

  const logout = useCallback(async () => {
    try {
      await apiPost("/auth/logout", {}, { timeoutMs: 8_000 });
    } catch {
      // Best-effort: local session is cleared even if the API is unreachable.
    }
    setAccessToken(null);
    setActiveOrgId(null);
    setState(UNAUTHENTICATED);
  }, []);

  const selectOrg = useCallback((orgId: string) => {
    setState((previous) => {
      if (!previous.organizations.some((org) => org.id === orgId)) return previous;
      setActiveOrgId(orgId);
      return { ...previous, selectedOrgId: orgId };
    });
  }, []);

  const refreshUser = useCallback(async () => {
    const user = await fetchMe();
    setState((previous) => {
      if (previous.status !== "authenticated") return previous;
      const organizations = normalizeOrganizations(user.organizations);
      const nextOrgs = organizations.length > 0 ? organizations : previous.organizations;
      const selected = nextOrgs.some((org) => org.id === previous.selectedOrgId)
        ? previous.selectedOrgId
        : nextOrgs[0]?.id ?? null;
      setActiveOrgId(selected);
      return { ...previous, user, organizations: nextOrgs, selectedOrgId: selected };
    });
  }, []);

  const retryBootstrap = useCallback(() => {
    void bootstrap();
  }, [bootstrap]);

  const value = useMemo<AuthContextValue>(() => {
    const selectedOrg = state.organizations.find((org) => org.id === state.selectedOrgId) ?? null;
    return {
      ...state,
      selectedOrg,
      login,
      completeAuth,
      logout,
      selectOrg,
      refreshUser,
      retryBootstrap,
    };
  }, [state, login, completeAuth, logout, selectOrg, refreshUser, retryBootstrap]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
