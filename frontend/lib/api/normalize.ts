/**
 * Defensive payload adapters. The API shapes are defined by docs/05; these helpers tolerate
 * additive v1 changes (camelCase/snake_case aliases, wrapped lists) without inventing data.
 */

export type Dict = Record<string, unknown>;

export function isRecord(value: unknown): value is Dict {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function asRecord(value: unknown): Dict {
  return isRecord(value) ? value : {};
}

export function asArray<T = unknown>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

export function asString(value: unknown): string | undefined {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? value : undefined;
  }
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return undefined;
}

export function asNumber(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string" && value.trim() !== "") {
    const parsed = Number(value);
    if (Number.isFinite(parsed)) return parsed;
  }
  return undefined;
}

export function asBoolean(value: unknown): boolean | undefined {
  if (typeof value === "boolean") return value;
  if (value === "true") return true;
  if (value === "false") return false;
  return undefined;
}

/** First defined (non-undefined) value among candidate keys. */
export function pick(obj: unknown, ...keys: string[]): unknown {
  if (!isRecord(obj)) return undefined;
  for (const key of keys) {
    const value = obj[key];
    if (value !== undefined && value !== null) return value;
  }
  return undefined;
}

export function pickString(obj: unknown, ...keys: string[]): string | undefined {
  const value = pick(obj, ...keys);
  return asString(value);
}

export function pickNumber(obj: unknown, ...keys: string[]): number | undefined {
  const value = pick(obj, ...keys);
  return asNumber(value);
}

export function pickBool(obj: unknown, ...keys: string[]): boolean | undefined {
  const value = pick(obj, ...keys);
  return asBoolean(value);
}

export function pickArray<T = unknown>(obj: unknown, ...keys: string[]): T[] {
  const value = pick(obj, ...keys);
  return Array.isArray(value) ? (value as T[]) : [];
}

export function pickRecord(obj: unknown, ...keys: string[]): Dict {
  const value = pick(obj, ...keys);
  return isRecord(value) ? value : {};
}

/**
 * Normalise any list-like payload to the cursor-paginated envelope described in docs/05:
 * `{items, next_cursor, has_more}`. Plain arrays (some collection endpoints) are supported.
 */
export function normalizePage<T = unknown>(
  payload: unknown,
  mapItem?: (raw: unknown, index: number) => T,
): { items: T[]; next_cursor: string | null; has_more: boolean } {
  let rawItems: unknown[] = [];
  let nextCursor: string | null = null;
  let hasMore: boolean | undefined;
  let total: number | undefined;

  if (Array.isArray(payload)) {
    rawItems = payload;
  } else if (isRecord(payload)) {
    const candidate =
      pick(payload, "items", "data", "results", "records", "members", "providers", "nodes");
    if (Array.isArray(candidate)) {
      rawItems = candidate;
    } else if (isRecord(payload.items)) {
      // double-wrapped {items: {items: [...]}} — tolerate.
      rawItems = asArray(pick(payload.items, "items", "data", "results"));
      nextCursor =
        pickString(payload.items, "next_cursor", "nextCursor") ??
        pickString(payload, "next_cursor", "nextCursor") ??
        null;
      hasMore = pickBool(payload.items, "has_more", "hasMore") ?? pickBool(payload, "has_more", "hasMore");
    }
    nextCursor =
      nextCursor ??
      pickString(payload, "next_cursor", "nextCursor", "cursor_next", "next") ??
      null;
    hasMore = hasMore ?? pickBool(payload, "has_more", "hasMore", "more");
    total = pickNumber(payload, "total", "total_count", "count");
  }

  const items = mapItem ? rawItems.map((item, index) => mapItem(item, index)) : (rawItems as T[]);
  const resolvedHasMore = hasMore ?? nextCursor != null;
  void total;
  return { items, next_cursor: nextCursor, has_more: resolvedHasMore };
}

/** Humanise a snake_case / camelCase enum value for display. */
export function humanizeKey(key: string | undefined | null): string {
  if (!key) return "Unknown";
  const spaced = key
    .replace(/[_-]+/g, " ")
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/\s+/g, " ")
    .trim();
  if (!spaced) return "Unknown";
  return spaced
    .split(" ")
    .map((word) => (word.length <= 3 && word === word.toUpperCase() ? word : word.charAt(0).toUpperCase() + word.slice(1)))
    .join(" ");
}

/** Convert an arbitrary unknown value into pretty, safely rendered JSON text. */
export function prettyJson(value: unknown): string {
  if (value === undefined) return "";
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function truncate(value: string, max = 120): string {
  if (value.length <= max) return value;
  return `${value.slice(0, max - 1)}…`;
}
