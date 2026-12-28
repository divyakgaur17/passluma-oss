import type { SearchableVaultRecord } from "./credential-search.js";

export const HIBP_RANGE_ENDPOINT = "https://api.pwnedpasswords.com/range/";
const DEFAULT_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_CACHE_ENTRIES = 1024;

export type BreachFetchLike = (
  input: string,
  init?: RequestInit,
) => Promise<{ ok: boolean; status: number; text(): Promise<string> }>;

export type PasswordBreachResult = {
  compromised: boolean;
  breachCount: number;
  checked: boolean;
};

export type VaultPasswordBreachReport = {
  compromisedByItemId: Record<string, number>;
  checkedCount: number;
  failedPrefixes: number;
  checkedAt: string;
};

export type BreachCheckOptions = {
  endpoint?: string;
  fetchImpl?: BreachFetchLike;
  timeoutMs?: number;
  signal?: AbortSignal;
  cacheTtlMs?: number;
  useDefaultCache?: boolean;
};

export type VaultBreachCheckOptions = BreachCheckOptions & {
  concurrency?: number;
};

type PrefixCacheEntry = {
  expiresAt: number;
  suffixes: Map<string, number>;
};

const sharedPrefixCache = new Map<string, PrefixCacheEntry>();

function toHexUpper(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out.toUpperCase();
}

const UTF8_ENCODER = new TextEncoder();

/**
 * Computes the uppercase 40-character SHA-1 hex digest strictly in client memory.
 * Only the first 5 characters (k-anonymity prefix) are ever transmitted to HIBP.
 */
export async function sha1HexUpper(value: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto subtle.digest is unavailable.");
  }
  const encoded = UTF8_ENCODER.encode(value);
  const digest = await subtle.digest("SHA-1", encoded);
  return toHexUpper(new Uint8Array(digest));
}

/**
 * Parses a HIBP Pwned Passwords range response (`SUFFIX:COUNT` per line).
 * Lines with count 0 (inserted by `Add-Padding: true`) are ignored.
 */
export function parsePwnedRangeResponse(body: string): Map<string, number> {
  const map = new Map<string, number>();
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    const colon = line.indexOf(":");
    if (colon !== 35) continue;
    const suffix = line.slice(0, 35).toUpperCase();
    if (!/^[0-9A-F]{35}$/.test(suffix)) continue;
    const count = Number.parseInt(line.slice(colon + 1).trim(), 10);
    if (Number.isFinite(count) && count > 0) {
      map.set(suffix, count);
    }
  }
  return map;
}

export function clearPwnedPrefixCache(): void {
  sharedPrefixCache.clear();
}

function setCachedPrefix(
  cache: Map<string, PrefixCacheEntry>,
  prefix: string,
  suffixes: Map<string, number>,
  ttlMs: number,
) {
  if (ttlMs <= 0) return;
  if (cache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey !== undefined) cache.delete(oldestKey);
  }
  cache.set(prefix, {
    expiresAt: Date.now() + ttlMs,
    suffixes,
  });
}

async function fetchPrefixRange(
  prefix: string,
  options: BreachCheckOptions,
  cache: Map<string, PrefixCacheEntry> | null,
): Promise<Map<string, number> | null> {
  if (!/^[0-9A-F]{5}$/.test(prefix)) return null;
  const base = options.endpoint ?? HIBP_RANGE_ENDPOINT;
  // SEC-40: Scope prefix cache key to the endpoint so endpoint switches never reuse stale entries.
  const cacheKey = `${base}|${prefix}`;
  const ttlMs = options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  if (cache) {
    const hit = cache.get(cacheKey);
    if (hit && hit.expiresAt > Date.now()) {
      return hit.suffixes;
    }
    if (hit) cache.delete(cacheKey);
  }

  const fetchFn: BreachFetchLike | undefined =
    options.fetchImpl ??
    (typeof globalThis.fetch === "function"
      ? (input, init) => globalThis.fetch(input, init)
      : undefined);
  if (!fetchFn) return null;

  const url = base.endsWith("/") ? `${base}${prefix}` : `${base}/${prefix}`;

  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? 4000;
  let timedOut = false;
  const onExternalAbort = () => controller.abort();
  if (options.signal) {
    if (options.signal.aborted) return null;
    options.signal.addEventListener("abort", onExternalAbort, { once: true });
  }
  const timer =
    timeoutMs > 0
      ? setTimeout(() => {
          timedOut = true;
          controller.abort();
        }, timeoutMs)
      : undefined;

  try {
    const response = await fetchFn(url, {
      method: "GET",
      headers: {
        "Add-Padding": "true",
      },
      cache: "no-store",
      credentials: "omit",
      referrerPolicy: "no-referrer",
      signal: controller.signal,
    });
    if (!response.ok) return null;
    const text = await response.text();
    const parsed = parsePwnedRangeResponse(text);
    if (cache) setCachedPrefix(cache, cacheKey, parsed, ttlMs);
    return parsed;
  } catch {
    if (timedOut) return null;
    return null;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (options.signal) {
      options.signal.removeEventListener("abort", onExternalAbort);
    }
  }
}

/**
 * Checks a single password against Have I Been Pwned Pwned Passwords using
 * k-anonymity (5-char SHA-1 prefix + `Add-Padding: true`). Never throws on
 * network/offline errors; returns `{ checked: false }` so callers fail open.
 */
export async function checkPasswordBreach(
  password: string,
  options: BreachCheckOptions = {},
): Promise<PasswordBreachResult> {
  if (!password) {
    return { compromised: false, breachCount: 0, checked: true };
  }
  const hash = await sha1HexUpper(password);
  const prefix = hash.slice(0, 5);
  const suffix = hash.slice(5);
  const cache = options.useDefaultCache === false ? null : sharedPrefixCache;
  const range = await fetchPrefixRange(prefix, options, cache);
  if (!range) {
    return { compromised: false, breachCount: 0, checked: false };
  }
  const breachCount = range.get(suffix) ?? 0;
  return {
    compromised: breachCount > 0,
    breachCount,
    checked: true,
  };
}

/**
 * Checks all non-empty login passwords in a vault against Have I Been Pwned
 * using k-anonymity, deduplicating both identical passwords and shared 5-char
 * SHA-1 prefixes with bounded concurrency.
 */
export async function checkVaultPasswordBreaches(
  items: readonly SearchableVaultRecord[],
  options: VaultBreachCheckOptions = {},
): Promise<VaultPasswordBreachReport> {
  const checkedAt = new Date().toISOString();
  const suffixByItemId = new Map<string, { prefix: string; suffix: string }>();
  const hashByPassword = new Map<string, { prefix: string; suffix: string }>();
  const uniquePrefixes: string[] = [];
  const seenPrefixes = new Set<string>();

  for (const item of items) {
    const pw = item.plaintext.password;
    if (!pw) continue;
    let parts = hashByPassword.get(pw);
    if (!parts) {
      const hash = await sha1HexUpper(pw);
      parts = { prefix: hash.slice(0, 5), suffix: hash.slice(5) };
      hashByPassword.set(pw, parts);
      if (!seenPrefixes.has(parts.prefix)) {
        seenPrefixes.add(parts.prefix);
        uniquePrefixes.push(parts.prefix);
      }
    }
    suffixByItemId.set(item.itemId, parts);
  }

  if (uniquePrefixes.length === 0) {
    return {
      compromisedByItemId: {},
      checkedCount: 0,
      failedPrefixes: 0,
      checkedAt,
    };
  }

  const cache = options.useDefaultCache === false ? null : sharedPrefixCache;
  const rangeByPrefix = new Map<string, Map<string, number>>();
  let failedPrefixes = 0;
  let nextIndex = 0;
  const workerCount = Math.max(
    1,
    Math.min(options.concurrency ?? 6, uniquePrefixes.length),
  );

  await Promise.all(
    Array.from({ length: workerCount }, async () => {
      while (nextIndex < uniquePrefixes.length) {
        if (options.signal?.aborted) break;
        const prefix = uniquePrefixes[nextIndex]!;
        nextIndex += 1;
        const range = await fetchPrefixRange(prefix, options, cache);
        if (range) {
          rangeByPrefix.set(prefix, range);
        } else {
          failedPrefixes += 1;
        }
      }
    }),
  );

  const compromisedByItemId: Record<string, number> = {};
  let checkedCount = 0;
  for (const [itemId, { prefix, suffix }] of suffixByItemId) {
    const range = rangeByPrefix.get(prefix);
    if (!range) continue;
    checkedCount += 1;
    const count = range.get(suffix) ?? 0;
    if (count > 0) {
      compromisedByItemId[itemId] = count;
    }
  }

  return {
    compromisedByItemId,
    checkedCount,
    failedPrefixes,
    checkedAt,
  };
}
