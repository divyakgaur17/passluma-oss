import type { CredentialRecordPlaintext } from "@passluma/crypto";
import { parseUrlInfo } from "./origin-match.js";

// PERF-16: Reuse a single Intl.Collator instead of re-parsing localeCompare options per comparison.
const TITLE_COLLATOR = new Intl.Collator(undefined, { sensitivity: "base" });

export type SearchableVaultRecord = {
  itemId: string;
  revision: number;
  plaintext: CredentialRecordPlaintext;
  lastUsedAt?: string | undefined;
};

export type IndexedVaultItem<
  T extends SearchableVaultRecord = SearchableVaultRecord,
> = {
  item: T;
  hostname: string;
  origin: string | null;
  titleLower: string;
  usernameLower: string;
  hostnameLower: string;
  urlLower: string;
  customLower: string;
  updatedAtMs: number;
  lastUsedAtMs: number;
};

export type VaultSortOption = "updated" | "lastUsed" | "title" | "favorites";
export type VaultSortDirection = "asc" | "desc";
export type VaultFilterOption = "all" | "favorites";

export function buildVaultSearchIndex<T extends SearchableVaultRecord>(
  items: readonly T[],
): IndexedVaultItem<T>[] {
  const indexed: IndexedVaultItem<T>[] = [];
  for (const item of items) {
    if (item.plaintext.trashedAt) continue;
    const {
      title,
      url,
      username,
      email,
      alternateUsername,
      additionalUrls,
      collections,
      custom,
      updatedAt,
    } = item.plaintext;
    const urlInfo = parseUrlInfo(url);
    // Match universal-search allowlist: exclude plaintext notes and any custom field not explicitly non-hidden.
    const customText =
      custom.length > 0
        ? custom
            .filter(
              (field) =>
                field.hidden === false && !field.label.startsWith("_"),
            )
            .map((field) => `${field.label} ${field.value}`)
            .join(" ")
        : "";
    const parsedTime = Date.parse(updatedAt);
    const rawLastUsed = item.lastUsedAt ?? item.plaintext.lastUsedAt;
    const parsedLastUsed = rawLastUsed ? Date.parse(rawLastUsed) : Number.NaN;
    indexed.push({
      item,
      hostname: urlInfo.hostname,
      origin: urlInfo.origin,
      titleLower: title.toLowerCase(),
      usernameLower: [username, email, alternateUsername]
        .join(" ")
        .toLowerCase(),
      hostnameLower: urlInfo.hostname.toLowerCase(),
      urlLower: [url, ...(additionalUrls ?? [])].join(" ").toLowerCase(),
      customLower: [customText, ...(collections ?? [])].join(" ").toLowerCase(),
      updatedAtMs: Number.isNaN(parsedTime) ? 0 : parsedTime,
      lastUsedAtMs: Number.isNaN(parsedLastUsed) ? 0 : parsedLastUsed,
    });
  }
  return indexed;
}

function scoreMatch(
  entry: IndexedVaultItem,
  tokens: readonly string[],
): number {
  let score = 0;
  for (const token of tokens) {
    let tokenScore: number;
    if (
      entry.titleLower.startsWith(token) ||
      entry.hostnameLower.startsWith(token)
    ) {
      tokenScore = 100;
    } else if (entry.titleLower.includes(token)) {
      tokenScore = 60;
    } else if (entry.hostnameLower.includes(token)) {
      tokenScore = 50;
    } else if (entry.usernameLower.includes(token)) {
      tokenScore = 35;
    } else if (entry.urlLower.includes(token)) {
      tokenScore = 20;
    } else if (entry.customLower.includes(token)) {
      tokenScore = 10;
    } else {
      return -1;
    }
    score += tokenScore;
  }
  if (entry.item.plaintext.favorite) {
    score += 5;
  }
  return score;
}

export function filterAndSortVaultItems<T extends SearchableVaultRecord>(
  indexed: readonly IndexedVaultItem<T>[],
  options: {
    query: string;
    filter: VaultFilterOption;
    sort: VaultSortOption;
    sortDirection?: VaultSortDirection;
    hostnameFilter?: string;
    collectionFilter?: string;
  },
): T[] {
  const trimmedQuery = options.query.trim().toLowerCase();
  const tokens = trimmedQuery ? trimmedQuery.split(/\s+/).filter(Boolean) : [];
  const hostnameFilter = options.hostnameFilter?.trim().toLowerCase() ?? "";

  const matches: Array<{ entry: IndexedVaultItem<T>; score: number }> = [];

  for (const entry of indexed) {
    if (options.filter === "favorites" && !entry.item.plaintext.favorite) {
      continue;
    }
    if (hostnameFilter && entry.hostnameLower !== hostnameFilter) {
      continue;
    }
    if (
      options.collectionFilter &&
      !entry.item.plaintext.collections?.includes(options.collectionFilter)
    ) {
      continue;
    }
    if (tokens.length === 0) {
      matches.push({ entry, score: 0 });
      continue;
    }
    const score = scoreMatch(entry, tokens);
    if (score >= 0) {
      matches.push({ entry, score });
    }
  }

  matches.sort((a, b) => {
    if (tokens.length > 0 && b.score !== a.score) {
      return b.score - a.score;
    }
    if (options.sort === "favorites") {
      const favDiff =
        Number(b.entry.item.plaintext.favorite) -
        Number(a.entry.item.plaintext.favorite);
      if (favDiff !== 0) return favDiff;
    }
    if (options.sort === "title") {
      const titleCmp = TITLE_COLLATOR.compare(
        a.entry.item.plaintext.title,
        b.entry.item.plaintext.title,
      );
      if (titleCmp !== 0) {
        return options.sortDirection === "desc" ? -titleCmp : titleCmp;
      }
    }
    if (options.sort === "lastUsed") {
      const aHas = a.entry.lastUsedAtMs > 0;
      const bHas = b.entry.lastUsedAtMs > 0;
      if (aHas !== bHas) {
        return aHas ? -1 : 1;
      }
      if (aHas && bHas) {
        const usedDiff =
          options.sortDirection === "asc"
            ? a.entry.lastUsedAtMs - b.entry.lastUsedAtMs
            : b.entry.lastUsedAtMs - a.entry.lastUsedAtMs;
        if (usedDiff !== 0) return usedDiff;
      }
    }
    const updatedDiff =
      options.sort === "updated" && options.sortDirection === "asc"
        ? a.entry.updatedAtMs - b.entry.updatedAtMs
        : b.entry.updatedAtMs - a.entry.updatedAtMs;
    if (updatedDiff !== 0) return updatedDiff;
    return TITLE_COLLATOR.compare(
      a.entry.item.plaintext.title,
      b.entry.item.plaintext.title,
    );
  });

  return matches.map((m) => m.entry.item);
}
