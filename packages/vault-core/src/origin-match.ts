import { parse as parseDomain } from "tldts";
import {
  APPLE_ONE_WAY_CREDENTIAL_MAPPINGS,
  APPLE_SHARED_CREDENTIAL_GROUPS,
} from "./shared-credentials-data.js";

export type ParsedUrlInfo = {
  valid: boolean;
  origin: string | null;
  hostname: string;
  displayLabel: string;
  safeHref: string | null;
};

/**
 * Returns true only when `hostname` is an ICANN registrable domain (or subdomain
 * of one) and NOT a bare public suffix (e.g. `co.uk`) or private hosting suffix
 * (e.g. `github.io`, `herokuapp.com`).
 */
export function isSafeRegistrableDomain(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  if (!normalized || normalized.startsWith(".") || normalized.includes(":")) {
    return false;
  }
  const parsed = parseDomain(normalized, { allowPrivateDomains: true });
  return Boolean(
    parsed.domain &&
      parsed.domainWithoutSuffix &&
      (parsed.isIcann || parsed.isPrivate),
  );
}

export function parseUrlInfo(rawUrl: string): ParsedUrlInfo {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      valid: false,
      origin: null,
      hostname: "",
      displayLabel: "",
      safeHref: null,
    };
  }

  const hostWithPort =
    /^(?:localhost|[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+):\d+(?:[/?#]|$)/i;
  const hasScheme =
    /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed) && !hostWithPort.test(trimmed);
  try {
    const parsed = new URL(hasScheme ? trimmed : `https://${trimmed}`);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return {
        valid: false,
        origin: null,
        hostname: "",
        displayLabel: "",
        safeHref: null,
      };
    }
    const hostname = parsed.hostname.toLowerCase();
    if (
      !hostname ||
      hostname.includes(",") ||
      parsed.username ||
      parsed.password
    ) {
      return {
        valid: false,
        origin: null,
        hostname: "",
        displayLabel: "",
        safeHref: null,
      };
    }
    return {
      valid: true,
      origin: parsed.origin,
      hostname,
      displayLabel: parsed.host.toLowerCase(),
      safeHref: parsed.href,
    };
  } catch {
    return {
      valid: false,
      origin: null,
      hostname: "",
      displayLabel: "",
      safeHref: null,
    };
  }
}

export function matchCredentialsByOrigin<
  T extends {
    plaintext: { url: string; additionalUrls?: string[] | undefined };
  },
>(items: readonly T[], targetOrigin: string): T[] {
  if (!/^https?:\/\//.test(targetOrigin)) return [];
  return items.filter(({ plaintext }) =>
    [plaintext.url, ...(plaintext.additionalUrls ?? [])].some(
      (website) => parseUrlInfo(website).origin === targetOrigin,
    ),
  );
}

/**
 * Regional/shared domains that sign in through one shared account system; safe
 * for both inline autofill and Suggested matching.
 */
const SHARED_LOGIN_DOMAIN_GROUPS: readonly (readonly string[])[] = [
  [
    "zoho.com",
    "zoho.in",
    "zoho.eu",
    "zoho.com.au",
    "zoho.jp",
    "zoho.com.cn",
    "zoho.sa",
    "zoho.uk",
    "zohocloud.ca",
    "zohomail.com",
    "zohomail.in",
    "zohomail.eu",
    "zohomail.com.au",
    "zohomail.jp",
  ],
];

function buildGroupIndex(
  groups: readonly (readonly string[])[],
): Map<string, readonly number[]> {
  const index = new Map<string, number[]>();
  groups.forEach((group, groupId) => {
    for (const domain of group) {
      let ids = index.get(domain);
      if (!ids) {
        ids = [];
        index.set(domain, ids);
      }
      ids.push(groupId);
    }
  });
  return index;
}

const ONE_WAY_CREDENTIAL_TARGETS = new Map<string, Set<string>>();
for (const entry of APPLE_ONE_WAY_CREDENTIAL_MAPPINGS) {
  for (const from of entry.from) {
    let targets = ONE_WAY_CREDENTIAL_TARGETS.get(from);
    if (!targets) {
      targets = new Set<string>();
      ONE_WAY_CREDENTIAL_TARGETS.set(from, targets);
    }
    for (const to of entry.to) {
      targets.add(to);
    }
  }
}

const INLINE_SHARED_DOMAIN_INDEX = buildGroupIndex([
  ...SHARED_LOGIN_DOMAIN_GROUPS,
  ...APPLE_SHARED_CREDENTIAL_GROUPS,
]);

function matchesOneWayMapping(
  siteHost: string,
  siteRegistrable: string | null,
  targetHost: string,
  targetRegistrable: string | null,
): boolean {
  const siteCandidates = [stripWww(siteHost), siteRegistrable].filter(
    (value): value is string => Boolean(value),
  );
  const targetCandidates = [stripWww(targetHost), targetRegistrable].filter(
    (value): value is string => Boolean(value),
  );
  for (const from of siteCandidates) {
    const targets = ONE_WAY_CREDENTIAL_TARGETS.get(from);
    if (!targets) continue;
    for (const to of targetCandidates) {
      if (targets.has(to)) return true;
    }
  }
  return false;
}

function sharesGroup(
  index: Map<string, readonly number[]>,
  siteHost: string,
  siteRegistrable: string | null,
  targetHost: string,
  targetRegistrable: string | null,
): boolean {
  const targetIds = new Set<number>();
  for (const key of [stripWww(targetHost), targetRegistrable]) {
    if (!key) continue;
    const ids = index.get(key);
    if (ids) {
      for (const id of ids) targetIds.add(id);
    }
  }
  if (targetIds.size === 0) return false;
  for (const key of [stripWww(siteHost), siteRegistrable]) {
    if (!key) continue;
    const ids = index.get(key);
    if (ids?.some((id) => targetIds.has(id))) return true;
  }
  return false;
}

export function matchInlineAutofillCredentials<
  T extends {
    plaintext: {
      url: string;
      additionalUrls?: string[] | undefined;
      onlyAutofillAddedWebsites?: boolean | undefined;
    };
  },
>(items: readonly T[], targetOrigin: string): T[] {
  const target = parseUrlInfo(targetOrigin);
  if (target.origin !== targetOrigin || !targetOrigin.startsWith("https://")) {
    return [];
  }
  const options = { allowPrivateDomains: true };
  const { domain, isIcann, isPrivate } = parseDomain(target.hostname, options);
  const allowSameDomain =
    target.displayLabel === target.hostname &&
    Boolean(domain) &&
    isIcann &&
    !isPrivate;

  const exact: T[] = [];
  const related: T[] = [];
  for (const item of items) {
    const origins = [
      item.plaintext.url,
      ...(item.plaintext.additionalUrls ?? []),
    ].map(parseUrlInfo);
    if (origins.some(({ origin }) => origin === targetOrigin)) {
      exact.push(item);
    } else if (
      allowSameDomain &&
      !item.plaintext.onlyAutofillAddedWebsites &&
      origins.some((site) => {
        if (
          !site.origin?.startsWith("https://") ||
          site.displayLabel !== site.hostname
        ) {
          return false;
        }
        const siteDomain = parseDomain(site.hostname, options).domain;
        return (
          siteDomain === domain ||
          sharesGroup(
            INLINE_SHARED_DOMAIN_INDEX,
            site.hostname,
            siteDomain,
            target.hostname,
            domain,
          ) ||
          matchesOneWayMapping(
            site.hostname,
            siteDomain,
            target.hostname,
            domain,
          )
        );
      })
    ) {
      related.push(item);
    }
  }
  return [...exact, ...related];
}

/**
 * Returns true when two HTTPS origins belong to the same site or a verified
 * shared-credential group (e.g. `mail.zoho.in` -> `mail.zoho.com`,
 * `mail.zoho.in` -> `mail.zohomail.com`). Never matches arbitrary cross-TLD
 * lookalikes (SEC-11).
 */
export function isRelatedSaveRedirectOrigin(
  originA: string,
  originB: string,
): boolean {
  if (originA === originB) return originA.startsWith("https://");
  const a = parseUrlInfo(originA);
  const b = parseUrlInfo(originB);
  if (
    a.origin !== originA ||
    b.origin !== originB ||
    !originA.startsWith("https://") ||
    !originB.startsWith("https://")
  ) {
    return false;
  }
  return (
    matchInlineAutofillCredentials([{ plaintext: { url: originA } }], originB)
      .length > 0 ||
    matchInlineAutofillCredentials([{ plaintext: { url: originB } }], originA)
      .length > 0
  );
}

const RELATED_DOMAIN_GROUPS: readonly (readonly string[])[] = [
  [
    "google.com",
    "gmail.com",
    "googlemail.com",
    "youtube.com",
    "youtu.be",
    "google.co.in",
    "google.co.uk",
    "google.de",
    "google.fr",
    "google.ca",
    "google.com.au",
  ],
  ["apple.com", "icloud.com", "me.com"],
  [
    "microsoft.com",
    "live.com",
    "outlook.com",
    "hotmail.com",
    "office.com",
    "microsoftonline.com",
    "msn.com",
    "xbox.com",
    "skype.com",
  ],
  [
    "amazon.com",
    "amazon.in",
    "amazon.co.uk",
    "amazon.de",
    "amazon.ca",
    "amazon.co.jp",
    "primevideo.com",
    "audible.com",
  ],
  ["facebook.com", "messenger.com", "meta.com"],
  ["x.com", "twitter.com"],
  ...SHARED_LOGIN_DOMAIN_GROUPS,
  ["yahoo.com", "ymail.com", "aol.com"],
  ["reddit.com", "redd.it"],
  ["playstation.com", "sonyentertainmentnetwork.com"],
  ["ea.com", "origin.com"],
  ["battlenet.com", "battle.net", "blizzard.com"],
  // SEC-25: Exclude multi-tenant wordpress.com so hosted blogs never share credentials.
  [
    "stackexchange.com",
    "stackoverflow.com",
    "serverfault.com",
    "superuser.com",
    "askubuntu.com",
  ],
  ["docusign.com", "docusign.net"],
  ["paypal.com", "paypal-search.com"],
  ["ubnt.com", "ui.com"],
  ["intuit.com", "turbotax.com"],
  // SEC-25: Exclude multi-tenant atlassian.net so tenant subdomains never share credentials.
  ["atlassian.com", "bitbucket.org", "trello.com", "jira.com"],
];

const RELATED_DOMAIN_INDEX = buildGroupIndex([
  ...RELATED_DOMAIN_GROUPS,
  ...APPLE_SHARED_CREDENTIAL_GROUPS,
]);

function isIpOrSingleLabel(hostname: string): boolean {
  return (
    !hostname.includes(".") ||
    hostname.includes(":") ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)
  );
}

function registrableDomain(hostname: string): string | null {
  if (isIpOrSingleLabel(hostname)) return null;
  const parsed = parseDomain(hostname, { allowPrivateDomains: true });
  if (!parsed.domain || !parsed.isIcann || parsed.isPrivate) return null;
  return parsed.domain;
}

function stripWww(hostname: string): string {
  return hostname.startsWith("www.") ? hostname.slice(4) : hostname;
}

/** Return the clean registrable domain (e.g. "amazon.com" for "eu-north-1.console.aws.amazon.com"). */
export function getSiteDisplayDomain(rawUrl: string): string {
  const info = parseUrlInfo(rawUrl);
  if (!info.hostname) return "";
  return registrableDomain(info.hostname) ?? stripWww(info.hostname);
}

function suggestionRankForUrl(
  rawUrl: string,
  targetOrigin: string,
  targetProtocol: string,
  targetHost: string,
  targetPort: string,
  targetRegistrable: string | null,
): number | null {
  const info = parseUrlInfo(rawUrl);
  if (!info.valid || !info.origin) return null;
  if (info.origin === targetOrigin) return 0;

  let site: URL;
  try {
    site = new URL(info.origin);
  } catch {
    return null;
  }
  if (site.protocol !== targetProtocol || site.port || targetPort) {
    return null;
  }
  if (targetProtocol !== "https:") {
    return null;
  }

  const siteHost = site.hostname.toLowerCase();
  const siteRegistrable = registrableDomain(siteHost);
  if (!siteRegistrable || !targetRegistrable) return null;

  if (siteRegistrable === targetRegistrable) {
    return stripWww(siteHost) === stripWww(targetHost) ? 1 : 2;
  }

  if (
    sharesGroup(
      RELATED_DOMAIN_INDEX,
      siteHost,
      siteRegistrable,
      targetHost,
      targetRegistrable,
    ) ||
    matchesOneWayMapping(
      siteHost,
      siteRegistrable,
      targetHost,
      targetRegistrable,
    )
  ) {
    return 3;
  }

  return null;
}

export function matchSuggestedCredentials<
  T extends {
    plaintext: {
      url: string;
      additionalUrls?: string[] | undefined;
      onlyAutofillAddedWebsites?: boolean | undefined;
    };
  },
>(items: readonly T[], targetOrigin: string): T[] {
  if (!/^https?:\/\//.test(targetOrigin)) return [];
  let target: URL;
  try {
    target = new URL(targetOrigin);
  } catch {
    return [];
  }
  const targetHost = target.hostname.toLowerCase();
  const targetRegistrable = registrableDomain(targetHost);

  const ranked: Array<{ item: T; rank: number }> = [];
  for (const item of items) {
    let bestRank: number | null = null;
    for (const website of [
      item.plaintext.url,
      ...(item.plaintext.additionalUrls ?? []),
    ]) {
      const rank = suggestionRankForUrl(
        website,
        target.origin,
        target.protocol,
        targetHost,
        target.port,
        targetRegistrable,
      );
      if (
        rank !== null &&
        !(rank > 0 && item.plaintext.onlyAutofillAddedWebsites) &&
        (bestRank === null || rank < bestRank)
      ) {
        bestRank = rank;
      }
    }
    if (bestRank !== null) {
      ranked.push({ item, rank: bestRank });
    }
  }

  ranked.sort((a, b) => a.rank - b.rank);
  return ranked.map((entry) => entry.item);
}

export function credentialLoginIdentifier(item: {
  username: string;
  email?: string | undefined;
  alternateUsername?: string | undefined;
}): string {
  return item.username || item.email || item.alternateUsername || "";
}

export type CredentialUsageMetrics = {
  lastUsedAt?: string | undefined;
  useCount?: number | undefined;
};

export type AccountHintPrioritizeOptions = {
  preferredItem?: { itemId: string; editToken: string } | undefined;
  primaryHints?: readonly string[] | undefined;
  stepHint?: string | undefined;
  secondaryHints?: readonly string[] | undefined;
  usageByItemId?: Readonly<Record<string, CredentialUsageMetrics>> | undefined;
  nowMs?: number | undefined;
};

export type PrioritizedCredentialMatch<T> = {
  item: T;
  matchedIdentifier?: string | undefined;
};

function newerTimestamp(a?: string, b?: string): string | undefined {
  if (!a) return b;
  if (!b) return a;
  const aMs = Date.parse(a);
  const bMs = Date.parse(b);
  if (Number.isNaN(aMs)) return b;
  if (Number.isNaN(bMs)) return a;
  return bMs > aMs ? b : a;
}

export function credentialUsageFrecency(
  usage: CredentialUsageMetrics | undefined,
  nowMs: number = Date.now(),
): { score: number; lastUsedMs: number } {
  const parsed = usage?.lastUsedAt ? Date.parse(usage.lastUsedAt) : Number.NaN;
  const lastUsedMs = Number.isNaN(parsed) ? 0 : parsed;
  const rawCount = usage?.useCount;
  const effectiveCount =
    rawCount !== undefined ? rawCount : lastUsedMs > 0 ? 1 : 0;
  if (effectiveCount <= 0) return { score: 0, lastUsedMs: 0 };
  if (lastUsedMs <= 0) return { score: effectiveCount * 0.5, lastUsedMs: 0 };
  const ageDays = Math.max(0, (nowMs - lastUsedMs) / 86_400_000);
  const decay = 7 / (7 + ageDays);
  return { score: effectiveCount * decay, lastUsedMs };
}

type HintMatch = {
  quality: 0 | 1;
  matchedIdentifier?: string | undefined;
};

type HintableCustomField = {
  label: string;
  value: string;
  hidden?: boolean | undefined;
};

type HintableCredential = {
  username: string;
  email?: string | undefined;
  alternateUsername?: string | undefined;
  custom?: readonly HintableCustomField[] | undefined;
};

type CredentialHintRank = {
  tier: number;
  quality: number;
  hintIndex: number;
  matchedIdentifier?: string | undefined;
};

function matchCredentialToHint(
  plaintext: HintableCredential,
  rawHint: string,
): HintMatch | null {
  const hint = rawHint.trim().toLowerCase();
  if (!hint) return null;

  const fields = [
    plaintext.email,
    plaintext.username,
    plaintext.alternateUsername,
  ]
    .map((value) => value?.trim() ?? "")
    .filter(Boolean);

  for (const field of fields) {
    if (field.toLowerCase() === hint) {
      return { quality: 0, matchedIdentifier: field };
    }
  }

  // Exact match on non-hidden, non-internal custom fields (e.g. AWS Account ID / Tenant ID)
  // boosts ranking without replacing the login's primary username display label.
  if (plaintext.custom?.length) {
    for (const custom of plaintext.custom) {
      if (custom.hidden || custom.label.startsWith("_")) continue;
      const val = custom.value.trim();
      if (val && val.toLowerCase() === hint) {
        return { quality: 0 };
      }
    }
  }

  if (fields.length === 0) return null;

  const atIndex = hint.indexOf("@");
  if (atIndex > 0 && hint.indexOf("@", atIndex + 1) === -1) {
    const localPart = hint.slice(0, atIndex);
    // Avoid local-part guessing when the saved login explicitly specifies another email.
    if (fields.some((field) => field.includes("@"))) return null;
    for (const field of fields) {
      if (field.toLowerCase() === localPart) {
        return { quality: 1, matchedIdentifier: field };
      }
    }
  } else if (!hint.includes("@")) {
    for (const field of fields) {
      const lower = field.toLowerCase();
      const fieldAt = lower.indexOf("@");
      if (
        fieldAt > 0 &&
        lower.indexOf("@", fieldAt + 1) === -1 &&
        lower.slice(0, fieldAt) === hint
      ) {
        return { quality: 1, matchedIdentifier: field };
      }
    }
  }

  return null;
}

function bestHintRank(
  plaintext: HintableCredential,
  tier: number,
  hints: readonly string[],
): CredentialHintRank | null {
  let best: CredentialHintRank | null = null;
  for (let hintIndex = 0; hintIndex < hints.length; hintIndex++) {
    const match = matchCredentialToHint(plaintext, hints[hintIndex]!);
    if (!match) continue;
    if (
      !best ||
      match.quality < best.quality ||
      (match.quality === best.quality && hintIndex < best.hintIndex)
    ) {
      best = {
        tier,
        quality: match.quality,
        hintIndex,
        matchedIdentifier: match.matchedIdentifier,
      };
      if (best.quality === 0 && best.hintIndex === 0) break;
    }
  }
  return best;
}

export function prioritizeInlineAutofillCredentials<
  T extends {
    itemId: string;
    editToken?: string | undefined;
    lastUsedAt?: string | undefined;
    useCount?: number | undefined;
    plaintext: HintableCredential & {
      lastUsedAt?: string | undefined;
    };
  },
>(
  items: readonly T[],
  options: AccountHintPrioritizeOptions,
): PrioritizedCredentialMatch<T>[] {
  const primaryHints = options.primaryHints ?? [];
  const secondaryHints = options.secondaryHints ?? [];
  const stepHint = options.stepHint;
  const preferredItem = options.preferredItem;
  const usageByItemId = options.usageByItemId;
  const nowMs = options.nowMs ?? Date.now();

  const ranked = items.map((item, index) => {
    let rank: CredentialHintRank | null = null;
    if (primaryHints.length > 0) {
      rank = bestHintRank(item.plaintext, 0, primaryHints);
    }
    if (!rank) {
      if (
        preferredItem &&
        item.itemId === preferredItem.itemId &&
        item.editToken === preferredItem.editToken
      ) {
        rank = { tier: 1, quality: 0, hintIndex: 0 };
      } else if (stepHint) {
        rank = bestHintRank(item.plaintext, 1, [stepHint]);
      }
    }
    if (!rank && secondaryHints.length > 0) {
      rank = bestHintRank(item.plaintext, 2, secondaryHints);
    }
    const recorded = usageByItemId?.[item.itemId];
    const usage = credentialUsageFrecency(
      {
        lastUsedAt: newerTimestamp(
          recorded?.lastUsedAt,
          item.lastUsedAt ?? item.plaintext.lastUsedAt,
        ),
        useCount: recorded?.useCount ?? item.useCount,
      },
      nowMs,
    );
    return {
      item,
      index,
      usage,
      rank: rank ?? { tier: 3, quality: 0, hintIndex: 0 },
    };
  });

  ranked.sort(
    (a, b) =>
      a.rank.tier - b.rank.tier ||
      a.rank.quality - b.rank.quality ||
      a.rank.hintIndex - b.rank.hintIndex ||
      b.usage.score - a.usage.score ||
      b.usage.lastUsedMs - a.usage.lastUsedMs ||
      a.index - b.index,
  );

  return ranked.map(({ item, rank }) => {
    const defaultIdentifier = credentialLoginIdentifier(item.plaintext);
    const matchedIdentifier =
      rank.tier < 3 &&
      rank.matchedIdentifier &&
      rank.matchedIdentifier !== defaultIdentifier
        ? rank.matchedIdentifier
        : undefined;
    return matchedIdentifier
      ? { item, matchedIdentifier }
      : { item };
  });
}

export function sortCredentialsByUsage<
  T extends {
    itemId: string;
    lastUsedAt?: string | undefined;
    useCount?: number | undefined;
    plaintext: HintableCredential & {
      lastUsedAt?: string | undefined;
    };
  },
>(
  items: readonly T[],
  options?: Pick<AccountHintPrioritizeOptions, "usageByItemId" | "nowMs">,
): T[] {
  return prioritizeInlineAutofillCredentials(items, options ?? {}).map(
    (entry) => entry.item,
  );
}
