import {
  getVaultRecordType,
  isCollectionRecord,
  isVaultSettingsRecord,
  type CollectionRecordPlaintext,
  type CredentialCustomField,
  type VaultItemPlaintext,
  type VaultItemType,
  type VaultRecordPlaintext,
} from "@passluma/crypto";
import { parseUrlInfo } from "./origin-match.js";
import {
  detectCardBrand,
  getGovernmentIdConfig,
  vaultItemCategory,
  vaultItemSubtitle,
  type VaultCategory,
} from "./vault-items.js";

// PERF-16: Reuse a single Intl.Collator across universal search sorts.
const UNIVERSAL_TITLE_COLLATOR = new Intl.Collator(undefined, {
  sensitivity: "base",
});

export type UniversalSearchGroupKey = VaultCategory | "collections";

export const UNIVERSAL_SEARCH_GROUP_ORDER: readonly UniversalSearchGroupKey[] =
  [
    "logins",
    "passkeys",
    "payments",
    "notes",
    "personal",
    "ids",
    "collections",
  ] as const;

export const UNIVERSAL_SEARCH_GROUP_LABELS: Record<
  UniversalSearchGroupKey,
  string
> = {
  logins: "Logins",
  passkeys: "Passkeys",
  payments: "Payments",
  notes: "Secure Notes",
  personal: "Personal Info",
  ids: "IDs & Documents",
  collections: "Collections",
};

export type SearchableUniversalRecord = {
  itemId: string;
  revision: number;
  plaintext: VaultRecordPlaintext;
};

export type UniversalSearchEntry = {
  itemId: string;
  group: UniversalSearchGroupKey;
  recordType: VaultItemType | "COLLECTION";
  title: string;
  subtitle: string;
  url?: string;
  favorite: boolean;
  updatedAtMs: number;
  titleLower: string;
  primaryLower: string;
  secondaryLower: string;
};

export type UniversalSearchResult = {
  itemId: string;
  group: UniversalSearchGroupKey;
  recordType: VaultItemType | "COLLECTION";
  title: string;
  subtitle: string;
  url?: string;
  favorite: boolean;
  score: number;
};

export type UniversalSearchGroup = {
  key: UniversalSearchGroupKey;
  label: string;
  total: number;
  results: UniversalSearchResult[];
};

/**
 * Only explicitly unmasked (`hidden === false`) custom fields are indexed.
 * Masked fields and fields with unknown sensitivity (`hidden === undefined`)
 * are excluded from default search indexing.
 */
function safeCustomText(fields: readonly CredentialCustomField[]): string {
  const parts: string[] = [];
  for (const field of fields) {
    if (field.hidden === false && !field.label.startsWith("_")) {
      if (field.label) parts.push(field.label);
      if (field.value) parts.push(field.value);
    }
  }
  return parts.join(" ");
}

function resolveCollectionNames(
  record: VaultItemPlaintext,
  collectionNameById: ReadonlyMap<string, string>,
): string {
  const names: string[] = [];
  if (record.collectionIds?.length) {
    for (const id of record.collectionIds) {
      const name = collectionNameById.get(id);
      if (name) names.push(name);
    }
  }
  if (record.schema === 1 && record.collections?.length) {
    for (const legacyName of record.collections) {
      if (legacyName) names.push(legacyName);
    }
  }
  return names.join(" ");
}

/**
 * Builds an in-memory local search index over decrypted vault items and collections
 * using an explicit per-type allowlist of non-sensitive fields.
 *
 * Security invariants:
 * - Excludes passwords, private keys, passphrases, card numbers, account numbers,
 *   document numbers, API keys/secrets, Wi-Fi/router passwords, licence keys,
 *   free-form notes, and masked/unspecified custom fields.
 * - Excludes trashed items.
 * - Callers MUST drop the returned index immediately when the vault locks.
 */
export function buildUniversalSearchIndex(
  records: readonly SearchableUniversalRecord[],
): UniversalSearchEntry[] {
  const collectionNameById = new Map<string, string>();
  for (const rec of records) {
    if (isCollectionRecord(rec.plaintext)) {
      collectionNameById.set(rec.itemId, rec.plaintext.title);
    }
  }

  const entries: UniversalSearchEntry[] = [];
  for (const rec of records) {
    const p = rec.plaintext;
    const parsedTime = Date.parse(p.updatedAt);
    const updatedAtMs = Number.isNaN(parsedTime) ? 0 : parsedTime;

    if (isVaultSettingsRecord(p)) continue;

    if (isCollectionRecord(p)) {
      const col: CollectionRecordPlaintext = p;
      entries.push({
        itemId: rec.itemId,
        group: "collections",
        recordType: "COLLECTION",
        title: col.title,
        subtitle: col.description || "Collection",
        favorite: false,
        updatedAtMs,
        titleLower: col.title.toLowerCase(),
        primaryLower: col.title.toLowerCase(),
        secondaryLower: (col.description ?? "").toLowerCase(),
      });
      continue;
    }

    if (p.trashedAt) continue;

    const type = getVaultRecordType(p) as VaultItemType;
    const group = vaultItemCategory(type);
    const subtitle = vaultItemSubtitle(p);
    const collectionText = resolveCollectionNames(p, collectionNameById);
    const customText = safeCustomText(p.custom);
    const attachmentNames = (p.attachments ?? [])
      .map((att) => att.fileName)
      .join(" ");

    let primaryParts: string[] = [];
    const secondaryParts: string[] = [
      collectionText,
      customText,
      attachmentNames,
    ];
    let url: string | undefined;

    if (p.schema === 1) {
      const urlInfo = parseUrlInfo(p.url);
      url = p.url;
      primaryParts = [
        urlInfo.hostname,
        p.username,
        p.email ?? "",
        p.alternateUsername ?? "",
      ];
      secondaryParts.push(p.url, ...(p.additionalUrls ?? []));
    } else {
      switch (p.type) {
        case "PASSKEY":
          // Strictly excludes privateKeyPkcs8 and userHandle from search indexing.
          url = p.origin ?? `https://${p.rpId}`;
          primaryParts = [p.rpId, p.rpName, p.userName, p.userDisplayName];
          secondaryParts.push(p.origin ?? "");
          break;
        case "SECURE_NOTE":
          primaryParts = [p.template ? p.template.replaceAll("_", " ") : ""];
          break;
        case "WIFI_CREDENTIAL":
          primaryParts = [p.ssid, p.securityType];
          secondaryParts.push(p.routerUrl ?? "");
          break;
        case "SSH_KEY":
          primaryParts = [p.host ?? "", p.username ?? "", p.keyType ?? ""];
          secondaryParts.push(p.fingerprint ?? "");
          break;
        case "API_KEY":
          primaryParts = [p.service, p.environment ?? ""];
          secondaryParts.push(p.endpoint ?? "");
          break;
        case "SOFTWARE_LICENSE":
          primaryParts = [p.productName, p.licensedTo ?? ""];
          secondaryParts.push(
            p.registeredEmail ?? "",
            p.version ?? "",
            p.website ?? "",
          );
          break;
        case "CUSTOM_ITEM":
          primaryParts = [p.category ?? ""];
          break;
        case "PAYMENT_CARD": {
          const brand = p.cardBrand || detectCardBrand(p.cardNumber);
          primaryParts = [brand, p.cardholderName, p.cardType];
          break;
        }
        case "BANK_ACCOUNT":
          primaryParts = [p.bankName, p.accountHolderName, p.accountType];
          secondaryParts.push(p.branchDetails ?? "");
          break;
        case "UPI_ACCOUNT":
          primaryParts = [p.upiId, p.accountName, p.bankName ?? ""];
          break;
        case "PERSONAL_IDENTITY":
          primaryParts = [
            p.displayName ?? "",
            p.firstName,
            p.middleName ?? "",
            p.lastName,
            ...p.emails,
            p.company ?? "",
          ];
          secondaryParts.push(
            ...p.phones,
            p.jobTitle ?? "",
            p.website ?? "",
            p.city ?? "",
            p.state ?? "",
            p.country ?? "",
            p.profileType,
          );
          break;
        case "ADDRESS":
          primaryParts = [
            p.recipientName ?? "",
            p.streetLine1,
            p.city ?? "",
            p.country ?? "",
          ];
          secondaryParts.push(
            p.streetLine2 ?? "",
            p.state ?? "",
            p.postalCode ?? "",
            p.addressType,
          );
          break;
        case "GOVERNMENT_ID": {
          const docLabel =
            p.documentType === "custom" && p.customDocumentLabel
              ? p.customDocumentLabel
              : getGovernmentIdConfig(p.documentType).label;
          primaryParts = [docLabel, p.holderName, p.country ?? ""];
          secondaryParts.push(p.issuingAuthority ?? "");
          break;
        }
      }
    }

    entries.push({
      itemId: rec.itemId,
      group,
      recordType: type,
      title: p.title,
      subtitle,
      ...(url !== undefined ? { url } : {}),
      favorite: p.favorite,
      updatedAtMs,
      titleLower: p.title.toLowerCase(),
      primaryLower: primaryParts.filter(Boolean).join(" ").toLowerCase(),
      secondaryLower: secondaryParts.filter(Boolean).join(" ").toLowerCase(),
    });
  }

  return entries;
}

function scoreUniversalEntry(
  entry: UniversalSearchEntry,
  tokens: readonly string[],
): number {
  let score = 0;
  for (const token of tokens) {
    if (entry.titleLower.startsWith(token)) {
      score += 100;
    } else if (entry.titleLower.includes(token)) {
      score += 65;
    } else if (entry.primaryLower.includes(token)) {
      score += 40;
    } else if (entry.secondaryLower.includes(token)) {
      score += 15;
    } else {
      return -1;
    }
  }
  if (entry.favorite) score += 5;
  return score;
}

export function searchUniversalVault(
  index: readonly UniversalSearchEntry[],
  query: string,
  maxPerGroup = 15,
): UniversalSearchGroup[] {
  const trimmed = query.trim().toLowerCase();
  if (!trimmed) return [];
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return [];

  const buckets = new Map<
    UniversalSearchGroupKey,
    Array<{ entry: UniversalSearchEntry; score: number }>
  >();

  for (const entry of index) {
    const score = scoreUniversalEntry(entry, tokens);
    if (score < 0) continue;
    let bucket = buckets.get(entry.group);
    if (!bucket) {
      bucket = [];
      buckets.set(entry.group, bucket);
    }
    bucket.push({ entry, score });
  }

  const groups: UniversalSearchGroup[] = [];
  for (const key of UNIVERSAL_SEARCH_GROUP_ORDER) {
    const matches = buckets.get(key);
    if (!matches?.length) continue;
    matches.sort((a, b) => {
      if (b.score !== a.score) return b.score - a.score;
      if (b.entry.updatedAtMs !== a.entry.updatedAtMs) {
        return b.entry.updatedAtMs - a.entry.updatedAtMs;
      }
      return UNIVERSAL_TITLE_COLLATOR.compare(a.entry.title, b.entry.title);
    });
    groups.push({
      key,
      label: UNIVERSAL_SEARCH_GROUP_LABELS[key],
      total: matches.length,
      results: matches.slice(0, maxPerGroup).map(({ entry, score }) => ({
        itemId: entry.itemId,
        group: entry.group,
        recordType: entry.recordType,
        title: entry.title,
        subtitle: entry.subtitle,
        ...(entry.url !== undefined ? { url: entry.url } : {}),
        favorite: entry.favorite,
        score,
      })),
    });
  }

  return groups;
}
