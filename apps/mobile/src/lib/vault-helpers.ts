import type {
  AddressRecordPlaintext,
  CredentialCustomField,
  CredentialRecordPlaintext,
  PersonalIdentityRecordPlaintext,
  SecureNoteColor,
  VaultItemPlaintext,
} from "@passluma/crypto";
import {
  getGovernmentIdConfig,
  vaultItemCategory,
  vaultItemSubtitle,
  type VaultCategory,
} from "@passluma/vault-core";

export type PersonalSubtype =
  | "name"
  | "email"
  | "phone"
  | "address"
  | "company"
  | "website";

export const NOTE_COLOR_META: Record<
  SecureNoteColor,
  { label: string; dot: string }
> = {
  blue: { label: "Blue", dot: "#3B82C4" },
  gray: { label: "Gray", dot: "#828F9A" },
  purple: { label: "Purple", dot: "#7C58D6" },
  pink: { label: "Pink", dot: "#C93E7B" },
  red: { label: "Red", dot: "#D63A2F" },
  brown: { label: "Brown", dot: "#8E5D3B" },
  green: { label: "Green", dot: "#2E8B57" },
  orange: { label: "Orange", dot: "#D97724" },
  yellow: { label: "Yellow", dot: "#C4941A" },
};

export const NAME_TITLES = ["", "Mr.", "Mrs.", "Ms.", "Mx.", "Dr."] as const;
export const EMAIL_TYPES = ["Personal", "Work", "Other"] as const;
export const PHONE_TYPES = ["Cell", "Home", "Work", "Fax", "Other"] as const;
export const PHONE_COUNTRY_CODES = [
  "IN (+91)",
  "US (+1)",
  "GB (+44)",
  "CA (+1)",
  "AU (+61)",
  "DE (+49)",
  "FR (+33)",
  "JP (+81)",
  "SG (+65)",
  "AE (+971)",
] as const;

export function getCustomFieldValue(
  fields: readonly CredentialCustomField[] | undefined,
  label: string,
): string {
  return fields?.find((f) => f.label === label)?.value ?? "";
}

export function getPersonalSubtype(
  p: PersonalIdentityRecordPlaintext | AddressRecordPlaintext,
): PersonalSubtype {
  if (p.type === "ADDRESS") return "address";
  const tagged = getCustomFieldValue(p.custom, "_subtype");
  if (
    tagged === "name" ||
    tagged === "email" ||
    tagged === "phone" ||
    tagged === "company" ||
    tagged === "website"
  ) {
    return tagged;
  }
  if (p.firstName || p.lastName || p.displayName) return "name";
  if (p.emails.length > 0) return "email";
  if (p.phones.length > 0) return "phone";
  if (p.company || p.jobTitle) return "company";
  if (p.website) return "website";
  return "name";
}

export type MobileVaultFilter =
  | "all"
  | "logins"
  | "passkeys"
  | "payments"
  | "notes"
  | "personal"
  | "ids";

export type MobileVaultEntry = {
  id: string;
  revision: number;
  createdAt: number;
  updatedAt: number;
  lastUsedAt?: number;
  item: VaultItemPlaintext;
};

export const SHARED_ENTRY_ID_PREFIX = "share:";

export function isSharedEntryId(id: string): boolean {
  return id.startsWith(SHARED_ENTRY_ID_PREFIX);
}

export function extractShareIdFromEntryId(id: string): string | null {
  return isSharedEntryId(id) ? id.slice(SHARED_ENTRY_ID_PREFIX.length) : null;
}

/**
 * Projects an accepted incoming E2EE share into a standard `MobileVaultEntry`
 * so it appears seamlessly alongside owned items in the Vault / Logins list
 * and opens in the full Item Detail screen.
 */
export function incomingShareToVaultEntry(share: {
  shareId: string;
  ownerEmail: string;
  itemLabel?: string;
  itemType?: "login" | "note";
  createdAt: string;
  updatedAt: string;
  plaintext?: VaultItemPlaintext;
}): MobileVaultEntry {
  const createdMs = Date.parse(share.createdAt) || Date.now();
  const updatedMs = Date.parse(share.updatedAt) || createdMs;
  if (share.plaintext) {
    return {
      id: `${SHARED_ENTRY_ID_PREFIX}${share.shareId}`,
      revision: 1,
      createdAt: createdMs,
      updatedAt: updatedMs,
      item: share.plaintext,
    };
  }
  const title = share.itemLabel?.trim() || "Shared item";
  const isoCreated = new Date(createdMs).toISOString();
  const isoUpdated = new Date(updatedMs).toISOString();
  if (share.itemType === "note") {
    return {
      id: `${SHARED_ENTRY_ID_PREFIX}${share.shareId}`,
      revision: 1,
      createdAt: createdMs,
      updatedAt: updatedMs,
      item: {
        schema: 2,
        type: "SECURE_NOTE",
        title,
        notes: "",
        favorite: false,
        custom: [],
        createdAt: isoCreated,
        updatedAt: isoUpdated,
      },
    };
  }
  const looksLikeDomain =
    /^[a-z0-9-]+(\.[a-z0-9-]+)+([/:?#].*)?$/i.test(title) ||
    /^https?:\/\//i.test(title);
  const url = looksLikeDomain
    ? /^https?:\/\//i.test(title)
      ? title
      : `https://${title}`
    : "";
  return {
    id: `${SHARED_ENTRY_ID_PREFIX}${share.shareId}`,
    revision: 1,
    createdAt: createdMs,
    updatedAt: updatedMs,
    item: {
      schema: 1,
      title,
      url,
      username: "",
      password: "",
      notes: "",
      favorite: false,
      custom: [],
      createdAt: isoCreated,
      updatedAt: isoUpdated,
    },
  };
}

export type MobileVaultSection = {
  title: string;
  entries: MobileVaultEntry[];
};

const FILTER_TO_CATEGORY: Record<
  Exclude<MobileVaultFilter, "all">,
  VaultCategory
> = {
  logins: "logins",
  passkeys: "passkeys",
  payments: "payments",
  notes: "notes",
  personal: "personal",
  ids: "ids",
};

export function entryTitle(item: VaultItemPlaintext): string {
  return item.title.trim() || "Untitled";
}

export function entrySubtitle(item: VaultItemPlaintext): string {
  if ("type" in item && item.type === "SECURE_NOTE" && item.requireMasterPassword) {
    return "Note is locked!";
  }
  return vaultItemSubtitle(item);
}

export function isLoginItem(
  item: VaultItemPlaintext,
): item is CredentialRecordPlaintext {
  return item.schema === 1;
}

export function filterVaultEntries(
  entries: readonly MobileVaultEntry[],
  filter: MobileVaultFilter,
  query: string,
): MobileVaultEntry[] {
  const q = query.trim().toLowerCase();
  return entries.filter((entry) => {
    if (entry.item.trashedAt) return false;
    const itemType = entry.item.schema === 1 ? "LOGIN" : entry.item.type;
    const category = vaultItemCategory(itemType);
    if (filter === "all") {
      // Hide Personal Info from default All Items view unless the user is actively searching.
      if (!q && category === "personal") return false;
    } else if (category !== FILTER_TO_CATEGORY[filter]) {
      return false;
    }
    if (!q) return true;
    const title = entryTitle(entry.item).toLowerCase();
    const subtitle = entrySubtitle(entry.item).toLowerCase();
    if (title.includes(q) || subtitle.includes(q)) return true;
    if (isLoginItem(entry.item)) {
      return (
        entry.item.username.toLowerCase().includes(q) ||
        entry.item.url.toLowerCase().includes(q) ||
        (entry.item.additionalUrls ?? []).some((u) =>
          u.toLowerCase().includes(q),
        )
      );
    }
    return false;
  });
}

function alphaBucket(title: string): string {
  const first = title.trim().charAt(0).toUpperCase();
  return /^[A-Z]$/.test(first) ? first : "#";
}

/**
 * Builds sections:
 * - `all` / `logins`: `Suggested` (favorites or recently used) + `#` / `A`-`Z` alphabetical sections.
 * - `payments`: grouped by `CARDS`, `BANK ACCOUNTS`, `UPI`.
 * - `ids`: grouped by uppercase document type (e.g. `PASSPORT`).
 * - `notes` / `personal`: single or subtype-grouped card matching `UI_DESIGN_GUIDE.md`.
 */
export function buildVaultSections(
  entries: readonly MobileVaultEntry[],
  filter: MobileVaultFilter,
): MobileVaultSection[] {
  if (entries.length === 0) return [];

  if (filter === "payments") {
    const groups: Record<string, MobileVaultEntry[]> = {
      CARDS: [],
      "BANK ACCOUNTS": [],
      UPI: [],
    };
    for (const e of entries) {
      if ("type" in e.item && e.item.type === "BANK_ACCOUNT") {
        groups["BANK ACCOUNTS"].push(e);
      } else if ("type" in e.item && e.item.type === "UPI_ACCOUNT") {
        groups.UPI.push(e);
      } else {
        groups.CARDS.push(e);
      }
    }
    return Object.entries(groups)
      .filter(([, list]) => list.length > 0)
      .map(([title, list]) => ({
        title,
        entries: [...list].sort((a, b) =>
          entryTitle(a.item).localeCompare(entryTitle(b.item)),
        ),
      }));
  }

  if (filter === "ids") {
    const byDoc = new Map<string, MobileVaultEntry[]>();
    for (const e of entries) {
      const label =
        "type" in e.item && e.item.type === "GOVERNMENT_ID"
          ? (
              e.item.customDocumentLabel?.trim() ||
              getGovernmentIdConfig(e.item.documentType).label
            ).toUpperCase()
          : "ID";
      const list = byDoc.get(label) ?? [];
      list.push(e);
      byDoc.set(label, list);
    }
    return [...byDoc.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([title, list]) => ({ title, entries: list }));
  }

  const sections: MobileVaultSection[] = [];
  if (filter === "all" || filter === "logins") {
    const suggested = entries
      .filter((e) => e.item.favorite || typeof e.lastUsedAt === "number")
      .sort((a, b) => (b.lastUsedAt ?? 0) - (a.lastUsedAt ?? 0))
      .slice(0, 6);
    if (suggested.length > 0) {
      sections.push({ title: "Suggested", entries: suggested });
    }
  }

  const buckets = new Map<string, MobileVaultEntry[]>();
  const sorted = [...entries].sort((a, b) =>
    entryTitle(a.item).localeCompare(entryTitle(b.item)),
  );
  for (const e of sorted) {
    const key = alphaBucket(entryTitle(e.item));
    const list = buckets.get(key) ?? [];
    list.push(e);
    buckets.set(key, list);
  }

  const keys = [...buckets.keys()].sort((a, b) => {
    if (a === "#") return -1;
    if (b === "#") return 1;
    return a.localeCompare(b);
  });

  for (const key of keys) {
    sections.push({ title: key, entries: buckets.get(key)! });
  }
  return sections;
}

export function countPasswordReuse(
  entries: readonly MobileVaultEntry[],
  password: string,
): number {
  if (!password) return 0;
  let count = 0;
  for (const e of entries) {
    if (!e.item.trashedAt && isLoginItem(e.item) && e.item.password === password) {
      count += 1;
    }
  }
  return Math.max(0, count - 1);
}

export function formatRelativeTime(timestampMs?: number, now = Date.now()): string {
  if (!timestampMs || !Number.isFinite(timestampMs)) return "Never";
  const diffSec = Math.max(0, Math.floor((now - timestampMs) / 1000));
  if (diffSec < 60) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} min ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} ${diffHr === 1 ? "hour" : "hours"} ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay} ${diffDay === 1 ? "day" : "days"} ago`;
  const diffMo = Math.floor(diffDay / 30);
  if (diffMo < 12) return `${diffMo} ${diffMo === 1 ? "month" : "months"} ago`;
  const diffYr = Math.floor(diffMo / 12);
  return `${diffYr} ${diffYr === 1 ? "year" : "years"} ago`;
}
