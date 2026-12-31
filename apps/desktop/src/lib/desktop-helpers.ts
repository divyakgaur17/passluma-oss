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
import type { DesktopVaultEntry } from "./vault-service";

export type PersonalSubtype =
  | "name"
  | "email"
  | "phone"
  | "address"
  | "company"
  | "website";

export type DesktopNavSection =
  | "all"
  | "for-you"
  | "logins"
  | "passkeys"
  | "payments"
  | "notes"
  | "personal"
  | "ids"
  | "wifi"
  | "sharing"
  | "health"
  | "generator"
  | "authenticator"
  | `collection:${string}`;

export type EditorKind =
  | "login"
  | "passkey"
  | "note"
  | "card"
  | "bank"
  | "upi"
  | "personal"
  | "address"
  | "id"
  | "wifi";

export type NewItemDraftSpec = {
  kind: EditorKind;
  label: string;
  subtype?: PersonalSubtype;
  docType?: string;
};

export const NOTE_COLOR_META: Record<
  SecureNoteColor,
  { label: string; dot: string }
> = {
  gray: { label: "Grey", dot: "#828F9A" },
  blue: { label: "Blue", dot: "#4B8FD2" },
  purple: { label: "Purple", dot: "#8B6CE0" },
  pink: { label: "Pink", dot: "#D94E8A" },
  red: { label: "Red", dot: "#E2614D" },
  brown: { label: "Brown", dot: "#A56E44" },
  green: { label: "Green", dot: "#2E8B57" },
  orange: { label: "Orange", dot: "#E0862B" },
  yellow: { label: "Yellow", dot: "#D1A524" },
};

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

export function isLoginItem(
  item: VaultItemPlaintext,
): item is CredentialRecordPlaintext {
  return item.schema === 1;
}

export function entryTitle(item: VaultItemPlaintext): string {
  return item.title.trim() || "Untitled";
}

export function entrySubtitle(item: VaultItemPlaintext): string {
  if (
    item.schema === 2 &&
    item.type === "SECURE_NOTE" &&
    item.requireMasterPassword
  ) {
    return "Note is locked!";
  }
  if (item.schema === 2 && item.type === "WIFI_CREDENTIAL") {
    return item.ssid || item.securityType;
  }
  return vaultItemSubtitle(item);
}

export function isItemProtected(item: VaultItemPlaintext): boolean {
  return (
    item.schema === 2 &&
    item.type === "SECURE_NOTE" &&
    Boolean(item.requireMasterPassword)
  );
}

export function formatRelativeTime(timestampMs: number): string {
  const diffSec = Math.max(0, Math.floor((Date.now() - timestampMs) / 1000));
  if (diffSec < 60) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin} minute${diffMin === 1 ? "" : "s"} ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} hour${diffHr === 1 ? "" : "s"} ago`;
  const diffDays = Math.floor(diffHr / 24);
  if (diffDays < 30) return `${diffDays} day${diffDays === 1 ? "" : "s"} ago`;
  const diffMonths = Math.floor(diffDays / 30);
  if (diffMonths < 12) {
    return `${diffMonths} month${diffMonths === 1 ? "" : "s"} ago`;
  }
  const diffYears = Math.floor(diffMonths / 12);
  return `${diffYears} year${diffYears === 1 ? "" : "s"} ago`;
}

export function entryMatchesSection(
  entry: DesktopVaultEntry,
  section: DesktopNavSection,
): boolean {
  const item = entry.item;
  if (item.trashedAt) return false;

  if (section.startsWith("collection:")) {
    const colId = section.slice("collection:".length);
    return Boolean(item.collectionIds?.includes(colId));
  }

  if (section === "all") return true;
  if (section === "wifi") {
    return item.schema === 2 && item.type === "WIFI_CREDENTIAL";
  }

  const itemType = item.schema === 1 ? "LOGIN" : item.type;
  const cat = vaultItemCategory(itemType);
  const sectionToCat: Partial<Record<DesktopNavSection, VaultCategory>> = {
    logins: "logins",
    passkeys: "passkeys",
    payments: "payments",
    notes: "notes",
    personal: "personal",
    ids: "ids",
  };
  const expected = sectionToCat[section];
  if (!expected) return false;
  return cat === expected;
}

export type VaultGroupSection = {
  key: string;
  label: string;
  entries: DesktopVaultEntry[];
};

function alphaBucket(title: string): string {
  const ch = title.trim().charAt(0).toUpperCase();
  return /^[A-Z]$/.test(ch) ? ch : "#";
}

export function groupVaultEntries(
  entries: readonly DesktopVaultEntry[],
  section: DesktopNavSection,
): VaultGroupSection[] {
  if (entries.length === 0) return [];

  if (section === "payments") {
    const buckets: Record<string, DesktopVaultEntry[]> = {
      Cards: [],
      "Bank accounts": [],
      UPI: [],
    };
    for (const e of entries) {
      if (e.item.schema === 2 && e.item.type === "BANK_ACCOUNT") {
        buckets["Bank accounts"]!.push(e);
      } else if (e.item.schema === 2 && e.item.type === "UPI_ACCOUNT") {
        buckets.UPI!.push(e);
      } else {
        buckets.Cards!.push(e);
      }
    }
    return Object.entries(buckets)
      .filter(([, list]) => list.length > 0)
      .map(([label, list]) => ({
        key: label,
        label,
        entries: [...list].sort((a, b) =>
          entryTitle(a.item).localeCompare(entryTitle(b.item)),
        ),
      }));
  }

  if (section === "personal") {
    const order: { key: PersonalSubtype; label: string }[] = [
      { key: "name", label: "Names" },
      { key: "email", label: "Emails" },
      { key: "phone", label: "Phones" },
      { key: "address", label: "Addresses" },
      { key: "company", label: "Companies" },
      { key: "website", label: "Websites" },
    ];
    const buckets = new Map<PersonalSubtype, DesktopVaultEntry[]>();
    for (const e of entries) {
      if (
        e.item.schema === 2 &&
        (e.item.type === "PERSONAL_IDENTITY" || e.item.type === "ADDRESS")
      ) {
        const sub = getPersonalSubtype(e.item);
        const list = buckets.get(sub) ?? [];
        list.push(e);
        buckets.set(sub, list);
      }
    }
    return order
      .map(({ key, label }) => ({
        key,
        label,
        entries: (buckets.get(key) ?? []).sort((a, b) =>
          entryTitle(a.item).localeCompare(entryTitle(b.item)),
        ),
      }))
      .filter((g) => g.entries.length > 0);
  }

  if (section === "ids") {
    const map = new Map<string, DesktopVaultEntry[]>();
    for (const e of entries) {
      const label =
        e.item.schema === 2 && e.item.type === "GOVERNMENT_ID"
          ? e.item.customDocumentLabel?.trim() ||
            getGovernmentIdConfig(e.item.documentType).label
          : "ID";
      const list = map.get(label) ?? [];
      list.push(e);
      map.set(label, list);
    }
    return Array.from(map.entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([label, list]) => ({
        key: label,
        label,
        entries: list.sort((a, b) =>
          entryTitle(a.item).localeCompare(entryTitle(b.item)),
        ),
      }));
  }

  // Default alphabetical grouping (E, P, S, T...)
  const sorted = [...entries].sort((a, b) =>
    entryTitle(a.item).localeCompare(entryTitle(b.item)),
  );
  const byLetter = new Map<string, DesktopVaultEntry[]>();
  for (const e of sorted) {
    const letter = alphaBucket(entryTitle(e.item));
    const list = byLetter.get(letter) ?? [];
    list.push(e);
    byLetter.set(letter, list);
  }
  return Array.from(byLetter.entries()).map(([letter, list]) => ({
    key: letter,
    label: letter,
    entries: list,
  }));
}
