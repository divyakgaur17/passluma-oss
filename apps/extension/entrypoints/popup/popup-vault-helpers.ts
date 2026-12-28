import type {
  AddressRecordPlaintext,
  CredentialCustomField,
  PersonalIdentityRecordPlaintext,
  SecureNoteColor,
  VaultItemPlaintext,
  VaultItemType,
} from "@passluma/crypto";
import {
  getCardExpiryStatus,
  getGovernmentIdConfig,
  vaultItemCategory,
  vaultItemSubtitle,
  vaultItemTypeLabel,
} from "@passluma/vault-core";
import { SECURE_NOTE_COLOR_HEX } from "@passluma/ui";

import type { DecryptedUniversalItem } from "../../lib/vault-messages";

export type PersonalSubtype =
  | "name"
  | "email"
  | "phone"
  | "address"
  | "company"
  | "website";

export const PERSONAL_SUBTYPE_ORDER: readonly PersonalSubtype[] = [
  "name",
  "email",
  "phone",
  "address",
  "company",
  "website",
] as const;

export const PERSONAL_SUBTYPE_GROUP_LABELS: Record<PersonalSubtype, string> = {
  name: "NAMES",
  email: "EMAILS",
  phone: "PHONES",
  address: "ADDRESSES",
  company: "COMPANIES",
  website: "WEBSITES",
};

export const NOTE_COLOR_INNER_BG: Record<SecureNoteColor, string | undefined> =
  {
    blue: SECURE_NOTE_COLOR_HEX.blue,
    gray: SECURE_NOTE_COLOR_HEX.gray,
    purple: SECURE_NOTE_COLOR_HEX.purple,
    pink: SECURE_NOTE_COLOR_HEX.pink,
    red: SECURE_NOTE_COLOR_HEX.red,
    brown: SECURE_NOTE_COLOR_HEX.brown,
    green: SECURE_NOTE_COLOR_HEX.green,
    orange: SECURE_NOTE_COLOR_HEX.orange,
    yellow: SECURE_NOTE_COLOR_HEX.yellow,
  };

export function getVaultItemType(plaintext: VaultItemPlaintext): VaultItemType {
  return plaintext.schema === 1 ? "LOGIN" : plaintext.type;
}

export function vaultItemEditHref(item: DecryptedUniversalItem): string {
  const category = vaultItemCategory(getVaultItemType(item.plaintext));
  const id = encodeURIComponent(item.itemId);
  if (category === "logins") return `vault.html#edit=${id}`;
  if (category === "passkeys") return `vault.html#passkey=${id}`;
  return `vault.html#${category}=${id}`;
}

export function getInternalCustomValue(
  fields: readonly CredentialCustomField[] | undefined,
  label: string,
): string {
  return fields?.find((f) => f.label === label)?.value ?? "";
}

export function getPersonalSubtype(
  p: PersonalIdentityRecordPlaintext | AddressRecordPlaintext,
): PersonalSubtype {
  if (p.type === "ADDRESS") return "address";
  const tagged = getInternalCustomValue(p.custom, "_subtype");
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

const MONTHS = [
  "January",
  "February",
  "March",
  "April",
  "May",
  "June",
  "July",
  "August",
  "September",
  "October",
  "November",
  "December",
] as const;

export function formatLongDate(raw: string | undefined): string {
  const trimmed = raw?.trim();
  if (!trimmed) return "";
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(trimmed);
  if (!match) return trimmed;
  const year = Number(match[1]);
  const monthIdx = Number(match[2]) - 1;
  const day = match[3];
  const monthName = MONTHS[monthIdx];
  if (!monthName || !year) return trimmed;
  return `${monthName} ${day} ${year}`;
}

export function formatShortDate(raw: string | undefined): string {
  const trimmed = raw?.trim();
  if (!trimmed) return "";
  const match = /^(\d{4})-(\d{2})-(\d{2})/.exec(trimmed);
  if (!match) return trimmed;
  return `${match[2]}/${match[3]}/${match[1]}`;
}

export function maskCardLast4(cardNumber: string): string {
  const digits = cardNumber.replace(/\D/g, "");
  const last4 = digits.slice(-4);
  return last4 ? `•••• •••• •••• ${last4}` : "••••";
}

export type PopupRowQuickCopy = {
  label: string;
  value: string;
  secret: boolean;
  toast: string;
};

export type PopupRowDisplay = {
  title: string;
  subtitle: string;
  expiredBadge?: boolean;
  quickCopy: PopupRowQuickCopy | null;
};

export function getPopupRowDisplay(
  item: DecryptedUniversalItem,
): PopupRowDisplay {
  const p = item.plaintext;
  const typeLabel = vaultItemTypeLabel(getVaultItemType(p));
  if (p.schema !== 2) {
    return {
      title: p.title || typeLabel,
      subtitle: vaultItemSubtitle(p) || typeLabel,
      quickCopy: null,
    };
  }

  switch (p.type) {
    case "PAYMENT_CARD": {
      const expiry = getCardExpiryStatus(p.expirationMonth, p.expirationYear);
      const masked = maskCardLast4(p.cardNumber);
      return {
        title: p.title || p.cardholderName || typeLabel,
        subtitle: masked,
        expiredBadge: expiry.status === "expired",
        quickCopy: p.cardNumber
          ? {
              label: "card number",
              value: p.cardNumber,
              secret: true,
              toast: "Card number copied to clipboard",
            }
          : null,
      };
    }
    case "BANK_ACCOUNT":
      return {
        title: p.title || p.bankName || typeLabel,
        subtitle: vaultItemSubtitle(p) || p.bankName || typeLabel,
        quickCopy: p.accountNumber
          ? {
              label: "account number",
              value: p.accountNumber,
              secret: true,
              toast: "Account number copied to clipboard",
            }
          : null,
      };
    case "UPI_ACCOUNT":
      return {
        title: p.title || p.accountName || typeLabel,
        subtitle: p.upiId || vaultItemSubtitle(p) || typeLabel,
        quickCopy: p.upiId
          ? {
              label: "UPI ID",
              value: p.upiId,
              secret: false,
              toast: "UPI ID copied to clipboard",
            }
          : null,
      };
    case "SECURE_NOTE": {
      const snippet = p.requireMasterPassword
        ? "••••••••"
        : p.notes.replace(/\s+/g, " ").trim() || "••••••••";
      return {
        title: p.title || typeLabel,
        subtitle: snippet,
        quickCopy: null,
      };
    }
    case "PERSONAL_IDENTITY": {
      const subtype = getPersonalSubtype(p);
      const fullName = [p.firstName, p.middleName, p.lastName]
        .filter(Boolean)
        .join(" ");
      switch (subtype) {
        case "name":
          return {
            title: fullName || p.title || typeLabel,
            subtitle:
              formatShortDate(p.dateOfBirth) ||
              p.displayName ||
              p.emails[0] ||
              "",
            quickCopy: null,
          };
        case "email":
          return {
            title: p.title || "Email",
            subtitle: p.emails[0] || "",
            quickCopy: null,
          };
        case "phone":
          return {
            title: p.title || "Phone",
            subtitle: p.phones[0] || "",
            quickCopy: null,
          };
        case "company":
          return {
            title: p.company || p.title || "Company",
            subtitle: p.jobTitle || "",
            quickCopy: null,
          };
        case "website":
          return {
            title: p.title || "Website",
            subtitle: p.website || "",
            quickCopy: null,
          };
        default:
          return {
            title: p.title || typeLabel,
            subtitle: vaultItemSubtitle(p),
            quickCopy: null,
          };
      }
    }
    case "ADDRESS":
      return {
        title: p.title || p.streetLine1 || "Address",
        subtitle: [p.city, p.postalCode].filter(Boolean).join(", "),
        quickCopy: null,
      };
    case "GOVERNMENT_ID": {
      const docLabel =
        p.customDocumentLabel?.trim() ||
        getGovernmentIdConfig(p.documentType).label;
      return {
        title: p.holderName || p.title || docLabel,
        subtitle: p.documentNumber || docLabel,
        quickCopy: p.documentNumber
          ? {
              label: `${docLabel.toLowerCase()} number`,
              value: p.documentNumber,
              secret: true,
              toast: `${docLabel} number copied to clipboard`,
            }
          : null,
      };
    }
    default:
      return {
        title: p.title || typeLabel,
        subtitle: vaultItemSubtitle(p) || typeLabel,
        quickCopy: null,
      };
  }
}

export type PopupItemGroup = {
  key: string;
  label: string;
  items: DecryptedUniversalItem[];
};

export function groupPopupCategoryItems(
  category: "payments" | "notes" | "personal" | "ids",
  items: readonly DecryptedUniversalItem[],
  noteSortAsc = true,
): PopupItemGroup[] {
  if (category === "notes") {
    const sorted = [...items].sort((a, b) => {
      const cmp = (a.plaintext.title || "").localeCompare(
        b.plaintext.title || "",
        undefined,
        { sensitivity: "base" },
      );
      return noteSortAsc ? cmp : -cmp;
    });
    return sorted.length > 0
      ? [{ key: "notes", label: "Item name", items: sorted }]
      : [];
  }

  if (category === "payments") {
    const order = [
      { key: "PAYMENT_CARD", label: "CARDS" },
      { key: "BANK_ACCOUNT", label: "BANK ACCOUNTS" },
      { key: "UPI_ACCOUNT", label: "UPI" },
    ] as const;
    return order
      .map(({ key, label }) => ({
        key,
        label,
        items: items.filter((item) => getVaultItemType(item.plaintext) === key),
      }))
      .filter((g) => g.items.length > 0);
  }

  if (category === "personal") {
    const buckets = new Map<PersonalSubtype, DecryptedUniversalItem[]>();
    for (const item of items) {
      if (
        item.plaintext.schema === 2 &&
        (item.plaintext.type === "PERSONAL_IDENTITY" ||
          item.plaintext.type === "ADDRESS")
      ) {
        const sub = getPersonalSubtype(item.plaintext);
        const list = buckets.get(sub) ?? [];
        list.push(item);
        buckets.set(sub, list);
      }
    }
    return PERSONAL_SUBTYPE_ORDER.map((sub) => ({
      key: sub,
      label: PERSONAL_SUBTYPE_GROUP_LABELS[sub],
      items: buckets.get(sub) ?? [],
    })).filter((g) => g.items.length > 0);
  }

  // category === "ids": group by uppercase document type label (e.g. PASSPORT)
  const buckets = new Map<
    string,
    { label: string; items: DecryptedUniversalItem[] }
  >();
  for (const item of items) {
    if (
      item.plaintext.schema === 2 &&
      item.plaintext.type === "GOVERNMENT_ID"
    ) {
      const rawLabel =
        item.plaintext.customDocumentLabel?.trim() ||
        getGovernmentIdConfig(item.plaintext.documentType).label;
      const key = rawLabel.toUpperCase();
      const existing = buckets.get(key) ?? { label: key, items: [] };
      existing.items.push(item);
      buckets.set(key, existing);
    }
  }
  return Array.from(buckets.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, group]) => ({ key, label: group.label, items: group.items }));
}
