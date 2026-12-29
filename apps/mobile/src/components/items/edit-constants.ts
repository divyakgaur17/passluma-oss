import type { GovernmentIdDocumentType } from "@passluma/crypto";
import { GOVERNMENT_ID_CATALOG } from "@passluma/vault-core";
import type { PersonalSubtype } from "../../lib/vault-helpers";

export type EditorKind =
  | "login"
  | "note"
  | "card"
  | "bank"
  | "upi"
  | "id"
  | "personal"
  | "address"
  | "wifi";

export const VALID_KINDS = new Set<EditorKind>([
  "login",
  "note",
  "card",
  "bank",
  "upi",
  "id",
  "personal",
  "address",
  "wifi",
]);

export const VALID_DOC_TYPES = new Set<GovernmentIdDocumentType>(
  GOVERNMENT_ID_CATALOG.map((d) => d.type),
);

export const VALID_PERSONAL_SUBTYPES = new Set<PersonalSubtype>([
  "name",
  "email",
  "phone",
  "address",
  "company",
  "website",
]);

export const MAX_NOTE_CHARS = 16384;

export const STRENGTH_BAR = [
  { width: "20%", color: "#F06A6A", label: "Very weak password" },
  { width: "35%", color: "#F06A6A", label: "Weak password" },
  { width: "55%", color: "#E8A252", label: "Fair password" },
  { width: "78%", color: "#E8A252", label: "Good password" },
  { width: "100%", color: "#5CC98B", label: "Strong password" },
] as const;

export const PERSONAL_MANAGED_CUSTOM_KEYS = new Set([
  "_subtype",
  "Title",
  "Place of birth",
  "Email type",
  "Country code",
  "Phone type",
]);

export const ADDRESS_MANAGED_CUSTOM_KEYS = new Set([
  "Building",
  "Floor",
  "Door code",
]);

export function isValidOptionalCalendarDate(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return false;
  const [y, m, d] = trimmed.split("-").map(Number) as [number, number, number];
  const check = new Date(Date.UTC(y, m - 1, d));
  return (
    check.getUTCFullYear() === y &&
    check.getUTCMonth() === m - 1 &&
    check.getUTCDate() === d
  );
}
