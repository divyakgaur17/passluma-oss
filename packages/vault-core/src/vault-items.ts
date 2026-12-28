import type {
  CredentialCustomField,
  GovernmentIdDocumentType,
  SecureNoteTemplate,
  VaultItemPlaintext,
  VaultItemType,
} from "@passluma/crypto";
import { getVaultRecordType } from "@passluma/crypto";
import { parseUrlInfo } from "./origin-match.js";

export type VaultCategory =
  | "logins"
  | "passkeys"
  | "payments"
  | "notes"
  | "personal"
  | "ids";

export const CARD_BRANDS = [
  "Visa",
  "Mastercard",
  "American Express",
  "RuPay",
  "Discover",
  "Diners Club",
  "JCB",
  "UnionPay",
  "Maestro",
  "Card",
] as const;
export type CardBrand = (typeof CARD_BRANDS)[number];

/**
 * Detect payment card brand purely locally using IIN/BIN prefix rules.
 * Never makes network requests or sends card digits anywhere.
 */
export function detectCardBrand(rawNumber: string): CardBrand {
  const digits = rawNumber.replace(/\D+/g, "");
  if (!digits) return "Card";

  if (/^4/.test(digits)) return "Visa";
  if (/^3[47]/.test(digits)) return "American Express";

  const first2 = Number(digits.slice(0, 2));
  const first4 = Number(digits.slice(0, 4));
  const first6 = Number(digits.slice(0, 6));

  // RuPay ranges (60, 6521, 6522, 81, 82, 508500-508999)
  if (
    (digits.length >= 6 && first6 >= 508500 && first6 <= 508999) ||
    /^652[12]/.test(digits) ||
    /^60(?:6[1-9]|[7-9]\d)/.test(digits) ||
    /^8[12]/.test(digits)
  ) {
    return "RuPay";
  }

  // Mastercard: 51-55 or 2221-2720
  if (
    (digits.length >= 2 && first2 >= 51 && first2 <= 55) ||
    (digits.length >= 4 && first4 >= 2221 && first4 <= 2720)
  ) {
    return "Mastercard";
  }

  // Discover: 6011, 644-649, 65 (excluding RuPay 6521/6522 above)
  if (
    /^6011/.test(digits) ||
    /^64[4-9]/.test(digits) ||
    /^65/.test(digits)
  ) {
    return "Discover";
  }

  // Diners Club: 300-305, 36, 38-39
  if (/^3(?:0[0-5]|[689])/.test(digits)) return "Diners Club";

  // JCB: 3528-3589
  if (digits.length >= 4 && first4 >= 3528 && first4 <= 3589) return "JCB";

  // UnionPay: 62
  if (/^62/.test(digits)) return "UnionPay";

  // Maestro: 5018, 5020, 5038, 5893, 6304, 6759, 6761-6763
  if (/^(?:5018|5020|5038|5893|6304|6759|676[1-3])/.test(digits)) {
    return "Maestro";
  }

  return "Card";
}

export function isValidLuhn(rawNumber: string): boolean {
  const digits = rawNumber.replace(/\D+/g, "");
  if (digits.length < 8 || digits.length > 19) return false;
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = Number(digits[i]);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum % 10 === 0;
}

export function formatCardNumber(rawNumber: string): string {
  const digits = rawNumber.replace(/\D+/g, "");
  if (!digits) return "";
  if (digits.length === 15 && /^3[47]/.test(digits)) {
    return `${digits.slice(0, 4)} ${digits.slice(4, 10)} ${digits.slice(10)}`;
  }
  return digits.replace(/(.{4})(?=.)/g, "$1 ").trim();
}

export function maskCardNumber(rawNumber: string): string {
  const digits = rawNumber.replace(/\D+/g, "");
  if (digits.length <= 4) return digits ? `•••• ${digits}` : "••••";
  const last4 = digits.slice(-4);
  if (digits.length === 15 && /^3[47]/.test(digits)) {
    return `•••• •••••• •${last4}`;
  }
  return `•••• •••• •••• ${last4}`;
}

export function maskAccountNumber(rawNumber: string): string {
  const trimmed = rawNumber.trim();
  if (!trimmed) return "";
  if (trimmed.length <= 4) return "•".repeat(trimmed.length);
  return `${"•".repeat(Math.min(8, trimmed.length - 4))}${trimmed.slice(-4)}`;
}

export function maskDocumentNumber(
  rawNumber: string,
  documentType?: GovernmentIdDocumentType,
): string {
  const trimmed = rawNumber.trim();
  if (!trimmed) return "";
  const compact = trimmed.replace(/\s+/g, "");
  if (documentType === "aadhaar") {
    const digits = compact.replace(/\D+/g, "");
    if (digits.length >= 4) {
      return `•••• •••• ${digits.slice(-4)}`;
    }
  }
  if (documentType === "ssn") {
    const digits = compact.replace(/\D+/g, "");
    if (digits.length >= 4) {
      return `•••-••-${digits.slice(-4)}`;
    }
  }
  if (compact.length <= 4) return "•".repeat(compact.length);
  return `${"•".repeat(Math.min(8, compact.length - 4))}${compact.slice(-4)}`;
}

export type ExpiryStatusKind = "expired" | "expiring_soon" | "valid" | "none";

export type ExpiryStatus = {
  status: ExpiryStatusKind;
  label: string;
  daysRemaining?: number;
};

export function getCardExpiryStatus(
  month: number,
  year: number,
  now: Date = new Date(),
  soonDays = 60,
): ExpiryStatus {
  if (!Number.isSafeInteger(month) || !Number.isSafeInteger(year)) {
    return { status: "none", label: "" };
  }
  // Card expires at end of its expiration month (UTC).
  const expiryEnd = Date.UTC(year, month, 0, 23, 59, 59, 999);
  const diffDays = Math.ceil((expiryEnd - now.getTime()) / 86_400_000);
  const mm = String(month).padStart(2, "0");
  const formatted = `${mm}/${String(year).slice(-2)}`;
  if (now.getTime() > expiryEnd) {
    return {
      status: "expired",
      label: `Expired (${formatted})`,
      daysRemaining: diffDays,
    };
  }
  if (diffDays <= soonDays) {
    return {
      status: "expiring_soon",
      label: `Expires soon (${formatted})`,
      daysRemaining: diffDays,
    };
  }
  return {
    status: "valid",
    label: `Expires ${formatted}`,
    daysRemaining: diffDays,
  };
}

export function getDateExpiryStatus(
  dateValue: string | undefined,
  soonDays = 90,
  now: Date = new Date(),
): ExpiryStatus {
  if (!dateValue) return { status: "none", label: "" };
  const normalized = /^\d{4}-\d{2}-\d{2}$/.test(dateValue)
    ? `${dateValue}T23:59:59.999Z`
    : dateValue;
  const targetMs = Date.parse(normalized);
  if (Number.isNaN(targetMs)) return { status: "none", label: "" };
  const diffDays = Math.ceil((targetMs - now.getTime()) / 86_400_000);
  const dateLabel = /^\d{4}-\d{2}-\d{2}$/.test(dateValue)
    ? dateValue
    : new Date(targetMs).toISOString().slice(0, 10);
  if (now.getTime() > targetMs) {
    return {
      status: "expired",
      label: `Expired (${dateLabel})`,
      daysRemaining: diffDays,
    };
  }
  if (diffDays <= soonDays) {
    return {
      status: "expiring_soon",
      label:
        diffDays === 0
          ? "Expires today"
          : `Expires in ${diffDays}d (${dateLabel})`,
      daysRemaining: diffDays,
    };
  }
  return {
    status: "valid",
    label: `Expires ${dateLabel}`,
    daysRemaining: diffDays,
  };
}

export type NoteTemplateId =
  | "private_note"
  | "wifi_credential"
  | "software_license"
  | "api_key"
  | "ssh_key"
  | "server_credentials"
  | "database_credentials"
  | "recovery_codes"
  | "custom_secret";

export type NoteTemplateDefinition = {
  id: NoteTemplateId;
  label: string;
  description: string;
  recordType:
    | "SECURE_NOTE"
    | "WIFI_CREDENTIAL"
    | "SOFTWARE_LICENSE"
    | "API_KEY"
    | "SSH_KEY"
    | "CUSTOM_ITEM";
  secureNoteTemplate?: SecureNoteTemplate;
  defaultCustomFields?: CredentialCustomField[];
};

export const NOTE_TEMPLATE_CATALOG: readonly NoteTemplateDefinition[] = [
  {
    id: "private_note",
    label: "Private note",
    description: "General encrypted note with optional custom fields.",
    recordType: "SECURE_NOTE",
    secureNoteTemplate: "private_note",
  },
  {
    id: "wifi_credential",
    label: "Wi-Fi credentials",
    description: "Network SSID, password, security mode, and router details.",
    recordType: "WIFI_CREDENTIAL",
  },
  {
    id: "software_license",
    label: "Software licence",
    description: "Product name, licence key, registered email, and expiry.",
    recordType: "SOFTWARE_LICENSE",
  },
  {
    id: "api_key",
    label: "API key",
    description: "Service name, API key, secret, endpoint, and environment.",
    recordType: "API_KEY",
  },
  {
    id: "ssh_key",
    label: "SSH key",
    description: "Public/private keys, passphrase, fingerprint, and host.",
    recordType: "SSH_KEY",
  },
  {
    id: "server_credentials",
    label: "Server credentials",
    description: "Host, port, username, password, and environment details.",
    recordType: "SECURE_NOTE",
    secureNoteTemplate: "server_credentials",
    defaultCustomFields: [
      { label: "Hostname / IP", value: "", hidden: false },
      { label: "Port", value: "22", hidden: false },
      { label: "Username", value: "", hidden: false },
      { label: "Password", value: "", hidden: true },
      { label: "Environment", value: "", hidden: false },
    ],
  },
  {
    id: "database_credentials",
    label: "Database credentials",
    description: "Engine, host, port, database name, and credentials.",
    recordType: "SECURE_NOTE",
    secureNoteTemplate: "database_credentials",
    defaultCustomFields: [
      { label: "Engine", value: "PostgreSQL", hidden: false },
      { label: "Host", value: "", hidden: false },
      { label: "Port", value: "5432", hidden: false },
      { label: "Database", value: "", hidden: false },
      { label: "Username", value: "", hidden: false },
      { label: "Password", value: "", hidden: true },
      { label: "Connection string", value: "", hidden: true },
    ],
  },
  {
    id: "recovery_codes",
    label: "Recovery codes",
    description: "Masked backup recovery codes for critical accounts.",
    recordType: "SECURE_NOTE",
    secureNoteTemplate: "recovery_codes",
    defaultCustomFields: [
      { label: "Service", value: "", hidden: false },
      { label: "Account", value: "", hidden: false },
      { label: "Recovery codes", value: "", hidden: true },
    ],
  },
  {
    id: "custom_secret",
    label: "Custom secret",
    description: "Flexible custom item with configurable masked fields.",
    recordType: "CUSTOM_ITEM",
    defaultCustomFields: [{ label: "Secret value", value: "", hidden: true }],
  },
] as const;

export type GovernmentIdFieldConfig = {
  type: GovernmentIdDocumentType;
  label: string;
  numberLabel: string;
  numberPlaceholder: string;
  numberHint: string;
  defaultCountry?: string;
  defaultAuthority?: string;
  showExpirationDate: boolean;
  showIssueDate: boolean;
  additionalInfoLabel: string;
  additionalInfoPlaceholder: string;
};

export const GOVERNMENT_ID_CATALOG: readonly GovernmentIdFieldConfig[] = [
  {
    type: "passport",
    label: "Passport",
    numberLabel: "Passport number",
    numberPlaceholder: "e.g. Z1234567",
    numberHint: "Masked by default. Stored locally encrypted.",
    showExpirationDate: true,
    showIssueDate: true,
    additionalInfoLabel: "Nationality & place of issue",
    additionalInfoPlaceholder: "Nationality, place of issue, or book number",
  },
  {
    type: "driving_licence",
    label: "Driving licence",
    numberLabel: "Licence number",
    numberPlaceholder: "e.g. KA01 20220012345",
    numberHint: "Masked by default.",
    showExpirationDate: true,
    showIssueDate: true,
    additionalInfoLabel: "Vehicle classes & state",
    additionalInfoPlaceholder: "e.g. LMV / MCWG, State RTO",
  },
  {
    type: "aadhaar",
    label: "Aadhaar",
    numberLabel: "Aadhaar number",
    numberPlaceholder: "12-digit number",
    numberHint:
      "Masked to last 4 digits by default. Review privacy requirements before storing real identity numbers.",
    defaultCountry: "India",
    defaultAuthority: "UIDAI",
    showExpirationDate: false,
    showIssueDate: true,
    additionalInfoLabel: "VID / Enrollment details",
    additionalInfoPlaceholder: "Optional Virtual ID or registered address note",
  },
  {
    type: "pan_card",
    label: "PAN card",
    numberLabel: "PAN",
    numberPlaceholder: "e.g. ABCDE1234F",
    numberHint: "10-character alphanumeric Permanent Account Number.",
    defaultCountry: "India",
    defaultAuthority: "Income Tax Department",
    showExpirationDate: false,
    showIssueDate: true,
    additionalInfoLabel: "Father’s name / Category",
    additionalInfoPlaceholder: "Optional name on card or tax category",
  },
  {
    type: "voter_id",
    label: "Voter ID",
    numberLabel: "EPIC number",
    numberPlaceholder: "e.g. ABC1234567",
    numberHint: "Electors Photo Identity Card number, masked by default.",
    defaultCountry: "India",
    defaultAuthority: "Election Commission",
    showExpirationDate: false,
    showIssueDate: true,
    additionalInfoLabel: "Constituency & polling station",
    additionalInfoPlaceholder: "Assembly constituency or part number",
  },
  {
    type: "national_id",
    label: "National identity card",
    numberLabel: "National ID number",
    numberPlaceholder: "Identity number",
    numberHint: "Masked by default.",
    showExpirationDate: true,
    showIssueDate: true,
    additionalInfoLabel: "Additional details",
    additionalInfoPlaceholder: "Card series, region, or registry office",
  },
  {
    type: "ssn",
    label: "Social security number",
    numberLabel: "SSN",
    numberPlaceholder: "XXX-XX-XXXX",
    numberHint: "Masked to last 4 digits by default.",
    defaultCountry: "United States",
    defaultAuthority: "Social Security Administration",
    showExpirationDate: false,
    showIssueDate: false,
    additionalInfoLabel: "Additional details",
    additionalInfoPlaceholder: "Optional notes",
  },
  {
    type: "residence_permit",
    label: "Residence permit",
    numberLabel: "Permit number",
    numberPlaceholder: "Permit / visa card number",
    numberHint: "Masked by default.",
    showExpirationDate: true,
    showIssueDate: true,
    additionalInfoLabel: "Permit category & sponsor",
    additionalInfoPlaceholder: "e.g. Work permit, PR card, conditions",
  },
  {
    type: "tax_id",
    label: "Tax identification",
    numberLabel: "Tax ID / TIN",
    numberPlaceholder: "Taxpayer identification number",
    numberHint: "Masked by default.",
    showExpirationDate: false,
    showIssueDate: true,
    additionalInfoLabel: "Tax jurisdiction & filing type",
    additionalInfoPlaceholder: "Individual, business, GSTIN, or EIN notes",
  },
  {
    type: "custom",
    label: "Custom document",
    numberLabel: "Document number",
    numberPlaceholder: "Document identifier",
    numberHint: "Masked by default.",
    showExpirationDate: true,
    showIssueDate: true,
    additionalInfoLabel: "Additional information",
    additionalInfoPlaceholder: "Relevant document metadata",
  },
] as const;

export function getGovernmentIdConfig(
  type: GovernmentIdDocumentType,
): GovernmentIdFieldConfig {
  return (
    GOVERNMENT_ID_CATALOG.find((entry) => entry.type === type) ??
    GOVERNMENT_ID_CATALOG[GOVERNMENT_ID_CATALOG.length - 1]!
  );
}

export function vaultItemCategory(type: VaultItemType): VaultCategory {
  switch (type) {
    case "LOGIN":
      return "logins";
    case "PASSKEY":
      return "passkeys";
    case "PAYMENT_CARD":
    case "BANK_ACCOUNT":
    case "UPI_ACCOUNT":
      return "payments";
    case "SECURE_NOTE":
    case "WIFI_CREDENTIAL":
    case "SSH_KEY":
    case "API_KEY":
    case "SOFTWARE_LICENSE":
    case "CUSTOM_ITEM":
      return "notes";
    case "PERSONAL_IDENTITY":
    case "ADDRESS":
      return "personal";
    case "GOVERNMENT_ID":
      return "ids";
  }
}

export function vaultItemTypeLabel(type: VaultItemType): string {
  switch (type) {
    case "LOGIN":
      return "Login";
    case "PASSKEY":
      return "Passkey";
    case "SECURE_NOTE":
      return "Secure note";
    case "WIFI_CREDENTIAL":
      return "Wi-Fi";
    case "SSH_KEY":
      return "SSH key";
    case "API_KEY":
      return "API key";
    case "SOFTWARE_LICENSE":
      return "Software licence";
    case "CUSTOM_ITEM":
      return "Custom secret";
    case "PAYMENT_CARD":
      return "Payment card";
    case "BANK_ACCOUNT":
      return "Bank account";
    case "UPI_ACCOUNT":
      return "UPI";
    case "PERSONAL_IDENTITY":
      return "Personal profile";
    case "ADDRESS":
      return "Address";
    case "GOVERNMENT_ID":
      return "ID document";
  }
}

/**
 * Returns safe, non-secret display subtitle for list rows, favorites, collections, and search.
 */
export function vaultItemSubtitle(plaintext: VaultItemPlaintext): string {
  const type = getVaultRecordType(plaintext) as VaultItemType;
  switch (type) {
    case "LOGIN": {
      const login = plaintext as Extract<VaultItemPlaintext, { schema: 1 }>;
      const host = parseUrlInfo(login.url).displayLabel;
      return [login.username || login.email, host !== login.title ? host : ""]
        .filter(Boolean)
        .join(" · ");
    }
    case "PASSKEY": {
      const passkey = plaintext as Extract<
        VaultItemPlaintext,
        { type: "PASSKEY" }
      >;
      return [
        passkey.userName || passkey.userDisplayName,
        passkey.rpId !== passkey.title ? passkey.rpId : "",
      ]
        .filter(Boolean)
        .join(" · ");
    }
    case "SECURE_NOTE": {
      const note = plaintext as Extract<
        VaultItemPlaintext,
        { type: "SECURE_NOTE" }
      >;
      if (!note.template || note.template === "private_note") {
        return "Secure note";
      }
      const def = NOTE_TEMPLATE_CATALOG.find(
        (entry) => entry.secureNoteTemplate === note.template,
      );
      return def?.label ?? "Secure note";
    }
    case "WIFI_CREDENTIAL": {
      const wifi = plaintext as Extract<
        VaultItemPlaintext,
        { type: "WIFI_CREDENTIAL" }
      >;
      return [wifi.ssid, wifi.securityType].filter(Boolean).join(" · ");
    }
    case "SSH_KEY": {
      const ssh = plaintext as Extract<VaultItemPlaintext, { type: "SSH_KEY" }>;
      return [ssh.keyType || "SSH key", ssh.host].filter(Boolean).join(" · ");
    }
    case "API_KEY": {
      const api = plaintext as Extract<VaultItemPlaintext, { type: "API_KEY" }>;
      return [api.service, api.environment].filter(Boolean).join(" · ");
    }
    case "SOFTWARE_LICENSE": {
      const lic = plaintext as Extract<
        VaultItemPlaintext,
        { type: "SOFTWARE_LICENSE" }
      >;
      return [lic.productName, lic.version ? `v${lic.version}` : ""]
        .filter(Boolean)
        .join(" · ");
    }
    case "CUSTOM_ITEM": {
      const custom = plaintext as Extract<
        VaultItemPlaintext,
        { type: "CUSTOM_ITEM" }
      >;
      return custom.category || "Custom secret";
    }
    case "PAYMENT_CARD": {
      const card = plaintext as Extract<
        VaultItemPlaintext,
        { type: "PAYMENT_CARD" }
      >;
      const brand = card.cardBrand || detectCardBrand(card.cardNumber);
      return `${brand} · ${maskCardNumber(card.cardNumber)}`;
    }
    case "BANK_ACCOUNT": {
      const bank = plaintext as Extract<
        VaultItemPlaintext,
        { type: "BANK_ACCOUNT" }
      >;
      return [bank.bankName, maskAccountNumber(bank.accountNumber)]
        .filter(Boolean)
        .join(" · ");
    }
    case "UPI_ACCOUNT": {
      const upi = plaintext as Extract<
        VaultItemPlaintext,
        { type: "UPI_ACCOUNT" }
      >;
      return [upi.upiId, upi.bankName].filter(Boolean).join(" · ");
    }
    case "PERSONAL_IDENTITY": {
      const id = plaintext as Extract<
        VaultItemPlaintext,
        { type: "PERSONAL_IDENTITY" }
      >;
      const fullName = [id.firstName, id.middleName, id.lastName]
        .filter(Boolean)
        .join(" ");
      return [
        id.profileType === "business" ? "Business" : "Personal",
        id.displayName || fullName,
        id.emails[0],
      ]
        .filter(Boolean)
        .join(" · ");
    }
    case "ADDRESS": {
      const addr = plaintext as Extract<VaultItemPlaintext, { type: "ADDRESS" }>;
      return [addr.streetLine1, addr.city, addr.country]
        .filter(Boolean)
        .join(", ");
    }
    case "GOVERNMENT_ID": {
      const gov = plaintext as Extract<
        VaultItemPlaintext,
        { type: "GOVERNMENT_ID" }
      >;
      const docLabel =
        gov.documentType === "custom" && gov.customDocumentLabel
          ? gov.customDocumentLabel
          : getGovernmentIdConfig(gov.documentType).label;
      return [docLabel, maskDocumentNumber(gov.documentNumber, gov.documentType)]
        .filter(Boolean)
        .join(" · ");
    }
  }
}

export type PersonalContactKind = "email" | "phone" | "name";
export type RegistrationContactScope =
  | PersonalContactKind
  | "emailOrPhone"
  | "firstName"
  | "lastName";

export type PersonalContactEntry = {
  itemId: string;
  editToken: string;
  kind: PersonalContactKind;
  value: string;
  label: string;
};

function customFieldValue(
  custom: readonly CredentialCustomField[] | undefined,
  label: string,
): string {
  return (
    custom?.find((entry) => entry.label === label)?.value.trim() ?? ""
  );
}

/**
 * Extracts non-trashed Personal Info name, email, and phone suggestions for forms.
 */
export function extractPersonalContactOptions<
  T extends {
    itemId: string;
    editToken: string;
    plaintext: VaultItemPlaintext;
  },
>(records: readonly T[], scope: RegistrationContactScope): PersonalContactEntry[] {
  const names: PersonalContactEntry[] = [];
  const emails: PersonalContactEntry[] = [];
  const phones: PersonalContactEntry[] = [];
  const seenNames = new Set<string>();
  const seenEmails = new Set<string>();
  const seenPhones = new Set<string>();
  const includeName =
    scope === "name" || scope === "firstName" || scope === "lastName";
  const includeEmail = scope === "email" || scope === "emailOrPhone";
  const includePhone = scope === "phone" || scope === "emailOrPhone";

  const pickNameValue = (
    firstName: string,
    middleName: string | undefined,
    lastName: string,
    displayName: string | undefined,
  ): string => {
    const first = firstName.trim();
    const middle = middleName?.trim() ?? "";
    const last = lastName.trim();
    const full = [first, middle, last].filter(Boolean).join(" ") || (displayName?.trim() ?? "");
    if (!full) return "";
    if (scope === "firstName") return first || full.split(/\s+/)[0] || "";
    if (scope === "lastName") {
      if (last) return last;
      const parts = full.split(/\s+/);
      return parts.length > 1 ? (parts[parts.length - 1] ?? "") : "";
    }
    return full;
  };
  const defaultNameLabel =
    scope === "firstName"
      ? "First name"
      : scope === "lastName"
        ? "Last name"
        : "Name";

  for (const record of records) {
    const p = record.plaintext;
    if (p.schema !== 2 || p.trashedAt) continue;

    if (p.type === "PERSONAL_IDENTITY") {
      if (includeName) {
        const value = pickNameValue(
          p.firstName,
          p.middleName,
          p.lastName,
          p.displayName,
        );
        if (value) {
          const key = value.toLowerCase();
          if (!seenNames.has(key)) {
            seenNames.add(key);
            const title = p.title.trim();
            const label =
              title &&
              title.toLowerCase() !== key &&
              title.toLowerCase() !== "name"
                ? title
                : defaultNameLabel;
            names.push({
              itemId: record.itemId,
              editToken: record.editToken,
              kind: "name",
              value,
              label,
            });
          }
        }
      }
      if (includeEmail) {
        const emailType = customFieldValue(p.custom, "Email type");
        const title = p.title.trim();
        for (const raw of p.emails) {
          const value = raw.trim();
          if (!value) continue;
          const key = value.toLowerCase();
          if (seenEmails.has(key)) continue;
          seenEmails.add(key);
          let label = "Email";
          if (
            title &&
            title.toLowerCase() !== key &&
            title.toLowerCase() !== "email"
          ) {
            label = emailType ? `${title} (${emailType})` : title;
          } else if (emailType && emailType.toLowerCase() !== "personal") {
            label = `Email (${emailType})`;
          }
          emails.push({
            itemId: record.itemId,
            editToken: record.editToken,
            kind: "email",
            value,
            label,
          });
        }
      }
      if (includePhone) {
        const countryRaw = customFieldValue(p.custom, "Country code");
        const dialMatch =
          countryRaw.match(/\(\s*(\+[\d-]+)\s*\)/) ??
          countryRaw.match(/^(\+[\d-]+)$/);
        const dial = dialMatch?.[1] ?? "";
        const phoneType = customFieldValue(p.custom, "Phone type");
        const title = p.title.trim();
        for (const raw of p.phones) {
          const trimmed = raw.trim();
          if (!trimmed) continue;
          const value =
            trimmed.startsWith("+") || !dial ? trimmed : `${dial} ${trimmed}`;
          const key = value.replace(/[^\d+]/g, "") || value.toLowerCase();
          if (seenPhones.has(key)) continue;
          seenPhones.add(key);
          let label = phoneType ? `Phone (${phoneType})` : "Phone";
          if (
            title &&
            title !== trimmed &&
            title !== value &&
            title.toLowerCase() !== "phone"
          ) {
            label = phoneType ? `${title} (${phoneType})` : title;
          }
          phones.push({
            itemId: record.itemId,
            editToken: record.editToken,
            kind: "phone",
            value,
            label,
          });
        }
      }
    } else if (p.type === "ADDRESS") {
      if (includeName) {
        const recipient = p.recipientName?.trim() ?? "";
        const value = recipient ? pickNameValue("", undefined, "", recipient) : "";
        if (value) {
          const key = value.toLowerCase();
          if (!seenNames.has(key)) {
            seenNames.add(key);
            const title = p.title.trim();
            names.push({
              itemId: record.itemId,
              editToken: record.editToken,
              kind: "name",
              value,
              label:
                title && title.toLowerCase() !== key
                  ? `${title} (Address)`
                  : defaultNameLabel,
            });
          }
        }
      }
      if (includePhone) {
        const value = p.phone?.trim() ?? "";
        if (!value) continue;
        const key = value.replace(/[^\d+]/g, "") || value.toLowerCase();
        if (seenPhones.has(key)) continue;
        seenPhones.add(key);
        const title = p.title.trim();
        phones.push({
          itemId: record.itemId,
          editToken: record.editToken,
          kind: "phone",
          value,
          label: title && title !== value ? `${title} (Address)` : "Phone",
        });
      }
    }
  }

  return [...names, ...emails, ...phones];
}
