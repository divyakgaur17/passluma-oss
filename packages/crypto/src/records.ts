import {
  validateVaultAttachmentRefs,
  type VaultAttachmentRefV1,
} from "./attachments.js";
import {
  assertExactKeys,
  assertNonEmptyText,
  assertPlaintextBounds,
  fromBase64Url,
} from "./encoding.js";

export const VAULT_READER_PROTOCOL_VERSION = 2 as const;
export const MAX_RECORD_CUSTOM_FIELDS = 20;
export const MAX_RECORD_COLLECTIONS = 20;
export const MAX_ITEM_PASSWORD_HISTORY = 5;
export const MAX_GENERATED_PASSWORD_HISTORY = 20;
export const VAULT_SETTINGS_ITEM_ID = "sys_vault_settings";
export const MAX_IDENTITY_CONTACTS = 10;

export const SECURE_NOTE_TEMPLATES = [
  "private_note",
  "server_credentials",
  "database_credentials",
  "recovery_codes",
  "custom_secret",
] as const;
export type SecureNoteTemplate = (typeof SECURE_NOTE_TEMPLATES)[number];

export const SECURE_NOTE_COLORS = [
  "blue",
  "gray",
  "purple",
  "pink",
  "red",
  "brown",
  "green",
  "orange",
  "yellow",
] as const;
export type SecureNoteColor = (typeof SECURE_NOTE_COLORS)[number];

export const WIFI_SECURITY_TYPES = [
  "WPA3",
  "WPA2",
  "WPA",
  "WEP",
  "OPEN",
  "OTHER",
] as const;
export type WifiSecurityType = (typeof WIFI_SECURITY_TYPES)[number];

export const PAYMENT_CARD_TYPES = [
  "credit",
  "debit",
  "prepaid",
  "other",
] as const;
export type PaymentCardType = (typeof PAYMENT_CARD_TYPES)[number];

export const BANK_ACCOUNT_TYPES = [
  "checking",
  "savings",
  "current",
  "business",
  "other",
] as const;
export type BankAccountType = (typeof BANK_ACCOUNT_TYPES)[number];

export const PERSONAL_PROFILE_TYPES = ["personal", "business"] as const;
export type PersonalProfileType = (typeof PERSONAL_PROFILE_TYPES)[number];

export const ADDRESS_TYPES = [
  "residential",
  "office",
  "shipping",
  "billing",
  "other",
] as const;
export type AddressType = (typeof ADDRESS_TYPES)[number];

export const GOVERNMENT_ID_DOCUMENT_TYPES = [
  "passport",
  "driving_licence",
  "aadhaar",
  "pan_card",
  "voter_id",
  "national_id",
  "ssn",
  "residence_permit",
  "tax_id",
  "custom",
] as const;
export type GovernmentIdDocumentType =
  (typeof GOVERNMENT_ID_DOCUMENT_TYPES)[number];

export const PASSKEY_COSE_ALGORITHMS = [-7, -257] as const;
export type PasskeyCoseAlgorithm = (typeof PASSKEY_COSE_ALGORITHMS)[number];

export const PASSKEY_TRANSPORTS = [
  "internal",
  "hybrid",
  "usb",
  "nfc",
  "ble",
  "smart-card",
] as const;
export type PasskeyTransport = (typeof PASSKEY_TRANSPORTS)[number];

export const VAULT_ITEM_TYPES = [
  "LOGIN",
  "PASSKEY",
  "SECURE_NOTE",
  "PAYMENT_CARD",
  "BANK_ACCOUNT",
  "UPI_ACCOUNT",
  "PERSONAL_IDENTITY",
  "ADDRESS",
  "GOVERNMENT_ID",
  "WIFI_CREDENTIAL",
  "SSH_KEY",
  "API_KEY",
  "SOFTWARE_LICENSE",
  "CUSTOM_ITEM",
] as const;
export type VaultItemType = (typeof VAULT_ITEM_TYPES)[number];

export type VaultRecordType = VaultItemType | "COLLECTION" | "VAULT_SETTINGS";

export type CredentialCustomField = {
  label: string;
  value: string;
  hidden?: boolean;
};

export type CredentialRecordPlaintext = {
  schema: 1;
  title: string;
  url: string;
  username: string;
  password: string;
  notes: string;
  favorite: boolean;
  custom: CredentialCustomField[];
  updatedAt: string;
  email?: string | undefined;
  alternateUsername?: string | undefined;
  additionalUrls?: string[] | undefined;
  onlyAutofillAddedWebsites?: boolean | undefined;
  collections?: string[] | undefined;
  totp?: string | undefined;
  collectionIds?: string[] | undefined;
  createdAt?: string | undefined;
  trashedAt?: string | undefined;
  passwordChangedAt?: string | undefined;
  passwordHistory?: string[] | undefined;
  lastUsedAt?: string | undefined;
  attachments?: VaultAttachmentRefV1[] | undefined;
};

export type VaultItemCommonV2 = {
  schema: 2;
  title: string;
  notes: string;
  favorite: boolean;
  custom: CredentialCustomField[];
  collectionIds?: string[];
  createdAt: string;
  updatedAt: string;
  trashedAt?: string;
  lastUsedAt?: string;
  attachments?: VaultAttachmentRefV1[];
};

export type SecureNoteRecordPlaintext = VaultItemCommonV2 & {
  type: "SECURE_NOTE";
  template?: SecureNoteTemplate;
  color?: SecureNoteColor;
  requireMasterPassword?: boolean;
};

export type WifiCredentialRecordPlaintext = VaultItemCommonV2 & {
  type: "WIFI_CREDENTIAL";
  ssid: string;
  password: string;
  securityType: WifiSecurityType;
  hiddenNetwork?: boolean;
  routerUrl?: string;
  routerUsername?: string;
  routerPassword?: string;
};

export type SshKeyRecordPlaintext = VaultItemCommonV2 & {
  type: "SSH_KEY";
  publicKey: string;
  privateKey: string;
  passphrase?: string;
  fingerprint?: string;
  keyType?: string;
  host?: string;
  username?: string;
};

export type ApiKeyRecordPlaintext = VaultItemCommonV2 & {
  type: "API_KEY";
  service: string;
  apiKey: string;
  apiSecret?: string;
  endpoint?: string;
  environment?: string;
  expiresAt?: string;
};

export type SoftwareLicenseRecordPlaintext = VaultItemCommonV2 & {
  type: "SOFTWARE_LICENSE";
  productName: string;
  licenseKey: string;
  version?: string;
  licensedTo?: string;
  registeredEmail?: string;
  purchaseDate?: string;
  expiresAt?: string;
  website?: string;
};

export type CustomItemRecordPlaintext = VaultItemCommonV2 & {
  type: "CUSTOM_ITEM";
  category?: string;
};

export type PaymentCardRecordPlaintext = VaultItemCommonV2 & {
  type: "PAYMENT_CARD";
  cardholderName: string;
  cardNumber: string;
  expirationMonth: number;
  expirationYear: number;
  cardType: PaymentCardType;
  cardBrand?: string;
  billingAddress?: string;
};

export type BankAccountRecordPlaintext = VaultItemCommonV2 & {
  type: "BANK_ACCOUNT";
  accountHolderName: string;
  bankName: string;
  accountNumber: string;
  accountType: BankAccountType;
  ifsc?: string;
  swiftBic?: string;
  iban?: string;
  branchDetails?: string;
};

export type UpiAccountRecordPlaintext = VaultItemCommonV2 & {
  type: "UPI_ACCOUNT";
  accountName: string;
  upiId: string;
  bankName?: string;
};

export type PersonalIdentityRecordPlaintext = VaultItemCommonV2 & {
  type: "PERSONAL_IDENTITY";
  profileType: PersonalProfileType;
  firstName: string;
  middleName?: string;
  lastName: string;
  displayName?: string;
  dateOfBirth?: string;
  emails: string[];
  phones: string[];
  company?: string;
  jobTitle?: string;
  website?: string;
  residentialAddress?: string;
  officeAddress?: string;
  city?: string;
  state?: string;
  postalCode?: string;
  country?: string;
};

export type AddressRecordPlaintext = VaultItemCommonV2 & {
  type: "ADDRESS";
  addressType: AddressType;
  recipientName?: string;
  streetLine1: string;
  streetLine2?: string;
  city?: string;
  state?: string;
  postalCode?: string;
  country?: string;
  phone?: string;
};

export type GovernmentIdRecordPlaintext = VaultItemCommonV2 & {
  type: "GOVERNMENT_ID";
  documentType: GovernmentIdDocumentType;
  customDocumentLabel?: string;
  documentNumber: string;
  holderName: string;
  issuingAuthority?: string;
  country?: string;
  issueDate?: string;
  expirationDate?: string;
  additionalInfo?: string;
};

export type PasskeyRecordPlaintext = VaultItemCommonV2 & {
  type: "PASSKEY";
  credentialId: string;
  rpId: string;
  rpName: string;
  origin?: string;
  userHandle: string;
  userName: string;
  userDisplayName: string;
  algorithm: PasskeyCoseAlgorithm;
  privateKeyPkcs8: string;
  publicKeySpki: string;
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
  discoverable: boolean;
  transports?: PasskeyTransport[];
  aaguid?: string;
};

export type CollectionRecordPlaintext = {
  schema: 2;
  type: "COLLECTION";
  title: string;
  description?: string;
  createdAt: string;
  updatedAt: string;
};

export type SyncedVaultPreferences = {
  theme: "light" | "dark" | "system";
  autoLockMinutes: 0 | 1 | 5 | 15 | 30 | 60;
  clipboardClearSeconds: 0 | 15 | 30 | 60;
  pinnedExtension?: boolean;
  historyRetentionLimit: 0 | 5 | 10 | 20 | 50;
  passwordMaxAgeDays: 0 | 90 | 180 | 365;
  passkeysEnabled: boolean;
  showRichIcons?: boolean;
};

export type VaultSettingsRecordPlaintext = {
  schema: 2;
  type: "VAULT_SETTINGS";
  preferences?: SyncedVaultPreferences;
  generatedPasswords?: string[];
  createdAt: string;
  updatedAt: string;
};

export type TypedVaultItemPlaintext =
  | PasskeyRecordPlaintext
  | SecureNoteRecordPlaintext
  | WifiCredentialRecordPlaintext
  | SshKeyRecordPlaintext
  | ApiKeyRecordPlaintext
  | SoftwareLicenseRecordPlaintext
  | CustomItemRecordPlaintext
  | PaymentCardRecordPlaintext
  | BankAccountRecordPlaintext
  | UpiAccountRecordPlaintext
  | PersonalIdentityRecordPlaintext
  | AddressRecordPlaintext
  | GovernmentIdRecordPlaintext;

export type VaultItemPlaintext =
  | CredentialRecordPlaintext
  | TypedVaultItemPlaintext;

export type VaultRecordPlaintext =
  | VaultItemPlaintext
  | CollectionRecordPlaintext
  | VaultSettingsRecordPlaintext;

export class UnsupportedVaultRecordError extends Error {
  constructor() {
    super("Unsupported vault item type or schema");
    this.name = "UnsupportedVaultRecordError";
  }
}

export function validateItemIdFormat(itemId: unknown): string {
  if (typeof itemId !== "string" || !/^[A-Za-z0-9_-]{8,128}$/.test(itemId)) {
    throw new Error("Invalid itemId");
  }
  return itemId;
}

function validateCustomFields(value: unknown): CredentialCustomField[] {
  if (!Array.isArray(value) || value.length > MAX_RECORD_CUSTOM_FIELDS) {
    throw new Error("Invalid custom fields");
  }
  return value.map((entry, index) => {
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      throw new Error(`Invalid custom field ${index}`);
    }
    const item = entry as Record<string, unknown>;
    assertExactKeys(item, ["label", "value", "hidden"], `custom[${index}]`);
    const label = assertPlaintextBounds(item.label, 128, "custom label");
    const fieldValue = assertPlaintextBounds(item.value, 2048, "custom value");
    if (item.hidden !== undefined && typeof item.hidden !== "boolean") {
      throw new Error("Invalid custom hidden flag");
    }
    return item.hidden === undefined
      ? { label, value: fieldValue }
      : { label, value: fieldValue, hidden: item.hidden };
  });
}

function validateItemDate(value: unknown, label: string): string {
  const date = assertNonEmptyText(value, 64, label);
  if (Number.isNaN(Date.parse(date))) {
    throw new Error("Invalid vault item timestamp");
  }
  return date;
}

function validateOptionalCalendarDate(
  value: unknown,
  label: string,
): string | undefined {
  if (value === undefined) return undefined;
  const text = assertPlaintextBounds(value, 64, label);
  if (!text) return undefined;
  if (
    !/^\d{4}-\d{2}-\d{2}$/.test(text) &&
    Number.isNaN(Date.parse(text))
  ) {
    throw new Error(`Invalid ${label}`);
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(text)) {
    const [y, m, d] = text.split("-").map(Number) as [number, number, number];
    const check = new Date(Date.UTC(y, m - 1, d));
    if (
      check.getUTCFullYear() !== y ||
      check.getUTCMonth() !== m - 1 ||
      check.getUTCDate() !== d
    ) {
      throw new Error(`Invalid ${label}`);
    }
  }
  return text;
}

function validateOptionalText(
  value: unknown,
  maxBytes: number,
  label: string,
): string | undefined {
  if (value === undefined) return undefined;
  return assertPlaintextBounds(value, maxBytes, label);
}

function validateStringArray(
  value: unknown,
  maxItems: number,
  maxBytes: number,
  label: string,
): string[] {
  if (!Array.isArray(value) || value.length > maxItems) {
    throw new Error(`Invalid ${label}`);
  }
  return value.map((entry) => assertPlaintextBounds(entry, maxBytes, label));
}

function validateCollectionIds(value: unknown): string[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > MAX_RECORD_COLLECTIONS) {
    throw new Error("Invalid collectionIds");
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const entry of value) {
    const id = validateItemIdFormat(entry);
    if (!seen.has(id)) {
      seen.add(id);
      out.push(id);
    }
  }
  return out;
}

function validateEnum<T extends string | number>(
  value: unknown,
  allowed: readonly T[],
  label: string,
): T {
  if (
    (typeof value !== "string" && typeof value !== "number") ||
    !allowed.includes(value as T)
  ) {
    throw new Error(`Invalid ${label}`);
  }
  return value as T;
}

const COMMON_V2_KEYS = [
  "schema",
  "type",
  "title",
  "notes",
  "favorite",
  "custom",
  "collectionIds",
  "createdAt",
  "updatedAt",
  "trashedAt",
  "lastUsedAt",
  "attachments",
] as const;

function validateCommonV2(
  item: Record<string, unknown>,
  label: string,
): VaultItemCommonV2 {
  const title = assertPlaintextBounds(item.title, 256, "title");
  if (!title.trim() || typeof item.favorite !== "boolean") {
    throw new Error(`Invalid ${label} title or favorite flag`);
  }
  const collectionIds = validateCollectionIds(item.collectionIds);
  const attachments = validateVaultAttachmentRefs(item.attachments);
  return {
    schema: 2,
    title,
    notes: assertPlaintextBounds(item.notes, 16384, "notes"),
    favorite: item.favorite,
    custom: validateCustomFields(item.custom),
    ...(collectionIds !== undefined ? { collectionIds } : {}),
    createdAt: validateItemDate(item.createdAt, "createdAt"),
    updatedAt: validateItemDate(item.updatedAt, "updatedAt"),
    ...(item.trashedAt === undefined
      ? {}
      : { trashedAt: validateItemDate(item.trashedAt, "trashedAt") }),
    ...(item.lastUsedAt === undefined
      ? {}
      : { lastUsedAt: validateItemDate(item.lastUsedAt, "lastUsedAt") }),
    ...(attachments !== undefined ? { attachments } : {}),
  };
}

export function validateCredentialPlaintext(
  value: unknown,
  allowV2Fields = true,
): CredentialRecordPlaintext {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid credential record");
  }
  const obj = value as Record<string, unknown>;
  const allowedKeys = allowV2Fields
    ? ([
        "schema",
        "title",
        "url",
        "username",
        "password",
        "notes",
        "favorite",
        "custom",
        "updatedAt",
        "email",
        "alternateUsername",
        "additionalUrls",
        "onlyAutofillAddedWebsites",
        "collections",
        "totp",
        "collectionIds",
        "createdAt",
        "trashedAt",
        "passwordChangedAt",
        "passwordHistory",
        "lastUsedAt",
        "attachments",
      ] as const)
    : ([
        "schema",
        "title",
        "url",
        "username",
        "password",
        "notes",
        "favorite",
        "custom",
        "updatedAt",
        "email",
        "alternateUsername",
        "additionalUrls",
        "onlyAutofillAddedWebsites",
        "collections",
        "totp",
      ] as const);
  assertExactKeys(obj, allowedKeys, "credentialRecord");
  if (obj.schema !== 1) {
    throw new Error("Unsupported credential schema");
  }
  const title = assertPlaintextBounds(obj.title, 256, "title");
  const url = assertPlaintextBounds(obj.url, 2048, "url");
  const username = assertPlaintextBounds(obj.username, 512, "username");
  const password = assertPlaintextBounds(obj.password, 4096, "password");
  const notes = assertPlaintextBounds(obj.notes, 16384, "notes");
  if (typeof obj.favorite !== "boolean") {
    throw new Error("Invalid favorite flag");
  }
  const custom = validateCustomFields(obj.custom);
  const updatedAt = validateItemDate(obj.updatedAt, "updatedAt");
  const collectionIds = validateCollectionIds(obj.collectionIds);
  const attachments = validateVaultAttachmentRefs(obj.attachments);
  return {
    schema: 1,
    title,
    url,
    username,
    password,
    notes,
    favorite: obj.favorite,
    custom,
    updatedAt,
    ...(obj.email === undefined
      ? {}
      : { email: assertPlaintextBounds(obj.email, 512, "email") }),
    ...(obj.alternateUsername === undefined
      ? {}
      : {
          alternateUsername: assertPlaintextBounds(
            obj.alternateUsername,
            512,
            "alternate username",
          ),
        }),
    ...(obj.additionalUrls === undefined
      ? {}
      : {
          additionalUrls: validateStringArray(
            obj.additionalUrls,
            20,
            2048,
            "additional website",
          ),
        }),
    ...(obj.onlyAutofillAddedWebsites === undefined
      ? {}
      : (() => {
          if (typeof obj.onlyAutofillAddedWebsites !== "boolean") {
            throw new Error("Invalid onlyAutofillAddedWebsites flag");
          }
          return { onlyAutofillAddedWebsites: obj.onlyAutofillAddedWebsites };
        })()),
    ...(obj.collections === undefined
      ? {}
      : {
          collections: validateStringArray(
            obj.collections,
            20,
            128,
            "collection",
          ),
        }),
    ...(obj.totp === undefined
      ? {}
      : { totp: assertPlaintextBounds(obj.totp, 2048, "authenticator key") }),
    ...(collectionIds === undefined ? {} : { collectionIds }),
    ...(obj.createdAt === undefined
      ? {}
      : { createdAt: validateItemDate(obj.createdAt, "createdAt") }),
    ...(obj.trashedAt === undefined
      ? {}
      : { trashedAt: validateItemDate(obj.trashedAt, "trashedAt") }),
    ...(obj.passwordChangedAt === undefined
      ? {}
      : {
          passwordChangedAt: validateItemDate(
            obj.passwordChangedAt,
            "passwordChangedAt",
          ),
        }),
    ...(obj.passwordHistory === undefined
      ? {}
      : {
          passwordHistory: validateStringArray(
            obj.passwordHistory,
            MAX_ITEM_PASSWORD_HISTORY,
            4096,
            "passwordHistory",
          ),
        }),
    ...(obj.lastUsedAt === undefined
      ? {}
      : { lastUsedAt: validateItemDate(obj.lastUsedAt, "lastUsedAt") }),
    ...(attachments === undefined ? {} : { attachments }),
  };
}

export function validateVaultRecordPlaintext(
  value: unknown,
): VaultRecordPlaintext {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid vault record");
  }
  const item = value as Record<string, unknown>;
  if (item.schema === 1) return validateCredentialPlaintext(item);
  if (
    !Number.isSafeInteger(item.schema) ||
    (item.schema === 2 && typeof item.type !== "string")
  ) {
    throw new Error("Invalid vault record schema");
  }
  if (item.schema !== 2) {
    throw new UnsupportedVaultRecordError();
  }

  switch (item.type) {
    case "SECURE_NOTE": {
      assertExactKeys(
        item,
        [...COMMON_V2_KEYS, "template", "color", "requireMasterPassword"],
        "secureNoteRecord",
      );
      const common = validateCommonV2(item, "secure note");
      const template =
        item.template === undefined
          ? undefined
          : validateEnum(item.template, SECURE_NOTE_TEMPLATES, "template");
      const color =
        item.color === undefined
          ? undefined
          : validateEnum(item.color, SECURE_NOTE_COLORS, "color");
      if (
        item.requireMasterPassword !== undefined &&
        typeof item.requireMasterPassword !== "boolean"
      ) {
        throw new Error("Invalid requireMasterPassword flag");
      }
      return {
        ...common,
        type: "SECURE_NOTE",
        ...(template !== undefined ? { template } : {}),
        ...(color !== undefined ? { color } : {}),
        ...(item.requireMasterPassword !== undefined
          ? { requireMasterPassword: item.requireMasterPassword }
          : {}),
      };
    }

    case "WIFI_CREDENTIAL": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "ssid",
          "password",
          "securityType",
          "hiddenNetwork",
          "routerUrl",
          "routerUsername",
          "routerPassword",
        ],
        "wifiCredentialRecord",
      );
      const common = validateCommonV2(item, "Wi-Fi credential");
      if (
        item.hiddenNetwork !== undefined &&
        typeof item.hiddenNetwork !== "boolean"
      ) {
        throw new Error("Invalid hiddenNetwork flag");
      }
      const routerUrl = validateOptionalText(item.routerUrl, 2048, "routerUrl");
      const routerUsername = validateOptionalText(
        item.routerUsername,
        512,
        "routerUsername",
      );
      const routerPassword = validateOptionalText(
        item.routerPassword,
        4096,
        "routerPassword",
      );
      return {
        ...common,
        type: "WIFI_CREDENTIAL",
        ssid: assertPlaintextBounds(item.ssid, 256, "ssid"),
        password: assertPlaintextBounds(item.password, 4096, "password"),
        securityType: validateEnum(
          item.securityType,
          WIFI_SECURITY_TYPES,
          "securityType",
        ),
        ...(item.hiddenNetwork !== undefined
          ? { hiddenNetwork: item.hiddenNetwork }
          : {}),
        ...(routerUrl !== undefined ? { routerUrl } : {}),
        ...(routerUsername !== undefined ? { routerUsername } : {}),
        ...(routerPassword !== undefined ? { routerPassword } : {}),
      };
    }

    case "SSH_KEY": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "publicKey",
          "privateKey",
          "passphrase",
          "fingerprint",
          "keyType",
          "host",
          "username",
        ],
        "sshKeyRecord",
      );
      const common = validateCommonV2(item, "SSH key");
      const passphrase = validateOptionalText(
        item.passphrase,
        4096,
        "passphrase",
      );
      const fingerprint = validateOptionalText(
        item.fingerprint,
        256,
        "fingerprint",
      );
      const keyType = validateOptionalText(item.keyType, 64, "keyType");
      const host = validateOptionalText(item.host, 512, "host");
      const username = validateOptionalText(item.username, 512, "username");
      return {
        ...common,
        type: "SSH_KEY",
        publicKey: assertPlaintextBounds(item.publicKey, 8192, "publicKey"),
        privateKey: assertPlaintextBounds(item.privateKey, 16384, "privateKey"),
        ...(passphrase !== undefined ? { passphrase } : {}),
        ...(fingerprint !== undefined ? { fingerprint } : {}),
        ...(keyType !== undefined ? { keyType } : {}),
        ...(host !== undefined ? { host } : {}),
        ...(username !== undefined ? { username } : {}),
      };
    }

    case "API_KEY": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "service",
          "apiKey",
          "apiSecret",
          "endpoint",
          "environment",
          "expiresAt",
        ],
        "apiKeyRecord",
      );
      const common = validateCommonV2(item, "API key");
      const apiSecret = validateOptionalText(
        item.apiSecret,
        4096,
        "apiSecret",
      );
      const endpoint = validateOptionalText(item.endpoint, 2048, "endpoint");
      const environment = validateOptionalText(
        item.environment,
        128,
        "environment",
      );
      const expiresAt = validateOptionalCalendarDate(
        item.expiresAt,
        "expiresAt",
      );
      return {
        ...common,
        type: "API_KEY",
        service: assertPlaintextBounds(item.service, 256, "service"),
        apiKey: assertPlaintextBounds(item.apiKey, 4096, "apiKey"),
        ...(apiSecret !== undefined ? { apiSecret } : {}),
        ...(endpoint !== undefined ? { endpoint } : {}),
        ...(environment !== undefined ? { environment } : {}),
        ...(expiresAt !== undefined ? { expiresAt } : {}),
      };
    }

    case "SOFTWARE_LICENSE": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "productName",
          "licenseKey",
          "version",
          "licensedTo",
          "registeredEmail",
          "purchaseDate",
          "expiresAt",
          "website",
        ],
        "softwareLicenseRecord",
      );
      const common = validateCommonV2(item, "software license");
      const version = validateOptionalText(item.version, 64, "version");
      const licensedTo = validateOptionalText(
        item.licensedTo,
        256,
        "licensedTo",
      );
      const registeredEmail = validateOptionalText(
        item.registeredEmail,
        512,
        "registeredEmail",
      );
      const purchaseDate = validateOptionalCalendarDate(
        item.purchaseDate,
        "purchaseDate",
      );
      const expiresAt = validateOptionalCalendarDate(
        item.expiresAt,
        "expiresAt",
      );
      const website = validateOptionalText(item.website, 2048, "website");
      return {
        ...common,
        type: "SOFTWARE_LICENSE",
        productName: assertPlaintextBounds(
          item.productName,
          256,
          "productName",
        ),
        licenseKey: assertPlaintextBounds(item.licenseKey, 2048, "licenseKey"),
        ...(version !== undefined ? { version } : {}),
        ...(licensedTo !== undefined ? { licensedTo } : {}),
        ...(registeredEmail !== undefined ? { registeredEmail } : {}),
        ...(purchaseDate !== undefined ? { purchaseDate } : {}),
        ...(expiresAt !== undefined ? { expiresAt } : {}),
        ...(website !== undefined ? { website } : {}),
      };
    }

    case "CUSTOM_ITEM": {
      assertExactKeys(
        item,
        [...COMMON_V2_KEYS, "category"],
        "customItemRecord",
      );
      const common = validateCommonV2(item, "custom item");
      const category = validateOptionalText(item.category, 128, "category");
      return {
        ...common,
        type: "CUSTOM_ITEM",
        ...(category !== undefined ? { category } : {}),
      };
    }

    case "PAYMENT_CARD": {
      // Security requirement: CVV and ATM PIN must NEVER be stored in this schema.
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "cardholderName",
          "cardNumber",
          "expirationMonth",
          "expirationYear",
          "cardType",
          "cardBrand",
          "billingAddress",
        ],
        "paymentCardRecord",
      );
      const common = validateCommonV2(item, "payment card");
      if (
        !Number.isSafeInteger(item.expirationMonth) ||
        (item.expirationMonth as number) < 1 ||
        (item.expirationMonth as number) > 12
      ) {
        throw new Error("Invalid expirationMonth");
      }
      if (
        !Number.isSafeInteger(item.expirationYear) ||
        (item.expirationYear as number) < 2000 ||
        (item.expirationYear as number) > 2150
      ) {
        throw new Error("Invalid expirationYear");
      }
      const cardNumber = assertPlaintextBounds(
        item.cardNumber,
        32,
        "cardNumber",
      );
      const digits = cardNumber.replace(/[\s-]+/g, "");
      if (!/^\d{8,19}$/.test(digits)) {
        throw new Error("Invalid cardNumber");
      }
      const cardBrand = validateOptionalText(item.cardBrand, 64, "cardBrand");
      const billingAddress = validateOptionalText(
        item.billingAddress,
        1024,
        "billingAddress",
      );
      return {
        ...common,
        type: "PAYMENT_CARD",
        cardholderName: assertPlaintextBounds(
          item.cardholderName,
          256,
          "cardholderName",
        ),
        cardNumber: digits,
        expirationMonth: item.expirationMonth as number,
        expirationYear: item.expirationYear as number,
        cardType: validateEnum(item.cardType, PAYMENT_CARD_TYPES, "cardType"),
        ...(cardBrand !== undefined ? { cardBrand } : {}),
        ...(billingAddress !== undefined ? { billingAddress } : {}),
      };
    }

    case "BANK_ACCOUNT": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "accountHolderName",
          "bankName",
          "accountNumber",
          "accountType",
          "ifsc",
          "swiftBic",
          "iban",
          "branchDetails",
        ],
        "bankAccountRecord",
      );
      const common = validateCommonV2(item, "bank account");
      const ifsc = validateOptionalText(item.ifsc, 32, "ifsc");
      const swiftBic = validateOptionalText(item.swiftBic, 32, "swiftBic");
      const iban = validateOptionalText(item.iban, 64, "iban");
      const branchDetails = validateOptionalText(
        item.branchDetails,
        512,
        "branchDetails",
      );
      return {
        ...common,
        type: "BANK_ACCOUNT",
        accountHolderName: assertPlaintextBounds(
          item.accountHolderName,
          256,
          "accountHolderName",
        ),
        bankName: assertPlaintextBounds(item.bankName, 256, "bankName"),
        accountNumber: assertPlaintextBounds(
          item.accountNumber,
          64,
          "accountNumber",
        ),
        accountType: validateEnum(
          item.accountType,
          BANK_ACCOUNT_TYPES,
          "accountType",
        ),
        ...(ifsc !== undefined ? { ifsc } : {}),
        ...(swiftBic !== undefined ? { swiftBic } : {}),
        ...(iban !== undefined ? { iban } : {}),
        ...(branchDetails !== undefined ? { branchDetails } : {}),
      };
    }

    case "UPI_ACCOUNT": {
      assertExactKeys(
        item,
        [...COMMON_V2_KEYS, "accountName", "upiId", "bankName"],
        "upiAccountRecord",
      );
      const common = validateCommonV2(item, "UPI account");
      const bankName = validateOptionalText(item.bankName, 256, "bankName");
      return {
        ...common,
        type: "UPI_ACCOUNT",
        accountName: assertPlaintextBounds(
          item.accountName,
          256,
          "accountName",
        ),
        upiId: assertPlaintextBounds(item.upiId, 256, "upiId"),
        ...(bankName !== undefined ? { bankName } : {}),
      };
    }

    case "PERSONAL_IDENTITY": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "profileType",
          "firstName",
          "middleName",
          "lastName",
          "displayName",
          "dateOfBirth",
          "emails",
          "phones",
          "company",
          "jobTitle",
          "website",
          "residentialAddress",
          "officeAddress",
          "city",
          "state",
          "postalCode",
          "country",
        ],
        "personalIdentityRecord",
      );
      const common = validateCommonV2(item, "personal identity");
      const middleName = validateOptionalText(
        item.middleName,
        128,
        "middleName",
      );
      const displayName = validateOptionalText(
        item.displayName,
        256,
        "displayName",
      );
      const dateOfBirth = validateOptionalCalendarDate(
        item.dateOfBirth,
        "dateOfBirth",
      );
      const company = validateOptionalText(item.company, 256, "company");
      const jobTitle = validateOptionalText(item.jobTitle, 256, "jobTitle");
      const website = validateOptionalText(item.website, 2048, "website");
      const residentialAddress = validateOptionalText(
        item.residentialAddress,
        1024,
        "residentialAddress",
      );
      const officeAddress = validateOptionalText(
        item.officeAddress,
        1024,
        "officeAddress",
      );
      const city = validateOptionalText(item.city, 128, "city");
      const state = validateOptionalText(item.state, 128, "state");
      const postalCode = validateOptionalText(
        item.postalCode,
        32,
        "postalCode",
      );
      const country = validateOptionalText(item.country, 128, "country");
      return {
        ...common,
        type: "PERSONAL_IDENTITY",
        profileType: validateEnum(
          item.profileType,
          PERSONAL_PROFILE_TYPES,
          "profileType",
        ),
        firstName: assertPlaintextBounds(item.firstName, 128, "firstName"),
        ...(middleName !== undefined ? { middleName } : {}),
        lastName: assertPlaintextBounds(item.lastName, 128, "lastName"),
        ...(displayName !== undefined ? { displayName } : {}),
        ...(dateOfBirth !== undefined ? { dateOfBirth } : {}),
        emails: validateStringArray(
          item.emails,
          MAX_IDENTITY_CONTACTS,
          512,
          "emails",
        ),
        phones: validateStringArray(
          item.phones,
          MAX_IDENTITY_CONTACTS,
          64,
          "phones",
        ),
        ...(company !== undefined ? { company } : {}),
        ...(jobTitle !== undefined ? { jobTitle } : {}),
        ...(website !== undefined ? { website } : {}),
        ...(residentialAddress !== undefined ? { residentialAddress } : {}),
        ...(officeAddress !== undefined ? { officeAddress } : {}),
        ...(city !== undefined ? { city } : {}),
        ...(state !== undefined ? { state } : {}),
        ...(postalCode !== undefined ? { postalCode } : {}),
        ...(country !== undefined ? { country } : {}),
      };
    }

    case "ADDRESS": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "addressType",
          "recipientName",
          "streetLine1",
          "streetLine2",
          "city",
          "state",
          "postalCode",
          "country",
          "phone",
        ],
        "addressRecord",
      );
      const common = validateCommonV2(item, "address");
      const recipientName = validateOptionalText(
        item.recipientName,
        256,
        "recipientName",
      );
      const streetLine2 = validateOptionalText(
        item.streetLine2,
        512,
        "streetLine2",
      );
      const city = validateOptionalText(item.city, 128, "city");
      const state = validateOptionalText(item.state, 128, "state");
      const postalCode = validateOptionalText(
        item.postalCode,
        32,
        "postalCode",
      );
      const country = validateOptionalText(item.country, 128, "country");
      const phone = validateOptionalText(item.phone, 64, "phone");
      return {
        ...common,
        type: "ADDRESS",
        addressType: validateEnum(
          item.addressType,
          ADDRESS_TYPES,
          "addressType",
        ),
        ...(recipientName !== undefined ? { recipientName } : {}),
        streetLine1: assertPlaintextBounds(
          item.streetLine1,
          512,
          "streetLine1",
        ),
        ...(streetLine2 !== undefined ? { streetLine2 } : {}),
        ...(city !== undefined ? { city } : {}),
        ...(state !== undefined ? { state } : {}),
        ...(postalCode !== undefined ? { postalCode } : {}),
        ...(country !== undefined ? { country } : {}),
        ...(phone !== undefined ? { phone } : {}),
      };
    }

    case "GOVERNMENT_ID": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "documentType",
          "customDocumentLabel",
          "documentNumber",
          "holderName",
          "issuingAuthority",
          "country",
          "issueDate",
          "expirationDate",
          "additionalInfo",
        ],
        "governmentIdRecord",
      );
      const common = validateCommonV2(item, "government ID");
      const customDocumentLabel = validateOptionalText(
        item.customDocumentLabel,
        128,
        "customDocumentLabel",
      );
      const issuingAuthority = validateOptionalText(
        item.issuingAuthority,
        256,
        "issuingAuthority",
      );
      const country = validateOptionalText(item.country, 128, "country");
      const issueDate = validateOptionalCalendarDate(
        item.issueDate,
        "issueDate",
      );
      const expirationDate = validateOptionalCalendarDate(
        item.expirationDate,
        "expirationDate",
      );
      const additionalInfo = validateOptionalText(
        item.additionalInfo,
        2048,
        "additionalInfo",
      );
      return {
        ...common,
        type: "GOVERNMENT_ID",
        documentType: validateEnum(
          item.documentType,
          GOVERNMENT_ID_DOCUMENT_TYPES,
          "documentType",
        ),
        ...(customDocumentLabel !== undefined ? { customDocumentLabel } : {}),
        documentNumber: assertPlaintextBounds(
          item.documentNumber,
          256,
          "documentNumber",
        ),
        holderName: assertPlaintextBounds(item.holderName, 256, "holderName"),
        ...(issuingAuthority !== undefined ? { issuingAuthority } : {}),
        ...(country !== undefined ? { country } : {}),
        ...(issueDate !== undefined ? { issueDate } : {}),
        ...(expirationDate !== undefined ? { expirationDate } : {}),
        ...(additionalInfo !== undefined ? { additionalInfo } : {}),
      };
    }

    case "PASSKEY": {
      assertExactKeys(
        item,
        [
          ...COMMON_V2_KEYS,
          "credentialId",
          "rpId",
          "rpName",
          "origin",
          "userHandle",
          "userName",
          "userDisplayName",
          "algorithm",
          "privateKeyPkcs8",
          "publicKeySpki",
          "signCount",
          "backupEligible",
          "backupState",
          "discoverable",
          "transports",
          "aaguid",
        ],
        "passkeyRecord",
      );
      const common = validateCommonV2(item, "passkey");
      const credentialId = assertNonEmptyText(
        item.credentialId,
        512,
        "credentialId",
      );
      const credBytes = fromBase64Url(credentialId);
      if (credBytes.byteLength < 16 || credBytes.byteLength > 256) {
        throw new Error("Invalid passkey credentialId length");
      }
      const rpId = assertNonEmptyText(item.rpId, 255, "rpId").toLowerCase();
      if (
        rpId !== item.rpId ||
        !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/.test(
          rpId,
        )
      ) {
        throw new Error("Invalid passkey rpId");
      }
      const rpName = assertPlaintextBounds(item.rpName, 256, "rpName");
      const origin = validateOptionalText(item.origin, 2048, "origin");
      if (origin !== undefined && origin !== "") {
        let parsedOrigin: URL;
        try {
          parsedOrigin = new URL(origin);
        } catch {
          throw new Error("Invalid passkey origin");
        }
        if (
          (parsedOrigin.protocol !== "https:" &&
            parsedOrigin.protocol !== "http:") ||
          parsedOrigin.origin !== origin
        ) {
          throw new Error("Invalid passkey origin");
        }
      }
      const userHandle = assertNonEmptyText(
        item.userHandle,
        128,
        "userHandle",
      );
      const userHandleBytes = fromBase64Url(userHandle);
      if (userHandleBytes.byteLength < 1 || userHandleBytes.byteLength > 64) {
        throw new Error("Invalid passkey userHandle length");
      }
      const userName = assertPlaintextBounds(item.userName, 512, "userName");
      const userDisplayName = assertPlaintextBounds(
        item.userDisplayName,
        256,
        "userDisplayName",
      );
      if (
        typeof item.algorithm !== "number" ||
        !PASSKEY_COSE_ALGORITHMS.includes(
          item.algorithm as PasskeyCoseAlgorithm,
        )
      ) {
        throw new Error("Unsupported passkey COSE algorithm");
      }
      const privateKeyPkcs8 = assertNonEmptyText(
        item.privateKeyPkcs8,
        8192,
        "privateKeyPkcs8",
      );
      const pkcs8Bytes = fromBase64Url(privateKeyPkcs8);
      if (pkcs8Bytes.byteLength < 32 || pkcs8Bytes.byteLength > 4096) {
        throw new Error("Invalid passkey privateKeyPkcs8 length");
      }
      const publicKeySpki = assertNonEmptyText(
        item.publicKeySpki,
        4096,
        "publicKeySpki",
      );
      const spkiBytes = fromBase64Url(publicKeySpki);
      if (spkiBytes.byteLength < 32 || spkiBytes.byteLength > 2048) {
        throw new Error("Invalid passkey publicKeySpki length");
      }
      if (
        !Number.isSafeInteger(item.signCount) ||
        (item.signCount as number) < 0 ||
        (item.signCount as number) > 0xffffffff
      ) {
        throw new Error("Invalid passkey signCount");
      }
      if (
        typeof item.backupEligible !== "boolean" ||
        typeof item.backupState !== "boolean" ||
        typeof item.discoverable !== "boolean"
      ) {
        throw new Error("Invalid passkey flags");
      }
      let transports: PasskeyTransport[] | undefined;
      if (item.transports !== undefined) {
        if (!Array.isArray(item.transports) || item.transports.length > 8) {
          throw new Error("Invalid passkey transports");
        }
        const seen = new Set<PasskeyTransport>();
        transports = [];
        for (const entry of item.transports) {
          const t = validateEnum(entry, PASSKEY_TRANSPORTS, "transport");
          if (!seen.has(t)) {
            seen.add(t);
            transports.push(t);
          }
        }
      }
      let aaguid: string | undefined;
      if (item.aaguid !== undefined) {
        const rawAaguid = assertNonEmptyText(item.aaguid, 64, "aaguid").toLowerCase();
        if (
          !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(
            rawAaguid,
          )
        ) {
          throw new Error("Invalid passkey aaguid");
        }
        aaguid = rawAaguid;
      }
      return {
        ...common,
        type: "PASSKEY",
        credentialId,
        rpId,
        rpName,
        ...(origin !== undefined && origin !== "" ? { origin } : {}),
        userHandle,
        userName,
        userDisplayName,
        algorithm: item.algorithm as PasskeyCoseAlgorithm,
        privateKeyPkcs8,
        publicKeySpki,
        signCount: item.signCount as number,
        backupEligible: item.backupEligible,
        backupState: item.backupState,
        discoverable: item.discoverable,
        ...(transports !== undefined ? { transports } : {}),
        ...(aaguid !== undefined ? { aaguid } : {}),
      };
    }

    case "COLLECTION": {
      assertExactKeys(
        item,
        ["schema", "type", "title", "description", "createdAt", "updatedAt"],
        "collectionRecord",
      );
      const title = assertPlaintextBounds(item.title, 128, "collection title");
      if (!title.trim()) {
        throw new Error("Invalid collection title");
      }
      const description = validateOptionalText(
        item.description,
        512,
        "collection description",
      );
      return {
        schema: 2,
        type: "COLLECTION",
        title,
        ...(description !== undefined ? { description } : {}),
        createdAt: validateItemDate(item.createdAt, "createdAt"),
        updatedAt: validateItemDate(item.updatedAt, "updatedAt"),
      };
    }

    case "VAULT_SETTINGS": {
      assertExactKeys(
        item,
        [
          "schema",
          "type",
          "preferences",
          "generatedPasswords",
          "createdAt",
          "updatedAt",
        ],
        "vaultSettingsRecord",
      );
      let preferences: SyncedVaultPreferences | undefined;
      if (item.preferences !== undefined) {
        if (
          !item.preferences ||
          typeof item.preferences !== "object" ||
          Array.isArray(item.preferences)
        ) {
          throw new Error("Invalid vault preferences");
        }
        const p = item.preferences as Record<string, unknown>;
        assertExactKeys(
          p,
          [
            "theme",
            "autoLockMinutes",
            "clipboardClearSeconds",
            "pinnedExtension",
            "historyRetentionLimit",
            "passwordMaxAgeDays",
            "passkeysEnabled",
            "showRichIcons",
          ],
          "vaultPreferences",
        );
        const theme = validateEnum(
          p.theme,
          ["light", "dark", "system"] as const,
          "theme",
        );
        const autoLockMinutes = validateEnum(
          p.autoLockMinutes as 0 | 1 | 5 | 15 | 30 | 60,
          [0, 1, 5, 15, 30, 60] as const,
          "autoLockMinutes",
        );
        const clipboardClearSeconds = validateEnum(
          p.clipboardClearSeconds as 0 | 15 | 30 | 60,
          [0, 15, 30, 60] as const,
          "clipboardClearSeconds",
        );
        const historyRetentionLimit = validateEnum(
          p.historyRetentionLimit as 0 | 5 | 10 | 20 | 50,
          [0, 5, 10, 20, 50] as const,
          "historyRetentionLimit",
        );
        const passwordMaxAgeDays = validateEnum(
          p.passwordMaxAgeDays as 0 | 90 | 180 | 365,
          [0, 90, 180, 365] as const,
          "passwordMaxAgeDays",
        );
        if (typeof p.passkeysEnabled !== "boolean") {
          throw new Error("Invalid passkeysEnabled");
        }
        if (
          p.pinnedExtension !== undefined &&
          typeof p.pinnedExtension !== "boolean"
        ) {
          throw new Error("Invalid pinnedExtension");
        }
        if (
          p.showRichIcons !== undefined &&
          typeof p.showRichIcons !== "boolean"
        ) {
          throw new Error("Invalid showRichIcons");
        }
        preferences = {
          theme,
          autoLockMinutes,
          clipboardClearSeconds,
          ...(p.pinnedExtension !== undefined
            ? { pinnedExtension: p.pinnedExtension }
            : {}),
          historyRetentionLimit,
          passwordMaxAgeDays,
          passkeysEnabled: p.passkeysEnabled,
          ...(p.showRichIcons !== undefined
            ? { showRichIcons: p.showRichIcons }
            : {}),
        };
      }
      const generatedPasswords =
        item.generatedPasswords === undefined
          ? undefined
          : validateStringArray(
              item.generatedPasswords,
              MAX_GENERATED_PASSWORD_HISTORY,
              4096,
              "generatedPasswords",
            );
      return {
        schema: 2,
        type: "VAULT_SETTINGS",
        ...(preferences !== undefined ? { preferences } : {}),
        ...(generatedPasswords !== undefined ? { generatedPasswords } : {}),
        createdAt: validateItemDate(item.createdAt, "createdAt"),
        updatedAt: validateItemDate(item.updatedAt, "updatedAt"),
      };
    }

    default:
      throw new UnsupportedVaultRecordError();
  }
}

export function getVaultRecordType(
  record: VaultItemPlaintext,
): VaultItemType;
export function getVaultRecordType(
  record: VaultRecordPlaintext,
): VaultRecordType;
export function getVaultRecordType(
  record: VaultRecordPlaintext,
): VaultRecordType {
  return record.schema === 1 ? "LOGIN" : record.type;
}

export function isCollectionRecord(
  record: VaultRecordPlaintext,
): record is CollectionRecordPlaintext {
  return record.schema === 2 && record.type === "COLLECTION";
}

export function isVaultSettingsRecord(
  record: VaultRecordPlaintext,
): record is VaultSettingsRecordPlaintext {
  return record.schema === 2 && record.type === "VAULT_SETTINGS";
}

export function isVaultItemRecord(
  record: VaultRecordPlaintext,
): record is VaultItemPlaintext {
  return !isCollectionRecord(record) && !isVaultSettingsRecord(record);
}

export function recordRequiresReaderVersion(
  record: VaultRecordPlaintext,
): 1 | 2 {
  if (record.schema === 2) return 2;
  if (
    record.collectionIds !== undefined ||
    record.createdAt !== undefined ||
    record.trashedAt !== undefined ||
    record.passwordChangedAt !== undefined ||
    record.passwordHistory !== undefined ||
    record.lastUsedAt !== undefined ||
    record.attachments !== undefined
  ) {
    return 2;
  }
  return 1;
}
