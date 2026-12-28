import type {
  CredentialRecordPlaintext,
  GovernmentIdRecordPlaintext,
  PaymentCardRecordPlaintext,
  BankAccountRecordPlaintext,
  UpiAccountRecordPlaintext,
  PersonalIdentityRecordPlaintext,
  AddressRecordPlaintext,
  SecureNoteRecordPlaintext,
  VaultRecordPlaintext,
} from "@passluma/crypto";

const FORMULA_PREFIX_RE = /^(?:[=+\-@|\t\r\n]|\s+[=+\-@|])/;
const HTTP_URL_RE = /^https?:\/\//i;

/** Neutralize spreadsheet formula triggers on untrusted text columns. */
function neutralizeCsvCell(value: string): string {
  return FORMULA_PREFIX_RE.test(value) ? `'${value}` : value;
}

function neutralizeCsvUrlCell(value: string): string {
  return HTTP_URL_RE.test(value) ? value : neutralizeCsvCell(value);
}

function formatCsvRows(rows: readonly (readonly string[])[]): string {
  return (
    rows
      .map((row) =>
        row.map((value) => `"${value.replaceAll('"', '""')}"`).join(","),
      )
      .join("\r\n") + "\r\n"
  );
}

export function exportCredentialsCsv(
  items: readonly CredentialRecordPlaintext[],
  options?: { neutralizePasswords?: boolean },
): string {
  // SEC-30: Neutralize formula-prefixed passwords by default to prevent
  // spreadsheet formula injection when opened in Excel/Google Sheets.
  const neutralizePasswords = options?.neutralizePasswords ?? true;
  const rows = [
    [
      "title",
      "url",
      "additional websites",
      "username",
      "email",
      "alternate username",
      "password",
      "notes",
      "collections",
      "totp",
      "favorite",
    ],
    ...items.map((item) => [
      neutralizeCsvCell(item.title),
      neutralizeCsvUrlCell(item.url),
      neutralizeCsvUrlCell(item.additionalUrls?.join("\n") ?? ""),
      neutralizeCsvCell(item.username),
      neutralizeCsvCell(item.email ?? ""),
      neutralizeCsvCell(item.alternateUsername ?? ""),
      neutralizePasswords ? neutralizeCsvCell(item.password) : item.password,
      neutralizeCsvCell(item.notes),
      neutralizeCsvCell(item.collections?.join("\n") ?? ""),
      neutralizeCsvCell(item.totp ?? ""),
      String(item.favorite),
    ]),
  ];
  return formatCsvRows(rows);
}

export type VaultCsvExportFiles = {
  "credentials.csv": string;
  "ids.csv": string;
  "payments.csv": string;
  "personalinfo.csv": string;
  "securenotes.csv": string;
};

function resolveCollections(
  collectionIds: readonly string[] | undefined,
  collectionNames?: ReadonlyMap<string, string>,
): string {
  if (!collectionIds?.length || !collectionNames) return "";
  return collectionIds
    .map((id) => collectionNames.get(id))
    .filter((name): name is string => Boolean(name))
    .join("\n");
}

export function exportVaultCsvFiles(
  items: readonly VaultRecordPlaintext[],
  collectionNames?: ReadonlyMap<string, string>,
): VaultCsvExportFiles {
  const credentials: CredentialRecordPlaintext[] = [];
  const ids: GovernmentIdRecordPlaintext[] = [];
  const payments: (
    | PaymentCardRecordPlaintext
    | BankAccountRecordPlaintext
    | UpiAccountRecordPlaintext
  )[] = [];
  const personal: (PersonalIdentityRecordPlaintext | AddressRecordPlaintext)[] =
    [];
  const notes: SecureNoteRecordPlaintext[] = [];

  for (const item of items) {
    if (
      item.schema === 2 &&
      (item.type === "COLLECTION" || item.type === "VAULT_SETTINGS")
    ) {
      continue;
    }
    if (item.trashedAt) continue;
    if (item.schema === 1) {
      credentials.push(item);
      continue;
    }
    switch (item.type) {
      case "GOVERNMENT_ID":
        ids.push(item);
        break;
      case "PAYMENT_CARD":
      case "BANK_ACCOUNT":
      case "UPI_ACCOUNT":
        payments.push(item);
        break;
      case "PERSONAL_IDENTITY":
      case "ADDRESS":
        personal.push(item);
        break;
      case "SECURE_NOTE":
        notes.push(item);
        break;
    }
  }

  return {
    "credentials.csv": exportCredentialsCsv(credentials),
    "ids.csv": formatCsvRows([
      [
        "title",
        "document_type",
        "document_number",
        "holder_name",
        "issuing_authority",
        "country",
        "issue_date",
        "expiration_date",
        "additional_info",
        "favorite",
      ],
      ...ids.map((item) => [
        neutralizeCsvCell(item.title),
        neutralizeCsvCell(item.customDocumentLabel || item.documentType),
        neutralizeCsvCell(item.documentNumber),
        neutralizeCsvCell(item.holderName),
        neutralizeCsvCell(item.issuingAuthority ?? ""),
        neutralizeCsvCell(item.country ?? ""),
        neutralizeCsvCell(item.issueDate ?? ""),
        neutralizeCsvCell(item.expirationDate ?? ""),
        neutralizeCsvCell(item.additionalInfo ?? ""),
        String(item.favorite),
      ]),
    ]),
    "payments.csv": formatCsvRows([
      [
        "title",
        "type",
        "cardholder_name",
        "card_number",
        "expiration_month",
        "expiration_year",
        "card_brand",
        "bank_name",
        "account_number",
        "routing_number",
        "upi_id",
        "notes",
        "favorite",
      ],
      ...payments.map((item) => {
        if (item.type === "PAYMENT_CARD") {
          return [
            neutralizeCsvCell(item.title),
            "payment_card",
            neutralizeCsvCell(item.cardholderName),
            item.cardNumber,
            String(item.expirationMonth),
            String(item.expirationYear),
            neutralizeCsvCell(item.cardBrand ?? ""),
            "",
            "",
            "",
            "",
            neutralizeCsvCell(item.notes),
            String(item.favorite),
          ];
        }
        if (item.type === "BANK_ACCOUNT") {
          return [
            neutralizeCsvCell(item.title),
            "bank_account",
            neutralizeCsvCell(item.accountHolderName),
            "",
            "",
            "",
            "",
            neutralizeCsvCell(item.bankName),
            neutralizeCsvCell(item.accountNumber),
            neutralizeCsvCell(item.ifsc ?? item.swiftBic ?? item.iban ?? ""),
            "",
            neutralizeCsvCell(item.notes),
            String(item.favorite),
          ];
        }
        return [
          neutralizeCsvCell(item.title),
          "upi_account",
          neutralizeCsvCell(item.accountName),
          "",
          "",
          "",
          "",
          neutralizeCsvCell(item.bankName ?? ""),
          "",
          "",
          neutralizeCsvCell(item.upiId),
          neutralizeCsvCell(item.notes),
          String(item.favorite),
        ];
      }),
    ]),
    "personalinfo.csv": formatCsvRows([
      [
        "title",
        "type",
        "first_name",
        "middle_name",
        "last_name",
        "display_name",
        "date_of_birth",
        "email",
        "phone",
        "company",
        "job_title",
        "website",
        "street",
        "apartment",
        "city",
        "state",
        "postal_code",
        "country",
        "favorite",
      ],
      ...personal.map((item) => {
        if (item.type === "ADDRESS") {
          return [
            neutralizeCsvCell(item.title),
            "address",
            "",
            "",
            "",
            neutralizeCsvCell(item.recipientName ?? ""),
            "",
            "",
            neutralizeCsvCell(item.phone ?? ""),
            "",
            "",
            "",
            neutralizeCsvCell(item.streetLine1),
            neutralizeCsvCell(item.streetLine2 ?? ""),
            neutralizeCsvCell(item.city ?? ""),
            neutralizeCsvCell(item.state ?? ""),
            neutralizeCsvCell(item.postalCode ?? ""),
            neutralizeCsvCell(item.country ?? ""),
            String(item.favorite),
          ];
        }
        return [
          neutralizeCsvCell(item.title),
          neutralizeCsvCell(
            item.custom.find((f) => f.label === "_subtype")?.value ??
              item.profileType,
          ),
          neutralizeCsvCell(item.firstName),
          neutralizeCsvCell(item.middleName ?? ""),
          neutralizeCsvCell(item.lastName),
          neutralizeCsvCell(item.displayName ?? ""),
          neutralizeCsvCell(item.dateOfBirth ?? ""),
          neutralizeCsvCell(item.emails[0] ?? ""),
          neutralizeCsvCell(item.phones[0] ?? ""),
          neutralizeCsvCell(item.company ?? ""),
          neutralizeCsvCell(item.jobTitle ?? ""),
          neutralizeCsvUrlCell(item.website ?? ""),
          neutralizeCsvCell(item.residentialAddress ?? item.officeAddress ?? ""),
          "",
          neutralizeCsvCell(item.city ?? ""),
          neutralizeCsvCell(item.state ?? ""),
          neutralizeCsvCell(item.postalCode ?? ""),
          neutralizeCsvCell(item.country ?? ""),
          String(item.favorite),
        ];
      }),
    ]),
    "securenotes.csv": formatCsvRows([
      ["title", "note", "color", "collections", "favorite"],
      ...notes.map((item) => [
        neutralizeCsvCell(item.title),
        neutralizeCsvCell(item.notes),
        neutralizeCsvCell(item.color ?? "gray"),
        neutralizeCsvCell(resolveCollections(item.collectionIds, collectionNames)),
        String(item.favorite),
      ]),
    ]),
  };
}

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let j = 0; j < 8; j++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC32_TABLE[(c ^ bytes[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

/** Build an uncompressed UTF-8 PKZIP archive from filename -> content entries. */
export function buildZipArchive(
  files: Record<string, Uint8Array | string>,
): Uint8Array<ArrayBuffer> {
  const encoder = new TextEncoder();
  const localParts: Uint8Array[] = [];
  const centralParts: Uint8Array[] = [];
  let offset = 0;
  let count = 0;

  for (const [name, raw] of Object.entries(files)) {
    const nameBytes = encoder.encode(name);
    const data = typeof raw === "string" ? encoder.encode(raw) : raw;
    const sum = crc32(data);

    const local = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(local.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, 0x0800, true); // UTF-8 filename flag
    lv.setUint16(8, 0, true); // STORE
    lv.setUint32(14, sum, true);
    lv.setUint32(18, data.length, true);
    lv.setUint32(22, data.length, true);
    lv.setUint16(26, nameBytes.length, true);
    local.set(nameBytes, 30);

    const central = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(central.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint32(16, sum, true);
    cv.setUint32(20, data.length, true);
    cv.setUint32(24, data.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint32(42, offset, true);
    central.set(nameBytes, 46);

    localParts.push(local, data);
    centralParts.push(central);
    offset += local.length + data.length;
    count++;
  }

  const centralSize = centralParts.reduce((sum, p) => sum + p.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, count, true);
  ev.setUint16(10, count, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);

  const total = offset + centralSize + eocd.length;
  const out = new Uint8Array(new ArrayBuffer(total));
  let pos = 0;
  for (const part of localParts) {
    out.set(part, pos);
    pos += part.length;
  }
  for (const part of centralParts) {
    out.set(part, pos);
    pos += part.length;
  }
  out.set(eocd, pos);
  return out;
}
