import {
  MAX_RECORD_CIPHERTEXT_BYTES,
  SECURE_NOTE_COLORS,
  validateCredentialPlaintext,
  type CredentialCustomField,
  type SecureNoteColor,
} from "@passluma/crypto";
import { isValidTotpSetup } from "./totp.js";
import { parseUrlInfo } from "./origin-match.js";
import { credentialFormSchema, type CredentialFormValues } from "./schemas.js";

export const MAX_CSV_IMPORT_BYTES = 5 * 1024 * 1024;
export const MAX_CSV_IMPORT_ROWS = 10_000;

export type CsvImportFormat =
  | "chrome"
  | "edge"
  | "firefox"
  | "dashlane"
  | "bitwarden"
  | "1password"
  | "lastpass"
  | "generic";

export type CsvImportEntry = CredentialFormValues & {
  createdAt?: string | undefined;
  passwordChangedAt?: string | undefined;
  lastUsedAt?: string | undefined;
};

export type CsvImportPreview = {
  format: CsvImportFormat;
  totalRows: number;
  entries: CsvImportEntry[];
  entryRows: number[];
  skipped: RowNotice[];
  warnings: RowNotice[];
  headers: string[];
  mapping: CsvColumnMapping;
  mappingError: string;
  ignoredColumns: string[];
};

const FORMAT_LABELS: Record<CsvImportFormat, string> = {
  chrome: "Google Chrome CSV",
  edge: "Microsoft Edge CSV",
  firefox: "Firefox CSV",
  dashlane: "Dashlane CSV",
  bitwarden: "Bitwarden CSV",
  "1password": "1Password CSV",
  lastpass: "LastPass CSV",
  generic: "Generic CSV",
};

export function formatCsvSourceLabel(format: CsvImportFormat): string {
  return FORMAT_LABELS[format];
}

function parseCsvRows(input: string): string[][] {
  const clean = input.charCodeAt(0) === 0xfeff ? input.slice(1) : input;
  const rows: string[][] = [];
  let currentRow: string[] = [];
  let field = "";
  let inQuotes = false;
  let quotedFieldEnded = false;

  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (clean[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
          quotedFieldEnded = true;
        }
      } else {
        field += ch;
      }
      continue;
    }

    if (quotedFieldEnded && ch !== "," && ch !== "\r" && ch !== "\n") {
      throw new Error(
        `Unexpected text after a quoted field in row ${rows.length + 1}.`,
      );
    }
    if (ch === '"') {
      if (field !== "")
        throw new Error(`Unexpected quote in row ${rows.length + 1}.`);
      inQuotes = true;
    } else if (ch === ",") {
      currentRow.push(field);
      quotedFieldEnded = false;
      field = "";
    } else if (ch === "\r" || ch === "\n") {
      if (ch === "\r" && clean[i + 1] === "\n") i++;
      currentRow.push(field);
      rows.push(currentRow);
      quotedFieldEnded = false;
      currentRow = [];
      field = "";
      if (rows.length > MAX_CSV_IMPORT_ROWS + 1) {
        throw new Error(
          `CSV exceeds the ${MAX_CSV_IMPORT_ROWS.toLocaleString()}-row safety limit.`,
        );
      }
    } else {
      field += ch;
    }
  }

  if (inQuotes) {
    throw new Error("CSV contains an unclosed quoted field.");
  }
  if (quotedFieldEnded || field.length > 0 || currentRow.length > 0) {
    currentRow.push(field);
    rows.push(currentRow);
  }
  return rows;
}

export const CSV_LOGIN_FIELDS = {
  title: "Login name",
  url: "Website",
  additionalUrls: "Additional websites",
  username: "Username",
  email: "Email",
  alternateUsername: "Alternate username",
  password: "Password",
  notes: "Notes",
  collections: "Collections",
  totp: "Authenticator setup",
  favorite: "Favorite",
} as const;

type CsvLoginField = keyof typeof CSV_LOGIN_FIELDS;
export type CsvColumnMapping = Partial<Record<CsvLoginField, number>>;
type RowNotice = { row: number; reason: string };

const COMMON_COLUMNS: Record<CsvLoginField, string[]> = {
  title: ["title", "name"],
  url: ["url", "login_uri", "website"],
  additionalUrls: [
    "additionalurls",
    "linked websites",
    "additional websites",
    "urls",
  ],
  username: ["username", "login_username", "user"],
  email: ["email"],
  alternateUsername: ["alternate username", "alternateusername", "username3"],
  password: ["password", "login_password", "pass"],
  notes: ["note", "notes"],
  collections: ["collections", "category", "folder", "tags"],
  totp: [
    "otpurl",
    "otpsecret",
    "login_totp",
    "otpauth",
    "one-time password",
    "totp",
  ],
  favorite: ["favorite", "favourite"],
};

function detectFormat(headers: readonly string[]): CsvImportFormat {
  const set = new Set(headers);
  if (
    set.has("login_uri") &&
    set.has("login_username") &&
    set.has("login_password")
  ) {
    return "bitwarden";
  }
  if (
    set.has("httprealm") ||
    set.has("formactionorigin") ||
    set.has("timepasswordchanged")
  ) {
    return "firefox";
  }
  if (
    set.has("grouping") &&
    (set.has("extra") || set.has("fav")) &&
    set.has("url")
  ) {
    return "lastpass";
  }
  if (
    ["username2", "username3", "otpsecret", "otpurl"].some((key) =>
      set.has(key),
    )
  ) {
    return "dashlane";
  }
  if (
    set.has("otpauth") ||
    set.has("one-time password") ||
    (set.has("title") && set.has("website") && set.has("archived"))
  ) {
    return "1password";
  }
  if (
    set.has("password_type") ||
    (set.has("name") &&
      set.has("url") &&
      set.has("username") &&
      set.has("password") &&
      set.has("note") &&
      headers[0] === "name" &&
      headers[4] === "note")
  ) {
    // Chrome exports name,url,username,password,note as well; distinguish Edge when
    // password_type or explicit Edge headers appear, otherwise Chrome/Edge compatible.
    if (set.has("password_type")) return "edge";
  }
  if (
    set.has("title") &&
    set.has("url") &&
    set.has("username") &&
    set.has("password") &&
    !set.has("name")
  ) {
    return "edge";
  }
  if (
    set.has("name") &&
    set.has("url") &&
    set.has("username") &&
    set.has("password")
  ) {
    return "chrome";
  }
  return "generic";
}

function parseEpochMsToIso(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  if (!/^\d{10,16}$/.test(trimmed)) return undefined;
  const ms = Number(trimmed);
  if (!Number.isSafeInteger(ms) || ms <= 0) return undefined;
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString();
}

export function credentialAccountMatchKey(
  item: Pick<CredentialFormValues, "title" | "url" | "username"> &
    Partial<Pick<CredentialFormValues, "email" | "alternateUsername">>,
): string | null {
  const login = (
    item.email ||
    item.username ||
    item.alternateUsername ||
    ""
  )
    .trim()
    .toLowerCase();
  if (!login) return null;
  const site =
    parseUrlInfo(item.url).origin?.toLowerCase() ??
    item.title.trim().toLowerCase();
  if (!site) return null;
  return JSON.stringify([site, login]);
}

function normalizeWebsite(value: string) {
  const markdown = /^\[([^\]\r\n]*)\]\((https?:\/\/[^\r\n]+)\)$/i.exec(value);
  // A pasted link is unambiguous when it displays its URL or a text label.
  if (markdown && !markdown[1]?.includes("://")) return markdown[2]!;
  return markdown && markdown[1] === markdown[2] ? markdown[2]! : value;
}

export function credentialDuplicateKey(
  item: Pick<CredentialFormValues, "url" | "username" | "password"> &
    Partial<CredentialFormValues>,
): string {
  const websiteKey = (url: string) => parseUrlInfo(url).safeHref ?? url;
  return JSON.stringify([
    item.title ?? "",
    websiteKey(item.url),
    item.email ?? "",
    item.username,
    item.alternateUsername ?? "",
    item.password,
    item.notes ?? "",
    item.favorite ?? false,
    (item.additionalUrls ?? []).map(websiteKey),
    item.collections ?? [],
    item.totp ?? "",
    (item.custom ?? []).map(({ label, value, hidden }) => [
      label,
      value,
      Boolean(hidden),
    ]),
  ]);
}

// PERF-16: Reuse a single TextEncoder across all CSV rows instead of allocating per row.
const UTF8_ENCODER = new TextEncoder();

export function parseCredentialCsv(
  csvText: string,
  overrides: CsvColumnMapping = {},
): CsvImportPreview {
  if (UTF8_ENCODER.encode(csvText).byteLength > MAX_CSV_IMPORT_BYTES) {
    throw new Error("CSV file exceeds the 5 MiB limit.");
  }
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) {
    throw new Error(
      "CSV must include a header row and at least one credential row.",
    );
  }
  if (rows.length - 1 > MAX_CSV_IMPORT_ROWS) {
    throw new Error("CSV exceeds the 10,000-row safety limit.");
  }

  const headers = rows[0]!.map((cell) => cell.trim());
  if (headers.length > 128) throw new Error("CSV has more than 128 columns.");
  const normalized = headers.map((cell) =>
    cell
      .replace(/^\*\*(.*?)\*\*$/, "$1")
      .trim()
      .toLowerCase(),
  );
  const format = detectFormat(normalized);
  const columns =
    format === "dashlane"
      ? {
          ...COMMON_COLUMNS,
          email: ["username", "email"],
          username: ["username2", "user"],
        }
      : format === "lastpass"
        ? {
            ...COMMON_COLUMNS,
            notes: ["extra", "note", "notes"],
            collections: ["grouping", "collections", "category", "folder"],
            favorite: ["fav", "favorite", "favourite"],
          }
        : COMMON_COLUMNS;
  const mapping: CsvColumnMapping = {};
  for (const field of Object.keys(CSV_LOGIN_FIELDS) as CsvLoginField[]) {
    const automatic = columns[field]
      .map((name) => normalized.indexOf(name))
      .find((index) => index >= 0);
    const index = overrides[field] ?? automatic;
    if (
      index !== undefined &&
      (index === -1 || (index >= 0 && index < headers.length))
    ) {
      mapping[field] = index;
    }
  }
  const typeIndex = format === "bitwarden" ? normalized.indexOf("type") : -1;
  const customIndex =
    format === "bitwarden" ? normalized.indexOf("fields") : -1;
  const firefoxCreatedIndex =
    format === "firefox" ? normalized.indexOf("timecreated") : -1;
  const firefoxLastUsedIndex =
    format === "firefox" ? normalized.indexOf("timelastused") : -1;
  const firefoxPwChangedIndex =
    format === "firefox" ? normalized.indexOf("timepasswordchanged") : -1;
  const recognized = new Set([
    ...Object.values(mapping),
    typeIndex,
    customIndex,
    firefoxCreatedIndex,
    firefoxLastUsedIndex,
    firefoxPwChangedIndex,
  ]);
  const unmappedWithValues = new Set<number>();
  for (const row of rows.slice(1)) {
    row.forEach((value, index) => {
      if (index < headers.length && !recognized.has(index) && value !== "")
        unmappedWithValues.add(index);
    });
  }
  const ignoredColumns = headers.filter((_, index) =>
    unmappedWithValues.has(index),
  );
  const entries: CsvImportEntry[] = [];
  const entryRows: number[] = [];
  const skipped: RowNotice[] = [];
  const warnings: RowNotice[] = [];
  const mappedColumns = Object.values(mapping).filter((index) => index >= 0);
  const importableColumns: CsvLoginField[] = [
    "title",
    "url",
    "additionalUrls",
    "username",
    "email",
    "alternateUsername",
    "password",
    "notes",
    "totp",
  ];
  const mappingError =
    new Set(mappedColumns).size !== mappedColumns.length
      ? "Assign each CSV column to only one login field."
      : importableColumns.some((field) => (mapping[field] ?? -1) >= 0)
        ? ""
        : "Map at least one login column to continue.";
  const preview = {
    format,
    headers,
    mapping,
    mappingError,
    ignoredColumns,
    totalRows: rows.length - 1,
    entries,
    entryRows,
    skipped,
    warnings,
  };
  if (mappingError) return preview;

  for (let i = 1; i < rows.length; i++) {
    const rowNumber = i + 1;
    const row = rows[i]!;
    if (row.every((value) => value.trim() === "")) continue;
    const rawType = row[typeIndex]?.trim().toLowerCase();
    if (rawType && rawType !== "login" && rawType !== "1") {
      skipped.push({ row: rowNumber, reason: "Skipped non-login entry." });
      continue;
    }
    if (
      row.length > headers.length &&
      row.slice(headers.length).some((cell) => cell !== "")
    ) {
      skipped.push({
        row: rowNumber,
        reason: "Row has values beyond the header columns.",
      });
      continue;
    }
    const cell = (field: CsvLoginField) => row[mapping[field] ?? -1] ?? "";
    const username = cell("username").trim();
    const email = cell("email").trim();
    const alternateUsername = cell("alternateUsername").trim();
    const password = cell("password");
    const favorite = ["1", "true", "yes"].includes(
      cell("favorite").trim().toLowerCase(),
    );
    const rawOtp = cell("totp").trim();
    const totp = rawOtp && isValidTotpSetup(rawOtp) ? rawOtp : "";
    const rawWebsite = cell("url").trim();
    const websites: string[] = [];
    const custom: CredentialCustomField[] = [];
    const rowWarnings: string[] = [];
    const primarySites = rawWebsite.split(/[\r\n]+/);
    // Bitwarden joins URIs with commas, which may also appear inside a URL path or query.
    if (
      format === "bitwarden" &&
      normalized[mapping.url ?? -1] === "login_uri" &&
      rawWebsite.includes(",")
    ) {
      const parts = rawWebsite.split(",").map((part) => part.trim());
      const whole = parseUrlInfo(rawWebsite);
      if (
        !whole.valid &&
        parts.slice(1).every((part) => /^https?:\/\//i.test(part))
      ) {
        primarySites.splice(0, primarySites.length, ...parts);
      } else if (
        !whole.valid ||
        parts.slice(1).some((part) => /^https?:\/\//i.test(part))
      ) {
        if (!whole.valid) primarySites.length = 0;
        custom.push({
          label: "Original Bitwarden websites",
          value: rawWebsite,
          hidden: true,
        });
        rowWarnings.push(
          "Review the comma-separated Bitwarden website value before adding linked sites.",
        );
      }
    }
    const rawSites = [
      ...primarySites,
      ...cell("additionalUrls").split(/[\r\n]+/),
    ];
    if (
      rawSites.some((site) =>
        /^(javascript|data|vbscript|file):/i.test(
          normalizeWebsite(site.trim()),
        ),
      )
    ) {
      skipped.push({
        row: rowNumber,
        reason: "Skipped entry with unsupported URL scheme.",
      });
      continue;
    }
    for (const rawSite of rawSites) {
      const trimmed = rawSite.trim();
      if (!trimmed) continue;
      const website = normalizeWebsite(trimmed);
      const href = parseUrlInfo(website).safeHref;
      if (href) {
        if (!websites.includes(href)) websites.push(href);
        if (website !== trimmed)
          rowWarnings.push("Recovered a website from a pasted Markdown link.");
      } else {
        custom.push({
          label: "Original website or app",
          value: trimmed,
          hidden: true,
        });
        rowWarnings.push(
          "Kept an unsupported website or app in a hidden custom field.",
        );
      }
    }
    if (rawOtp && !totp) {
      custom.push({ label: "Authenticator key", value: rawOtp, hidden: true });
      rowWarnings.push(
        "Kept unsupported authenticator setup in a hidden custom field.",
      );
    }
    const sourceCustom = row[customIndex];
    if (sourceCustom) {
      custom.push({
        label: "Bitwarden custom fields",
        value: sourceCustom,
        hidden: true,
      });
      rowWarnings.push(
        "Kept Bitwarden custom fields together in a hidden field.",
      );
    }
    const url = websites[0] ?? "";
    const notes = cell("notes");
    const name = cell("title").trim();
    if (
      !websites.length &&
      !username &&
      !email &&
      !alternateUsername &&
      !password.trim() &&
      !notes &&
      !rawOtp &&
      !custom.length
    ) {
      skipped.push({ row: rowNumber, reason: "Empty login." });
      continue;
    }
    const collectionsCell = cell("collections");
    const collectionHeader = normalized[mapping.collections ?? -1];
    const collections = [
      ...new Set(
        (collectionHeader === "collections" || collectionHeader === "tags"
          ? collectionsCell.split(/[,\r\n]+/)
          : [collectionsCell]
        )
          .map((part) => part.trim())
          .filter(Boolean),
      ),
    ];
    const candidate = credentialFormSchema.safeParse({
      title:
        name ||
        parseUrlInfo(url).displayLabel ||
        username ||
        email ||
        alternateUsername ||
        "Imported login",
      url,
      username,
      password,
      notes,
      favorite,
      custom,
      ...(email ? { email } : {}),
      ...(alternateUsername ? { alternateUsername } : {}),
      ...(websites.length > 1 ? { additionalUrls: websites.slice(1) } : {}),
      ...(collections.length ? { collections } : {}),
      ...(totp ? { totp } : {}),
    });
    if (!candidate.success) {
      const field = candidate.error.issues[0]?.path[0];
      skipped.push({
        row: rowNumber,
        reason: `Invalid or oversized ${typeof field === "string" ? field : "login"}.`,
      });
      continue;
    }
    const createdAt =
      firefoxCreatedIndex >= 0
        ? parseEpochMsToIso(row[firefoxCreatedIndex])
        : undefined;
    const lastUsedAt =
      firefoxLastUsedIndex >= 0
        ? parseEpochMsToIso(row[firefoxLastUsedIndex])
        : undefined;
    const passwordChangedAt =
      firefoxPwChangedIndex >= 0
        ? parseEpochMsToIso(row[firefoxPwChangedIndex])
        : undefined;
    const finalEntry: CsvImportEntry = {
      ...candidate.data,
      ...(createdAt ? { createdAt } : {}),
      ...(lastUsedAt ? { lastUsedAt } : {}),
      ...(passwordChangedAt ? { passwordChangedAt } : {}),
    };
    try {
      const plaintext = validateCredentialPlaintext({
        ...finalEntry,
        schema: 1,
        updatedAt: "2000-01-01T00:00:00.000Z",
      });
      if (
        UTF8_ENCODER.encode(JSON.stringify(plaintext)).byteLength + 16 >
        MAX_RECORD_CIPHERTEXT_BYTES
      ) {
        throw new Error("Credential exceeds the encrypted record size limit");
      }
    } catch (error) {
      skipped.push({
        row: rowNumber,
        reason: error instanceof Error ? error.message : "Invalid login.",
      });
      continue;
    }
    for (const reason of new Set(rowWarnings))
      warnings.push({ row: rowNumber, reason });
    entries.push(finalEntry);
    entryRows.push(rowNumber);
  }
  return preview;
}

export type SecureNoteCsvEntry = {
  row: number;
  title: string;
  body: string;
  color: SecureNoteColor;
  extraPreview: string;
};

export type SecureNotesCsvPreview = {
  headers: string[];
  totalRows: number;
  entries: SecureNoteCsvEntry[];
  skipped: RowNotice[];
};

const NOTE_TITLE_HEADERS = ["title", "name", "item name", "subject"];
const NOTE_BODY_HEADERS = ["note", "notes", "content", "body", "text", "extra"];
const NOTE_COLOR_HEADERS = ["color", "colour"];
const NOTE_TYPE_HEADERS = ["type", "item type"];
const VALID_NOTE_COLORS = new Set<string>(SECURE_NOTE_COLORS);
const MAX_NOTE_TITLE_CHARS = 256;
const MAX_NOTE_BODY_CHARS = 16384;

export function parseSecureNotesCsv(csvText: string): SecureNotesCsvPreview {
  if (UTF8_ENCODER.encode(csvText).byteLength > MAX_CSV_IMPORT_BYTES) {
    throw new Error("CSV file exceeds the 5 MiB limit.");
  }
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) {
    throw new Error(
      "CSV must include a header row and at least one secure note row.",
    );
  }
  if (rows.length - 1 > MAX_CSV_IMPORT_ROWS) {
    throw new Error("CSV exceeds the 10,000-row safety limit.");
  }

  const headers = rows[0]!.map((cell) => cell.trim());
  if (headers.length > 128) throw new Error("CSV has more than 128 columns.");
  const normalized = headers.map((cell) =>
    cell
      .replace(/^\*\*(.*?)\*\*$/, "$1")
      .trim()
      .toLowerCase(),
  );

  const findHeader = (candidates: readonly string[]) =>
    candidates.map((c) => normalized.indexOf(c)).find((i) => i >= 0) ?? -1;

  let titleIndex = findHeader(NOTE_TITLE_HEADERS);
  let bodyIndex = findHeader(NOTE_BODY_HEADERS);
  const colorIndex = findHeader(NOTE_COLOR_HEADERS);
  const typeIndex = findHeader(NOTE_TYPE_HEADERS);

  if (titleIndex < 0 && bodyIndex < 0) {
    titleIndex = 0;
    bodyIndex = headers.length > 1 ? 1 : -1;
  }

  const knownIndices = new Set(
    [titleIndex, bodyIndex, colorIndex, typeIndex].filter((i) => i >= 0),
  );

  const entries: SecureNoteCsvEntry[] = [];
  const skipped: RowNotice[] = [];

  for (let i = 1; i < rows.length; i++) {
    const rowNumber = i + 1;
    const row = rows[i]!;
    if (row.every((cell) => cell.trim() === "")) continue;

    if (typeIndex >= 0) {
      const rawType = (row[typeIndex] ?? "").trim().toLowerCase();
      if (
        rawType &&
        rawType !== "note" &&
        rawType !== "secure note" &&
        rawType !== "secure_note" &&
        rawType !== "securenote"
      ) {
        skipped.push({
          row: rowNumber,
          reason: `Skipped non-note item type "${row[typeIndex]!.trim()}".`,
        });
        continue;
      }
    }

    const rawTitle = titleIndex >= 0 ? (row[titleIndex] ?? "").trim() : "";
    const rawBody = bodyIndex >= 0 ? (row[bodyIndex] ?? "") : "";
    const rawColor =
      colorIndex >= 0 ? (row[colorIndex] ?? "").trim().toLowerCase() : "";
    const color: SecureNoteColor = VALID_NOTE_COLORS.has(rawColor)
      ? (rawColor as SecureNoteColor)
      : "gray";

    const extraParts: string[] = [];
    for (let col = 0; col < headers.length; col++) {
      if (knownIndices.has(col)) continue;
      const val = (row[col] ?? "").trim();
      if (!val) continue;
      extraParts.push(headers[col] ? `${headers[col]}: ${val}` : val);
    }

    const mergedBody = [rawBody.trim(), ...extraParts]
      .filter(Boolean)
      .join("\n\n")
      .slice(0, MAX_NOTE_BODY_CHARS);
    const title = (rawTitle || mergedBody.split(/\r?\n/)[0]?.trim() || "Untitled note").slice(
      0,
      MAX_NOTE_TITLE_CHARS,
    );

    entries.push({
      row: rowNumber,
      title,
      body: mergedBody,
      color,
      extraPreview: extraParts.join(" · "),
    });
  }

  return {
    headers,
    totalRows: rows.length - 1,
    entries,
    skipped,
  };
}
