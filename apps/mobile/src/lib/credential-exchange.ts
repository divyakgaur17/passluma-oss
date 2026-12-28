import type {
  GovernmentIdDocumentType,
  VaultItemPlaintext,
  WifiSecurityType,
} from "@passluma/crypto";
import type { MobileVaultEntry } from "./vault-helpers";

type ExchangeItemDTO = {
  kind: string;
  title?: string;
  favorite?: boolean;
  url?: string | null;
  additionalUrls?: string[] | null;
  username?: string | null;
  email?: string | null;
  password?: string | null;
  totp?: string | null;
  notes?: string | null;
  cardholderName?: string | null;
  cardNumber?: string | null;
  expirationMonth?: number | null;
  expirationYear?: number | null;
  streetLine1?: string | null;
  city?: string | null;
  state?: string | null;
  postalCode?: string | null;
  country?: string | null;
  phone?: string | null;
  documentType?: string | null;
  holderName?: string | null;
  documentNumber?: string | null;
  issuingAuthority?: string | null;
  issueDate?: string | null;
  expirationDate?: string | null;
  firstName?: string | null;
  lastName?: string | null;
  ssid?: string | null;
  wifiSecurity?: string | null;
  apiKey?: string | null;
  sshPrivateKey?: string | null;
  sshKeyType?: string | null;
  // Passkey
  rpId?: string | null;
  credentialId?: string | null;
  userHandle?: string | null;
  userDisplayName?: string | null;
  privateKeyPkcs8?: string | null;
  publicKeySpki?: string | null;
};

type ExchangeBatchDTO = {
  exporterDisplayName?: string;
  items?: ExchangeItemDTO[];
};

export type ParsedCredentialExchangeBatch = {
  exporterDisplayName: string;
  entries: MobileVaultEntry[];
};

const VALID_DOC_TYPES = new Set<GovernmentIdDocumentType>([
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
]);

function normalizeWifiSecurity(raw?: string | null): WifiSecurityType {
  const upper = (raw ?? "").trim().toUpperCase();
  if (upper.includes("WPA3")) return "WPA3";
  if (upper.includes("WPA2")) return "WPA2";
  if (upper === "WPA") return "WPA";
  if (upper === "WEP") return "WEP";
  if (upper === "OPEN" || upper === "NONE") return "OPEN";
  return "WPA2";
}

function generateEntryId(now: number, idx: number): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }
  return `cxf_${now.toString(36)}_${idx}_${Math.random().toString(36).slice(2, 8)}`;
}

function mapDtoToVaultItem(
  dto: ExchangeItemDTO,
  iso: string,
): VaultItemPlaintext | null {
  const title = (dto.title ?? "").trim();
  const notes = (dto.notes ?? "").trim();
  const favorite = Boolean(dto.favorite);

  switch (dto.kind) {
    case "LOGIN": {
      const url = (dto.url ?? "").trim();
      const username = (dto.username ?? dto.email ?? "").trim();
      const email = (dto.email ?? "").trim() || (username.includes("@") ? username : undefined);
      const password = dto.password ?? "";
      const totp = (dto.totp ?? "").trim() || undefined;
      if (!username && !password && !totp) return null;
      return {
        schema: 1,
        title: title || url || username || "Imported login",
        url,
        additionalUrls: (dto.additionalUrls ?? []).filter(Boolean),
        username,
        ...(email ? { email } : {}),
        password,
        ...(totp ? { totp } : {}),
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "SECURE_NOTE": {
      if (!notes && !title) return null;
      return {
        schema: 2,
        type: "SECURE_NOTE",
        title: title || "Imported note",
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "PAYMENT_CARD": {
      // INV-07: Never store CVV, ATM PIN, or UPI PIN
      const cardNumber = (dto.cardNumber ?? "").replace(/\s+/g, "");
      if (!cardNumber && !dto.cardholderName) return null;
      return {
        schema: 2,
        type: "PAYMENT_CARD",
        title: title || "Imported card",
        cardholderName: (dto.cardholderName ?? "").trim(),
        cardNumber,
        expirationMonth: Math.min(12, Math.max(1, dto.expirationMonth || 12)),
        expirationYear: dto.expirationYear || new Date().getFullYear() + 3,
        cardType: "credit",
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "ADDRESS": {
      const streetLine1 = (dto.streetLine1 ?? "").trim();
      if (!streetLine1 && !dto.city) return null;
      return {
        schema: 2,
        type: "ADDRESS",
        title: title || streetLine1 || "Imported address",
        addressType: "residential",
        streetLine1,
        city: dto.city?.trim() || undefined,
        state: dto.state?.trim() || undefined,
        postalCode: dto.postalCode?.trim() || undefined,
        country: dto.country?.trim() || undefined,
        phone: dto.phone?.trim() || undefined,
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "GOVERNMENT_ID": {
      const docType: GovernmentIdDocumentType =
        dto.documentType &&
        VALID_DOC_TYPES.has(dto.documentType as GovernmentIdDocumentType)
          ? (dto.documentType as GovernmentIdDocumentType)
          : "national_id";
      const documentNumber = (dto.documentNumber ?? "").trim();
      if (!documentNumber && !dto.holderName) return null;
      return {
        schema: 2,
        type: "GOVERNMENT_ID",
        title: title || "Imported ID",
        documentType: docType,
        holderName: (dto.holderName ?? title).trim(),
        documentNumber,
        issuingAuthority: dto.issuingAuthority?.trim() || undefined,
        country: dto.country?.trim() || undefined,
        issueDate: dto.issueDate?.trim() || undefined,
        expirationDate: dto.expirationDate?.trim() || undefined,
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "PERSONAL_IDENTITY": {
      const firstName = (dto.firstName ?? "").trim();
      const lastName = (dto.lastName ?? "").trim();
      if (!firstName && !lastName) return null;
      return {
        schema: 2,
        type: "PERSONAL_IDENTITY",
        title: title || [firstName, lastName].filter(Boolean).join(" "),
        profileType: "personal",
        firstName: firstName || title,
        lastName,
        emails: [],
        phones: [],
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "WIFI_CREDENTIAL": {
      const ssid = (dto.ssid ?? title).trim();
      if (!ssid) return null;
      return {
        schema: 2,
        type: "WIFI_CREDENTIAL",
        title: title || ssid,
        ssid,
        password: dto.password ?? "",
        securityType: normalizeWifiSecurity(dto.wifiSecurity),
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "API_KEY": {
      const apiKey = (dto.apiKey ?? "").trim();
      if (!apiKey) return null;
      return {
        schema: 2,
        type: "API_KEY",
        title: title || "Imported API key",
        service: title || (dto.url ?? "API"),
        apiKey,
        endpoint: dto.url?.trim() || undefined,
        expiresAt: dto.expirationDate?.trim() || undefined,
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "SSH_KEY": {
      const privateKey = (dto.sshPrivateKey ?? "").trim();
      if (!privateKey) return null;
      return {
        schema: 2,
        type: "SSH_KEY",
        title: title || "Imported SSH key",
        publicKey: "",
        privateKey,
        keyType: dto.sshKeyType?.trim() || undefined,
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    case "PASSKEY": {
      const rpId = (dto.rpId ?? "").trim().toLowerCase();
      const credentialId = (dto.credentialId ?? "").trim();
      const privateKeyPkcs8 = (dto.privateKeyPkcs8 ?? "").trim();
      const publicKeySpki = (dto.publicKeySpki ?? "").trim();
      if (!rpId || !credentialId || !privateKeyPkcs8) return null;
      const userName = (dto.username ?? "").trim() || rpId;
      return {
        schema: 2,
        type: "PASSKEY",
        title: title || rpId,
        credentialId,
        rpId,
        rpName: title || rpId,
        origin: `https://${rpId}`,
        userHandle: (dto.userHandle ?? "").trim(),
        userName,
        userDisplayName: (dto.userDisplayName ?? "").trim() || userName,
        algorithm: -7,
        privateKeyPkcs8,
        publicKeySpki,
        signCount: 0,
        backupEligible: true,
        backupState: true,
        discoverable: true,
        transports: ["internal", "hybrid"],
        aaguid: "a8f5c7e2-4b91-4d3a-9c6e-1f2a3b4c5d6e",
        notes,
        favorite,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      };
    }
    default:
      return null;
  }
}

export function parseCredentialExchangeBatches(
  rawJson: string,
  now: number = Date.now(),
): ParsedCredentialExchangeBatch[] {
  if (!rawJson || rawJson === "[]") return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];

  const iso = new Date(now).toISOString();
  const batches: ParsedCredentialExchangeBatch[] = [];

  for (const rawBatch of parsed) {
    if (!rawBatch || typeof rawBatch !== "object") continue;
    const dto = rawBatch as ExchangeBatchDTO;
    if (!Array.isArray(dto.items) || dto.items.length === 0) continue;

    const entries: MobileVaultEntry[] = [];
    dto.items.forEach((itemDto, idx) => {
      if (!itemDto || typeof itemDto !== "object") return;
      const mapped = mapDtoToVaultItem(itemDto, iso);
      if (!mapped) return;
      entries.push({
        id: generateEntryId(now, idx),
        revision: 1,
        createdAt: now,
        updatedAt: now,
        item: mapped,
      });
    });

    if (entries.length > 0) {
      batches.push({
        exporterDisplayName:
          typeof dto.exporterDisplayName === "string" &&
          dto.exporterDisplayName.trim().length > 0
            ? dto.exporterDisplayName.trim()
            : "Another app",
        entries,
      });
    }
  }

  return batches;
}
