import { File, Paths } from "expo-file-system";
import { NativeModules, Platform } from "react-native";
import {
  buildAutofillIndex,
  buildIosAutofillCatalog,
} from "./autofill-index";
import {
  parseCredentialExchangeBatches,
  type ParsedCredentialExchangeBatch,
} from "./credential-exchange";
import type { MobileVaultEntry } from "./vault-helpers";

const INDEX_FILENAME = "autofill-index.json";
const CATALOG_FILENAME = "autofill-catalog.json";
const CATALOG_ENC_FILENAME = "autofill-catalog.enc";
const CARDS_PROFILES_FILENAME = "autofill-cards-profiles.json";
const PREFS_FILENAME = "autofill-prefs.json";
const IOS_APP_GROUP = "group.com.passluma.app";

let lastIndexJson = "";
let lastCatalogJson = "";
let lastPrefsJson = "";
let lastCardsProfilesJson = "";
let lastNativePayloadJson = "";
let pendingAutofillSyncTimer: ReturnType<typeof setTimeout> | null = null;
let pendingAutofillSyncArgs: {
  entries: readonly MobileVaultEntry[];
  options?: { showRichIcons?: boolean };
} | null = null;

export type PendingAutofillSave = {
  itemId: string;
  title: string;
  url: string;
  username: string;
  password: string;
  createdAt: number;
};

export type PendingPasskeySave = {
  itemId: string;
  title: string;
  rpId: string;
  rpName: string;
  userName: string;
  userDisplayName: string;
  credentialId: string;
  userHandle: string;
  privateKeyPkcs8: string;
  publicKeySpki: string;
  createdAt: number;
};

type PassLumaIosAutofillNative = {
  saveEncryptedAutofillCatalog?: (catalogJson: string) => Promise<boolean>;
  syncAutofillCredentials?: (entriesJson: string) => Promise<boolean>;
  clearAutofillCredentials?: () => Promise<boolean>;
  drainPendingAutofillSaves?: () => Promise<string>;
  drainAutofillRecentUses?: () => Promise<string>;
  drainPendingPasskeySaves?: () => Promise<string>;
  consumePendingCredentialExchange?: () => Promise<string>;
  clearPendingCredentialExchange?: () => Promise<boolean>;
};

type PassLumaAndroidAutofillNative = {
  syncAndroidPasskeys?: (passkeysJson: string) => Promise<boolean>;
  drainPendingPasskeySaves?: () => Promise<string>;
  clearAndroidPasskeys?: () => Promise<boolean>;
};

function resolveSharedFile(filename: string): File | null {
  try {
    if (Platform.OS === "ios") {
      const shared = Paths.appleSharedContainers[IOS_APP_GROUP];
      return new File(shared ?? Paths.document, filename);
    }
    return new File(Paths.document, filename);
  } catch {
    return null;
  }
}

/**
 * PERF-3: Coalesces rapid bursts of autofill syncs (e.g., foreground resume + sync + edits)
 * into a single debounced native pass and skips redundant disk/Keychain writes when the
 * serialized payload has not changed.
 */
export function syncAutofillIndex(
  entries: readonly MobileVaultEntry[],
  options?: { showRichIcons?: boolean },
): Promise<void> {
  pendingAutofillSyncArgs = { entries, options };
  if (pendingAutofillSyncTimer !== null) {
    clearTimeout(pendingAutofillSyncTimer);
  }
  return new Promise((resolve) => {
    pendingAutofillSyncTimer = setTimeout(() => {
      pendingAutofillSyncTimer = null;
      const args = pendingAutofillSyncArgs;
      pendingAutofillSyncArgs = null;
      if (!args) {
        resolve();
        return;
      }
      void runSyncAutofillIndex(args.entries, args.options).finally(resolve);
    }, 200);
  });
}

async function runSyncAutofillIndex(
  entries: readonly MobileVaultEntry[],
  options?: { showRichIcons?: boolean },
): Promise<void> {
  if (Platform.OS !== "ios") {
    const index = buildAutofillIndex(entries);
    const indexJson = JSON.stringify(index);
    if (indexJson !== lastIndexJson) {
      const indexFile = resolveSharedFile(INDEX_FILENAME);
      if (indexFile) {
        try {
          await indexFile.write(indexJson);
          lastIndexJson = indexJson;
        } catch {
          // Non-fatal: app group may be unavailable in unprovisioned local builds
        }
      }
    }
  }

  if (Platform.OS === "ios") {
    // SEC-39: Share rich-icons opt-out with the iOS AutoFill extension so it
    // never fetches icons.passluma.com when the user disabled rich icons.
    const prefsJson = JSON.stringify({
      showRichIcons: options?.showRichIcons !== false,
    });
    if (prefsJson !== lastPrefsJson) {
      const prefsFile = resolveSharedFile(PREFS_FILENAME);
      if (prefsFile) {
        try {
          await prefsFile.write(prefsJson);
          lastPrefsJson = prefsJson;
        } catch {
          // Non-fatal
        }
      }
    }

    const mod = (
      NativeModules as { PassLumaClipboard?: PassLumaIosAutofillNative }
    ).PassLumaClipboard;

    const catalog = buildIosAutofillCatalog(entries, options);
    const catalogJson = JSON.stringify(catalog);
    if (catalogJson !== lastCatalogJson) {
      if (mod?.saveEncryptedAutofillCatalog) {
        // F-05: Persist AES-256-GCM encrypted catalog (`autofill-catalog.enc`) via native
        // CryptoKit + App Group Keychain key and purge legacy plaintext catalog/index files.
        try {
          const ok = await mod.saveEncryptedAutofillCatalog(catalogJson);
          if (ok) {
            lastCatalogJson = catalogJson;
          }
        } catch {
          // Non-fatal on unprovisioned simulator builds
        }
      } else {
        const catalogFile = resolveSharedFile(CATALOG_FILENAME);
        if (catalogFile) {
          try {
            await catalogFile.write(catalogJson);
            lastCatalogJson = catalogJson;
          } catch {
            // Non-fatal
          }
        }
      }
    }

    if (mod?.syncAutofillCredentials) {
      const byId = new Map<string, MobileVaultEntry>();
      for (const e of entries) byId.set(e.id, e);

      const nativePayload: Array<{
        itemId: string;
        title: string;
        username: string;
        usernames?: string[];
        password: string;
        totpSecret: string;
        hosts: string[];
        secretFields: Record<string, string>;
        passkey?: {
          rpId: string;
          userName: string;
          credentialId: string;
          userHandle: string;
          privateKeyPkcs8: string;
        };
      }> = [];

      for (const row of catalog) {
        const full = byId.get(row.itemId);
        if (!full) continue;
        const item = full.item;
        if (item.schema === 1) {
          if (!item.password && !item.totp) continue;
          const distinctUsers: string[] = [];
          for (const candidate of [
            item.email,
            item.username,
            item.alternateUsername,
          ]) {
            const trimmed = candidate?.trim() ?? "";
            if (
              trimmed &&
              !distinctUsers.some(
                (u) => u.toLowerCase() === trimmed.toLowerCase(),
              )
            ) {
              distinctUsers.push(trimmed);
            }
          }
          nativePayload.push({
            itemId: row.itemId,
            title: row.title,
            username: row.username,
            ...(distinctUsers.length > 0 ? { usernames: distinctUsers } : {}),
            password: item.password || "",
            totpSecret: item.totp || "",
            hosts: row.hosts,
            secretFields: {},
          });
        } else if (item.type === "PASSKEY") {
          if (!item.privateKeyPkcs8 || !item.credentialId || !item.rpId) continue;
          nativePayload.push({
            itemId: row.itemId,
            title: row.title,
            username: item.userName || item.userDisplayName || item.rpId,
            password: "",
            totpSecret: "",
            hosts: [item.rpId.toLowerCase()],
            secretFields: {},
            passkey: {
              rpId: item.rpId.toLowerCase(),
              userName: item.userName || item.userDisplayName || item.rpId,
              credentialId: item.credentialId,
              userHandle: item.userHandle,
              privateKeyPkcs8: item.privateKeyPkcs8,
            },
          });
        } else {
          const secretFields: Record<string, string> = {};
          if (item.type === "PAYMENT_CARD" && item.cardNumber) {
            secretFields.cardNumber = item.cardNumber;
          } else if (item.type === "BANK_ACCOUNT") {
            if (item.accountNumber) secretFields.accountNumber = item.accountNumber;
            if (item.iban) secretFields.iban = item.iban;
          } else if (item.type === "GOVERNMENT_ID" && item.documentNumber) {
            secretFields.documentNumber = item.documentNumber;
          }
          if (Object.keys(secretFields).length > 0) {
            nativePayload.push({
              itemId: row.itemId,
              title: row.title,
              username: row.username,
              password: "",
              totpSecret: "",
              hosts: [],
              secretFields,
            });
          }
        }
      }

      const payloadJson = JSON.stringify(nativePayload);
      if (payloadJson !== lastNativePayloadJson) {
        try {
          await mod.syncAutofillCredentials(payloadJson);
          lastNativePayloadJson = payloadJson;
        } catch {
          // Non-fatal on unprovisioned simulator builds
        }
      }
    }
  } else if (Platform.OS === "android") {
    // PERF-10: Write non-secret card & profile metadata summaries (title + last4 + expiry)
    // so PassLumaAutofillService.onFillRequest never decrypts the full SQLite vault on
    // Android's binder thread. Actual secrets are decrypted only after BiometricPrompt.
    const cards: Array<{
      itemId: string;
      title: string;
      last4: string;
      expMonth: number;
      expYear: number;
    }> = [];
    const profiles: Array<{ itemId: string; title: string }> = [];
    for (const entry of entries) {
      const item = entry.item;
      if (item.schema !== 2 || item.trashedAt) continue;
      if (item.type === "PAYMENT_CARD") {
        const digits = (item.cardNumber ?? "").replace(/\D/g, "");
        if (!digits) continue;
        cards.push({
          itemId: entry.id,
          title: item.title || "Payment Card",
          last4: digits.slice(-4),
          expMonth: Number(item.expirationMonth) || 1,
          expYear: Number(item.expirationYear) || 2030,
        });
      } else if (
        item.type === "PERSONAL_IDENTITY" ||
        item.type === "ADDRESS"
      ) {
        profiles.push({
          itemId: entry.id,
          title: item.title || "Personal Info",
        });
      }
    }
    const cardsProfilesJson = JSON.stringify({ cards, profiles });
    if (cardsProfilesJson !== lastCardsProfilesJson) {
      const cpFile = resolveSharedFile(CARDS_PROFILES_FILENAME);
      if (cpFile) {
        try {
          await cpFile.write(cardsProfilesJson);
          lastCardsProfilesJson = cardsProfilesJson;
        } catch {
          // Non-fatal
        }
      }
    }

    const androidMod = (
      NativeModules as { PassLumaAutofill?: PassLumaAndroidAutofillNative }
    ).PassLumaAutofill;
    if (androidMod?.syncAndroidPasskeys) {
      const passkeys: PendingPasskeySave[] = [];
      for (const entry of entries) {
        const item = entry.item;
        if (
          item.schema !== 2 ||
          item.type !== "PASSKEY" ||
          item.trashedAt ||
          !item.privateKeyPkcs8 ||
          !item.credentialId ||
          !item.rpId
        ) {
          continue;
        }
        passkeys.push({
          itemId: entry.id,
          title: item.title || item.rpName || item.rpId,
          rpId: item.rpId.toLowerCase(),
          rpName: item.rpName || item.rpId,
          userName: item.userName || item.userDisplayName || item.rpId,
          userDisplayName: item.userDisplayName || item.userName || item.rpId,
          credentialId: item.credentialId,
          userHandle: item.userHandle,
          privateKeyPkcs8: item.privateKeyPkcs8,
          publicKeySpki: item.publicKeySpki,
          createdAt: entry.createdAt,
        });
      }
      const passkeysJson = JSON.stringify(passkeys);
      if (passkeysJson !== lastNativePayloadJson) {
        try {
          await androidMod.syncAndroidPasskeys(passkeysJson);
          lastNativePayloadJson = passkeysJson;
        } catch {
          // Non-fatal
        }
      }
    }
  }
}

/**
 * Drains recent autofill usage timestamps recorded by the iOS AutoFill extension
 * (`autofill-recent.json`) so the main app updates and persists `lastUsedAt`.
 */
export async function drainAutofillRecentUses(): Promise<
  Record<string, number>
> {
  if (Platform.OS !== "ios") return {};
  const mod = (
    NativeModules as { PassLumaClipboard?: PassLumaIosAutofillNative }
  ).PassLumaClipboard;
  if (!mod?.drainAutofillRecentUses) return {};
  try {
    const raw = await mod.drainAutofillRecentUses();
    if (!raw) return {};
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: Record<string, number> = {};
    for (const [id, ts] of Object.entries(parsed as Record<string, unknown>)) {
      if (typeof id === "string" && id && typeof ts === "number" && Number.isFinite(ts) && ts > 0) {
        out[id] = Math.round(ts);
      }
    }
    return out;
  } catch {
    return {};
  }
}

/**
 * Drains logins saved via iOS 26.2 Safari AutoFill (`SupportsSavePasswordCredentials`)
 * so the main app encrypts and syncs them into the cloud vault.
 */
export async function drainPendingAutofillSaves(): Promise<
  PendingAutofillSave[]
> {
  if (Platform.OS !== "ios") return [];
  const mod = (
    NativeModules as { PassLumaClipboard?: PassLumaIosAutofillNative }
  ).PassLumaClipboard;
  if (!mod?.drainPendingAutofillSaves) return [];
  try {
    const raw = await mod.drainPendingAutofillSaves();
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (x): x is PendingAutofillSave =>
        Boolean(x) &&
        typeof x === "object" &&
        typeof (x as PendingAutofillSave).itemId === "string" &&
        typeof (x as PendingAutofillSave).password === "string" &&
        Boolean((x as PendingAutofillSave).password),
    );
  } catch {
    return [];
  }
}

export async function drainPendingPasskeySaves(): Promise<
  PendingPasskeySave[]
> {
  let raw: string;
  if (Platform.OS === "ios") {
    const mod = (
      NativeModules as { PassLumaClipboard?: PassLumaIosAutofillNative }
    ).PassLumaClipboard;
    if (!mod?.drainPendingPasskeySaves) return [];
    try {
      raw = await mod.drainPendingPasskeySaves();
    } catch {
      return [];
    }
  } else if (Platform.OS === "android") {
    const androidMod = (
      NativeModules as { PassLumaAutofill?: PassLumaAndroidAutofillNative }
    ).PassLumaAutofill;
    if (!androidMod?.drainPendingPasskeySaves) return [];
    try {
      raw = await androidMod.drainPendingPasskeySaves();
    } catch {
      return [];
    }
  } else {
    return [];
  }
  try {
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (x): x is PendingPasskeySave =>
        Boolean(x) &&
        typeof x === "object" &&
        typeof (x as PendingPasskeySave).itemId === "string" &&
        typeof (x as PendingPasskeySave).credentialId === "string" &&
        typeof (x as PendingPasskeySave).privateKeyPkcs8 === "string" &&
        Boolean((x as PendingPasskeySave).privateKeyPkcs8),
    );
  } catch {
    return [];
  }
}

export async function consumePendingCredentialExchange(): Promise<
  ParsedCredentialExchangeBatch[]
> {
  if (Platform.OS !== "ios") return [];
  const mod = (
    NativeModules as { PassLumaClipboard?: PassLumaIosAutofillNative }
  ).PassLumaClipboard;
  if (!mod?.consumePendingCredentialExchange) return [];
  try {
    const raw = await mod.consumePendingCredentialExchange();
    return parseCredentialExchangeBatches(raw);
  } catch {
    return [];
  }
}

export async function clearPendingCredentialExchange(): Promise<void> {
  if (Platform.OS !== "ios") return;
  const mod = (
    NativeModules as { PassLumaClipboard?: PassLumaIosAutofillNative }
  ).PassLumaClipboard;
  await mod?.clearPendingCredentialExchange?.().catch(() => undefined);
}

/**
 * Removes the shared autofill index, catalog, and iOS QuickType/Keychain credentials
 * on account switch / `403 device_revoked` (INV-04).
 */
export async function clearAutofillIndex(): Promise<void> {
  if (pendingAutofillSyncTimer !== null) {
    clearTimeout(pendingAutofillSyncTimer);
    pendingAutofillSyncTimer = null;
  }
  pendingAutofillSyncArgs = null;
  lastIndexJson = "";
  lastCatalogJson = "";
  lastPrefsJson = "";
  lastCardsProfilesJson = "";
  lastNativePayloadJson = "";
  for (const name of [
    CATALOG_ENC_FILENAME,
    INDEX_FILENAME,
    CATALOG_FILENAME,
    CARDS_PROFILES_FILENAME,
    PREFS_FILENAME,
  ]) {
    const file = resolveSharedFile(name);
    if (file) {
      try {
        if (file.exists) {
          file.delete();
        }
      } catch {
        // Best-effort cleanup
      }
    }
  }

  if (Platform.OS === "ios") {
    const mod = (
      NativeModules as { PassLumaClipboard?: PassLumaIosAutofillNative }
    ).PassLumaClipboard;
    await mod?.clearAutofillCredentials?.().catch(() => undefined);
  } else if (Platform.OS === "android") {
    const androidMod = (
      NativeModules as { PassLumaAutofill?: PassLumaAndroidAutofillNative }
    ).PassLumaAutofill;
    await androidMod?.clearAndroidPasskeys?.().catch(() => undefined);
  }
}
