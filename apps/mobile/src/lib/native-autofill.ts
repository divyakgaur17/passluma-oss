import { fromBase64Url, toBase64Url } from "@passluma/crypto";
import { Linking, NativeModules, Platform } from "react-native";
import type { DPoPKeyPair, P256PublicJwk } from "./dpop";

export type BrowserAutofillStatus = {
  packageName: string;
  label: string;
  thirdPartyEnabled: boolean;
  statusKnown: boolean;
  supportsSettings: boolean;
};

type PassLumaAutofillNative = {
  decryptAllVaultEntries(
    vaultKeyBase64Url: string,
    issuer: string,
    subject: string,
    vaultId: string,
  ): Promise<string>;
  cacheAutofillVaultContext(
    vaultKeyBase64Url: string,
    issuer: string,
    subject: string,
    vaultId: string,
  ): Promise<boolean>;
  setUnlockedSession(
    vaultKeyBase64Url: string,
    issuer: string,
    subject: string,
    vaultId: string,
    autoLockTimeoutMs: number,
  ): Promise<boolean>;
  clearUnlockedSession(): Promise<boolean>;
  getAutoLockTimeoutMs(): Promise<number>;
  setAutoLockTimeoutMs(timeoutMs: number): Promise<boolean>;
  copySensitiveText(text: string, clearAfterMs: number): Promise<boolean>;
  hasHardwareDPoPKey(): Promise<boolean>;
  getOrCreateHardwareDPoPPublicJwk(): Promise<P256PublicJwk | null>;
  signWithHardwareDPoP(payloadBase64Url: string): Promise<string>;
  deleteHardwareDPoPKey(): Promise<boolean>;
  clearAutofillVaultContext(): Promise<boolean>;
  isAutofillServiceEnabled(): Promise<boolean>;
  openAutofillSettings(): Promise<boolean>;
  getBrowserAutofillStatuses(): Promise<BrowserAutofillStatus[]>;
  openBrowserAutofillSettings(packageName: string): Promise<boolean>;
  hasActiveAutofillSession(): Promise<boolean>;
  completeAutofill(username: string, password: string): Promise<boolean>;
  cancelAutofill(): Promise<boolean>;
};

type PassLumaIosSettingsNative = {
  isAutofillEnabled?: () => Promise<boolean>;
  openAutofillSettings?: () => Promise<boolean>;
  isNotificationsEnabled?: () => Promise<boolean>;
  requestNotificationsPermission?: () => Promise<boolean>;
  hasHardwareDPoPKey?: () => Promise<boolean>;
  getOrCreateHardwareDPoPPublicJwk?: () => Promise<P256PublicJwk | null>;
  signWithHardwareDPoP?: (payloadBase64Url: string) => Promise<string>;
  deleteHardwareDPoPKey?: () => Promise<boolean>;
  writeSafariSyncState?: (signedIn: boolean, email: string | null) => Promise<boolean>;
  decryptAllVaultEntries?: (
    vaultKeyBase64Url: string,
    issuer: string,
    subject: string,
    vaultId: string,
  ) => Promise<string>;
};

function getNative(): PassLumaAutofillNative | null {
  if (Platform.OS !== "android") return null;
  const mod = (NativeModules as { PassLumaAutofill?: PassLumaAutofillNative })
    .PassLumaAutofill;
  return mod ?? null;
}

function getIosNative(): PassLumaIosSettingsNative | null {
  if (Platform.OS !== "ios") return null;
  const mod = (
    NativeModules as { PassLumaClipboard?: PassLumaIosSettingsNative }
  ).PassLumaClipboard;
  return mod ?? null;
}

export async function writeIosSafariSyncState(
  signedIn: boolean,
  email: string | null,
): Promise<boolean> {
  const iosMod = getIosNative();
  if (!iosMod || typeof iosMod.writeSafariSyncState !== "function") {
    return false;
  }
  try {
    return await iosMod.writeSafariSyncState(signedIn, email);
  } catch {
    return false;
  }
}

export async function decryptAllVaultEntriesNative(
  vaultKeyBase64Url: string,
  issuer: string,
  subject: string,
  vaultId: string,
): Promise<string | null> {
  if (Platform.OS === "ios") {
    const iosMod = getIosNative();
    if (!iosMod || typeof iosMod.decryptAllVaultEntries !== "function") {
      return null;
    }
    try {
      return await iosMod.decryptAllVaultEntries(
        vaultKeyBase64Url,
        issuer,
        subject,
        vaultId,
      );
    } catch {
      return null;
    }
  }
  const mod = getNative();
  if (!mod || typeof mod.decryptAllVaultEntries !== "function") return null;
  try {
    return await mod.decryptAllVaultEntries(
      vaultKeyBase64Url,
      issuer,
      subject,
      vaultId,
    );
  } catch {
    return null;
  }
}

export async function cacheAutofillVaultContext(
  vaultKeyBase64Url: string,
  issuer: string,
  subject: string,
  vaultId: string,
): Promise<boolean> {
  const mod = getNative();
  if (!mod || typeof mod.cacheAutofillVaultContext !== "function") return false;
  try {
    return await mod.cacheAutofillVaultContext(
      vaultKeyBase64Url,
      issuer,
      subject,
      vaultId,
    );
  } catch {
    return false;
  }
}

export const DEFAULT_AUTO_LOCK_MS = 15 * 60_000; // Android default: 15 minutes

export async function setNativeUnlockedSession(
  vaultKeyBase64Url: string,
  issuer: string,
  subject: string,
  vaultId: string,
  autoLockTimeoutMs: number,
): Promise<boolean> {
  const mod = getNative();
  if (!mod || typeof mod.setUnlockedSession !== "function") return false;
  try {
    return await mod.setUnlockedSession(
      vaultKeyBase64Url,
      issuer,
      subject,
      vaultId,
      autoLockTimeoutMs,
    );
  } catch {
    return false;
  }
}

export async function clearNativeUnlockedSession(): Promise<void> {
  const mod = getNative();
  if (!mod || typeof mod.clearUnlockedSession !== "function") return;
  try {
    await mod.clearUnlockedSession();
  } catch {
    // Ignore
  }
}

export async function getNativeAutoLockTimeoutMs(): Promise<number> {
  const mod = getNative();
  if (!mod || typeof mod.getAutoLockTimeoutMs !== "function") {
    return DEFAULT_AUTO_LOCK_MS;
  }
  try {
    return await mod.getAutoLockTimeoutMs();
  } catch {
    return DEFAULT_AUTO_LOCK_MS;
  }
}

export async function setNativeAutoLockTimeoutMs(
  timeoutMs: number,
): Promise<void> {
  const mod = getNative();
  if (!mod || typeof mod.setAutoLockTimeoutMs !== "function") return;
  try {
    await mod.setAutoLockTimeoutMs(timeoutMs);
  } catch {
    // Ignore
  }
}

export async function copySensitiveTextNative(
  text: string,
  clearAfterMs: number,
): Promise<boolean> {
  const mod = getNative();
  if (!mod || typeof mod.copySensitiveText !== "function") return false;
  try {
    return await mod.copySensitiveText(text, clearAfterMs);
  } catch {
    return false;
  }
}

export async function hasHardwareDPoPKey(): Promise<boolean> {
  if (Platform.OS === "ios") {
    const iosMod = getIosNative();
    if (!iosMod || typeof iosMod.hasHardwareDPoPKey !== "function") {
      return false;
    }
    try {
      return await iosMod.hasHardwareDPoPKey();
    } catch {
      return false;
    }
  }
  const mod = getNative();
  if (!mod || typeof mod.hasHardwareDPoPKey !== "function") return false;
  try {
    return await mod.hasHardwareDPoPKey();
  } catch {
    return false;
  }
}

/**
 * Returns a hardware-backed non-exportable EC P-256 DPoP signer (`F-03`):
 * - iOS: Apple Secure Enclave (`SecureEnclave.P256.Signing.PrivateKey`)
 * - Android: Hardware Keystore (StrongBox/TEE)
 * Returns `null` when unavailable (e.g. simulators/web).
 */
export async function getOrCreateHardwareDPoPKeyPair(): Promise<DPoPKeyPair | null> {
  const hwMod =
    Platform.OS === "ios"
      ? getIosNative()
      : Platform.OS === "android"
        ? getNative()
        : null;
  if (
    !hwMod ||
    typeof hwMod.getOrCreateHardwareDPoPPublicJwk !== "function" ||
    typeof hwMod.signWithHardwareDPoP !== "function"
  ) {
    return null;
  }
  try {
    const publicJwk = await hwMod.getOrCreateHardwareDPoPPublicJwk();
    if (
      !publicJwk ||
      publicJwk.kty !== "EC" ||
      publicJwk.crv !== "P-256" ||
      typeof publicJwk.x !== "string" ||
      typeof publicJwk.y !== "string"
    ) {
      return null;
    }
    const signFn = hwMod.signWithHardwareDPoP.bind(hwMod);
    return {
      publicJwk,
      signRaw: async (data: Uint8Array) => {
        const sigB64 = await signFn(toBase64Url(data));
        return fromBase64Url(sigB64, 64);
      },
    };
  } catch {
    return null;
  }
}

export async function deleteHardwareDPoPKey(): Promise<void> {
  if (Platform.OS === "ios") {
    const iosMod = getIosNative();
    if (!iosMod || typeof iosMod.deleteHardwareDPoPKey !== "function") return;
    try {
      await iosMod.deleteHardwareDPoPKey();
    } catch {
      // Ignore
    }
    return;
  }
  const mod = getNative();
  if (!mod || typeof mod.deleteHardwareDPoPKey !== "function") return;
  try {
    await mod.deleteHardwareDPoPKey();
  } catch {
    // Ignore
  }
}

export async function clearAutofillVaultContext(): Promise<void> {
  const mod = getNative();
  if (!mod || typeof mod.clearAutofillVaultContext !== "function") return;
  try {
    await mod.clearAutofillVaultContext();
  } catch {
    // Ignore
  }
}

export async function isAutofillServiceEnabled(): Promise<boolean> {
  if (Platform.OS === "ios") {
    const iosMod = getIosNative();
    if (!iosMod || typeof iosMod.isAutofillEnabled !== "function") return false;
    try {
      return await iosMod.isAutofillEnabled();
    } catch {
      return false;
    }
  }
  const mod = getNative();
  if (!mod) return false;
  try {
    return await mod.isAutofillServiceEnabled();
  } catch {
    return false;
  }
}

export async function openAutofillSettings(): Promise<boolean> {
  if (Platform.OS === "ios") {
    const iosMod = getIosNative();
    if (iosMod && typeof iosMod.openAutofillSettings === "function") {
      try {
        return await iosMod.openAutofillSettings();
      } catch {
        // Fall through to generic iOS Settings
      }
    }
    try {
      await Linking.openSettings();
      return true;
    } catch {
      return false;
    }
  }
  const mod = getNative();
  if (!mod) return false;
  try {
    return await mod.openAutofillSettings();
  } catch {
    return false;
  }
}

export async function getBrowserAutofillStatuses(): Promise<
  BrowserAutofillStatus[]
> {
  const mod = getNative();
  if (!mod) return [];
  try {
    return await mod.getBrowserAutofillStatuses();
  } catch {
    return [];
  }
}

export async function openBrowserAutofillSettings(
  packageName: string,
): Promise<boolean> {
  const mod = getNative();
  if (!mod) return false;
  try {
    return await mod.openBrowserAutofillSettings(packageName);
  } catch {
    return false;
  }
}

export async function hasActiveAutofillSession(): Promise<boolean> {
  const mod = getNative();
  if (!mod) return false;
  try {
    return await mod.hasActiveAutofillSession();
  } catch {
    return false;
  }
}

export async function completeAutofill(
  username: string,
  password: string,
): Promise<boolean> {
  const mod = getNative();
  if (!mod) return false;
  try {
    return await mod.completeAutofill(username, password);
  } catch {
    return false;
  }
}

export async function cancelAutofill(): Promise<void> {
  const mod = getNative();
  if (!mod) return;
  try {
    await mod.cancelAutofill();
  } catch {
    // Ignore
  }
}

export async function isNotificationsEnabled(): Promise<boolean> {
  if (Platform.OS === "ios") {
    const iosMod = getIosNative();
    if (!iosMod || typeof iosMod.isNotificationsEnabled !== "function") {
      return false;
    }
    try {
      return Boolean(await iosMod.isNotificationsEnabled());
    } catch {
      return false;
    }
  }
  return false;
}

export async function requestNotificationsPermission(): Promise<boolean> {
  if (Platform.OS === "ios") {
    const iosMod = getIosNative();
    if (iosMod && typeof iosMod.requestNotificationsPermission === "function") {
      try {
        return Boolean(await iosMod.requestNotificationsPermission());
      } catch {
        // Fall through to app settings
      }
    }
    try {
      await Linking.openSettings();
    } catch {
      // Ignore
    }
    return false;
  }
  try {
    await Linking.openSettings();
  } catch {
    // Ignore
  }
  return false;
}
