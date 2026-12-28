import * as SecureStore from "expo-secure-store";

const KEYS = {
  SESSION: "passluma_online_session_v1",
  DEVICE_KEY: "passluma_dpop_device_key_v1",
  BIOMETRIC_VAULT_KEY: "passluma_biometric_vault_key_v1",
  BIOMETRIC_RECOVERY_SECRET: "passluma_biometric_recovery_secret_v1",
  BIOMETRIC_PROMPTED: "passluma.biometricPrompted.v1",
  PIN_VAULT_KEY: "passluma_pin_vault_key_v1",
  ACCOUNT_HINT: "passluma_account_hint_v1",
  MOBILE_PREFS: "passluma_mobile_prefs_v1",
  PASSWORD_HISTORY: "passluma_password_history_v1",
  NOTIFICATIONS_STATE: "passluma_notifications_state_v1",
  BREACH_CACHE: "passluma_breach_cache_v1",
} as const;

export type StoredBreachCache = {
  fingerprint: string;
  compromisedByItemId: Record<string, number>;
  checkedAt: number;
};

export type StoredNotificationsState = {
  readIds: string[];
  dismissedGetStarted: boolean;
};

export const DEFAULT_NOTIFICATIONS_STATE: StoredNotificationsState = {
  readIds: [],
  dismissedGetStarted: false,
};

export type StoredPasswordHistoryEntry = {
  id: string;
  password: string;
  createdAt: number;
};

const MAX_PASSWORD_HISTORY = 25;

export type StoredMobilePrefs = {
  showRichIcons: boolean;
  clearClipboardAfter5Min: boolean;
  universalClipboard: boolean;
  lockOnExit: boolean;
  biometricRecovery: boolean;
  receiveEmails: boolean;
  autoLockMs: number;
};

export const DEFAULT_MOBILE_PREFS: StoredMobilePrefs = {
  showRichIcons: true,
  clearClipboardAfter5Min: true,
  universalClipboard: false,
  lockOnExit: false,
  biometricRecovery: false,
  receiveEmails: true,
  autoLockMs: 5 * 60_000,
};

export type StoredOnlineSession = {
  email: string;
  subject: string;
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
};

export type StoredAccountHint = {
  email: string;
  subject: string;
  biometricsEnabled: boolean;
};

const DEVICE_ONLY_OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

export async function saveOnlineSession(
  session: StoredOnlineSession,
): Promise<void> {
  await SecureStore.setItemAsync(
    KEYS.SESSION,
    JSON.stringify(session),
    DEVICE_ONLY_OPTIONS,
  );
}

export async function loadOnlineSession(): Promise<StoredOnlineSession | null> {
  const raw = await SecureStore.getItemAsync(KEYS.SESSION, DEVICE_ONLY_OPTIONS);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as StoredOnlineSession;
  } catch {
    return null;
  }
}

export async function clearOnlineSession(): Promise<void> {
  await SecureStore.deleteItemAsync(KEYS.SESSION, DEVICE_ONLY_OPTIONS);
}

/**
 * Software fallback storage for the device P-256 DPoP JWK when a platform
 * hardware-keystore signing bridge is unavailable (Android uses non-exportable
 * StrongBox/TEE Hardware Keystore via `PassLumaNativeCrypto`).
 */
export async function saveDeviceKeyJwk(jwk: JsonWebKey): Promise<void> {
  await SecureStore.setItemAsync(
    KEYS.DEVICE_KEY,
    JSON.stringify(jwk),
    DEVICE_ONLY_OPTIONS,
  );
}

export async function loadDeviceKeyJwk(): Promise<JsonWebKey | null> {
  const raw = await SecureStore.getItemAsync(
    KEYS.DEVICE_KEY,
    DEVICE_ONLY_OPTIONS,
  );
  if (!raw) return null;
  try {
    return JSON.parse(raw) as JsonWebKey;
  } catch {
    return null;
  }
}

export async function clearDeviceKeyJwk(): Promise<void> {
  await SecureStore.deleteItemAsync(KEYS.DEVICE_KEY, DEVICE_ONLY_OPTIONS).catch(
    () => undefined,
  );
}

export async function saveAccountHint(hint: StoredAccountHint): Promise<void> {
  await SecureStore.setItemAsync(
    KEYS.ACCOUNT_HINT,
    JSON.stringify(hint),
    DEVICE_ONLY_OPTIONS,
  );
}

export async function loadAccountHint(): Promise<StoredAccountHint | null> {
  const raw = await SecureStore.getItemAsync(
    KEYS.ACCOUNT_HINT,
    DEVICE_ONLY_OPTIONS,
  );
  if (!raw) return null;
  try {
    return JSON.parse(raw) as StoredAccountHint;
  } catch {
    return null;
  }
}

export async function saveMobilePrefs(prefs: StoredMobilePrefs): Promise<void> {
  await SecureStore.setItemAsync(
    KEYS.MOBILE_PREFS,
    JSON.stringify(prefs),
    DEVICE_ONLY_OPTIONS,
  );
}

export async function loadMobilePrefs(): Promise<StoredMobilePrefs> {
  const raw = await SecureStore.getItemAsync(
    KEYS.MOBILE_PREFS,
    DEVICE_ONLY_OPTIONS,
  );
  if (!raw) return { ...DEFAULT_MOBILE_PREFS };
  try {
    const parsed = JSON.parse(raw) as Partial<StoredMobilePrefs>;
    return {
      showRichIcons:
        typeof parsed.showRichIcons === "boolean"
          ? parsed.showRichIcons
          : DEFAULT_MOBILE_PREFS.showRichIcons,
      clearClipboardAfter5Min:
        typeof parsed.clearClipboardAfter5Min === "boolean"
          ? parsed.clearClipboardAfter5Min
          : DEFAULT_MOBILE_PREFS.clearClipboardAfter5Min,
      universalClipboard:
        typeof parsed.universalClipboard === "boolean"
          ? parsed.universalClipboard
          : DEFAULT_MOBILE_PREFS.universalClipboard,
      lockOnExit:
        typeof parsed.lockOnExit === "boolean"
          ? parsed.lockOnExit
          : DEFAULT_MOBILE_PREFS.lockOnExit,
      biometricRecovery:
        typeof parsed.biometricRecovery === "boolean"
          ? parsed.biometricRecovery
          : DEFAULT_MOBILE_PREFS.biometricRecovery,
      receiveEmails:
        typeof parsed.receiveEmails === "boolean"
          ? parsed.receiveEmails
          : DEFAULT_MOBILE_PREFS.receiveEmails,
      autoLockMs:
        typeof parsed.autoLockMs === "number"
          ? parsed.autoLockMs
          : DEFAULT_MOBILE_PREFS.autoLockMs,
    };
  } catch {
    return { ...DEFAULT_MOBILE_PREFS };
  }
}

export type StoredBiometricBundle = {
  v: 1;
  vaultKey: string;
  recoverySecret?: string;
};

function parseBiometricBundle(raw: string | null): StoredBiometricBundle | null {
  if (!raw) return null;
  if (raw.startsWith("{")) {
    try {
      const parsed = JSON.parse(raw) as Partial<StoredBiometricBundle>;
      if (typeof parsed.vaultKey === "string" && parsed.vaultKey.length > 0) {
        return {
          v: 1,
          vaultKey: parsed.vaultKey,
          ...(typeof parsed.recoverySecret === "string" &&
          parsed.recoverySecret.length > 0
            ? { recoverySecret: parsed.recoverySecret }
            : {}),
        };
      }
    } catch {
      return null;
    }
    return null;
  }
  return { v: 1, vaultKey: raw };
}

/**
 * Stores the vaultKey in `KEYS.BIOMETRIC_VAULT_KEY` (`requireAuthentication: true`
 * + `WHEN_UNLOCKED_THIS_DEVICE_ONLY`), and stores any optional Biometric Recovery
 * password in its own dedicated `KEYS.BIOMETRIC_RECOVERY_SECRET` slot (SEC-20) so
 * disabling Biometric Recovery atomically deletes the Master Password without
 * touching or re-prompting for the vault unlock key.
 */
export async function saveBiometricBundle(
  bundle: { vaultKey: string; recoverySecret?: string },
  authenticationPrompt = "Enable biometric unlock for PassLuma",
): Promise<void> {
  // Always delete before adding so iOS SecItemAdd never hits errSecDuplicateItem -> SecItemUpdate
  // (SecItemUpdate on an existing .biometryCurrentSet item can re-prompt or stall the SecureStore queue).
  await SecureStore.deleteItemAsync(
    KEYS.BIOMETRIC_VAULT_KEY,
    DEVICE_ONLY_OPTIONS,
  ).catch(() => undefined);
  const payload: StoredBiometricBundle = {
    v: 1,
    vaultKey: bundle.vaultKey,
  };
  await SecureStore.setItemAsync(
    KEYS.BIOMETRIC_VAULT_KEY,
    JSON.stringify(payload),
    {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
      requireAuthentication: true,
      authenticationPrompt,
    },
  );
  if (bundle.recoverySecret) {
    await saveBiometricRecoverySecret(bundle.recoverySecret);
  }
}

/**
 * Stores the base64-encoded 32-byte vaultKey behind OS hardware biometrics
 * (`requireAuthentication: true` + `WHEN_UNLOCKED_THIS_DEVICE_ONLY`).
 * Master Password is NEVER stored on disk (D-03) unless Biometric Recovery is opted in.
 */
export async function saveBiometricVaultKey(
  vaultKeyBase64: string,
): Promise<void> {
  await saveBiometricBundle(
    { vaultKey: vaultKeyBase64 },
    "Enable biometric unlock for PassLuma",
  );
}

export async function loadBiometricVaultKey(): Promise<string | null> {
  const raw = await SecureStore.getItemAsync(KEYS.BIOMETRIC_VAULT_KEY, {
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    requireAuthentication: true,
    authenticationPrompt: "Unlock PassLuma vault",
  });
  return parseBiometricBundle(raw)?.vaultKey ?? null;
}

export async function clearBiometricVaultKey(): Promise<void> {
  await SecureStore.deleteItemAsync(
    KEYS.BIOMETRIC_VAULT_KEY,
    DEVICE_ONLY_OPTIONS,
  );
}

/**
 * Stores the user's current Master Password behind OS hardware biometrics
 * (`requireAuthentication: true` + `WHEN_UNLOCKED_THIS_DEVICE_ONLY`) ONLY when
 * the user explicitly opts into Biometric Recovery.
 */
export async function saveBiometricRecoverySecret(
  masterPassword: string,
): Promise<void> {
  await SecureStore.deleteItemAsync(
    KEYS.BIOMETRIC_RECOVERY_SECRET,
    DEVICE_ONLY_OPTIONS,
  ).catch(() => undefined);
  await SecureStore.setItemAsync(
    KEYS.BIOMETRIC_RECOVERY_SECRET,
    masterPassword,
    {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
      requireAuthentication: true,
      authenticationPrompt: "Enable biometric recovery for PassLuma",
    },
  );
}

export async function loadBiometricRecoverySecret(): Promise<string | null> {
  // SEC-20: Prefer the dedicated recovery slot so biometric recovery is isolated
  // from BIOMETRIC_VAULT_KEY.
  const dedicated = await SecureStore.getItemAsync(
    KEYS.BIOMETRIC_RECOVERY_SECRET,
    {
      keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
      requireAuthentication: true,
      authenticationPrompt: "Verify with biometrics to reset your Master Password",
    },
  );
  if (dedicated) {
    return dedicated;
  }
  // Backward compatibility for installs that stored recovery bundled in BIOMETRIC_VAULT_KEY.
  const bundledRaw = await SecureStore.getItemAsync(KEYS.BIOMETRIC_VAULT_KEY, {
    keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
    requireAuthentication: true,
    authenticationPrompt: "Verify with biometrics to reset your Master Password",
  });
  return parseBiometricBundle(bundledRaw)?.recoverySecret ?? null;
}

export async function clearBiometricRecoverySecret(): Promise<void> {
  await SecureStore.deleteItemAsync(
    KEYS.BIOMETRIC_RECOVERY_SECRET,
    DEVICE_ONLY_OPTIONS,
  ).catch(() => undefined);
}

export async function loadPasswordHistory(): Promise<
  StoredPasswordHistoryEntry[]
> {
  const raw = await SecureStore.getItemAsync(
    KEYS.PASSWORD_HISTORY,
    DEVICE_ONLY_OPTIONS,
  );
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter(
        (item): item is StoredPasswordHistoryEntry =>
          Boolean(item) &&
          typeof item === "object" &&
          typeof item.id === "string" &&
          typeof item.password === "string" &&
          typeof item.createdAt === "number",
      )
      .slice(0, MAX_PASSWORD_HISTORY);
  } catch {
    return [];
  }
}

export async function appendPasswordHistory(
  password: string,
): Promise<StoredPasswordHistoryEntry[]> {
  const trimmed = password;
  if (!trimmed) return loadPasswordHistory();
  const existing = await loadPasswordHistory();
  const now = Date.now();
  const deduped = existing.filter((entry) => entry.password !== trimmed);
  const next: StoredPasswordHistoryEntry[] = [
    {
      id: `pw_${now.toString(36)}_${Math.random().toString(36).slice(2, 8)}`,
      password: trimmed,
      createdAt: now,
    },
    ...deduped,
  ].slice(0, MAX_PASSWORD_HISTORY);
  await SecureStore.setItemAsync(
    KEYS.PASSWORD_HISTORY,
    JSON.stringify(next),
    DEVICE_ONLY_OPTIONS,
  );
  return next;
}

export async function clearPasswordHistory(): Promise<void> {
  await SecureStore.deleteItemAsync(
    KEYS.PASSWORD_HISTORY,
    DEVICE_ONLY_OPTIONS,
  ).catch(() => undefined);
}

export async function loadNotificationsState(): Promise<StoredNotificationsState> {
  const raw = await SecureStore.getItemAsync(
    KEYS.NOTIFICATIONS_STATE,
    DEVICE_ONLY_OPTIONS,
  );
  if (!raw) return { ...DEFAULT_NOTIFICATIONS_STATE, readIds: [] };
  try {
    const parsed = JSON.parse(raw) as Partial<StoredNotificationsState>;
    return {
      readIds: Array.isArray(parsed.readIds)
        ? parsed.readIds.filter((id): id is string => typeof id === "string")
        : [],
      dismissedGetStarted: Boolean(parsed.dismissedGetStarted),
    };
  } catch {
    return { ...DEFAULT_NOTIFICATIONS_STATE, readIds: [] };
  }
}

export async function saveNotificationsState(
  state: StoredNotificationsState,
): Promise<void> {
  await SecureStore.setItemAsync(
    KEYS.NOTIFICATIONS_STATE,
    JSON.stringify({
      readIds: state.readIds.slice(-200),
      dismissedGetStarted: Boolean(state.dismissedGetStarted),
    }),
    DEVICE_ONLY_OPTIONS,
  );
}

export async function loadBreachCache(): Promise<StoredBreachCache | null> {
  const raw = await SecureStore.getItemAsync(
    KEYS.BREACH_CACHE,
    DEVICE_ONLY_OPTIONS,
  );
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<StoredBreachCache>;
    if (
      typeof parsed.fingerprint !== "string" ||
      !parsed.compromisedByItemId ||
      typeof parsed.compromisedByItemId !== "object"
    ) {
      return null;
    }
    const clean: Record<string, number> = {};
    for (const [k, v] of Object.entries(parsed.compromisedByItemId)) {
      if (typeof v === "number" && Number.isFinite(v) && v > 0) {
        clean[k] = v;
      }
    }
    return {
      fingerprint: parsed.fingerprint,
      compromisedByItemId: clean,
      checkedAt:
        typeof parsed.checkedAt === "number" ? parsed.checkedAt : Date.now(),
    };
  } catch {
    return null;
  }
}

export async function saveBreachCache(
  cache: StoredBreachCache,
): Promise<void> {
  await SecureStore.setItemAsync(
    KEYS.BREACH_CACHE,
    JSON.stringify(cache),
    DEVICE_ONLY_OPTIONS,
  );
}

/**
 * Complete secret wipe for `403 device_revoked` (INV-04).
 */
export async function wipeAllSecureSecrets(): Promise<void> {
  await Promise.all([
    SecureStore.deleteItemAsync(KEYS.SESSION, DEVICE_ONLY_OPTIONS).catch(
      () => undefined,
    ),
    SecureStore.deleteItemAsync(KEYS.DEVICE_KEY, DEVICE_ONLY_OPTIONS).catch(
      () => undefined,
    ),
    SecureStore.deleteItemAsync(
      KEYS.BIOMETRIC_VAULT_KEY,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined),
    SecureStore.deleteItemAsync(
      KEYS.BIOMETRIC_RECOVERY_SECRET,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined),
    SecureStore.deleteItemAsync(
      KEYS.BIOMETRIC_PROMPTED,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined),
    SecureStore.deleteItemAsync(
      KEYS.PIN_VAULT_KEY,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined),
    SecureStore.deleteItemAsync(KEYS.ACCOUNT_HINT, DEVICE_ONLY_OPTIONS).catch(
      () => undefined,
    ),
    SecureStore.deleteItemAsync(KEYS.MOBILE_PREFS, DEVICE_ONLY_OPTIONS).catch(
      () => undefined,
    ),
    SecureStore.deleteItemAsync(
      KEYS.PASSWORD_HISTORY,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined),
    SecureStore.deleteItemAsync(
      KEYS.NOTIFICATIONS_STATE,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined),
    SecureStore.deleteItemAsync(
      KEYS.BREACH_CACHE,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined),
  ]);
}
