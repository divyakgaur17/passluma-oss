import {
  deriveArgon2idKeyBytes,
  fromBase64Url,
  toBase64Url,
  utf8Bytes,
} from "@passluma/crypto";
import * as SecureStore from "expo-secure-store";

const PIN_KEY = "passluma_pin_vault_key_v1";
const PIN_ATTEMPTS_KEY = "passluma_pin_attempts_v1";
const PIN_AAD_V1 = utf8Bytes("passluma-mobile-pin-v1");
const PIN_AAD_V2 = utf8Bytes("passluma-mobile-pin-v2");
const PBKDF2_ITERATIONS = 200_000;
// SEC-34: OWASP-compliant Argon2id floor for mobile PIN wrapping (19 MiB, t=2, p=1).
const PIN_ARGON2ID_PARAMS = {
  kdf: "argon2id" as const,
  kdfVersion: 19 as const,
  m: 19_456,
  t: 2,
  p: 1,
};
export const MAX_PIN_ATTEMPTS = 5;

const DEVICE_ONLY_OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

export type PinWrappedBlob = {
  v: 1 | 2;
  salt: string;
  iv: string;
  ciphertext: string;
  failedAttempts: number;
};

export function isValidSixDigitPin(pin: string): boolean {
  return /^\d{6}$/.test(pin);
}

async function derivePinKeyV1(
  pin: string,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    utf8Bytes(pin),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function derivePinKeyV2(
  pin: string,
  salt: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const keyBytes = await deriveArgon2idKeyBytes(pin, salt, PIN_ARGON2ID_PARAMS);
  try {
    return await crypto.subtle.importKey(
      "raw",
      new Uint8Array(keyBytes),
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    keyBytes.fill(0);
  }
}

export async function wrapVaultKeyWithPin(
  rawVaultKey: Uint8Array,
  pin: string,
): Promise<PinWrappedBlob> {
  if (!isValidSixDigitPin(pin)) {
    throw new Error("PIN must be exactly 6 digits.");
  }
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await derivePinKeyV2(pin, salt);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: PIN_AAD_V2, tagLength: 128 },
    key,
    new Uint8Array(rawVaultKey),
  );
  return {
    v: 2,
    salt: toBase64Url(salt),
    iv: toBase64Url(iv),
    ciphertext: toBase64Url(new Uint8Array(ct)),
    failedAttempts: 0,
  };
}

export async function unwrapVaultKeyWithPin(
  blob: PinWrappedBlob,
  pin: string,
): Promise<Uint8Array> {
  if (!isValidSixDigitPin(pin)) {
    throw new Error("PIN must be exactly 6 digits.");
  }
  if (blob.v !== 1 && blob.v !== 2) {
    throw new Error("Unsupported PIN blob version.");
  }
  const salt = fromBase64Url(blob.salt, 16);
  const iv = fromBase64Url(blob.iv, 12);
  const ct = fromBase64Url(blob.ciphertext);
  const key =
    blob.v === 2
      ? await derivePinKeyV2(pin, salt)
      : await derivePinKeyV1(pin, salt);
  const aad = blob.v === 2 ? PIN_AAD_V2 : PIN_AAD_V1;
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
    key,
    ct,
  );
  return new Uint8Array(plain);
}

async function readDedicatedAttemptCount(): Promise<number> {
  try {
    const raw = await SecureStore.getItemAsync(
      PIN_ATTEMPTS_KEY,
      DEVICE_ONLY_OPTIONS,
    );
    if (!raw) return 0;
    const parsed = Number.parseInt(raw, 10);
    return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : 0;
  } catch {
    return 0;
  }
}

async function writeDedicatedAttemptCount(count: number): Promise<void> {
  if (count <= 0) {
    await SecureStore.deleteItemAsync(
      PIN_ATTEMPTS_KEY,
      DEVICE_ONLY_OPTIONS,
    ).catch(() => undefined);
    return;
  }
  await SecureStore.setItemAsync(
    PIN_ATTEMPTS_KEY,
    String(count),
    DEVICE_ONLY_OPTIONS,
  );
}

export async function hasStoredPin(): Promise<boolean> {
  const raw = await SecureStore.getItemAsync(PIN_KEY, DEVICE_ONLY_OPTIONS);
  return Boolean(raw);
}

export async function savePinVaultKey(
  rawVaultKey: Uint8Array,
  pin: string,
): Promise<void> {
  const blob = await wrapVaultKeyWithPin(rawVaultKey, pin);
  await Promise.all([
    SecureStore.setItemAsync(PIN_KEY, JSON.stringify(blob), DEVICE_ONLY_OPTIONS),
    writeDedicatedAttemptCount(0),
  ]);
}

export async function clearPinVaultKey(): Promise<void> {
  await Promise.all([
    SecureStore.deleteItemAsync(PIN_KEY, DEVICE_ONLY_OPTIONS).catch(
      () => undefined,
    ),
    SecureStore.deleteItemAsync(PIN_ATTEMPTS_KEY, DEVICE_ONLY_OPTIONS).catch(
      () => undefined,
    ),
  ]);
}

/**
 * Unwraps the 32-byte vault key with the user's 6-digit PIN.
 * Enforces a strict 5-attempt lockout tracked in a dedicated SecureStore key
 * (in addition to the blob counter): after 5 wrong PINs the wrapped key is wiped
 * and the user must unlock with their Master Password.
 */
export async function loadVaultKeyWithPin(
  pin: string,
): Promise<{ rawKey: Uint8Array } | { error: string; wiped: boolean }> {
  const [raw, dedicatedAttempts] = await Promise.all([
    SecureStore.getItemAsync(PIN_KEY, DEVICE_ONLY_OPTIONS),
    readDedicatedAttemptCount(),
  ]);
  if (!raw) {
    return { error: "PIN unlock is not configured.", wiped: true };
  }
  let blob: PinWrappedBlob;
  try {
    blob = JSON.parse(raw) as PinWrappedBlob;
  } catch {
    await clearPinVaultKey();
    return { error: "Stored PIN data was invalid.", wiped: true };
  }
  const currentAttempts = Math.max(blob.failedAttempts ?? 0, dedicatedAttempts);
  if (currentAttempts >= MAX_PIN_ATTEMPTS) {
    await clearPinVaultKey();
    return {
      error: "PIN disabled after 5 failed attempts. Unlock with your Master Password.",
      wiped: true,
    };
  }
  try {
    const rawKey = await unwrapVaultKeyWithPin(blob, pin);
    if (currentAttempts > 0) {
      await Promise.all([
        SecureStore.setItemAsync(
          PIN_KEY,
          JSON.stringify({ ...blob, failedAttempts: 0 }),
          DEVICE_ONLY_OPTIONS,
        ),
        writeDedicatedAttemptCount(0),
      ]);
    }
    return { rawKey };
  } catch {
    const nextAttempts = currentAttempts + 1;
    if (nextAttempts >= MAX_PIN_ATTEMPTS) {
      await clearPinVaultKey();
      return {
        error: "PIN disabled after 5 failed attempts. Unlock with your Master Password.",
        wiped: true,
      };
    }
    await Promise.all([
      SecureStore.setItemAsync(
        PIN_KEY,
        JSON.stringify({ ...blob, failedAttempts: nextAttempts }),
        DEVICE_ONLY_OPTIONS,
      ),
      writeDedicatedAttemptCount(nextAttempts),
    ]);
    const remaining = MAX_PIN_ATTEMPTS - nextAttempts;
    return {
      error: `Incorrect PIN (${remaining} ${remaining === 1 ? "attempt" : "attempts"} remaining).`,
      wiped: false,
    };
  }
}
