import {
  MAX_PIN_ATTEMPTS,
  unwrapVaultKeyWithPin,
  wrapVaultKeyWithPin,
  type PinWrappedBlob,
} from "@passluma/crypto";
export {
  MAX_PIN_ATTEMPTS,
  unwrapVaultKeyWithPin,
  wrapVaultKeyWithPin,
  isValidSixDigitPin,
  type PinWrappedBlob,
} from "@passluma/crypto";
import * as SecureStore from "expo-secure-store";

const PIN_KEY = "passluma_pin_vault_key_v1";
const PIN_ATTEMPTS_KEY = "passluma_pin_attempts_v1";
const DEVICE_ONLY_OPTIONS: SecureStore.SecureStoreOptions = {
  keychainAccessible: SecureStore.WHEN_UNLOCKED_THIS_DEVICE_ONLY,
};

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
    SecureStore.setItemAsync(
      PIN_KEY,
      JSON.stringify(blob),
      DEVICE_ONLY_OPTIONS,
    ),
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
      error:
        "PIN disabled after 5 failed attempts. Unlock with your Master Password.",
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
        error:
          "PIN disabled after 5 failed attempts. Unlock with your Master Password.",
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
