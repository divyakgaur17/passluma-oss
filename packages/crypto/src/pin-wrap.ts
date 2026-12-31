import { deriveArgon2idKeyBytes } from "./kdf.js";
import { fromBase64Url, toBase64Url, utf8Bytes } from "./encoding.js";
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
