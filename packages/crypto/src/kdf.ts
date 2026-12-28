import { argon2idAsync } from "@noble/hashes/argon2.js";
import { toExactBytes, toWebCryptoBytes, utf8Bytes } from "./encoding.js";

export type Argon2idParams = {
  kdf: "argon2id";
  kdfVersion: 19;
  m: number;
  t: number;
  p: number;
};

export const DEFAULT_ARGON2ID_PARAMS: Argon2idParams = {
  kdf: "argon2id",
  kdfVersion: 19,
  m: 65536,
  t: 3,
  p: 1,
};

export const KDF_BOUNDS = {
  mMin: 16384,
  mMax: 131072,
  tMin: 1,
  tMax: 6,
  pMin: 1,
  pMax: 2,
} as const;

// SEC-29: OWASP Argon2id minimum floor for newly created vaults (19 MiB, t >= 2).
export const STRICT_KDF_BOUNDS = {
  mMin: 19456,
  mMax: 131072,
  tMin: 2,
  tMax: 6,
  pMin: 1,
  pMax: 2,
} as const;

export function validMasterPassword(password: unknown): password is string {
  return (
    typeof password === "string" &&
    password.length <= 1024 &&
    !/[\uD800-\uDFFF]/u.test(password) &&
    utf8Bytes(password).byteLength <= 1024
  );
}

export const MIN_MASTER_PASSWORD_LENGTH = 10;

export function validNewMasterPassword(password: unknown): password is string {
  return (
    validMasterPassword(password) &&
    [...password].length >= MIN_MASTER_PASSWORD_LENGTH
  );
}

export function validateKdfParams(value: unknown): Argon2idParams {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid KDF parameters");
  }
  const params = value as Record<string, unknown>;
  const m = params.m;
  const t = params.t;
  const p = params.p;
  if (
    params.kdf !== "argon2id" ||
    params.kdfVersion !== 19 ||
    !Number.isSafeInteger(m) ||
    !Number.isSafeInteger(t) ||
    !Number.isSafeInteger(p)
  ) {
    throw new Error("Unsupported KDF configuration");
  }
  const memory = m as number;
  const iterations = t as number;
  const parallelism = p as number;
  if (
    memory < KDF_BOUNDS.mMin ||
    memory > KDF_BOUNDS.mMax ||
    iterations < KDF_BOUNDS.tMin ||
    iterations > KDF_BOUNDS.tMax ||
    parallelism < KDF_BOUNDS.pMin ||
    parallelism > KDF_BOUNDS.pMax
  ) {
    throw new Error("KDF parameters exceed safety bounds");
  }
  return {
    kdf: "argon2id",
    kdfVersion: 19,
    m: memory,
    t: iterations,
    p: parallelism,
  };
}

export function validateStrictKdfParams(value: unknown): Argon2idParams {
  const checked = validateKdfParams(value);
  if (
    checked.m < STRICT_KDF_BOUNDS.mMin ||
    checked.t < STRICT_KDF_BOUNDS.tMin
  ) {
    throw new Error("KDF parameters are below OWASP security minimum");
  }
  return checked;
}

export function importAesGcmKey(
  rawBytes: Uint8Array,
  extractable = false,
): Promise<CryptoKey> {
  if (rawBytes.byteLength !== 32) {
    throw new Error("Invalid AES-256 key length");
  }
  return crypto.subtle.importKey(
    "raw",
    toWebCryptoBytes(rawBytes),
    "AES-GCM",
    extractable,
    ["encrypt", "decrypt"],
  );
}

export type Argon2idProvider = (
  password: Uint8Array,
  salt: Uint8Array,
  params: Argon2idParams,
) => Promise<Uint8Array>;

let customArgon2idProvider: Argon2idProvider | null = null;

/**
 * Override the Argon2id implementation (e.g., native C/Rust module on React Native).
 * Pass `null` to restore the default `@noble/hashes` implementation.
 */
export function setArgon2idProvider(provider: Argon2idProvider | null): void {
  customArgon2idProvider = provider;
}

export async function deriveArgon2idKeyBytes(
  password: string,
  salt: Uint8Array,
  kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
): Promise<Uint8Array<ArrayBuffer>> {
  if (!validMasterPassword(password)) {
    throw new Error("Invalid master password");
  }
  if (!(salt instanceof Uint8Array) || salt.byteLength !== 16) {
    throw new Error("Invalid Argon2id salt");
  }
  const validated = validateKdfParams(kdfParams);
  const input = utf8Bytes(password);
  try {
    const exactSalt = toExactBytes(salt);
    const derived = customArgon2idProvider
      ? await customArgon2idProvider(input, exactSalt, validated)
      : await argon2idAsync(input, exactSalt, {
          m: validated.m,
          t: validated.t,
          p: validated.p,
          dkLen: 32,
          version: 0x13,
          asyncTick: 16,
        });
    if (!(derived instanceof Uint8Array) || derived.byteLength !== 32) {
      throw new Error("Invalid Argon2id derived key length");
    }
    return toExactBytes(derived);
  } finally {
    input.fill(0);
  }
}

export async function deriveWrappingKey(
  password: string,
  salt: Uint8Array,
  kdfParams: Argon2idParams = DEFAULT_ARGON2ID_PARAMS,
): Promise<CryptoKey> {
  const bytes = await deriveArgon2idKeyBytes(password, salt, kdfParams);
  try {
    return await importAesGcmKey(bytes, false);
  } finally {
    bytes.fill(0);
  }
}

const VAULT_WRAP_HKDF_SALT = utf8Bytes("passluma-vault-wrap-hkdf-salt-v2");

/**
 * SEC-29: Derives a domain-separated AES-256-GCM wrapping key via HKDF-SHA256
 * from the Argon2id master output so raw Argon2id bytes are never reused directly
 * across both AES-GCM wrapping and HKDF browser-enrollment subkey derivation.
 */
export async function deriveDomainSeparatedWrappingKey(
  password: string,
  salt: Uint8Array,
  kdfParams: Argon2idParams,
  info: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
  const bytes = await deriveArgon2idKeyBytes(password, salt, kdfParams);
  try {
    const ikm = await crypto.subtle.importKey(
      "raw",
      bytes,
      "HKDF",
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: VAULT_WRAP_HKDF_SALT,
        info,
      },
      ikm,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  } finally {
    bytes.fill(0);
  }
}
