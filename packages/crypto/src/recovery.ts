import {
  assertNonEmptyText,
  concatBytes,
  formatBase32Groups,
  fromBase32,
  fromBase64Url,
  randomBytes,
  toBase32,
  toBase64Url,
  toExactBytes,
  utf8Bytes,
} from "./encoding.js";

export type VaultOwner = {
  issuer: string;
  subject: string;
};

export const RECOVERY_SECRET_BYTES = 32;

const RECOVERY_HKDF_SALT = utf8Bytes("PassLuma-recovery-v1");
const ED25519_PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04,
  0x22, 0x04, 0x20,
]);

export function assertVaultOwner(owner: unknown): VaultOwner {
  if (!owner || typeof owner !== "object" || Array.isArray(owner)) {
    throw new Error("Invalid vault owner");
  }
  const value = owner as Record<string, unknown>;
  return {
    issuer: assertNonEmptyText(value.issuer, 256, "issuer"),
    subject: assertNonEmptyText(value.subject, 128, "subject"),
  };
}

export function generateRecoverySecret(): Uint8Array<ArrayBuffer> {
  return randomBytes(RECOVERY_SECRET_BYTES);
}

export function formatRecoveryKey(secretBytes: Uint8Array): string {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.byteLength !== 32) {
    throw new Error("Invalid recovery secret");
  }
  return formatBase32Groups(toBase32(secretBytes), 4);
}

export function parseRecoveryKey(input: string): Uint8Array<ArrayBuffer> {
  return fromBase32(input, RECOVERY_SECRET_BYTES);
}

async function importRecoveryHkdfKey(
  secretBytes: Uint8Array,
): Promise<CryptoKey> {
  if (!(secretBytes instanceof Uint8Array) || secretBytes.byteLength !== 32) {
    throw new Error("Invalid recovery secret");
  }
  return crypto.subtle.importKey(
    "raw",
    toExactBytes(secretBytes),
    "HKDF",
    false,
    ["deriveBits", "deriveKey"],
  );
}

export async function deriveRecoveryWrapKey(
  secretBytes: Uint8Array,
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
): Promise<CryptoKey> {
  const checkedOwner = assertVaultOwner(owner);
  const checkedVaultId = assertNonEmptyText(vaultId, 128, "vaultId");
  if (!Number.isSafeInteger(keyVersion) || keyVersion < 1) {
    throw new Error("Invalid keyVersion");
  }
  const hkdfKey = await importRecoveryHkdfKey(secretBytes);
  const info = utf8Bytes(
    `passluma-recovery-wrap-v1:${checkedOwner.issuer}:${checkedOwner.subject}:${checkedVaultId}:v${keyVersion}`,
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: RECOVERY_HKDF_SALT,
      info,
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function deriveRecoveryAuthMaterial(
  secretBytes: Uint8Array,
  owner: VaultOwner,
  purpose = "passluma-recovery-auth-v1",
): Promise<{ publicKey: string; signingKey: CryptoKey }> {
  const checkedOwner = assertVaultOwner(owner);
  const hkdfKey = await importRecoveryHkdfKey(secretBytes);
  const info = utf8Bytes(
    `${purpose}:${checkedOwner.issuer}:${checkedOwner.subject}`,
  );
  const seedBuffer = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: RECOVERY_HKDF_SALT,
      info,
    },
    hkdfKey,
    256,
  );
  const seed = new Uint8Array(seedBuffer);
  const pkcs8 = concatBytes(ED25519_PKCS8_PREFIX, seed);
  try {
    const extractableKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      "Ed25519",
      true,
      ["sign"],
    );
    const jwk = await crypto.subtle.exportKey("jwk", extractableKey);
    if (
      jwk.kty !== "OKP" ||
      jwk.crv !== "Ed25519" ||
      typeof jwk.x !== "string"
    ) {
      throw new Error("Failed to export Ed25519 recovery public key");
    }
    fromBase64Url(jwk.x, 32);
    const signingKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      "Ed25519",
      false,
      ["sign"],
    );
    return { publicKey: jwk.x, signingKey };
  } finally {
    seed.fill(0);
    pkcs8.fill(0);
  }
}

export function deriveBrowserEnrollmentMaterial(
  passwordKey: Uint8Array,
  owner: VaultOwner,
  vaultId: string,
) {
  return deriveRecoveryAuthMaterial(
    passwordKey,
    owner,
    `passluma-browser-enrollment-v1:${vaultId}`,
  );
}

export function browserEnrollmentMessage(challenge: string, deviceId: string) {
  return `PassLuma browser enrollment v1\n${challenge}\n${deviceId}`;
}

export async function deriveRecoveryPublicKey(
  secretBytes: Uint8Array,
  owner: VaultOwner,
): Promise<string> {
  const { publicKey } = await deriveRecoveryAuthMaterial(secretBytes, owner);
  return publicKey;
}

export function recoveryChallengeDeviceMessage(challenge: string): string {
  return `PassLuma recovery device v1\n${assertNonEmptyText(challenge, 256, "challenge")}`;
}

export function recoveryProofMessage(
  challenge: string,
  candidateDeviceId: string,
): string {
  return `PassLuma recovery device v1\n${assertNonEmptyText(challenge, 256, "challenge")}\n${assertNonEmptyText(candidateDeviceId, 128, "candidateDeviceId")}`;
}

export async function signRecoveryProof(
  secretBytes: Uint8Array,
  owner: VaultOwner,
  challenge: string,
  candidateDeviceId: string,
): Promise<{ publicKey: string; signature: string }> {
  const { publicKey, signingKey } = await deriveRecoveryAuthMaterial(
    secretBytes,
    owner,
  );
  const payload = utf8Bytes(recoveryProofMessage(challenge, candidateDeviceId));
  const signature = new Uint8Array(
    await crypto.subtle.sign("Ed25519", signingKey, payload),
  );
  return {
    publicKey,
    signature: toBase64Url(signature),
  };
}
