import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { DecryptCommand, EncryptCommand, KMSClient } from "@aws-sdk/client-kms";

const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
export const totpPeriod = 30;
export const totpWindow = 1;
export const maxTotpFailures = 5;
export const totpLockSeconds = 900;

export function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += alphabet[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += alphabet[(value << (5 - bits)) & 31];
  return out;
}

export function generateTotpSecret() {
  const raw = randomBytes(20);
  return { raw, base32: encodeBase32(raw) };
}

export function hotpCode(secret: Uint8Array, counter: number): string {
  const counterBytes = Buffer.alloc(8);
  counterBytes.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac("sha1", secret).update(counterBytes).digest();
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const binary =
    ((hmac[offset]! & 0x7f) << 24) |
    ((hmac[offset + 1]! & 0xff) << 16) |
    ((hmac[offset + 2]! & 0xff) << 8) |
    (hmac[offset + 3]! & 0xff);
  return String(binary % 1_000_000).padStart(6, "0");
}

export function verifyTotp(
  secret: Uint8Array,
  code: unknown,
  nowSeconds: number,
): { matched: boolean; step: number } {
  if (typeof code !== "string" || !/^\d{6}$/.test(code)) {
    return { matched: false, step: -1 };
  }
  const expected = Buffer.from(code, "ascii");
  const current = Math.floor(nowSeconds / totpPeriod);
  let matchedStep = -1;
  for (let delta = -totpWindow; delta <= totpWindow; delta++) {
    const step = current + delta;
    if (step < 0) continue;
    const candidate = Buffer.from(hotpCode(secret, step), "ascii");
    if (timingSafeEqual(candidate, expected) && matchedStep === -1) {
      matchedStep = step;
    }
  }
  return { matched: matchedStep >= 0, step: matchedStep };
}

function encryptionContext(subject: string) {
  return {
    PassLumaPurpose: "totp-secret",
    Subject: subject,
  };
}

export async function encryptTotpSecret(
  kms: KMSClient,
  keyId: string,
  subject: string,
  secret: Uint8Array,
): Promise<Uint8Array> {
  const result = await kms.send(
    new EncryptCommand({
      KeyId: keyId,
      Plaintext: secret,
      EncryptionContext: encryptionContext(subject),
    }),
  );
  if (!result.CiphertextBlob) throw new Error("KMS encryption failed");
  return result.CiphertextBlob;
}

export async function decryptTotpSecret(
  kms: KMSClient,
  keyId: string,
  subject: string,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  const result = await kms.send(
    new DecryptCommand({
      KeyId: keyId,
      CiphertextBlob: ciphertext,
      EncryptionContext: encryptionContext(subject),
    }),
  );
  if (!result.Plaintext || result.Plaintext.length !== 20)
    throw new Error("Invalid decrypted TOTP secret");
  return result.Plaintext;
}
