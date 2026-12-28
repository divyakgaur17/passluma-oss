import {
  assertExactKeys,
  assertPlaintextBounds,
  concatBytes,
  fromBase64Url,
  randomBytes,
  sha256Base64Url,
  toBase64Url,
  toWebCryptoBytes,
  utf8Bytes,
} from "./encoding.js";
import { importAesGcmKey } from "./kdf.js";

export const MAX_ATTACHMENT_PLAINTEXT_BYTES = 10 * 1024 * 1024; // 10 MiB
export const MAX_ITEM_ATTACHMENTS = 10;
export const DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES = 100 * 1024 * 1024; // 100 MiB

const ATTACHMENT_MAGIC = Uint8Array.from([0x50, 0x4c, 0x41, 0x54, 0x54, 0x31]); // "PLATT1"
const NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
export const ATTACHMENT_ENVELOPE_OVERHEAD_BYTES =
  ATTACHMENT_MAGIC.byteLength + NONCE_BYTES + GCM_TAG_BYTES; // 34 bytes
export const MAX_ATTACHMENT_CIPHERTEXT_BYTES =
  MAX_ATTACHMENT_PLAINTEXT_BYTES + ATTACHMENT_ENVELOPE_OVERHEAD_BYTES;

const ATTACHMENT_ID_PATTERN = /^att_[A-Za-z0-9_-]{16,64}$/;
const MIME_TYPE_PATTERN = /^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}\/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$/;
const WINDOWS_RESERVED_NAME =
  /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\s*(?:\..*)?)?$/i;

export type VaultAttachmentRefV1 = {
  attachmentId: string;
  fileName: string;
  mimeType: string;
  sizeBytes: number;
  ciphertextBytes: number;
  plaintextSha256: string;
  ciphertextSha256: string;
  fileKey: string;
  createdAt: string;
};

const ATTACHMENT_REF_KEYS = [
  "attachmentId",
  "fileName",
  "mimeType",
  "sizeBytes",
  "ciphertextBytes",
  "plaintextSha256",
  "ciphertextSha256",
  "fileKey",
  "createdAt",
] as const;

export function generateAttachmentId(): string {
  return "att_" + toBase64Url(randomBytes(18));
}

export function validateAttachmentId(value: unknown): string {
  if (typeof value !== "string" || !ATTACHMENT_ID_PATTERN.test(value)) {
    throw new Error("Invalid attachmentId");
  }
  return value;
}

/**
 * Sanitizes an untrusted filename so it cannot cause path traversal,
 * control-character injection, Unicode bidi extension spoofing, or Windows
 * reserved-device collisions when displayed or downloaded.
 */
export function sanitizeAttachmentFileName(input: unknown): string {
  const raw = typeof input === "string" ? input : "";
  let cleaned = "";
  for (const ch of raw) {
    const code = ch.codePointAt(0) ?? 0;
    if (
      code <= 0x1f ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0x061c ||
      code === 0x200e ||
      code === 0x200f ||
      code === 0x2028 ||
      code === 0x2029 ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff ||
      (code >= 0xd800 && code <= 0xdfff)
    ) {
      continue;
    }
    if (ch === "/" || ch === "\\" || ch === ":" || ch === "*" || ch === "?" || ch === '"' || ch === "<" || ch === ">" || ch === "|") {
      cleaned += "_";
    } else {
      cleaned += ch;
    }
  }
  const guardName = (candidate: string): string => {
    const trimmed = candidate.replace(/^[\s.]+/u, "").replace(/[\s.]+$/u, "");
    if (!trimmed) return "attachment.bin";
    return WINDOWS_RESERVED_NAME.test(trimmed) ? `file_${trimmed}` : trimmed;
  };
  cleaned = guardName(cleaned);
  // Truncate safely on Unicode codepoint boundaries within 255 UTF-8 bytes.
  if (utf8Bytes(cleaned).byteLength > 255) {
    const dotIndex = cleaned.lastIndexOf(".");
    const ext =
      dotIndex > 0 && cleaned.length - dotIndex <= 16
        ? cleaned.slice(dotIndex)
        : "";
    const extBytes = utf8Bytes(ext).byteLength;
    const stemLimit = Math.max(16, 255 - extBytes);
    let stem = "";
    for (const ch of dotIndex > 0 && ext ? cleaned.slice(0, dotIndex) : cleaned) {
      if (utf8Bytes(stem + ch).byteLength > stemLimit) break;
      stem += ch;
    }
    cleaned = guardName((stem.replace(/[\s.]+$/u, "") || "attachment") + ext);
  }
  return cleaned;
}

export function normalizeAttachmentMimeType(input: unknown): string {
  if (typeof input !== "string") return "application/octet-stream";
  const base = input.split(";")[0]?.trim().toLowerCase() ?? "";
  if (base.length > 128 || !MIME_TYPE_PATTERN.test(base)) {
    return "application/octet-stream";
  }
  return base;
}

/**
 * Strictly checks both MIME allowlist and magic-byte file headers before any
 * raster bitmap decoding. Explicitly rejects SVG, XML, HTML, PDF, and scripts.
 */
export function isSafeRasterPreviewImage(
  mimeType: string,
  bytes: Uint8Array,
): boolean {
  const normalized = normalizeAttachmentMimeType(mimeType);
  if (bytes.byteLength < 12) return false;
  if (normalized === "image/png") {
    return (
      bytes[0] === 0x89 &&
      bytes[1] === 0x50 &&
      bytes[2] === 0x4e &&
      bytes[3] === 0x47 &&
      bytes[4] === 0x0d &&
      bytes[5] === 0x0a &&
      bytes[6] === 0x1a &&
      bytes[7] === 0x0a
    );
  }
  if (normalized === "image/jpeg") {
    return bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  }
  if (normalized === "image/webp") {
    return (
      bytes[0] === 0x52 &&
      bytes[1] === 0x49 &&
      bytes[2] === 0x46 &&
      bytes[3] === 0x46 &&
      bytes[8] === 0x57 &&
      bytes[9] === 0x45 &&
      bytes[10] === 0x42 &&
      bytes[11] === 0x50
    );
  }
  return false;
}

function attachmentBlobAad(
  attachmentId: string,
  sizeBytes: number,
  plaintextSha256: string,
): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify([
      "passluma-attachment-blob",
      1,
      attachmentId,
      sizeBytes,
      plaintextSha256,
    ]),
  );
}

export function validateVaultAttachmentRef(
  value: unknown,
): VaultAttachmentRefV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid attachment reference");
  }
  const obj = value as Record<string, unknown>;
  assertExactKeys(obj, ATTACHMENT_REF_KEYS, "attachment reference");
  const attachmentId = validateAttachmentId(obj.attachmentId);
  const rawName = assertPlaintextBounds(obj.fileName, 255, "attachment fileName");
  const fileName = sanitizeAttachmentFileName(rawName);
  if (!rawName.trim() || fileName !== rawName) {
    throw new Error("Attachment fileName must be sanitized");
  }
  const rawMime = assertPlaintextBounds(obj.mimeType, 128, "attachment mimeType");
  const mimeType = normalizeAttachmentMimeType(rawMime);
  if (rawMime !== mimeType) {
    throw new Error("Invalid attachment mimeType");
  }
  if (
    typeof obj.sizeBytes !== "number" ||
    !Number.isSafeInteger(obj.sizeBytes) ||
    obj.sizeBytes < 1 ||
    obj.sizeBytes > MAX_ATTACHMENT_PLAINTEXT_BYTES
  ) {
    throw new Error("Invalid attachment sizeBytes");
  }
  const expectedCiphertextBytes =
    obj.sizeBytes + ATTACHMENT_ENVELOPE_OVERHEAD_BYTES;
  if (
    typeof obj.ciphertextBytes !== "number" ||
    obj.ciphertextBytes !== expectedCiphertextBytes
  ) {
    throw new Error("Invalid attachment ciphertextBytes");
  }
  fromBase64Url(obj.plaintextSha256, 32);
  fromBase64Url(obj.ciphertextSha256, 32);
  fromBase64Url(obj.fileKey, 32);
  if (
    typeof obj.createdAt !== "string" ||
    obj.createdAt.length > 64 ||
    Number.isNaN(Date.parse(obj.createdAt))
  ) {
    throw new Error("Invalid attachment createdAt");
  }
  return {
    attachmentId,
    fileName,
    mimeType,
    sizeBytes: obj.sizeBytes,
    ciphertextBytes: obj.ciphertextBytes,
    plaintextSha256: obj.plaintextSha256 as string,
    ciphertextSha256: obj.ciphertextSha256 as string,
    fileKey: obj.fileKey as string,
    createdAt: obj.createdAt,
  };
}

export function validateVaultAttachmentRefs(
  value: unknown,
): VaultAttachmentRefV1[] | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value) || value.length > MAX_ITEM_ATTACHMENTS) {
    throw new Error("Invalid item attachments list");
  }
  const seen = new Set<string>();
  const out: VaultAttachmentRefV1[] = [];
  for (const entry of value) {
    const validated = validateVaultAttachmentRef(entry);
    if (seen.has(validated.attachmentId)) {
      throw new Error("Duplicate attachmentId on item");
    }
    seen.add(validated.attachmentId);
    out.push(validated);
  }
  return out.length > 0 ? out : undefined;
}

export async function encryptAttachmentBlob(input: {
  plaintextBytes: Uint8Array;
  fileName: string;
  mimeType?: string;
  attachmentId?: string;
  createdAt?: string;
}): Promise<{
  ref: VaultAttachmentRefV1;
  encryptedBytes: Uint8Array<ArrayBuffer>;
}> {
  if (!(input.plaintextBytes instanceof Uint8Array)) {
    throw new Error("Invalid attachment bytes");
  }
  const sizeBytes = input.plaintextBytes.byteLength;
  if (sizeBytes < 1) {
    throw new Error("Cannot attach an empty file.");
  }
  if (sizeBytes > MAX_ATTACHMENT_PLAINTEXT_BYTES) {
    throw new Error("Attachment exceeds the 10 MB per-file size limit.");
  }

  const attachmentId =
    input.attachmentId !== undefined
      ? validateAttachmentId(input.attachmentId)
      : generateAttachmentId();
  const fileName = sanitizeAttachmentFileName(input.fileName);
  const mimeType = normalizeAttachmentMimeType(input.mimeType);
  const createdAt = input.createdAt ?? new Date().toISOString();
  if (Number.isNaN(Date.parse(createdAt))) {
    throw new Error("Invalid attachment createdAt");
  }

  const plaintextSha256 = await sha256Base64Url(input.plaintextBytes);
  const rawFileKey = randomBytes(32);
  const nonce = randomBytes(NONCE_BYTES);
  try {
    const cryptoKey = await importAesGcmKey(rawFileKey, false);
    const aad = attachmentBlobAad(attachmentId, sizeBytes, plaintextSha256);
    const cipherBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: aad,
        tagLength: 128,
      },
      cryptoKey,
      toWebCryptoBytes(input.plaintextBytes),
    );
    const encryptedBytes = concatBytes(
      ATTACHMENT_MAGIC,
      nonce,
      new Uint8Array(cipherBuf),
    );
    const ciphertextSha256 = await sha256Base64Url(encryptedBytes);
    const ref: VaultAttachmentRefV1 = {
      attachmentId,
      fileName,
      mimeType,
      sizeBytes,
      ciphertextBytes: encryptedBytes.byteLength,
      plaintextSha256,
      ciphertextSha256,
      fileKey: toBase64Url(rawFileKey),
      createdAt,
    };
    return { ref: validateVaultAttachmentRef(ref), encryptedBytes };
  } finally {
    rawFileKey.fill(0);
  }
}

export async function decryptAttachmentBlob(input: {
  encryptedBytes: Uint8Array;
  ref: VaultAttachmentRefV1;
}): Promise<Uint8Array<ArrayBuffer>> {
  const ref = validateVaultAttachmentRef(input.ref);
  const bytes = input.encryptedBytes;
  if (
    !(bytes instanceof Uint8Array) ||
    bytes.byteLength !== ref.ciphertextBytes ||
    bytes.byteLength <= ATTACHMENT_ENVELOPE_OVERHEAD_BYTES
  ) {
    throw new Error("Attachment ciphertext size mismatch");
  }
  for (let i = 0; i < ATTACHMENT_MAGIC.byteLength; i += 1) {
    if (bytes[i] !== ATTACHMENT_MAGIC[i]) {
      throw new Error("Invalid attachment envelope header");
    }
  }
  const actualCipherSha = await sha256Base64Url(bytes);
  if (actualCipherSha !== ref.ciphertextSha256) {
    throw new Error("Attachment ciphertext integrity check failed");
  }

  const nonce = toWebCryptoBytes(
    bytes.subarray(
      ATTACHMENT_MAGIC.byteLength,
      ATTACHMENT_MAGIC.byteLength + NONCE_BYTES,
    ),
  );
  const ciphertext = toWebCryptoBytes(
    bytes.subarray(ATTACHMENT_MAGIC.byteLength + NONCE_BYTES),
  );
  const rawFileKey = fromBase64Url(ref.fileKey, 32);
  try {
    const cryptoKey = await importAesGcmKey(rawFileKey, false);
    const aad = attachmentBlobAad(
      ref.attachmentId,
      ref.sizeBytes,
      ref.plaintextSha256,
    );
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: aad,
        tagLength: 128,
      },
      cryptoKey,
      ciphertext,
    );
    const plaintext = new Uint8Array(plainBuf);
    if (plaintext.byteLength !== ref.sizeBytes) {
      throw new Error("Decrypted attachment length mismatch");
    }
    const actualPlainSha = await sha256Base64Url(plaintext);
    if (actualPlainSha !== ref.plaintextSha256) {
      throw new Error("Decrypted attachment digest mismatch");
    }
    return plaintext;
  } finally {
    rawFileKey.fill(0);
  }
}
