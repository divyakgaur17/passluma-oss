import {
  assertExactKeys,
  assertNonEmptyText,
  formatBase32Groups,
  fromBase64Url,
  randomBytes,
  sha256Base64Url,
  toBase32,
  toBase64Url,
  toExactBytes,
  utf8Bytes,
  utf8String,
} from "./encoding.js";
import { importAesGcmKey } from "./kdf.js";
import {
  isVaultItemRecord,
  validateVaultRecordPlaintext,
  type VaultItemPlaintext,
} from "./records.js";
import { assertVaultOwner, type VaultOwner } from "./recovery.js";
import { validateRecordEnvelopeV1, type RecordEnvelopeV1 } from "./vault.js";

export type SharePermission = "autofill" | "read" | "edit" | "full";

export function isValidSharePermission(
  value: unknown,
): value is SharePermission {
  return (
    value === "autofill" ||
    value === "read" ||
    value === "edit" ||
    value === "full"
  );
}

export function sharePermissionAllowsEdit(permission: SharePermission): boolean {
  return permission === "edit" || permission === "full";
}

export function sharePermissionAllowsReveal(
  permission: SharePermission,
): boolean {
  return permission !== "autofill";
}

export function sharePermissionAllowsShare(permission: SharePermission): boolean {
  return permission === "full";
}
export type ShareStatus = "pending" | "accepted" | "declined" | "revoked";
export type ShareHistoryEventType =
  | "invited"
  | "accepted"
  | "declined"
  | "item_updated"
  | "permission_updated"
  | "key_rotated"
  | "revoked";

export type P256PublicKeyJwk = {
  crv: "P-256";
  kty: "EC";
  x: string;
  y: string;
};

export type SharingIdentityKeyPairRecordV1 = {
  keyVersion: number;
  encryptionPublicKey: P256PublicKeyJwk;
  encryptionPrivatePkcs8: string;
  signingPublicKey: P256PublicKeyJwk;
  signingPrivatePkcs8: string;
  createdAt: string;
};

export type SharingKeyringPlaintextV1 = {
  version: 1;
  activeKeyVersion: number;
  keys: SharingIdentityKeyPairRecordV1[];
};

export type SharingKeyringEnvelopeV1 = {
  version: 1;
  vaultKeyVersion: number;
  nonce: string;
  ciphertext: string;
};

export type SharingPublicKeyBundleV1 = {
  version: 1;
  issuer: string;
  subject: string;
  keyVersion: number;
  encryptionPublicKey: P256PublicKeyJwk;
  signingPublicKey: P256PublicKeyJwk;
  selfSignature: string;
  updatedAt?: string;
};

export type SharingSafetyFingerprint = {
  safetyCode: string;
  fingerprintId: string;
  encryptionThumbprint: string;
  signingThumbprint: string;
};

export type WrappedShareKeyV1 = {
  version: 1 | 2;
  targetKeyVersion: number;
  targetThumbprint: string;
  ephemeralPublicKey: P256PublicKeyJwk;
  nonce: string;
  wrappedKey: string;
};

export type InviteWrappedShareKeyV1 = {
  version: 1;
  nonce: string;
  wrappedKey: string;
};

export type EncryptedSharePackageV1 = {
  shareId: string;
  ownerSubject: string;
  recipientSubject: string;
  status: ShareStatus;
  permission: SharePermission;
  expiresAt?: number;
  shareKeyVersion: number;
  itemRevision: number;
  encryptedItem: RecordEnvelopeV1;
  ownerWrappedKey?: WrappedShareKeyV1;
  recipientWrappedKey?: WrappedShareKeyV1;
  inviteWrappedKey?: InviteWrappedShareKeyV1;
  manifestRecipientSubject?: string;
  manifestRecipientEncryptionThumbprint?: string;
  recipientKeyVersion: number;
  recipientEncryptionThumbprint: string;
  ownerSigningPublicKey: P256PublicKeyJwk;
  recipientSigningPublicKey?: P256PublicKeyJwk;
  authorSubject: string;
  signature: string;
};

const SHARE_ID_PATTERN = /^shr_[A-Za-z0-9_-]{16,64}$/;
const SHARE_WRAP_SALT = utf8Bytes("PassLuma-share-wrap-v1");
const MAX_KEYRING_VERSIONS = 32;

export function generateShareId(): string {
  return "shr_" + toBase64Url(randomBytes(18));
}

export function validateShareId(value: unknown): string {
  if (typeof value !== "string" || !SHARE_ID_PATTERN.test(value)) {
    throw new Error("Invalid shareId");
  }
  return value;
}

export function normalizeSharingEmail(email: string): string {
  const normalized = email.trim().toLowerCase();
  if (
    !normalized ||
    normalized.length > 254 ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)
  ) {
    throw new Error("Enter a valid email address.");
  }
  return normalized;
}

const ALLOWED_P256_PUBLIC_JWK_KEYS = new Set([
  "crv",
  "kty",
  "x",
  "y",
  "ext",
  "key_ops",
  "use",
  "alg",
  "kid",
  "x5u",
  "x5c",
  "x5t",
  "x5t#S256",
  "x5t#256",
]);

export function normalizeP256PublicKeyJwk(value: unknown): P256PublicKeyJwk {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid P-256 public key");
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    // Ignore absent optional properties materialized as `undefined` (e.g., native JSI/Nitro JWK structs).
    if (obj[key] === undefined) {
      continue;
    }
    if (!ALLOWED_P256_PUBLIC_JWK_KEYS.has(key)) {
      throw new Error(`Unexpected JWK property "${key}"`);
    }
  }
  if (obj.kty !== "EC" || obj.crv !== "P-256") {
    throw new Error("Expected P-256 EC JWK");
  }
  fromBase64Url(obj.x, 32);
  fromBase64Url(obj.y, 32);
  return {
    crv: "P-256",
    kty: "EC",
    x: obj.x as string,
    y: obj.y as string,
  };
}

export function serializeCanonicalP256Jwk(jwk: P256PublicKeyJwk): string {
  const normalized = normalizeP256PublicKeyJwk(jwk);
  // RFC 7638 lexicographical member order: crv, kty, x, y
  return JSON.stringify({
    crv: normalized.crv,
    kty: normalized.kty,
    x: normalized.x,
    y: normalized.y,
  });
}

export async function p256PublicKeyThumbprint(
  jwk: P256PublicKeyJwk,
): Promise<string> {
  return sha256Base64Url(serializeCanonicalP256Jwk(jwk));
}

async function importEcdhPublicKey(jwk: P256PublicKeyJwk): Promise<CryptoKey> {
  const normalized = normalizeP256PublicKeyJwk(jwk);
  return crypto.subtle.importKey(
    "jwk",
    normalized,
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
}

async function importEcdhPrivateKey(pkcs8Base64Url: string): Promise<CryptoKey> {
  const bytes = fromBase64Url(pkcs8Base64Url);
  try {
    return await crypto.subtle.importKey(
      "pkcs8",
      bytes,
      { name: "ECDH", namedCurve: "P-256" },
      false,
      ["deriveBits"],
    );
  } finally {
    bytes.fill(0);
  }
}

async function importEcdsaPublicKey(jwk: P256PublicKeyJwk): Promise<CryptoKey> {
  const normalized = normalizeP256PublicKeyJwk(jwk);
  return crypto.subtle.importKey(
    "jwk",
    normalized,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
}

async function importEcdsaPrivateKey(pkcs8Base64Url: string): Promise<CryptoKey> {
  const bytes = fromBase64Url(pkcs8Base64Url);
  try {
    return await crypto.subtle.importKey(
      "pkcs8",
      bytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
  } finally {
    bytes.fill(0);
  }
}

function identitySignaturePayload(input: {
  issuer: string;
  subject: string;
  keyVersion: number;
  encryptionPublicKey: P256PublicKeyJwk;
  signingPublicKey: P256PublicKeyJwk;
}): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify([
      "passluma-sharing-identity-sig-v1",
      input.issuer,
      input.subject,
      input.keyVersion,
      serializeCanonicalP256Jwk(input.encryptionPublicKey),
      serializeCanonicalP256Jwk(input.signingPublicKey),
    ]),
  );
}

async function generateSharingKeyPairRecord(
  keyVersion: number,
  nowIso = new Date().toISOString(),
): Promise<SharingIdentityKeyPairRecordV1> {
  if (!Number.isSafeInteger(keyVersion) || keyVersion < 1) {
    throw new Error("Invalid sharing keyVersion");
  }
  const [ecdhPair, ecdsaPair] = await Promise.all([
    crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, [
      "deriveBits",
    ]),
    crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
      "sign",
      "verify",
    ]),
  ]);

  const [encPubJwk, encPrivBuf, sigPubJwk, sigPrivBuf] = await Promise.all([
    crypto.subtle.exportKey("jwk", ecdhPair.publicKey),
    crypto.subtle.exportKey("pkcs8", ecdhPair.privateKey),
    crypto.subtle.exportKey("jwk", ecdsaPair.publicKey),
    crypto.subtle.exportKey("pkcs8", ecdsaPair.privateKey),
  ]);

  const encPrivBytes = new Uint8Array(encPrivBuf);
  const sigPrivBytes = new Uint8Array(sigPrivBuf);
  try {
    return {
      keyVersion,
      encryptionPublicKey: normalizeP256PublicKeyJwk(encPubJwk),
      encryptionPrivatePkcs8: toBase64Url(encPrivBytes),
      signingPublicKey: normalizeP256PublicKeyJwk(sigPubJwk),
      signingPrivatePkcs8: toBase64Url(sigPrivBytes),
      createdAt: nowIso,
    };
  } finally {
    encPrivBytes.fill(0);
    sigPrivBytes.fill(0);
  }
}

export async function buildPublicIdentityBundle(
  owner: VaultOwner,
  keyring: SharingKeyringPlaintextV1,
): Promise<SharingPublicKeyBundleV1> {
  const checkedOwner = assertVaultOwner(owner);
  const active = keyring.keys.find(
    (entry) => entry.keyVersion === keyring.activeKeyVersion,
  );
  if (!active) {
    throw new Error("Active sharing key version missing from keyring");
  }
  const signingKey = await importEcdsaPrivateKey(active.signingPrivatePkcs8);
  const payload = identitySignaturePayload({
    issuer: checkedOwner.issuer,
    subject: checkedOwner.subject,
    keyVersion: active.keyVersion,
    encryptionPublicKey: active.encryptionPublicKey,
    signingPublicKey: active.signingPublicKey,
  });
  const sigBytes = new Uint8Array(
    await crypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      signingKey,
      payload,
    ),
  );
  return {
    version: 1,
    issuer: checkedOwner.issuer,
    subject: checkedOwner.subject,
    keyVersion: active.keyVersion,
    encryptionPublicKey: active.encryptionPublicKey,
    signingPublicKey: active.signingPublicKey,
    selfSignature: toBase64Url(sigBytes),
    updatedAt: active.createdAt,
  };
}

export async function createSharingIdentity(input: {
  owner: VaultOwner;
  nowIso?: string;
}): Promise<{
  keyring: SharingKeyringPlaintextV1;
  publicBundle: SharingPublicKeyBundleV1;
}> {
  const checkedOwner = assertVaultOwner(input.owner);
  const pair = await generateSharingKeyPairRecord(1, input.nowIso);
  const keyring: SharingKeyringPlaintextV1 = {
    version: 1,
    activeKeyVersion: 1,
    keys: [pair],
  };
  const publicBundle = await buildPublicIdentityBundle(checkedOwner, keyring);
  return { keyring, publicBundle };
}

export async function rotateSharingIdentity(input: {
  owner: VaultOwner;
  currentKeyring: SharingKeyringPlaintextV1;
  nowIso?: string;
}): Promise<{
  keyring: SharingKeyringPlaintextV1;
  publicBundle: SharingPublicKeyBundleV1;
}> {
  const checkedOwner = assertVaultOwner(input.owner);
  const validated = validateSharingKeyringPlaintext(input.currentKeyring);
  const nextVersion = validated.activeKeyVersion + 1;
  const nextPair = await generateSharingKeyPairRecord(
    nextVersion,
    input.nowIso,
  );
  const retained = [...validated.keys, nextPair].slice(-MAX_KEYRING_VERSIONS);
  const keyring: SharingKeyringPlaintextV1 = {
    version: 1,
    activeKeyVersion: nextVersion,
    keys: retained,
  };
  const publicBundle = await buildPublicIdentityBundle(checkedOwner, keyring);
  return { keyring, publicBundle };
}

export async function verifySharingPublicKeyBundle(
  bundle: unknown,
): Promise<SharingPublicKeyBundleV1> {
  if (!bundle || typeof bundle !== "object" || Array.isArray(bundle)) {
    throw new Error("Invalid sharing public key bundle");
  }
  const obj = bundle as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (
      ![
        "version",
        "issuer",
        "subject",
        "keyVersion",
        "encryptionPublicKey",
        "signingPublicKey",
        "selfSignature",
        "updatedAt",
      ].includes(key)
    ) {
      throw new Error(`Unexpected key "${key}" in sharing bundle`);
    }
  }
  if (
    obj.version !== 1 ||
    typeof obj.keyVersion !== "number" ||
    !Number.isSafeInteger(obj.keyVersion) ||
    obj.keyVersion < 1
  ) {
    throw new Error("Invalid sharing bundle version");
  }
  const owner = assertVaultOwner({ issuer: obj.issuer, subject: obj.subject });
  const encryptionPublicKey = normalizeP256PublicKeyJwk(obj.encryptionPublicKey);
  const signingPublicKey = normalizeP256PublicKeyJwk(obj.signingPublicKey);
  // Import both public keys to guarantee point-on-curve validity.
  await importEcdhPublicKey(encryptionPublicKey);
  const verifyKey = await importEcdsaPublicKey(signingPublicKey);
  const sigBytes = fromBase64Url(obj.selfSignature, 64);
  const payload = identitySignaturePayload({
    issuer: owner.issuer,
    subject: owner.subject,
    keyVersion: obj.keyVersion,
    encryptionPublicKey,
    signingPublicKey,
  });
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    verifyKey,
    sigBytes,
    payload,
  );
  if (!ok) {
    throw new Error("Sharing public key self-signature verification failed");
  }
  return {
    version: 1,
    issuer: owner.issuer,
    subject: owner.subject,
    keyVersion: obj.keyVersion,
    encryptionPublicKey,
    signingPublicKey,
    selfSignature: obj.selfSignature as string,
    ...(typeof obj.updatedAt === "string" ? { updatedAt: obj.updatedAt } : {}),
  };
}

export async function computeSharingSafetyFingerprint(input: {
  subject: string;
  email?: string;
  keyVersion: number;
  encryptionPublicKey: P256PublicKeyJwk;
  signingPublicKey: P256PublicKeyJwk;
}): Promise<SharingSafetyFingerprint> {
  const subject = assertNonEmptyText(input.subject, 128, "subject");
  if (!Number.isSafeInteger(input.keyVersion) || input.keyVersion < 1) {
    throw new Error("Invalid keyVersion");
  }
  const emailPart = input.email ? normalizeSharingEmail(input.email) : "";
  const canonicalEnc = serializeCanonicalP256Jwk(input.encryptionPublicKey);
  const canonicalSig = serializeCanonicalP256Jwk(input.signingPublicKey);
  const payload = utf8Bytes(
    JSON.stringify([
      "passluma-sharing-fingerprint-v1",
      subject,
      emailPart,
      input.keyVersion,
      canonicalEnc,
      canonicalSig,
    ]),
  );
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", payload));
  // Derive 12 groups of 5 decimal digits (60 digits total) deterministically from SHA-256 + counter blocks.
  const groups: string[] = [];
  const blockInput = new Uint8Array(digest.byteLength + 1);
  blockInput.set(digest, 0);
  for (let i = 0; i < 12; i += 1) {
    blockInput[digest.byteLength] = i;
    const blockHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", blockInput),
    );
    const val =
      (((blockHash[0] ?? 0) << 24) |
        ((blockHash[1] ?? 0) << 16) |
        ((blockHash[2] ?? 0) << 8) |
        (blockHash[3] ?? 0)) >>>
      0;
    groups.push(String(val % 100_000).padStart(5, "0"));
  }
  const base32 = toBase32(digest).slice(0, 16);
  const [encryptionThumbprint, signingThumbprint] = await Promise.all([
    sha256Base64Url(canonicalEnc),
    sha256Base64Url(canonicalSig),
  ]);
  return {
    safetyCode: groups.join(" "),
    fingerprintId: formatBase32Groups(base32, 4),
    encryptionThumbprint,
    signingThumbprint,
  };
}

export function validateSharingKeyringPlaintext(
  value: unknown,
): SharingKeyringPlaintextV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid sharing keyring");
  }
  const obj = value as Record<string, unknown>;
  assertExactKeys(
    obj,
    ["version", "activeKeyVersion", "keys"],
    "sharing keyring",
  );
  if (
    obj.version !== 1 ||
    typeof obj.activeKeyVersion !== "number" ||
    !Number.isSafeInteger(obj.activeKeyVersion) ||
    obj.activeKeyVersion < 1 ||
    !Array.isArray(obj.keys) ||
    obj.keys.length < 1 ||
    obj.keys.length > MAX_KEYRING_VERSIONS
  ) {
    throw new Error("Invalid sharing keyring structure");
  }
  const seen = new Set<number>();
  const keys: SharingIdentityKeyPairRecordV1[] = [];
  for (const raw of obj.keys) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new Error("Invalid sharing key entry");
    }
    const entry = raw as Record<string, unknown>;
    assertExactKeys(
      entry,
      [
        "keyVersion",
        "encryptionPublicKey",
        "encryptionPrivatePkcs8",
        "signingPublicKey",
        "signingPrivatePkcs8",
        "createdAt",
      ],
      "sharing key entry",
    );
    if (
      typeof entry.keyVersion !== "number" ||
      !Number.isSafeInteger(entry.keyVersion) ||
      entry.keyVersion < 1 ||
      seen.has(entry.keyVersion)
    ) {
      throw new Error("Invalid sharing key entry version");
    }
    seen.add(entry.keyVersion);
    const encBytes = fromBase64Url(entry.encryptionPrivatePkcs8);
    const sigBytes = fromBase64Url(entry.signingPrivatePkcs8);
    encBytes.fill(0);
    sigBytes.fill(0);
    if (
      typeof entry.createdAt !== "string" ||
      Number.isNaN(Date.parse(entry.createdAt))
    ) {
      throw new Error("Invalid sharing key entry timestamp");
    }
    keys.push({
      keyVersion: entry.keyVersion,
      encryptionPublicKey: normalizeP256PublicKeyJwk(entry.encryptionPublicKey),
      encryptionPrivatePkcs8: entry.encryptionPrivatePkcs8 as string,
      signingPublicKey: normalizeP256PublicKeyJwk(entry.signingPublicKey),
      signingPrivatePkcs8: entry.signingPrivatePkcs8 as string,
      createdAt: entry.createdAt,
    });
  }
  if (!seen.has(obj.activeKeyVersion)) {
    throw new Error("Active sharing key version missing");
  }
  return {
    version: 1,
    activeKeyVersion: obj.activeKeyVersion,
    keys,
  };
}

function sharingKeyringAad(
  owner: VaultOwner,
  vaultId: string,
  vaultKeyVersion: number,
): Uint8Array<ArrayBuffer> {
  const checked = assertVaultOwner(owner);
  return utf8Bytes(
    JSON.stringify([
      "passluma-sharing-keyring",
      1,
      checked.issuer,
      checked.subject,
      vaultId,
      vaultKeyVersion,
    ]),
  );
}

export function validateSharingKeyringEnvelope(
  value: unknown,
): SharingKeyringEnvelopeV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid sharing keyring envelope");
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!["version", "vaultKeyVersion", "nonce", "ciphertext"].includes(key)) {
      throw new Error(`Unexpected key "${key}" in sharing keyring envelope`);
    }
  }
  if (
    obj.version !== 1 ||
    typeof obj.vaultKeyVersion !== "number" ||
    !Number.isSafeInteger(obj.vaultKeyVersion) ||
    obj.vaultKeyVersion < 1
  ) {
    throw new Error("Invalid sharing keyring envelope version");
  }
  fromBase64Url(obj.nonce, 12);
  const ct = fromBase64Url(obj.ciphertext);
  if (ct.byteLength < 32 || ct.byteLength > 128 * 1024) {
    throw new Error("Invalid sharing keyring ciphertext size");
  }
  return {
    version: 1,
    vaultKeyVersion: obj.vaultKeyVersion,
    nonce: obj.nonce as string,
    ciphertext: obj.ciphertext as string,
  };
}

export async function sealSharingKeyring(input: {
  keyring: SharingKeyringPlaintextV1;
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  vaultKeyVersion: number;
}): Promise<SharingKeyringEnvelopeV1> {
  const validated = validateSharingKeyringPlaintext(input.keyring);
  const nonce = randomBytes(12);
  const aad = sharingKeyringAad(
    input.owner,
    assertNonEmptyText(input.vaultId, 128, "vaultId"),
    input.vaultKeyVersion,
  );
  const plainBytes = utf8Bytes(JSON.stringify(validated));
  try {
    const cipherBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      input.vaultKey,
      plainBytes,
    );
    return {
      version: 1,
      vaultKeyVersion: input.vaultKeyVersion,
      nonce: toBase64Url(nonce),
      ciphertext: toBase64Url(new Uint8Array(cipherBuf)),
    };
  } finally {
    plainBytes.fill(0);
  }
}

export async function openSharingKeyring(input: {
  envelope: SharingKeyringEnvelopeV1;
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  vaultKeyVersion: number;
}): Promise<SharingKeyringPlaintextV1> {
  const env = validateSharingKeyringEnvelope(input.envelope);
  if (env.vaultKeyVersion !== input.vaultKeyVersion) {
    throw new Error("Sharing keyring vaultKeyVersion mismatch");
  }
  const nonce = fromBase64Url(env.nonce, 12);
  const ciphertext = fromBase64Url(env.ciphertext);
  const aad = sharingKeyringAad(
    input.owner,
    assertNonEmptyText(input.vaultId, 128, "vaultId"),
    input.vaultKeyVersion,
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    input.vaultKey,
    ciphertext,
  );
  const plainBytes = new Uint8Array(plainBuf);
  try {
    return validateSharingKeyringPlaintext(JSON.parse(utf8String(plainBytes)));
  } finally {
    plainBytes.fill(0);
  }
}

export function sanitizeRecordForSharing(
  plaintext: VaultItemPlaintext,
): VaultItemPlaintext {
  const validated = validateVaultRecordPlaintext(plaintext);
  if (!isVaultItemRecord(validated)) {
    throw new Error("Collections and settings cannot be shared as single items.");
  }
  const clone = { ...validated } as Record<string, unknown>;
  delete clone.collectionIds;
  delete clone.collections;
  delete clone.attachments;
  delete clone.trashedAt;
  delete clone.lastUsedAt;
  delete clone.passwordHistory;
  const cleaned = validateVaultRecordPlaintext(clone);
  if (!isVaultItemRecord(cleaned)) {
    throw new Error("Invalid shared item type");
  }
  return cleaned;
}

function sharedItemAad(input: {
  shareId: string;
  ownerSubject: string;
  shareKeyVersion: number;
  itemRevision: number;
  permission: SharePermission;
  expiresAt?: number;
}): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify([
      "passluma-shared-item",
      1,
      input.shareId,
      input.ownerSubject,
      input.shareKeyVersion,
      input.itemRevision,
      input.permission,
      input.expiresAt ?? null,
    ]),
  );
}

function shareKeyWrapInfo(input: {
  version: 1 | 2;
  shareId: string;
  shareKeyVersion: number;
  ownerSubject: string;
  targetSubject: string;
  targetKeyVersion: number;
  targetThumbprint: string;
  ephemeralPublicKey?: P256PublicKeyJwk;
}): Uint8Array<ArrayBuffer> {
  if (input.version === 2) {
    if (!input.ephemeralPublicKey) {
      throw new Error("Missing ephemeralPublicKey for v2 share key wrap");
    }
    return utf8Bytes(
      JSON.stringify([
        "passluma-share-wrap",
        2,
        input.shareId,
        input.shareKeyVersion,
        input.ownerSubject,
        input.targetSubject,
        input.targetKeyVersion,
        input.targetThumbprint,
        input.ephemeralPublicKey.x,
        input.ephemeralPublicKey.y,
      ]),
    );
  }
  return utf8Bytes(
    JSON.stringify([
      "passluma-share-wrap",
      1,
      input.shareId,
      input.shareKeyVersion,
      input.ownerSubject,
      input.targetSubject,
      input.targetKeyVersion,
      input.targetThumbprint,
    ]),
  );
}

function shareKeyWrapAad(input: {
  version: 1 | 2;
  shareId: string;
  shareKeyVersion: number;
  ownerSubject: string;
  targetSubject: string;
  permission: SharePermission;
  expiresAt?: number;
  ephemeralPublicKey?: P256PublicKeyJwk;
}): Uint8Array<ArrayBuffer> {
  if (input.version === 2) {
    if (!input.ephemeralPublicKey) {
      throw new Error("Missing ephemeralPublicKey for v2 share key AAD");
    }
    return utf8Bytes(
      JSON.stringify([
        "passluma-share-key-aad",
        2,
        input.shareId,
        input.shareKeyVersion,
        input.ownerSubject,
        input.targetSubject,
        input.permission,
        input.expiresAt ?? null,
        input.ephemeralPublicKey.x,
        input.ephemeralPublicKey.y,
      ]),
    );
  }
  return utf8Bytes(
    JSON.stringify([
      "passluma-share-key-aad",
      1,
      input.shareId,
      input.shareKeyVersion,
      input.ownerSubject,
      input.targetSubject,
      input.permission,
      input.expiresAt ?? null,
    ]),
  );
}

export function validateWrappedShareKey(value: unknown): WrappedShareKeyV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid wrapped share key");
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (
      ![
        "version",
        "targetKeyVersion",
        "targetThumbprint",
        "ephemeralPublicKey",
        "nonce",
        "wrappedKey",
      ].includes(key)
    ) {
      throw new Error(`Unexpected key "${key}" in wrapped share key`);
    }
  }
  if (
    (obj.version !== 1 && obj.version !== 2) ||
    typeof obj.targetKeyVersion !== "number" ||
    !Number.isSafeInteger(obj.targetKeyVersion) ||
    obj.targetKeyVersion < 1
  ) {
    throw new Error("Invalid wrapped share key version");
  }
  fromBase64Url(obj.targetThumbprint, 32);
  fromBase64Url(obj.nonce, 12);
  fromBase64Url(obj.wrappedKey, 48);
  return {
    version: obj.version,
    targetKeyVersion: obj.targetKeyVersion,
    targetThumbprint: obj.targetThumbprint as string,
    ephemeralPublicKey: normalizeP256PublicKeyJwk(obj.ephemeralPublicKey),
    nonce: obj.nonce as string,
    wrappedKey: obj.wrappedKey as string,
  };
}

async function wrapShareKeyForTarget(input: {
  rawShareKey: Uint8Array;
  shareId: string;
  shareKeyVersion: number;
  ownerSubject: string;
  targetSubject: string;
  targetKeyVersion: number;
  targetEncryptionPublicKey: P256PublicKeyJwk;
  permission: SharePermission;
  expiresAt?: number;
}): Promise<WrappedShareKeyV1> {
  const targetPub = await importEcdhPublicKey(input.targetEncryptionPublicKey);
  const targetThumbprint = await p256PublicKeyThumbprint(
    input.targetEncryptionPublicKey,
  );
  const ephemeral = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" },
    true,
    ["deriveBits"],
  );
  const ephemeralPubJwk = normalizeP256PublicKeyJwk(
    await crypto.subtle.exportKey("jwk", ephemeral.publicKey),
  );
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: targetPub },
      ephemeral.privateKey,
      256,
    ),
  );
  try {
    if (sharedBits.every((byte) => byte === 0)) {
      throw new Error("Rejected degenerate ECDH shared secret");
    }
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      toExactBytes(sharedBits),
      "HKDF",
      false,
      ["deriveKey"],
    );
    // SEC-26: Bind ephemeralPublicKey (x, y) into HKDF info and AES-GCM AAD (version 2)
    // to prevent P-256 point negation (x, p - y) malleability.
    const wrapVersion = 2 as const;
    const wrapKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: SHARE_WRAP_SALT,
        info: shareKeyWrapInfo({
          version: wrapVersion,
          shareId: input.shareId,
          shareKeyVersion: input.shareKeyVersion,
          ownerSubject: input.ownerSubject,
          targetSubject: input.targetSubject,
          targetKeyVersion: input.targetKeyVersion,
          targetThumbprint,
          ephemeralPublicKey: ephemeralPubJwk,
        }),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt"],
    );
    const nonce = randomBytes(12);
    const aad = shareKeyWrapAad({
      version: wrapVersion,
      shareId: input.shareId,
      shareKeyVersion: input.shareKeyVersion,
      ownerSubject: input.ownerSubject,
      targetSubject: input.targetSubject,
      permission: input.permission,
      ephemeralPublicKey: ephemeralPubJwk,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });
    const wrappedBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      wrapKey,
      toExactBytes(input.rawShareKey),
    );
    return {
      version: wrapVersion,
      targetKeyVersion: input.targetKeyVersion,
      targetThumbprint,
      ephemeralPublicKey: ephemeralPubJwk,
      nonce: toBase64Url(nonce),
      wrappedKey: toBase64Url(new Uint8Array(wrappedBuf)),
    };
  } finally {
    sharedBits.fill(0);
  }
}

async function unwrapShareKeyForViewer(input: {
  wrapped: WrappedShareKeyV1;
  shareId: string;
  shareKeyVersion: number;
  ownerSubject: string;
  viewerSubject: string;
  viewerKeyring: SharingKeyringPlaintextV1;
  permission: SharePermission;
  expiresAt?: number;
}): Promise<Uint8Array<ArrayBuffer>> {
  const wrapped = validateWrappedShareKey(input.wrapped);
  const keyEntry = input.viewerKeyring.keys.find(
    (k) => k.keyVersion === wrapped.targetKeyVersion,
  );
  if (!keyEntry) {
    throw new Error("Missing private sharing key for targetKeyVersion");
  }
  const actualThumbprint = await p256PublicKeyThumbprint(
    keyEntry.encryptionPublicKey,
  );
  if (actualThumbprint !== wrapped.targetThumbprint) {
    throw new Error("Wrapped share key thumbprint mismatch");
  }
  const [ephemeralPub, viewerPriv] = await Promise.all([
    importEcdhPublicKey(wrapped.ephemeralPublicKey),
    importEcdhPrivateKey(keyEntry.encryptionPrivatePkcs8),
  ]);
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "ECDH", public: ephemeralPub },
      viewerPriv,
      256,
    ),
  );
  try {
    if (sharedBits.every((byte) => byte === 0)) {
      throw new Error("Rejected degenerate ECDH shared secret");
    }
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      toExactBytes(sharedBits),
      "HKDF",
      false,
      ["deriveKey"],
    );
    const wrapKey = await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: SHARE_WRAP_SALT,
        info: shareKeyWrapInfo({
          version: wrapped.version,
          shareId: input.shareId,
          shareKeyVersion: input.shareKeyVersion,
          ownerSubject: input.ownerSubject,
          targetSubject: input.viewerSubject,
          targetKeyVersion: wrapped.targetKeyVersion,
          targetThumbprint: wrapped.targetThumbprint,
          ephemeralPublicKey: wrapped.ephemeralPublicKey,
        }),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    const aad = shareKeyWrapAad({
      version: wrapped.version,
      shareId: input.shareId,
      shareKeyVersion: input.shareKeyVersion,
      ownerSubject: input.ownerSubject,
      targetSubject: input.viewerSubject,
      permission: input.permission,
      ephemeralPublicKey: wrapped.ephemeralPublicKey,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });
    const rawBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(wrapped.nonce, 12),
        additionalData: aad,
        tagLength: 128,
      },
      wrapKey,
      fromBase64Url(wrapped.wrappedKey, 48),
    );
    return new Uint8Array(rawBuf);
  } finally {
    sharedBits.fill(0);
  }
}

async function shareManifestBytes(input: {
  shareId: string;
  ownerSubject: string;
  recipientSubject: string;
  shareKeyVersion: number;
  itemRevision: number;
  permission: SharePermission;
  expiresAt?: number;
  authorSubject: string;
  encryptedItem: RecordEnvelopeV1;
  recipientEncryptionThumbprint: string;
}): Promise<Uint8Array<ArrayBuffer>> {
  const ctHash = await sha256Base64Url(input.encryptedItem.ciphertext);
  return utf8Bytes(
    JSON.stringify([
      "passluma-share-manifest-v1",
      input.shareId,
      input.ownerSubject,
      input.recipientSubject,
      input.shareKeyVersion,
      input.itemRevision,
      input.permission,
      input.expiresAt ?? null,
      input.authorSubject,
      input.encryptedItem.nonce,
      ctHash,
      input.recipientEncryptionThumbprint,
    ]),
  );
}

async function encryptSharedItemPlaintext(input: {
  rawShareKey: Uint8Array;
  plaintext: VaultItemPlaintext;
  shareId: string;
  ownerSubject: string;
  shareKeyVersion: number;
  itemRevision: number;
  permission: SharePermission;
  expiresAt?: number;
}): Promise<RecordEnvelopeV1> {
  const sanitized = sanitizeRecordForSharing(input.plaintext);
  const nonce = randomBytes(12);
  const aesKey = await importAesGcmKey(input.rawShareKey, false);
  const aad = sharedItemAad({
    shareId: input.shareId,
    ownerSubject: input.ownerSubject,
    shareKeyVersion: input.shareKeyVersion,
    itemRevision: input.itemRevision,
    permission: input.permission,
    ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
  });
  const plainBytes = utf8Bytes(JSON.stringify(sanitized));
  try {
    const ctBuf = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      aesKey,
      plainBytes,
    );
    return validateRecordEnvelopeV1({
      version: 1,
      nonce: toBase64Url(nonce),
      ciphertext: toBase64Url(new Uint8Array(ctBuf)),
    });
  } finally {
    plainBytes.fill(0);
  }
}

export type ShareSignatureVerifyOptions = {
  expectedOwnerSigningPublicKey?: P256PublicKeyJwk;
  expectedRecipientSigningPublicKey?: P256PublicKeyJwk;
  expectedOwnerSigningThumbprint?: string;
  expectedRecipientSigningThumbprint?: string;
  expectedRecipientEmail?: string;
};

export async function verifySharePackageSignature(
  share: EncryptedSharePackageV1,
  options?: ShareSignatureVerifyOptions,
): Promise<void> {
  validateShareId(share.shareId);
  validateRecordEnvelopeV1(share.encryptedItem);
  if (!isValidSharePermission(share.permission)) {
    throw new Error("Invalid share permission");
  }
  if (
    share.expiresAt !== undefined &&
    (!Number.isSafeInteger(share.expiresAt) || share.expiresAt < 1)
  ) {
    throw new Error("Invalid share expiration");
  }

  const manifestRecipient =
    share.manifestRecipientSubject ?? share.recipientSubject;
  const manifestThumbprint =
    share.manifestRecipientEncryptionThumbprint ??
    share.recipientEncryptionThumbprint;

  // SEC-3: manifestRecipientSubject / manifestRecipientEncryptionThumbprint may ONLY
  // differ from recipientSubject / recipientEncryptionThumbprint when an owner-signed
  // pending:<hash> email invite has transitioned to a real recipient subject.
  if (
    share.manifestRecipientSubject !== undefined &&
    share.manifestRecipientSubject !== share.recipientSubject
  ) {
    if (
      !share.manifestRecipientSubject.startsWith("pending:") ||
      share.recipientSubject.startsWith("pending:") ||
      share.authorSubject !== share.ownerSubject
    ) {
      throw new Error("Invalid manifestRecipientSubject override");
    }
  }
  if (
    share.manifestRecipientEncryptionThumbprint !== undefined &&
    share.manifestRecipientEncryptionThumbprint !==
      share.recipientEncryptionThumbprint
  ) {
    if (
      !manifestRecipient.startsWith("pending:") ||
      share.recipientSubject.startsWith("pending:") ||
      share.authorSubject !== share.ownerSubject
    ) {
      throw new Error("Invalid manifestRecipientEncryptionThumbprint override");
    }
  }
  if (options?.expectedRecipientEmail !== undefined && manifestRecipient.startsWith("pending:")) {
    const expectedPendingSub = await pendingEmailRecipientSubject(
      options.expectedRecipientEmail,
    );
    if (manifestRecipient !== expectedPendingSub) {
      throw new Error("Pending invite recipient email does not match signed manifest");
    }
  }

  let verifyPubJwk: P256PublicKeyJwk;
  if (share.authorSubject === share.ownerSubject) {
    verifyPubJwk = normalizeP256PublicKeyJwk(share.ownerSigningPublicKey);
    if (
      options?.expectedOwnerSigningPublicKey &&
      serializeCanonicalP256Jwk(verifyPubJwk) !==
        serializeCanonicalP256Jwk(options.expectedOwnerSigningPublicKey)
    ) {
      throw new Error("Untrusted owner signing public key");
    }
    if (
      options?.expectedOwnerSigningThumbprint &&
      (await p256PublicKeyThumbprint(verifyPubJwk)) !==
        options.expectedOwnerSigningThumbprint
    ) {
      throw new Error("Untrusted owner signing public key");
    }
  } else if (share.authorSubject === share.recipientSubject) {
    if (!sharePermissionAllowsEdit(share.permission) || share.itemRevision < 2) {
      throw new Error("Unauthorized recipient modification on read-only share");
    }
    if (!share.recipientSigningPublicKey) {
      throw new Error("Missing recipient signing public key");
    }
    verifyPubJwk = normalizeP256PublicKeyJwk(share.recipientSigningPublicKey);
    if (
      options?.expectedRecipientSigningPublicKey &&
      serializeCanonicalP256Jwk(verifyPubJwk) !==
        serializeCanonicalP256Jwk(options.expectedRecipientSigningPublicKey)
    ) {
      throw new Error("Untrusted recipient signing public key");
    }
    if (
      options?.expectedRecipientSigningThumbprint &&
      (await p256PublicKeyThumbprint(verifyPubJwk)) !==
        options.expectedRecipientSigningThumbprint
    ) {
      throw new Error("Untrusted recipient signing public key");
    }
  } else {
    throw new Error("Unknown share authorSubject");
  }
  const verifyKey = await importEcdsaPublicKey(verifyPubJwk);
  const sigBytes = fromBase64Url(share.signature, 64);
  const manifest = await shareManifestBytes({
    shareId: share.shareId,
    ownerSubject: share.ownerSubject,
    recipientSubject: manifestRecipient,
    shareKeyVersion: share.shareKeyVersion,
    itemRevision: share.itemRevision,
    permission: share.permission,
    ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
    authorSubject: share.authorSubject,
    encryptedItem: share.encryptedItem,
    recipientEncryptionThumbprint: manifestThumbprint,
  });
  const ok = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    verifyKey,
    sigBytes,
    manifest,
  );
  if (!ok) {
    throw new Error("Shared item signature verification failed");
  }
}

export async function createEncryptedSharePackage(input: {
  shareId?: string;
  ownerSubject: string;
  ownerKeyring: SharingKeyringPlaintextV1;
  recipientBundle: SharingPublicKeyBundleV1;
  itemPlaintext: VaultItemPlaintext;
  permission: SharePermission;
  expiresAt?: number;
}): Promise<EncryptedSharePackageV1> {
  const shareId =
    input.shareId !== undefined
      ? validateShareId(input.shareId)
      : generateShareId();
  const ownerSubject = assertNonEmptyText(
    input.ownerSubject,
    128,
    "ownerSubject",
  );
  const verifiedRecipient = await verifySharingPublicKeyBundle(
    input.recipientBundle,
  );
  if (verifiedRecipient.subject === ownerSubject) {
    throw new Error("Cannot share an item with your own account.");
  }
  if (!isValidSharePermission(input.permission)) {
    throw new Error("Invalid share permission");
  }
  if (
    input.expiresAt !== undefined &&
    (!Number.isSafeInteger(input.expiresAt) ||
      input.expiresAt <= Math.floor(Date.now() / 1000))
  ) {
    throw new Error("Expiration date must be in the future.");
  }

  const ownerKeyring = validateSharingKeyringPlaintext(input.ownerKeyring);
  const ownerActive = ownerKeyring.keys.find(
    (k) => k.keyVersion === ownerKeyring.activeKeyVersion,
  );
  if (!ownerActive) {
    throw new Error("Missing active owner sharing keypair");
  }

  const shareKeyVersion = 1;
  const itemRevision = 1;
  const rawShareKey = randomBytes(32);
  try {
    const encryptedItem = await encryptSharedItemPlaintext({
      rawShareKey,
      plaintext: input.itemPlaintext,
      shareId,
      ownerSubject,
      shareKeyVersion,
      itemRevision,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });

    const [ownerWrappedKey, recipientWrappedKey] = await Promise.all([
      wrapShareKeyForTarget({
        rawShareKey,
        shareId,
        shareKeyVersion,
        ownerSubject,
        targetSubject: ownerSubject,
        targetKeyVersion: ownerActive.keyVersion,
        targetEncryptionPublicKey: ownerActive.encryptionPublicKey,
        permission: input.permission,
        ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      }),
      wrapShareKeyForTarget({
        rawShareKey,
        shareId,
        shareKeyVersion,
        ownerSubject,
        targetSubject: verifiedRecipient.subject,
        targetKeyVersion: verifiedRecipient.keyVersion,
        targetEncryptionPublicKey: verifiedRecipient.encryptionPublicKey,
        permission: input.permission,
        ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      }),
    ]);

    const signingKey = await importEcdsaPrivateKey(
      ownerActive.signingPrivatePkcs8,
    );
    const manifest = await shareManifestBytes({
      shareId,
      ownerSubject,
      recipientSubject: verifiedRecipient.subject,
      shareKeyVersion,
      itemRevision,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      authorSubject: ownerSubject,
      encryptedItem,
      recipientEncryptionThumbprint: recipientWrappedKey.targetThumbprint,
    });
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        manifest,
      ),
    );

    return {
      shareId,
      ownerSubject,
      recipientSubject: verifiedRecipient.subject,
      status: "pending",
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      shareKeyVersion,
      itemRevision,
      encryptedItem,
      ownerWrappedKey,
      recipientWrappedKey,
      recipientKeyVersion: verifiedRecipient.keyVersion,
      recipientEncryptionThumbprint: recipientWrappedKey.targetThumbprint,
      ownerSigningPublicKey: ownerActive.signingPublicKey,
      authorSubject: ownerSubject,
      signature: toBase64Url(sigBytes),
    };
  } finally {
    rawShareKey.fill(0);
  }
}

function assertSelfAuthorKeyInKeyring(
  share: EncryptedSharePackageV1,
  subject: string,
  keyring: SharingKeyringPlaintextV1,
): void {
  if (subject !== share.authorSubject) return;
  const candidate =
    share.authorSubject === share.ownerSubject
      ? share.ownerSigningPublicKey
      : share.recipientSigningPublicKey;
  if (!candidate) {
    throw new Error("Missing signer public key");
  }
  const canonical = serializeCanonicalP256Jwk(candidate);
  const owned = keyring.keys.some(
    (entry) => serializeCanonicalP256Jwk(entry.signingPublicKey) === canonical,
  );
  if (!owned) {
    throw new Error("Signer public key does not belong to viewer keyring");
  }
}

export async function decryptSharedItemPackage(input: {
  share: EncryptedSharePackageV1;
  viewerSubject: string;
  viewerKeyring: SharingKeyringPlaintextV1;
  nowSec?: number;
  ignoreExpiry?: boolean;
  expectedOwnerSigningPublicKey?: P256PublicKeyJwk;
  expectedRecipientSigningPublicKey?: P256PublicKeyJwk;
  expectedOwnerSigningThumbprint?: string;
  expectedRecipientSigningThumbprint?: string;
  expectedRecipientEmail?: string;
}): Promise<VaultItemPlaintext> {
  const { share } = input;
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  if (share.status === "revoked" || share.status === "declined") {
    throw new Error("Shared access is no longer active.");
  }
  if (
    !input.ignoreExpiry &&
    share.expiresAt !== undefined &&
    share.expiresAt <= nowSec
  ) {
    throw new Error("This shared item has expired.");
  }
  const viewerKeyring = validateSharingKeyringPlaintext(input.viewerKeyring);
  assertSelfAuthorKeyInKeyring(share, input.viewerSubject, viewerKeyring);
  await verifySharePackageSignature(share, {
    ...(input.expectedOwnerSigningPublicKey
      ? { expectedOwnerSigningPublicKey: input.expectedOwnerSigningPublicKey }
      : {}),
    ...(input.expectedRecipientSigningPublicKey
      ? {
          expectedRecipientSigningPublicKey:
            input.expectedRecipientSigningPublicKey,
        }
      : {}),
    ...(input.expectedOwnerSigningThumbprint
      ? {
          expectedOwnerSigningThumbprint: input.expectedOwnerSigningThumbprint,
        }
      : {}),
    ...(input.expectedRecipientSigningThumbprint
      ? {
          expectedRecipientSigningThumbprint:
            input.expectedRecipientSigningThumbprint,
        }
      : {}),
    ...(input.expectedRecipientEmail !== undefined
      ? { expectedRecipientEmail: input.expectedRecipientEmail }
      : {}),
  });

  const wrapped =
    input.viewerSubject === share.ownerSubject
      ? share.ownerWrappedKey
      : input.viewerSubject === share.recipientSubject
        ? share.recipientWrappedKey
        : undefined;
  if (!wrapped) {
    throw new Error("No wrapped share key available for viewer");
  }

  const rawShareKey = await unwrapShareKeyForViewer({
    wrapped,
    shareId: share.shareId,
    shareKeyVersion: share.shareKeyVersion,
    ownerSubject: share.ownerSubject,
    viewerSubject: input.viewerSubject,
    viewerKeyring,
    permission: share.permission,
    ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
  });
  try {
    const aesKey = await importAesGcmKey(rawShareKey, false);
    const aad = sharedItemAad({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      shareKeyVersion: share.shareKeyVersion,
      itemRevision: share.itemRevision,
      permission: share.permission,
      ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
    });
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(share.encryptedItem.nonce, 12),
        additionalData: aad,
        tagLength: 128,
      },
      aesKey,
      fromBase64Url(share.encryptedItem.ciphertext),
    );
    const plainBytes = new Uint8Array(plainBuf);
    try {
      const parsed = validateVaultRecordPlaintext(
        JSON.parse(utf8String(plainBytes)),
      );
      if (!isVaultItemRecord(parsed)) {
        throw new Error("Invalid shared item record");
      }
      return parsed;
    } finally {
      plainBytes.fill(0);
    }
  } finally {
    rawShareKey.fill(0);
  }
}

export async function updateSharedItemPackage(input: {
  share: EncryptedSharePackageV1;
  editorSubject: string;
  editorKeyring: SharingKeyringPlaintextV1;
  nextPlaintext: VaultItemPlaintext;
  nowSec?: number;
  expectedOwnerSigningPublicKey?: P256PublicKeyJwk;
  expectedRecipientSigningPublicKey?: P256PublicKeyJwk;
  expectedOwnerSigningThumbprint?: string;
  expectedRecipientSigningThumbprint?: string;
}): Promise<{
  itemRevision: number;
  encryptedItem: RecordEnvelopeV1;
  authorSubject: string;
  signature: string;
  signingPublicKey: P256PublicKeyJwk;
}> {
  const { share } = input;
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  if (share.status === "revoked" || share.status === "declined") {
    throw new Error("Shared access is no longer active.");
  }
  if (share.expiresAt !== undefined && share.expiresAt <= nowSec) {
    throw new Error("This shared item has expired.");
  }
  if (
    input.editorSubject !== share.ownerSubject &&
    !(
      input.editorSubject === share.recipientSubject &&
      share.status === "accepted" &&
      sharePermissionAllowsEdit(share.permission)
    )
  ) {
    throw new Error("You have read-only access to this shared item.");
  }
  const editorKeyring = validateSharingKeyringPlaintext(input.editorKeyring);
  assertSelfAuthorKeyInKeyring(share, input.editorSubject, editorKeyring);
  await verifySharePackageSignature(share, {
    ...(input.expectedOwnerSigningPublicKey
      ? { expectedOwnerSigningPublicKey: input.expectedOwnerSigningPublicKey }
      : {}),
    ...(input.expectedRecipientSigningPublicKey
      ? {
          expectedRecipientSigningPublicKey:
            input.expectedRecipientSigningPublicKey,
        }
      : {}),
    ...(input.expectedOwnerSigningThumbprint
      ? {
          expectedOwnerSigningThumbprint: input.expectedOwnerSigningThumbprint,
        }
      : {}),
    ...(input.expectedRecipientSigningThumbprint
      ? {
          expectedRecipientSigningThumbprint:
            input.expectedRecipientSigningThumbprint,
        }
      : {}),
  });

  const editorActive = editorKeyring.keys.find(
    (k) => k.keyVersion === editorKeyring.activeKeyVersion,
  );
  if (!editorActive) {
    throw new Error("Missing active editor sharing keypair");
  }

  const wrapped =
    input.editorSubject === share.ownerSubject
      ? share.ownerWrappedKey
      : share.recipientWrappedKey;
  if (!wrapped) {
    throw new Error("Missing wrapped share key for editor");
  }

  const rawShareKey = await unwrapShareKeyForViewer({
    wrapped,
    shareId: share.shareId,
    shareKeyVersion: share.shareKeyVersion,
    ownerSubject: share.ownerSubject,
    viewerSubject: input.editorSubject,
    viewerKeyring: editorKeyring,
    permission: share.permission,
    ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
  });
  try {
    // Prove the unwrapped key actually decrypts the author-signed ciphertext so a
    // malicious server cannot substitute ownerWrappedKey/recipientWrappedKey.
    const existingAesKey = await importAesGcmKey(rawShareKey, false);
    const existingAad = sharedItemAad({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      shareKeyVersion: share.shareKeyVersion,
      itemRevision: share.itemRevision,
      permission: share.permission,
      ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
    });
    let existingPlainBuf: ArrayBuffer;
    try {
      existingPlainBuf = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: fromBase64Url(share.encryptedItem.nonce, 12),
          additionalData: existingAad,
          tagLength: 128,
        },
        existingAesKey,
        fromBase64Url(share.encryptedItem.ciphertext),
      );
    } catch {
      throw new Error(
        "Wrapped share key does not match the signed shared item ciphertext.",
      );
    }
    new Uint8Array(existingPlainBuf).fill(0);

    const nextRevision = share.itemRevision + 1;
    const encryptedItem = await encryptSharedItemPlaintext({
      rawShareKey,
      plaintext: input.nextPlaintext,
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      shareKeyVersion: share.shareKeyVersion,
      itemRevision: nextRevision,
      permission: share.permission,
      ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
    });

    const signingKey = await importEcdsaPrivateKey(
      editorActive.signingPrivatePkcs8,
    );
    const manifest = await shareManifestBytes({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      recipientSubject: share.recipientSubject,
      shareKeyVersion: share.shareKeyVersion,
      itemRevision: nextRevision,
      permission: share.permission,
      ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
      authorSubject: input.editorSubject,
      encryptedItem,
      recipientEncryptionThumbprint: share.recipientEncryptionThumbprint,
    });
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        manifest,
      ),
    );

    return {
      itemRevision: nextRevision,
      encryptedItem,
      authorSubject: input.editorSubject,
      signature: toBase64Url(sigBytes),
      signingPublicKey: editorActive.signingPublicKey,
    };
  } finally {
    rawShareKey.fill(0);
  }
}

export async function rotateSharePackageKey(input: {
  share: EncryptedSharePackageV1;
  ownerKeyring: SharingKeyringPlaintextV1;
  recipientBundle: SharingPublicKeyBundleV1;
  expectedRecipientEmail?: string;
  expectedPreviousRecipientSigningPublicKey?: P256PublicKeyJwk;
  expectedPreviousRecipientSigningThumbprint?: string;
  nextPermission?: SharePermission;
  nextExpiresAt?: number | null;
}): Promise<EncryptedSharePackageV1> {
  const { share } = input;
  const verifiedRecipient = await verifySharingPublicKeyBundle(
    input.recipientBundle,
  );
  const signedRecipient =
    share.manifestRecipientSubject ?? share.recipientSubject;
  const isPendingInvite = signedRecipient.startsWith("pending:");
  if (!isPendingInvite) {
    if (
      share.manifestRecipientSubject !== undefined &&
      share.manifestRecipientSubject !== share.recipientSubject
    ) {
      throw new Error("Invalid manifestRecipientSubject override during share key rotation");
    }
    if (verifiedRecipient.subject !== signedRecipient) {
      throw new Error("Recipient bundle subject mismatch during share key rotation");
    }
  } else {
    if (
      !share.recipientSubject.startsWith("pending:") &&
      verifiedRecipient.subject !== share.recipientSubject
    ) {
      throw new Error("Recipient bundle subject mismatch during share key rotation");
    }
    if (input.expectedRecipientEmail !== undefined) {
      const expectedPendingSub = await pendingEmailRecipientSubject(
        input.expectedRecipientEmail,
      );
      if (signedRecipient !== expectedPendingSub) {
        throw new Error(
          "Pending invite recipient email mismatch during share key rotation",
        );
      }
    }
  }
  const currentPlaintext = await decryptSharedItemPackage({
    share,
    viewerSubject: share.ownerSubject,
    viewerKeyring: input.ownerKeyring,
    ignoreExpiry: true,
    ...(input.expectedRecipientEmail !== undefined
      ? { expectedRecipientEmail: input.expectedRecipientEmail }
      : {}),
    ...(input.expectedPreviousRecipientSigningPublicKey
      ? {
          expectedRecipientSigningPublicKey:
            input.expectedPreviousRecipientSigningPublicKey,
        }
      : input.expectedPreviousRecipientSigningThumbprint
        ? {
            expectedRecipientSigningThumbprint:
              input.expectedPreviousRecipientSigningThumbprint,
          }
        : {
            expectedRecipientSigningPublicKey:
              verifiedRecipient.signingPublicKey,
          }),
  });

  const ownerKeyring = validateSharingKeyringPlaintext(input.ownerKeyring);
  const ownerActive = ownerKeyring.keys.find(
    (k) => k.keyVersion === ownerKeyring.activeKeyVersion,
  );
  if (!ownerActive) {
    throw new Error("Missing active owner sharing keypair");
  }

  const permission = input.nextPermission ?? share.permission;
  const expiresAt =
    input.nextExpiresAt === null
      ? undefined
      : (input.nextExpiresAt ?? share.expiresAt);
  if (
    expiresAt !== undefined &&
    (!Number.isSafeInteger(expiresAt) ||
      expiresAt <= Math.floor(Date.now() / 1000))
  ) {
    throw new Error("Expiration date must be in the future.");
  }

  const nextShareKeyVersion = share.shareKeyVersion + 1;
  const nextItemRevision = share.itemRevision + 1;
  const rawShareKey = randomBytes(32);
  try {
    const encryptedItem = await encryptSharedItemPlaintext({
      rawShareKey,
      plaintext: currentPlaintext,
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });

    const [ownerWrappedKey, recipientWrappedKey] = await Promise.all([
      wrapShareKeyForTarget({
        rawShareKey,
        shareId: share.shareId,
        shareKeyVersion: nextShareKeyVersion,
        ownerSubject: share.ownerSubject,
        targetSubject: share.ownerSubject,
        targetKeyVersion: ownerActive.keyVersion,
        targetEncryptionPublicKey: ownerActive.encryptionPublicKey,
        permission,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
      }),
      wrapShareKeyForTarget({
        rawShareKey,
        shareId: share.shareId,
        shareKeyVersion: nextShareKeyVersion,
        ownerSubject: share.ownerSubject,
        targetSubject: verifiedRecipient.subject,
        targetKeyVersion: verifiedRecipient.keyVersion,
        targetEncryptionPublicKey: verifiedRecipient.encryptionPublicKey,
        permission,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
      }),
    ]);

    const signingKey = await importEcdsaPrivateKey(
      ownerActive.signingPrivatePkcs8,
    );
    const manifest = await shareManifestBytes({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      recipientSubject: verifiedRecipient.subject,
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      authorSubject: share.ownerSubject,
      encryptedItem,
      recipientEncryptionThumbprint: recipientWrappedKey.targetThumbprint,
    });
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        manifest,
      ),
    );

    const {
      expiresAt: _previousExpiresAt,
      inviteWrappedKey: _previousInviteKey,
      manifestRecipientSubject: _previousManifestRecipient,
      manifestRecipientEncryptionThumbprint: _previousManifestThumbprint,
      ...restShare
    } = share;
    void _previousExpiresAt;
    void _previousInviteKey;
    void _previousManifestRecipient;
    void _previousManifestThumbprint;
    return {
      ...restShare,
      recipientSubject: verifiedRecipient.subject,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      encryptedItem,
      ownerWrappedKey,
      recipientWrappedKey,
      recipientKeyVersion: verifiedRecipient.keyVersion,
      recipientEncryptionThumbprint: recipientWrappedKey.targetThumbprint,
      ownerSigningPublicKey: ownerActive.signingPublicKey,
      authorSubject: share.ownerSubject,
      signature: toBase64Url(sigBytes),
    };
  } finally {
    rawShareKey.fill(0);
  }
}

const INVITE_WRAP_SALT = utf8Bytes("PassLuma-email-invite-wrap-v1");

export async function pendingEmailRecipientSubject(
  email: string,
): Promise<string> {
  const normalized = normalizeSharingEmail(email);
  return "pending:" + (await sha256Base64Url(normalized));
}

export function validateInviteWrappedShareKey(
  value: unknown,
): InviteWrappedShareKeyV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid invite wrapped share key");
  }
  const obj = value as Record<string, unknown>;
  assertExactKeys(obj, ["version", "nonce", "wrappedKey"], "inviteWrappedKey");
  if (obj.version !== 1) {
    throw new Error("Invalid invite wrapped share key version");
  }
  fromBase64Url(obj.nonce, 12);
  fromBase64Url(obj.wrappedKey, 48);
  return {
    version: 1,
    nonce: obj.nonce as string,
    wrappedKey: obj.wrappedKey as string,
  };
}

async function deriveInviteWrapKey(input: {
  inviteClaimSecret: string;
  shareId: string;
  ownerSubject: string;
  recipientEmail: string;
  usages: KeyUsage[];
}): Promise<CryptoKey> {
  const secretBytes = fromBase64Url(input.inviteClaimSecret, 32);
  try {
    const hkdfKey = await crypto.subtle.importKey(
      "raw",
      toExactBytes(secretBytes),
      "HKDF",
      false,
      ["deriveKey"],
    );
    return await crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: INVITE_WRAP_SALT,
        info: utf8Bytes(
          JSON.stringify([
            "passluma-email-invite-key-v1",
            input.shareId,
            input.ownerSubject,
            normalizeSharingEmail(input.recipientEmail),
          ]),
        ),
      },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      input.usages,
    );
  } finally {
    secretBytes.fill(0);
  }
}

function inviteKeyWrapAad(input: {
  shareId: string;
  ownerSubject: string;
  recipientEmail: string;
  permission: SharePermission;
  expiresAt?: number;
}): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify([
      "passluma-email-invite-aad-v1",
      input.shareId,
      input.ownerSubject,
      normalizeSharingEmail(input.recipientEmail),
      input.permission,
      input.expiresAt ?? null,
    ]),
  );
}

/**
 * Creates a zero-knowledge encrypted share package for a recipient email that
 * has not yet registered a PassLuma sharing identity. The share key is wrapped
 * for the owner (for management/auto-upgrade) and separately wrapped with a
 * random 256-bit `inviteClaimSecret` carried only in the email link fragment.
 */
export async function createPendingEmailInvitePackage(input: {
  shareId?: string;
  ownerSubject: string;
  ownerKeyring: SharingKeyringPlaintextV1;
  recipientEmail: string;
  itemPlaintext: VaultItemPlaintext;
  permission: SharePermission;
  expiresAt?: number;
}): Promise<{
  share: EncryptedSharePackageV1;
  inviteWrappedKey: InviteWrappedShareKeyV1;
  inviteClaimSecret: string;
}> {
  const shareId =
    input.shareId !== undefined
      ? validateShareId(input.shareId)
      : generateShareId();
  const ownerSubject = assertNonEmptyText(
    input.ownerSubject,
    128,
    "ownerSubject",
  );
  const normalizedEmail = normalizeSharingEmail(input.recipientEmail);
  if (!isValidSharePermission(input.permission)) {
    throw new Error("Invalid share permission");
  }
  if (
    input.expiresAt !== undefined &&
    (!Number.isSafeInteger(input.expiresAt) ||
      input.expiresAt <= Math.floor(Date.now() / 1000))
  ) {
    throw new Error("Expiration date must be in the future.");
  }

  const ownerKeyring = validateSharingKeyringPlaintext(input.ownerKeyring);
  const ownerActive = ownerKeyring.keys.find(
    (k) => k.keyVersion === ownerKeyring.activeKeyVersion,
  );
  if (!ownerActive) {
    throw new Error("Missing active owner sharing keypair");
  }

  const pendingRecipientSub = await pendingEmailRecipientSubject(normalizedEmail);
  const shareKeyVersion = 1;
  const itemRevision = 1;
  const rawShareKey = randomBytes(32);
  const claimSecretBytes = randomBytes(32);
  const inviteClaimSecret = toBase64Url(claimSecretBytes);
  claimSecretBytes.fill(0);

  try {
    const encryptedItem = await encryptSharedItemPlaintext({
      rawShareKey,
      plaintext: input.itemPlaintext,
      shareId,
      ownerSubject,
      shareKeyVersion,
      itemRevision,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });

    const ownerWrappedKey = await wrapShareKeyForTarget({
      rawShareKey,
      shareId,
      shareKeyVersion,
      ownerSubject,
      targetSubject: ownerSubject,
      targetKeyVersion: ownerActive.keyVersion,
      targetEncryptionPublicKey: ownerActive.encryptionPublicKey,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });

    const inviteWrapKey = await deriveInviteWrapKey({
      inviteClaimSecret,
      shareId,
      ownerSubject,
      recipientEmail: normalizedEmail,
      usages: ["encrypt"],
    });
    const inviteNonce = randomBytes(12);
    const inviteAad = inviteKeyWrapAad({
      shareId,
      ownerSubject,
      recipientEmail: normalizedEmail,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });
    const inviteWrappedBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: inviteNonce,
        additionalData: inviteAad,
        tagLength: 128,
      },
      inviteWrapKey,
      toExactBytes(rawShareKey),
    );
    const inviteWrappedKey = validateInviteWrappedShareKey({
      version: 1,
      nonce: toBase64Url(inviteNonce),
      wrappedKey: toBase64Url(new Uint8Array(inviteWrappedBuf)),
    });
    const inviteThumbprint = await sha256Base64Url(inviteWrappedKey.wrappedKey);

    const signingKey = await importEcdsaPrivateKey(
      ownerActive.signingPrivatePkcs8,
    );
    const manifest = await shareManifestBytes({
      shareId,
      ownerSubject,
      recipientSubject: pendingRecipientSub,
      shareKeyVersion,
      itemRevision,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      authorSubject: ownerSubject,
      encryptedItem,
      recipientEncryptionThumbprint: inviteThumbprint,
    });
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        manifest,
      ),
    );

    return {
      share: {
        shareId,
        ownerSubject,
        recipientSubject: pendingRecipientSub,
        status: "pending",
        permission: input.permission,
        ...(input.expiresAt !== undefined
          ? { expiresAt: input.expiresAt }
          : {}),
        shareKeyVersion,
        itemRevision,
        encryptedItem,
        ownerWrappedKey,
        inviteWrappedKey,
        manifestRecipientSubject: pendingRecipientSub,
        manifestRecipientEncryptionThumbprint: inviteThumbprint,
        recipientKeyVersion: 1,
        recipientEncryptionThumbprint: inviteThumbprint,
        ownerSigningPublicKey: ownerActive.signingPublicKey,
        authorSubject: ownerSubject,
        signature: toBase64Url(sigBytes),
      },
      inviteWrappedKey,
      inviteClaimSecret,
    };
  } finally {
    rawShareKey.fill(0);
  }
}

/**
 * Rotates a pending email invite's share key (to update permission, change
 * expiry, or resend the invite email with a fresh claim secret) while keeping
 * it zero-knowledge until the recipient signs up and claims it.
 */
export async function rotatePendingEmailInvitePackage(input: {
  share: EncryptedSharePackageV1;
  ownerKeyring: SharingKeyringPlaintextV1;
  recipientEmail: string;
  nextPermission?: SharePermission;
  nextExpiresAt?: number | null;
}): Promise<{
  share: EncryptedSharePackageV1;
  inviteWrappedKey: InviteWrappedShareKeyV1;
  inviteClaimSecret: string;
}> {
  const { share } = input;
  if (!share.recipientSubject.startsWith("pending:")) {
    throw new Error("Share is not a pending email invite.");
  }
  const normalizedEmail = normalizeSharingEmail(input.recipientEmail);
  const expectedPendingSub = await pendingEmailRecipientSubject(normalizedEmail);
  if (share.recipientSubject !== expectedPendingSub) {
    throw new Error("Recipient email does not match pending invite.");
  }
  const currentPlaintext = await decryptSharedItemPackage({
    share,
    viewerSubject: share.ownerSubject,
    viewerKeyring: input.ownerKeyring,
    ignoreExpiry: true,
  });

  const ownerKeyring = validateSharingKeyringPlaintext(input.ownerKeyring);
  const ownerActive = ownerKeyring.keys.find(
    (k) => k.keyVersion === ownerKeyring.activeKeyVersion,
  );
  if (!ownerActive) {
    throw new Error("Missing active owner sharing keypair");
  }

  const permission = input.nextPermission ?? share.permission;
  const expiresAt =
    input.nextExpiresAt === null
      ? undefined
      : (input.nextExpiresAt ?? share.expiresAt);
  if (
    expiresAt !== undefined &&
    (!Number.isSafeInteger(expiresAt) ||
      expiresAt <= Math.floor(Date.now() / 1000))
  ) {
    throw new Error("Expiration date must be in the future.");
  }

  const nextShareKeyVersion = share.shareKeyVersion + 1;
  const nextItemRevision = share.itemRevision + 1;
  const rawShareKey = randomBytes(32);
  const claimSecretBytes = randomBytes(32);
  const inviteClaimSecret = toBase64Url(claimSecretBytes);
  claimSecretBytes.fill(0);

  try {
    const encryptedItem = await encryptSharedItemPlaintext({
      rawShareKey,
      plaintext: currentPlaintext,
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });

    const ownerWrappedKey = await wrapShareKeyForTarget({
      rawShareKey,
      shareId: share.shareId,
      shareKeyVersion: nextShareKeyVersion,
      ownerSubject: share.ownerSubject,
      targetSubject: share.ownerSubject,
      targetKeyVersion: ownerActive.keyVersion,
      targetEncryptionPublicKey: ownerActive.encryptionPublicKey,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });

    const inviteWrapKey = await deriveInviteWrapKey({
      inviteClaimSecret,
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      recipientEmail: normalizedEmail,
      usages: ["encrypt"],
    });
    const inviteNonce = randomBytes(12);
    const inviteAad = inviteKeyWrapAad({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      recipientEmail: normalizedEmail,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });
    const inviteWrappedBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: inviteNonce,
        additionalData: inviteAad,
        tagLength: 128,
      },
      inviteWrapKey,
      toExactBytes(rawShareKey),
    );
    const inviteWrappedKey = validateInviteWrappedShareKey({
      version: 1,
      nonce: toBase64Url(inviteNonce),
      wrappedKey: toBase64Url(new Uint8Array(inviteWrappedBuf)),
    });
    const inviteThumbprint = await sha256Base64Url(inviteWrappedKey.wrappedKey);

    const signingKey = await importEcdsaPrivateKey(
      ownerActive.signingPrivatePkcs8,
    );
    const manifest = await shareManifestBytes({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      recipientSubject: expectedPendingSub,
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      authorSubject: share.ownerSubject,
      encryptedItem,
      recipientEncryptionThumbprint: inviteThumbprint,
    });
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        manifest,
      ),
    );

    const { expiresAt: _prevExp, ...restShare } = share;
    void _prevExp;
    return {
      share: {
        ...restShare,
        permission,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
        shareKeyVersion: nextShareKeyVersion,
        itemRevision: nextItemRevision,
        encryptedItem,
        ownerWrappedKey,
        inviteWrappedKey,
        manifestRecipientSubject: expectedPendingSub,
        manifestRecipientEncryptionThumbprint: inviteThumbprint,
        recipientKeyVersion: 1,
        recipientEncryptionThumbprint: inviteThumbprint,
        ownerSigningPublicKey: ownerActive.signingPublicKey,
        authorSubject: share.ownerSubject,
        signature: toBase64Url(sigBytes),
      },
      inviteWrappedKey,
      inviteClaimSecret,
    };
  } finally {
    rawShareKey.fill(0);
  }
}

export async function pendingEmailInviteThumbprint(
  recipientEmail: string,
): Promise<string> {
  const normalized = normalizeSharingEmail(recipientEmail);
  return await sha256Base64Url(
    utf8Bytes(`passluma-pending-email-invite-v1|${normalized}`),
  );
}

/**
 * Creates a strictly zero-knowledge pending email invite share package.
 * No inviteClaimSecret or inviteWrappedKey is generated or transmitted to the
 * backend: only the owner holds the wrapped share key until the recipient
 * registers, publishes a signed P-256 sharing identity, and receives a direct
 * ECDH-wrapped key via `rotateSharePackageKey`.
 */
export async function createKeylessPendingEmailInvitePackage(input: {
  shareId?: string;
  ownerSubject: string;
  ownerKeyring: SharingKeyringPlaintextV1;
  recipientEmail: string;
  itemPlaintext: VaultItemPlaintext;
  permission: SharePermission;
  expiresAt?: number;
}): Promise<EncryptedSharePackageV1> {
  const shareId =
    input.shareId !== undefined
      ? validateShareId(input.shareId)
      : generateShareId();
  const ownerSubject = assertNonEmptyText(
    input.ownerSubject,
    128,
    "ownerSubject",
  );
  const normalizedEmail = normalizeSharingEmail(input.recipientEmail);
  if (!isValidSharePermission(input.permission)) {
    throw new Error("Invalid share permission");
  }
  if (
    input.expiresAt !== undefined &&
    (!Number.isSafeInteger(input.expiresAt) ||
      input.expiresAt <= Math.floor(Date.now() / 1000))
  ) {
    throw new Error("Expiration date must be in the future.");
  }

  const ownerKeyring = validateSharingKeyringPlaintext(input.ownerKeyring);
  const ownerActive = ownerKeyring.keys.find(
    (k) => k.keyVersion === ownerKeyring.activeKeyVersion,
  );
  if (!ownerActive) {
    throw new Error("Missing active owner sharing keypair");
  }

  const pendingRecipientSub = await pendingEmailRecipientSubject(normalizedEmail);
  const pendingThumbprint = await pendingEmailInviteThumbprint(normalizedEmail);
  const shareKeyVersion = 1;
  const itemRevision = 1;
  const rawShareKey = randomBytes(32);

  try {
    const encryptedItem = await encryptSharedItemPlaintext({
      rawShareKey,
      plaintext: input.itemPlaintext,
      shareId,
      ownerSubject,
      shareKeyVersion,
      itemRevision,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });

    const ownerWrappedKey = await wrapShareKeyForTarget({
      rawShareKey,
      shareId,
      shareKeyVersion,
      ownerSubject,
      targetSubject: ownerSubject,
      targetKeyVersion: ownerActive.keyVersion,
      targetEncryptionPublicKey: ownerActive.encryptionPublicKey,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
    });

    const signingKey = await importEcdsaPrivateKey(ownerActive.signingPrivatePkcs8);
    const manifest = await shareManifestBytes({
      shareId,
      ownerSubject,
      recipientSubject: pendingRecipientSub,
      shareKeyVersion,
      itemRevision,
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      authorSubject: ownerSubject,
      encryptedItem,
      recipientEncryptionThumbprint: pendingThumbprint,
    });
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        manifest,
      ),
    );

    return {
      shareId,
      ownerSubject,
      recipientSubject: pendingRecipientSub,
      status: "pending",
      permission: input.permission,
      ...(input.expiresAt !== undefined ? { expiresAt: input.expiresAt } : {}),
      shareKeyVersion,
      itemRevision,
      encryptedItem,
      ownerWrappedKey,
      manifestRecipientSubject: pendingRecipientSub,
      manifestRecipientEncryptionThumbprint: pendingThumbprint,
      recipientKeyVersion: 1,
      recipientEncryptionThumbprint: pendingThumbprint,
      ownerSigningPublicKey: ownerActive.signingPublicKey,
      authorSubject: ownerSubject,
      signature: toBase64Url(sigBytes),
    };
  } finally {
    rawShareKey.fill(0);
  }
}

/**
 * Rotates a keyless pending email invite in place (for permission/expiry changes
 * or re-sending an invitation notification) without generating or sending any
 * backend-readable claim secret.
 */
export async function rotateKeylessPendingEmailInvitePackage(input: {
  share: EncryptedSharePackageV1;
  ownerKeyring: SharingKeyringPlaintextV1;
  recipientEmail: string;
  nextPermission?: SharePermission;
  nextExpiresAt?: number | null;
}): Promise<EncryptedSharePackageV1> {
  const { share } = input;
  const normalizedEmail = normalizeSharingEmail(input.recipientEmail);
  const expectedPendingSub = await pendingEmailRecipientSubject(normalizedEmail);
  if (share.recipientSubject !== expectedPendingSub) {
    throw new Error("Recipient email does not match pending invite.");
  }
  const currentPlaintext = await decryptSharedItemPackage({
    share,
    viewerSubject: share.ownerSubject,
    viewerKeyring: input.ownerKeyring,
    ignoreExpiry: true,
    expectedRecipientEmail: normalizedEmail,
  });

  const ownerKeyring = validateSharingKeyringPlaintext(input.ownerKeyring);
  const ownerActive = ownerKeyring.keys.find(
    (k) => k.keyVersion === ownerKeyring.activeKeyVersion,
  );
  if (!ownerActive) {
    throw new Error("Missing active owner sharing keypair");
  }

  const permission = input.nextPermission ?? share.permission;
  const expiresAt =
    input.nextExpiresAt === null
      ? undefined
      : (input.nextExpiresAt ?? share.expiresAt);
  if (
    expiresAt !== undefined &&
    (!Number.isSafeInteger(expiresAt) ||
      expiresAt <= Math.floor(Date.now() / 1000))
  ) {
    throw new Error("Expiration date must be in the future.");
  }

  const nextShareKeyVersion = share.shareKeyVersion + 1;
  const nextItemRevision = share.itemRevision + 1;
  const pendingThumbprint = await pendingEmailInviteThumbprint(normalizedEmail);
  const rawShareKey = randomBytes(32);

  try {
    const encryptedItem = await encryptSharedItemPlaintext({
      rawShareKey,
      plaintext: currentPlaintext,
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });

    const ownerWrappedKey = await wrapShareKeyForTarget({
      rawShareKey,
      shareId: share.shareId,
      shareKeyVersion: nextShareKeyVersion,
      ownerSubject: share.ownerSubject,
      targetSubject: share.ownerSubject,
      targetKeyVersion: ownerActive.keyVersion,
      targetEncryptionPublicKey: ownerActive.encryptionPublicKey,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
    });

    const signingKey = await importEcdsaPrivateKey(ownerActive.signingPrivatePkcs8);
    const manifest = await shareManifestBytes({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      recipientSubject: expectedPendingSub,
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      authorSubject: share.ownerSubject,
      encryptedItem,
      recipientEncryptionThumbprint: pendingThumbprint,
    });
    const sigBytes = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        signingKey,
        manifest,
      ),
    );

    const {
      expiresAt: _prevExp,
      inviteWrappedKey: _prevInviteKey,
      ...restShare
    } = share;
    void _prevExp;
    void _prevInviteKey;
    return {
      ...restShare,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      shareKeyVersion: nextShareKeyVersion,
      itemRevision: nextItemRevision,
      encryptedItem,
      ownerWrappedKey,
      manifestRecipientSubject: expectedPendingSub,
      manifestRecipientEncryptionThumbprint: pendingThumbprint,
      recipientKeyVersion: 1,
      recipientEncryptionThumbprint: pendingThumbprint,
      ownerSigningPublicKey: ownerActive.signingPublicKey,
      authorSubject: share.ownerSubject,
      signature: toBase64Url(sigBytes),
    };
  } finally {
    rawShareKey.fill(0);
  }
}

/**
 * Allows a newly onboarded recipient (holding `inviteClaimSecret` from an
 * out-of-band link) to verify the sender's signature, decrypt the item,
 * and re-wrap the share key under their own P-256 sharing identity for
 * permanent zero-knowledge storage upon acceptance.
 */
export async function claimPendingEmailInviteShare(input: {
  share: EncryptedSharePackageV1;
  inviteWrappedKey: InviteWrappedShareKeyV1;
  inviteClaimSecret: string;
  recipientEmail: string;
  recipientSubject: string;
  recipientKeyring: SharingKeyringPlaintextV1;
  nowSec?: number;
  expectedOwnerSigningPublicKey?: P256PublicKeyJwk;
  expectedOwnerSigningThumbprint?: string;
}): Promise<{
  plaintext: VaultItemPlaintext;
  recipientWrappedKey: WrappedShareKeyV1;
  recipientKeyVersion: number;
  recipientEncryptionThumbprint: string;
}> {
  const { share } = input;
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  if (share.status === "revoked" || share.status === "declined") {
    throw new Error("Shared access is no longer active.");
  }
  if (share.expiresAt !== undefined && share.expiresAt <= nowSec) {
    throw new Error("This shared item has expired.");
  }
  const normalizedEmail = normalizeSharingEmail(input.recipientEmail);
  const expectedPendingSub = await pendingEmailRecipientSubject(normalizedEmail);
  const manifestRecipient =
    share.manifestRecipientSubject ?? share.recipientSubject;
  if (manifestRecipient !== expectedPendingSub) {
    throw new Error("Invite email does not match this share.");
  }
  await verifySharePackageSignature(
    {
      ...share,
      manifestRecipientSubject: expectedPendingSub,
    },
    {
      expectedRecipientEmail: normalizedEmail,
      ...(input.expectedOwnerSigningPublicKey
        ? { expectedOwnerSigningPublicKey: input.expectedOwnerSigningPublicKey }
        : {}),
      ...(input.expectedOwnerSigningThumbprint
        ? {
            expectedOwnerSigningThumbprint:
              input.expectedOwnerSigningThumbprint,
          }
        : {}),
    },
  );

  const validatedInvite = validateInviteWrappedShareKey(input.inviteWrappedKey);
  const expectedInviteThumbprint =
    share.manifestRecipientEncryptionThumbprint ??
    share.recipientEncryptionThumbprint;
  if ((await sha256Base64Url(validatedInvite.wrappedKey)) !== expectedInviteThumbprint) {
    throw new Error("Invite wrapped key does not match signed share manifest.");
  }
  const inviteWrapKey = await deriveInviteWrapKey({
    inviteClaimSecret: input.inviteClaimSecret,
    shareId: share.shareId,
    ownerSubject: share.ownerSubject,
    recipientEmail: normalizedEmail,
    usages: ["decrypt"],
  });
  const inviteAad = inviteKeyWrapAad({
    shareId: share.shareId,
    ownerSubject: share.ownerSubject,
    recipientEmail: normalizedEmail,
    permission: share.permission,
    ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
  });
  const rawBuf = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: fromBase64Url(validatedInvite.nonce, 12),
      additionalData: inviteAad,
      tagLength: 128,
    },
    inviteWrapKey,
    fromBase64Url(validatedInvite.wrappedKey, 48),
  );
  const rawShareKey = new Uint8Array(rawBuf);
  try {
    const aesKey = await importAesGcmKey(rawShareKey, false);
    const itemAad = sharedItemAad({
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      shareKeyVersion: share.shareKeyVersion,
      itemRevision: share.itemRevision,
      permission: share.permission,
      ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
    });
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(share.encryptedItem.nonce, 12),
        additionalData: itemAad,
        tagLength: 128,
      },
      aesKey,
      fromBase64Url(share.encryptedItem.ciphertext),
    );
    const plainBytes = new Uint8Array(plainBuf);
    let plaintext: VaultItemPlaintext;
    try {
      const parsed = JSON.parse(utf8String(plainBytes)) as unknown;
      const validated = validateVaultRecordPlaintext(parsed);
      if (!isVaultItemRecord(validated)) {
        throw new Error("Shared record is not a vault item");
      }
      plaintext = validated;
    } finally {
      plainBytes.fill(0);
    }

    const keyring = validateSharingKeyringPlaintext(input.recipientKeyring);
    const activeKey = keyring.keys.find(
      (k) => k.keyVersion === keyring.activeKeyVersion,
    );
    if (!activeKey) {
      throw new Error("Missing active recipient sharing keypair");
    }
    const recipientWrappedKey = await wrapShareKeyForTarget({
      rawShareKey,
      shareId: share.shareId,
      shareKeyVersion: share.shareKeyVersion,
      ownerSubject: share.ownerSubject,
      targetSubject: input.recipientSubject,
      targetKeyVersion: activeKey.keyVersion,
      targetEncryptionPublicKey: activeKey.encryptionPublicKey,
      permission: share.permission,
      ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
    });

    return {
      plaintext,
      recipientWrappedKey,
      recipientKeyVersion: activeKey.keyVersion,
      recipientEncryptionThumbprint: recipientWrappedKey.targetThumbprint,
    };
  } finally {
    rawShareKey.fill(0);
  }
}
