import {
  assertExactKeys,
  assertNonEmptyText,
  fromBase64Url,
  randomBytes,
  sha256Base64Url,
  toBase64Url,
  toExactBytes,
  utf8Bytes,
  utf8String,
} from "./encoding.js";
import {
  MAX_RECORD_CUSTOM_FIELDS,
  recordRequiresReaderVersion,
  UnsupportedVaultRecordError,
  validateCredentialPlaintext,
  validateItemIdFormat,
  validateVaultRecordPlaintext,
  type CredentialCustomField,
  type CredentialRecordPlaintext,
  type SecureNoteRecordPlaintext,
  type VaultRecordPlaintext,
} from "./records.js";
import {
  type Argon2idParams,
  DEFAULT_ARGON2ID_PARAMS,
  deriveArgon2idKeyBytes,
  deriveDomainSeparatedWrappingKey,
  deriveWrappingKey,
  importAesGcmKey,
  MIN_MASTER_PASSWORD_LENGTH,
  validateKdfParams,
  validateStrictKdfParams,
  validMasterPassword,
  validNewMasterPassword,
} from "./kdf.js";
import {
  assertVaultOwner,
  deriveBrowserEnrollmentMaterial,
  deriveRecoveryPublicKey,
  deriveRecoveryWrapKey,
  formatRecoveryKey,
  generateRecoverySecret,
  parseRecoveryKey,
  type VaultOwner,
} from "./recovery.js";

export const MAX_RECORD_ENCRYPTIONS_PER_KEY_VERSION = 1_000_000;
export const MAX_BACKUP_BYTES = 10 * 1024 * 1024;
export const MAX_BACKUP_ITEMS = 10_000;
export const MAX_RECORD_CIPHERTEXT_BYTES = 64 * 1024;
export { MAX_RECORD_CUSTOM_FIELDS };

export type KeyEnvelopeV1 = Argon2idParams & {
  version: 1 | 2;
  salt: string;
  nonce: string;
  wrappedKey: string;
};

export function passwordChangeMessage(
  owner: VaultOwner,
  vaultId: string,
  revision: number,
  keyVersion: number,
  keyEnvelope: KeyEnvelopeV1,
  browserPublicKey: string,
) {
  return utf8Bytes(
    JSON.stringify([
      "passluma-password-change",
      1,
      owner.issuer,
      owner.subject,
      vaultId,
      revision,
      keyVersion,
      validateKeyEnvelopeV1(keyEnvelope),
      browserPublicKey,
    ]),
  );
}

export function recoveryEnvelopeChangeMessage(
  owner: VaultOwner,
  vaultId: string,
  revision: number,
  recovery:
    | { disable: true }
    | { recoveryEnvelope: RecoveryEnvelopeV1; recoveryPublicKey: string },
) {
  return utf8Bytes(
    JSON.stringify([
      "passluma-recovery-envelope-change",
      1,
      owner.issuer,
      owner.subject,
      vaultId,
      revision,
      "disable" in recovery
        ? "disable"
        : {
            recoveryEnvelope: validateRecoveryEnvelopeV1(
              recovery.recoveryEnvelope,
            ),
            recoveryPublicKey: recovery.recoveryPublicKey,
          },
    ]),
  );
}

export async function browserEnrollmentMaterial(
  owner: VaultOwner,
  vaultId: string,
  keyEnvelope: Argon2idParams & { salt: string },
  password: string,
) {
  const passwordKey = await deriveArgon2idKeyBytes(
    password,
    fromBase64Url(keyEnvelope.salt, 16),
    validateKdfParams(keyEnvelope),
  );
  try {
    return await deriveBrowserEnrollmentMaterial(
      passwordKey,
      owner,
      validateVaultId(vaultId),
    );
  } finally {
    passwordKey.fill(0);
  }
}

export type RecoveryEnvelopeV1 = {
  version: 1;
  nonce: string;
  wrappedKey: string;
};

export type LocalVaultEnvelopeV1 = VaultOwner & {
  localPasswordChangedAt?: number;
  version: 1;
  salt: Uint8Array<ArrayBuffer>;
  nonce: Uint8Array<ArrayBuffer>;
  wrappedKey: Uint8Array<ArrayBuffer>;
};

export type LocalSyncedVaultEnvelopeV2 = VaultOwner & {
  version: 2;
  vaultId: string;
  revision: number;
  keyVersion: number;
  keyEnvelope: KeyEnvelopeV1;
  recoveryEnvelope?: RecoveryEnvelopeV1;
  recoveryPublicKey?: string;
  recordEncryptionCount?: number;
};

export {
  UnsupportedVaultRecordError,
  validateCredentialPlaintext,
  validateVaultRecordPlaintext,
  type CredentialCustomField,
  type CredentialRecordPlaintext,
  type SecureNoteRecordPlaintext,
  type VaultRecordPlaintext,
};

export type RecordEnvelopeV1 = {
  version: 1;
  nonce: string;
  ciphertext: string;
};

export type BackupManifest = {
  format: "passluma-encrypted-backup";
  version: 1 | 2;
  exportedAt: string;
  vaultId: string;
  keyVersion: number;
  itemCount: number;
  itemIdsDigest: string;
};

export type EncryptedBackupFile = Argon2idParams & {
  format: "passluma-encrypted-backup";
  version: 1 | 2;
  salt: string;
  nonce: string;
  manifest: BackupManifest;
  ciphertext: string;
};

export type BackupPlaintextItem = {
  itemId: string;
  revision: number;
  plaintext: VaultRecordPlaintext;
};

export type WrapDeterministicEntropy = {
  salt?: Uint8Array;
  nonce?: Uint8Array;
  kdfParams?: Argon2idParams;
};

export type SessionKeySealer = (
  seal: (
    sealingKey: CryptoKey,
    aad: Uint8Array<ArrayBuffer>,
  ) => Promise<{
    iv: Uint8Array<ArrayBuffer>;
    ciphertext: Uint8Array<ArrayBuffer>;
  }>,
) => Promise<void> | void;

async function notifySessionSealer(
  rawVaultKey: Uint8Array<ArrayBuffer>,
  rememberSessionKey?: SessionKeySealer,
): Promise<void> {
  if (!rememberSessionKey) return;
  await rememberSessionKey(async (sealingKey, aad) => {
    const iv = randomBytes(12);
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: aad,
          tagLength: 128,
        },
        sealingKey,
        toExactBytes(rawVaultKey),
      ),
    );
    return { iv, ciphertext };
  });
}

function assertSafePositiveInt(value: unknown, label: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < 1) {
    throw new Error(`Invalid ${label}`);
  }
  return value as number;
}

function assertSafeNonNegativeInt(value: unknown, label: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    throw new Error(`Invalid ${label}`);
  }
  return value as number;
}

export function validateVaultId(vaultId: unknown): string {
  if (typeof vaultId !== "string" || !/^[A-Za-z0-9_-]{8,128}$/.test(vaultId)) {
    throw new Error("Invalid vaultId");
  }
  return vaultId;
}

export function validateItemId(itemId: unknown): string {
  return validateItemIdFormat(itemId);
}

export function validateKeyEnvelopeV1(value: unknown): KeyEnvelopeV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid keyEnvelope");
  }
  const obj = value as Record<string, unknown>;
  assertExactKeys(
    obj,
    [
      "version",
      "kdf",
      "kdfVersion",
      "m",
      "t",
      "p",
      "salt",
      "nonce",
      "wrappedKey",
    ],
    "keyEnvelope",
  );
  if (obj.version !== 1 && obj.version !== 2) {
    throw new Error("Unsupported keyEnvelope version");
  }
  const kdf = validateKdfParams(obj);
  fromBase64Url(obj.salt, 16);
  fromBase64Url(obj.nonce, 12);
  fromBase64Url(obj.wrappedKey, 48);
  return {
    version: obj.version,
    ...kdf,
    salt: obj.salt as string,
    nonce: obj.nonce as string,
    wrappedKey: obj.wrappedKey as string,
  };
}

export function validateRecoveryEnvelopeV1(value: unknown): RecoveryEnvelopeV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid recoveryEnvelope");
  }
  const obj = value as Record<string, unknown>;
  assertExactKeys(obj, ["version", "nonce", "wrappedKey"], "recoveryEnvelope");
  if (obj.version !== 1) {
    throw new Error("Unsupported recoveryEnvelope version");
  }
  fromBase64Url(obj.nonce, 12);
  fromBase64Url(obj.wrappedKey, 48);
  return {
    version: 1,
    nonce: obj.nonce as string,
    wrappedKey: obj.wrappedKey as string,
  };
}

export function validateRecordEnvelopeV1(value: unknown): RecordEnvelopeV1 {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("Invalid record envelope");
  }
  const obj = value as Record<string, unknown>;
  assertExactKeys(obj, ["version", "nonce", "ciphertext"], "recordEnvelope");
  if (obj.version !== 1) {
    throw new Error("Unsupported record envelope version");
  }
  fromBase64Url(obj.nonce, 12);
  const ciphertext = fromBase64Url(obj.ciphertext);
  if (
    ciphertext.byteLength < 16 ||
    ciphertext.byteLength > MAX_RECORD_CIPHERTEXT_BYTES
  ) {
    throw new Error("Record ciphertext exceeds valid size bounds");
  }
  return {
    version: 1,
    nonce: obj.nonce as string,
    ciphertext: obj.ciphertext as string,
  };
}

export function vaultKeyAad(
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
): Uint8Array<ArrayBuffer> {
  const checkedOwner = assertVaultOwner(owner);
  return utf8Bytes(
    JSON.stringify([
      "passluma-vault-key",
      1,
      checkedOwner.issuer,
      checkedOwner.subject,
      validateVaultId(vaultId),
      assertSafePositiveInt(keyVersion, "keyVersion"),
    ]),
  );
}

export function localVaultKeyAad(owner: VaultOwner): Uint8Array<ArrayBuffer> {
  const checkedOwner = assertVaultOwner(owner);
  return utf8Bytes(
    JSON.stringify([
      "passluma-local-vault-key",
      1,
      checkedOwner.issuer,
      checkedOwner.subject,
    ]),
  );
}

export function recoveryKeyAad(
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
): Uint8Array<ArrayBuffer> {
  const checkedOwner = assertVaultOwner(owner);
  return utf8Bytes(
    JSON.stringify([
      "passluma-vault-recovery",
      1,
      checkedOwner.issuer,
      checkedOwner.subject,
      validateVaultId(vaultId),
      assertSafePositiveInt(keyVersion, "keyVersion"),
    ]),
  );
}

export function recordAad(
  owner: VaultOwner,
  vaultId: string,
  itemId: string,
  keyVersion: number,
  clientRevision: number,
): Uint8Array<ArrayBuffer> {
  const checkedOwner = assertVaultOwner(owner);
  return utf8Bytes(
    JSON.stringify([
      "passluma-vault-record",
      1,
      checkedOwner.issuer,
      checkedOwner.subject,
      validateVaultId(vaultId),
      validateItemId(itemId),
      assertSafePositiveInt(keyVersion, "keyVersion"),
      assertSafePositiveInt(clientRevision, "clientRevision"),
    ]),
  );
}

export function backupAad(
  owner: VaultOwner,
  manifest: BackupManifest,
): Uint8Array<ArrayBuffer> {
  const checkedOwner = assertVaultOwner(owner);
  return utf8Bytes(
    JSON.stringify([
      "passluma-vault-backup",
      manifest.version,
      checkedOwner.issuer,
      checkedOwner.subject,
      validateVaultId(manifest.vaultId),
      assertSafePositiveInt(manifest.keyVersion, "keyVersion"),
      assertSafeNonNegativeInt(manifest.itemCount, "itemCount"),
      assertNonEmptyText(manifest.itemIdsDigest, 64, "itemIdsDigest"),
    ]),
  );
}

export function assertNonceBudget(
  encryptionCount: number,
  maxPerKeyVersion = MAX_RECORD_ENCRYPTIONS_PER_KEY_VERSION,
): void {
  if (
    !Number.isSafeInteger(encryptionCount) ||
    encryptionCount < 0 ||
    encryptionCount >= maxPerKeyVersion
  ) {
    throw new Error(
      "Key version encryption budget exhausted; rotate vault key before encrypting more items",
    );
  }
}

export async function wrapRawVaultKeyWithPassword(
  rawVaultKey: Uint8Array,
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
  password: string,
  requireNewPasswordRules = true,
  entropy?: WrapDeterministicEntropy,
): Promise<KeyEnvelopeV1> {
  if (rawVaultKey.byteLength !== 32) {
    throw new Error("Invalid raw vault key length");
  }
  const valid = requireNewPasswordRules
    ? validNewMasterPassword(password)
    : validMasterPassword(password);
  if (!valid) {
    throw new Error("Invalid master password");
  }
  const kdfParams = entropy?.kdfParams
    ? validateKdfParams(entropy.kdfParams)
    : validateStrictKdfParams(DEFAULT_ARGON2ID_PARAMS);
  const envelopeVersion: 1 | 2 =
    (entropy as { version?: 1 | 2 } | undefined)?.version ?? 1;
  const salt = entropy?.salt ? toExactBytes(entropy.salt) : randomBytes(16);
  if (salt.byteLength !== 16) {
    throw new Error("Invalid Argon2id salt length");
  }
  const nonce = entropy?.nonce ? toExactBytes(entropy.nonce) : randomBytes(12);
  if (nonce.byteLength !== 12) {
    throw new Error("Invalid key envelope nonce length");
  }
  const wrappingKey =
    envelopeVersion === 2
      ? await deriveDomainSeparatedWrappingKey(
          password,
          salt,
          kdfParams,
          utf8Bytes(
            JSON.stringify([
              "passluma-vault-wrap-v2",
              owner.issuer,
              owner.subject,
              vaultId,
              keyVersion,
            ]),
          ),
        )
      : await deriveWrappingKey(password, salt, kdfParams);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: vaultKeyAad(owner, vaultId, keyVersion),
        tagLength: 128,
      },
      wrappingKey,
      toExactBytes(rawVaultKey),
    ),
  );
  return {
    version: envelopeVersion,
    ...kdfParams,
    salt: toBase64Url(salt),
    nonce: toBase64Url(nonce),
    wrappedKey: toBase64Url(ciphertext),
  };
}

export async function unwrapRawVaultKeyWithPassword(
  envelope: KeyEnvelopeV1,
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
  password: string,
): Promise<Uint8Array<ArrayBuffer>> {
  return decryptCloudVaultKey(envelope, owner, vaultId, keyVersion, password);
}

async function decryptCloudVaultKey(
  envelope: KeyEnvelopeV1,
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
  password: string | CryptoKey,
  rememberWrappingKey?: (key: CryptoKey) => void,
): Promise<Uint8Array<ArrayBuffer>> {
  if (typeof password === "string" && !validMasterPassword(password)) {
    throw new Error("Invalid master password");
  }
  const checked = validateKeyEnvelopeV1(envelope);
  const salt = fromBase64Url(checked.salt, 16);
  const nonce = fromBase64Url(checked.nonce, 12);
  const wrappedKey = fromBase64Url(checked.wrappedKey, 48);
  const wrappingKey =
    typeof password === "string"
      ? checked.version === 2
        ? await deriveDomainSeparatedWrappingKey(
            password,
            salt,
            checked,
            utf8Bytes(
              JSON.stringify([
                "passluma-vault-wrap-v2",
                owner.issuer,
                owner.subject,
                vaultId,
                keyVersion,
              ]),
            ),
          )
        : await deriveWrappingKey(password, salt, checked)
      : password;
  const rawBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: vaultKeyAad(owner, vaultId, keyVersion),
      tagLength: 128,
    },
    wrappingKey,
    wrappedKey,
  );
  rememberWrappingKey?.(wrappingKey);
  return new Uint8Array(rawBuffer);
}

export async function wrapRawVaultKeyWithRecoverySecret(
  rawVaultKey: Uint8Array,
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
  recoverySecret: Uint8Array,
  nonceOverride?: Uint8Array,
): Promise<{
  recoveryEnvelope: RecoveryEnvelopeV1;
  recoveryPublicKey: string;
}> {
  if (rawVaultKey.byteLength !== 32) {
    throw new Error("Invalid raw vault key length");
  }
  const nonce = nonceOverride ? toExactBytes(nonceOverride) : randomBytes(12);
  if (nonce.byteLength !== 12) {
    throw new Error("Invalid recovery nonce length");
  }
  const recoveryWrapKey = await deriveRecoveryWrapKey(
    recoverySecret,
    owner,
    vaultId,
    keyVersion,
  );
  const recoveryPublicKey = await deriveRecoveryPublicKey(
    recoverySecret,
    owner,
  );
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: recoveryKeyAad(owner, vaultId, keyVersion),
        tagLength: 128,
      },
      recoveryWrapKey,
      toExactBytes(rawVaultKey),
    ),
  );
  return {
    recoveryEnvelope: {
      version: 1,
      nonce: toBase64Url(nonce),
      wrappedKey: toBase64Url(ciphertext),
    },
    recoveryPublicKey,
  };
}

export async function unwrapRawVaultKeyWithRecoverySecret(
  recoveryEnvelope: RecoveryEnvelopeV1,
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
  recoverySecret: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const checked = validateRecoveryEnvelopeV1(recoveryEnvelope);
  const nonce = fromBase64Url(checked.nonce, 12);
  const wrappedKey = fromBase64Url(checked.wrappedKey, 48);
  const recoveryWrapKey = await deriveRecoveryWrapKey(
    recoverySecret,
    owner,
    vaultId,
    keyVersion,
  );
  const rawBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: recoveryKeyAad(owner, vaultId, keyVersion),
      tagLength: 128,
    },
    recoveryWrapKey,
    wrappedKey,
  );
  return new Uint8Array(rawBuffer);
}

async function buildCloudVaultKeyMaterial(params: {
  owner: VaultOwner;
  vaultId?: string;
  keyVersion?: number;
  password: string;
  requireNewPasswordRules?: boolean;
  rawVaultKeyOverride?: Uint8Array;
  passwordEntropy?: WrapDeterministicEntropy;
}): Promise<{
  vaultId: string;
  keyVersion: number;
  rawVaultKey: Uint8Array<ArrayBuffer>;
  keyEnvelope: KeyEnvelopeV1;
  vaultKey: CryptoKey;
}> {
  const vaultId = validateVaultId(
    params.vaultId ?? toBase64Url(randomBytes(16)),
  );
  const keyVersion = assertSafePositiveInt(
    params.keyVersion ?? 1,
    "keyVersion",
  );
  const rawVaultKey = params.rawVaultKeyOverride
    ? toExactBytes(params.rawVaultKeyOverride)
    : randomBytes(32);
  try {
    const keyEnvelope = await wrapRawVaultKeyWithPassword(
      rawVaultKey,
      params.owner,
      vaultId,
      keyVersion,
      params.password,
      params.requireNewPasswordRules ?? true,
      params.passwordEntropy,
    );
    const vaultKey = await importAesGcmKey(rawVaultKey, false);
    return { vaultId, keyVersion, rawVaultKey, keyEnvelope, vaultKey };
  } catch (error) {
    rawVaultKey.fill(0);
    throw error;
  }
}

export async function initializeCloudVaultKeyMaterial(params: {
  owner: VaultOwner;
  vaultId?: string;
  keyVersion?: number;
  password: string;
  requireNewPasswordRules?: boolean;
  rawVaultKeyOverride?: Uint8Array;
  passwordEntropy?: WrapDeterministicEntropy;
  rememberSessionKey?: SessionKeySealer;
}): Promise<{
  vaultId: string;
  keyVersion: number;
  keyEnvelope: KeyEnvelopeV1;
  vaultKey: CryptoKey;
}> {
  const built = await buildCloudVaultKeyMaterial(params);
  try {
    await notifySessionSealer(built.rawVaultKey, params.rememberSessionKey);
    return {
      vaultId: built.vaultId,
      keyVersion: built.keyVersion,
      keyEnvelope: built.keyEnvelope,
      vaultKey: built.vaultKey,
    };
  } finally {
    built.rawVaultKey.fill(0);
  }
}

export async function initializeCloudVaultMaterial(params: {
  owner: VaultOwner;
  vaultId?: string;
  keyVersion?: number;
  password: string;
  requireNewPasswordRules?: boolean;
  rawVaultKeyOverride?: Uint8Array;
  recoverySecretOverride?: Uint8Array;
  passwordEntropy?: WrapDeterministicEntropy;
  recoveryNonceOverride?: Uint8Array;
  rememberSessionKey?: SessionKeySealer;
}): Promise<{
  vaultId: string;
  keyVersion: number;
  keyEnvelope: KeyEnvelopeV1;
  recoveryEnvelope: RecoveryEnvelopeV1;
  recoveryPublicKey: string;
  recoveryKeyFormatted: string;
  vaultKey: CryptoKey;
}> {
  const built = await buildCloudVaultKeyMaterial(params);
  const recoverySecret = params.recoverySecretOverride
    ? toExactBytes(params.recoverySecretOverride)
    : generateRecoverySecret();
  try {
    const { recoveryEnvelope, recoveryPublicKey } =
      await wrapRawVaultKeyWithRecoverySecret(
        built.rawVaultKey,
        params.owner,
        built.vaultId,
        built.keyVersion,
        recoverySecret,
        params.recoveryNonceOverride,
      );
    const recoveryKeyFormatted = formatRecoveryKey(recoverySecret);
    await notifySessionSealer(built.rawVaultKey, params.rememberSessionKey);
    return {
      vaultId: built.vaultId,
      keyVersion: built.keyVersion,
      keyEnvelope: built.keyEnvelope,
      recoveryEnvelope,
      recoveryPublicKey,
      recoveryKeyFormatted,
      vaultKey: built.vaultKey,
    };
  } finally {
    built.rawVaultKey.fill(0);
    recoverySecret.fill(0);
  }
}

export async function rewrapCloudVaultPassword(params: {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  currentEnvelope: KeyEnvelopeV1;
  currentPassword: string;
  newPassword: string;
  entropy?: WrapDeterministicEntropy;
}): Promise<KeyEnvelopeV1> {
  if (!validNewMasterPassword(params.newPassword)) {
    throw new Error(
      `New master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters`,
    );
  }
  const rawVaultKey = await unwrapRawVaultKeyWithPassword(
    params.currentEnvelope,
    params.owner,
    params.vaultId,
    params.keyVersion,
    params.currentPassword,
  );
  try {
    return await wrapRawVaultKeyWithPassword(
      rawVaultKey,
      params.owner,
      params.vaultId,
      params.keyVersion,
      params.newPassword,
      true,
      params.entropy,
    );
  } finally {
    rawVaultKey.fill(0);
  }
}

export async function rewrapLocalVaultPassword(params: {
  envelope: LocalVaultEnvelopeV1;
  currentPassword: string;
  newPassword: string;
  entropy?: Pick<WrapDeterministicEntropy, "salt" | "nonce">;
}): Promise<LocalVaultEnvelopeV1> {
  if (!validNewMasterPassword(params.newPassword)) {
    throw new Error(
      `New master password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters`,
    );
  }
  if (
    !validMasterPassword(params.currentPassword) ||
    params.envelope?.version !== 1 ||
    !isExactBytes(params.envelope.salt, 16) ||
    !isExactBytes(params.envelope.nonce, 12) ||
    !isExactBytes(params.envelope.wrappedKey, 48)
  ) {
    throw new Error("Invalid vault envelope");
  }
  const owner = assertVaultOwner(params.envelope);
  const currentWrappingKey = await deriveWrappingKey(
    params.currentPassword,
    params.envelope.salt,
    DEFAULT_ARGON2ID_PARAMS,
  );
  const rawBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toExactBytes(params.envelope.nonce),
      additionalData: localVaultKeyAad(owner),
      tagLength: 128,
    },
    currentWrappingKey,
    toExactBytes(params.envelope.wrappedKey),
  );
  const rawVaultKey = new Uint8Array(rawBuffer);
  try {
    const salt = params.entropy?.salt
      ? toExactBytes(params.entropy.salt)
      : randomBytes(16);
    const nonce = params.entropy?.nonce
      ? toExactBytes(params.entropy.nonce)
      : randomBytes(12);
    if (salt.byteLength !== 16 || nonce.byteLength !== 12) {
      throw new Error("Invalid local vault salt or nonce length");
    }
    const nextWrappingKey = await deriveWrappingKey(
      params.newPassword,
      salt,
      DEFAULT_ARGON2ID_PARAMS,
    );
    const wrappedKey = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: localVaultKeyAad(owner),
          tagLength: 128,
        },
        nextWrappingKey,
        rawVaultKey,
      ),
    );
    return {
      ...owner,
      version: 1,
      salt,
      nonce,
      wrappedKey,
    };
  } finally {
    rawVaultKey.fill(0);
  }
}

export async function rotateCloudVaultKeyMaterial(params: {
  owner: VaultOwner;
  vaultId: string;
  currentKeyVersion: number;
  nextKeyVersion: number;
  currentEnvelope: KeyEnvelopeV1;
  currentPassword: string;
  newPassword?: string;
  generateRecovery?: boolean;
  items: readonly BackupPlaintextItem[];
  rememberSessionKey?: SessionKeySealer;
  entropy?: WrapDeterministicEntropy;
}): Promise<{
  keyVersion: number;
  vaultKey: CryptoKey;
  keyEnvelope: KeyEnvelopeV1;
  recoveryEnvelope?: RecoveryEnvelopeV1;
  recoveryPublicKey?: string;
  recoveryKeyFormatted?: string;
  encryptedItems: Array<{
    itemId: string;
    clientRevision: number;
    envelope: RecordEnvelopeV1;
  }>;
}> {
  const currentKeyVersion = assertSafePositiveInt(
    params.currentKeyVersion,
    "currentKeyVersion",
  );
  const nextKeyVersion = assertSafePositiveInt(
    params.nextKeyVersion,
    "nextKeyVersion",
  );
  if (nextKeyVersion !== currentKeyVersion + 1) {
    throw new Error("Key version rotation must increment by 1");
  }
  const verifiedCurrentKey = await unwrapRawVaultKeyWithPassword(
    params.currentEnvelope,
    params.owner,
    params.vaultId,
    currentKeyVersion,
    params.currentPassword,
  );
  verifiedCurrentKey.fill(0);

  const passwordToUse = params.newPassword ?? params.currentPassword;
  const requireNewPasswordRules = params.newPassword !== undefined;
  const newRawVaultKey = randomBytes(32);
  let recoverySecret: Uint8Array<ArrayBuffer> | undefined;
  try {
    const keyEnvelope = await wrapRawVaultKeyWithPassword(
      newRawVaultKey,
      params.owner,
      params.vaultId,
      nextKeyVersion,
      passwordToUse,
      requireNewPasswordRules,
      params.entropy,
    );
    let recoveryEnvelope: RecoveryEnvelopeV1 | undefined;
    let recoveryPublicKey: string | undefined;
    let recoveryKeyFormatted: string | undefined;
    if (params.generateRecovery) {
      recoverySecret = generateRecoverySecret();
      const recovery = await wrapRawVaultKeyWithRecoverySecret(
        newRawVaultKey,
        params.owner,
        params.vaultId,
        nextKeyVersion,
        recoverySecret,
      );
      recoveryEnvelope = recovery.recoveryEnvelope;
      recoveryPublicKey = recovery.recoveryPublicKey;
      recoveryKeyFormatted = formatRecoveryKey(recoverySecret);
    }
    const vaultKey = await importAesGcmKey(newRawVaultKey, false);
    const encryptedItems: Array<{
      itemId: string;
      clientRevision: number;
      envelope: RecordEnvelopeV1;
    }> = [];
    for (let index = 0; index < params.items.length; index++) {
      const item = params.items[index]!;
      const clientRevision = assertSafePositiveInt(item.revision, "revision");
      const envelope = await encryptRecord({
        vaultKey,
        owner: params.owner,
        vaultId: params.vaultId,
        itemId: item.itemId,
        keyVersion: nextKeyVersion,
        clientRevision,
        plaintext: item.plaintext,
        encryptionCount: index,
      });
      encryptedItems.push({
        itemId: validateItemId(item.itemId),
        clientRevision,
        envelope,
      });
    }
    await notifySessionSealer(newRawVaultKey, params.rememberSessionKey);
    return {
      keyVersion: nextKeyVersion,
      vaultKey,
      keyEnvelope,
      ...(recoveryEnvelope && recoveryPublicKey && recoveryKeyFormatted
        ? { recoveryEnvelope, recoveryPublicKey, recoveryKeyFormatted }
        : {}),
      encryptedItems,
    };
  } finally {
    newRawVaultKey.fill(0);
    recoverySecret?.fill(0);
  }
}

export async function rotateCloudRecoveryMaterial(params: {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  currentEnvelope: KeyEnvelopeV1;
  password: string;
  recoveryKey?: string;
}): Promise<{
  recoveryEnvelope: RecoveryEnvelopeV1;
  recoveryPublicKey: string;
  recoveryKeyFormatted: string;
}> {
  const rawVaultKey = await unwrapRawVaultKeyWithPassword(
    params.currentEnvelope,
    params.owner,
    params.vaultId,
    params.keyVersion,
    params.password,
  );
  let recoverySecret: Uint8Array<ArrayBuffer> | undefined;
  try {
    recoverySecret =
      params.recoveryKey === undefined
        ? generateRecoverySecret()
        : parseRecoveryKey(params.recoveryKey);
    const { recoveryEnvelope, recoveryPublicKey } =
      await wrapRawVaultKeyWithRecoverySecret(
        rawVaultKey,
        params.owner,
        params.vaultId,
        params.keyVersion,
        recoverySecret,
      );
    return {
      recoveryEnvelope,
      recoveryPublicKey,
      recoveryKeyFormatted: formatRecoveryKey(recoverySecret),
    };
  } finally {
    rawVaultKey.fill(0);
    recoverySecret?.fill(0);
  }
}

export async function unlockCloudVaultWithPassword(params: {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  keyEnvelope: KeyEnvelopeV1;
  password: string | CryptoKey;
  rememberWrappingKey?: (key: CryptoKey) => void;
  rememberSessionKey?: SessionKeySealer;
}): Promise<CryptoKey> {
  const rawVaultKey = await decryptCloudVaultKey(
    params.keyEnvelope,
    params.owner,
    params.vaultId,
    params.keyVersion,
    params.password,
    params.rememberWrappingKey,
  );
  try {
    await notifySessionSealer(rawVaultKey, params.rememberSessionKey);
    return await importAesGcmKey(rawVaultKey, false);
  } finally {
    rawVaultKey.fill(0);
  }
}

export async function unlockCloudVaultWithRecoveryKey(params: {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  recoveryEnvelope: RecoveryEnvelopeV1;
  recoveryKeyInput: string;
  rememberSessionKey?: SessionKeySealer;
}): Promise<CryptoKey> {
  const recoverySecret = parseRecoveryKey(params.recoveryKeyInput);
  try {
    const rawVaultKey = await unwrapRawVaultKeyWithRecoverySecret(
      params.recoveryEnvelope,
      params.owner,
      params.vaultId,
      params.keyVersion,
      recoverySecret,
    );
    try {
      await notifySessionSealer(rawVaultKey, params.rememberSessionKey);
      return await importAesGcmKey(rawVaultKey, false);
    } finally {
      rawVaultKey.fill(0);
    }
  } finally {
    recoverySecret.fill(0);
  }
}

export async function createLocalVault(
  owner: VaultOwner,
  password: string,
  rememberSessionKey?: SessionKeySealer,
): Promise<{ envelope: LocalVaultEnvelopeV1; key: CryptoKey }> {
  if (!validNewMasterPassword(password)) {
    throw new Error("Invalid master password");
  }
  const salt = randomBytes(16);
  const nonce = randomBytes(12);
  const wrappingKey = await deriveWrappingKey(
    password,
    salt,
    DEFAULT_ARGON2ID_PARAMS,
  );
  const rawVaultKey = randomBytes(32);
  try {
    const wrappedKey = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: localVaultKeyAad(owner),
          tagLength: 128,
        },
        wrappingKey,
        rawVaultKey,
      ),
    );
    await notifySessionSealer(rawVaultKey, rememberSessionKey);
    return {
      envelope: {
        ...assertVaultOwner(owner),
        version: 1,
        salt,
        nonce,
        wrappedKey,
      },
      key: await importAesGcmKey(rawVaultKey, false),
    };
  } finally {
    rawVaultKey.fill(0);
  }
}

function isExactBytes(value: unknown, length: number): value is Uint8Array {
  return value instanceof Uint8Array && value.byteLength === length;
}

export async function unlockLocalVault(
  envelope: LocalVaultEnvelopeV1,
  password: string | CryptoKey,
  rememberWrappingKey?: (key: CryptoKey) => void,
  rememberSessionKey?: SessionKeySealer,
): Promise<CryptoKey> {
  if (
    (typeof password === "string" && !validMasterPassword(password)) ||
    envelope?.version !== 1 ||
    !isExactBytes(envelope.salt, 16) ||
    !isExactBytes(envelope.nonce, 12) ||
    !isExactBytes(envelope.wrappedKey, 48)
  ) {
    throw new Error("Invalid vault envelope");
  }
  const owner = assertVaultOwner(envelope);
  const wrappingKey =
    typeof password === "string"
      ? await deriveWrappingKey(
          password,
          envelope.salt,
          DEFAULT_ARGON2ID_PARAMS,
        )
      : password;
  const rawBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: toExactBytes(envelope.nonce),
      additionalData: localVaultKeyAad(owner),
      tagLength: 128,
    },
    wrappingKey,
    toExactBytes(envelope.wrappedKey),
  );
  const rawVaultKey = new Uint8Array(rawBuffer);
  try {
    rememberWrappingKey?.(wrappingKey);
    await notifySessionSealer(rawVaultKey, rememberSessionKey);
    return await importAesGcmKey(rawVaultKey, false);
  } finally {
    rawVaultKey.fill(0);
  }
}

export async function encryptRecord(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  itemId: string;
  keyVersion: number;
  clientRevision: number;
  plaintext: VaultRecordPlaintext;
  encryptionCount?: number;
  nonceOverride?: Uint8Array;
}): Promise<RecordEnvelopeV1> {
  if (params.encryptionCount !== undefined) {
    assertNonceBudget(params.encryptionCount);
  }
  const validatedPlaintext = validateVaultRecordPlaintext(params.plaintext);
  const nonce = params.nonceOverride
    ? toExactBytes(params.nonceOverride)
    : randomBytes(12);
  if (nonce.byteLength !== 12) {
    throw new Error("Invalid record nonce length");
  }
  const plaintextBytes = utf8Bytes(JSON.stringify(validatedPlaintext));
  try {
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: recordAad(
            params.owner,
            params.vaultId,
            params.itemId,
            params.keyVersion,
            params.clientRevision,
          ),
          tagLength: 128,
        },
        params.vaultKey,
        plaintextBytes,
      ),
    );
    if (ciphertext.byteLength > MAX_RECORD_CIPHERTEXT_BYTES) {
      throw new Error("Encrypted record exceeds size limit");
    }
    return {
      version: 1,
      nonce: toBase64Url(nonce),
      ciphertext: toBase64Url(ciphertext),
    };
  } finally {
    plaintextBytes.fill(0);
  }
}

export async function decryptRecord(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  itemId: string;
  keyVersion: number;
  clientRevision: number;
  envelope: RecordEnvelopeV1;
}): Promise<VaultRecordPlaintext> {
  const checked = validateRecordEnvelopeV1(params.envelope);
  const nonce = fromBase64Url(checked.nonce, 12);
  const ciphertext = fromBase64Url(checked.ciphertext);
  const plaintextBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: recordAad(
        params.owner,
        params.vaultId,
        params.itemId,
        params.keyVersion,
        params.clientRevision,
      ),
      tagLength: 128,
    },
    params.vaultKey,
    ciphertext,
  );
  const plaintextBytes = new Uint8Array(plaintextBuffer);
  try {
    const parsed = JSON.parse(utf8String(plaintextBytes)) as unknown;
    return validateVaultRecordPlaintext(parsed);
  } finally {
    plaintextBytes.fill(0);
  }
}

export async function exportEncryptedBackup(params: {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  backupPassword: string;
  items: readonly BackupPlaintextItem[];
  exportedAt?: string;
  entropy?: WrapDeterministicEntropy;
}): Promise<string> {
  if (!validNewMasterPassword(params.backupPassword)) {
    throw new Error(
      `Backup password must be at least ${MIN_MASTER_PASSWORD_LENGTH} characters`,
    );
  }
  if (params.items.length > MAX_BACKUP_ITEMS) {
    throw new Error("Backup exceeds maximum item count");
  }
  const seenIds = new Set<string>();
  const normalizedItems: BackupPlaintextItem[] = params.items.map((item) => {
    const itemId = validateItemId(item.itemId);
    if (seenIds.has(itemId)) {
      throw new Error(`Duplicate itemId ${itemId} in backup`);
    }
    seenIds.add(itemId);
    return {
      itemId,
      revision: assertSafePositiveInt(item.revision, "revision"),
      plaintext: validateVaultRecordPlaintext(item.plaintext),
    };
  });
  const sortedIds = [...seenIds].sort();
  const itemIdsDigest = await sha256Base64Url(JSON.stringify(sortedIds));
  const manifest: BackupManifest = {
    format: "passluma-encrypted-backup",
    version: normalizedItems.some(
      (item) => recordRequiresReaderVersion(item.plaintext) === 2,
    )
      ? 2
      : 1,
    exportedAt: params.exportedAt ?? new Date().toISOString(),
    vaultId: validateVaultId(params.vaultId),
    keyVersion: assertSafePositiveInt(params.keyVersion, "keyVersion"),
    itemCount: normalizedItems.length,
    itemIdsDigest,
  };
  const kdfParams = validateKdfParams(
    params.entropy?.kdfParams ?? DEFAULT_ARGON2ID_PARAMS,
  );
  const salt = params.entropy?.salt
    ? toExactBytes(params.entropy.salt)
    : randomBytes(16);
  const nonce = params.entropy?.nonce
    ? toExactBytes(params.entropy.nonce)
    : randomBytes(12);
  if (salt.byteLength !== 16 || nonce.byteLength !== 12) {
    throw new Error("Invalid backup salt or nonce length");
  }
  const key = await deriveWrappingKey(params.backupPassword, salt, kdfParams);
  const payloadBytes = utf8Bytes(
    JSON.stringify({
      manifest,
      items: normalizedItems,
    }),
  );
  try {
    const ciphertext = new Uint8Array(
      await crypto.subtle.encrypt(
        {
          name: "AES-GCM",
          iv: nonce,
          additionalData: backupAad(params.owner, manifest),
          tagLength: 128,
        },
        key,
        payloadBytes,
      ),
    );
    const file: EncryptedBackupFile = {
      format: "passluma-encrypted-backup",
      version: manifest.version,
      ...kdfParams,
      salt: toBase64Url(salt),
      nonce: toBase64Url(nonce),
      manifest,
      ciphertext: toBase64Url(ciphertext),
    };
    const serialized = JSON.stringify(file);
    if (utf8Bytes(serialized).byteLength > MAX_BACKUP_BYTES) {
      throw new Error("Backup exceeds 10 MiB size limit");
    }
    return serialized;
  } finally {
    payloadBytes.fill(0);
  }
}

export async function importEncryptedBackup(params: {
  owner: VaultOwner;
  backupPassword: string;
  serializedBackup: string;
}): Promise<{
  manifest: BackupManifest;
  items: BackupPlaintextItem[];
}> {
  if (!validMasterPassword(params.backupPassword)) {
    throw new Error("Invalid backup password");
  }
  if (
    typeof params.serializedBackup !== "string" ||
    utf8Bytes(params.serializedBackup).byteLength > MAX_BACKUP_BYTES
  ) {
    throw new Error("Backup exceeds 10 MiB size limit");
  }
  let parsedUnknown: unknown;
  try {
    parsedUnknown = JSON.parse(params.serializedBackup);
  } catch {
    throw new Error("Invalid encrypted backup JSON");
  }
  if (
    !parsedUnknown ||
    typeof parsedUnknown !== "object" ||
    Array.isArray(parsedUnknown)
  ) {
    throw new Error("Invalid encrypted backup container");
  }
  const obj = parsedUnknown as Record<string, unknown>;
  assertExactKeys(
    obj,
    [
      "format",
      "version",
      "kdf",
      "kdfVersion",
      "m",
      "t",
      "p",
      "salt",
      "nonce",
      "manifest",
      "ciphertext",
    ],
    "backup",
  );
  if (
    obj.format !== "passluma-encrypted-backup" ||
    (obj.version !== 1 && obj.version !== 2)
  ) {
    throw new Error("Unsupported backup format");
  }
  const kdfParams = validateKdfParams(obj);
  const salt = fromBase64Url(obj.salt, 16);
  const nonce = fromBase64Url(obj.nonce, 12);
  const ciphertext = fromBase64Url(obj.ciphertext);
  if (ciphertext.byteLength < 16) {
    throw new Error("Invalid backup ciphertext");
  }
  const manifestObj = obj.manifest;
  if (
    !manifestObj ||
    typeof manifestObj !== "object" ||
    Array.isArray(manifestObj)
  ) {
    throw new Error("Invalid backup manifest");
  }
  const rawManifest = manifestObj as Record<string, unknown>;
  assertExactKeys(
    rawManifest,
    [
      "format",
      "version",
      "exportedAt",
      "vaultId",
      "keyVersion",
      "itemCount",
      "itemIdsDigest",
    ],
    "backupManifest",
  );
  if (
    rawManifest.format !== "passluma-encrypted-backup" ||
    rawManifest.version !== obj.version
  ) {
    throw new Error("Invalid backup manifest version");
  }
  const itemCount = assertSafeNonNegativeInt(
    rawManifest.itemCount,
    "itemCount",
  );
  if (itemCount > MAX_BACKUP_ITEMS) {
    throw new Error("Backup exceeds maximum item count");
  }
  const manifest: BackupManifest = {
    format: "passluma-encrypted-backup",
    version: obj.version,
    exportedAt: assertNonEmptyText(rawManifest.exportedAt, 64, "exportedAt"),
    vaultId: validateVaultId(rawManifest.vaultId),
    keyVersion: assertSafePositiveInt(rawManifest.keyVersion, "keyVersion"),
    itemCount,
    itemIdsDigest: toBase64Url(fromBase64Url(rawManifest.itemIdsDigest, 32)),
  };
  const key = await deriveWrappingKey(params.backupPassword, salt, kdfParams);
  const plaintextBuffer = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: nonce,
      additionalData: backupAad(params.owner, manifest),
      tagLength: 128,
    },
    key,
    ciphertext,
  );
  const plaintextBytes = new Uint8Array(plaintextBuffer);
  try {
    const innerUnknown = JSON.parse(utf8String(plaintextBytes)) as unknown;
    if (
      !innerUnknown ||
      typeof innerUnknown !== "object" ||
      Array.isArray(innerUnknown)
    ) {
      throw new Error("Invalid decrypted backup payload");
    }
    const inner = innerUnknown as Record<string, unknown>;
    if (
      JSON.stringify(inner.manifest) !== JSON.stringify(manifest) ||
      !Array.isArray(inner.items) ||
      inner.items.length !== manifest.itemCount
    ) {
      throw new Error("Backup manifest mismatch");
    }
    const seenIds = new Set<string>();
    const items: BackupPlaintextItem[] = inner.items.map((entry, idx) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw new Error(`Invalid backup item ${idx}`);
      }
      const item = entry as Record<string, unknown>;
      assertExactKeys(
        item,
        ["itemId", "revision", "plaintext"],
        `backupItem[${idx}]`,
      );
      const itemId = validateItemId(item.itemId);
      if (seenIds.has(itemId)) {
        throw new Error("Duplicate backup item");
      }
      seenIds.add(itemId);
      return {
        itemId,
        revision: assertSafePositiveInt(item.revision, "revision"),
        plaintext:
          manifest.version === 1
            ? validateCredentialPlaintext(item.plaintext, false)
            : validateVaultRecordPlaintext(item.plaintext),
      };
    });
    const actualDigest = await sha256Base64Url(
      JSON.stringify([...seenIds].sort()),
    );
    if (actualDigest !== manifest.itemIdsDigest) {
      throw new Error("Backup item digest mismatch");
    }
    return { manifest, items };
  } finally {
    plaintextBytes.fill(0);
  }
}

export function trustedBrowserMessage(
  clientId: string,
  subject: string,
  deviceId: string,
  nonce: string,
  stage: "trusted-device-v1" | "trusted-password-v1",
) {
  return utf8Bytes(
    JSON.stringify([
      "PassLuma trusted browser",
      stage,
      clientId,
      subject,
      deviceId,
      nonce,
    ]),
  );
}
