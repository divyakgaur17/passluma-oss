import {
  decryptRecord,
  encryptRecord,
  initializeCloudVaultKeyMaterial,
  recordRequiresReaderVersion,
  unlockCloudVaultWithPassword,
  validateKeyEnvelopeV1,
  type SessionKeySealer,
  type VaultOwner,
} from "@passluma/crypto";
import type { CloudVaultMetadata } from "./vault-api";
import type { StoredEncryptedRecord } from "./vault-store";

export type CloudMigration = {
  owner: VaultOwner;
  cloud: CloudVaultMetadata;
};

export async function createCloudMigration(
  owner: VaultOwner,
  password: string,
) {
  const material = await initializeCloudVaultKeyMaterial({
    owner,
    password,
    requireNewPasswordRules: false,
  });
  const cloud: CloudVaultMetadata = {
    vaultId: material.vaultId,
    revision: 1,
    keyVersion: material.keyVersion,
    keyEnvelope: validateKeyEnvelopeV1(material.keyEnvelope),
  };
  return { owner, cloud } satisfies CloudMigration;
}

export async function prepareMigrationRecords(
  migration: CloudMigration,
  password: string,
  localKey: CryptoKey,
  localVaultId: string,
  source: readonly StoredEncryptedRecord[],
  isActive: () => boolean,
  rememberSessionKey?: SessionKeySealer,
) {
  const { owner, cloud } = migration;
  const key = await unlockCloudVaultWithPassword({
    owner,
    vaultId: cloud.vaultId,
    keyVersion: cloud.keyVersion,
    keyEnvelope: cloud.keyEnvelope,
    password,
    ...(rememberSessionKey ? { rememberSessionKey } : {}),
  });
  const records: StoredEncryptedRecord[] = [];
  for (const record of source) {
    if (!isActive())
      throw new Error(
        "The vault locked during migration. Unlock it to continue.",
      );
    const plaintext = await decryptRecord({
      vaultKey: localKey,
      owner,
      vaultId: localVaultId,
      itemId: record.itemId,
      keyVersion: record.keyVersion,
      clientRevision: record.revision,
      envelope: record.envelope,
    });
    const envelope = await encryptRecord({
      vaultKey: key,
      owner,
      vaultId: cloud.vaultId,
      itemId: record.itemId,
      keyVersion: cloud.keyVersion,
      clientRevision: record.revision,
      plaintext,
      encryptionCount: records.length + 1,
    });
    const reqVer = recordRequiresReaderVersion(plaintext);
    records.push({
      ...record,
      keyVersion: cloud.keyVersion,
      envelope,
      ciphertextBytes: envelope.ciphertext.length,
      ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
    });
  }
  return { key, records };
}
