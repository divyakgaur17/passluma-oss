import {
  exportEncryptedBackup,
  importEncryptedBackup,
  type BackupPlaintextItem,
  type VaultItemPlaintext,
  type VaultOwner,
} from "@passluma/crypto";
import { validateMasterPasswordStrength } from "@passluma/vault-core";
import type { MobileVaultEntry } from "./vault-helpers";

/**
 * Exports all non-trashed mobile vault entries using `@passluma/crypto`'s
 * versioned AES-256-GCM + Argon2id encrypted backup format.
 * Requires minimum strength score 3/4 matching `docs/cryptography.md`.
 */
export async function createMobileEncryptedBackup(params: {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  backupPassword: string;
  entries: readonly MobileVaultEntry[];
}): Promise<string> {
  const check = validateMasterPasswordStrength(params.backupPassword);
  if (!check.ok) {
    throw new Error(check.message);
  }

  const items: BackupPlaintextItem[] = params.entries
    .filter((e) => !e.item.trashedAt)
    .map((e) => ({
      itemId: e.id,
      revision: e.revision,
      plaintext: e.item,
    }));

  return exportEncryptedBackup({
    owner: params.owner,
    vaultId: params.vaultId,
    keyVersion: params.keyVersion,
    backupPassword: params.backupPassword,
    items,
  });
}

/**
 * Imports and verifies an encrypted backup JSON string into `MobileVaultEntry[]`.
 * Skips non-item metadata records (`COLLECTION`, `VAULT_SETTINGS`).
 */
export async function restoreMobileEncryptedBackup(params: {
  owner: VaultOwner;
  backupPassword: string;
  serializedBackup: string;
}): Promise<{ entries: MobileVaultEntry[]; itemCount: number }> {
  const { items } = await importEncryptedBackup(params);
  const now = Date.now();
  const entries: MobileVaultEntry[] = [];

  for (const record of items) {
    const pt = record.plaintext;
    if (
      "type" in pt &&
      (pt.type === "COLLECTION" || pt.type === "VAULT_SETTINGS")
    ) {
      continue;
    }
    const item = pt as VaultItemPlaintext;
    const updatedAt = Date.parse(item.updatedAt) || now;
    const createdAt =
      ("createdAt" in item && item.createdAt ? Date.parse(item.createdAt) : 0) ||
      updatedAt;
    entries.push({
      id: record.itemId,
      revision: record.revision,
      createdAt,
      updatedAt,
      lastUsedAt: item.lastUsedAt ? Date.parse(item.lastUsedAt) || undefined : undefined,
      item,
    });
  }

  return { entries, itemCount: entries.length };
}
