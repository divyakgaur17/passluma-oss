import { utf8Bytes } from "@passluma/crypto";
import type { AutoLockMinutes } from "@passluma/vault-core";
import type { CloudVaultMetadata } from "../vault-api";
import type {
  LocalSyncedVaultEnvelopeV2,
  SessionKeySealer,
  VaultOwner,
} from "../vault-crypto";

export const DEFAULT_LOCK_MINUTES: AutoLockMinutes = 0;
export const RESTART_ONLY_EXPIRY_MS = 365 * 24 * 60 * 60 * 1000;
export const REMEMBERED_UNLOCK_MS = 14 * 24 * 60 * 60 * 1000;
export const REMEMBERED_UNLOCK_ALARM = "remembered-vault-expiry";
export const AUTO_LOCK_ALARM = "vault-auto-lock";
export const BREACH_CHECK_ALARM = "passluma-breach-check";
export const BREACH_CHECK_INTERVAL_MS = 60 * 60 * 1000;
export const SESSION_UNLOCK_KEY = "passluma.sessionUnlock.v1";
export const LOCAL_V1_VAULT_ID = "local_v1_vault";
export const pendingKeyRotationMessage =
  "Your vault encryption key changed while this browser had unsynced changes. Keep this cache. Unlock offline with your previous vault password and export an encrypted backup before switching to the new key.";

export type PendingSessionSeal = {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  sealingKey: CryptoKey;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
};

export type SealedSessionUnlock = {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  revision: number;
  vaultMode: "local" | "cloud";
  recordEncryptionCount: number;
  hasRecoveryKey: boolean;
  remembered: boolean;
  autoLockMinutes: AutoLockMinutes;
  expiresAt: number;
  email?: string;
  iv: string;
  ciphertext: string;
};

export function sessionUnlockAad(
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify([
      "passluma-session-unlock",
      1,
      owner.issuer,
      owner.subject,
      vaultId,
      keyVersion,
    ]),
  );
}

export function createSessionSealer(
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
): {
  sealer: SessionKeySealer;
  read: () => PendingSessionSeal | undefined;
} {
  let pending: PendingSessionSeal | undefined;
  return {
    sealer: async (seal) => {
      const sealingKey = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
      const { iv, ciphertext } = await seal(
        sealingKey,
        sessionUnlockAad(owner, vaultId, keyVersion),
      );
      pending = { owner, vaultId, keyVersion, sealingKey, iv, ciphertext };
    },
    read: () => pending,
  };
}

export function cloudMetadataFromLocal(
  existing: LocalSyncedVaultEnvelopeV2,
): CloudVaultMetadata {
  if (
    Boolean(existing.recoveryEnvelope) !== Boolean(existing.recoveryPublicKey)
  ) {
    throw new Error("Incomplete local synced vault metadata");
  }
  return {
    vaultId: existing.vaultId,
    revision: existing.revision,
    keyVersion: existing.keyVersion,
    keyEnvelope: existing.keyEnvelope,
    ...(existing.recoveryEnvelope && existing.recoveryPublicKey
      ? {
          recoveryEnvelope: existing.recoveryEnvelope,
          recoveryPublicKey: existing.recoveryPublicKey,
        }
      : {}),
  };
}
