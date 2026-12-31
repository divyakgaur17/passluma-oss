import {
  decryptRecord,
  encryptRecord,
  fromBase64Url,
  importAesGcmKey,
  toBase64Url,
  unwrapRawVaultKeyWithPassword,
  wrapRawVaultKeyWithPassword,
  type CollectionRecordPlaintext,
  type RecordEnvelopeV1,
  type VaultItemPlaintext,
  type VaultOwner,
} from "@passluma/crypto";
import {
  parseUrlInfo,
  validateMasterPasswordStrength,
  type SyncAck,
  type SyncMutation,
  type SyncPage,
} from "@passluma/vault-core";
import type { CloudVaultMetadata } from "./api-client";
import type { DesktopNativeAdapter, SyncPageInput } from "./native-bridge";
import type { DesktopSyncStorage } from "./sync-engine";

export type DesktopVaultEntry = {
  id: string;
  revision: number;
  clientRevision: number;
  createdAt: number;
  updatedAt: number;
  lastUsedAt?: number;
  item: VaultItemPlaintext;
};

export type DesktopVaultCollection = {
  id: string;
  revision: number;
  title: string;
  description?: string;
  createdAt: number;
  updatedAt: number;
};

export type UnlockedDesktopVault = {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  revision: number;
  vaultKey: CryptoKey;
  rawKeyBase64Url: string;
  mode: "local" | "cloud";
};

export function ownerStorageKey(owner: VaultOwner): string {
  return `${owner.issuer}#${owner.subject}`;
}

export async function createLocalEncryptedVault(params: {
  native: DesktopNativeAdapter;
  owner: VaultOwner;
  masterPassword: string;
}): Promise<UnlockedDesktopVault> {
  const strength = validateMasterPasswordStrength(params.masterPassword);
  if (!strength.ok) {
    throw new Error(strength.message);
  }
  const vaultId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  try {
    const keyEnvelope = await wrapRawVaultKeyWithPassword(
      rawKey,
      params.owner,
      vaultId,
      1,
      params.masterPassword,
      true,
    );
    const meta: CloudVaultMetadata = {
      vaultId,
      revision: 1,
      keyVersion: 1,
      keyEnvelope,
    };
    await params.native.dbSaveVaultMeta({
      ownerKey: ownerStorageKey(params.owner),
      vaultId,
      keyVersion: 1,
      revision: 1,
      envelopeJson: JSON.stringify(meta),
    });
    const vaultKey = await importAesGcmKey(rawKey);
    const rawKeyBase64Url = toBase64Url(rawKey);
    return {
      owner: params.owner,
      vaultId,
      keyVersion: 1,
      revision: 1,
      vaultKey,
      rawKeyBase64Url,
      mode: "local",
    };
  } finally {
    rawKey.fill(0);
  }
}

export async function saveCloudVaultMetadata(
  native: DesktopNativeAdapter,
  owner: VaultOwner,
  meta: CloudVaultMetadata,
): Promise<void> {
  await native.dbSaveVaultMeta({
    ownerKey: ownerStorageKey(owner),
    vaultId: meta.vaultId,
    keyVersion: meta.keyVersion,
    revision: meta.revision,
    envelopeJson: JSON.stringify(meta),
  });
}

export async function loadStoredVaultMetadata(
  native: DesktopNativeAdapter,
  owner: VaultOwner,
): Promise<CloudVaultMetadata | null> {
  const raw = await native.dbLoadVaultMeta(ownerStorageKey(owner));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as CloudVaultMetadata;
  } catch {
    return null;
  }
}

export async function unlockVaultWithMasterPassword(params: {
  native: DesktopNativeAdapter;
  owner: VaultOwner;
  masterPassword: string;
  mode: "local" | "cloud";
  metaOverride?: CloudVaultMetadata;
}): Promise<UnlockedDesktopVault> {
  const meta =
    params.metaOverride ??
    (await loadStoredVaultMetadata(params.native, params.owner));
  if (!meta) {
    throw new Error("No local vault found. Create a vault or sign in first.");
  }
  const rawKey = await unwrapRawVaultKeyWithPassword(
    meta.keyEnvelope,
    params.owner,
    meta.vaultId,
    meta.keyVersion,
    params.masterPassword,
  );
  try {
    const vaultKey = await importAesGcmKey(rawKey);
    const rawKeyBase64Url = toBase64Url(rawKey);
    return {
      owner: params.owner,
      vaultId: meta.vaultId,
      keyVersion: meta.keyVersion,
      revision: meta.revision,
      vaultKey,
      rawKeyBase64Url,
      mode: params.mode,
    };
  } finally {
    rawKey.fill(0);
  }
}

export async function unlockVaultWithBiometrics(params: {
  native: DesktopNativeAdapter;
  owner: VaultOwner;
  mode: "local" | "cloud";
  reason?: string;
  loadKey?: (metadata: CloudVaultMetadata) => Promise<string | null>;
}): Promise<UnlockedDesktopVault | null> {
  const meta = await loadStoredVaultMetadata(params.native, params.owner);
  if (!meta) return null;
  const storedRawKey = params.loadKey
    ? await params.loadKey(meta)
    : await params.native.biometricsLoadVaultKey(
        ownerStorageKey(params.owner),
        params.reason ?? "Unlock your PassLuma vault",
      );
  if (!storedRawKey) return null;
  const rawKey = fromBase64Url(storedRawKey);
  try {
    if (rawKey.byteLength !== 32) return null;
    const vaultKey = await importAesGcmKey(rawKey);
    return {
      owner: params.owner,
      vaultId: meta.vaultId,
      keyVersion: meta.keyVersion,
      revision: meta.revision,
      vaultKey,
      rawKeyBase64Url: storedRawKey,
      mode: params.mode,
    };
  } finally {
    rawKey.fill(0);
  }
}

export async function loadDecryptedVaultData(
  native: DesktopNativeAdapter,
  vault: UnlockedDesktopVault,
): Promise<{
  entries: DesktopVaultEntry[];
  collections: DesktopVaultCollection[];
}> {
  const rows = await native.dbListVaultItems(vault.vaultId);
  const now = Date.now();
  const entries: DesktopVaultEntry[] = [];
  const collections: DesktopVaultCollection[] = [];

  const settled = await Promise.all(
    rows.map(async (row) => {
      try {
        const envelope = JSON.parse(row.envelopeJson) as RecordEnvelopeV1;
        const pt = await decryptRecord({
          vaultKey: vault.vaultKey,
          owner: vault.owner,
          vaultId: vault.vaultId,
          itemId: row.itemId,
          keyVersion: row.keyVersion,
          clientRevision: row.clientRevision,
          envelope,
        });
        if ("type" in pt && pt.type === "VAULT_SETTINGS") return null;
        if ("type" in pt && pt.type === "COLLECTION") {
          const col = pt as CollectionRecordPlaintext;
          const updatedAt = Date.parse(col.updatedAt) || now;
          const createdAt = Date.parse(col.createdAt) || updatedAt;
          return {
            kind: "collection" as const,
            value: {
              id: row.itemId,
              revision: row.revision,
              title: col.title,
              ...(col.description ? { description: col.description } : {}),
              createdAt,
              updatedAt,
            },
          };
        }
        const item = pt as VaultItemPlaintext;
        const updatedAt = Date.parse(item.updatedAt) || now;
        const createdAt =
          ("createdAt" in item && item.createdAt
            ? Date.parse(item.createdAt)
            : 0) || updatedAt;
        const lastUsedAt = item.lastUsedAt
          ? Date.parse(item.lastUsedAt) || undefined
          : undefined;
        return {
          kind: "entry" as const,
          value: {
            id: row.itemId,
            revision: row.revision,
            clientRevision: row.clientRevision,
            createdAt,
            updatedAt,
            ...(lastUsedAt !== undefined ? { lastUsedAt } : {}),
            item,
          },
        };
      } catch {
        return null;
      }
    }),
  );

  for (const res of settled) {
    if (!res) continue;
    if (res.kind === "collection") {
      collections.push(res.value);
    } else {
      entries.push(res.value);
    }
  }
  collections.sort((a, b) => a.title.localeCompare(b.title));
  entries.sort((a, b) => b.updatedAt - a.updatedAt);
  return { entries, collections };
}

export async function saveEncryptedVaultItem(params: {
  native: DesktopNativeAdapter;
  vault: UnlockedDesktopVault;
  itemId?: string;
  previousRevision?: number;
  plaintext: VaultItemPlaintext | CollectionRecordPlaintext;
  queueCloudMutation: boolean;
  attachmentIds?: string[];
  stagedAttachmentIds?: string[];
  removedAttachmentIds?: string[];
}): Promise<{ itemId: string; revision: number; clientRevision: number }> {
  const itemId =
    params.itemId ??
    `item_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
  const expectedRevision = params.previousRevision ?? 0;
  const nextRevision = expectedRevision + 1;

  const envelope = await encryptRecord({
    vaultKey: params.vault.vaultKey,
    owner: params.vault.owner,
    vaultId: params.vault.vaultId,
    itemId,
    keyVersion: params.vault.keyVersion,
    clientRevision: nextRevision,
    plaintext: params.plaintext,
  });
  const envelopeJson = JSON.stringify(envelope);

  await params.native.dbUpsertVaultItem({
    itemId,
    vaultId: params.vault.vaultId,
    keyVersion: params.vault.keyVersion,
    revision: nextRevision,
    clientRevision: nextRevision,
    envelopeJson,
  });

  if (params.queueCloudMutation) {
    const nowMs = Date.now();
    const submittedAtSeconds = Math.floor(nowMs / 1000);
    const mutationId = `mut_${crypto.randomUUID().replace(/-/g, "")}`;
    const hasAttachments =
      "attachments" in params.plaintext &&
      (params.plaintext.attachments?.length ?? 0) > 0;
    const mutationPayload: SyncMutation = {
      mutationId,
      vaultId: params.vault.vaultId,
      itemId,
      kind: "upsert",
      expectedRevision,
      keyVersion: params.vault.keyVersion,
      clientRevision: nextRevision,
      envelope,
      requiredReaderVersion:
        params.plaintext.schema === 2 || hasAttachments ? 2 : 1,
      ...(params.attachmentIds ? { attachmentIds: params.attachmentIds } : {}),
      ...(params.stagedAttachmentIds?.length
        ? { stagedAttachmentIds: params.stagedAttachmentIds }
        : {}),
      ...(params.removedAttachmentIds?.length
        ? { removedAttachmentIds: params.removedAttachmentIds }
        : {}),
      submittedAt: submittedAtSeconds,
    };
    await params.native.dbEnqueueMutation({
      mutationId,
      itemId,
      vaultId: params.vault.vaultId,
      keyVersion: params.vault.keyVersion,
      kind: "upsert",
      expectedRevision,
      payloadJson: JSON.stringify(mutationPayload),
      submittedAt: submittedAtSeconds,
      createdAt: nowMs,
    });
  }

  return { itemId, revision: nextRevision, clientRevision: nextRevision };
}

export async function deleteEncryptedVaultItem(params: {
  native: DesktopNativeAdapter;
  vault: UnlockedDesktopVault;
  itemId: string;
  expectedRevision: number;
  queueCloudMutation: boolean;
}): Promise<void> {
  const nowMs = Date.now();
  await params.native.dbMarkItemDeleted(params.itemId, nowMs);

  if (params.queueCloudMutation && params.expectedRevision > 0) {
    const submittedAtSeconds = Math.floor(nowMs / 1000);
    const mutationId = `mut_${crypto.randomUUID().replace(/-/g, "")}`;
    const mutationPayload: SyncMutation = {
      mutationId,
      vaultId: params.vault.vaultId,
      itemId: params.itemId,
      kind: "delete",
      expectedRevision: params.expectedRevision,
      keyVersion: params.vault.keyVersion,
      submittedAt: submittedAtSeconds,
    };
    await params.native.dbEnqueueMutation({
      mutationId,
      itemId: params.itemId,
      vaultId: params.vault.vaultId,
      keyVersion: params.vault.keyVersion,
      kind: "delete",
      expectedRevision: params.expectedRevision,
      payloadJson: JSON.stringify(mutationPayload),
      submittedAt: submittedAtSeconds,
      createdAt: nowMs,
    });
  }
}

/**
 * Serializes active login & passkey items into the exact JSON schema expected by
 * `apps/desktop/apple-extensions/PassLumaMacAutofill/MacCredentialProviderViewController.swift`
 * and `PassLumaMacSecurity.swift` (`ASCredentialIdentityStore` registration).
 */
export function buildDesktopAutofillCatalogJson(
  entries: readonly DesktopVaultEntry[],
): string {
  const logins: Array<{
    itemId: string;
    title: string;
    username: string;
    email?: string;
    password: string;
    totp?: string;
    domains: string[];
  }> = [];
  const passkeys: Array<{
    itemId: string;
    title: string;
    rpId: string;
    rpName?: string;
    userName: string;
    userDisplayName?: string;
    userHandle: string;
    credentialId: string;
    privateKeyPkcs8: string;
    signCount: number;
  }> = [];

  for (const entry of entries) {
    const item = entry.item;
    if (item.trashedAt) continue;
    if (item.schema === 1) {
      const domainSet = new Set<string>();
      for (const rawUrl of [item.url, ...(item.additionalUrls ?? [])]) {
        if (!rawUrl?.trim()) continue;
        const parsed = parseUrlInfo(rawUrl);
        if (parsed.hostname) {
          domainSet.add(parsed.hostname.toLowerCase());
        }
      }
      logins.push({
        itemId: entry.id,
        title: item.title,
        username: item.username,
        ...(item.email ? { email: item.email } : {}),
        password: item.password,
        ...(item.totp?.trim() ? { totp: item.totp.trim() } : {}),
        domains: [...domainSet],
      });
    } else if (item.type === "PASSKEY") {
      passkeys.push({
        itemId: entry.id,
        title: item.title,
        rpId: item.rpId,
        ...(item.rpName ? { rpName: item.rpName } : {}),
        userName: item.userName,
        ...(item.userDisplayName
          ? { userDisplayName: item.userDisplayName }
          : {}),
        userHandle: item.userHandle,
        credentialId: item.credentialId,
        privateKeyPkcs8: item.privateKeyPkcs8,
        signCount: item.signCount,
      });
    }
  }

  return JSON.stringify({ logins, passkeys });
}

export function createDesktopSyncStorage(
  native: DesktopNativeAdapter,
  vaultId: string,
): DesktopSyncStorage {
  return {
    async listPendingMutations() {
      const rows = await native.dbListPendingMutations(vaultId);
      const out: SyncMutation[] = [];
      const nowSeconds = Math.floor(Date.now() / 1000);
      for (const row of rows) {
        try {
          const parsed = JSON.parse(row.payloadJson) as SyncMutation;
          if (parsed.kind === "delete" && parsed.expectedRevision === 0) {
            await native.dbRemoveMutation(row.mutationId).catch(() => {});
            continue;
          }
          // Self-heal legacy desktop mutations that stored `submittedAt` in ms
          // instead of Unix seconds (which caused 400 invalid_request on push).
          if (
            typeof parsed.submittedAt === "number" &&
            parsed.submittedAt > 1e11
          ) {
            parsed.submittedAt = Math.min(
              Math.floor(parsed.submittedAt / 1000),
              nowSeconds,
            );
          }
          out.push(parsed);
        } catch {
          await native.dbRemoveMutation(row.mutationId).catch(() => {});
        }
      }
      return out;
    },
    async ackPendingMutation(mutationId: string, ack: SyncAck) {
      await native.dbAckMutation({
        mutationId,
        itemId: ack.itemId,
        revision: ack.revision,
        sequence: ack.sequence,
      });
    },
    async removePendingMutation(mutationId: string) {
      await native.dbRemoveMutation(mutationId);
    },
    async getCursor(id: string) {
      return (await native.dbGetSyncCursor(id)) ?? undefined;
    },
    async clearCursor(id: string) {
      await native.dbClearSyncCursor(id);
    },
    async applyPulledPages(
      pages: readonly SyncPage[],
      finalCursor: string,
      head: number,
    ) {
      const converted: SyncPageInput[] = pages.map((page) => ({
        vaultId: page.vaultId,
        keyVersion: page.keyVersion ?? 1,
        mode: page.mode,
        changes: page.changes.map((change) => {
          if (change.kind === "upsert") {
            return {
              kind: "upsert",
              itemId: change.itemId,
              keyVersion: change.keyVersion,
              revision: change.revision,
              sequence: change.sequence,
              clientRevision: change.clientRevision,
              envelopeJson: JSON.stringify(change.envelope),
            };
          }
          if (change.kind === "delete") {
            return {
              kind: "delete",
              itemId: change.itemId,
              revision: change.revision,
              sequence: change.sequence,
              deletedAt: change.deletedAt,
            };
          }
          return {
            kind: "fence",
            itemId: change.itemId,
            revision: change.revision,
            sequence: change.sequence,
          };
        }),
      }));
      await native.dbApplySyncPages({
        pages: converted,
        finalCursor,
        head,
      });
    },
  };
}
