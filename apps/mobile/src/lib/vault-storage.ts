import {
  decryptRecord,
  encryptRecord,
  fromBase64Url,
  toBase64Url,
  utf8Bytes,
  utf8String,
  type CollectionRecordPlaintext,
  type RecordEnvelopeV1,
  type VaultItemPlaintext,
  type VaultOwner,
} from "@passluma/crypto";
import type { SyncMutation } from "@passluma/vault-core";
import type { CloudVaultMetadata } from "./api-client";
import { openVaultDb } from "./local-db";
import { decryptAllVaultEntriesNative } from "./native-autofill";
import type { MobileVaultEntry } from "./vault-helpers";
import { enqueuePendingMutation } from "./vault-snapshot";

export type MobileVaultCollection = {
  id: string;
  revision: number;
  title: string;
  description?: string;
  createdAt: number;
  updatedAt: number;
};

function ownerKey(owner: VaultOwner): string {
  return `${owner.issuer}#${owner.subject}`;
}

export async function saveVaultMetadata(
  owner: VaultOwner,
  meta: CloudVaultMetadata,
): Promise<void> {
  const db = await openVaultDb();
  await db.runAsync(
    `INSERT OR REPLACE INTO vault_meta
      (owner_key, vault_id, key_version, revision, envelope_json, updated_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [
      ownerKey(owner),
      meta.vaultId,
      meta.keyVersion,
      meta.revision,
      JSON.stringify(meta),
      Date.now(),
    ],
  );
}

export async function loadVaultMetadata(
  owner: VaultOwner,
): Promise<CloudVaultMetadata | null> {
  const db = await openVaultDb();
  const row = await db.getFirstAsync<{ envelope_json: string }>(
    `SELECT envelope_json FROM vault_meta WHERE owner_key = ?`,
    [ownerKey(owner)],
  );
  if (!row) return null;
  try {
    return JSON.parse(row.envelope_json) as CloudVaultMetadata;
  } catch {
    return null;
  }
}

export async function loadDecryptedVaultData(params: {
  vaultKey: CryptoKey;
  rawVaultKeyBase64?: string;
  owner: VaultOwner;
  vaultId: string;
}): Promise<{
  entries: MobileVaultEntry[];
  collections: MobileVaultCollection[];
}> {
  const now = Date.now();

  // Fast native hardware AES-256-GCM path on Android (~50ms for 2,600+ records)
  if (params.rawVaultKeyBase64) {
    const rawJson = await decryptAllVaultEntriesNative(
      params.rawVaultKeyBase64,
      params.owner.issuer,
      params.owner.subject,
      params.vaultId,
    );
    if (rawJson !== null) {
      try {
        const parsed = JSON.parse(rawJson) as {
          id: string;
          revision: number;
          item: VaultItemPlaintext | CollectionRecordPlaintext | { type?: string };
        }[];
        const entries: MobileVaultEntry[] = [];
        const collections: MobileVaultCollection[] = [];
        for (const row of parsed) {
          const item = row.item;
          if ("type" in item && item.type === "VAULT_SETTINGS") {
            continue;
          }
          if ("type" in item && item.type === "COLLECTION") {
            const col = item as CollectionRecordPlaintext;
            const updatedAt = Date.parse(col.updatedAt) || now;
            const createdAt = Date.parse(col.createdAt) || updatedAt;
            collections.push({
              id: row.id,
              revision: row.revision,
              title: col.title,
              description: col.description,
              createdAt,
              updatedAt,
            });
            continue;
          }
          const pt = item as VaultItemPlaintext;
          const updatedAt = Date.parse(pt.updatedAt) || now;
          const createdAt =
            ("createdAt" in pt && pt.createdAt ? Date.parse(pt.createdAt) : 0) ||
            updatedAt;
          entries.push({
            id: row.id,
            revision: row.revision,
            createdAt,
            updatedAt,
            lastUsedAt: pt.lastUsedAt
              ? Date.parse(pt.lastUsedAt) || undefined
              : undefined,
            item: pt,
          });
        }
        return {
          entries,
          collections: collections.sort((a, b) => a.title.localeCompare(b.title)),
        };
      } catch {
        // Fall through to JS WebCrypto decrypt
      }
    }
  }

  const db = await openVaultDb();
  const rows = await db.getAllAsync<{
    item_id: string;
    key_version: number;
    revision: number;
    client_revision: number;
    envelope_json: string;
    deleted_at: number | null;
    is_fence: number;
  }>(
    `SELECT item_id, key_version, revision, client_revision, envelope_json, deleted_at, is_fence
     FROM vault_items
     WHERE vault_id = ? AND is_fence = 0 AND deleted_at IS NULL`,
    [params.vaultId],
  );

  const entries: MobileVaultEntry[] = [];
  const collections: MobileVaultCollection[] = [];
  let loggedDecryptError = false;
  const BATCH_SIZE = 64;

  // Decrypt in parallel batches instead of 1-by-1 sequential awaits across the JSI bridge
  for (let i = 0; i < rows.length; i += BATCH_SIZE) {
    const batch = rows.slice(i, i + BATCH_SIZE);
    const settled = await Promise.all(
      batch.map(
        async (
          row,
        ): Promise<
          | { kind: "entry"; value: MobileVaultEntry }
          | { kind: "collection"; value: MobileVaultCollection }
          | null
        > => {
          try {
            const envelope = JSON.parse(row.envelope_json) as RecordEnvelopeV1;
            const pt = await decryptRecord({
              vaultKey: params.vaultKey,
              owner: params.owner,
              vaultId: params.vaultId,
              itemId: row.item_id,
              keyVersion: row.key_version,
              clientRevision: row.client_revision,
              envelope,
            });
            if ("type" in pt && pt.type === "VAULT_SETTINGS") {
              return null;
            }
            if ("type" in pt && pt.type === "COLLECTION") {
              const updatedAt = Date.parse(pt.updatedAt) || now;
              const createdAt = Date.parse(pt.createdAt) || updatedAt;
              return {
                kind: "collection",
                value: {
                  id: row.item_id,
                  revision: row.revision,
                  title: pt.title,
                  description: pt.description,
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
            return {
              kind: "entry",
              value: {
                id: row.item_id,
                revision: row.revision,
                createdAt,
                updatedAt,
                lastUsedAt: item.lastUsedAt
                  ? Date.parse(item.lastUsedAt) || undefined
                  : undefined,
                item,
              },
            };
          } catch (err) {
            if (!loggedDecryptError) {
              loggedDecryptError = true;
              if (typeof __DEV__ !== "undefined" && __DEV__) {
                console.warn(
                  "[PassLuma decrypt]",
                  row.item_id,
                  err instanceof Error ? err.message : String(err),
                );
              }
            }
            return null;
          }
        },
      ),
    );
    for (const item of settled) {
      if (!item) continue;
      if (item.kind === "collection") {
        collections.push(item.value);
      } else {
        entries.push(item.value);
      }
    }
  }
  collections.sort((a, b) => a.title.localeCompare(b.title));
  return { entries, collections };
}

export async function loadDecryptedVaultItemsByIds(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  itemIds: readonly string[];
}): Promise<{
  entries: MobileVaultEntry[];
  collections: MobileVaultCollection[];
}> {
  if (params.itemIds.length === 0) {
    return { entries: [], collections: [] };
  }
  const now = Date.now();
  const db = await openVaultDb();
  const placeholders = params.itemIds.map(() => "?").join(", ");
  const rows = await db.getAllAsync<{
    item_id: string;
    key_version: number;
    revision: number;
    client_revision: number;
    envelope_json: string;
  }>(
    `SELECT item_id, key_version, revision, client_revision, envelope_json
     FROM vault_items
     WHERE vault_id = ? AND is_fence = 0 AND deleted_at IS NULL AND item_id IN (${placeholders})`,
    [params.vaultId, ...params.itemIds],
  );
  const entries: MobileVaultEntry[] = [];
  const collections: MobileVaultCollection[] = [];
  const settled = await Promise.all(
    rows.map(async (row) => {
      try {
        const envelope = JSON.parse(row.envelope_json) as RecordEnvelopeV1;
        const pt = await decryptRecord({
          vaultKey: params.vaultKey,
          owner: params.owner,
          vaultId: params.vaultId,
          itemId: row.item_id,
          keyVersion: row.key_version,
          clientRevision: row.client_revision,
          envelope,
        });
        if ("type" in pt && pt.type === "VAULT_SETTINGS") return null;
        if ("type" in pt && pt.type === "COLLECTION") {
          const updatedAt = Date.parse(pt.updatedAt) || now;
          const createdAt = Date.parse(pt.createdAt) || updatedAt;
          return {
            kind: "collection" as const,
            value: {
              id: row.item_id,
              revision: row.revision,
              title: pt.title,
              description: pt.description,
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
        return {
          kind: "entry" as const,
          value: {
            id: row.item_id,
            revision: row.revision,
            createdAt,
            updatedAt,
            lastUsedAt: item.lastUsedAt
              ? Date.parse(item.lastUsedAt) || undefined
              : undefined,
            item,
          },
        };
      } catch {
        return null;
      }
    }),
  );
  for (const item of settled) {
    if (!item) continue;
    if (item.kind === "collection") collections.push(item.value);
    else entries.push(item.value);
  }
  return { entries, collections };
}

export async function loadDecryptedVaultEntries(params: {
  vaultKey: CryptoKey;
  rawVaultKeyBase64?: string;
  owner: VaultOwner;
  vaultId: string;
}): Promise<MobileVaultEntry[]> {
  const { entries } = await loadDecryptedVaultData(params);
  return entries;
}

export async function persistAndQueueCollectionUpsert(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  expectedRevision: number;
  collection: MobileVaultCollection;
}): Promise<SyncMutation> {
  const clientRevision = params.expectedRevision + 1;
  const plaintext: CollectionRecordPlaintext = {
    schema: 2,
    type: "COLLECTION",
    title: params.collection.title,
    ...(params.collection.description
      ? { description: params.collection.description }
      : {}),
    createdAt: new Date(params.collection.createdAt).toISOString(),
    updatedAt: new Date(params.collection.updatedAt).toISOString(),
  };

  const envelope = await encryptRecord({
    vaultKey: params.vaultKey,
    owner: params.owner,
    vaultId: params.vaultId,
    itemId: params.collection.id,
    keyVersion: params.keyVersion,
    clientRevision,
    plaintext,
  });

  const db = await openVaultDb();
  await db.runAsync(
    `INSERT OR REPLACE INTO vault_items
      (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
     VALUES (?, ?, ?, ?, 0, ?, ?, NULL, 0)`,
    [
      params.collection.id,
      params.vaultId,
      params.keyVersion,
      clientRevision,
      clientRevision,
      JSON.stringify(envelope),
    ],
  );

  const mutationId =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `mut_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;

  const mutation: SyncMutation = {
    kind: "upsert",
    vaultId: params.vaultId,
    keyVersion: params.keyVersion,
    itemId: params.collection.id,
    mutationId,
    expectedRevision: params.expectedRevision,
    clientRevision,
    envelope,
    requiredReaderVersion: 2,
    submittedAt: Math.floor(Date.now() / 1000),
  };
  await enqueuePendingMutation(mutation);
  return mutation;
}

/**
 * Encrypts a vault entry, persists it locally in SQLite, and durably queues the
 * `POST /sync/push` mutation (F-02, INV-06).
 */
export async function persistAndQueueUpsert(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  expectedRevision: number;
  entry: MobileVaultEntry;
  attachmentIds?: string[];
  stagedAttachmentIds?: string[];
  removedAttachmentIds?: string[];
}): Promise<SyncMutation> {
  const clientRevision = params.expectedRevision + 1;
  const envelope = await encryptRecord({
    vaultKey: params.vaultKey,
    owner: params.owner,
    vaultId: params.vaultId,
    itemId: params.entry.id,
    keyVersion: params.keyVersion,
    clientRevision,
    plaintext: params.entry.item,
  });

  const db = await openVaultDb();
  await db.runAsync(
    `INSERT OR REPLACE INTO vault_items
      (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
     VALUES (?, ?, ?, ?, 0, ?, ?, NULL, 0)`,
    [
      params.entry.id,
      params.vaultId,
      params.keyVersion,
      clientRevision,
      clientRevision,
      JSON.stringify(envelope),
    ],
  );

  const mutationId =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `mut_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;

  const mutation: SyncMutation = {
    kind: "upsert",
    vaultId: params.vaultId,
    keyVersion: params.keyVersion,
    itemId: params.entry.id,
    mutationId,
    expectedRevision: params.expectedRevision,
    clientRevision,
    envelope,
    requiredReaderVersion:
      params.entry.item.schema === 2 ||
      (params.entry.item.attachments?.length ?? 0) > 0
        ? 2
        : 1,
    ...(params.attachmentIds ? { attachmentIds: params.attachmentIds } : {}),
    ...(params.stagedAttachmentIds?.length
      ? { stagedAttachmentIds: params.stagedAttachmentIds }
      : {}),
    ...(params.removedAttachmentIds?.length
      ? { removedAttachmentIds: params.removedAttachmentIds }
      : {}),
    submittedAt: Math.floor(Date.now() / 1000),
  };
  await enqueuePendingMutation(mutation);
  return mutation;
}

/**
 * PERF-3: Encrypts and persists a batch of entries in one SQLite transaction
 * (eliminating O(N) individual SQLite commits, sync kicks, and Keychain rebuilds
 * during CSV/backup/CXF imports).
 */
export async function persistAndQueueUpsertBatch(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  items: ReadonlyArray<{
    entry: MobileVaultEntry;
    expectedRevision: number;
  }>;
}): Promise<SyncMutation[]> {
  if (params.items.length === 0) return [];
  const submittedAt = Math.floor(Date.now() / 1000);
  const createdAt = Date.now();
  const prepared: Array<{
    entry: MobileVaultEntry;
    clientRevision: number;
    envelopeJson: string;
    mutation: SyncMutation;
  }> = [];

  const BATCH_SIZE = 32;
  for (let i = 0; i < params.items.length; i += BATCH_SIZE) {
    const slice = params.items.slice(i, i + BATCH_SIZE);
    const encrypted = await Promise.all(
      slice.map(async ({ entry, expectedRevision }, idx) => {
        const clientRevision = expectedRevision + 1;
        const envelope = await encryptRecord({
          vaultKey: params.vaultKey,
          owner: params.owner,
          vaultId: params.vaultId,
          itemId: entry.id,
          keyVersion: params.keyVersion,
          clientRevision,
          plaintext: entry.item,
        });
        const mutationId =
          typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `mut_${createdAt.toString(36)}_${i + idx}_${Math.random().toString(36).slice(2, 10)}`;
        const mutation: SyncMutation = {
          kind: "upsert",
          vaultId: params.vaultId,
          keyVersion: params.keyVersion,
          itemId: entry.id,
          mutationId,
          expectedRevision,
          clientRevision,
          envelope,
          requiredReaderVersion:
            entry.item.schema === 2 || (entry.item.attachments?.length ?? 0) > 0
              ? 2
              : 1,
          submittedAt,
        };
        return {
          entry,
          clientRevision,
          envelopeJson: JSON.stringify(envelope),
          mutation,
        };
      }),
    );
    prepared.push(...encrypted);
  }

  const db = await openVaultDb();
  await db.withExclusiveTransactionAsync(async (txn) => {
    for (const row of prepared) {
      await txn.runAsync(
        `INSERT OR REPLACE INTO vault_items
          (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
         VALUES (?, ?, ?, ?, 0, ?, ?, NULL, 0)`,
        [
          row.entry.id,
          params.vaultId,
          params.keyVersion,
          row.clientRevision,
          row.clientRevision,
          row.envelopeJson,
        ],
      );
      await txn.runAsync(
        `INSERT OR REPLACE INTO pending_mutations
          (mutation_id, item_id, vault_id, key_version, kind, expected_revision, payload_json, submitted_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          row.mutation.mutationId,
          row.mutation.itemId,
          row.mutation.vaultId,
          row.mutation.keyVersion,
          row.mutation.kind,
          row.mutation.expectedRevision,
          JSON.stringify(row.mutation),
          row.mutation.submittedAt,
          createdAt,
        ],
      );
    }
  });

  return prepared.map((p) => p.mutation);
}

export async function persistAndQueueDelete(params: {
  vaultId: string;
  keyVersion: number;
  itemId: string;
  expectedRevision: number;
}): Promise<SyncMutation> {
  const db = await openVaultDb();
  const now = Math.floor(Date.now() / 1000);
  await db.runAsync(
    `UPDATE vault_items SET deleted_at = ? WHERE item_id = ? AND vault_id = ?`,
    [now, params.itemId, params.vaultId],
  );

  const mutationId =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : `mut_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 10)}`;

  const mutation: SyncMutation = {
    kind: "delete",
    vaultId: params.vaultId,
    keyVersion: params.keyVersion,
    itemId: params.itemId,
    mutationId,
    expectedRevision: params.expectedRevision,
    submittedAt: now,
  };
  await enqueuePendingMutation(mutation);
  return mutation;
}

function sharesCacheAad(owner: VaultOwner, vaultId: string): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify(["passluma-shares-cache-v1", owner.issuer, owner.subject, vaultId]),
  );
}

/**
 * Encrypts the decrypted incoming/outgoing shares snapshot with the user's
 * AES-256-GCM `vaultKey` and stores it in local SQLite so accepted shared
 * logins appear instantaneously (0ms delay) on app reopen/unlock.
 */
export async function saveEncryptedSharesCache<TIncoming, TOutgoing>(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  incoming: readonly TIncoming[];
  outgoing: readonly TOutgoing[];
}): Promise<void> {
  const plaintext = utf8Bytes(
    JSON.stringify({
      v: 1,
      incoming: params.incoming,
      outgoing: params.outgoing,
    }),
  );
  const nonce = new Uint8Array(12);
  crypto.getRandomValues(nonce);
  const aad = sharesCacheAad(params.owner, params.vaultId);
  const encrypted = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
    params.vaultKey,
    plaintext,
  );
  const db = await openVaultDb();
  await db.runAsync(
    `INSERT OR REPLACE INTO shares_cache (owner_key, nonce, ciphertext, updated_at)
     VALUES (?, ?, ?, ?)`,
    [
      ownerKey(params.owner),
      toBase64Url(nonce),
      toBase64Url(new Uint8Array(encrypted)),
      Date.now(),
    ],
  );
}

export async function loadEncryptedSharesCache<TIncoming, TOutgoing>(params: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
}): Promise<{ incoming: TIncoming[]; outgoing: TOutgoing[] } | null> {
  try {
    const db = await openVaultDb();
    const row = await db.getFirstAsync<{ nonce: string; ciphertext: string }>(
      `SELECT nonce, ciphertext FROM shares_cache WHERE owner_key = ?`,
      [ownerKey(params.owner)],
    );
    if (!row) return null;
    const nonce = fromBase64Url(row.nonce, 12);
    const ciphertext = fromBase64Url(row.ciphertext);
    const aad = sharesCacheAad(params.owner, params.vaultId);
    const plainBuf = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      params.vaultKey,
      ciphertext,
    );
    const parsed = JSON.parse(utf8String(new Uint8Array(plainBuf))) as {
      v?: unknown;
      incoming?: unknown;
      outgoing?: unknown;
    };
    if (
      parsed.v !== 1 ||
      !Array.isArray(parsed.incoming) ||
      !Array.isArray(parsed.outgoing)
    ) {
      return null;
    }
    return {
      incoming: parsed.incoming as TIncoming[],
      outgoing: parsed.outgoing as TOutgoing[],
    };
  } catch {
    return null;
  }
}
