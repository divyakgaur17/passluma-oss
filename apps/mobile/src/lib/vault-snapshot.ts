import type { SyncAck, SyncMutation, SyncPage } from "@passluma/vault-core";
import { openVaultDb } from "./local-db";
import type { SyncEngineStorage } from "./sync-engine";

const INSERT_CHUNK_SIZE = 400;

/**
 * Applies validated encrypted `SyncPage` pages into the local SQLite database
 * inside a single transaction, enforcing monotonic sequence ordering and
 * preserving unsent `pending_mutations` (INV-05, F-10, F-18).
 */
export async function applySyncPagesToLocalDb(
  pages: readonly SyncPage[],
  finalCursor: string,
  head: number,
): Promise<void> {
  if (pages.length === 0) return;
  const db = await openVaultDb();
  const vaultId = pages[0].vaultId;
  const keyVersion = pages[0].keyVersion ?? 1;
  const isSnapshot = pages[0].mode === "snapshot";
  const now = Date.now();
  const snapshotIds = isSnapshot ? new Set<string>() : null;

  await db.withTransactionAsync(async () => {
    for (const page of pages) {
      for (const change of page.changes) {
        snapshotIds?.add(change.itemId);
        if (change.kind === "upsert") {
          await db.runAsync(
            `INSERT INTO vault_items
              (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL, 0)
             ON CONFLICT(item_id) DO UPDATE SET
               vault_id = excluded.vault_id,
               key_version = excluded.key_version,
               revision = excluded.revision,
               sequence = excluded.sequence,
               client_revision = excluded.client_revision,
               envelope_json = excluded.envelope_json,
               deleted_at = NULL,
               is_fence = 0
             WHERE (excluded.sequence >= vault_items.sequence OR vault_items.sequence = 0)
               AND NOT EXISTS (
                 SELECT 1 FROM pending_mutations pm WHERE pm.item_id = vault_items.item_id
               )`,
            [
              change.itemId,
              page.vaultId,
              change.keyVersion,
              change.revision,
              change.sequence,
              change.clientRevision,
              JSON.stringify(change.envelope),
            ],
          );
        } else if (change.kind === "delete") {
          await db.runAsync(
            `INSERT INTO vault_items
              (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
             VALUES (?, ?, ?, ?, ?, 0, '{}', ?, 0)
             ON CONFLICT(item_id) DO UPDATE SET
               vault_id = excluded.vault_id,
               key_version = excluded.key_version,
               revision = excluded.revision,
               sequence = excluded.sequence,
               client_revision = 0,
               envelope_json = '{}',
               deleted_at = excluded.deleted_at,
               is_fence = 0
             WHERE (excluded.sequence >= vault_items.sequence OR vault_items.sequence = 0)
               AND NOT EXISTS (
                 SELECT 1 FROM pending_mutations pm WHERE pm.item_id = vault_items.item_id
               )`,
            [
              change.itemId,
              page.vaultId,
              keyVersion,
              change.revision,
              change.sequence,
              change.deletedAt,
            ],
          );
        } else {
          // Expired tombstone fence: prevents restoring deleted item without leaking plaintext
          await db.runAsync(
            `INSERT INTO vault_items
              (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
             VALUES (?, ?, ?, ?, ?, 0, '{}', ?, 1)
             ON CONFLICT(item_id) DO UPDATE SET
               vault_id = excluded.vault_id,
               key_version = excluded.key_version,
               revision = excluded.revision,
               sequence = excluded.sequence,
               client_revision = 0,
               envelope_json = '{}',
               deleted_at = excluded.deleted_at,
               is_fence = 1
             WHERE (excluded.sequence >= vault_items.sequence OR vault_items.sequence = 0)
               AND NOT EXISTS (
                 SELECT 1 FROM pending_mutations pm WHERE pm.item_id = vault_items.item_id
               )`,
            [
              change.itemId,
              page.vaultId,
              keyVersion,
              change.revision,
              change.sequence,
              now,
            ],
          );
        }
      }
    }

    if (snapshotIds) {
      await db.execAsync(
        `CREATE TEMP TABLE IF NOT EXISTS _snapshot_ids (item_id TEXT PRIMARY KEY);
         DELETE FROM _snapshot_ids;`,
      );
      const ids = [...snapshotIds];
      for (let i = 0; i < ids.length; i += INSERT_CHUNK_SIZE) {
        const chunk = ids.slice(i, i + INSERT_CHUNK_SIZE);
        const placeholders = chunk.map(() => "(?)").join(",");
        await db.runAsync(
          `INSERT OR IGNORE INTO _snapshot_ids (item_id) VALUES ${placeholders}`,
          chunk,
        );
      }
      await db.runAsync(
        `DELETE FROM vault_items
         WHERE vault_id = ?
           AND item_id NOT IN (SELECT item_id FROM _snapshot_ids)
           AND item_id NOT IN (SELECT item_id FROM pending_mutations)`,
        [vaultId],
      );
      await db.execAsync(`DROP TABLE IF EXISTS _snapshot_ids;`);
    }

    await db.runAsync(
      `INSERT OR REPLACE INTO sync_state (vault_id, key_version, cursor, head, updated_at)
       VALUES (?, ?, ?, ?, ?)`,
      [vaultId, keyVersion, finalCursor, head, now],
    );
  });
}

/**
 * Enqueues an encrypted mutation durably in SQLite before any network attempt (INV-06).
 */
export async function enqueuePendingMutation(
  mutation: SyncMutation,
): Promise<void> {
  const db = await openVaultDb();
  await db.runAsync(
    `INSERT OR REPLACE INTO pending_mutations
      (mutation_id, item_id, vault_id, key_version, kind, expected_revision, payload_json, submitted_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      mutation.mutationId,
      mutation.itemId,
      mutation.vaultId,
      mutation.keyVersion,
      mutation.kind,
      mutation.expectedRevision,
      JSON.stringify(mutation),
      mutation.submittedAt,
      Date.now(),
    ],
  );
}

export function createSqliteSyncStorage(
  onConflictCopy: (mutation: SyncMutation) => Promise<void>,
): SyncEngineStorage {
  return {
    async listPendingMutations() {
      const db = await openVaultDb();
      const rows = await db.getAllAsync<{ payload_json: string }>(
        `SELECT payload_json FROM pending_mutations ORDER BY rowid ASC`,
      );
      return rows.map((r) => JSON.parse(r.payload_json) as SyncMutation);
    },
    async ackPendingMutation(mutationId: string, ack: SyncAck) {
      const db = await openVaultDb();
      await db.withTransactionAsync(async () => {
        await db.runAsync(
          `UPDATE vault_items
           SET revision = ?, sequence = ?
           WHERE item_id = ? AND (? >= sequence OR sequence = 0)`,
          [ack.revision, ack.sequence, ack.itemId, ack.sequence],
        );
        await db.runAsync(
          `DELETE FROM pending_mutations WHERE mutation_id = ?`,
          [mutationId],
        );
      });
    },
    async removePendingMutation(mutationId) {
      const db = await openVaultDb();
      await db.runAsync(`DELETE FROM pending_mutations WHERE mutation_id = ?`, [
        mutationId,
      ]);
    },
    async getCursor(vaultId) {
      const db = await openVaultDb();
      const row = await db.getFirstAsync<{ cursor: string | null }>(
        `SELECT cursor FROM sync_state WHERE vault_id = ?`,
        [vaultId],
      );
      return row?.cursor ?? undefined;
    },
    async clearCursor(vaultId) {
      const db = await openVaultDb();
      await db.runAsync(
        `UPDATE sync_state SET cursor = NULL WHERE vault_id = ?`,
        [vaultId],
      );
    },
    applyPulledPages: applySyncPagesToLocalDb,
    recordConflictCopy: onConflictCopy,
  };
}
