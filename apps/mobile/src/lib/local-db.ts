import * as SQLite from "expo-sqlite";

const DB_NAME = "passluma-vault.db";

let dbPromise: Promise<SQLite.SQLiteDatabase> | null = null;

export async function openVaultDb(): Promise<SQLite.SQLiteDatabase> {
  if (!dbPromise) {
    dbPromise = (async () => {
      const db = await SQLite.openDatabaseAsync(DB_NAME);
      await db.execAsync(`
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS vault_meta (
          owner_key TEXT PRIMARY KEY NOT NULL,
          vault_id TEXT NOT NULL,
          key_version INTEGER NOT NULL,
          revision INTEGER NOT NULL,
          envelope_json TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS vault_items (
          item_id TEXT PRIMARY KEY NOT NULL,
          vault_id TEXT NOT NULL,
          key_version INTEGER NOT NULL,
          revision INTEGER NOT NULL,
          sequence INTEGER NOT NULL,
          client_revision INTEGER NOT NULL,
          envelope_json TEXT NOT NULL,
          deleted_at INTEGER,
          is_fence INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS pending_mutations (
          mutation_id TEXT PRIMARY KEY NOT NULL,
          item_id TEXT NOT NULL,
          vault_id TEXT NOT NULL,
          key_version INTEGER NOT NULL,
          kind TEXT NOT NULL,
          expected_revision INTEGER NOT NULL,
          payload_json TEXT NOT NULL,
          submitted_at INTEGER NOT NULL,
          created_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS sync_state (
          vault_id TEXT PRIMARY KEY NOT NULL,
          key_version INTEGER NOT NULL,
          cursor TEXT,
          head INTEGER NOT NULL DEFAULT 0,
          updated_at INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS shares_cache (
          owner_key TEXT PRIMARY KEY NOT NULL,
          nonce TEXT NOT NULL,
          ciphertext TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_vault_items_vault_active
          ON vault_items (vault_id, is_fence, deleted_at);
        CREATE INDEX IF NOT EXISTS idx_pending_mutations_item_id
          ON pending_mutations (item_id);
        CREATE INDEX IF NOT EXISTS idx_pending_mutations_vault
          ON pending_mutations (vault_id, created_at);
      `);
      return db;
    })().catch((err) => {
      // F-15: Never permanently cache a rejected open promise
      dbPromise = null;
      throw err;
    });
  }
  return dbPromise;
}

/**
 * SEC-39: Clears the encrypted shares cache on sign-out so previous account
 * share metadata is not retained in local SQLite.
 */
export async function clearSharesCache(): Promise<void> {
  if (!dbPromise) return;
  try {
    const db = await dbPromise;
    await db.execAsync("DELETE FROM shares_cache;").catch(() => undefined);
  } catch {
    // Ignore
  }
}

/**
 * Hard wipe for `403 device_revoked` (INV-04, F-08). Always clears handle and
 * deletes the SQLite file even if individual DELETE/close operations throw.
 */
export async function wipeLocalVaultDb(): Promise<void> {
  const pending = dbPromise;
  dbPromise = null;
  if (pending) {
    try {
      const db = await pending;
      await db
        .execAsync(
          `DELETE FROM pending_mutations;
           DELETE FROM vault_items;
           DELETE FROM sync_state;
           DELETE FROM shares_cache;
           DELETE FROM vault_meta;`,
        )
        .catch(() => undefined);
      await db.closeAsync().catch(() => undefined);
    } catch {
      // Proceed to deleteDatabaseAsync even if open/close failed
    }
  }
  await SQLite.deleteDatabaseAsync(DB_NAME).catch(() => undefined);
}
