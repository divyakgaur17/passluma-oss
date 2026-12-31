use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredVaultItemRow {
    pub item_id: String,
    pub vault_id: String,
    pub key_version: i64,
    pub revision: i64,
    pub sequence: i64,
    pub client_revision: i64,
    pub envelope_json: String,
    pub deleted_at: Option<i64>,
    pub is_fence: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredPendingMutation {
    pub mutation_id: String,
    pub item_id: String,
    pub vault_id: String,
    pub key_version: i64,
    pub kind: String,
    pub expected_revision: i64,
    pub payload_json: String,
    pub submitted_at: i64,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncChangeInput {
    pub kind: String,
    pub item_id: String,
    pub key_version: Option<i64>,
    pub revision: i64,
    pub sequence: i64,
    pub client_revision: Option<i64>,
    pub envelope_json: Option<String>,
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncPageInput {
    pub vault_id: String,
    pub key_version: Option<i64>,
    pub mode: String,
    pub changes: Vec<SyncChangeInput>,
}

pub struct VaultDb {
    path: PathBuf,
    conn: Mutex<Connection>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(unix)]
fn restrict_permissions(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn restrict_permissions(_path: &Path, _mode: u32) {}

fn init_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "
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
        CREATE TABLE IF NOT EXISTS app_kv (
          key TEXT PRIMARY KEY NOT NULL,
          value TEXT NOT NULL,
          updated_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_vault_items_vault_active
          ON vault_items (vault_id, is_fence, deleted_at);
        CREATE INDEX IF NOT EXISTS idx_pending_mutations_item_id
          ON pending_mutations (item_id);
        CREATE INDEX IF NOT EXISTS idx_pending_mutations_vault
          ON pending_mutations (vault_id, created_at);
        ",
    )
    .map_err(|e| format!("Failed to initialize SQLite schema: {e}"))
}

impl VaultDb {
    pub fn open(path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create vault db directory: {e}"))?;
            restrict_permissions(parent, 0o700);
        }
        let conn = Connection::open(&path)
            .map_err(|e| format!("Failed to open vault SQLite db: {e}"))?;
        init_schema(&conn)?;
        restrict_permissions(&path, 0o600);
        Ok(Self {
            path,
            conn: Mutex::new(conn),
        })
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self, String> {
        let conn =
            Connection::open_in_memory().map_err(|e| format!("Failed to open memory db: {e}"))?;
        init_schema(&conn)?;
        Ok(Self {
            path: PathBuf::from(":memory:"),
            conn: Mutex::new(conn),
        })
    }

    pub fn save_vault_meta(
        &self,
        owner_key: &str,
        vault_id: &str,
        key_version: i64,
        revision: i64,
        envelope_json: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO vault_meta
              (owner_key, vault_id, key_version, revision, envelope_json, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![owner_key, vault_id, key_version, revision, envelope_json, now_ms()],
        )
        .map_err(|e| format!("save_vault_meta failed: {e}"))?;
        Ok(())
    }

    pub fn load_vault_meta(&self, owner_key: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.query_row(
            "SELECT envelope_json FROM vault_meta WHERE owner_key = ?1",
            params![owner_key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("load_vault_meta failed: {e}"))
    }

    pub fn list_active_items(&self, vault_id: &str) -> Result<Vec<StoredVaultItemRow>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence
                 FROM vault_items
                 WHERE vault_id = ?1 AND is_fence = 0 AND deleted_at IS NULL",
            )
            .map_err(|e| format!("list_active_items prepare failed: {e}"))?;
        let rows = stmt
            .query_map(params![vault_id], |row| {
                Ok(StoredVaultItemRow {
                    item_id: row.get(0)?,
                    vault_id: row.get(1)?,
                    key_version: row.get(2)?,
                    revision: row.get(3)?,
                    sequence: row.get(4)?,
                    client_revision: row.get(5)?,
                    envelope_json: row.get(6)?,
                    deleted_at: row.get(7)?,
                    is_fence: row.get(8)?,
                })
            })
            .map_err(|e| format!("list_active_items query failed: {e}"))?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("row decode failed: {e}"))?);
        }
        Ok(out)
    }

    pub fn upsert_local_item(
        &self,
        item_id: &str,
        vault_id: &str,
        key_version: i64,
        revision: i64,
        client_revision: i64,
        envelope_json: &str,
    ) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO vault_items
              (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
             VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6, NULL, 0)
             ON CONFLICT(item_id) DO UPDATE SET
               vault_id = excluded.vault_id,
               key_version = excluded.key_version,
               revision = excluded.revision,
               client_revision = excluded.client_revision,
               envelope_json = excluded.envelope_json,
               deleted_at = NULL,
               is_fence = 0",
            params![item_id, vault_id, key_version, revision, client_revision, envelope_json],
        )
        .map_err(|e| format!("upsert_local_item failed: {e}"))?;
        Ok(())
    }

    pub fn mark_item_deleted(&self, item_id: &str, deleted_at: i64) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "UPDATE vault_items
             SET deleted_at = ?2, envelope_json = '{}', is_fence = 0
             WHERE item_id = ?1",
            params![item_id, deleted_at],
        )
        .map_err(|e| format!("mark_item_deleted failed: {e}"))?;
        Ok(())
    }

    pub fn enqueue_mutation(&self, mutation: &StoredPendingMutation) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT OR REPLACE INTO pending_mutations
              (mutation_id, item_id, vault_id, key_version, kind, expected_revision, payload_json, submitted_at, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                mutation.mutation_id,
                mutation.item_id,
                mutation.vault_id,
                mutation.key_version,
                mutation.kind,
                mutation.expected_revision,
                mutation.payload_json,
                mutation.submitted_at,
                mutation.created_at
            ],
        )
        .map_err(|e| format!("enqueue_mutation failed: {e}"))?;
        Ok(())
    }

    pub fn list_pending_mutations(
        &self,
        vault_id: &str,
    ) -> Result<Vec<StoredPendingMutation>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT mutation_id, item_id, vault_id, key_version, kind, expected_revision, payload_json, submitted_at, created_at
                 FROM pending_mutations
                 WHERE vault_id = ?1
                 ORDER BY created_at ASC",
            )
            .map_err(|e| format!("list_pending_mutations prepare failed: {e}"))?;
        let rows = stmt
            .query_map(params![vault_id], |row| {
                Ok(StoredPendingMutation {
                    mutation_id: row.get(0)?,
                    item_id: row.get(1)?,
                    vault_id: row.get(2)?,
                    key_version: row.get(3)?,
                    kind: row.get(4)?,
                    expected_revision: row.get(5)?,
                    payload_json: row.get(6)?,
                    submitted_at: row.get(7)?,
                    created_at: row.get(8)?,
                })
            })
            .map_err(|e| format!("list_pending_mutations query failed: {e}"))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| format!("mutation row decode failed: {e}"))?);
        }
        Ok(out)
    }

    pub fn ack_mutation(
        &self,
        mutation_id: &str,
        item_id: &str,
        revision: i64,
        sequence: i64,
    ) -> Result<(), String> {
        let mut conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("ack_mutation tx begin failed: {e}"))?;
        tx.execute(
            "DELETE FROM pending_mutations WHERE mutation_id = ?1",
            params![mutation_id],
        )
        .map_err(|e| format!("ack_mutation delete failed: {e}"))?;
        tx.execute(
            "UPDATE vault_items
             SET revision = ?2, sequence = CASE WHEN ?3 > sequence THEN ?3 ELSE sequence END
             WHERE item_id = ?1",
            params![item_id, revision, sequence],
        )
        .map_err(|e| format!("ack_mutation update failed: {e}"))?;
        tx.commit()
            .map_err(|e| format!("ack_mutation commit failed: {e}"))?;
        Ok(())
    }

    pub fn remove_mutation(&self, mutation_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "DELETE FROM pending_mutations WHERE mutation_id = ?1",
            params![mutation_id],
        )
        .map_err(|e| format!("remove_mutation failed: {e}"))?;
        Ok(())
    }

    pub fn get_sync_cursor(&self, vault_id: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.query_row(
            "SELECT cursor FROM sync_state WHERE vault_id = ?1",
            params![vault_id],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map(|opt| opt.flatten())
        .map_err(|e| format!("get_sync_cursor failed: {e}"))
    }

    pub fn clear_sync_cursor(&self, vault_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "DELETE FROM sync_state WHERE vault_id = ?1",
            params![vault_id],
        )
        .map_err(|e| format!("clear_sync_cursor failed: {e}"))?;
        Ok(())
    }

    /// Transactional sync page application matching `apps/mobile/src/lib/vault-snapshot.ts`:
    /// enforces monotonic sequence ordering, preserves unsent `pending_mutations`, and prunes
    /// stale remote rows on full snapshots.
    pub fn apply_sync_pages(
        &self,
        pages: &[SyncPageInput],
        final_cursor: &str,
        head: i64,
    ) -> Result<(), String> {
        if pages.is_empty() {
            return Ok(());
        }
        let vault_id = pages[0].vault_id.clone();
        let key_version = pages[0].key_version.unwrap_or(1);
        let is_snapshot = pages[0].mode == "snapshot";
        let now = now_ms();
        let mut snapshot_ids: HashSet<String> = HashSet::new();

        let mut conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let tx = conn
            .transaction()
            .map_err(|e| format!("apply_sync_pages tx begin failed: {e}"))?;

        for page in pages {
            for change in &page.changes {
                if is_snapshot {
                    snapshot_ids.insert(change.item_id.clone());
                }
                match change.kind.as_str() {
                    "upsert" => {
                        tx.execute(
                            "INSERT INTO vault_items
                              (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 0)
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
                               )",
                            params![
                                change.item_id,
                                page.vault_id,
                                change.key_version.unwrap_or(key_version),
                                change.revision,
                                change.sequence,
                                change.client_revision.unwrap_or(change.revision),
                                change.envelope_json.as_deref().unwrap_or("{}"),
                            ],
                        )
                        .map_err(|e| format!("apply upsert failed: {e}"))?;
                    }
                    "delete" => {
                        tx.execute(
                            "INSERT INTO vault_items
                              (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
                             VALUES (?1, ?2, ?3, ?4, ?5, 0, '{}', ?6, 0)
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
                               )",
                            params![
                                change.item_id,
                                page.vault_id,
                                key_version,
                                change.revision,
                                change.sequence,
                                change.deleted_at.unwrap_or(now),
                            ],
                        )
                        .map_err(|e| format!("apply delete failed: {e}"))?;
                    }
                    _ => {
                        tx.execute(
                            "INSERT INTO vault_items
                              (item_id, vault_id, key_version, revision, sequence, client_revision, envelope_json, deleted_at, is_fence)
                             VALUES (?1, ?2, ?3, ?4, ?5, 0, '{}', ?6, 1)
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
                               )",
                            params![
                                change.item_id,
                                page.vault_id,
                                key_version,
                                change.revision,
                                change.sequence,
                                now,
                            ],
                        )
                        .map_err(|e| format!("apply fence failed: {e}"))?;
                    }
                }
            }
        }

        if is_snapshot {
            tx.execute_batch(
                "CREATE TEMP TABLE IF NOT EXISTS _snapshot_ids (item_id TEXT PRIMARY KEY);
                 DELETE FROM _snapshot_ids;",
            )
            .map_err(|e| format!("snapshot temp table failed: {e}"))?;
            {
                let mut insert_id = tx
                    .prepare("INSERT OR IGNORE INTO _snapshot_ids (item_id) VALUES (?1)")
                    .map_err(|e| format!("snapshot id prepare failed: {e}"))?;
                for id in &snapshot_ids {
                    insert_id
                        .execute(params![id])
                        .map_err(|e| format!("snapshot id insert failed: {e}"))?;
                }
            }
            tx.execute(
                "DELETE FROM vault_items
                 WHERE vault_id = ?1
                   AND item_id NOT IN (SELECT item_id FROM _snapshot_ids)
                   AND NOT EXISTS (
                     SELECT 1 FROM pending_mutations pm WHERE pm.item_id = vault_items.item_id
                   )",
                params![vault_id],
            )
            .map_err(|e| format!("snapshot prune failed: {e}"))?;
            tx.execute_batch("DELETE FROM _snapshot_ids;")
                .map_err(|e| format!("snapshot cleanup failed: {e}"))?;
        }

        tx.execute(
            "INSERT OR REPLACE INTO sync_state (vault_id, key_version, cursor, head, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![vault_id, key_version, final_cursor, head, now],
        )
        .map_err(|e| format!("sync_state update failed: {e}"))?;

        tx.commit()
            .map_err(|e| format!("apply_sync_pages commit failed: {e}"))?;
        Ok(())
    }

    pub fn kv_set(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute(
            "INSERT INTO app_kv (key, value, updated_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            params![key, value, now_ms()],
        )
        .map_err(|e| format!("kv_set failed: {e}"))?;
        Ok(())
    }

    pub fn kv_get(&self, key: &str) -> Result<Option<String>, String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.query_row(
            "SELECT value FROM app_kv WHERE key = ?1",
            params![key],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| format!("kv_get failed: {e}"))
    }

    pub fn kv_delete(&self, key: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute("DELETE FROM app_kv WHERE key = ?1", params![key])
            .map_err(|e| format!("kv_delete failed: {e}"))?;
        Ok(())
    }

    pub fn kv_delete_prefix(&self, prefix: &str) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        let pattern = format!("{prefix}%");
        conn.execute("DELETE FROM app_kv WHERE key LIKE ?1", params![pattern])
            .map_err(|e| format!("kv_delete_prefix failed: {e}"))?;
        Ok(())
    }

    pub fn wipe_all(&self) -> Result<(), String> {
        let conn = self.conn.lock().map_err(|_| "DB lock poisoned".to_string())?;
        conn.execute_batch(
            "DELETE FROM pending_mutations;
             DELETE FROM vault_items;
             DELETE FROM sync_state;
             DELETE FROM shares_cache;
             DELETE FROM vault_meta;
             DELETE FROM app_kv;
             VACUUM;",
        )
        .map_err(|e| format!("wipe_all failed: {e}"))?;
        if self.path != Path::new(":memory:") {
            restrict_permissions(&self.path, 0o600);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_and_loads_encrypted_vault_meta_and_items() {
        let db = VaultDb::open_in_memory().expect("open in-memory db");
        db.save_vault_meta("iss#sub", "vault-1", 1, 2, "{\"vaultId\":\"vault-1\"}")
            .expect("save meta");
        assert_eq!(
            db.load_vault_meta("iss#sub").expect("load meta").as_deref(),
            Some("{\"vaultId\":\"vault-1\"}")
        );

        db.upsert_local_item("item_1", "vault-1", 1, 1, 1, "{\"ciphertext\":\"enc\"}")
            .expect("upsert");
        let items = db.list_active_items("vault-1").expect("list");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].item_id, "item_1");
        assert_eq!(items[0].envelope_json, "{\"ciphertext\":\"enc\"}");
    }

    #[test]
    fn snapshot_sync_prunes_stale_remote_items_but_preserves_pending_mutations() {
        let db = VaultDb::open_in_memory().expect("open db");
        db.upsert_local_item("remote_stale", "v1", 1, 1, 1, "{\"c\":\"old\"}")
            .unwrap();
        db.upsert_local_item("local_pending", "v1", 1, 1, 1, "{\"c\":\"unsent\"}")
            .unwrap();
        db.enqueue_mutation(&StoredPendingMutation {
            mutation_id: "mut_1".into(),
            item_id: "local_pending".into(),
            vault_id: "v1".into(),
            key_version: 1,
            kind: "upsert".into(),
            expected_revision: 0,
            payload_json: "{}".into(),
            submitted_at: 100,
            created_at: 100,
        })
        .unwrap();

        let pages = vec![SyncPageInput {
            vault_id: "v1".into(),
            key_version: Some(1),
            mode: "snapshot".into(),
            changes: vec![
                SyncChangeInput {
                    kind: "upsert".into(),
                    item_id: "remote_fresh".into(),
                    key_version: Some(1),
                    revision: 2,
                    sequence: 10,
                    client_revision: Some(2),
                    envelope_json: Some("{\"c\":\"fresh\"}".into()),
                    deleted_at: None,
                },
                // Attempt to overwrite pending item from snapshot should be skipped
                SyncChangeInput {
                    kind: "upsert".into(),
                    item_id: "local_pending".into(),
                    key_version: Some(1),
                    revision: 1,
                    sequence: 9,
                    client_revision: Some(1),
                    envelope_json: Some("{\"c\":\"server_old\"}".into()),
                    deleted_at: None,
                },
            ],
        }];

        db.apply_sync_pages(&pages, "cur_10", 10).unwrap();

        assert_eq!(
            db.get_sync_cursor("v1").unwrap().as_deref(),
            Some("cur_10")
        );
        let items = db.list_active_items("v1").unwrap();
        let ids: HashSet<String> = items.iter().map(|i| i.item_id.clone()).collect();
        assert!(ids.contains("remote_fresh"));
        assert!(ids.contains("local_pending"));
        assert!(!ids.contains("remote_stale"));

        let pending_item = items.iter().find(|i| i.item_id == "local_pending").unwrap();
        assert_eq!(pending_item.envelope_json, "{\"c\":\"unsent\"}");
    }

    #[test]
    fn wipe_all_clears_all_tables() {
        let db = VaultDb::open_in_memory().expect("open db");
        db.save_vault_meta("iss#sub", "v1", 1, 1, "{}").unwrap();
        db.upsert_local_item("item_1", "v1", 1, 1, 1, "{}").unwrap();
        db.wipe_all().unwrap();
        assert!(db.load_vault_meta("iss#sub").unwrap().is_none());
        assert!(db.list_active_items("v1").unwrap().is_empty());
    }
}
