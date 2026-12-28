import type { RecordEnvelopeV1 } from "@passluma/crypto";

const DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES = 100 * 1024 * 1024;
const MAX_ATTACHMENT_PLAINTEXT_BYTES = 10 * 1024 * 1024;
import type {
  LocalSyncedVaultEnvelopeV2,
  LocalVaultEnvelopeV1,
  StoredVaultEnvelope,
  VaultOwner,
} from "./vault-crypto";
import type {
  SyncAck,
  SyncChange,
  SyncMutation,
  SyncVault,
} from "./vault-sync-protocol";
import type { CloudMigration } from "./vault-migration";

const migrationKey = "cloud-migration";
const migrationRecoveryKey = "cloud-migration-recovery";
const rememberedUnlockKey = "remembered-unlock";
const sessionUnlockKey = "session-unlock";
const accountEmailKey = "account-email";
const accountSessionKey = "account-session";

export function ownerEnvelopeKey(owner: VaultOwner): string {
  return `vault:${ownerStorageKey(owner)}`;
}

function sameOwnerIdentity(a: VaultOwner, b: VaultOwner): boolean {
  return a.issuer === b.issuer && a.subject === b.subject;
}

function ownerMigrationKey(owner: VaultOwner): string {
  return `${migrationKey}:${ownerStorageKey(owner)}`;
}

function ownerMigrationRecoveryKey(owner: VaultOwner): string {
  return `${migrationRecoveryKey}:${ownerStorageKey(owner)}`;
}

type StoredAccountEmail = {
  ownerKey: string;
  email: string;
};

export type OfflineAccountHint = {
  key: string;
  ownerKey: string;
  subject: string;
  email: string;
  deadline: number;
};

export type RememberedUnlock = {
  wrappingKey: CryptoKey;
  expiresAt: number;
  ownerKey?: string;
  account?: { iv: Uint8Array<ArrayBuffer>; ciphertext: ArrayBuffer };
};

export type SessionSealRecord = {
  ownerKey: string;
  vaultId: string;
  keyVersion: number;
  sealingKey: CryptoKey;
};

export type LocalVaultSummary = {
  hasCachedVault: boolean;
  vaultVersion: 1 | 2 | null;
  cachedRecordCount: number;
  unsyncedCount: number;
  blocked: boolean;
};

export type StoredEncryptedRecord = {
  ownerKey: string;
  itemId: string;
  revision: number;
  keyVersion: number;
  updatedAt: string;
  ciphertextBytes: number;
  envelope: RecordEnvelopeV1;
  requiredReaderVersion?: 1 | 2;
};

export type PendingMutation = {
  ownerKey: string;
  vaultId: string;
  itemId: string;
  mutationId: string;
  kind: "upsert" | "delete";
  expectedRevision?: number;
  attachmentIds?: string[];
  stagedAttachmentIds?: string[];
  removedAttachmentIds?: string[];
  attachmentExpired?: true;
  flight?: SyncMutation;
  conflictRevision?: number;
  needsPull?: boolean;
};

export function ownerStorageKey(owner: VaultOwner): string {
  return `${owner.issuer}\n${owner.subject}`;
}

function ownerRecordRange(ownerKey: string): IDBKeyRange {
  return IDBKeyRange.bound([ownerKey], [ownerKey, []], false, true);
}

// PERF-13: Reuse a single pooled IndexedDB connection for passluma-vault instead
// of reopening/closing on every read/write; automatically releases on versionchange.
let cachedVaultDbPromise: Promise<IDBDatabase> | null = null;

function openStore(): Promise<IDBDatabase> {
  if (cachedVaultDbPromise) return cachedVaultDbPromise;
  const promise = new Promise<IDBDatabase>((resolve, reject) => {
    const request = indexedDB.open("passluma-vault", 5);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains("envelopes")) {
        db.createObjectStore("envelopes");
      }
      if (!db.objectStoreNames.contains("records")) {
        db.createObjectStore("records", { keyPath: ["ownerKey", "itemId"] });
      }
      if (!db.objectStoreNames.contains("syncQueue")) {
        db.createObjectStore("syncQueue", { keyPath: ["ownerKey", "itemId"] });
      }
      if (!db.objectStoreNames.contains("syncState")) {
        db.createObjectStore("syncState", { keyPath: ["ownerKey", "itemId"] });
      }
      if (!db.objectStoreNames.contains("attachments")) {
        db.createObjectStore("attachments", {
          keyPath: ["ownerKey", "attachmentId"],
        });
      }
    };
    request.onsuccess = () => {
      const opened = request.result;
      opened.onversionchange = () => {
        if (cachedVaultDbPromise === promise) cachedVaultDbPromise = null;
        opened.close();
      };
      opened.onclose = () => {
        if (cachedVaultDbPromise === promise) cachedVaultDbPromise = null;
      };
      resolve(opened);
    };
    request.onerror = () => {
      if (cachedVaultDbPromise === promise) cachedVaultDbPromise = null;
      reject(request.error);
    };
  });
  cachedVaultDbPromise = promise;
  return promise;
}

async function readOwnerEnvelopeAsync(
  store: IDBObjectStore,
  owner: VaultOwner,
): Promise<StoredVaultEnvelope | undefined> {
  const [owned, legacy] = await Promise.all([
    idb<StoredVaultEnvelope | undefined>(store.get(ownerEnvelopeKey(owner))),
    idb<StoredVaultEnvelope | undefined>(store.get("local")),
  ]);
  return (
    owned ?? (legacy && sameOwnerIdentity(legacy, owner) ? legacy : undefined)
  );
}

function withOwnerEnvelope(
  store: IDBObjectStore,
  owner: VaultOwner,
  onLoaded: (
    envelope: StoredVaultEnvelope | undefined,
    legacy: StoredVaultEnvelope | undefined,
  ) => void,
) {
  const owned = store.get(ownerEnvelopeKey(owner));
  const legacy = store.get("local");
  let remaining = 2;
  const settle = () => {
    if (--remaining > 0) return;
    const ownedValue = owned.result as StoredVaultEnvelope | undefined;
    const legacyValue = legacy.result as StoredVaultEnvelope | undefined;
    onLoaded(
      ownedValue ??
        (legacyValue && sameOwnerIdentity(legacyValue, owner)
          ? legacyValue
          : undefined),
      legacyValue,
    );
  };
  owned.onsuccess = settle;
  legacy.onsuccess = settle;
}

function preserveLegacyEnvelope(
  store: IDBObjectStore,
  legacy: StoredVaultEnvelope | undefined,
  incomingOwner: VaultOwner,
) {
  if (!legacy || sameOwnerIdentity(legacy, incomingOwner)) return;
  const key = ownerEnvelopeKey(legacy);
  const existing = store.get(key);
  existing.onsuccess = () => {
    if (!existing.result) store.put(legacy, key);
  };
}

function writeOwnerEnvelope(
  store: IDBObjectStore,
  envelope: StoredVaultEnvelope,
) {
  store.put(envelope, ownerEnvelopeKey(envelope));
  store.put(envelope, "local");
}

export async function readVault(
  owner?: VaultOwner,
): Promise<StoredVaultEnvelope | undefined> {
  const db = await openStore();
  try {
    const store = db.transaction("envelopes").objectStore("envelopes");
    if (owner) return await readOwnerEnvelopeAsync(store, owner);
    return await idb<StoredVaultEnvelope | undefined>(store.get("local"));
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function saveNewVault(envelope: StoredVaultEnvelope) {
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      const store = tx.objectStore("envelopes");
      let rejected = false;
      withOwnerEnvelope(store, envelope, (existing, legacy) => {
        if (existing) {
          rejected = true;
          reject(new DOMException("Vault already exists", "ConstraintError"));
          tx.abort();
          return;
        }
        preserveLegacyEnvelope(store, legacy, envelope);
        writeOwnerEnvelope(store, envelope);
      });
      tx.oncomplete = () => resolve();
      tx.onabort = () => {
        if (!rejected) reject(tx.error ?? new Error("Vault write aborted"));
      };
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function replaceVault(envelope: StoredVaultEnvelope) {
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      const store = tx.objectStore("envelopes");
      withOwnerEnvelope(store, envelope, (previous, legacy) => {
        if (!sameUnlockEnvelope(previous, envelope)) {
          store.delete(rememberedUnlockKey);
          store.delete(sessionUnlockKey);
        }
        preserveLegacyEnvelope(store, legacy, envelope);
        writeOwnerEnvelope(store, envelope);
      });
      tx.oncomplete = () => resolve();
      tx.onabort = () => reject(tx.error ?? new Error("Vault update aborted"));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

function sameUnlockEnvelope(
  stored: StoredVaultEnvelope | undefined,
  source: StoredVaultEnvelope,
) {
  if (source.version === 1) return sameLocalVault(stored, source);
  return (
    stored?.version === 2 &&
    stored.issuer === source.issuer &&
    stored.subject === source.subject &&
    stored.vaultId === source.vaultId &&
    stored.keyVersion === source.keyVersion &&
    (
      [
        "version",
        "kdf",
        "kdfVersion",
        "m",
        "t",
        "p",
        "wrappedKey",
        "nonce",
        "salt",
      ] as const
    ).every((field) => stored.keyEnvelope[field] === source.keyEnvelope[field])
  );
}

export async function readRememberedUnlock(owner?: VaultOwner) {
  const db = await openStore();
  try {
    const store = db.transaction("envelopes").objectStore("envelopes");
    if (owner) {
      const targetKey = ownerStorageKey(owner);
      const [envelope, unlock] = await Promise.all([
        readOwnerEnvelopeAsync(store, owner),
        idb<RememberedUnlock | undefined>(store.get(rememberedUnlockKey)),
      ]);
      const matchingUnlock =
        unlock && (!unlock.ownerKey || unlock.ownerKey === targetKey)
          ? unlock
          : undefined;
      return [envelope, matchingUnlock] as const;
    }
    const [local, unlock] = await Promise.all([
      idb<StoredVaultEnvelope | undefined>(store.get("local")),
      idb<RememberedUnlock | undefined>(store.get(rememberedUnlockKey)),
    ]);
    if (local || !unlock?.ownerKey) {
      return [local, unlock] as const;
    }
    const owned = await idb<StoredVaultEnvelope | undefined>(
      store.get(`vault:${unlock.ownerKey}`),
    );
    return [owned, unlock] as const;
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function writeRememberedUnlock(next?: {
  envelope: StoredVaultEnvelope;
  unlock: RememberedUnlock;
  isActive: () => boolean;
}) {
  const db = await openStore();
  try {
    return await new Promise<boolean>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      const store = tx.objectStore("envelopes");
      let saved = false;
      if (next) {
        withOwnerEnvelope(store, next.envelope, (current) => {
          if (!next.isActive() || !sameUnlockEnvelope(current, next.envelope))
            return;
          store.put(
            {
              ...next.unlock,
              ownerKey: ownerStorageKey(next.envelope),
            } satisfies RememberedUnlock,
            rememberedUnlockKey,
          );
          saved = true;
        });
      } else {
        store.delete(rememberedUnlockKey);
      }
      tx.oncomplete = () => resolve(saved);
      tx.onabort = () =>
        reject(tx.error ?? new Error("Couldn’t update the remembered unlock."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function readSessionSealRecord(
  owner: VaultOwner,
): Promise<SessionSealRecord | undefined> {
  if (typeof indexedDB === "undefined") return undefined;
  const db = await openStore();
  const targetOwnerKey = ownerStorageKey(owner);
  try {
    const stored = await idb<SessionSealRecord | undefined>(
      db
        .transaction("envelopes")
        .objectStore("envelopes")
        .get(sessionUnlockKey),
    );
    if (
      !stored ||
      stored.ownerKey !== targetOwnerKey ||
      !(stored.sealingKey instanceof CryptoKey) ||
      stored.sealingKey.extractable
    ) {
      return undefined;
    }
    return stored;
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function writeSessionSealRecord(
  record?: SessionSealRecord,
): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      const store = tx.objectStore("envelopes");
      if (record) store.put(record, sessionUnlockKey);
      else store.delete(sessionUnlockKey);
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Couldn’t update the session seal key."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function detachLocalVault(owner?: VaultOwner): Promise<void> {
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      const store = tx.objectStore("envelopes");
      store.delete(rememberedUnlockKey);
      store.delete(sessionUnlockKey);
      store.delete(accountSessionKey);
      store.delete(accountEmailKey);
      const localReq = store.get("local");
      localReq.onsuccess = () => {
        const local = localReq.result as StoredVaultEnvelope | undefined;
        if (!local) return;
        const ownedReq = store.get(ownerEnvelopeKey(local));
        ownedReq.onsuccess = () => {
          if (!ownedReq.result) store.put(local, ownerEnvelopeKey(local));
          if (!owner || sameOwnerIdentity(local, owner)) {
            store.delete("local");
          }
        };
      };
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Vault sign-out cleanup aborted."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function inspectLocalVaultState(
  owner: VaultOwner,
): Promise<LocalVaultSummary> {
  const db = await openStore();
  const targetOwnerKey = ownerStorageKey(owner);
  const range = ownerRecordRange(targetOwnerKey);
  try {
    const tx = db.transaction(
      ["envelopes", "records", "syncQueue", "syncState"],
      "readonly",
    );
    const [envelope, cachedRecordCount, unsyncedCount, state] =
      await Promise.all([
        readOwnerEnvelopeAsync(tx.objectStore("envelopes"), owner),
        idb<number>(tx.objectStore("records").count(range)),
        idb<number>(tx.objectStore("syncQueue").count(range)),
        idb<SyncCheckpoint | undefined>(
          tx.objectStore("syncState").get([targetOwnerKey, ""]),
        ),
      ]);
    return {
      hasCachedVault: Boolean(envelope),
      vaultVersion: envelope ? envelope.version : null,
      cachedRecordCount,
      unsyncedCount,
      blocked: Boolean(state?.blocked),
    };
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function writeRememberedAccount(
  expiresAt: number,
  account: RememberedUnlock["account"],
) {
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      const store = tx.objectStore("envelopes");
      const read = store.get(rememberedUnlockKey);
      read.onsuccess = () => {
        const current = read.result as RememberedUnlock | undefined;
        if (current?.expiresAt !== expiresAt || expiresAt <= Date.now()) return;
        const unlock = { ...current };
        if (account) unlock.account = account;
        else delete unlock.account;
        store.put(unlock, rememberedUnlockKey);
      };
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(
          tx.error ?? new Error("Couldn’t update the remembered account."),
        );
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function readVaultAccountEmail(
  owner: VaultOwner,
): Promise<string | undefined> {
  if (typeof indexedDB === "undefined") return undefined;
  const targetOwnerKey = ownerStorageKey(owner);
  const db = await openStore();
  try {
    const stored = await idb<StoredAccountEmail | undefined>(
      db.transaction("envelopes").objectStore("envelopes").get(accountEmailKey),
    );
    return stored?.ownerKey === targetOwnerKey && stored.email
      ? stored.email
      : undefined;
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function writeVaultAccountEmail(
  owner: VaultOwner,
  email: string,
): Promise<void> {
  if (typeof indexedDB === "undefined" || !email) return;
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      tx.objectStore("envelopes").put(
        {
          ownerKey: ownerStorageKey(owner),
          email,
        } satisfies StoredAccountEmail,
        accountEmailKey,
      );
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Couldn’t save account email."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function clearVaultAccountEmail(): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      tx.objectStore("envelopes").delete(accountEmailKey);
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Couldn’t clear account email."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function readOfflineAccountHint(
  key: string,
): Promise<OfflineAccountHint | undefined> {
  if (typeof indexedDB === "undefined") return undefined;
  const db = await openStore();
  try {
    const stored = await idb<Record<string, unknown> | undefined>(
      db
        .transaction("envelopes")
        .objectStore("envelopes")
        .get(accountSessionKey),
    );
    if (!stored || stored.key !== key) return undefined;
    // Handle both the non-secret hint record and any legacy pre-fix token blob safely.
    const legacySession =
      stored.session && typeof stored.session === "object"
        ? (stored.session as Record<string, unknown>)
        : undefined;
    const ownerKey =
      typeof stored.ownerKey === "string" ? stored.ownerKey : undefined;
    const subject =
      typeof stored.subject === "string"
        ? stored.subject
        : typeof legacySession?.subject === "string"
          ? legacySession.subject
          : undefined;
    const email =
      typeof stored.email === "string"
        ? stored.email
        : typeof legacySession?.email === "string"
          ? legacySession.email
          : undefined;
    const deadline =
      typeof stored.deadline === "number"
        ? stored.deadline
        : typeof legacySession?.deadline === "number"
          ? legacySession.deadline
          : undefined;
    if (!ownerKey || !subject || !email || typeof deadline !== "number") {
      return undefined;
    }
    return { key, ownerKey, subject, email, deadline };
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function writeOfflineAccountHint(
  key: string,
  owner: VaultOwner,
  hint: { email: string; deadline: number },
): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      tx.objectStore("envelopes").put(
        {
          key,
          ownerKey: ownerStorageKey(owner),
          subject: owner.subject,
          email: hint.email,
          deadline: hint.deadline,
        } satisfies OfflineAccountHint,
        accountSessionKey,
      );
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Couldn’t save account hint."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function clearOfflineAccountHint(key?: string): Promise<void> {
  if (typeof indexedDB === "undefined") return;
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("envelopes", "readwrite", {
        durability: "relaxed",
      });
      const store = tx.objectStore("envelopes");
      if (!key) {
        store.delete(accountSessionKey);
      } else {
        const current = store.get(accountSessionKey);
        current.onsuccess = () => {
          const existing = current.result as { key?: string } | undefined;
          if (existing?.key === key) store.delete(accountSessionKey);
        };
      }
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Couldn’t clear account hint."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

function sameLocalVault(
  stored: StoredVaultEnvelope | undefined,
  source: LocalVaultEnvelopeV1,
) {
  return (
    stored?.version === 1 &&
    stored.subject === source.subject &&
    stored.issuer === source.issuer &&
    (["salt", "nonce", "wrappedKey"] as const).every(
      (field) =>
        stored[field].length === source[field].length &&
        stored[field].every((byte, index) => byte === source[field][index]),
    )
  );
}

async function migrationTransaction<T>(
  source: LocalVaultEnvelopeV1,
  action: (
    tx: IDBTransaction,
    intent: CloudMigration | undefined,
  ) => Promise<T> | T,
) {
  const db = await openStore();
  try {
    const tx = db.transaction(
      ["envelopes", "records", "syncQueue"],
      "readwrite",
      { durability: "relaxed" },
    );
    const done = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Vault migration aborted."));
    });
    void done.catch(() => {});
    try {
      const envelopes = tx.objectStore("envelopes");
      const [local, ownedIntent, legacyIntent] = await Promise.all([
        readOwnerEnvelopeAsync(envelopes, source),
        idb<CloudMigration | undefined>(
          envelopes.get(ownerMigrationKey(source)),
        ),
        idb<CloudMigration | undefined>(envelopes.get(migrationKey)),
      ]);
      const intent =
        ownedIntent ??
        (legacyIntent && sameOwnerIdentity(legacyIntent.owner, source)
          ? legacyIntent
          : undefined);
      if (!sameLocalVault(local, source))
        throw new Error("The local vault changed during migration.");
      const result = await action(tx, intent);
      await done;
      return result;
    } catch (error) {
      try {
        tx.abort();
      } catch {
        /* The database already ended the transaction. */
      }
      throw error;
    }
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export function readCloudMigration(source: LocalVaultEnvelopeV1) {
  return migrationTransaction(source, (_tx, intent) => intent);
}

export function saveCloudMigration(
  source: LocalVaultEnvelopeV1,
  migration: CloudMigration,
) {
  return migrationTransaction(source, (tx, existing) => {
    if (existing) throw new Error("Another cloud migration already exists.");
    tx.objectStore("envelopes").add(migration, ownerMigrationKey(source));
  });
}

export function finishCloudMigration(
  source: LocalVaultEnvelopeV1,
  next: LocalSyncedVaultEnvelopeV2,
  before: readonly StoredEncryptedRecord[],
  after: readonly StoredEncryptedRecord[],
  isActive: () => boolean,
) {
  return migrationTransaction(source, async (tx, intent) => {
    if (intent?.cloud.vaultId !== next.vaultId)
      throw new Error("The cloud migration changed.");
    const ownerKey = ownerStorageKey(source);
    const records = tx.objectStore("records");
    const current = await idb<StoredEncryptedRecord[]>(
      records.getAll(ownerRecordRange(ownerKey)),
    );
    const nonces = new Map(
      before.map((record) => [record.itemId, record.envelope.nonce]),
    );
    if (
      current.length !== before.length ||
      current.some(
        (record) => nonces.get(record.itemId) !== record.envelope.nonce,
      )
    )
      throw new Error(
        "Credentials changed during migration. Retry to include the latest changes.",
      );
    if (!isActive())
      throw new Error(
        "The vault locked during migration. Unlock it to continue.",
      );
    const queue = tx.objectStore("syncQueue");
    for (const record of after) {
      records.put(record);
      queue.put({
        ownerKey,
        vaultId: next.vaultId,
        itemId: record.itemId,
        mutationId: crypto.randomUUID(),
        kind: "upsert",
        expectedRevision: 0,
      } satisfies PendingMutation);
    }
    const envelopes = tx.objectStore("envelopes");
    writeOwnerEnvelope(envelopes, next);
    envelopes.delete(ownerMigrationRecoveryKey(source));
    envelopes.delete(migrationRecoveryKey);
    envelopes.delete(ownerMigrationKey(source));
    envelopes.delete(migrationKey);
    envelopes.delete(rememberedUnlockKey);
  });
}

export async function purgeVaultForOwner(owner: VaultOwner): Promise<boolean> {
  const db = await openStore();
  const targetOwnerKey = ownerStorageKey(owner);
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(
        ["envelopes", "records", "syncQueue", "syncState", "attachments"],
        "readwrite",
        {
          durability: "relaxed",
        },
      );
      const envelopes = tx.objectStore("envelopes");
      const owned = envelopes.get(ownerEnvelopeKey(owner));
      const request = envelopes.get("local");
      const remembered = envelopes.get(rememberedUnlockKey);
      const sessionSeal = envelopes.get(sessionUnlockKey);
      const ownedMigration = envelopes.get(ownerMigrationKey(owner));
      const migration = envelopes.get(migrationKey);
      const ownedRecovery = envelopes.get(ownerMigrationRecoveryKey(owner));
      const recovery = envelopes.get(migrationRecoveryKey);
      const storedEmail = envelopes.get(accountEmailKey);
      const storedSession = envelopes.get(accountSessionKey);
      let deleted = false;
      owned.onsuccess = () => {
        if (owned.result) {
          envelopes.delete(ownerEnvelopeKey(owner));
          deleted = true;
        }
      };
      request.onsuccess = () => {
        const existing = request.result as StoredVaultEnvelope | undefined;
        if (existing && sameOwnerIdentity(existing, owner)) {
          envelopes.delete("local");
          envelopes.delete(rememberedUnlockKey);
          envelopes.delete(sessionUnlockKey);
          deleted = true;
        }
      };
      remembered.onsuccess = () => {
        const current = remembered.result as RememberedUnlock | undefined;
        if (current?.ownerKey === targetOwnerKey) {
          envelopes.delete(rememberedUnlockKey);
          deleted = true;
        }
      };
      sessionSeal.onsuccess = () => {
        const current = sessionSeal.result as SessionSealRecord | undefined;
        if (current?.ownerKey === targetOwnerKey) {
          envelopes.delete(sessionUnlockKey);
          deleted = true;
        }
      };
      storedEmail.onsuccess = () => {
        const current = storedEmail.result as StoredAccountEmail | undefined;
        if (current?.ownerKey === targetOwnerKey) {
          envelopes.delete(accountEmailKey);
          deleted = true;
        }
      };
      storedSession.onsuccess = () => {
        const current = storedSession.result as OfflineAccountHint | undefined;
        if (current?.ownerKey === targetOwnerKey) {
          envelopes.delete(accountSessionKey);
          deleted = true;
        }
      };
      ownedMigration.onsuccess = () => {
        if (ownedMigration.result) {
          envelopes.delete(ownerMigrationKey(owner));
          deleted = true;
        }
      };
      migration.onsuccess = () => {
        const pending = migration.result as CloudMigration | undefined;
        if (pending && sameOwnerIdentity(pending.owner, owner)) {
          envelopes.delete(migrationKey);
          deleted = true;
        }
      };
      ownedRecovery.onsuccess = () => {
        if (ownedRecovery.result) {
          envelopes.delete(ownerMigrationRecoveryKey(owner));
          deleted = true;
        }
      };
      recovery.onsuccess = () => {
        const pending = recovery.result as { owner?: VaultOwner } | undefined;
        if (pending?.owner && sameOwnerIdentity(pending.owner, owner)) {
          envelopes.delete(migrationRecoveryKey);
          deleted = true;
        }
      };
      const range = ownerRecordRange(targetOwnerKey);
      for (const name of ["records", "syncQueue", "syncState", "attachments"]) {
        const store = tx.objectStore(name);
        const count = store.count(range);
        count.onsuccess = () => {
          if (count.result > 0) deleted = true;
        };
        store.delete(range);
      }
      tx.oncomplete = () => resolve(deleted);
      tx.onabort = () => reject(tx.error ?? new Error("Vault purge aborted"));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function listEncryptedRecords(
  owner: VaultOwner,
): Promise<StoredEncryptedRecord[]> {
  const db = await openStore();
  const targetOwnerKey = ownerStorageKey(owner);
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction("records", "readonly");
      const store = tx.objectStore("records");
      const range = ownerRecordRange(targetOwnerKey);
      const req = store.getAll(range);
      req.onsuccess = () =>
        resolve((req.result as StoredEncryptedRecord[]) ?? []);
      req.onerror = () => reject(req.error);
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function readEncryptedRecord(
  owner: VaultOwner,
  itemId: string,
): Promise<StoredEncryptedRecord | undefined> {
  const db = await openStore();
  try {
    return await idb(
      db
        .transaction("records")
        .objectStore("records")
        .get([ownerStorageKey(owner), itemId]),
    );
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function commitRecordMutation(
  vault: { owner: VaultOwner; vaultId: string | undefined; keyVersion: number },
  mutation: (
    | {
        kind: "upsert";
        records: readonly StoredEncryptedRecord[];
        editToken?: string;
        expectedNonces?: Map<string, string>;
        attachmentIds?: string[];
        attachmentBlob?: Omit<StoredEncryptedAttachment, "ownerKey">;
      }
    | { kind: "delete"; itemId: string; editToken?: string }
  ) & { removedAttachmentIds?: string[] },
) {
  if (mutation.kind === "upsert" && mutation.records.length === 0) return;
  const ownerKey = ownerStorageKey(vault.owner);
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(
        ["envelopes", "records", "syncQueue", "syncState", "attachments"],
        "readwrite",
        {
          durability: "relaxed",
        },
      );
      const envelopes = tx.objectStore("envelopes");
      const records = tx.objectStore("records");
      const queue = tx.objectStore("syncQueue");
      const attachments = tx.objectStore("attachments");
      let attachmentError: unknown;
      withOwnerEnvelope(envelopes, vault.owner, (stored) => {
        if (
          !stored ||
          stored.issuer !== vault.owner.issuer ||
          stored.subject !== vault.owner.subject ||
          (stored.version === 2
            ? stored.vaultId !== vault.vaultId ||
              stored.keyVersion !== vault.keyVersion
            : vault.vaultId !== undefined)
        ) {
          tx.abort();
          return;
        }

        function enqueue(itemId: string) {
          if (vault.vaultId === undefined) return;
          const key = [ownerKey, itemId];
          const previous = queue.get(key);
          const remote = tx.objectStore("syncState").get(key);
          remote.onsuccess = () => {
            const candidate = previous.result as PendingMutation | undefined;
            const dirty = candidate?.vaultId === vault.vaultId ? candidate : undefined;
            const version = remote.result as RemoteItem | undefined;
            const pending: PendingMutation = {
              ...dirty,
              ownerKey,
              vaultId: vault.vaultId!,
              itemId,
              mutationId: crypto.randomUUID(),
              kind: mutation.kind,
              expectedRevision:
                dirty && dirty.vaultId === vault.vaultId
                  ? (dirty.expectedRevision ?? 0)
                  : version && version.vaultId === vault.vaultId
                    ? version.change.revision
                    : 0,
            };
            if (mutation.kind === "upsert" && mutation.attachmentIds) {
              pending.attachmentIds = mutation.attachmentIds;
              const staged = [...(dirty?.stagedAttachmentIds ?? [])];
              if (mutation.attachmentBlob) staged.push(mutation.attachmentBlob.attachmentId);
              pending.stagedAttachmentIds = [...new Set(staged)].filter((id) => mutation.attachmentIds!.includes(id));
              delete pending.attachmentExpired;
            }
            if (mutation.kind === "delete") {
              delete pending.attachmentIds;
              delete pending.stagedAttachmentIds;
              delete pending.attachmentExpired;
            }
            if (pending.removedAttachmentIds?.length || mutation.removedAttachmentIds?.length) {
              pending.removedAttachmentIds = [...new Set([
                ...(dirty?.removedAttachmentIds ?? []),
                ...(mutation.removedAttachmentIds ?? []),
              ])].filter((id) => !pending.attachmentIds?.includes(id)).slice(0, 70);
            }
            queue.put(pending);
          };
        }

        function commitUpsertRecords(upsertRecords: readonly StoredEncryptedRecord[]) {
          for (const record of upsertRecords) {
            records.put(record);
            enqueue(record.itemId);
          }
          if (stored?.version === 2) {
            writeOwnerEnvelope(envelopes, {
              ...stored,
              recordEncryptionCount:
                (stored.recordEncryptionCount ?? 0) + upsertRecords.length,
            });
          }
        }

        function write() {
          for (const id of mutation.removedAttachmentIds ?? []) {
            attachments.delete([ownerKey, id]);
          }
          if (mutation.kind === "delete") {
            records.delete([ownerKey, mutation.itemId]);
            enqueue(mutation.itemId);
            return;
          }
          const upsertRecords = mutation.records;
          if (mutation.attachmentBlob) {
            stageEncryptedAttachmentBlobInTx(
              attachments,
              ownerKey,
              mutation.attachmentBlob,
              DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES,
              () => commitUpsertRecords(upsertRecords),
              (error) => {
                attachmentError = error;
                try {
                  tx.abort();
                } catch {
                  // IndexedDB may already be aborting this transaction.
                }
              },
            );
            return;
          }
          commitUpsertRecords(upsertRecords);
        }

        if (mutation.kind === "upsert" && mutation.expectedNonces) {
          const expected = mutation.expectedNonces;
          let remaining = mutation.records.length;
          for (const { itemId } of mutation.records) {
            const existing = records.get([ownerKey, itemId]);
            existing.onsuccess = () => {
              const record = existing.result as
                StoredEncryptedRecord | undefined;
              if (record?.envelope.nonce !== expected.get(itemId)) {
                tx.abort();
                return;
              }
              if (--remaining === 0) write();
            };
          }
        } else if (
          mutation.kind === "delete" ||
          mutation.editToken !== undefined
        ) {
          const itemId =
            mutation.kind === "delete"
              ? mutation.itemId
              : mutation.records[0]!.itemId;
          const existing = records.get([ownerKey, itemId]);
          existing.onsuccess = () => {
            const record = existing.result as StoredEncryptedRecord | undefined;
            if (
              mutation.editToken !== undefined &&
              record?.envelope.nonce !== mutation.editToken
            ) {
              tx.abort();
              return;
            }
            if (record) write();
          };
        } else write();
      });
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(
          attachmentError ?? tx.error ??
            new Error("The local vault changed before the record update."),
        );
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

type RemoteItem = {
  ownerKey: string;
  itemId: string;
  vaultId: string;
  change: SyncChange;
  record?: StoredEncryptedRecord;
};

export type SyncCheckpoint = {
  ownerKey: string;
  itemId: "";
  vaultId: string;
  cursor?: string;
  knownHead: number;
  appliedSequence: number;
  blocked?: boolean;
  failedAt?: number;
  acknowledged?: SyncChange[];
};

export type ValidatedChange = {
  change: SyncChange;
  record?: StoredEncryptedRecord;
};

function sameChange(a: SyncChange, b: SyncChange) {
  return (
    a.sequence === b.sequence &&
    a.itemId === b.itemId &&
    a.revision === b.revision &&
    (a.kind !== "upsert"
      ? b.kind !== "upsert"
      : b.kind === "upsert" &&
        a.keyVersion === b.keyVersion &&
        a.clientRevision === b.clientRevision &&
        a.envelope.nonce === b.envelope.nonce &&
        a.envelope.ciphertext === b.envelope.ciphertext)
  );
}

function idb<T>(request: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function withSyncStores<T>(
  vault: SyncVault,
  action: (stores: {
    ownerKey: string;
    records: IDBObjectStore;
    queue: IDBObjectStore;
    sync: IDBObjectStore;
    state: SyncCheckpoint | undefined;
    envelope: LocalSyncedVaultEnvelopeV2;
    envelopes: IDBObjectStore;
  }) => Promise<T>,
  mode: IDBTransactionMode = "readwrite",
): Promise<T> {
  const db = await openStore();
  const ownerKey = ownerStorageKey(vault.owner);
  try {
    const tx = db.transaction(
      ["envelopes", "records", "syncQueue", "syncState"],
      mode,
      { durability: "relaxed" },
    );
    const done = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Vault synchronization aborted."));
    });
    // A failed request can abort before the operation reaches its final await.
    void done.catch(() => {});
    try {
      const sync = tx.objectStore("syncState");
      const envelopes = tx.objectStore("envelopes");
      const [stored, state] = await Promise.all([
        readOwnerEnvelopeAsync(envelopes, vault.owner),
        idb<SyncCheckpoint | undefined>(sync.get([ownerKey, ""])),
      ]);
      if (
        stored?.version !== 2 ||
        stored.subject !== vault.owner.subject ||
        stored.issuer !== vault.owner.issuer ||
        stored.vaultId !== vault.vaultId ||
        stored.keyVersion !== vault.keyVersion
      ) {
        throw new Error("The local vault changed before synchronization.");
      }
      const result = await action({
        ownerKey,
        records: tx.objectStore("records"),
        queue: tx.objectStore("syncQueue"),
        sync,
        state: state?.vaultId === vault.vaultId ? state : undefined,
        envelope: stored,
        envelopes,
      });
      await done;
      return result;
    } catch (error) {
      try {
        tx.abort();
      } catch {
        /* The database already ended this transaction. */
      }
      throw error;
    }
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export function initializeSync(vault: SyncVault) {
  return withSyncStores(
    vault,
    async ({ ownerKey, records, queue, sync, state }) => {
      if (state) return state;
      const range = ownerRecordRange(ownerKey);
      const [keys, pending] = await Promise.all([
        idb<IDBValidKey[]>(records.getAllKeys(range)),
        idb<PendingMutation[]>(queue.getAll(range)),
      ]);
      const queued = new Set(
        pending
          .filter((item) => item.vaultId === vault.vaultId)
          .map((item) => item.itemId),
      );
      for (const [, itemId] of keys as [string, string][]) {
        if (queued.has(itemId)) continue;
        queue.put({
          ownerKey,
          itemId,
          vaultId: vault.vaultId,
          mutationId: crypto.randomUUID(),
          kind: "upsert",
          expectedRevision: 0,
        } satisfies PendingMutation);
      }
      const initial: SyncCheckpoint = {
        ownerKey,
        itemId: "",
        vaultId: vault.vaultId,
        knownHead: 0,
        appliedSequence: 0,
      };
      sync.put(initial);
      return initial;
    },
  );
}

export function readVaultRotationSnapshot(vault: SyncVault) {
  return withSyncStores(vault, async ({ ownerKey, records, queue, state }) => {
    if (!state?.cursor || state.blocked || state.knownHead !== state.appliedSequence)
      return;
    const range = ownerRecordRange(ownerKey);
    const [snapshot, pending] = await Promise.all([
      idb<StoredEncryptedRecord[]>(records.getAll(range)),
      idb<PendingMutation[]>(queue.getAll(range)),
    ]);
    if (pending.some((item) => item.vaultId === vault.vaultId)) return;
    return { cursor: state.cursor, records: snapshot };
  }, "readonly");
}

export function readSyncQueue(vault: SyncVault) {
  return withSyncStores(
    vault,
    async ({ ownerKey, queue }) =>
      (
        await idb<PendingMutation[]>(queue.getAll(ownerRecordRange(ownerKey)))
      ).filter((item) => item.vaultId === vault.vaultId),
    "readonly",
  );
}

export type SyncMutationOutcome =
  | { ack: SyncAck; record?: StoredEncryptedRecord }
  | { attachmentExpired: true }
  | { conflictRevision: number };

export function freezeSyncMutations(
  vault: SyncVault,
  itemIds: readonly string[],
): Promise<SyncMutation[]> {
  if (itemIds.length === 0) return Promise.resolve([]);
  return withSyncStores(vault, async ({ ownerKey, queue, sync, records }) => {
    const loaded = await Promise.all(
      itemIds.map(async (itemId) => {
        const key = [ownerKey, itemId];
        const [pending, remote, record] = await Promise.all([
          idb<PendingMutation | undefined>(queue.get(key)),
          idb<RemoteItem | undefined>(sync.get(key)),
          idb<StoredEncryptedRecord | undefined>(records.get(key)),
        ]);
        return { itemId, key, pending, remote, record };
      }),
    );
    const nowSeconds = Math.floor(Date.now() / 1000);
    const flights: SyncMutation[] = [];
    for (const { itemId, key, pending, remote, record } of loaded) {
      if (!pending || pending.vaultId !== vault.vaultId) continue;
      if (pending.flight) {
        flights.push(pending.flight);
        continue;
      }
      if (pending.conflictRevision !== undefined || pending.attachmentExpired) continue;
      const expectedRevision = pending.expectedRevision ?? 0;
      const revision =
        remote?.vaultId === vault.vaultId ? remote.change.revision : 0;
      // A retained server deletion fence can be absent from a complete snapshot.
      if (revision && revision !== expectedRevision) {
        queue.put({ ...pending, conflictRevision: revision });
        continue;
      }
      if (pending.kind === "delete" && expectedRevision === 0 && !pending.removedAttachmentIds?.length) {
        queue.delete(key);
        continue;
      }
      const base = {
        vaultId: vault.vaultId,
        keyVersion: vault.keyVersion,
        itemId,
        mutationId: pending.mutationId,
        expectedRevision,
        submittedAt: nowSeconds,
        ...(pending.removedAttachmentIds?.length ? { removedAttachmentIds: pending.removedAttachmentIds } : {}),
      };
      if (pending.kind === "upsert" && !record)
        throw new Error("Missing local sync record.");
      if (
        record &&
        pending.kind === "upsert" &&
        record.keyVersion !== vault.keyVersion
      )
        throw new Error("Local sync record uses another key version.");
      const flight: SyncMutation =
        pending.kind === "delete"
          ? { ...base, kind: "delete" }
          : {
              ...base,
              kind: "upsert",
              clientRevision: record!.revision,
              envelope: record!.envelope,
              ...(pending.attachmentIds ? { attachmentIds: pending.attachmentIds } : {}),
              ...(pending.stagedAttachmentIds?.length ? { stagedAttachmentIds: pending.stagedAttachmentIds } : {}),
              ...(record!.requiredReaderVersion === 2
                ? { requiredReaderVersion: 2 as const }
                : {}),
            };
      queue.put({ ...pending, flight });
      flights.push(flight);
    }
    return flights;
  });
}

export async function freezeSyncMutation(vault: SyncVault, itemId: string) {
  return (await freezeSyncMutations(vault, [itemId]))[0];
}

export function completeSyncMutations(
  vault: SyncVault,
  entries: ReadonlyArray<{ flight: SyncMutation; outcome: SyncMutationOutcome }>,
): Promise<{ recordsChanged: boolean }> {
  if (entries.length === 0) return Promise.resolve({ recordsChanged: false });
  return withSyncStores(
    vault,
    async ({ ownerKey, queue, records, sync, state }) => {
      const loaded = await Promise.all(
        entries.map(async ({ flight, outcome }) => {
          const key = [ownerKey, flight.itemId];
          const [pending, remote] = await Promise.all([
            idb<PendingMutation | undefined>(queue.get(key)),
            idb<RemoteItem | undefined>(sync.get(key)),
          ]);
          return { flight, outcome, key, pending, remote };
        }),
      );
      let nextState = state;
      let stateDirty = false;
      let recordsChanged = false;
      const nowSeconds = Math.floor(Date.now() / 1000);
      for (const { flight, outcome, key, pending, remote } of loaded) {
        if (pending?.flight?.mutationId !== flight.mutationId || !nextState)
          throw new Error("The queued sync mutation changed.");
        const { flight: _frozen, ...dirty } = pending;
        void _frozen;
        if ("attachmentExpired" in outcome) {
          queue.put(pending.mutationId === flight.mutationId
            ? { ...dirty, attachmentExpired: true }
            : dirty);
          continue;
        }
        if ("conflictRevision" in outcome) {
          queue.put({
            ...dirty,
            conflictRevision: outcome.conflictRevision,
            needsPull: true,
          });
          continue;
        }
        const common = {
          itemId: flight.itemId,
          revision: outcome.ack.revision,
          sequence: outcome.ack.sequence,
        };
        const change: SyncChange =
          flight.kind === "delete"
            ? {
                ...common,
                kind: "delete",
                deletedAt: nowSeconds,
              }
            : {
                ...common,
                kind: "upsert",
                keyVersion: flight.keyVersion,
                clientRevision: flight.clientRevision,
                envelope: flight.envelope,
              };
        const later =
          remote?.vaultId === vault.vaultId &&
          remote.change.sequence > common.sequence;
        if (
          common.sequence <= nextState.appliedSequence &&
          !later &&
          (!remote || !sameChange(remote.change, change))
        )
          throw new Error("sync_rollback");
        if (!later) {
          sync.put({
            ownerKey,
            itemId: flight.itemId,
            vaultId: vault.vaultId,
            change,
            ...(outcome.record ? { record: outcome.record } : {}),
          } satisfies RemoteItem);
        }
        nextState = {
          ...nextState,
          knownHead: Math.max(nextState.knownHead, outcome.ack.sequence),
          acknowledged:
            common.sequence > nextState.appliedSequence
              ? [...(nextState.acknowledged ?? []), change]
              : (nextState.acknowledged ?? []),
        };
        stateDirty = true;
        if (pending.mutationId === flight.mutationId) {
          queue.delete(key);
          if (later) {
            recordsChanged = true;
            if (remote.record) records.put(remote.record);
            else records.delete(key);
          }
        } else queue.put({ ...dirty, expectedRevision: outcome.ack.revision });
      }
      if (stateDirty && nextState) sync.put(nextState);
      return { recordsChanged };
    },
  );
}

export async function completeSyncMutation(
  vault: SyncVault,
  flight: SyncMutation,
  outcome: SyncMutationOutcome,
) {
  await completeSyncMutations(vault, [{ flight, outcome }]);
}

export function applySyncChanges(
  vault: SyncVault,
  incoming: readonly ValidatedChange[],
  next: {
    cursor: string;
    knownHead: number;
    appliedSequence: number;
    snapshot: boolean;
    complete: boolean;
  },
): Promise<boolean> {
  return withSyncStores(
    vault,
    async ({ ownerKey, queue, records, sync, state }) => {
      if (!state || state.blocked)
        throw new Error("Vault synchronization is paused.");
      const acknowledged = state.acknowledged ?? [];
      if (acknowledged.length) {
        if (next.snapshot) {
          const byItem = new Map(
            incoming.map(({ change }) => [change.itemId, change]),
          );
          const latest = new Map<string, SyncChange>();
          for (const change of acknowledged) {
            if ((latest.get(change.itemId)?.sequence ?? 0) < change.sequence)
              latest.set(change.itemId, change);
          }
          for (const [itemId, witness] of latest) {
            const current = byItem.get(itemId);
            if (!current) {
              if (witness.kind === "delete") continue;
              throw new Error("sync_rollback");
            }
            if (
              !sameChange(current, witness) &&
              (current.sequence <= witness.sequence ||
                current.revision <= witness.revision)
            )
              throw new Error("sync_rollback");
          }
        } else {
          const page = new Map(
            incoming.map(({ change }) => [change.sequence, change]),
          );
          for (const witness of acknowledged) {
            if (witness.sequence > next.appliedSequence) continue;
            const seen = page.get(witness.sequence);
            if (!seen || !sameChange(seen, witness))
              throw new Error("sync_rollback");
          }
        }
      }
      const range = ownerRecordRange(ownerKey);
      const dirty = new Map(
        (await idb<PendingMutation[]>(queue.getAll(range)))
          .filter((item) => item.vaultId === vault.vaultId)
          .map((item) => [item.itemId, item]),
      );
      let recordsChanged = false;
      const inSnapshot = new Set(incoming.map(({ change }) => change.itemId));
      if (next.snapshot) {
        const keys = (await idb<IDBValidKey[]>(sync.getAllKeys(range))) as [
          string,
          string,
        ][];
        for (const key of keys) {
          const itemId = key[1];
          if (!itemId || inSnapshot.has(itemId)) continue;
          sync.delete(key);
          if (!dirty.has(itemId)) {
            records.delete(key);
            recordsChanged = true;
          }
        }
      }
      const priors = await Promise.all(
        incoming.map(({ change }) =>
          idb<RemoteItem | undefined>(sync.get([ownerKey, change.itemId])),
        ),
      );
      for (let i = 0; i < incoming.length; i++) {
        const entry = incoming[i]!;
        const { change } = entry;
        const key = [ownerKey, change.itemId];
        const prior = priors[i];
        if (prior?.vaultId === vault.vaultId) {
          if (!next.snapshot && prior.change.sequence > change.sequence)
            continue;
          if (
            prior.change.revision > change.revision ||
            prior.change.sequence > change.sequence ||
            (prior.change.sequence < change.sequence &&
              prior.change.revision === change.revision) ||
            (prior.change.sequence === change.sequence &&
              !sameChange(prior.change, change))
          )
            throw new Error("sync_rollback");
          if (
            sameChange(prior.change, change) &&
            (dirty.has(change.itemId) ||
              Boolean(entry.record) === Boolean(prior.record))
          ) {
            continue;
          }
        }
        sync.put({
          ...entry,
          ownerKey,
          itemId: change.itemId,
          vaultId: vault.vaultId,
        } satisfies RemoteItem);
        if (dirty.has(change.itemId)) continue;
        recordsChanged = true;
        if (entry.record) records.put(entry.record);
        else records.delete(key);
      }
      if (next.complete) {
        for (const [itemId, pending] of dirty) {
          if (!pending.needsPull) continue;
          const remote = await idb<RemoteItem | undefined>(
            sync.get([ownerKey, itemId]),
          );
          const revision =
            remote?.vaultId === vault.vaultId ? remote.change.revision : 0;
          queue.put({
            ...pending,
            needsPull: false,
            conflictRevision: Math.max(pending.conflictRevision ?? 0, revision),
          });
        }
      }
      sync.put({
        ...state,
        cursor: next.cursor,
        knownHead: Math.max(state.knownHead, next.knownHead),
        appliedSequence: next.appliedSequence,
        acknowledged: acknowledged.filter(
          (change) => change.sequence > next.appliedSequence,
        ),
      } satisfies SyncCheckpoint);
      return recordsChanged;
    },
  );
}

export function readSyncFailure(vault: SyncVault) {
  return withSyncStores(vault, async ({ state }) => state?.failedAt, "readonly");
}

export function recordSyncOutcome(vault: SyncVault, failed: boolean) {
  return withSyncStores(vault, async ({ state, sync }) => {
    if (!state || Boolean(state.failedAt) === Boolean(failed || state.blocked)) return false;
    const next = { ...state };
    if (failed || state.blocked) next.failedAt = Date.now();
    else delete next.failedAt;
    sync.put(next);
    return true;
  });
}

export function pauseSync(vault: SyncVault) {
  return withSyncStores(vault, async ({ state, sync }) => {
    if (state) sync.put({ ...state, blocked: true });
  });
}

export function syncConflicts(vault: SyncVault) {
  return withSyncStores(
    vault,
    async ({ ownerKey, records, queue, sync, state }) => {
      const pending = (
        await idb<PendingMutation[]>(queue.getAll(ownerRecordRange(ownerKey)))
      ).filter((item) => item.vaultId === vault.vaultId);
      const conflicts = await Promise.all(
        pending
          .filter(
            (item) => item.conflictRevision !== undefined && !item.needsPull,
          )
          .map(async (item) => {
            const key = [ownerKey, item.itemId];
            const [local, remote] = await Promise.all([
              idb<StoredEncryptedRecord | undefined>(records.get(key)),
              idb<RemoteItem | undefined>(sync.get(key)),
            ]);
            return {
              itemId: item.itemId,
              mutationId: item.mutationId,
              local,
              cloudRevision: Math.max(
                item.conflictRevision ?? 0,
                remote?.vaultId === vault.vaultId ? remote.change.revision : 0,
              ),
              remote:
                remote?.vaultId === vault.vaultId ? remote.record : undefined,
            };
          }),
      );
      return {
        pending: pending.length,
        conflicts,
        blocked: state?.blocked ?? false,
        ready: Boolean(state?.cursor),
      };
    },
    "readonly",
  );
}

export function resolveSyncConflict(
  vault: SyncVault,
  itemId: string,
  mutationId: string,
  cloudRevision: number,
  choice:
    | "local"
    | "cloud"
    | {
        copy: StoredEncryptedRecord;
        sourceNonce: string;
        afterDeletion?: true;
      },
) {
  return withSyncStores(
    vault,
    async ({ ownerKey, records, queue, sync, state, envelope, envelopes }) => {
      const key = [ownerKey, itemId];
      const [pending, remote] = await Promise.all([
        idb<PendingMutation | undefined>(queue.get(key)),
        idb<RemoteItem | undefined>(sync.get(key)),
      ]);
      if (
        !state ||
        state.blocked ||
        pending?.vaultId !== vault.vaultId ||
        pending.mutationId !== mutationId ||
        pending.conflictRevision === undefined ||
        pending.needsPull
      )
        throw new Error(
          "The sync conflict changed. Refresh the vault and try again.",
        );
      const current = remote?.vaultId === vault.vaultId ? remote : undefined;
      if (
        cloudRevision !==
        Math.max(current?.change.revision ?? 0, pending.conflictRevision)
      )
        throw new Error(
          "The cloud credential changed. Review the conflict again.",
        );
      if (typeof choice !== "string") {
        const local = await idb<StoredEncryptedRecord | undefined>(
          records.get(key),
        );
        if (
          local?.envelope.nonce !== choice.sourceNonce ||
          (!current?.record && !choice.afterDeletion) ||
          (current?.record && choice.afterDeletion)
        )
          throw new Error("The conflict changed. Review both versions again.");
        records.add(choice.copy);
        queue.add({
          ownerKey,
          itemId: choice.copy.itemId,
          vaultId: vault.vaultId,
          kind: "upsert",
          mutationId: crypto.randomUUID(),
          expectedRevision: 0,
        } satisfies PendingMutation);
        writeOwnerEnvelope(envelopes, {
          ...envelope,
          recordEncryptionCount: (envelope.recordEncryptionCount ?? 0) + 1,
        });
      }
      if (
        choice !== "local" ||
        (pending.kind === "delete" && !current?.record)
      ) {
        if (current?.record) records.put(current.record);
        else records.delete(key);
        queue.delete(key);
      } else {
        queue.put({
          ownerKey,
          itemId,
          vaultId: vault.vaultId,
          kind: pending.kind,
          mutationId: crypto.randomUUID(),
          expectedRevision: Math.max(
            current?.change.revision ?? 0,
            pending.conflictRevision,
          ),
          ...(pending.attachmentIds ? { attachmentIds: pending.attachmentIds } : {}),
          ...(pending.stagedAttachmentIds ? { stagedAttachmentIds: pending.stagedAttachmentIds } : {}),
          ...(pending.removedAttachmentIds ? { removedAttachmentIds: pending.removedAttachmentIds } : {}),
        } satisfies PendingMutation);
      }
    },
  );
}

export async function commitVaultKeyRotation(
  previous: LocalSyncedVaultEnvelopeV2,
  next: LocalSyncedVaultEnvelopeV2,
  rotatedRecords: readonly StoredEncryptedRecord[],
): Promise<void> {
  const db = await openStore();
  const ownerKey = ownerStorageKey(previous);
  const range = ownerRecordRange(ownerKey);
  try {
    const tx = db.transaction(
      ["envelopes", "records", "syncQueue", "syncState"],
      "readwrite",
      { durability: "relaxed" },
    );
    const done = new Promise<void>((resolve, reject) => {
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Vault key rotation commit aborted."));
    });
    void done.catch(() => {});
    try {
      const envelopes = tx.objectStore("envelopes");
      const stored = await readOwnerEnvelopeAsync(envelopes, previous);
      if (
        stored?.version !== 2 ||
        stored.issuer !== previous.issuer ||
        stored.subject !== previous.subject ||
        stored.vaultId !== previous.vaultId ||
        stored.keyVersion !== previous.keyVersion
      ) {
        throw new Error(
          "The local vault changed before key rotation committed.",
        );
      }
      const records = tx.objectStore("records");
      const syncState = tx.objectStore("syncState");
      records.delete(range);
      tx.objectStore("syncQueue").delete(range);
      syncState.delete(range);
      for (const record of rotatedRecords) {
        records.put(record);
        syncState.put({
          ownerKey,
          itemId: record.itemId,
          vaultId: next.vaultId,
          change: {
            kind: "upsert",
            itemId: record.itemId,
            revision: 1,
            sequence: 1,
            keyVersion: next.keyVersion,
            clientRevision: record.revision,
            envelope: record.envelope,
          },
          record,
        } satisfies RemoteItem);
      }
      syncState.put({
        ownerKey,
        itemId: "",
        vaultId: next.vaultId,
        knownHead: 0,
        appliedSequence: 0,
      } satisfies SyncCheckpoint);
      envelopes.delete(rememberedUnlockKey);
      envelopes.delete(sessionUnlockKey);
      writeOwnerEnvelope(envelopes, next);
      await done;
    } catch (error) {
      try {
        tx.abort();
      } catch {
        /* Already aborted. */
      }
      throw error;
    }
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export type StoredEncryptedAttachment = {
  ownerKey: string;
  vaultId: string;
  attachmentId: string;
  ciphertextBytes: number;
  ciphertextSha256: string;
  bytes: Uint8Array;
  cloudCommitted: boolean;
  updatedAt: string;
};

export type AttachmentQuotaSummary = {
  usedBytes: number;
  quotaBytes: number;
  maxFileBytes: number;
  attachmentCount: number;
};

export function sumOwnerAttachmentsInTx(
  store: IDBObjectStore,
  ownerKey: string,
  excludeAttachmentId: string | undefined,
  onDone: (totals: { usedBytes: number; attachmentCount: number }) => void,
  onError?: (error: unknown) => void,
): void {
  let usedBytes = 0;
  let attachmentCount = 0;
  const req = store.openCursor(ownerRecordRange(ownerKey));
  req.onsuccess = () => {
    const cursor = req.result;
    if (!cursor) {
      onDone({ usedBytes, attachmentCount });
      return;
    }
    const entry = cursor.value as StoredEncryptedAttachment;
    if (entry.attachmentId !== excludeAttachmentId) {
      usedBytes += entry.ciphertextBytes || entry.bytes.byteLength;
      attachmentCount += 1;
    }
    cursor.continue();
  };
  req.onerror = () => {
    onError?.(req.error ?? new Error("Could not measure attachment quota."));
  };
}

export function stageEncryptedAttachmentBlobInTx(
  store: IDBObjectStore,
  ownerKey: string,
  input: Omit<StoredEncryptedAttachment, "ownerKey">,
  quotaBytes: number,
  onStaged: (summary: AttachmentQuotaSummary) => void,
  onError: (error: unknown) => void,
): void {
  sumOwnerAttachmentsInTx(
    store,
    ownerKey,
    input.attachmentId,
    ({ usedBytes: othersBytes, attachmentCount: othersCount }) => {
      const usedBytes = othersBytes + input.ciphertextBytes;
      if (usedBytes > quotaBytes) {
        onError(
          new Error("Attachment exceeds your 100 MB vault storage quota."),
        );
        return;
      }
      const putReq = store.put({
        ...input,
        ownerKey,
      } satisfies StoredEncryptedAttachment);
      putReq.onsuccess = () =>
        onStaged({
          usedBytes,
          quotaBytes,
          maxFileBytes: MAX_ATTACHMENT_PLAINTEXT_BYTES,
          attachmentCount: othersCount + 1,
        });
      putReq.onerror = () =>
        onError(putReq.error ?? new Error("Could not stage attachment blob."));
    },
    onError,
  );
}

export async function getLocalAttachmentQuota(
  owner: VaultOwner,
  quotaBytes = DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES,
): Promise<AttachmentQuotaSummary> {
  const db = await openStore();
  const targetOwnerKey = ownerStorageKey(owner);
  try {
    const tx = db.transaction("attachments", "readonly");
    const store = tx.objectStore("attachments");
    const totals = await new Promise<{
      usedBytes: number;
      attachmentCount: number;
    }>((resolve, reject) => {
      sumOwnerAttachmentsInTx(store, targetOwnerKey, undefined, resolve, reject);
    });
    return {
      usedBytes: totals.usedBytes,
      quotaBytes,
      maxFileBytes: MAX_ATTACHMENT_PLAINTEXT_BYTES,
      attachmentCount: totals.attachmentCount,
    };
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function saveEncryptedAttachmentBlob(
  owner: VaultOwner,
  input: Omit<StoredEncryptedAttachment, "ownerKey">,
  quotaBytes = DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES,
): Promise<AttachmentQuotaSummary> {
  const db = await openStore();
  try {
    return await new Promise<AttachmentQuotaSummary>((resolve, reject) => {
      const tx = db.transaction("attachments", "readwrite", {
        durability: "relaxed",
      });
      let summary: AttachmentQuotaSummary | undefined;
      let stageError: unknown;
      tx.oncomplete = () =>
        summary
          ? resolve(summary)
          : reject(new Error("Attachment save did not complete."));
      tx.onabort = () =>
        reject(stageError ?? tx.error ?? new Error("Attachment save aborted."));
      stageEncryptedAttachmentBlobInTx(
        tx.objectStore("attachments"),
        ownerStorageKey(owner),
        input,
        quotaBytes,
        (result) => {
          summary = result;
        },
        (error) => {
          stageError = error;
          try {
            tx.abort();
          } catch {
            // Transaction may already be aborting.
          }
        },
      );
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function readEncryptedAttachmentBlob(
  owner: VaultOwner,
  attachmentId: string,
): Promise<StoredEncryptedAttachment | undefined> {
  const db = await openStore();
  try {
    return await idb<StoredEncryptedAttachment | undefined>(
      db
        .transaction("attachments", "readonly")
        .objectStore("attachments")
        .get([ownerStorageKey(owner), attachmentId]),
    );
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}

export async function deleteEncryptedAttachmentBlob(
  owner: VaultOwner,
  attachmentId: string,
): Promise<void> {
  const db = await openStore();
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction("attachments", "readwrite", {
        durability: "relaxed",
      });
      tx.objectStore("attachments").delete([
        ownerStorageKey(owner),
        attachmentId,
      ]);
      tx.oncomplete = () => resolve();
      tx.onabort = () =>
        reject(tx.error ?? new Error("Attachment delete aborted."));
    });
  } finally {
    // PERF-13: Pooled IndexedDB connection stays open until onversionchange/onclose.
  }
}
