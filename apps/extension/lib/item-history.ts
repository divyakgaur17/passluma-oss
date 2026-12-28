import {
  fromBase64Url,
  toBase64Url,
  utf8Bytes,
  validateVaultRecordPlaintext,
  isVaultItemRecord,
  type VaultItemPlaintext,
} from "@passluma/crypto";
import { browser } from "wxt/browser";
import { z } from "zod";

export const ITEM_REVISION_REASONS = [
  "edit",
  "password_change",
  "restore",
  "merge",
] as const;
export type ItemRevisionReason = (typeof ITEM_REVISION_REASONS)[number];

export const ITEM_USAGE_EVENTS = [
  "autofill_login",
  "autofill_totp",
  "autofill_card",
  "autofill_identity",
  "use_passkey",
  "copy_password",
  "copy_username",
  "copy_totp",
  "copy_secret",
] as const;
export type ItemUsageEvent = (typeof ITEM_USAGE_EVENTS)[number];

export type ItemRevisionEntry = {
  revisionId: string;
  savedAt: string;
  reason: ItemRevisionReason;
  changedFields: string[];
  previousPassword?: string;
  snapshot: VaultItemPlaintext;
};

export type ItemUsageRecord = {
  lastUsedAt: string;
  lastEvent: ItemUsageEvent;
  useCount?: number | undefined;
};

const MAX_HARD_RETENTION = 50;

const revisionEntrySchema = z.object({
  revisionId: z.uuid(),
  savedAt: z.string().min(1).max(64),
  reason: z.enum(ITEM_REVISION_REASONS),
  changedFields: z.array(z.string().min(1).max(64)).max(32),
  previousPassword: z.string().max(4096).optional(),
  snapshot: z.unknown(),
});

const revisionListSchema = z.array(revisionEntrySchema).max(MAX_HARD_RETENTION);

const usageMapSchema = z.record(
  z.string().min(1).max(128),
  z.object({
    lastUsedAt: z.string().min(1).max(64),
    lastEvent: z.enum(ITEM_USAGE_EVENTS),
    useCount: z.number().int().nonnegative().max(1_000_000).optional(),
  }),
);

type SealedBox = { nonce: string; ciphertext: string };

const historyOwnerPrefix = (owner: string) =>
  `passluma.item-history.v1:${encodeURIComponent(owner)}:`;
const historyStorageKey = (
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId: string,
) =>
  historyOwnerPrefix(owner) + JSON.stringify([vaultId, keyVersion, itemId]);

const usageOwnerPrefix = (owner: string) =>
  `passluma.item-usage.v1:${encodeURIComponent(owner)}:`;
const usageStorageKey = (owner: string, vaultId: string, keyVersion: number) =>
  usageOwnerPrefix(owner) + JSON.stringify([vaultId, keyVersion]);

async function sealJson(
  key: CryptoKey,
  context: string,
  value: unknown,
): Promise<SealedBox> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const clear = utf8Bytes(JSON.stringify(value));
  try {
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: nonce, additionalData: utf8Bytes(context) },
      key,
      clear,
    );
    return {
      nonce: toBase64Url(nonce),
      ciphertext: toBase64Url(new Uint8Array(ciphertext)),
    };
  } finally {
    clear.fill(0);
  }
}

async function unsealJson(
  key: CryptoKey,
  context: string,
  box: SealedBox,
): Promise<unknown> {
  const clear = new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(box.nonce, 12),
        additionalData: utf8Bytes(context),
      },
      key,
      fromBase64Url(box.ciphertext),
    ),
  );
  try {
    return JSON.parse(new TextDecoder().decode(clear));
  } finally {
    clear.fill(0);
  }
}

export function diffChangedFields(
  previous: VaultItemPlaintext,
  next: VaultItemPlaintext,
): string[] {
  const ignored = new Set([
    "updatedAt",
    "createdAt",
    "lastUsedAt",
    "passwordChangedAt",
    "passwordHistory",
    "schema",
    "type",
  ]);
  const prevObj = previous as Record<string, unknown>;
  const nextObj = next as Record<string, unknown>;
  const keys = new Set([...Object.keys(prevObj), ...Object.keys(nextObj)]);
  const changed: string[] = [];
  for (const key of keys) {
    if (ignored.has(key)) continue;
    if (JSON.stringify(prevObj[key]) !== JSON.stringify(nextObj[key])) {
      changed.push(key);
    }
  }
  return changed.slice(0, 32);
}

export async function readItemRevisions(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId: string,
): Promise<ItemRevisionEntry[]> {
  const storageKey = historyStorageKey(owner, vaultId, keyVersion, itemId);
  const stored = (await browser.storage.local.get(storageKey))[storageKey] as
    | SealedBox
    | undefined;
  if (!stored) return [];
  const raw = revisionListSchema.parse(
    await unsealJson(key, storageKey, stored),
  );
  const entries: ItemRevisionEntry[] = [];
  for (const item of raw) {
    const validated = validateVaultRecordPlaintext(item.snapshot);
    if (!isVaultItemRecord(validated)) continue;
    entries.push({
      revisionId: item.revisionId,
      savedAt: item.savedAt,
      reason: item.reason,
      changedFields: item.changedFields,
      ...(item.previousPassword !== undefined
        ? { previousPassword: item.previousPassword }
        : {}),
      snapshot: validated,
    });
  }
  return entries;
}

export async function recordItemRevision(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId: string,
  previous: VaultItemPlaintext,
  next: VaultItemPlaintext,
  options: {
    retentionLimit: number;
    reason?: ItemRevisionReason;
    now?: string;
  },
): Promise<ItemRevisionEntry[]> {
  const limit = Math.max(
    0,
    Math.min(MAX_HARD_RETENTION, Math.floor(options.retentionLimit)),
  );
  if (limit === 0) return [];

  const changedFields = diffChangedFields(previous, next);
  if (changedFields.length === 0) {
    return readItemRevisions(key, owner, vaultId, keyVersion, itemId);
  }

  const passwordChanged =
    previous.schema === 1 &&
    next.schema === 1 &&
    Boolean(previous.password) &&
    previous.password !== next.password;
  const reason: ItemRevisionReason =
    options.reason ?? (passwordChanged ? "password_change" : "edit");

  const existing = await readItemRevisions(
    key,
    owner,
    vaultId,
    keyVersion,
    itemId,
  );
  const entry: ItemRevisionEntry = {
    revisionId: crypto.randomUUID(),
    savedAt: options.now ?? new Date().toISOString(),
    reason,
    changedFields,
    ...(passwordChanged && previous.schema === 1
      ? { previousPassword: previous.password }
      : {}),
    snapshot: previous,
  };
  const updated = [entry, ...existing].slice(0, limit);
  const storageKey = historyStorageKey(owner, vaultId, keyVersion, itemId);
  const sealed = await sealJson(key, storageKey, updated);
  await browser.storage.local.set({ [storageKey]: sealed });
  return updated;
}

export async function deleteItemRevisionEntry(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId: string,
  revisionId: string,
): Promise<ItemRevisionEntry[]> {
  const existing = await readItemRevisions(
    key,
    owner,
    vaultId,
    keyVersion,
    itemId,
  );
  const next = existing.filter((entry) => entry.revisionId !== revisionId);
  const storageKey = historyStorageKey(owner, vaultId, keyVersion, itemId);
  if (next.length === 0) {
    await browser.storage.local.remove(storageKey);
    return [];
  }
  const sealed = await sealJson(key, storageKey, next);
  await browser.storage.local.set({ [storageKey]: sealed });
  return next;
}

export async function deleteItemHistory(
  owner: string,
  item?: { vaultId: string; keyVersion: number; itemId: string },
): Promise<void> {
  if (item) {
    await browser.storage.local.remove(
      historyStorageKey(owner, item.vaultId, item.keyVersion, item.itemId),
    );
    return;
  }
  const historyPrefix = historyOwnerPrefix(owner);
  const keys = Object.keys(await browser.storage.local.get(null)).filter((k) =>
    k.startsWith(historyPrefix),
  );
  if (keys.length) await browser.storage.local.remove(keys);
}

const usageQueues = new Map<string, Promise<unknown>>();

function enqueueUsageOp<T>(
  storageKey: string,
  task: () => Promise<T>,
): Promise<T> {
  const previous = usageQueues.get(storageKey) ?? Promise.resolve();
  const next = previous.catch(() => {}).then(task);
  const settled = next.then(
    () => undefined,
    () => undefined,
  );
  usageQueues.set(storageKey, settled);
  void settled.finally(() => {
    if (usageQueues.get(storageKey) === settled) {
      usageQueues.delete(storageKey);
    }
  });
  return next;
}

// PERF-13: In-memory cache keyed by CryptoKey (auto-GC'd when vault locks)
// so readItemUsageMap avoids repeated AES-GCM decrypts on every popup/list call.
let usageCacheEpoch = 0;
const usageMapCache = new WeakMap<
  CryptoKey,
  Map<string, { epoch: number; map: Record<string, ItemUsageRecord> }>
>();

function getCachedUsageMap(
  key: CryptoKey,
  storageKey: string,
): Record<string, ItemUsageRecord> | undefined {
  const entry = usageMapCache.get(key)?.get(storageKey);
  if (!entry || entry.epoch !== usageCacheEpoch) return undefined;
  return { ...entry.map };
}

function setCachedUsageMap(
  key: CryptoKey,
  storageKey: string,
  map: Record<string, ItemUsageRecord>,
): void {
  let byStorage = usageMapCache.get(key);
  if (!byStorage) {
    byStorage = new Map();
    usageMapCache.set(key, byStorage);
  }
  byStorage.set(storageKey, { epoch: usageCacheEpoch, map: { ...map } });
}

async function readUsageMapDirect(
  key: CryptoKey,
  storageKey: string,
): Promise<Record<string, ItemUsageRecord>> {
  const cached = getCachedUsageMap(key, storageKey);
  if (cached) return cached;
  const stored = (await browser.storage.local.get(storageKey))[storageKey] as
    | SealedBox
    | undefined;
  const map = stored
    ? usageMapSchema.parse(await unsealJson(key, storageKey, stored))
    : {};
  setCachedUsageMap(key, storageKey, map);
  return { ...map };
}

export async function readItemUsageMap(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
): Promise<Record<string, ItemUsageRecord>> {
  const storageKey = usageStorageKey(owner, vaultId, keyVersion);
  const pending = usageQueues.get(storageKey);
  if (pending) await pending.catch(() => {});
  return readUsageMapDirect(key, storageKey);
}

export async function recordItemUsage(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId: string,
  event: ItemUsageEvent,
  now = new Date().toISOString(),
  options?: { incrementCount?: boolean },
): Promise<ItemUsageRecord> {
  const storageKey = usageStorageKey(owner, vaultId, keyVersion);
  return enqueueUsageOp(storageKey, async () => {
    const map = await readUsageMapDirect(key, storageKey).catch(
      () => ({}) as Record<string, ItemUsageRecord>,
    );
    const prev = map[itemId];
    const increment =
      options?.incrementCount ??
      (event === "autofill_login" ||
        event === "use_passkey" ||
        event === "copy_password");
    const baseCount = prev?.useCount ?? (prev?.lastUsedAt ? 1 : 0);
    const useCount = increment ? baseCount + 1 : baseCount;
    const record: ItemUsageRecord = {
      lastUsedAt: now,
      lastEvent: event,
      useCount,
    };
    map[itemId] = record;
    const sealed = await sealJson(key, storageKey, map);
    await browser.storage.local.set({ [storageKey]: sealed });
    setCachedUsageMap(key, storageKey, map);
    return record;
  });
}

export async function removeItemUsage(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
  itemId: string,
): Promise<void> {
  const storageKey = usageStorageKey(owner, vaultId, keyVersion);
  return enqueueUsageOp(storageKey, async () => {
    const map = await readUsageMapDirect(key, storageKey).catch(
      () => ({}) as Record<string, ItemUsageRecord>,
    );
    if (!Object.hasOwn(map, itemId)) return;
    delete map[itemId];
    if (Object.keys(map).length === 0) {
      await browser.storage.local.remove(storageKey);
      setCachedUsageMap(key, storageKey, {});
      return;
    }
    const sealed = await sealJson(key, storageKey, map);
    await browser.storage.local.set({ [storageKey]: sealed });
    setCachedUsageMap(key, storageKey, map);
  });
}

export async function deleteAllItemUsage(owner: string): Promise<void> {
  usageCacheEpoch += 1;
  const prefix = usageOwnerPrefix(owner);
  const keys = Object.keys(await browser.storage.local.get(null)).filter((k) =>
    k.startsWith(prefix),
  );
  if (keys.length) await browser.storage.local.remove(keys);
}

export function parsePopupCopyUsage(
  key: string,
): { itemId: string; event: ItemUsageEvent } | null {
  const sep = key.lastIndexOf(":");
  if (sep <= 0) return null;
  const itemId = key.slice(0, sep);
  const kind = key.slice(sep + 1);
  if (!kind) return null;
  const event: ItemUsageEvent =
    kind === "pw" || kind === "site-pw"
      ? "copy_password"
      : kind === "user" || kind === "site-user" || kind === "alt-user"
        ? "copy_username"
        : kind === "totp" || kind === "site-totp"
          ? "copy_totp"
          : "copy_secret";
  return { itemId, event };
}

export const USAGE_RECORD_SYNC_COOLDOWN_MS = 60_000;

export function shouldPersistUsageTimestamp(
  existingLastUsedAt: string | undefined,
  nextLastUsedAt: string,
  cooldownMs = USAGE_RECORD_SYNC_COOLDOWN_MS,
): boolean {
  const nextMs = Date.parse(nextLastUsedAt);
  if (Number.isNaN(nextMs)) return false;
  if (!existingLastUsedAt) return true;
  const existingMs = Date.parse(existingLastUsedAt);
  if (Number.isNaN(existingMs)) return true;
  if (nextMs <= existingMs) return false;
  return nextMs - existingMs >= cooldownMs;
}

export function formatRelativeTime(
  iso: string | undefined,
  nowMs = Date.now(),
  fallback = "Not used",
): string {
  if (!iso) return fallback;
  const timestamp = Date.parse(iso);
  if (!Number.isFinite(timestamp)) return fallback;
  const diffSec = Math.max(0, Math.floor((nowMs - timestamp) / 1000));
  if (diffSec < 45) return "less than a minute ago";
  if (diffSec < 90) return "1 minute ago";
  const diffMin = diffSec / 60;
  if (diffMin < 45) return `${Math.round(diffMin)} minutes ago`;
  if (diffMin < 90) return "about 1 hour ago";
  const diffHours = diffMin / 60;
  if (diffHours < 24) return `about ${Math.round(diffHours)} hours ago`;
  if (diffHours < 42) return "1 day ago";
  const diffDays = diffHours / 24;
  if (diffDays < 30) return `${Math.round(diffDays)} days ago`;
  if (diffDays < 45) return "about 1 month ago";
  if (diffDays < 60) return "about 2 months ago";
  const diffMonths = Math.round(diffDays / 30);
  if (diffMonths < 12) return `${diffMonths} months ago`;
  const diffYears = Math.max(1, Math.round(diffDays / 365));
  return diffYears === 1 ? "about 1 year ago" : `about ${diffYears} years ago`;
}

export function mergeLastUsedTimestamp(
  recordLastUsedAt?: string,
  localLastUsedAt?: string,
): string | undefined {
  if (!recordLastUsedAt) return localLastUsedAt;
  if (!localLastUsedAt) return recordLastUsedAt;
  return Date.parse(localLastUsedAt) > Date.parse(recordLastUsedAt)
    ? localLastUsedAt
    : recordLastUsedAt;
}
