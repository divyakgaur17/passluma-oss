import { beforeEach, expect, test, vi } from "vitest";
import type {
  CredentialRecordPlaintext,
  SecureNoteRecordPlaintext,
} from "@passluma/crypto";
import {
  deleteAllItemUsage,
  deleteItemHistory,
  deleteItemRevisionEntry,
  formatRelativeTime,
  mergeLastUsedTimestamp,
  parsePopupCopyUsage,
  readItemRevisions,
  readItemUsageMap,
  recordItemRevision,
  recordItemUsage,
  shouldPersistUsageTimestamp,
} from "./item-history";

const storage = vi.hoisted(() => new Map<string, unknown>());
vi.mock("wxt/browser", () => ({
  browser: {
    storage: {
      local: {
        get: async (key: string | null) =>
          key === null
            ? Object.fromEntries(storage)
            : { [key]: storage.get(key) },
        set: async (values: Record<string, unknown>) =>
          Object.entries(values).forEach(([k, v]) => storage.set(k, v)),
        remove: async (keys: string | string[]) => {
          for (const key of Array.isArray(keys) ? keys : [keys]) {
            storage.delete(key);
          }
        },
      },
    },
  },
}));

beforeEach(() => storage.clear());

async function testKey() {
  return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
}

const baseLogin: CredentialRecordPlaintext = {
  schema: 1,
  title: "Acme",
  url: "https://acme.example",
  username: "alex@acme.example",
  password: "OldPassword!123",
  notes: "Initial note",
  favorite: false,
  custom: [],
  updatedAt: "2026-11-01T10:00:00.000Z",
};

test("encrypts item revisions with retention bounds, password-change detection, and deletion", async () => {
  const key = await testKey();
  const nextLogin: CredentialRecordPlaintext = {
    ...baseLogin,
    password: "NewPassword!456",
    notes: "Updated note",
    updatedAt: "2026-11-02T10:00:00.000Z",
  };

  const after1 = await recordItemRevision(
    key,
    "owner-1",
    "vault-1",
    1,
    "item_login_1",
    baseLogin,
    nextLogin,
    { retentionLimit: 2, now: "2026-11-02T10:00:00.000Z" },
  );
  expect(after1).toHaveLength(1);
  expect(after1[0]?.reason).toBe("password_change");
  expect(after1[0]?.previousPassword).toBe("OldPassword!123");
  expect(after1[0]?.changedFields).toContain("password");
  expect(after1[0]?.changedFields).toContain("notes");

  // Ciphertext stored in browser.storage.local must not contain plaintext secrets.
  const serializedStorage = JSON.stringify([...storage.values()]);
  expect(serializedStorage).not.toContain("OldPassword!123");
  expect(serializedStorage).not.toContain("Initial note");

  // Second and third edits enforce retentionLimit=2
  const thirdLogin: CredentialRecordPlaintext = {
    ...nextLogin,
    title: "Acme Corp",
    updatedAt: "2026-11-03T10:00:00.000Z",
  };
  await recordItemRevision(
    key,
    "owner-1",
    "vault-1",
    1,
    "item_login_1",
    nextLogin,
    thirdLogin,
    { retentionLimit: 2, now: "2026-11-03T10:00:00.000Z" },
  );
  const fourthLogin: CredentialRecordPlaintext = {
    ...thirdLogin,
    password: "ThirdPassword!789",
    updatedAt: "2026-11-04T10:00:00.000Z",
  };
  const after3 = await recordItemRevision(
    key,
    "owner-1",
    "vault-1",
    1,
    "item_login_1",
    thirdLogin,
    fourthLogin,
    { retentionLimit: 2, now: "2026-11-04T10:00:00.000Z" },
  );
  expect(after3).toHaveLength(2);
  expect(after3[0]?.savedAt).toBe("2026-11-04T10:00:00.000Z");
  expect(after3[1]?.savedAt).toBe("2026-11-03T10:00:00.000Z");

  // Delete single revision entry
  const remaining = await deleteItemRevisionEntry(
    key,
    "owner-1",
    "vault-1",
    1,
    "item_login_1",
    after3[0]!.revisionId,
  );
  expect(remaining).toHaveLength(1);
  expect(remaining[0]?.revisionId).toBe(after3[1]!.revisionId);

  // Supports typed v2 items (e.g., Secure Notes)
  const noteV1: SecureNoteRecordPlaintext = {
    schema: 2,
    type: "SECURE_NOTE",
    title: "Recovery Plan",
    notes: "Original secret steps",
    favorite: false,
    custom: [],
    createdAt: "2026-11-01T00:00:00.000Z",
    updatedAt: "2026-11-01T00:00:00.000Z",
  };
  const noteV2: SecureNoteRecordPlaintext = {
    ...noteV1,
    notes: "Updated secret steps",
    updatedAt: "2026-11-05T00:00:00.000Z",
  };
  const noteHistory = await recordItemRevision(
    key,
    "owner-1",
    "vault-1",
    1,
    "item_note_1",
    noteV1,
    noteV2,
    { retentionLimit: 10 },
  );
  expect(noteHistory).toHaveLength(1);
  expect(noteHistory[0]?.snapshot.notes).toBe("Original secret steps");

  // Cross-item AAD swap must fail decryption
  const keys = [...storage.keys()];
  storage.set(keys[1]!, storage.get(keys[0]!));
  await expect(
    readItemRevisions(key, "owner-1", "vault-1", 1, "item_note_1"),
  ).rejects.toThrow();

  await deleteItemHistory("owner-1");
  expect([...storage.keys()]).toEqual([]);
});

test("tracks encrypted last-used timestamps independently from updatedAt", async () => {
  const key = await testKey();
  expect(await readItemUsageMap(key, "owner-1", "vault-1", 1)).toEqual({});

  await recordItemUsage(
    key,
    "owner-1",
    "vault-1",
    1,
    "item_login_1",
    "autofill_login",
    "2026-11-29T15:30:00.000Z",
  );
  const serialized = JSON.stringify([...storage.values()]);
  expect(serialized).not.toContain("item_login_1");
  expect(serialized).not.toContain("autofill_login");

  const map = await readItemUsageMap(key, "owner-1", "vault-1", 1);
  expect(map.item_login_1).toEqual({
    lastUsedAt: "2026-11-29T15:30:00.000Z",
    lastEvent: "autofill_login",
    useCount: 1,
  });

  await Promise.all([
    recordItemUsage(
      key,
      "owner-1",
      "vault-1",
      1,
      "item_login_1",
      "autofill_login",
      "2026-11-29T15:35:00.000Z",
    ),
    recordItemUsage(
      key,
      "owner-1",
      "vault-1",
      1,
      "item_login_1",
      "autofill_login",
      "2026-11-29T15:40:00.000Z",
      { incrementCount: false },
    ),
  ]);
  const updatedMap = await readItemUsageMap(key, "owner-1", "vault-1", 1);
  expect(updatedMap.item_login_1).toEqual({
    lastUsedAt: "2026-11-29T15:40:00.000Z",
    lastEvent: "autofill_login",
    useCount: 2,
  });
  expect(
    mergeLastUsedTimestamp(
      "2026-11-20T00:00:00.000Z",
      map.item_login_1?.lastUsedAt,
    ),
  ).toBe("2026-11-29T15:30:00.000Z");
  expect(mergeLastUsedTimestamp(undefined, undefined)).toBeUndefined();

  await deleteAllItemUsage("owner-1");
  expect([...storage.keys()]).toEqual([]);
});

test("parsePopupCopyUsage maps popup copy keys including site-prefixed and detail keys", () => {
  expect(parsePopupCopyUsage("item_1:pw")).toEqual({
    itemId: "item_1",
    event: "copy_password",
  });
  expect(parsePopupCopyUsage("item_1:site-pw")).toEqual({
    itemId: "item_1",
    event: "copy_password",
  });
  expect(parsePopupCopyUsage("item_1:user")).toEqual({
    itemId: "item_1",
    event: "copy_username",
  });
  expect(parsePopupCopyUsage("item_1:site-user")).toEqual({
    itemId: "item_1",
    event: "copy_username",
  });
  expect(parsePopupCopyUsage("item_1:alt-user")).toEqual({
    itemId: "item_1",
    event: "copy_username",
  });
  expect(parsePopupCopyUsage("item_1:totp")).toEqual({
    itemId: "item_1",
    event: "copy_totp",
  });
  expect(parsePopupCopyUsage("item_1:site-totp")).toEqual({
    itemId: "item_1",
    event: "copy_totp",
  });
  expect(parsePopupCopyUsage("item_1:quick")).toEqual({
    itemId: "item_1",
    event: "copy_secret",
  });
  expect(parsePopupCopyUsage("item_1:cardNumber")).toEqual({
    itemId: "item_1",
    event: "copy_secret",
  });
  expect(parsePopupCopyUsage("gen-tab")).toBeNull();
  expect(parsePopupCopyUsage("item_1:")).toBeNull();
  expect(parsePopupCopyUsage(":pw")).toBeNull();
});

test("shouldPersistUsageTimestamp syncs first use and coalesces bursts within cooldown", () => {
  expect(
    shouldPersistUsageTimestamp(undefined, "2026-12-16T10:00:00.000Z"),
  ).toBe(true);
  expect(
    shouldPersistUsageTimestamp(
      "2026-12-16T10:00:00.000Z",
      "2026-12-16T10:00:30.000Z",
    ),
  ).toBe(false);
  expect(
    shouldPersistUsageTimestamp(
      "2026-12-16T10:00:00.000Z",
      "2026-12-16T10:01:00.000Z",
    ),
  ).toBe(true);
  expect(
    shouldPersistUsageTimestamp(
      "2026-12-16T10:05:00.000Z",
      "2026-12-16T10:01:00.000Z",
    ),
  ).toBe(false);
  expect(shouldPersistUsageTimestamp("2026-12-16T10:00:00.000Z", "bad")).toBe(
    false,
  );
  expect(shouldPersistUsageTimestamp("bad", "2026-12-16T10:00:00.000Z")).toBe(
    true,
  );
});

test("formatRelativeTime formats relative labels", () => {
  const now = Date.parse("2026-12-16T12:00:00.000Z");
  const ago = (ms: number) => new Date(now - ms).toISOString();
  const min = 60_000;
  const hour = 60 * min;
  const day = 24 * hour;
  expect(formatRelativeTime(undefined, now)).toBe("Not used");
  expect(formatRelativeTime(ago(10_000), now)).toBe("less than a minute ago");
  expect(formatRelativeTime(ago(60_000), now)).toBe("1 minute ago");
  expect(formatRelativeTime(ago(5 * min), now)).toBe("5 minutes ago");
  expect(formatRelativeTime(ago(60 * min), now)).toBe("about 1 hour ago");
  expect(formatRelativeTime(ago(7 * hour), now)).toBe("about 7 hours ago");
  expect(formatRelativeTime(ago(25 * hour), now)).toBe("1 day ago");
  expect(formatRelativeTime(ago(8 * day), now)).toBe("8 days ago");
  expect(formatRelativeTime(ago(35 * day), now)).toBe("about 1 month ago");
  expect(formatRelativeTime(ago(50 * day), now)).toBe("about 2 months ago");
  expect(formatRelativeTime(ago(95 * day), now)).toBe("3 months ago");
  expect(formatRelativeTime(ago(400 * day), now)).toBe("about 1 year ago");
  expect(formatRelativeTime(ago(800 * day), now)).toBe("about 2 years ago");
});
