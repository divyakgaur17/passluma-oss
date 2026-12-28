import { beforeEach, expect, test, vi } from "vitest";
import {
  deleteVaultInbox,
  privateFindings,
  vaultInbox,
} from "./vault-notifications";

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
        remove: async (keys: string[]) =>
          keys.forEach((key) => storage.delete(key)),
      },
    },
  },
}));

beforeEach(() => storage.clear());
const now = new Date("2027-01-01T00:00:00Z");
const sample = {
  itemId: "synthetic-login",
  revision: 1,
  plaintext: {
    schema: 1 as const,
    title: "Private account",
    username: "",
    password: "12345",
    url: "",
    notes: "",
    custom: [],
    favorite: false,
    updatedAt: now.toISOString(),
  },
};
const common = {
  schema: 2 as const,
  createdAt: now.toISOString(),
  updatedAt: now.toISOString(),
  favorite: false,
  custom: [],
  notes: "",
  title: "Private title",
};
const doc = {
  ...common,
  type: "GOVERNMENT_ID" as const,
  documentType: "passport" as const,
  documentNumber: "private-number",
  holderName: "",
  issuingAuthority: "",
  country: "",
  expirationDate: "2026-12-31",
};
const card = {
  ...common,
  type: "PAYMENT_CARD" as const,
  cardholderName: "",
  cardNumber: "private-number",
  expirationMonth: 2,
  expirationYear: 2027,
  cardType: "credit" as const,
};
const findings = privateFindings(
  [
    sample,
    { ...sample, itemId: "second-login" },
    { itemId: "id", plaintext: doc },
    { itemId: "card", plaintext: card },
    { itemId: "trash", plaintext: { ...doc, trashedAt: now.toISOString() } },
  ],
  now,
);

test("derives UTC expiry alerts locally and skips logins and trashed documents", () => {
  expect(findings.map((f) => f.kind).sort()).toEqual(["card", "document"]);
  expect(findings.map((f) => f.message).sort()).toEqual([
    "Identity document expired",
    "Payment card expires soon",
  ]);
  expect(JSON.stringify(findings)).not.toContain("Private title");
  expect(JSON.stringify(findings)).not.toContain("private-number");
});

test("keeps receipts stable, scoped and authenticated and reopens resolved findings upon recurrence", async () => {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const first = [key, "first", "vault", 1, "session"] as const;
  const second = [key, "second", "vault", 1, "session2"] as const;
  const initial = await vaultInbox(...first, findings, 1);
  const ciphertext = JSON.stringify([...storage]);
  expect(ciphertext).not.toContain("private-number");
  expect(ciphertext).not.toContain("Identity document");
  expect(await vaultInbox(...first, findings, 2)).toEqual(initial);
  expect(JSON.stringify([...storage])).toEqual(ciphertext);
  const id = initial.entries.find((e) => e.kind === "document")!.id;
  const read = await vaultInbox(...first, findings, 3, {
    operation: "read",
    id,
  });
  expect(read.entries.filter((e) => e.read).map((e) => e.id)).toEqual([id]);
  const all = await vaultInbox(...first, findings, 4, {
    operation: "read-all",
  });
  expect(all.entries.every((e) => e.read)).toBe(true);
  const dismissed = await vaultInbox(...first, findings, 5, {
    operation: "dismiss",
    id,
  });
  expect(dismissed.entries.some((e) => e.id === id)).toBe(false);
  for (const enabled of [false, true]) {
    const changed = await vaultInbox(...first, findings, 6, {
      operation: "preference",
      kind: "card",
      enabled,
    });
    expect(changed.muted.includes("card")).toBe(!enabled);
    expect(
      changed.entries.some((e) => e.message === "Payment card expires soon"),
    ).toBe(enabled);
  }
  await vaultInbox(...first, [], 7);
  const recurring = await vaultInbox(...first, findings, 8);
  expect(
    recurring.entries.every(
      (e) => !e.read && e.detectedAt === 8 && e.id !== id,
    ),
  ).toBe(true);
  await vaultInbox(...second, findings, 9);
  const [one, two] = [...storage.keys()];
  storage.set(two!, storage.get(one!));
  await expect(vaultInbox(...second, findings, 10)).rejects.toThrow();
  await deleteVaultInbox("first");
  expect([...storage.keys()]).toEqual([two]);
});

test("upgrades sealed state containing legacy weak/reuse muted kinds and old entries", async () => {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const scope = [key, "legacy", "vault-legacy", 1, "sess-legacy"] as const;
  await vaultInbox(...scope, findings, 10);
  const [storageKey] = [...storage.keys()];
  const stored = storage.get(storageKey!) as {
    wrappedKey: { nonce: string; ciphertext: string };
    receipts: { nonce: string; ciphertext: string };
  };
  const decode = (s: string) =>
    Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) =>
      c.charCodeAt(0),
    );
  const encode = (b: Uint8Array) =>
    btoa(String.fromCharCode(...b))
      .replaceAll("+", "-")
      .replaceAll("/", "_")
      .replaceAll("=", "");
  const rawReceiptKey = await crypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: decode(stored.wrappedKey.nonce),
      additionalData: new TextEncoder().encode(storageKey + "/receipt-key"),
    },
    key,
    decode(stored.wrappedKey.ciphertext),
  );
  const receiptKey = await crypto.subtle.importKey(
    "raw",
    rawReceiptKey,
    "AES-GCM",
    false,
    ["encrypt"],
  );
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const legacyState = JSON.stringify({
    muted: ["weak", "reuse", "card"],
    entries: [
      {
        occurrence: "weak/old-login",
        id: "11111111-1111-4111-8111-111111111111",
        detectedAt: 5,
        status: "unread",
      },
    ],
  });
  const receipts = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: new TextEncoder().encode(storageKey!),
      },
      receiptKey,
      new TextEncoder().encode(legacyState),
    ),
  );
  storage.set(storageKey!, {
    wrappedKey: stored.wrappedKey,
    receipts: { nonce: encode(nonce), ciphertext: encode(receipts) },
  });

  const upgraded = await vaultInbox(...scope, findings, 20);
  expect(upgraded.muted).toEqual(["card"]);
  expect(upgraded.entries.map((e) => e.message)).toEqual([
    "Identity document expired",
  ]);
});

test("shows authenticator_disabled alerts with retention and mute controls while ignoring removed event types", async () => {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const scope = [key, "owner-a", "vault-a", 1, "sess-a"] as const;
  const baseNow = Date.parse("2027-02-01T12:00:00Z");
  const recentTs = baseNow - 60_000;
  const expiredTs = baseNow - 31 * 86_400_000;
  const recentId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const removedId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
  const expiredId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

  const inbox = await vaultInbox(...scope, [], baseNow, undefined, {
    accountEvents: [
      { id: recentId, type: "authenticator_disabled", occurredAt: recentTs },
      { id: removedId, type: "browser_registered", occurredAt: recentTs },
      { id: expiredId, type: "authenticator_disabled", occurredAt: expiredTs },
    ],
    localPasswordChangedAt: baseNow - 30_000,
    syncFailedAt: baseNow - 10_000,
  });

  expect(inbox.entries.map((entry) => entry.message)).toEqual([
    "Two-factor authentication disabled",
  ]);
  expect(inbox.entries.map((entry) => entry.kind)).toEqual(["account"]);

  // Cached account events remain available offline when sources.accountEvents is omitted.
  const offline = await vaultInbox(...scope, [], baseNow + 1000, undefined, {});
  expect(offline.entries.map((entry) => entry.message)).toEqual([
    "Two-factor authentication disabled",
  ]);

  // Muting account alerts hides them without losing read/dismiss bookkeeping.
  const muted = await vaultInbox(...scope, [], baseNow + 2000, {
    operation: "preference",
    kind: "account",
    enabled: false,
  });
  expect(muted.muted).toContain("account");
  expect(muted.entries).toEqual([]);
});

test("syncs encrypted read, dismiss, and mute state across logout and across browsers", async () => {
  const key = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
  const scope = [key, "owner-sync", "vault_sync_1234", 1, "sess-1"] as const;
  const baseNow = Date.parse("2027-02-01T12:00:00Z");
  const ev1 = "11111111-1111-4111-8111-111111111111";
  const ev2 = "22222222-2222-4222-8222-222222222222";
  const accountEvents = [
    { id: ev1, type: "authenticator_disabled" as const, occurredAt: baseNow - 60_000 },
    { id: ev2, type: "authenticator_disabled" as const, occurredAt: baseNow - 30_000 },
  ];

  // Browser A marks ev1 read and ev2 dismissed, capturing encrypted sync state.
  let synced:
    | Parameters<
        NonNullable<NonNullable<Parameters<typeof vaultInbox>[8]>["onSyncState"]>
      >[0]
    | undefined;
  const initial = await vaultInbox(...scope, [], baseNow, undefined, {
    accountEvents,
  });
  expect(initial.entries.every((e) => !e.read)).toBe(true);
  const id1 = initial.entries.find((e) => e.detectedAt === baseNow - 60_000)!.id;
  const id2 = initial.entries.find((e) => e.detectedAt === baseNow - 30_000)!.id;

  await vaultInbox(
    ...scope,
    [],
    baseNow + 1000,
    { operation: "read", id: id1 },
    {
      accountEvents,
      onSyncState: (next) => {
        synced = next;
      },
    },
  );
  await vaultInbox(
    ...scope,
    [],
    baseNow + 2000,
    { operation: "dismiss", id: id2 },
    {
      accountEvents,
      onSyncState: (next) => {
        synced = next;
      },
    },
  );
  expect(synced).toBeDefined();
  expect(JSON.stringify(synced)).not.toContain(ev1);
  expect(JSON.stringify(synced)).not.toContain(ev2);

  // Logout wipes local inbox; logging back in (or opening Browser B) restores read/dismiss state.
  await deleteVaultInbox("owner-sync");
  let reuploaded = false;
  const restored = await vaultInbox(...scope, [], baseNow + 5000, undefined, {
    accountEvents,
    ...(synced ? { remoteState: synced } : {}),
    remoteStateLoaded: true,
    onSyncState: () => {
      reuploaded = true;
    },
  });
  expect(restored.entries.map((e) => ({ msg: e.message, read: e.read }))).toEqual([
    { msg: "Two-factor authentication disabled", read: true },
  ]);
  expect(reuploaded).toBe(false);
});
