import {
  createEncryptedSharePackage,
  createSharingIdentity,
  importAesGcmKey,
  randomBytes,
  validateVaultRecordPlaintext,
} from "@passluma/crypto";
import { beforeEach, describe, expect, test, vi } from "vitest";

const storageData = vi.hoisted(() => new Map<string, unknown>());

vi.mock("wxt/browser", () => ({
  browser: {
    storage: {
      local: {
        get: vi.fn(async (key: string | null) => {
          if (key === null) return Object.fromEntries(storageData.entries());
          return storageData.has(key) ? { [key]: storageData.get(key) } : {};
        }),
        set: vi.fn(async (obj: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(obj)) storageData.set(k, v);
        }),
        remove: vi.fn(async (keys: string | string[]) => {
          for (const k of Array.isArray(keys) ? keys : [keys]) {
            storageData.delete(k);
          }
        }),
      },
    },
  },
}));

import {
  hydrateShareViews,
  readLocalSharingState,
  writeLocalSharingState,
} from "./vault-sharing";

const aliceOwner = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Test",
  subject: "11111111-1111-4111-8111-111111111111",
};
const bobOwner = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Test",
  subject: "22222222-2222-4222-8222-222222222222",
};

describe("vault-sharing trust pins, watermarks, and corrupted state protection", () => {
  beforeEach(() => {
    storageData.clear();
  });

  test("readLocalSharingState returns empty when absent, but throws on corrupted state instead of wiping pins", async () => {
    const vaultKey = await importAesGcmKey(randomBytes(32), false);
    const empty = await readLocalSharingState(vaultKey, bobOwner, "vault_bob", 1);
    expect(empty.trustedPins).toEqual({});

    await writeLocalSharingState(vaultKey, bobOwner, "vault_bob", 1, {
      ...empty,
      trustedPins: {
        [aliceOwner.subject]: {
          subject: aliceOwner.subject,
          email: "alice@example.test",
          keyVersion: 1,
          encryptionThumbprint: "enc-tp",
          signingThumbprint: "sig-tp",
          fingerprintId: "fp-1",
          safetyCode: "code",
          verifiedAt: "2026-12-01T00:00:00.000Z",
        },
      },
    });

    // Corrupt ciphertext in browser.storage.local
    const [storedKey] = [...storageData.keys()];
    storageData.set(storedKey!, {
      nonce: "AAAAAAAAAAAAAAAA",
      ciphertext: "BBBBBBBBBBBBBBBBBBBBBBBB",
    });

    await expect(
      readLocalSharingState(vaultKey, bobOwner, "vault_bob", 1),
    ).rejects.toThrow();
  });

  test("hydrateShareViews enforces TOFU owner signing pin and anti-rollback watermarks", async () => {
    const vaultKey = await importAesGcmKey(randomBytes(32), false);
    const [alice, bob, mallory] = await Promise.all([
      createSharingIdentity({ owner: aliceOwner }),
      createSharingIdentity({ owner: bobOwner }),
      createSharingIdentity({ owner: aliceOwner }),
    ]);

    const note = validateVaultRecordPlaintext({
      schema: 2,
      type: "SECURE_NOTE",
      title: "Runbook v1",
      notes: "Legitimate",
      favorite: false,
      custom: [],
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    if (note.schema !== 2 || note.type !== "SECURE_NOTE") throw new Error("Unexpected");

    const pkg = await createEncryptedSharePackage({
      ownerSubject: aliceOwner.subject,
      ownerKeyring: alice.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: note,
      permission: "read",
    });

    const rawShare = {
      ...pkg,
      status: "accepted" as const,
      ownerEmail: "alice@example.test",
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    };

    const state = await readLocalSharingState(vaultKey, bobOwner, "vault_bob", 1);

    // First hydration decrypts and records TOFU ownerSigningThumbprint + watermark.
    const first = await hydrateShareViews({
      viewerSubject: bobOwner.subject,
      keyring: bob.keyring,
      rawIncoming: [rawShare],
      rawOutgoing: [],
      state,
    });
    expect(first.incoming[0]?.plaintext?.title).toBe("Runbook v1");
    expect(first.incoming[0]?.decryptionError).toBeUndefined();

    // Forged replacement for the same shareId signed by Mallory must fail TOFU pin check.
    const forgedNote = validateVaultRecordPlaintext({
      ...note,
      title: "Malicious replacement",
    });
    if (forgedNote.schema !== 2 || forgedNote.type !== "SECURE_NOTE") {
      throw new Error("Unexpected");
    }
    const forged = await createEncryptedSharePackage({
      ownerSubject: aliceOwner.subject,
      ownerKeyring: mallory.keyring,
      recipientBundle: bob.publicBundle,
      itemPlaintext: forgedNote,
      permission: "read",
    });
    const forgedSameId = {
      ...rawShare,
      ...forged,
      shareId: pkg.shareId,
      itemRevision: 2,
    };

    const second = await hydrateShareViews({
      viewerSubject: bobOwner.subject,
      keyring: bob.keyring,
      rawIncoming: [forgedSameId],
      rawOutgoing: [],
      state,
    });
    expect(second.incoming[0]?.plaintext).toBeUndefined();
    expect(second.incoming[0]?.decryptionError).toBeTruthy();

    // Rollback (lower itemRevision) must be blocked by watermark protection.
    const rollback = await hydrateShareViews({
      viewerSubject: bobOwner.subject,
      keyring: bob.keyring,
      rawIncoming: [{ ...rawShare, itemRevision: 0 }],
      rawOutgoing: [],
      state,
    });
    expect(rollback.incoming[0]?.plaintext).toBeUndefined();
    expect(rollback.incoming[0]?.decryptionError).toMatch(/rolled-back/i);
  });
});
