import { setArgon2idProvider } from "@passluma/crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  createMobileEncryptedBackup,
  restoreMobileEncryptedBackup,
} from "./backup-helpers";
import type { MobileVaultEntry } from "./vault-helpers";

const OWNER = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Test",
  subject: "a0000000-0000-4000-8000-000000000001",
};
const ISO = "2026-12-17T00:00:00.000Z";
const STRONG_PW = "V4ult-B4ckup!River#9281";

const ENTRIES: MobileVaultEntry[] = [
  {
    id: "item_12345678",
    revision: 3,
    createdAt: Date.parse(ISO),
    updatedAt: Date.parse(ISO),
    item: {
      schema: 1,
      title: "example.com",
      username: "alex@example.test",
      password: "MyLoginSecret!42",
      url: "https://example.com",
      notes: "hello",
      favorite: true,
      custom: [],
      updatedAt: ISO,
    },
  },
];

describe("mobile backup-helpers (Phase 4.2)", () => {
  beforeEach(() => {
    // Fast deterministic KDF stub for unit-test speed (real Argon2id is tested in packages/crypto)
    setArgon2idProvider(async (pw, salt) => {
      const out = new Uint8Array(32);
      for (let i = 0; i < 32; i += 1) {
        out[i] = (pw[i % pw.length] ?? 0) ^ (salt[i % salt.length] ?? 0) ^ i;
      }
      return out;
    });
  });

  afterEach(() => {
    setArgon2idProvider(null);
  });

  it("rejects weak backup passwords below strength score 3/4", async () => {
    await expect(
      createMobileEncryptedBackup({
        owner: OWNER,
        vaultId: "vault_12345678",
        keyVersion: 1,
        backupPassword: "password123",
        entries: ENTRIES,
      }),
    ).rejects.toThrow();
  });

  it("round-trips encrypted backup and rejects wrong password", async () => {
    const serialized = await createMobileEncryptedBackup({
      owner: OWNER,
      vaultId: "vault_12345678",
      keyVersion: 1,
      backupPassword: STRONG_PW,
      entries: ENTRIES,
    });

    expect(serialized).not.toContain("MyLoginSecret!42");

    const restored = await restoreMobileEncryptedBackup({
      owner: OWNER,
      backupPassword: STRONG_PW,
      serializedBackup: serialized,
    });
    expect(restored.itemCount).toBe(1);
    expect(restored.entries[0].id).toBe("item_12345678");
    expect(restored.entries[0].item.title).toBe("example.com");

    await expect(
      restoreMobileEncryptedBackup({
        owner: OWNER,
        backupPassword: "Wrong-Password!99999",
        serializedBackup: serialized,
      }),
    ).rejects.toThrow();
  });
});
