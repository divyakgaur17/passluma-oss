import { expect, test } from "vitest";
import {
  createVault,
  unlockVault,
  validMasterPassword,
  validNewMasterPassword,
} from "./vault-crypto";

test("master passwords preserve Unicode and bound input before derivation", () => {
  expect(validNewMasterPassword("short")).toBe(false);
  expect(validNewMasterPassword("fictional test passphrase")).toBe(true);
  expect(validMasterPassword("\ud800")).toBe(false);
  expect(validMasterPassword("😀".repeat(257))).toBe(false);
  expect(validMasterPassword("😀".repeat(256))).toBe(true);
});

test("the wrapped key authenticates the ciphertext and account binding", async () => {
  const owner = { issuer: "test-pool", subject: "test-subject" };
  const password = "test passphrase with accents é";
  const { envelope, key } = await createVault(owner, password);
  expect(key.extractable).toBe(false);
  expect((await unlockVault(envelope, password)).extractable).toBe(false);
  const corrupted = envelope.wrappedKey.slice();
  corrupted[0] = corrupted[0]! ^ 1;
  await expect(
    unlockVault({ ...envelope, wrappedKey: corrupted }, password),
  ).rejects.toThrow();
  await expect(
    unlockVault({ ...envelope, subject: "other-subject" }, password),
  ).rejects.toThrow();
  await expect(
    unlockVault({ ...envelope, salt: new Uint8Array(17) }, password),
  ).rejects.toThrow("Invalid vault envelope");
}, 20000);
