import { describe, expect, it, vi } from "vitest";

vi.mock("expo-secure-store", () => ({
  WHEN_UNLOCKED_THIS_DEVICE_ONLY: 1,
  getItemAsync: vi.fn(),
  setItemAsync: vi.fn(),
  deleteItemAsync: vi.fn(),
}));

import {
  isValidSixDigitPin,
  unwrapVaultKeyWithPin,
  wrapVaultKeyWithPin,
} from "./pin-unlock";

describe("mobile 6-digit PIN key wrapping", () => {
  it("validates 6-digit PIN format strictly", () => {
    expect(isValidSixDigitPin("123456")).toBe(true);
    expect(isValidSixDigitPin("12345")).toBe(false);
    expect(isValidSixDigitPin("12345a")).toBe(false);
    expect(isValidSixDigitPin("1234567")).toBe(false);
  });

  it("round-trips a 32-byte vault key with Argon2id (v2) and rejects wrong PINs", async () => {
    const rawKey = crypto.getRandomValues(new Uint8Array(32));
    const wrapped = await wrapVaultKeyWithPin(rawKey, "482910");
    expect(wrapped.v).toBe(2);
    expect(wrapped.failedAttempts).toBe(0);

    const unwrapped = await unwrapVaultKeyWithPin(wrapped, "482910");
    expect(Array.from(unwrapped)).toEqual(Array.from(rawKey));

    await expect(unwrapVaultKeyWithPin(wrapped, "000000")).rejects.toThrow();
  });
});
