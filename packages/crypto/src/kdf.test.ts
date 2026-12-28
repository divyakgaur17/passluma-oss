import { afterEach, describe, expect, it } from "vitest";
import {
  deriveArgon2idKeyBytes,
  setArgon2idProvider,
  type Argon2idParams,
} from "./kdf.js";

const LOW_PARAMS: Argon2idParams = {
  kdf: "argon2id",
  kdfVersion: 19,
  m: 16384,
  t: 1,
  p: 1,
};

describe("pluggable Argon2id provider", () => {
  afterEach(() => {
    setArgon2idProvider(null);
  });

  it("delegates to custom provider with validated params and enforces 32-byte output", async () => {
    let seenParams: Argon2idParams | null = null;
    const expected = new Uint8Array(32).fill(0xab);
    setArgon2idProvider(async (_pw, salt, params) => {
      seenParams = params;
      expect(salt.byteLength).toBe(16);
      return expected;
    });

    const out = await deriveArgon2idKeyBytes(
      "correct horse battery staple",
      new Uint8Array(16).fill(1),
      LOW_PARAMS,
    );
    expect(seenParams).toEqual(LOW_PARAMS);
    expect(Array.from(out)).toEqual(Array.from(expected));
  });

  it("rejects custom providers that return non-32-byte output", async () => {
    setArgon2idProvider(async () => new Uint8Array(16));
    await expect(
      deriveArgon2idKeyBytes(
        "correct horse battery staple",
        new Uint8Array(16).fill(1),
        LOW_PARAMS,
      ),
    ).rejects.toThrow("Invalid Argon2id derived key length");
  });

  it("restores default @noble/hashes implementation when reset to null", async () => {
    setArgon2idProvider(async () => new Uint8Array(32).fill(0x01));
    setArgon2idProvider(null);
    const out = await deriveArgon2idKeyBytes(
      "correct horse battery staple",
      new Uint8Array(16).fill(2),
      LOW_PARAMS,
    );
    expect(out.byteLength).toBe(32);
    expect(out.every((b) => b === 0x01)).toBe(false);
  });
});
