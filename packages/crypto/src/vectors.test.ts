import { describe, expect, it } from "vitest";
import {
  decryptRecord,
  encryptRecord,
  fromBase64Url,
  initializeCloudVaultMaterial,
  recoveryProofMessage,
  signRecoveryProof,
  toBase64Url,
  unlockCloudVaultWithPassword,
  unlockCloudVaultWithRecoveryKey,
  utf8Bytes,
} from "./index.js";

// Frozen protocol test vectors for PassLuma Phase 3 v1 envelopes & recovery proof.
// Generated with Node 24 Web Crypto + @noble/hashes@2.4.0 and verified across Node 24 & Chromium.
const VECTOR_OWNER = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_TESTPOOL",
  subject: "11111111-2222-4333-8444-555555555555",
};

const RAW_VAULT_KEY = Uint8Array.from({ length: 32 }, (_, i) => i + 1);
const RECOVERY_SECRET = Uint8Array.from({ length: 32 }, (_, i) => 0xa0 + i);
const KEY_SALT = new Uint8Array(16).fill(0x11);
const KEY_NONCE = new Uint8Array(12).fill(0x22);
const RECOVERY_NONCE = new Uint8Array(12).fill(0x33);
const RECORD_NONCE = new Uint8Array(12).fill(0x44);

const EXPECTED_KEY_ENVELOPE = {
  version: 1 as const,
  kdf: "argon2id" as const,
  kdfVersion: 19 as const,
  m: 16384,
  t: 1,
  p: 1,
  salt: "EREREREREREREREREREREQ",
  nonce: "IiIiIiIiIiIiIiIi",
  wrappedKey:
    "Inl4GCBSnxIuGv4-zVGq3fahHzAGQ_1nfak6JyYPQwlL6U4uV4vz_O_tly8bgeMm",
};

const EXPECTED_RECOVERY_ENVELOPE = {
  version: 1 as const,
  nonce: "MzMzMzMzMzMzMzMz",
  wrappedKey:
    "PgCFgpvN0VzSMGIkMoCLfEg5-Zs8Pz_yYgXrY7Ld27GtxXGVkH8rqHMpVFLgX82n",
};

const EXPECTED_RECOVERY_PUBLIC_KEY =
  "HWPTZti_w6mQLkJ6A1APJ4v87bbgQ9d5CCb15P7HGXY";
const EXPECTED_RECOVERY_FORMATTED =
  "UCQ2-FI5E-UWTK-PKFJ-VKV2-ZLNO-V6YL-DMVT-WS23-NN5Y-XG5L-XPF5-X27Q";

const EXPECTED_RECORD_ENVELOPE = {
  version: 1 as const,
  nonce: "RERERERERERERERE",
  ciphertext:
    "xkVYZlLktXC4zr33aXovRq3nyXJ1ugdwMHU0QQjU61U34JzfBoj7twMManCp_captp9VGtthbF9EuYrfnV0wIY6mIeu9tyUSgBGT0e_JAQV_H4DyvdnlxcCg_u2aF85h4sovsrsPrtumAcRnYOOMeV3AFenEnsr_4c9nFFQSibalx0Ya7eJKhKYyKCdRIIyCMgRj-V0z6loJjO8N0cXiUDQyAJuufpNMkr3VGfL66mCllB6AVYzsglDSYeMMgIamo4OpUc3CxVOxa_Qo0HKQYmPVRnBmTwjAt02mVcm2u6dIB83U35TB6ihJFJuHyVJxN7Pfsg",
};

const EXPECTED_RECOVERY_PROOF = {
  publicKey: EXPECTED_RECOVERY_PUBLIC_KEY,
  signature:
    "oSYIsmTuu2ETVCHJlyu2gMN5Dh7P7y_9WXjP1vZ5Xxz_pOqGddV2BikAdpemeBjpmzrBxknz4RcuIpyzHKBJCw",
};

describe("Phase 3 frozen test vectors", () => {
  it("matches frozen keyEnvelope, recoveryEnvelope, recoveryPublicKey, recordEnvelope, and Ed25519 proof vectors", async () => {
    const init = await initializeCloudVaultMaterial({
      owner: VECTOR_OWNER,
      vaultId: "vault_vector_v1",
      keyVersion: 1,
      password: "vector-master-password-15",
      rawVaultKeyOverride: RAW_VAULT_KEY,
      recoverySecretOverride: RECOVERY_SECRET,
      passwordEntropy: {
        salt: KEY_SALT,
        nonce: KEY_NONCE,
        kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
      },
      recoveryNonceOverride: RECOVERY_NONCE,
    });

    expect(init.keyEnvelope).toEqual(EXPECTED_KEY_ENVELOPE);
    expect(init.recoveryEnvelope).toEqual(EXPECTED_RECOVERY_ENVELOPE);
    expect(init.recoveryPublicKey).toBe(EXPECTED_RECOVERY_PUBLIC_KEY);
    expect(init.recoveryKeyFormatted).toBe(EXPECTED_RECOVERY_FORMATTED);

    const recordPlaintext = {
      schema: 1 as const,
      title: "Vector Entry",
      url: "https://passluma.example",
      username: "bob",
      password: "vector-secret-password",
      notes: "note",
      favorite: true,
      custom: [{ label: "k", value: "v" }],
      updatedAt: "2026-11-25T00:00:00.000Z",
    };

    const recEnv = await encryptRecord({
      vaultKey: init.vaultKey,
      owner: VECTOR_OWNER,
      vaultId: "vault_vector_v1",
      itemId: "item_vector_01",
      keyVersion: 1,
      clientRevision: 1,
      plaintext: recordPlaintext,
      nonceOverride: RECORD_NONCE,
    });
    expect(recEnv).toEqual(EXPECTED_RECORD_ENVELOPE);

    const passwordKey = await unlockCloudVaultWithPassword({
      owner: VECTOR_OWNER,
      vaultId: "vault_vector_v1",
      keyVersion: 1,
      keyEnvelope: EXPECTED_KEY_ENVELOPE,
      password: "vector-master-password-15",
    });
    const recoveryKey = await unlockCloudVaultWithRecoveryKey({
      owner: VECTOR_OWNER,
      vaultId: "vault_vector_v1",
      keyVersion: 1,
      recoveryEnvelope: EXPECTED_RECOVERY_ENVELOPE,
      recoveryKeyInput: EXPECTED_RECOVERY_FORMATTED,
    });

    expect(
      await decryptRecord({
        vaultKey: passwordKey,
        owner: VECTOR_OWNER,
        vaultId: "vault_vector_v1",
        itemId: "item_vector_01",
        keyVersion: 1,
        clientRevision: 1,
        envelope: EXPECTED_RECORD_ENVELOPE,
      }),
    ).toEqual(recordPlaintext);

    expect(
      await decryptRecord({
        vaultKey: recoveryKey,
        owner: VECTOR_OWNER,
        vaultId: "vault_vector_v1",
        itemId: "item_vector_01",
        keyVersion: 1,
        clientRevision: 1,
        envelope: EXPECTED_RECORD_ENVELOPE,
      }),
    ).toEqual(recordPlaintext);

    const challenge = toBase64Url(new Uint8Array(32).fill(0x55));
    const proof = await signRecoveryProof(
      RECOVERY_SECRET,
      VECTOR_OWNER,
      challenge,
      "candDev_0123456789abcdef",
    );
    expect(proof).toEqual(EXPECTED_RECOVERY_PROOF);

    const edPublic = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: EXPECTED_RECOVERY_PUBLIC_KEY },
      "Ed25519",
      false,
      ["verify"],
    );
    expect(
      await crypto.subtle.verify(
        "Ed25519",
        edPublic,
        fromBase64Url(EXPECTED_RECOVERY_PROOF.signature, 64),
        utf8Bytes(recoveryProofMessage(challenge, "candDev_0123456789abcdef")),
      ),
    ).toBe(true);
  });
});
