import { createHash, createPublicKey, verify } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  decodeCbor,
  decryptRecord,
  derToEcdsaP1363,
  ecdsaP1363ToDer,
  encodeCbor,
  encryptRecord,
  exportEncryptedBackup,
  fromBase64Url,
  generatePasskeyCredential,
  importEncryptedBackup,
  initializeCloudVaultMaterial,
  PASSLUMA_PASSKEY_AAGUID,
  randomBytes,
  recordRequiresReaderVersion,
  rotateCloudVaultKeyMaterial,
  selectPasskeyAlgorithm,
  signPasskeyAssertion,
  toBase64Url,
  utf8Bytes,
  utf8String,
  validateVaultRecordPlaintext,
} from "./index.js";

const FAST_KDF = {
  kdf: "argon2id" as const,
  kdfVersion: 19 as const,
  m: 65536,
  t: 3,
  p: 1,
};

const TEST_OWNER = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_TestPool",
  subject: "user-passkey-test-001",
};

describe("WebAuthn FIDO2 Passkey Cryptography", () => {
  it("encodes and decodes canonical CBOR values including negative COSE ints and maps", () => {
    expect(Array.from(encodeCbor(-7))).toEqual([0x26]);
    expect(Array.from(encodeCbor(-257))).toEqual([0x39, 0x01, 0x00]);
    expect(decodeCbor(encodeCbor(-7))).toBe(-7);
    expect(decodeCbor(encodeCbor(-257))).toBe(-257);

    const sample = encodeCbor({
      authData: new Uint8Array([1, 2, 3]),
      fmt: "none",
      attStmt: {},
    });
    const decoded = decodeCbor(sample) as Map<unknown, unknown>;
    // Canonical CTAP2 order sorts keys by CBOR length then lex: "fmt", "attStmt", "authData"
    expect([...decoded.keys()]).toEqual(["fmt", "attStmt", "authData"]);
    expect(decoded.get("fmt")).toBe("none");
    expect(Array.from(decoded.get("authData") as Uint8Array)).toEqual([1, 2, 3]);
    expect((decoded.get("attStmt") as Map<unknown, unknown>).size).toBe(0);
  });

  it("converts ECDSA P1363 signatures to valid ASN.1 DER and back across edge cases", () => {
    // High bit set on both r and s -> requires 0x00 sign padding
    const highBit = new Uint8Array(64);
    highBit.fill(0x80);
    const derHigh = ecdsaP1363ToDer(highBit, 32);
    expect(derHigh[0]).toBe(0x30);
    expect(derToEcdsaP1363(derHigh, 32)).toEqual(highBit);

    // Leading zeros stripped while preserving coordinate width on round-trip
    const leadingZeros = new Uint8Array(64);
    leadingZeros[30] = 0x01;
    leadingZeros[31] = 0x23;
    leadingZeros[63] = 0x7f;
    const derTrimmed = ecdsaP1363ToDer(leadingZeros, 32);
    expect(derToEcdsaP1363(derTrimmed, 32)).toEqual(leadingZeros);
  });

  it("selects supported COSE algorithms with ES256 preference and RS256 fallback", () => {
    expect(selectPasskeyAlgorithm([])).toBe(-7);
    expect(
      selectPasskeyAlgorithm([
        { type: "public-key", alg: -257 },
        { type: "public-key", alg: -7 },
      ]),
    ).toBe(-7);
    expect(
      selectPasskeyAlgorithm([{ type: "public-key", alg: -257 }]),
    ).toBe(-257);
    expect(
      selectPasskeyAlgorithm([{ type: "public-key", alg: -8 }]),
    ).toBeNull();
  });

  it("generates a verifiable ES256 (-7) WebAuthn passkey and signs a valid FIDO2 assertion", async () => {
    const createChallenge = toBase64Url(randomBytes(32));
    const userHandle = toBase64Url(utf8Bytes("user-handle-42"));

    const created = await generatePasskeyCredential({
      rpId: "github.com",
      rpName: "GitHub",
      origin: "https://github.com",
      challenge: createChallenge,
      userHandle,
      userName: "alice@example.com",
      userDisplayName: "Alice Example",
      algorithm: -7,
    });

    expect(validateVaultRecordPlaintext(created.record)).toEqual(created.record);
    expect(recordRequiresReaderVersion(created.record)).toBe(2);
    expect(created.record.algorithm).toBe(-7);
    expect(created.record.aaguid).toBe(PASSLUMA_PASSKEY_AAGUID);

    // 1. Parse and verify clientDataJSON
    const clientData = JSON.parse(
      utf8String(fromBase64Url(created.response.clientDataJSON)),
    ) as Record<string, unknown>;
    expect(clientData).toEqual({
      type: "webauthn.create",
      challenge: createChallenge,
      origin: "https://github.com",
      crossOrigin: false,
    });

    // 2. Parse CBOR attestationObject as a real FIDO2 Relying Party server would
    const attestation = decodeCbor(
      fromBase64Url(created.response.attestationObject),
    ) as Map<string, unknown>;
    expect(attestation.get("fmt")).toBe("none");
    expect((attestation.get("attStmt") as Map<unknown, unknown>).size).toBe(0);
    const authData = attestation.get("authData") as Uint8Array;
    expect(authData).toEqual(fromBase64Url(created.response.authenticatorData));

    // rpIdHash (32) + flags (1) + signCount (4) + aaguid (16) + credLen (2) + credId (32) + coseKey
    const expectedRpIdHash = createHash("sha256").update("github.com").digest();
    expect(Buffer.from(authData.subarray(0, 32))).toEqual(expectedRpIdHash);
    expect(authData[32]).toBe(0x5d); // UP | UV | BE | BS | AT
    expect(new DataView(authData.buffer, authData.byteOffset + 33, 4).getUint32(0, false)).toBe(0);

    const credLen = new DataView(
      authData.buffer,
      authData.byteOffset + 53,
      2,
    ).getUint16(0, false);
    expect(credLen).toBe(32);
    const credId = authData.subarray(55, 55 + credLen);
    expect(toBase64Url(credId)).toBe(created.response.credentialId);

    const coseKey = decodeCbor(authData.subarray(55 + credLen)) as Map<
      number,
      unknown
    >;
    expect(coseKey.get(1)).toBe(2); // EC2
    expect(coseKey.get(3)).toBe(-7); // ES256
    expect(coseKey.get(-1)).toBe(1); // P-256
    const x = coseKey.get(-2) as Uint8Array;
    const y = coseKey.get(-3) as Uint8Array;
    expect(x.byteLength).toBe(32);
    expect(y.byteLength).toBe(32);

    const pubKeyFromCose = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: toBase64Url(x),
        y: toBase64Url(y),
      },
      format: "jwk",
    });
    const pubKeyFromSpki = createPublicKey({
      key: Buffer.from(fromBase64Url(created.response.publicKeySpki)),
      format: "der",
      type: "spki",
    });
    expect(
      pubKeyFromCose.export({ format: "der", type: "spki" }),
    ).toEqual(pubKeyFromSpki.export({ format: "der", type: "spki" }));

    // 3. Sign WebAuthn assertion and verify signature with Node crypto (DER default)
    const getChallenge = toBase64Url(randomBytes(32));
    const assertion = await signPasskeyAssertion({
      record: created.record,
      origin: "https://github.com",
      challenge: getChallenge,
    });

    expect(assertion.credentialId).toBe(created.record.credentialId);
    expect(assertion.userHandle).toBe(userHandle);

    const assertClientBytes = fromBase64Url(assertion.clientDataJSON);
    const assertClient = JSON.parse(utf8String(assertClientBytes)) as Record<
      string,
      unknown
    >;
    expect(assertClient).toEqual({
      type: "webauthn.get",
      challenge: getChallenge,
      origin: "https://github.com",
      crossOrigin: false,
    });

    const assertAuthData = fromBase64Url(assertion.authenticatorData);
    expect(assertAuthData.byteLength).toBe(37);
    expect(assertAuthData[32]).toBe(0x1d); // UP | UV | BE | BS

    const clientDataHash = createHash("sha256").update(assertClientBytes).digest();
    const signedBytes = Buffer.concat([
      Buffer.from(assertAuthData),
      clientDataHash,
    ]);
    const signatureDer = Buffer.from(fromBase64Url(assertion.signature));
    expect(verify("sha256", signedBytes, pubKeyFromCose, signatureDer)).toBe(true);
  });

  it("truncates multibyte and oversized passkey fields to valid UTF-8 vault bounds and rejects deeply nested CBOR", async () => {
    const deepCbor = new Uint8Array(40).fill(0x81);
    expect(() => decodeCbor(deepCbor)).toThrow(/maximum depth/i);

    const created = await generatePasskeyCredential({
      rpId: "Example.COM",
      rpName: "🔒".repeat(90),
      origin: "https://example.com",
      challenge: toBase64Url(randomBytes(32)),
      userHandle: toBase64Url(randomBytes(16)),
      userName: "あ".repeat(200),
      userDisplayName: "漢".repeat(120),
      algorithm: -7,
    });
    expect(created.record.rpId).toBe("example.com");
    const createdAuthData = fromBase64Url(created.response.authenticatorData);
    const expectedHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", utf8Bytes("example.com")),
    );
    expect(createdAuthData.subarray(0, 32)).toEqual(expectedHash);
    expect(utf8Bytes(created.record.title).byteLength).toBeLessThanOrEqual(256);
    expect(utf8Bytes(created.record.rpName).byteLength).toBeLessThanOrEqual(256);
    expect(utf8Bytes(created.record.userName).byteLength).toBeLessThanOrEqual(512);
    expect(
      utf8Bytes(created.record.userDisplayName).byteLength,
    ).toBeLessThanOrEqual(256);
    expect(() => validateVaultRecordPlaintext(created.record)).not.toThrow();
  });

  it("generates a verifiable RS256 (-257) WebAuthn passkey and signs a valid assertion", async () => {
    const created = await generatePasskeyCredential({
      rpId: "enterprise.example.com",
      rpName: "Enterprise Corp",
      origin: "https://enterprise.example.com",
      challenge: toBase64Url(randomBytes(32)),
      userHandle: toBase64Url(randomBytes(16)),
      userName: "bob@enterprise.example.com",
      userDisplayName: "Bob Enterprise",
      algorithm: -257,
    });

    const attestation = decodeCbor(
      fromBase64Url(created.response.attestationObject),
    ) as Map<string, unknown>;
    const authData = attestation.get("authData") as Uint8Array;
    const credLen = new DataView(
      authData.buffer,
      authData.byteOffset + 53,
      2,
    ).getUint16(0, false);
    const coseKey = decodeCbor(authData.subarray(55 + credLen)) as Map<
      number,
      unknown
    >;
    expect(coseKey.get(1)).toBe(3); // RSA
    expect(coseKey.get(3)).toBe(-257); // RS256

    const pubKeyFromCose = createPublicKey({
      key: {
        kty: "RSA",
        n: toBase64Url(coseKey.get(-1) as Uint8Array),
        e: toBase64Url(coseKey.get(-2) as Uint8Array),
      },
      format: "jwk",
    });

    const assertion = await signPasskeyAssertion({
      record: created.record,
      origin: "https://enterprise.example.com",
      challenge: toBase64Url(randomBytes(32)),
    });

    const signedBytes = Buffer.concat([
      Buffer.from(fromBase64Url(assertion.authenticatorData)),
      createHash("sha256")
        .update(fromBase64Url(assertion.clientDataJSON))
        .digest(),
    ]);
    expect(
      verify(
        "sha256",
        signedBytes,
        pubKeyFromCose,
        Buffer.from(fromBase64Url(assertion.signature)),
      ),
    ).toBe(true);
  });

  it("encrypts, backs up (v2), imports, and rotates vault keys for PASSKEY records cleanly", async () => {
    const created = await generatePasskeyCredential({
      rpId: "passkeys.example.test",
      rpName: "Passkeys Demo",
      origin: "https://passkeys.example.test",
      challenge: toBase64Url(randomBytes(32)),
      userHandle: toBase64Url(utf8Bytes("demo-user")),
      userName: "demo@example.test",
      userDisplayName: "Demo User",
      algorithm: -7,
    });

    const init = await initializeCloudVaultMaterial({
      owner: TEST_OWNER,
      password: "Correct-Horse-Battery-Staple-99!",
      passwordEntropy: { kdfParams: FAST_KDF },
    });

    const itemId = "item_passkey_test_0001";
    const encrypted = await encryptRecord({
      vaultKey: init.vaultKey,
      owner: TEST_OWNER,
      vaultId: init.vaultId,
      itemId,
      keyVersion: init.keyVersion,
      clientRevision: 1,
      plaintext: created.record,
      encryptionCount: 0,
    });

    const decrypted = await decryptRecord({
      vaultKey: init.vaultKey,
      owner: TEST_OWNER,
      vaultId: init.vaultId,
      itemId,
      keyVersion: init.keyVersion,
      clientRevision: 1,
      envelope: encrypted,
    });
    expect(decrypted).toEqual(created.record);

    // Backup v2 round-trip
    const backup = await exportEncryptedBackup({
      owner: TEST_OWNER,
      vaultId: init.vaultId,
      keyVersion: init.keyVersion,
      backupPassword: "Backup-Password-Strong-2026!",
      items: [{ itemId, revision: 1, plaintext: created.record }],
      entropy: { kdfParams: FAST_KDF },
    });
    const imported = await importEncryptedBackup({
      owner: TEST_OWNER,
      backupPassword: "Backup-Password-Strong-2026!",
      serializedBackup: backup,
    });
    expect(imported.manifest.version).toBe(2);
    expect(imported.items[0]?.plaintext).toEqual(created.record);

    // Key rotation re-encryption
    const rotated = await rotateCloudVaultKeyMaterial({
      owner: TEST_OWNER,
      vaultId: init.vaultId,
      currentKeyVersion: 1,
      nextKeyVersion: 2,
      currentEnvelope: init.keyEnvelope,
      currentPassword: "Correct-Horse-Battery-Staple-99!",
      items: [{ itemId, revision: 1, plaintext: created.record }],
      entropy: { kdfParams: FAST_KDF },
    });
    const decryptedAfterRotation = await decryptRecord({
      vaultKey: rotated.vaultKey,
      owner: TEST_OWNER,
      vaultId: init.vaultId,
      itemId,
      keyVersion: 2,
      clientRevision: 1,
      envelope: rotated.encryptedItems[0]!.envelope,
    });
    expect(decryptedAfterRotation).toEqual(created.record);
  });

  it("sets WebAuthn UV flag honestly based on userVerified (SEC-15)", async () => {
    const createdNoUv = await generatePasskeyCredential({
      rpId: "example.com",
      rpName: "Example",
      origin: "https://example.com",
      challenge: toBase64Url(randomBytes(32)),
      userHandle: toBase64Url(utf8Bytes("uv-user")),
      userName: "uv@example.com",
      userDisplayName: "UV User",
      algorithm: -7,
      userVerified: false,
    });
    const createFlags = fromBase64Url(createdNoUv.response.authenticatorData)[32]!;
    expect(createFlags & 0x01).toBe(0x01); // UP=1
    expect(createFlags & 0x04).toBe(0x00); // UV=0

    const assertNoUv = await signPasskeyAssertion({
      record: createdNoUv.record,
      origin: "https://example.com",
      challenge: toBase64Url(randomBytes(32)),
      userVerified: false,
    });
    const assertFlagsFalse = fromBase64Url(assertNoUv.authenticatorData)[32]!;
    expect(assertFlagsFalse & 0x01).toBe(0x01);
    expect(assertFlagsFalse & 0x04).toBe(0x00);

    const assertWithUv = await signPasskeyAssertion({
      record: createdNoUv.record,
      origin: "https://example.com",
      challenge: toBase64Url(randomBytes(32)),
      userVerified: true,
    });
    const assertFlagsTrue = fromBase64Url(assertWithUv.authenticatorData)[32]!;
    expect(assertFlagsTrue & 0x01).toBe(0x01);
    expect(assertFlagsTrue & 0x04).toBe(0x04);
  });
});
