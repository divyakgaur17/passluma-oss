import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import { decodeCbor, verifyAppleAssertion } from "./src/handlers/app-attest";

function encodeCborBytes(bytes: Buffer): Buffer {
  if (bytes.length < 24) return Buffer.concat([Buffer.from([0x40 | bytes.length]), bytes]);
  if (bytes.length < 256) return Buffer.concat([Buffer.from([0x58, bytes.length]), bytes]);
  const hdr = Buffer.alloc(3);
  hdr[0] = 0x59;
  hdr.writeUInt16BE(bytes.length, 1);
  return Buffer.concat([hdr, bytes]);
}

function encodeCborText(text: string): Buffer {
  const bytes = Buffer.from(text, "utf8");
  return Buffer.concat([Buffer.from([0x60 | bytes.length]), bytes]);
}

function encodeAssertionCbor(authenticatorData: Buffer, signature: Buffer): string {
  return Buffer.concat([
    Buffer.from([0xa2]), // map(2)
    encodeCborText("authenticatorData"),
    encodeCborBytes(authenticatorData),
    encodeCborText("signature"),
    encodeCborBytes(signature),
  ]).toString("base64");
}

describe("Apple App Attest verification", () => {
  it("verifies a valid ECDSA-SHA256 assertion and rejects replays or wrong appId", () => {
    const appId = "82CR736PX9.com.passluma.app";
    const { privateKey, publicKey } = generateKeyPairSync("ec", {
      namedCurve: "P-256",
    });
    const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();

    const rpIdHash = createHash("sha256").update(appId).digest();
    const authData = Buffer.alloc(37);
    rpIdHash.copy(authData, 0);
    authData[32] = 0x01;
    authData.writeUInt32BE(1, 33);

    const clientDataBytes = Buffer.from(
      JSON.stringify({ challenge: "nonce-123", email: "user@example.test" }),
      "utf8",
    );
    const clientDataHash = createHash("sha256").update(clientDataBytes).digest();
    const nonce = createHash("sha256")
      .update(Buffer.concat([authData, clientDataHash]))
      .digest();
    const signature = sign("sha256", nonce, privateKey);
    const assertionBase64 = encodeAssertionCbor(authData, signature);

    expect(
      verifyAppleAssertion({
        assertionBase64,
        clientDataBytes,
        appId,
        publicKeyPem,
        previousSignCount: 0,
      }),
    ).toEqual({ signCount: 1 });

    // Replay with previousSignCount >= 1 must fail
    expect(() =>
      verifyAppleAssertion({
        assertionBase64,
        clientDataBytes,
        appId,
        publicKeyPem,
        previousSignCount: 1,
      }),
    ).toThrow("assertion_counter_replay");

    // Wrong appId must fail
    expect(() =>
      verifyAppleAssertion({
        assertionBase64,
        clientDataBytes,
        appId: "OTHERTEAM.com.evil.app",
        publicKeyPem,
        previousSignCount: 0,
      }),
    ).toThrow("assertion_rpid_mismatch");

    // Tampered clientData must fail
    expect(() =>
      verifyAppleAssertion({
        assertionBase64,
        clientDataBytes: Buffer.from("tampered", "utf8"),
        appId,
        publicKeyPem,
        previousSignCount: 0,
      }),
    ).toThrow("assertion_signature_invalid");
  });

  it("rejects trailing bytes in CBOR", () => {
    expect(() => decodeCbor(Buffer.from([0x01, 0x02]))).toThrow(
      "cbor_trailing_bytes",
    );
  });
});
