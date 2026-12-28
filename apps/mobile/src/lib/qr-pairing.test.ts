import { describe, expect, it } from "vitest";
import { encodeQrMatrix } from "./qr-matrix";
import {
  buildQrPairingUri,
  isQrPairingExpired,
  parseQrPairingUri,
} from "./qr-pairing";

describe("QR device pairing URI & matrix encoder", () => {
  const nonce = "A".repeat(22);
  const thumbprint = "B".repeat(43);

  it("round-trips a valid passluma://pair URI with label and expiry", () => {
    const uri = buildQrPairingUri({
      challengeId: nonce,
      nonce,
      candidatePubKeyThumbprint: thumbprint,
      deviceLabel: "iPhone 17 Pro",
      expiresAt: 1_900_000_000,
    });
    expect(uri.startsWith("passluma://pair?")).toBe(true);

    const parsed = parseQrPairingUri(uri);
    expect(parsed).toEqual({
      challengeId: nonce,
      nonce,
      candidatePubKeyThumbprint: thumbprint,
      pairing: `${nonce}.${thumbprint}`,
      deviceLabel: "iPhone 17 Pro",
      expiresAt: 1_900_000_000,
    });
    expect(isQrPairingExpired(parsed!, 1_899_999_900)).toBe(false);
    expect(isQrPairingExpired(parsed!, 1_900_000_001)).toBe(true);
  });

  it("rejects mismatched challenge/nonce, wrong schemes, and bad thumbprints", () => {
    expect(parseQrPairingUri("https://evil.example/pair?c=1&n=1&k=2")).toBeNull();
    expect(
      parseQrPairingUri(
        `passluma://pair?c=${nonce}&n=${"C".repeat(22)}&k=${thumbprint}`,
      ),
    ).toBeNull();
    expect(
      parseQrPairingUri(`passluma://pair?c=${nonce}&n=${nonce}&k=short`),
    ).toBeNull();
  });

  it("encodes a valid QR matrix with finder patterns for pairing URIs", () => {
    const uri = buildQrPairingUri({
      challengeId: nonce,
      nonce,
      candidatePubKeyThumbprint: thumbprint,
      deviceLabel: "iPhone",
      expiresAt: 1_900_000_000,
    });
    const qr = encodeQrMatrix(uri);
    expect(qr.size).toBeGreaterThanOrEqual(29);
    expect(qr.modules).toHaveLength(qr.size);
    // Top-left 7x7 finder border is dark, inner ring is light, center 3x3 is dark
    expect(qr.modules[0]![0]).toBe(true);
    expect(qr.modules[1]![1]).toBe(false);
    expect(qr.modules[3]![3]).toBe(true);
    // Top-right finder center
    expect(qr.modules[3]![qr.size - 4]).toBe(true);
    // Bottom-left finder center
    expect(qr.modules[qr.size - 4]![3]).toBe(true);
  });
});
