import { describe, expect, it, vi } from "vitest";
import { fromBase64Url, toBase64Url } from "@passluma/crypto";
import { createInMemoryNativeAdapter } from "./native-bridge";
import {
  createDesktopDPoPProof,
  getOrCreateDesktopDPoPKeyPair,
} from "./dpop";

describe("desktop DPoP keypair & RFC 9449 proof generation", () => {
  it("uses macOS Secure Enclave hardware key when available", async () => {
    const adapter = createInMemoryNativeAdapter();
    const fakeJwk = {
      kty: "EC" as const,
      crv: "P-256" as const,
      x: toBase64Url(new Uint8Array(32).fill(1)),
      y: toBase64Url(new Uint8Array(32).fill(2)),
    };
    const fakeSig = new Uint8Array(64).fill(9);
    const seSignSpy = vi.fn().mockResolvedValue(toBase64Url(fakeSig));
    adapter.seDpopGetOrCreatePublicJwk = vi.fn().mockResolvedValue(fakeJwk);
    adapter.seDpopSign = seSignSpy;

    const kp = await getOrCreateDesktopDPoPKeyPair(adapter);
    expect(kp.backend).toBe("secure_enclave");
    expect(kp.publicJwk).toEqual(fakeJwk);

    const proof = await createDesktopDPoPProof({
      keyPair: kp,
      method: "GET",
      origin: "https://api.passluma.com",
      path: "/api/v1/sync/pull",
      rawQuery: "limit=100",
      accessToken: "test-access-token",
      nowSeconds: 1_750_000_000,
    });

    const parts = proof.split(".");
    expect(parts).toHaveLength(3);
    const header = JSON.parse(
      new TextDecoder().decode(fromBase64Url(parts[0]!)),
    ) as Record<string, unknown>;
    const payload = JSON.parse(
      new TextDecoder().decode(fromBase64Url(parts[1]!)),
    ) as Record<string, unknown>;

    expect(header.typ).toBe("dpop+jwt");
    expect(header.alg).toBe("ES256");
    expect(header.jwk).toEqual(fakeJwk);
    expect(payload.htm).toBe("GET");
    expect(payload.htu).toBe("https://api.passluma.com/api/v1/sync/pull");
    expect(typeof payload.ath).toBe("string");
    expect(typeof payload.body_hash).toBe("string");
    expect(typeof payload.query_hash).toBe("string");
    expect(payload.iat).toBe(1_750_000_000);
    expect(seSignSpy).toHaveBeenCalledTimes(1);
    expect(fromBase64Url(parts[2]!)).toEqual(fakeSig);
  });

  it("falls back to Keychain-persisted software P-256 key and produces verifiable ES256 signature", async () => {
    const adapter = createInMemoryNativeAdapter();
    const kp1 = await getOrCreateDesktopDPoPKeyPair(adapter);
    expect(kp1.backend).toBe("software");

    // Second call reloads the persisted key from Keychain store
    const kp2 = await getOrCreateDesktopDPoPKeyPair(adapter);
    expect(kp2.backend).toBe("software");
    expect(kp2.publicJwk).toEqual(kp1.publicJwk);

    const proof = await createDesktopDPoPProof({
      keyPair: kp2,
      method: "POST",
      origin: "https://api.passluma.com",
      path: "/api/v1/sync/push",
      accessToken: "access-token-123",
      body: JSON.stringify({ hello: "world" }),
    });

    const [encodedHeader, encodedPayload, encodedSig] = proof.split(".");
    const verifyKey = await crypto.subtle.importKey(
      "jwk",
      kp2.publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const valid = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      verifyKey,
      fromBase64Url(encodedSig!),
      new TextEncoder().encode(`${encodedHeader}.${encodedPayload}`),
    );
    expect(valid).toBe(true);
  });
});
