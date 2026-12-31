import {
  fromBase64Url,
  sha256Base64Url,
  toBase64Url,
  utf8Bytes,
} from "@passluma/crypto";
import type { DesktopNativeAdapter } from "./native-bridge";

const SOFTWARE_DPOP_KEYCHAIN_KEY = "passluma.desktop.dpop.software.v1";

export type P256PublicJwk = {
  crv: "P-256";
  kty: "EC";
  x: string;
  y: string;
};

export type DesktopDPoPKeyPair = {
  backend: "secure_enclave" | "software";
  publicJwk: P256PublicJwk;
  signRaw: (data: Uint8Array) => Promise<Uint8Array>;
};

export type DPoPProofInput = {
  keyPair: DesktopDPoPKeyPair;
  method: "GET" | "POST" | "PATCH" | "DELETE";
  origin: string;
  path: string;
  accessToken: string;
  body?: string;
  rawQuery?: string;
  nowSeconds?: number;
};

function randomJti(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/**
 * Loads or creates the device's DPoP P-256 signing keypair:
 * - Prefers macOS hardware Secure Enclave (`SecureEnclave.P256.Signing.PrivateKey`).
 * - Falls back to a software ECDSA P-256 key stored in macOS Keychain when
 *   running on unsupported hardware, VMs, or non-Tauri test environments.
 */
export async function getOrCreateDesktopDPoPKeyPair(
  native: DesktopNativeAdapter,
): Promise<DesktopDPoPKeyPair> {
  const hwJwk = await native.seDpopGetOrCreatePublicJwk().catch(() => null);
  if (
    hwJwk &&
    hwJwk.kty === "EC" &&
    hwJwk.crv === "P-256" &&
    typeof hwJwk.x === "string" &&
    typeof hwJwk.y === "string"
  ) {
    return {
      backend: "secure_enclave",
      publicJwk: { kty: "EC", crv: "P-256", x: hwJwk.x, y: hwJwk.y },
      signRaw: async (data: Uint8Array) => {
        const sigB64 = await native.seDpopSign(toBase64Url(data));
        return fromBase64Url(sigB64);
      },
    };
  }

  const savedRaw = await native
    .sessionStoreLoad(SOFTWARE_DPOP_KEYCHAIN_KEY)
    .catch(() => null);
  if (savedRaw) {
    try {
      const parsed = JSON.parse(savedRaw) as JsonWebKey;
      if (
        parsed.kty === "EC" &&
        parsed.crv === "P-256" &&
        typeof parsed.x === "string" &&
        typeof parsed.y === "string" &&
        typeof parsed.d === "string"
      ) {
        const privateKey = await crypto.subtle.importKey(
          "jwk",
          parsed,
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["sign"],
        );
        return {
          backend: "software",
          publicJwk: { kty: "EC", crv: "P-256", x: parsed.x, y: parsed.y },
          signRaw: async (data: Uint8Array) =>
            new Uint8Array(
              await crypto.subtle.sign(
                { name: "ECDSA", hash: "SHA-256" },
                privateKey,
                new Uint8Array(data),
              ),
            ),
        };
      }
    } catch {
      // Regenerate below if corrupted
    }
  }

  const generated = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const exportedPrivate = await crypto.subtle.exportKey(
    "jwk",
    generated.privateKey,
  );
  if (
    exportedPrivate.kty !== "EC" ||
    exportedPrivate.crv !== "P-256" ||
    typeof exportedPrivate.x !== "string" ||
    typeof exportedPrivate.y !== "string"
  ) {
    throw new Error("Invalid generated P-256 DPoP key");
  }
  await native
    .sessionStoreSave(
      SOFTWARE_DPOP_KEYCHAIN_KEY,
      JSON.stringify(exportedPrivate),
    )
    .catch(() => {});

  const nonExtractable = await crypto.subtle.importKey(
    "jwk",
    exportedPrivate,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  return {
    backend: "software",
    publicJwk: {
      kty: "EC",
      crv: "P-256",
      x: exportedPrivate.x,
      y: exportedPrivate.y,
    },
    signRaw: async (data: Uint8Array) =>
      new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          nonExtractable,
          new Uint8Array(data),
        ),
      ),
  };
}

export async function deleteDesktopDPoPKeys(
  native: DesktopNativeAdapter,
): Promise<void> {
  await Promise.all([
    native.seDpopDeleteKey().catch(() => false),
    native.sessionStoreDelete(SOFTWARE_DPOP_KEYCHAIN_KEY).catch(() => false),
  ]);
}

/**
 * Builds an RFC 9449 ES256 DPoP proof matching `services/api/src/handlers/device-proof.ts`.
 */
export async function createDesktopDPoPProof(
  input: DPoPProofInput,
): Promise<string> {
  const body = input.body ?? "";
  const header = {
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: input.keyPair.publicJwk,
  };
  const payload: Record<string, unknown> = {
    htm: input.method,
    htu: input.origin + input.path,
    ath: await sha256Base64Url(utf8Bytes(input.accessToken)),
    body_hash: await sha256Base64Url(utf8Bytes(body)),
    iat: input.nowSeconds ?? Math.floor(Date.now() / 1000),
    jti: randomJti(),
  };
  if (input.rawQuery !== undefined) {
    payload.query_hash = await sha256Base64Url(utf8Bytes(input.rawQuery));
  }

  const encodedHeader = toBase64Url(utf8Bytes(JSON.stringify(header)));
  const encodedPayload = toBase64Url(utf8Bytes(JSON.stringify(payload)));
  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const signature = await input.keyPair.signRaw(utf8Bytes(signingInput));
  return `${signingInput}.${toBase64Url(signature)}`;
}
