import { sha256Base64Url, toBase64Url, utf8Bytes } from "@passluma/crypto";

export type P256PublicJwk = {
  crv: "P-256";
  kty: "EC";
  x: string;
  y: string;
};

export type DPoPKeyPair = {
  privateKey?: CryptoKey;
  signRaw?: (data: Uint8Array) => Promise<Uint8Array>;
  publicJwk: P256PublicJwk;
};

export async function signWithDPoPKey(
  keyPair: DPoPKeyPair,
  data: Uint8Array,
): Promise<Uint8Array> {
  if (keyPair.signRaw) {
    return keyPair.signRaw(data);
  }
  if (!keyPair.privateKey) {
    throw new Error("DPoP key pair has no signing backend");
  }
  const sig = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    keyPair.privateKey,
    new Uint8Array(data),
  );
  return new Uint8Array(sig);
}

export type DPoPProofInput = {
  keyPair: DPoPKeyPair;
  method: "GET" | "POST" | "PATCH" | "DELETE";
  origin: string;
  path: string;
  accessToken: string;
  body?: string;
  rawQuery?: string;
  nowSeconds?: number;
};

export async function generateDeviceDPoPKeyPair(): Promise<DPoPKeyPair> {
  const generated = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const exported = await crypto.subtle.exportKey("jwk", generated.publicKey);
  if (
    exported.kty !== "EC" ||
    exported.crv !== "P-256" ||
    typeof exported.x !== "string" ||
    typeof exported.y !== "string"
  ) {
    throw new Error("Invalid generated P-256 public JWK");
  }
  return {
    privateKey: generated.privateKey,
    publicJwk: {
      crv: "P-256",
      kty: "EC",
      x: exported.x,
      y: exported.y,
    },
  };
}

export async function exportDPoPPrivateJwk(
  privateKey: CryptoKey,
): Promise<JsonWebKey> {
  return crypto.subtle.exportKey("jwk", privateKey);
}

export async function importDPoPKeyPair(
  privateJwk: JsonWebKey,
): Promise<DPoPKeyPair> {
  if (
    privateJwk.kty !== "EC" ||
    privateJwk.crv !== "P-256" ||
    typeof privateJwk.x !== "string" ||
    typeof privateJwk.y !== "string" ||
    typeof privateJwk.d !== "string"
  ) {
    throw new Error("Invalid stored P-256 private JWK");
  }
  const privateKey = await crypto.subtle.importKey(
    "jwk",
    privateJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  return {
    privateKey,
    publicJwk: {
      crv: "P-256",
      kty: "EC",
      x: privateJwk.x,
      y: privateJwk.y,
    },
  };
}

function randomJti(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

/**
 * Builds an RFC 9449 ES256 DPoP proof matching `services/api/src/handlers/device-proof.ts`.
 */
export async function createDPoPProof(input: DPoPProofInput): Promise<string> {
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
  const signature = await signWithDPoPKey(
    input.keyPair,
    utf8Bytes(signingInput),
  );
  return `${signingInput}.${toBase64Url(signature)}`;
}
