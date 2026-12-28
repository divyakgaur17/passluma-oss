import { createHash, createPublicKey } from "node:crypto";
import { compactVerify, decodeProtectedHeader, importJWK } from "jose";
import { header, type GatewayEvent } from "./gateway.js";

const digest = (value: string) =>
  createHash("sha256").update(value).digest("base64url");

export function base64urlBytes(value: unknown, bytes: number): value is string {
  if (typeof value !== "string" || !/^[\w-]+$/.test(value)) return false;
  const data = Buffer.from(value, "base64url");
  return data.length === bytes && data.toString("base64url") === value;
}

// The normalized P-256 JWK uses RFC 7638 member order.
export function jwkThumbprint(jwk: string): string {
  return digest(jwk);
}

export function parseP256Jwk(x: unknown, y: unknown) {
  if (!base64urlBytes(x, 32) || !base64urlBytes(y, 32)) return null;
  try {
    const normalized = { crv: "P-256", kty: "EC", x, y };
    return {
      key: createPublicKey({ key: normalized, format: "jwk" }),
      jwk: JSON.stringify(normalized),
    };
  } catch {
    return null;
  }
}

// Gateway validates the Cognito bearer. The application additionally verifies
// possession of a P-256 key and binds the proof to the exact command body.
export async function deviceProof(
  event: GatewayEvent,
  path: string,
  origin: string,
  method: "GET" | "POST" | "PATCH" | "DELETE" = "POST",
  rawQuery?: string,
) {
  const jwt = header(event, "dpop");
  const bearer = header(event, "authorization")?.match(
    /^Bearer ([^\s,]+)$/i,
  )?.[1];
  const body = event.body ?? "";
  if (
    !bearer ||
    !jwt ||
    jwt.length > 2048 ||
    ((method === "POST" || method === "PATCH") && !event.body) ||
    (method === "GET" && Boolean(event.body))
  )
    return null;
  try {
    const protectedHeader = decodeProtectedHeader(jwt);
    const { jwk } = protectedHeader;
    if (
      protectedHeader.typ !== "dpop+jwt" ||
      protectedHeader.alg !== "ES256" ||
      !jwk ||
      jwk.kty !== "EC" ||
      jwk.crv !== "P-256" ||
      Object.keys(jwk).some((k) => !["crv", "kty", "x", "y"].includes(k)) ||
      !base64urlBytes(jwk.x, 32) ||
      !base64urlBytes(jwk.y, 32)
    )
      return null;
    const normalized = { crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y };
    const key = await importJWK(normalized, "ES256");
    const verified = await compactVerify(jwt, key, { algorithms: ["ES256"] });
    const claims = JSON.parse(
      new TextDecoder("utf-8", { fatal: true }).decode(verified.payload),
    );
    const now = Math.floor(Date.now() / 1000);
    if (
      claims.htm !== method ||
      claims.htu !== origin + path ||
      claims.ath !== digest(bearer) ||
      claims.body_hash !== digest(body) ||
      (rawQuery !== undefined && claims.query_hash !== digest(rawQuery)) ||
      !Number.isSafeInteger(claims.iat) ||
      claims.iat < now - 60 ||
      claims.iat > now + 5 ||
      typeof claims.jti !== "string" ||
      !/^[\w-]{16,128}$/.test(claims.jti)
    )
      return null;
    const publicKey = JSON.stringify(normalized);
    return {
      publicKey,
      deviceId: jwkThumbprint(publicKey),
      proofId: claims.jti as string,
      validUntil: (claims.iat as number) + 61,
    };
  } catch {
    return null;
  }
}
