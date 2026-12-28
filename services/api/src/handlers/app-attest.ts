import {
  createHash,
  timingSafeEqual,
  verify as verifySignature,
  X509Certificate,
} from "node:crypto";
import { importPKCS8, SignJWT } from "jose";

// Official Apple App Attestation Root CA (valid 2020-03-18 to 2045-03-15)
// SHA-256: 1C:B9:82:3B:A2:8B:A6:AD:2D:33:A0:06:94:1D:E2:AE:4F:51:3E:F1:D4:E8:31:B9:F7:E0:FA:7B:62:42:C9:32
export const APPLE_APP_ATTEST_ROOT_CA_PEM = `-----BEGIN CERTIFICATE-----
MIICITCCAaegAwIBAgIQC/O+DvHN0uD7jG5yH2IXmDAKBggqhkjOPQQDAzBSMSYw
JAYDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwK
QXBwbGUgSW5jLjETMBEGA1UECAwKQ2FsaWZvcm5pYTAeFw0yMDAzMTgxODMyNTNa
Fw00NTAzMTUwMDAwMDBaMFIxJjAkBgNVBAMMHUFwcGxlIEFwcCBBdHRlc3RhdGlv
biBSb290IENBMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9y
bmlhMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAERTHhmLW07ATaFQIEVwTtT4dyctdh
NbJhFs/Ii2FdCgAHGbpphY3+d8qjuDngIN3WVhQUBHAoMeQ/cLiP1sOUtgjqK9au
Yen1mMEvRq9Sk3Jm5X8U62H+xTD3FE9TgS41o0IwQDAPBgNVHRMBAf8EBTADAQH/
MB0GA1UdDgQWBBSskRBTM72+aEH/pwyp5frq5eWKoTAOBgNVHQ8BAf8EBAMCAQYw
CgYIKoZIzj0EAwMDaAAwZQIwQgFGnByvsiVbpTKwSga0kP0e8EeDS4+sQmTvb7vn
53O5+FRXgeLhpJ06ysC5PrOyAjEAp5U4xDgEgllF7En3VcE3iexZZtKeYnpqtijV
oyFraWVIyd/dganmrduC1bmTBGwD
-----END CERTIFICATE-----`;

const PROD_AAGUID = Buffer.from("appattest\0\0\0\0\0\0\0", "ascii");
const DEV_AAGUID = Buffer.from("appattestdevelop", "ascii");
// DER encoding of OID 1.2.840.113635.100.8.2 (Apple App Attest nonce extension)
const APPLE_NONCE_OID_DER = Buffer.from([
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x63, 0x64, 0x08, 0x02,
]);

function sha256(data: Buffer | string): Buffer {
  return createHash("sha256").update(data).digest();
}

function buffersEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

/**
 * Minimal, bounds-checked CBOR decoder covering the subset used by Apple App Attest
 * attestation and assertion objects (maps, arrays, byte strings, text strings, integers).
 */
export function decodeCbor(input: Buffer): unknown {
  let offset = 0;

  function readUint(addl: number): number {
    if (addl < 24) return addl;
    if (addl === 24) {
      if (offset + 1 > input.length) throw new Error("cbor_truncated");
      return input[offset++]!;
    }
    if (addl === 25) {
      if (offset + 2 > input.length) throw new Error("cbor_truncated");
      const v = input.readUInt16BE(offset);
      offset += 2;
      return v;
    }
    if (addl === 26) {
      if (offset + 4 > input.length) throw new Error("cbor_truncated");
      const v = input.readUInt32BE(offset);
      offset += 4;
      return v;
    }
    if (addl === 27) {
      if (offset + 8 > input.length) throw new Error("cbor_truncated");
      const hi = input.readUInt32BE(offset);
      const lo = input.readUInt32BE(offset + 4);
      offset += 8;
      return hi * 0x100000000 + lo;
    }
    throw new Error("cbor_unsupported_length");
  }

  function readValue(depth: number): unknown {
    if (depth > 8) throw new Error("cbor_too_deep");
    if (offset >= input.length) throw new Error("cbor_truncated");
    const initial = input[offset++]!;
    const major = initial >> 5;
    const addl = initial & 0x1f;

    if (major === 0) return readUint(addl);
    if (major === 1) return -1 - readUint(addl);
    if (major === 2) {
      const len = readUint(addl);
      if (offset + len > input.length) throw new Error("cbor_truncated");
      const slice = input.subarray(offset, offset + len);
      offset += len;
      return Buffer.from(slice);
    }
    if (major === 3) {
      const len = readUint(addl);
      if (offset + len > input.length) throw new Error("cbor_truncated");
      const str = input.subarray(offset, offset + len).toString("utf8");
      offset += len;
      return str;
    }
    if (major === 4) {
      const len = readUint(addl);
      if (len > 128) throw new Error("cbor_collection_too_large");
      const arr: unknown[] = [];
      for (let i = 0; i < len; i++) arr.push(readValue(depth + 1));
      return arr;
    }
    if (major === 5) {
      const len = readUint(addl);
      if (len > 128) throw new Error("cbor_collection_too_large");
      const obj: Record<string, unknown> = {};
      for (let i = 0; i < len; i++) {
        const k = readValue(depth + 1);
        const v = readValue(depth + 1);
        if (typeof k === "string" && k !== "__proto__" && k !== "constructor") {
          obj[k] = v;
        }
      }
      return obj;
    }
    if (major === 7) {
      if (addl === 20) return false;
      if (addl === 21) return true;
      if (addl === 22) return null;
      throw new Error("cbor_unsupported_simple");
    }
    throw new Error("cbor_unsupported_major");
  }

  const value = readValue(0);
  if (offset !== input.length) throw new Error("cbor_trailing_bytes");
  return value;
}

/**
 * Extracts the 32-byte nonce from the Apple App Attest certificate extension
 * OID 1.2.840.113635.100.8.2 inside a DER-encoded X.509 certificate.
 */
function extractAppleNonceFromCertDer(certDer: Buffer): Buffer | null {
  const oidIndex = certDer.indexOf(APPLE_NONCE_OID_DER);
  if (oidIndex < 0) return null;
  let pos = oidIndex + APPLE_NONCE_OID_DER.length;

  function readDerLength(): number | null {
    if (pos >= certDer.length) return null;
    const first = certDer[pos++]!;
    if ((first & 0x80) === 0) return first;
    const numBytes = first & 0x7f;
    if (numBytes === 0 || numBytes > 4 || pos + numBytes > certDer.length) {
      return null;
    }
    let len = 0;
    for (let i = 0; i < numBytes; i++) {
      len = (len << 8) | certDer[pos++]!;
    }
    return len;
  }

  // Optional BOOLEAN critical flag (0x01)
  if (certDer[pos] === 0x01) {
    pos++;
    const boolLen = readDerLength();
    if (boolLen === null || pos + boolLen > certDer.length) return null;
    pos += boolLen;
  }
  // extnValue OCTET STRING (0x04)
  if (certDer[pos] !== 0x04) return null;
  pos++;
  const extnLen = readDerLength();
  if (extnLen === null || pos + extnLen > certDer.length) return null;
  const end = pos + extnLen;

  // Inside extnValue: SEQUENCE (0x30) { [1] (0xa1) { OCTET STRING (0x04, len 32) } }
  if (certDer[pos] !== 0x30) return null;
  pos++;
  if (readDerLength() === null) return null;
  if (certDer[pos] !== 0xa1) return null;
  pos++;
  if (readDerLength() === null) return null;
  if (certDer[pos] !== 0x04) return null;
  pos++;
  const nonceLen = readDerLength();
  if (nonceLen !== 32 || pos + 32 > end) return null;
  return Buffer.from(certDer.subarray(pos, pos + 32));
}

function uncompressedP256KeyFromCert(cert: X509Certificate): Buffer {
  const jwk = cert.publicKey.export({ format: "jwk" }) as {
    kty?: string;
    crv?: string;
    x?: string;
    y?: string;
  };
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
    throw new Error("invalid_attestation_key");
  }
  const x = Buffer.from(jwk.x, "base64url");
  const y = Buffer.from(jwk.y, "base64url");
  if (x.length !== 32 || y.length !== 32) {
    throw new Error("invalid_attestation_key");
  }
  return Buffer.concat([Buffer.from([0x04]), x, y]);
}

function assertCertValidAt(cert: X509Certificate, nowMs: number): void {
  const from = Date.parse(cert.validFrom);
  const to = Date.parse(cert.validTo);
  if (!Number.isFinite(from) || !Number.isFinite(to) || nowMs < from || nowMs > to) {
    throw new Error("attestation_cert_expired");
  }
}

export function verifyAppleAttestation(params: {
  keyIdBase64: string;
  attestationBase64: string;
  challenge: string;
  appId: string;
  allowDevelopment?: boolean;
  rootCaPem?: string;
  nowMs?: number;
}): { publicKeyPem: string } {
  const nowMs = params.nowMs ?? Date.now();
  const keyIdBytes = Buffer.from(params.keyIdBase64, "base64");
  if (keyIdBytes.length !== 32) {
    throw new Error("invalid_key_id");
  }

  const raw = Buffer.from(params.attestationBase64, "base64");
  if (raw.length === 0 || raw.length > 16384) {
    throw new Error("invalid_attestation");
  }
  const parsed = decodeCbor(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("invalid_attestation");
  }
  const obj = parsed as Record<string, unknown>;
  if (obj.fmt !== "apple-appattest") {
    throw new Error("invalid_attestation_fmt");
  }
  if (!Buffer.isBuffer(obj.authData) || obj.authData.length < 55) {
    throw new Error("invalid_auth_data");
  }
  const attStmt = obj.attStmt as Record<string, unknown> | undefined;
  const x5c = attStmt?.x5c;
  if (
    !Array.isArray(x5c) ||
    x5c.length < 2 ||
    !Buffer.isBuffer(x5c[0]) ||
    !Buffer.isBuffer(x5c[1])
  ) {
    throw new Error("invalid_attestation_chain");
  }

  const credCert = new X509Certificate(x5c[0]);
  const intermediateCert = new X509Certificate(x5c[1]);
  const rootCert = new X509Certificate(
    params.rootCaPem ?? APPLE_APP_ATTEST_ROOT_CA_PEM,
  );

  assertCertValidAt(credCert, nowMs);
  assertCertValidAt(intermediateCert, nowMs);
  if (
    !credCert.verify(intermediateCert.publicKey) ||
    !intermediateCert.verify(rootCert.publicKey)
  ) {
    throw new Error("attestation_chain_untrusted");
  }

  const authData = obj.authData;
  const expectedRpIdHash = sha256(params.appId);
  if (!buffersEqual(authData.subarray(0, 32), expectedRpIdHash)) {
    throw new Error("attestation_rpid_mismatch");
  }
  const signCount = authData.readUInt32BE(33);
  if (signCount !== 0) {
    throw new Error("attestation_nonzero_counter");
  }

  const aaguid = authData.subarray(37, 53);
  const isProd = buffersEqual(aaguid, PROD_AAGUID);
  const isDev = Boolean(params.allowDevelopment) && buffersEqual(aaguid, DEV_AAGUID);
  if (!isProd && !isDev) {
    throw new Error("attestation_aaguid_mismatch");
  }

  const credIdLen = authData.readUInt16BE(53);
  if (credIdLen !== 32 || 55 + credIdLen > authData.length) {
    throw new Error("attestation_cred_id_invalid");
  }
  const credId = authData.subarray(55, 55 + credIdLen);
  if (!buffersEqual(credId, keyIdBytes)) {
    throw new Error("attestation_key_id_mismatch");
  }

  const pubKeyHash = sha256(uncompressedP256KeyFromCert(credCert));
  if (!buffersEqual(pubKeyHash, keyIdBytes)) {
    throw new Error("attestation_pubkey_mismatch");
  }

  const certNonce = extractAppleNonceFromCertDer(Buffer.from(credCert.raw));
  const clientDataHash = sha256(Buffer.from(params.challenge, "utf8"));
  const expectedNonce = sha256(Buffer.concat([authData, clientDataHash]));
  if (!certNonce || !buffersEqual(certNonce, expectedNonce)) {
    throw new Error("attestation_nonce_mismatch");
  }

  return {
    publicKeyPem: credCert.publicKey
      .export({ type: "spki", format: "pem" })
      .toString(),
  };
}

export function verifyAppleAssertion(params: {
  assertionBase64: string;
  clientDataBytes: Buffer;
  appId: string;
  publicKeyPem: string;
  previousSignCount: number;
}): { signCount: number } {
  const raw = Buffer.from(params.assertionBase64, "base64");
  if (raw.length === 0 || raw.length > 4096) {
    throw new Error("invalid_assertion");
  }
  const parsed = decodeCbor(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("invalid_assertion");
  }
  const obj = parsed as Record<string, unknown>;
  if (
    !Buffer.isBuffer(obj.signature) ||
    !Buffer.isBuffer(obj.authenticatorData) ||
    obj.authenticatorData.length < 37
  ) {
    throw new Error("invalid_assertion");
  }

  const authenticatorData = obj.authenticatorData;
  const expectedRpIdHash = sha256(params.appId);
  if (!buffersEqual(authenticatorData.subarray(0, 32), expectedRpIdHash)) {
    throw new Error("assertion_rpid_mismatch");
  }

  const signCount = authenticatorData.readUInt32BE(33);
  if (signCount <= params.previousSignCount) {
    throw new Error("assertion_counter_replay");
  }

  const clientDataHash = sha256(params.clientDataBytes);
  const nonce = sha256(Buffer.concat([authenticatorData, clientDataHash]));
  const ok = verifySignature(
    "sha256",
    nonce,
    params.publicKeyPem,
    obj.signature,
  );
  if (!ok) {
    throw new Error("assertion_signature_invalid");
  }

  return { signCount };
}

type GoogleServiceAccount = {
  client_email: string;
  private_key: string;
  token_uri?: string;
};

// PERF-5: Cache imported RS256 private key and Google OAuth2 bearer token across
// warm Lambda invocations so Android logins don't pay PKCS8 import + OAuth RTT
// on every request inside the Lambda timeout.
let cachedPlayIntegrityKey: {
  fingerprint: string;
  key: Awaited<ReturnType<typeof importPKCS8>>;
} | null = null;
let cachedPlayIntegrityToken: {
  fingerprint: string;
  accessToken: string;
  expiresAtMs: number;
} | null = null;

async function getPlayIntegrityAccessToken(
  creds: GoogleServiceAccount,
  fingerprint: string,
  fetchFn: typeof fetch,
  useCache: boolean,
): Promise<string | null> {
  if (
    useCache &&
    cachedPlayIntegrityToken &&
    cachedPlayIntegrityToken.fingerprint === fingerprint &&
    cachedPlayIntegrityToken.expiresAtMs > Date.now()
  ) {
    return cachedPlayIntegrityToken.accessToken;
  }

  let privateKey: Awaited<ReturnType<typeof importPKCS8>>;
  if (useCache && cachedPlayIntegrityKey?.fingerprint === fingerprint) {
    privateKey = cachedPlayIntegrityKey.key;
  } else {
    privateKey = await importPKCS8(creds.private_key, "RS256");
    if (useCache) {
      cachedPlayIntegrityKey = { fingerprint, key: privateKey };
    }
  }

  const tokenUri = creds.token_uri || "https://oauth2.googleapis.com/token";
  const assertion = await new SignJWT({
    scope: "https://www.googleapis.com/auth/playintegrity",
  })
    .setProtectedHeader({ alg: "RS256", typ: "JWT" })
    .setIssuer(creds.client_email)
    .setAudience(tokenUri)
    .setIssuedAt()
    .setExpirationTime("5m")
    .sign(privateKey);

  const tokenRes = await fetchFn(tokenUri, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion,
    }),
    signal: AbortSignal.timeout(4000),
  });
  if (!tokenRes.ok) return null;
  const tokenPayload = (await tokenRes.json()) as {
    access_token?: string;
    expires_in?: number;
  };
  if (!tokenPayload.access_token) return null;

  if (useCache) {
    const ttlSeconds =
      typeof tokenPayload.expires_in === "number" &&
      Number.isFinite(tokenPayload.expires_in) &&
      tokenPayload.expires_in > 120
        ? tokenPayload.expires_in - 60
        : 3000;
    cachedPlayIntegrityToken = {
      fingerprint,
      accessToken: tokenPayload.access_token,
      expiresAtMs: Date.now() + ttlSeconds * 1000,
    };
  }
  return tokenPayload.access_token;
}

export async function verifyPlayIntegrityToken(params: {
  integrityToken: string;
  expectedNonce: string;
  packageName: string;
  serviceAccountJson: string;
  fetchFn?: typeof fetch;
}): Promise<boolean> {
  const useCache = params.fetchFn === undefined;
  const fetchFn = params.fetchFn ?? fetch;
  let creds: GoogleServiceAccount;
  try {
    creds = JSON.parse(params.serviceAccountJson) as GoogleServiceAccount;
  } catch {
    return false;
  }
  if (!creds.client_email || !creds.private_key) return false;

  try {
    const fingerprint = sha256(
      Buffer.from(params.serviceAccountJson, "utf8"),
    ).toString("hex");
    let accessToken = await getPlayIntegrityAccessToken(
      creds,
      fingerprint,
      fetchFn,
      useCache,
    );
    if (!accessToken) return false;

    const decodeUrl = `https://playintegrity.googleapis.com/v1/${encodeURIComponent(params.packageName)}:decodeIntegrityToken`;
    let decodeRes = await fetchFn(decodeUrl, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ integrity_token: params.integrityToken }),
      signal: AbortSignal.timeout(4000),
    });
    if (decodeRes.status === 401 && useCache) {
      cachedPlayIntegrityToken = null;
      accessToken = await getPlayIntegrityAccessToken(
        creds,
        fingerprint,
        fetchFn,
        true,
      );
      if (!accessToken) return false;
      decodeRes = await fetchFn(decodeUrl, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ integrity_token: params.integrityToken }),
        signal: AbortSignal.timeout(4000),
      });
    }
    if (!decodeRes.ok) return false;
    const decoded = (await decodeRes.json()) as {
      tokenPayloadExternal?: {
        requestDetails?: {
          requestPackageName?: string;
          nonce?: string;
        };
        appIntegrity?: {
          appRecognitionVerdict?: string;
        };
        deviceIntegrity?: {
          deviceRecognitionVerdict?: string[];
        };
      };
    };
    const payload = decoded.tokenPayloadExternal;
    if (!payload) return false;
    if (payload.requestDetails?.requestPackageName !== params.packageName) {
      return false;
    }
    const nonce = payload.requestDetails?.nonce ?? "";
    if (
      !buffersEqual(
        Buffer.from(nonce, "utf8"),
        Buffer.from(params.expectedNonce, "utf8"),
      )
    ) {
      return false;
    }
    if (payload.appIntegrity?.appRecognitionVerdict !== "PLAY_RECOGNIZED") {
      return false;
    }
    const verdicts = payload.deviceIntegrity?.deviceRecognitionVerdict ?? [];
    return (
      verdicts.includes("MEETS_DEVICE_INTEGRITY") ||
      verdicts.includes("MEETS_STRONG_INTEGRITY")
    );
  } catch {
    return false;
  }
}
