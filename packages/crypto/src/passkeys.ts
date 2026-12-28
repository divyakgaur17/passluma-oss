import {
  concatBytes,
  fromBase64Url,
  randomBytes,
  toBase64Url,
  toExactBytes,
  utf8Bytes,
  utf8String,
} from "./encoding.js";
import {
  PASSKEY_COSE_ALGORITHMS,
  type PasskeyCoseAlgorithm,
  type PasskeyRecordPlaintext,
  type PasskeyTransport,
} from "./records.js";

/**
 * PassLuma software synced-passkey provider AAGUID (16-byte UUID).
 * Used with privacy-preserving "none" attestation statements.
 */
export const PASSLUMA_PASSKEY_AAGUID =
  "a8f5c7e2-4b91-4d3a-9c6e-1f2a3b4c5d6e";

export const DEFAULT_PASSKEY_TRANSPORTS: readonly PasskeyTransport[] = [
  "internal",
  "hybrid",
] as const;

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;

export type CborValue =
  | number
  | string
  | boolean
  | null
  | Uint8Array
  | readonly CborValue[]
  | ReadonlyMap<number | string, CborValue>
  | { readonly [key: string]: CborValue };

function encodeCborHead(majorType: number, value: number): Uint8Array<ArrayBuffer> {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error("CBOR length/integer must be a non-negative safe integer");
  }
  const major = (majorType & 0x07) << 5;
  if (value < 24) {
    return new Uint8Array([major | value]);
  }
  if (value <= 0xff) {
    return new Uint8Array([major | 24, value]);
  }
  if (value <= 0xffff) {
    const out = new Uint8Array(3);
    out[0] = major | 25;
    out[1] = (value >>> 8) & 0xff;
    out[2] = value & 0xff;
    return out;
  }
  if (value <= 0xffffffff) {
    const out = new Uint8Array(5);
    out[0] = major | 26;
    const view = new DataView(out.buffer);
    view.setUint32(1, value, false);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = major | 27;
  const view = new DataView(out.buffer);
  view.setBigUint64(1, BigInt(value), false);
  return out;
}

function compareByteArrays(a: Uint8Array, b: Uint8Array): number {
  if (a.byteLength !== b.byteLength) {
    return a.byteLength - b.byteLength;
  }
  for (let i = 0; i < a.byteLength; i++) {
    const diff = a[i]! - b[i]!;
    if (diff !== 0) return diff;
  }
  return 0;
}

/**
 * Deterministic RFC 8949 / CTAP2 canonical CBOR encoder.
 * Map keys are ordered by encoded CBOR byte length, then lexicographically.
 */
export function encodeCbor(value: CborValue): Uint8Array<ArrayBuffer> {
  if (value === null) return new Uint8Array([0xf6]);
  if (value === true) return new Uint8Array([0xf5]);
  if (value === false) return new Uint8Array([0xf4]);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new Error("Unsupported non-integer CBOR number");
    }
    if (value >= 0) {
      return encodeCborHead(0, value);
    }
    return encodeCborHead(1, -1 - value);
  }
  if (typeof value === "string") {
    const bytes = utf8Bytes(value);
    return concatBytes(encodeCborHead(3, bytes.byteLength), bytes);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeCborHead(2, value.byteLength), value);
  }
  if (Array.isArray(value)) {
    const chunks = [encodeCborHead(4, value.length)];
    for (const item of value) {
      chunks.push(encodeCbor(item as CborValue));
    }
    return concatBytes(...chunks);
  }
  if (value instanceof Map) {
    const encodedEntries: Array<{
      keyBytes: Uint8Array<ArrayBuffer>;
      valBytes: Uint8Array<ArrayBuffer>;
    }> = [];
    for (const [k, v] of value.entries()) {
      encodedEntries.push({
        keyBytes: encodeCbor(k as number | string),
        valBytes: encodeCbor(v as CborValue),
      });
    }
    encodedEntries.sort((a, b) => compareByteArrays(a.keyBytes, b.keyBytes));
    const chunks: Uint8Array<ArrayBuffer>[] = [
      encodeCborHead(5, encodedEntries.length),
    ];
    for (const entry of encodedEntries) {
      chunks.push(entry.keyBytes, entry.valBytes);
    }
    return concatBytes(...chunks);
  }
  if (typeof value === "object") {
    const obj = value as Record<string, CborValue>;
    const encodedEntries = Object.entries(obj).map(([k, v]) => ({
      keyBytes: encodeCbor(k),
      valBytes: encodeCbor(v),
    }));
    encodedEntries.sort((a, b) => compareByteArrays(a.keyBytes, b.keyBytes));
    const chunks: Uint8Array<ArrayBuffer>[] = [
      encodeCborHead(5, encodedEntries.length),
    ];
    for (const entry of encodedEntries) {
      chunks.push(entry.keyBytes, entry.valBytes);
    }
    return concatBytes(...chunks);
  }
  throw new Error("Unsupported CBOR value");
}

/**
 * Minimal RFC 8949 CBOR decoder supporting WebAuthn attestation objects and COSE keys.
 */
export function decodeCbor(input: Uint8Array): unknown {
  let offset = 0;

  function readUint(additional: number): number {
    if (additional < 24) return additional;
    if (additional === 24) {
      if (offset + 1 > input.byteLength) throw new Error("Truncated CBOR uint8");
      const val = input[offset++]!;
      // SEC-40: Reject non-canonical CBOR integer encodings (RFC 8949 §4.2.1).
      if (val < 24) throw new Error("Non-canonical CBOR uint8");
      return val;
    }
    if (additional === 25) {
      if (offset + 2 > input.byteLength) throw new Error("Truncated CBOR uint16");
      const val = (input[offset]! << 8) | input[offset + 1]!;
      offset += 2;
      if (val < 0x100) throw new Error("Non-canonical CBOR uint16");
      return val;
    }
    if (additional === 26) {
      if (offset + 4 > input.byteLength) throw new Error("Truncated CBOR uint32");
      const view = new DataView(input.buffer, input.byteOffset + offset, 4);
      offset += 4;
      const val = view.getUint32(0, false);
      if (val < 0x10000) throw new Error("Non-canonical CBOR uint32");
      return val;
    }
    if (additional === 27) {
      if (offset + 8 > input.byteLength) throw new Error("Truncated CBOR uint64");
      const view = new DataView(input.buffer, input.byteOffset + offset, 8);
      offset += 8;
      const big = view.getBigUint64(0, false);
      if (big < 0x100000000n) throw new Error("Non-canonical CBOR uint64");
      if (big > BigInt(Number.MAX_SAFE_INTEGER)) {
        throw new Error("CBOR uint64 exceeds MAX_SAFE_INTEGER");
      }
      return Number(big);
    }
    throw new Error(`Unsupported CBOR additional info ${additional}`);
  }

  const MAX_CBOR_DEPTH = 32;

  function readValue(depth: number): unknown {
    if (depth > MAX_CBOR_DEPTH) {
      throw new Error("CBOR nesting exceeds maximum depth");
    }
    if (offset >= input.byteLength) {
      throw new Error("Unexpected end of CBOR input");
    }
    const initial = input[offset++]!;
    const major = initial >>> 5;
    const additional = initial & 0x1f;

    switch (major) {
      case 0:
        return readUint(additional);
      case 1:
        return -1 - readUint(additional);
      case 2: {
        const len = readUint(additional);
        if (offset + len > input.byteLength) {
          throw new Error("Truncated CBOR byte string");
        }
        const slice = toExactBytes(input.subarray(offset, offset + len));
        offset += len;
        return slice;
      }
      case 3: {
        const len = readUint(additional);
        if (offset + len > input.byteLength) {
          throw new Error("Truncated CBOR text string");
        }
        const text = utf8String(input.subarray(offset, offset + len));
        offset += len;
        return text;
      }
      case 4: {
        const len = readUint(additional);
        const arr: unknown[] = [];
        for (let i = 0; i < len; i++) {
          arr.push(readValue(depth + 1));
        }
        return arr;
      }
      case 5: {
        const len = readUint(additional);
        const map = new Map<unknown, unknown>();
        for (let i = 0; i < len; i++) {
          const k = readValue(depth + 1);
          if (map.has(k)) {
            throw new Error("Duplicate CBOR map key");
          }
          const v = readValue(depth + 1);
          map.set(k, v);
        }
        return map;
      }
      case 7: {
        if (additional === 20) return false;
        if (additional === 21) return true;
        if (additional === 22) return null;
        throw new Error(`Unsupported CBOR simple value ${additional}`);
      }
      default:
        throw new Error(`Unsupported CBOR major type ${major}`);
    }
  }

  const result = readValue(0);
  if (offset !== input.byteLength) {
    throw new Error("Trailing bytes after CBOR item");
  }
  return result;
}

export function aaguidToBytes(aaguid: string): Uint8Array<ArrayBuffer> {
  const hex = aaguid.replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) {
    throw new Error("Invalid AAGUID format");
  }
  const out = new Uint8Array(new ArrayBuffer(16));
  for (let i = 0; i < 16; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function encodeDerPositiveInteger(raw: Uint8Array): Uint8Array<ArrayBuffer> {
  let start = 0;
  while (start < raw.byteLength - 1 && raw[start] === 0) {
    start++;
  }
  const trimmed = raw.subarray(start);
  const needsZeroPad = (trimmed[0]! & 0x80) !== 0;
  const len = trimmed.byteLength + (needsZeroPad ? 1 : 0);
  const out = new Uint8Array(new ArrayBuffer(2 + len));
  out[0] = 0x02;
  out[1] = len;
  if (needsZeroPad) {
    out[2] = 0x00;
    out.set(trimmed, 3);
  } else {
    out.set(trimmed, 2);
  }
  return out;
}

/**
 * Converts a 64-byte IEEE P1363 ECDSA P-256 signature (r || s) returned by Web Crypto
 * into ASN.1 DER format required by WebAuthn (alg -7).
 */
export function ecdsaP1363ToDer(
  p1363: Uint8Array,
  coordinateLength = 32,
): Uint8Array<ArrayBuffer> {
  if (p1363.byteLength !== coordinateLength * 2) {
    throw new Error("Invalid IEEE P1363 ECDSA signature length");
  }
  const r = encodeDerPositiveInteger(p1363.subarray(0, coordinateLength));
  const s = encodeDerPositiveInteger(p1363.subarray(coordinateLength));
  const bodyLen = r.byteLength + s.byteLength;
  if (bodyLen >= 128) {
    throw new Error("DER ECDSA sequence length unexpectedly large");
  }
  return concatBytes(new Uint8Array([0x30, bodyLen]), r, s);
}

/**
 * Converts an ASN.1 DER ECDSA signature back to fixed-width IEEE P1363 (r || s).
 */
export function derToEcdsaP1363(
  der: Uint8Array,
  coordinateLength = 32,
): Uint8Array<ArrayBuffer> {
  if (der.byteLength < 8 || der[0] !== 0x30) {
    throw new Error("Invalid DER ECDSA sequence");
  }
  const seqLen = der[1]!;
  if (seqLen >= 0x80 || seqLen + 2 !== der.byteLength) {
    throw new Error("Invalid DER ECDSA sequence length");
  }
  let pos = 2;
  const coords: Uint8Array<ArrayBuffer>[] = [];
  for (let i = 0; i < 2; i++) {
    if (der[pos++] !== 0x02) throw new Error("Expected ASN.1 INTEGER");
    const intLen = der[pos++]!;
    if (intLen < 1 || intLen >= 0x80 || pos + intLen > der.byteLength) {
      throw new Error("Invalid ASN.1 INTEGER length");
    }
    let slice = der.subarray(pos, pos + intLen);
    pos += intLen;
    // SEC-40: Enforce canonical positive ASN.1 DER INTEGER encoding.
    if ((slice[0]! & 0x80) !== 0) {
      throw new Error("Negative ASN.1 DER INTEGER in ECDSA signature");
    }
    if (slice.byteLength > 1 && slice[0] === 0x00) {
      if ((slice[1]! & 0x80) === 0) {
        throw new Error("Non-canonical leading zero in ASN.1 DER INTEGER");
      }
      slice = slice.subarray(1);
    }
    if (slice.byteLength > coordinateLength) {
      throw new Error("ECDSA integer exceeds coordinate width");
    }
    const padded = new Uint8Array(new ArrayBuffer(coordinateLength));
    padded.set(slice, coordinateLength - slice.byteLength);
    coords.push(padded);
  }
  if (pos !== der.byteLength) {
    throw new Error("Trailing bytes in DER ECDSA signature");
  }
  return concatBytes(coords[0]!, coords[1]!);
}

export function encodeCosePublicKeyFromJwk(
  jwk: JsonWebKey,
  algorithm: PasskeyCoseAlgorithm,
): Uint8Array<ArrayBuffer> {
  if (algorithm === -7) {
    if (jwk.kty !== "EC" || jwk.crv !== "P-256" || !jwk.x || !jwk.y) {
      throw new Error("Invalid P-256 JWK for COSE ES256 key");
    }
    const x = fromBase64Url(jwk.x, 32);
    const y = fromBase64Url(jwk.y, 32);
    const map = new Map<number, CborValue>([
      [1, 2], // kty: EC2
      [3, -7], // alg: ES256
      [-1, 1], // crv: P-256
      [-2, x],
      [-3, y],
    ]);
    return encodeCbor(map);
  }
  if (algorithm === -257) {
    if (jwk.kty !== "RSA" || !jwk.n || !jwk.e) {
      throw new Error("Invalid RSA JWK for COSE RS256 key");
    }
    const n = fromBase64Url(jwk.n);
    const e = fromBase64Url(jwk.e);
    const map = new Map<number, CborValue>([
      [1, 3], // kty: RSA
      [3, -257], // alg: RS256
      [-1, n],
      [-2, e],
    ]);
    return encodeCbor(map);
  }
  throw new Error(`Unsupported COSE algorithm ${String(algorithm)}`);
}

export function selectPasskeyAlgorithm(
  pubKeyCredParams?: ReadonlyArray<{ type?: string; alg?: number }>,
): PasskeyCoseAlgorithm | null {
  if (!pubKeyCredParams || pubKeyCredParams.length === 0) {
    return -7;
  }
  const offered = new Set<number>();
  for (const param of pubKeyCredParams) {
    if (param.type === "public-key" && typeof param.alg === "number") {
      offered.add(param.alg);
    }
  }
  for (const preferred of PASSKEY_COSE_ALGORITHMS) {
    if (offered.has(preferred)) {
      return preferred;
    }
  }
  return null;
}

export async function buildAuthenticatorData(params: {
  rpId: string;
  userPresent?: boolean;
  userVerified?: boolean;
  backupEligible?: boolean;
  backupState?: boolean;
  signCount?: number;
  attestedCredentialData?: {
    aaguid: string;
    credentialId: Uint8Array;
    cosePublicKey: Uint8Array;
  };
}): Promise<Uint8Array<ArrayBuffer>> {
  const rpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", utf8Bytes(params.rpId)),
  );
  let flags = 0;
  if (params.userPresent !== false) flags |= FLAG_UP;
  if (params.userVerified !== false) flags |= FLAG_UV;
  if (params.backupEligible !== false) flags |= FLAG_BE;
  if (params.backupState !== false) flags |= FLAG_BS;
  if (params.attestedCredentialData) flags |= FLAG_AT;

  const signCount = params.signCount ?? 0;
  const header = new Uint8Array(new ArrayBuffer(37));
  header.set(rpIdHash, 0);
  header[32] = flags;
  new DataView(header.buffer).setUint32(33, signCount >>> 0, false);

  if (!params.attestedCredentialData) {
    return header;
  }

  const { aaguid, credentialId, cosePublicKey } = params.attestedCredentialData;
  if (credentialId.byteLength < 1 || credentialId.byteLength > 0xffff) {
    throw new Error("Invalid credentialId length");
  }
  const aaguidBytes = aaguidToBytes(aaguid);
  const credLen = new Uint8Array(new ArrayBuffer(2));
  new DataView(credLen.buffer).setUint16(0, credentialId.byteLength, false);

  return concatBytes(header, aaguidBytes, credLen, credentialId, cosePublicKey);
}

export function buildAttestationObject(
  authData: Uint8Array,
): Uint8Array<ArrayBuffer> {
  return encodeCbor({
    fmt: "none",
    attStmt: {},
    authData: toExactBytes(authData),
  });
}

export function buildClientDataJson(params: {
  type: "webauthn.create" | "webauthn.get";
  challenge: string;
  origin: string;
  crossOrigin?: boolean;
}): Uint8Array<ArrayBuffer> {
  const challengeBytes = fromBase64Url(params.challenge);
  if (challengeBytes.byteLength < 1 || challengeBytes.byteLength > 1024) {
    throw new Error("Invalid WebAuthn challenge");
  }
  return utf8Bytes(
    JSON.stringify({
      type: params.type,
      challenge: toBase64Url(challengeBytes),
      origin: params.origin,
      crossOrigin: Boolean(params.crossOrigin),
    }),
  );
}

export type PasskeyCreateInput = {
  rpId: string;
  rpName: string;
  origin: string;
  challenge: string;
  userHandle: string;
  userName: string;
  userDisplayName: string;
  algorithm: PasskeyCoseAlgorithm;
  discoverable?: boolean;
  backupEligible?: boolean;
  backupState?: boolean;
  userVerified?: boolean;
  aaguid?: string;
  now?: string;
};

export type PasskeyCreateResponseData = {
  credentialId: string;
  clientDataJSON: string;
  attestationObject: string;
  authenticatorData: string;
  publicKeySpki: string;
  publicKeyAlgorithm: PasskeyCoseAlgorithm;
  transports: PasskeyTransport[];
  authenticatorAttachment: "platform";
};

export type GeneratedPasskeyResult = {
  record: PasskeyRecordPlaintext;
  response: PasskeyCreateResponseData;
};

export async function generatePasskeyCredential(
  input: PasskeyCreateInput,
): Promise<GeneratedPasskeyResult> {
  const userHandleBytes = fromBase64Url(input.userHandle);
  if (userHandleBytes.byteLength < 1 || userHandleBytes.byteLength > 64) {
    throw new Error("Invalid WebAuthn user.id length");
  }
  const canonicalUserHandle = toBase64Url(userHandleBytes);
  const credentialIdBytes = randomBytes(32);
  const credentialId = toBase64Url(credentialIdBytes);

  const keyGenAlgorithm: EcKeyGenParams | RsaHashedKeyGenParams =
    input.algorithm === -7
      ? { name: "ECDSA", namedCurve: "P-256" }
      : {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: 2048,
          publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
          hash: "SHA-256",
        };

  const keyPair = (await crypto.subtle.generateKey(keyGenAlgorithm, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;

  const pkcs8Bytes = new Uint8Array(
    await crypto.subtle.exportKey("pkcs8", keyPair.privateKey),
  );
  let privateKeyPkcs8: string;
  try {
    privateKeyPkcs8 = toBase64Url(pkcs8Bytes);
  } finally {
    pkcs8Bytes.fill(0);
  }

  const spkiBytes = new Uint8Array(
    await crypto.subtle.exportKey("spki", keyPair.publicKey),
  );
  const publicKeySpki = toBase64Url(spkiBytes);
  const publicJwk = await crypto.subtle.exportKey("jwk", keyPair.publicKey);
  const cosePublicKey = encodeCosePublicKeyFromJwk(publicJwk, input.algorithm);

  const aaguid = input.aaguid ?? PASSLUMA_PASSKEY_AAGUID;
  const backupEligible = input.backupEligible ?? true;
  const backupState = input.backupState ?? true;
  const discoverable = input.discoverable ?? true;
  const transports: PasskeyTransport[] = [...DEFAULT_PASSKEY_TRANSPORTS];

  const normalizedRpId = input.rpId.trim().toLowerCase();
  const authData = await buildAuthenticatorData({
    rpId: normalizedRpId,
    userPresent: true,
    userVerified: input.userVerified ?? true,
    backupEligible,
    backupState,
    signCount: 0,
    attestedCredentialData: {
      aaguid,
      credentialId: credentialIdBytes,
      cosePublicKey,
    },
  });
  const attestationObject = buildAttestationObject(authData);
  const clientDataJSON = buildClientDataJson({
    type: "webauthn.create",
    challenge: input.challenge,
    origin: input.origin,
    crossOrigin: false,
  });

  const now = input.now ?? new Date().toISOString();
  const truncateUtf8 = (raw: string, maxBytes: number): string => {
    const clean = raw.replace(/[\uD800-\uDFFF]/g, (ch, idx, str) => {
      const code = ch.charCodeAt(0);
      if (code <= 0xdbff) {
        const next = str.charCodeAt(idx + 1);
        return next >= 0xdc00 && next <= 0xdfff ? ch : "";
      }
      const prev = str.charCodeAt(idx - 1);
      return prev >= 0xd800 && prev <= 0xdbff ? ch : "";
    });
    let bytes = 0;
    let out = "";
    for (const cp of clean) {
      const len = utf8Bytes(cp).byteLength;
      if (bytes + len > maxBytes) break;
      out += cp;
      bytes += len;
    }
    return out;
  };
  const rpName = truncateUtf8(input.rpName.trim() || normalizedRpId, 256);
  const title = rpName || truncateUtf8(normalizedRpId, 256);
  const userName = truncateUtf8(input.userName, 512);
  const userDisplayName = truncateUtf8(input.userDisplayName || userName, 256);

  const record: PasskeyRecordPlaintext = {
    schema: 2,
    type: "PASSKEY",
    title,
    notes: "",
    favorite: false,
    custom: [],
    createdAt: now,
    updatedAt: now,
    credentialId,
    rpId: normalizedRpId,
    rpName,
    origin: input.origin,
    userHandle: canonicalUserHandle,
    userName,
    userDisplayName,
    algorithm: input.algorithm,
    privateKeyPkcs8,
    publicKeySpki,
    signCount: 0,
    backupEligible,
    backupState,
    discoverable,
    transports,
    aaguid,
  };

  return {
    record,
    response: {
      credentialId,
      clientDataJSON: toBase64Url(clientDataJSON),
      attestationObject: toBase64Url(attestationObject),
      authenticatorData: toBase64Url(authData),
      publicKeySpki,
      publicKeyAlgorithm: input.algorithm,
      transports,
      authenticatorAttachment: "platform",
    },
  };
}

export type PasskeyAssertionResponseData = {
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle: string;
  authenticatorAttachment: "platform";
};

export async function signPasskeyAssertion(params: {
  record: PasskeyRecordPlaintext;
  origin: string;
  challenge: string;
  crossOrigin?: boolean;
  userVerified?: boolean;
}): Promise<PasskeyAssertionResponseData> {
  const { record } = params;
  const authData = await buildAuthenticatorData({
    rpId: record.rpId,
    userPresent: true,
    userVerified: params.userVerified ?? true,
    backupEligible: record.backupEligible,
    backupState: record.backupState,
    signCount: record.signCount,
  });
  const clientDataJSON = buildClientDataJson({
    type: "webauthn.get",
    challenge: params.challenge,
    origin: params.origin,
    crossOrigin: Boolean(params.crossOrigin),
  });
  const clientDataHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", clientDataJSON),
  );
  const signedPayload = concatBytes(authData, clientDataHash);

  const importAlgorithm: EcKeyImportParams | RsaHashedImportParams =
    record.algorithm === -7
      ? { name: "ECDSA", namedCurve: "P-256" }
      : { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };

  const pkcs8Bytes = fromBase64Url(record.privateKeyPkcs8);
  let privateKey: CryptoKey;
  try {
    privateKey = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8Bytes,
      importAlgorithm,
      false,
      ["sign"],
    );
  } finally {
    pkcs8Bytes.fill(0);
  }

  const signAlgorithm: EcdsaParams | AlgorithmIdentifier =
    record.algorithm === -7
      ? { name: "ECDSA", hash: "SHA-256" }
      : { name: "RSASSA-PKCS1-v1_5" };

  const rawSignature = new Uint8Array(
    await crypto.subtle.sign(signAlgorithm, privateKey, signedPayload),
  );
  const webAuthnSignature =
    record.algorithm === -7 ? ecdsaP1363ToDer(rawSignature, 32) : rawSignature;

  return {
    credentialId: record.credentialId,
    clientDataJSON: toBase64Url(clientDataJSON),
    authenticatorData: toBase64Url(authData),
    signature: toBase64Url(webAuthnSignature),
    userHandle: record.userHandle,
    authenticatorAttachment: "platform",
  };
}
