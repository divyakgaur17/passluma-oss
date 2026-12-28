const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export function utf8Bytes(text: string): Uint8Array<ArrayBuffer> {
  const bytes = encoder.encode(text);
  const buffer = new ArrayBuffer(bytes.byteLength);
  const view = new Uint8Array(buffer);
  view.set(bytes);
  return view;
}

export function utf8String(bytes: Uint8Array): string {
  return decoder.decode(bytes);
}

export function concatBytes(
  ...chunks: readonly Uint8Array[]
): Uint8Array<ArrayBuffer> {
  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const buffer = new ArrayBuffer(total);
  const out = new Uint8Array(buffer);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export function toExactBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(bytes.byteLength);
  const copy = new Uint8Array(buffer);
  copy.set(bytes);
  return copy;
}

export function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/u, "");
}

function base64UrlCharValue(code: number): number {
  if (code >= 65 && code <= 90) return code - 65; // A-Z
  if (code >= 97 && code <= 122) return code - 71; // a-z
  if (code >= 48 && code <= 57) return code + 4; // 0-9
  if (code === 45) return 62; // -
  if (code === 95) return 63; // _
  return -1;
}

export function fromBase64Url(
  value: unknown,
  expectedLength?: number,
): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new Error("Invalid base64url input");
  }
  const rem = value.length % 4;
  if (rem === 1) {
    throw new Error("Invalid base64url length");
  }
  // PERF-9: O(1) canonical trailing-bit check (avoids re-encoding multi-MB buffers).
  if (rem === 2) {
    const lastVal = base64UrlCharValue(value.charCodeAt(value.length - 1));
    if ((lastVal & 0x0f) !== 0) {
      throw new Error("Non-canonical base64url encoding");
    }
  } else if (rem === 3) {
    const lastVal = base64UrlCharValue(value.charCodeAt(value.length - 1));
    if ((lastVal & 0x03) !== 0) {
      throw new Error("Non-canonical base64url encoding");
    }
  }
  const padded =
    value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - rem) % 4);
  const binary = atob(padded);
  if (expectedLength !== undefined && binary.length !== expectedLength) {
    throw new Error("Unexpected decoded length");
  }
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let output = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31] ?? "";
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31] ?? "";
  }
  return output;
}

export function formatBase32Groups(encoded: string, groupSize = 4): string {
  const parts: string[] = [];
  for (let i = 0; i < encoded.length; i += groupSize) {
    parts.push(encoded.slice(i, i + groupSize));
  }
  return parts.join("-");
}

export function fromBase32(
  input: unknown,
  expectedBytes?: number,
): Uint8Array<ArrayBuffer> {
  if (typeof input !== "string") {
    throw new Error("Invalid Base32 input");
  }
  const normalized = input.replace(/[\s-]+/g, "").toUpperCase();
  if (!/^[A-Z2-7]+$/.test(normalized)) {
    throw new Error("Invalid Base32 characters");
  }
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const char of normalized) {
    const idx = BASE32_ALPHABET.indexOf(char);
    if (idx < 0) {
      throw new Error("Invalid Base32 character");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bits > 0) {
    const trailing = value & ((1 << bits) - 1);
    if (trailing !== 0) {
      throw new Error("Non-canonical Base32 trailing bits");
    }
  }
  const bytes = new Uint8Array(new ArrayBuffer(out.length));
  bytes.set(out);
  if (expectedBytes !== undefined && bytes.length !== expectedBytes) {
    throw new Error("Unexpected Base32 decoded length");
  }
  if (toBase32(bytes) !== normalized) {
    throw new Error("Non-canonical Base32 encoding");
  }
  return bytes;
}

export function toWebCryptoBytes(
  bytes: Uint8Array,
): Uint8Array<ArrayBuffer> {
  if (bytes.buffer instanceof ArrayBuffer) {
    return bytes as Uint8Array<ArrayBuffer>;
  }
  return toExactBytes(bytes);
}

export async function sha256Base64Url(
  input: string | Uint8Array,
): Promise<string> {
  const bytes =
    typeof input === "string" ? utf8Bytes(input) : toWebCryptoBytes(input);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return toBase64Url(digest);
}

export function assertPlaintextBounds(
  value: unknown,
  maxBytes: number,
  label = "string",
): string {
  if (typeof value !== "string") {
    throw new Error(`Invalid ${label}`);
  }
  if (/[\uD800-\uDFFF]/u.test(value)) {
    throw new Error(`Invalid UTF-16 surrogate in ${label}`);
  }
  if (utf8Bytes(value).byteLength > maxBytes) {
    throw new Error(`${label} exceeds size limit`);
  }
  return value;
}

export function assertNonEmptyText(
  value: unknown,
  maxLength: number,
  label: string,
): string {
  const checked = assertPlaintextBounds(value, maxLength, label);
  if (checked.length === 0) {
    throw new Error(`${label} is required`);
  }
  return checked;
}

export function assertExactKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  label: string,
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      throw new Error(`Unexpected property ${key} in ${label}`);
    }
  }
}

export function randomBytes(length: number): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(length);
  const bytes = new Uint8Array(buffer);
  crypto.getRandomValues(bytes);
  return bytes;
}
