import { fromBase32 } from "@passluma/crypto";

function parseTotpSetup(value: string) {
  let key = value.trim();
  let algorithm = "SHA-1";
  let digits = 6;
  let period = 30;
  if (/^otpauth:/i.test(key)) {
    let uri: URL;
    try {
      uri = new URL(key);
    } catch {
      return null;
    }
    if (uri.hostname !== "totp" || uri.username || uri.password || uri.port)
      return null;
    const params = uri.searchParams;
    const hash = (params.get("algorithm") ?? "SHA1").toUpperCase();
    if (!["SHA1", "SHA256", "SHA512"].includes(hash)) return null;
    algorithm = "SHA-" + hash.slice(3);
    digits = Number(params.get("digits") ?? 6);
    period = Number(params.get("period") ?? 30);
    key = params.get("secret") ?? "";
  }
  const encoded = key.replace(/\s/g, "").toUpperCase();
  if (
    !/^[A-Z2-7]+=*$/.test(encoded) ||
    ![6, 8].includes(digits) ||
    !Number.isSafeInteger(period) ||
    period < 1 ||
    period > 3600
  )
    return null;
  const base32 = encoded.replace(/=+$/, "");
  if (![0, 2, 4, 5, 7].includes(base32.length % 8)) return null;
  let secret: Uint8Array<ArrayBuffer>;
  try {
    secret = fromBase32(base32);
  } catch {
    return null;
  }
  return { secret, algorithm, digits, period };
}

export function isValidTotpSetup(value: string): boolean {
  const setup = parseTotpSetup(value);
  setup?.secret.fill(0);
  return setup !== null;
}

export async function generateTotp(value: string, now = Date.now()) {
  if (!Number.isFinite(now) || now < 0) return null;
  const setup = parseTotpSetup(value);
  if (!setup) return null;
  const periodMs = setup.period * 1000;
  const timeStep = Math.floor(now / periodMs);
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(timeStep));
  let key: CryptoKey;
  try {
    key = await crypto.subtle.importKey(
      "raw",
      setup.secret,
      { name: "HMAC", hash: setup.algorithm },
      false,
      ["sign"],
    );
  } finally {
    setup.secret.fill(0);
  }
  const signature = new DataView(
    await crypto.subtle.sign("HMAC", key, counter),
  );
  const offset = signature.getUint8(signature.byteLength - 1) & 15;
  const code = (signature.getUint32(offset) & 0x7fffffff) % 10 ** setup.digits;
  return {
    code: String(code).padStart(setup.digits, "0"),
    expiresAt: (timeStep + 1) * periodMs,
  };
}
