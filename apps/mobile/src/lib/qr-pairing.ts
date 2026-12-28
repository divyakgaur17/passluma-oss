export type ParsedQrPairingPayload = {
  challengeId: string;
  nonce: string;
  candidatePubKeyThumbprint: string;
  pairing: string;
  deviceLabel?: string;
  expiresAt?: number;
};

const NONCE_RE = /^[\w-]{22}$/;
const THUMBPRINT_RE = /^[\w-]{43}$/;

export function buildQrPairingUri(params: {
  challengeId: string;
  nonce: string;
  candidatePubKeyThumbprint: string;
  deviceLabel?: string;
  expiresAt?: number;
}): string {
  const qs = new URLSearchParams({
    c: params.challengeId,
    n: params.nonce,
    k: params.candidatePubKeyThumbprint,
  });
  if (params.expiresAt && Number.isSafeInteger(params.expiresAt)) {
    qs.set("e", String(params.expiresAt));
  }
  if (params.deviceLabel?.trim()) {
    qs.set("l", params.deviceLabel.trim().slice(0, 64));
  }
  return `passluma://pair?${qs.toString()}`;
}

export function parseQrPairingUri(raw: string): ParsedQrPairingPayload | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "passluma:" || parsed.hostname !== "pair") {
    return null;
  }
  const c = parsed.searchParams.get("c")?.trim() ?? "";
  const n = parsed.searchParams.get("n")?.trim() ?? "";
  const k = parsed.searchParams.get("k")?.trim() ?? "";
  if (!NONCE_RE.test(c) || !NONCE_RE.test(n) || c !== n) {
    return null;
  }
  if (!THUMBPRINT_RE.test(k)) {
    return null;
  }
  const rawLabel = parsed.searchParams.get("l")?.trim();
  // SEC-38: Restrict unverified QR label to short printable ASCII.
  const deviceLabel =
    rawLabel && rawLabel.length <= 48 && /^[\x20-\x7E]+$/.test(rawLabel)
      ? rawLabel
      : undefined;
  const rawExp = parsed.searchParams.get("e");
  const parsedExp = rawExp ? Number(rawExp) : undefined;
  const expiresAt =
    parsedExp !== undefined && Number.isSafeInteger(parsedExp) && parsedExp > 0
      ? parsedExp
      : undefined;

  return {
    challengeId: c,
    nonce: n,
    candidatePubKeyThumbprint: k,
    pairing: `${n}.${k}`,
    ...(deviceLabel ? { deviceLabel } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  };
}

export function isQrPairingExpired(
  payload: ParsedQrPairingPayload,
  nowSec = Math.floor(Date.now() / 1000),
): boolean {
  return payload.expiresAt !== undefined && payload.expiresAt <= nowSec;
}
