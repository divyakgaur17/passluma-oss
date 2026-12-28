import { createHmac } from "node:crypto";

const ROOM_TOKEN_TTL_SEC = 2 * 60 * 60; // 2 hours (auto-refreshed on every sync pull)
const NUDGE_TIMEOUT_MS = 1_200;
const VAULT_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;

export type SyncHubCredentials = {
  wsUrl: string;
  token: string;
  expiresAt: number;
};

function readSyncHubConfig(): { origin: string; wsOrigin: string; secret: string } | null {
  const rawUrl = process.env.SYNC_HUB_URL?.trim();
  const secret = process.env.SYNC_HUB_SECRET?.trim();
  if (!rawUrl || !secret) return null;
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== "https:") return null;
    const origin = parsed.origin;
    const wsOrigin = origin.replace(/^https:/, "wss:");
    return { origin, wsOrigin, secret };
  } catch {
    return null;
  }
}

export function mintSyncHubCredentials(
  vaultId: string,
  nowSec: number,
): SyncHubCredentials | undefined {
  const cfg = readSyncHubConfig();
  if (!cfg || !VAULT_ID_RE.test(vaultId)) return undefined;
  const expiresAt = nowSec + ROOM_TOKEN_TTL_SEC;
  const payloadB64 = Buffer.from(
    JSON.stringify({ v: 1, vid: vaultId, exp: expiresAt }),
    "utf8",
  ).toString("base64url");
  const sigB64 = createHmac("sha256", cfg.secret)
    .update(payloadB64)
    .digest("base64url");
  return {
    wsUrl: `${cfg.wsOrigin}/ws`,
    token: `${payloadB64}.${sigB64}`,
    expiresAt,
  };
}

/**
 * Best-effort zero-knowledge sync nudge to the Cloudflare Durable Object hub.
 * Never throws or blocks vault writes if the hub is unreachable.
 */
export async function publishSyncHubNudge(
  vaultId: string,
  head: number,
): Promise<void> {
  const cfg = readSyncHubConfig();
  if (!cfg || !VAULT_ID_RE.test(vaultId) || !Number.isSafeInteger(head) || head <= 0)
    return;
  try {
    await fetch(`${cfg.origin}/nudge`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.secret}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ vaultId, head }),
      redirect: "error",
      signal: AbortSignal.timeout(NUDGE_TIMEOUT_MS),
    });
  } catch {
    // Non-fatal: clients still have periodic/focus sync as fallback.
  }
}

/**
 * Best-effort zero-knowledge sharing nudge to wake connected devices of share
 * participants (new invite, accept, edit, permission change, or revocation).
 * Never transmits emails, share IDs, or plaintext to the sync hub.
 */
export async function publishSharesHubNudge(vaultId: string): Promise<void> {
  const cfg = readSyncHubConfig();
  if (!cfg || !VAULT_ID_RE.test(vaultId)) return;
  try {
    await fetch(`${cfg.origin}/nudge`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.secret}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ vaultId, kind: "shares" }),
      redirect: "error",
      signal: AbortSignal.timeout(NUDGE_TIMEOUT_MS),
    });
  } catch {
    // Non-fatal: clients still have periodic/focus sync as fallback.
  }
}

/**
 * Best-effort disconnect signal to close all active Sync Hub WebSockets for a
 * vault room (e.g., on device revocation or account shutdown).
 */
export async function publishSyncHubRevoke(vaultId: string): Promise<void> {
  const cfg = readSyncHubConfig();
  if (!cfg || !VAULT_ID_RE.test(vaultId)) return;
  try {
    await fetch(`${cfg.origin}/nudge`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.secret}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ vaultId, kind: "revoke" }),
      redirect: "error",
      signal: AbortSignal.timeout(NUDGE_TIMEOUT_MS),
    });
  } catch {
    // Non-fatal: clients also enforce revocation on next authenticated API call.
  }
}
