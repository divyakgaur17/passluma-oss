/**
 * Zero-knowledge real-time vault sync nudge hub (sync.passluma.com).
 *
 * Architecture:
 * - One SQLite-backed Cloudflare Durable Object per `vaultId` (`VAULT_SYNC_HUB`).
 * - Hibernatable WebSockets with edge-level ping/pong auto-response (zero idle CPU billing).
 * - Never sees or stores plaintext, ciphertext, or user emails — only monotonic `head` numbers.
 * - Clients authenticate with short-lived HMAC-SHA256 room tokens minted by `services/api`.
 */

import { DurableObject } from "cloudflare:workers";
import { timingSafeBearerMatch, verifySyncHubToken } from "./auth.js";

export interface Env {
  VAULT_SYNC_HUB: DurableObjectNamespace<VaultSyncHub>;
  SYNC_HUB_SECRET?: string;
}

const VAULT_ID_RE = /^[A-Za-z0-9_-]{8,128}$/;
const MAX_SOCKETS_PER_ROOM = 32;
const SUBPROTOCOL = "passluma-sync-v1";

type SocketAttachment = {
  exp: number;
  connectedAt: number;
};

function readAttachment(ws: WebSocket): SocketAttachment | null {
  try {
    const raw = ws.deserializeAttachment() as Partial<SocketAttachment> | null;
    if (
      raw &&
      typeof raw.exp === "number" &&
      typeof raw.connectedAt === "number"
    ) {
      return { exp: raw.exp, connectedAt: raw.connectedAt };
    }
  } catch {
    // Legacy or unattached socket
  }
  return null;
}

function extractWebSocketToken(request: Request, url: URL): {
  token: string;
  negotiatedProtocol: string | null;
} {
  // SEC-22: Prefer Sec-WebSocket-Protocol ("passluma-sync-v1, bearer.<token>")
  // so tokens are never placed in URL query strings/logs; keep ?token= fallback
  // for backward compatibility with already-deployed clients.
  const protoHeader = request.headers.get("Sec-WebSocket-Protocol") ?? "";
  if (protoHeader) {
    const parts = protoHeader
      .split(",")
      .map((p) => p.trim())
      .filter(Boolean);
    const bearer = parts.find((p) => p.startsWith("bearer."));
    if (bearer && parts.includes(SUBPROTOCOL)) {
      return {
        token: bearer.slice("bearer.".length),
        negotiatedProtocol: SUBPROTOCOL,
      };
    }
  }
  return {
    token: url.searchParams.get("token") ?? "",
    negotiatedProtocol: null,
  };
}

export class VaultSyncHub extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Keep WebSockets alive at the Cloudflare edge without waking the DO.
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair("ping", "pong"),
    );
    void ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS hub_state (
          id INTEGER PRIMARY KEY CHECK (id = 1),
          head INTEGER NOT NULL
        )
      `);
    });
  }

  private readHead(): number {
    const rows = this.ctx.storage.sql
      .exec<{ head: number }>("SELECT head FROM hub_state WHERE id = 1")
      .toArray();
    return rows[0]?.head ?? 0;
  }

  private pruneAndScheduleExpiry(): void {
    const nowSec = Math.floor(Date.now() / 1000);
    let earliestExpMs = Number.POSITIVE_INFINITY;
    for (const ws of this.ctx.getWebSockets()) {
      const att = readAttachment(ws);
      if (att && att.exp <= nowSec) {
        try {
          ws.close(4001, "token_expired");
        } catch {
          // Already closed.
        }
        continue;
      }
      if (att) {
        earliestExpMs = Math.min(earliestExpMs, att.exp * 1000);
      }
    }
    if (Number.isFinite(earliestExpMs)) {
      void this.ctx.storage.setAlarm(Math.max(Date.now() + 1000, earliestExpMs));
    }
  }

  async alarm(): Promise<void> {
    this.pruneAndScheduleExpiry();
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Upgrade required", { status: 426 });
    }
    const nowSec = Math.floor(Date.now() / 1000);
    const expHeader = Number(request.headers.get("X-PassLuma-Exp") ?? "0");
    const exp =
      Number.isSafeInteger(expHeader) && expHeader > nowSec
        ? expHeader
        : nowSec + 3600;
    const negotiatedProtocol =
      request.headers.get("X-PassLuma-Subprotocol")?.trim() || null;

    // SEC-22: Prune expired sockets and cap active sockets per vault room.
    const existing = this.ctx.getWebSockets();
    const live: Array<{ ws: WebSocket; connectedAt: number }> = [];
    for (const ws of existing) {
      const att = readAttachment(ws);
      if (att && att.exp <= nowSec) {
        try {
          ws.close(4001, "token_expired");
        } catch {
          // Already closed.
        }
        continue;
      }
      live.push({ ws, connectedAt: att?.connectedAt ?? 0 });
    }
    if (live.length >= MAX_SOCKETS_PER_ROOM) {
      live.sort((a, b) => a.connectedAt - b.connectedAt);
      const excess = live.length - MAX_SOCKETS_PER_ROOM + 1;
      for (let i = 0; i < excess; i++) {
        try {
          live[i]!.ws.close(4002, "room_capacity_evicted");
        } catch {
          // Already closed.
        }
      }
    }

    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server);
    server.serializeAttachment({
      exp,
      connectedAt: Date.now(),
    } satisfies SocketAttachment);
    this.pruneAndScheduleExpiry();

    const currentHead = this.readHead();
    if (currentHead > 0) {
      try {
        server.send(JSON.stringify({ type: "head", head: currentHead }));
      } catch {
        // Ignore if client closed immediately during handshake.
      }
    }

    const headers = negotiatedProtocol
      ? { "Sec-WebSocket-Protocol": negotiatedProtocol }
      : undefined;
    return new Response(null, { status: 101, webSocket: client, headers });
  }

  async disconnectAll(reason = "revoked"): Promise<number> {
    let closed = 0;
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.close(4003, reason);
        closed++;
      } catch {
        // Already closed.
      }
    }
    return closed;
  }

  async publishHead(head: number): Promise<number> {
    if (!Number.isSafeInteger(head) || head <= 0) return 0;
    const prev = this.readHead();
    const next = Math.max(prev, head);
    // Persist first before broadcasting to connected clients.
    this.ctx.storage.sql.exec(
      "INSERT INTO hub_state (id, head) VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET head = excluded.head",
      next,
    );

    const nowSec = Math.floor(Date.now() / 1000);
    const payload = JSON.stringify({ type: "head", head: next });
    let delivered = 0;
    for (const ws of this.ctx.getWebSockets()) {
      const att = readAttachment(ws);
      if (att && att.exp <= nowSec) {
        try {
          ws.close(4001, "token_expired");
        } catch {
          // Already closed.
        }
        continue;
      }
      try {
        ws.send(payload);
        delivered++;
      } catch {
        try {
          ws.close(1011, "send_failed");
        } catch {
          // Already closed.
        }
      }
    }
    return delivered;
  }

  async publishSharesNudge(): Promise<number> {
    const nowSec = Math.floor(Date.now() / 1000);
    const payload = JSON.stringify({ type: "shares", ts: Date.now() });
    let delivered = 0;
    for (const ws of this.ctx.getWebSockets()) {
      const att = readAttachment(ws);
      if (att && att.exp <= nowSec) {
        try {
          ws.close(4001, "token_expired");
        } catch {
          // Already closed.
        }
        continue;
      }
      try {
        ws.send(payload);
        delivered++;
      } catch {
        try {
          ws.close(1011, "send_failed");
        } catch {
          // Already closed.
        }
      }
    }
    return delivered;
  }

  webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): void {
    const att = readAttachment(ws);
    if (att && att.exp <= Math.floor(Date.now() / 1000)) {
      try {
        ws.close(4001, "token_expired");
      } catch {
        // Already closed.
      }
      return;
    }
    if (message === "ping") {
      try {
        ws.send("pong");
      } catch {
        // Ignore closed socket.
      }
    }
  }

  webSocketClose(ws: WebSocket, code: number, reason: string): void {
    try {
      ws.close(code, reason);
    } catch {
      // Already closed.
    }
  }

  webSocketError(ws: WebSocket): void {
    try {
      ws.close(1011, "socket_error");
    } catch {
      // Already closed.
    }
  }
}

function jsonResponse(body: Record<string, unknown>, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json",
      "cache-control": "no-store",
    },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ ok: true });
    }

    const secret = env.SYNC_HUB_SECRET?.trim() ?? "";
    if (!secret) {
      return jsonResponse({ error: "sync_hub_unconfigured" }, 503);
    }

    if (request.method === "GET" && url.pathname === "/ws") {
      if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
        return new Response("Upgrade required", { status: 426 });
      }
      const { token, negotiatedProtocol } = extractWebSocketToken(request, url);
      const claims = await verifySyncHubToken(secret, token);
      if (!claims) {
        return jsonResponse({ error: "unauthorized" }, 401);
      }
      const stub = env.VAULT_SYNC_HUB.getByName(claims.vid);
      const headers = new Headers(request.headers);
      headers.set("X-PassLuma-Exp", String(claims.exp));
      headers.delete("X-PassLuma-Subprotocol");
      if (negotiatedProtocol) {
        headers.set("X-PassLuma-Subprotocol", negotiatedProtocol);
      }
      return stub.fetch(new Request("https://sync-hub.internal/ws", { headers }));
    }

    if (request.method === "POST" && url.pathname === "/nudge") {
      const authorized = await timingSafeBearerMatch(
        request.headers.get("Authorization"),
        secret,
      );
      if (!authorized) {
        return jsonResponse({ error: "unauthorized" }, 401);
      }
      let parsed: unknown;
      try {
        parsed = await request.json();
      } catch {
        return jsonResponse({ error: "invalid_json" }, 400);
      }
      if (!parsed || typeof parsed !== "object") {
        return jsonResponse({ error: "invalid_body" }, 400);
      }
      const { vaultId, head, kind } = parsed as {
        vaultId?: unknown;
        head?: unknown;
        kind?: unknown;
      };
      if (typeof vaultId !== "string" || !VAULT_ID_RE.test(vaultId)) {
        return jsonResponse({ error: "invalid_payload" }, 400);
      }
      if (kind === "shares") {
        const stub = env.VAULT_SYNC_HUB.getByName(vaultId);
        const delivered = await stub.publishSharesNudge();
        return jsonResponse({ ok: true, delivered });
      }
      if (kind === "revoke") {
        const stub = env.VAULT_SYNC_HUB.getByName(vaultId);
        const disconnected = await stub.disconnectAll("revoked");
        return jsonResponse({ ok: true, disconnected });
      }
      if (
        typeof head !== "number" ||
        !Number.isSafeInteger(head) ||
        head <= 0
      ) {
        return jsonResponse({ error: "invalid_payload" }, 400);
      }
      const stub = env.VAULT_SYNC_HUB.getByName(vaultId);
      const delivered = await stub.publishHead(head);
      return jsonResponse({ ok: true, delivered });
    }

    return jsonResponse({ error: "not_found" }, 404);
  },
};
