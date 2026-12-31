import type {
  SyncAck,
  SyncHubInfo,
  SyncMutation,
  SyncPage,
} from "@passluma/vault-core";
import { DesktopApiError } from "./api-client";

export type DesktopSyncTransport = {
  pullAllPages: (
    initialCursor?: string,
  ) => Promise<{ pages: SyncPage[]; finalCursor: string; head: number }>;
  pushSyncMutation: (mutation: SyncMutation) => Promise<SyncAck>;
};

export type DesktopSyncStorage = {
  listPendingMutations: () => Promise<SyncMutation[]>;
  ackPendingMutation: (mutationId: string, ack: SyncAck) => Promise<void>;
  removePendingMutation: (mutationId: string) => Promise<void>;
  getCursor: (vaultId: string) => Promise<string | undefined>;
  clearCursor: (vaultId: string) => Promise<void>;
  applyPulledPages: (
    pages: readonly SyncPage[],
    finalCursor: string,
    head: number,
  ) => Promise<void>;
};

export type DesktopSyncCycleResult =
  | {
      status: "ok";
      pushed: number;
      conflicts: number;
      pulledPages: number;
      pulledChanges: number;
      latestSyncHub?: SyncHubInfo;
    }
  | { status: "retry_later"; pushed: number; reason: string }
  | { status: "reunlock_required"; reason: "vault_key_changed" }
  | { status: "paused"; reason: "sync_rollback" };

const inflightByVault = new Map<string, Promise<DesktopSyncCycleResult>>();

/**
 * Single-flight offline-first sync cycle matching `apps/mobile/src/lib/sync-engine.ts`:
 * 1. Pulls remote delta (or full snapshot on 410 cursor_expired / 409 snapshot_changed).
 * 2. Drains pending_mutations FIFO with idempotent mutationId replay.
 */
export function runDesktopSyncCycle(
  vaultId: string,
  transport: DesktopSyncTransport,
  storage: DesktopSyncStorage,
): Promise<DesktopSyncCycleResult> {
  const existing = inflightByVault.get(vaultId);
  if (existing) return existing;
  const run = executeSyncCycle(vaultId, transport, storage).finally(() => {
    inflightByVault.delete(vaultId);
  });
  inflightByVault.set(vaultId, run);
  return run;
}

function extractLatestSyncHub(pages: readonly SyncPage[]): SyncHubInfo | undefined {
  for (let i = pages.length - 1; i >= 0; i--) {
    const hub = pages[i]?.syncHub;
    if (hub) return hub;
  }
  return undefined;
}

async function executeSyncCycle(
  vaultId: string,
  transport: DesktopSyncTransport,
  storage: DesktopSyncStorage,
): Promise<DesktopSyncCycleResult> {
  let pulledPages: number;
  let pulledChanges: number;
  let latestSyncHub: SyncHubInfo | undefined;

  const initialCursor = await storage.getCursor(vaultId);
  try {
    const pulled = await transport.pullAllPages(initialCursor);
    pulledPages = pulled.pages.length;
    pulledChanges = pulled.pages.reduce((sum, p) => sum + p.changes.length, 0);
    latestSyncHub = extractLatestSyncHub(pulled.pages);
    if (pulled.pages.length > 0) {
      await storage.applyPulledPages(
        pulled.pages,
        pulled.finalCursor,
        pulled.head,
      );
    }
  } catch (err) {
    if (err instanceof DesktopApiError) {
      if (err.status === 409 && err.code === "vault_key_changed") {
        return { status: "reunlock_required", reason: "vault_key_changed" };
      }
      if (err.status === 409 && err.code === "sync_rollback") {
        return { status: "paused", reason: "sync_rollback" };
      }
      if (
        (err.status === 410 && err.code === "cursor_expired") ||
        (err.status === 409 && err.code === "snapshot_changed") ||
        (initialCursor !== undefined &&
          err.status === 400 &&
          (err.code === "invalid_cursor" || err.code === "invalid_request"))
      ) {
        try {
          const fresh = await transport.pullAllPages(undefined);
          await storage.clearCursor(vaultId);
          pulledPages = fresh.pages.length;
          pulledChanges = fresh.pages.reduce(
            (sum, p) => sum + p.changes.length,
            0,
          );
          latestSyncHub = extractLatestSyncHub(fresh.pages);
          if (fresh.pages.length > 0) {
            await storage.applyPulledPages(
              fresh.pages,
              fresh.finalCursor,
              fresh.head,
            );
          }
        } catch (retryErr) {
          if (retryErr instanceof DesktopApiError) {
            return {
              status: "retry_later",
              pushed: 0,
              reason: retryErr.code,
            };
          }
          return { status: "retry_later", pushed: 0, reason: "network_error" };
        }
      } else if (err.status === 429 || err.status >= 500) {
        return { status: "retry_later", pushed: 0, reason: err.code };
      } else {
        throw err;
      }
    } else {
      return { status: "retry_later", pushed: 0, reason: "network_error" };
    }
  }

  const pending = await storage.listPendingMutations();
  let pushed = 0;
  let conflicts = 0;

  for (const mutation of pending) {
    try {
      const ack = await transport.pushSyncMutation(mutation);
      await storage.ackPendingMutation(mutation.mutationId, ack);
      pushed += 1;
    } catch (err) {
      if (err instanceof DesktopApiError) {
        if (
          (err.status === 409 && err.code === "item_revision_conflict") ||
          (err.status === 410 && err.code === "mutation_expired") ||
          (err.status === 400 && err.code === "invalid_request")
        ) {
          await storage.removePendingMutation(mutation.mutationId);
          conflicts += 1;
          continue;
        }
        if (err.status === 409 && err.code === "vault_key_changed") {
          return { status: "reunlock_required", reason: "vault_key_changed" };
        }
        if (err.status === 409 && err.code === "sync_rollback") {
          return { status: "paused", reason: "sync_rollback" };
        }
        if (err.status === 429 || err.status >= 500) {
          return { status: "retry_later", pushed, reason: err.code };
        }
        throw err;
      }
      return { status: "retry_later", pushed, reason: "network_error" };
    }
  }

  return {
    status: "ok",
    pushed,
    conflicts,
    pulledPages,
    pulledChanges,
    ...(latestSyncHub ? { latestSyncHub } : {}),
  };
}

export type SyncHubConnectionState = "disconnected" | "connecting" | "connected";

/**
 * Real-time Cloudflare Durable Objects Sync Hub WebSocket client.
 * Speaks `Sec-WebSocket-Protocol: ["passluma-sync-v1", "bearer.<token>"]`.
 */
export class DesktopSyncHubClient {
  private ws: WebSocket | null = null;
  private hubInfo: SyncHubInfo | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  private backoffMs = 1_500;
  private disposed = false;

  constructor(
    private readonly onNudge: () => void,
    private readonly onAuthRefreshNeeded: () => void,
    private readonly onStateChange?: (state: SyncHubConnectionState) => void,
    private readonly WebSocketCtor: typeof WebSocket = WebSocket,
  ) {}

  connect(info: SyncHubInfo): void {
    this.disposed = false;
    const nowMs = Date.now();
    if (info.expiresAt * 1000 <= nowMs + 15_000) {
      return;
    }
    if (
      this.ws &&
      this.ws.readyState === this.WebSocketCtor.OPEN &&
      this.hubInfo?.wsUrl === info.wsUrl &&
      this.hubInfo.expiresAt * 1000 > nowMs + 60_000
    ) {
      return;
    }
    this.hubInfo = info;
    this.openSocket(info);
  }

  private openSocket(info: SyncHubInfo): void {
    this.closeSocketOnly();
    this.onStateChange?.("connecting");
    try {
      const socket = new this.WebSocketCtor(info.wsUrl, [
        "passluma-sync-v1",
        `bearer.${info.token}`,
      ]);
      this.ws = socket;

      socket.onopen = () => {
        if (this.ws !== socket || this.disposed) return;
        this.backoffMs = 1_500;
        this.onStateChange?.("connected");
      };

      socket.onmessage = (event) => {
        if (this.ws !== socket || this.disposed) return;
        try {
          const parsed = JSON.parse(String(event.data)) as { type?: string };
          if (
            parsed.type === "vault_changed" ||
            parsed.type === "nudge" ||
            parsed.type === "shares_changed"
          ) {
            this.onNudge();
          }
        } catch {
          // Ignore non-JSON keepalive frames
        }
      };

      socket.onclose = (event) => {
        if (this.ws !== socket) return;
        this.ws = null;
        this.onStateChange?.("disconnected");
        if (this.disposed) return;
        const delay = this.backoffMs;
        this.backoffMs = Math.min(this.backoffMs * 2, 30_000);
        this.reconnectTimer = setTimeout(() => {
          this.reconnectTimer = undefined;
          if (this.disposed) return;
          if (
            event.code === 4001 ||
            event.code === 4003 ||
            !this.hubInfo ||
            this.hubInfo.expiresAt * 1000 <= Date.now() + 15_000
          ) {
            this.onAuthRefreshNeeded();
          } else {
            this.openSocket(this.hubInfo);
          }
        }, delay);
      };
    } catch {
      this.onStateChange?.("disconnected");
    }
  }

  private closeSocketOnly(): void {
    if (this.reconnectTimer !== undefined) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = undefined;
    }
    if (this.ws) {
      const prev = this.ws;
      this.ws = null;
      try {
        prev.close();
      } catch {
        // Ignore
      }
    }
  }

  disconnect(): void {
    this.disposed = true;
    this.hubInfo = null;
    this.closeSocketOnly();
    this.onStateChange?.("disconnected");
  }
}
