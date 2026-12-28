import type {
  SyncAck,
  SyncHubInfo,
  SyncMutation,
  SyncPage,
} from "@passluma/vault-core";
import { MobileApiError } from "./api-client";

export type SyncEngineTransport = {
  pushSyncMutation: (mutation: SyncMutation) => Promise<SyncAck>;
  pullAllPages: (
    initialCursor?: string,
  ) => Promise<{ pages: SyncPage[]; finalCursor: string; head: number }>;
};

export type SyncEngineStorage = {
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
  recordConflictCopy: (mutation: SyncMutation) => Promise<void>;
};

export type SyncCycleResult =
  | {
      status: "ok";
      pushed: number;
      conflicts: number;
      pulledPages: number;
      pulledChanges: number;
      changedItemIds: string[];
      deletedItemIds: string[];
      fullReset: boolean;
    }
  | { status: "retry_later"; pushed: number; reason: string }
  | { status: "reunlock_required"; reason: "vault_key_changed" }
  | { status: "paused"; reason: "sync_rollback" };

const activeSyncByVault = new Map<string, Promise<SyncCycleResult>>();

/**
 * Runs one offline-first sync cycle with per-vault single-flight locking (F-10):
 * 1. Pulls incremental changes (or full snapshot on `410 cursor_expired` / `409 snapshot_changed`
 *    while preserving unsent `pending_mutations`, INV-05).
 * 2. Drains `pending_mutations` FIFO with idempotent `mutationId` replay (INV-06).
 * 3. Preserves conflict copies on `409 item_revision_conflict` (never silently overwrites).
 */
export function runMobileSyncCycle(
  vaultId: string,
  transport: SyncEngineTransport,
  storage: SyncEngineStorage,
): Promise<SyncCycleResult> {
  const inflight = activeSyncByVault.get(vaultId);
  if (inflight) return inflight;
  const run = executeSyncCycle(vaultId, transport, storage).finally(() => {
    activeSyncByVault.delete(vaultId);
  });
  activeSyncByVault.set(vaultId, run);
  return run;
}

async function executeSyncCycle(
  vaultId: string,
  transport: SyncEngineTransport,
  storage: SyncEngineStorage,
): Promise<SyncCycleResult> {
  let pulledPages: number;
  let pulledChanges: number;
  let fullReset = false;
  const changedSet = new Set<string>();
  const deletedSet = new Set<string>();

  const collectPageDeltas = (pages: readonly SyncPage[]) => {
    for (const page of pages) {
      for (const change of page.changes) {
        if (change.kind === "delete" || change.kind === "fence") {
          changedSet.delete(change.itemId);
          deletedSet.add(change.itemId);
        } else {
          deletedSet.delete(change.itemId);
          changedSet.add(change.itemId);
        }
      }
    }
  };

  // Step 1: Pull remote changes first so local head is fresh
  const initialCursor = await storage.getCursor(vaultId);
  try {
    const pulled = await transport.pullAllPages(initialCursor);
    pulledPages = pulled.pages.length;
    pulledChanges = pulled.pages.reduce((sum, p) => sum + p.changes.length, 0);
    if (!initialCursor) fullReset = true;
    collectPageDeltas(pulled.pages);
    if (pulled.pages.length > 0) {
      await storage.applyPulledPages(
        pulled.pages,
        pulled.finalCursor,
        pulled.head,
      );
    }
  } catch (err) {
    if (err instanceof MobileApiError) {
      if (err.status === 409 && err.code === "vault_key_changed") {
        return { status: "reunlock_required", reason: "vault_key_changed" };
      }
      if (err.status === 409 && err.code === "sync_rollback") {
        return { status: "paused", reason: "sync_rollback" };
      }
      if (
        (err.status === 410 && err.code === "cursor_expired") ||
        (err.status === 409 && err.code === "snapshot_changed")
      ) {
        // INV-05 & F-10: Keep pending_mutations intact and handle retry errors safely
        try {
          const fresh = await transport.pullAllPages(undefined);
          await storage.clearCursor(vaultId);
          fullReset = true;
          pulledPages = fresh.pages.length;
          pulledChanges = fresh.pages.reduce(
            (sum, p) => sum + p.changes.length,
            0,
          );
          collectPageDeltas(fresh.pages);
          if (fresh.pages.length > 0) {
            await storage.applyPulledPages(
              fresh.pages,
              fresh.finalCursor,
              fresh.head,
            );
          }
        } catch (retryErr) {
          if (retryErr instanceof MobileApiError) {
            if (retryErr.status === 409 && retryErr.code === "vault_key_changed") {
              return { status: "reunlock_required", reason: "vault_key_changed" };
            }
            if (retryErr.status === 409 && retryErr.code === "sync_rollback") {
              return { status: "paused", reason: "sync_rollback" };
            }
            if (retryErr.status === 429 || retryErr.status >= 500) {
              return { status: "retry_later", pushed: 0, reason: retryErr.code };
            }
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

  // Step 2: Drain pending mutations FIFO
  const pending = await storage.listPendingMutations();
  let pushed = 0;
  let conflicts = 0;

  for (const mutation of pending) {
    try {
      const ack = await transport.pushSyncMutation(mutation);
      await storage.ackPendingMutation(mutation.mutationId, ack);
      pushed += 1;
    } catch (err) {
      if (err instanceof MobileApiError) {
        if (err.status === 409 && err.code === "item_revision_conflict") {
          // INV-05: Preserve local edit as a conflict copy and drop stale mutation
          await storage.recordConflictCopy(mutation);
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
      // Network timeout or offline: keep mutation queued with identical mutationId for idempotent replay
      return { status: "retry_later", pushed, reason: "network_error" };
    }
  }

  return {
    status: "ok",
    pushed,
    conflicts,
    pulledPages,
    pulledChanges,
    changedItemIds: [...changedSet],
    deletedItemIds: [...deletedSet],
    fullReset,
  };
}

export const SYNC_HUB_MIN_TTL_MS = 15_000;
export const SYNC_HUB_ROTATE_WINDOW_MS = 60_000;
export const SYNC_HUB_AUTH_REFRESH_INITIAL_BACKOFF_MS = 1_500;
export const SYNC_HUB_AUTH_REFRESH_MAX_BACKOFF_MS = 30_000;

export function isSyncHubInfoExpiring(
  info: SyncHubInfo,
  nowMs = Date.now(),
): boolean {
  return info.expiresAt * 1000 <= nowMs + SYNC_HUB_MIN_TTL_MS;
}

/**
 * Computes bounded backoff for consecutive Sync Hub auth/revocation refreshes
 * (close codes 4001/4003 or expired tokens): the first refresh runs immediately
 * (`0ms`), while repeated back-to-back rejections without a stable connection
 * back off exponentially up to 30s to avoid zero-delay HTTP+WS spin loops.
 */
export function nextSyncHubAuthRefreshDelayMs(prevBackoffMs: number): {
  delayMs: number;
  nextBackoffMs: number;
} {
  if (prevBackoffMs <= 0) {
    return {
      delayMs: 0,
      nextBackoffMs: SYNC_HUB_AUTH_REFRESH_INITIAL_BACKOFF_MS,
    };
  }
  return {
    delayMs: prevBackoffMs,
    nextBackoffMs: Math.min(
      prevBackoffMs * 2,
      SYNC_HUB_AUTH_REFRESH_MAX_BACKOFF_MS,
    ),
  };
}

/**
 * Selects the next Sync Hub credential state on a pull response:
 * - Ignores already-expiring `latestHub` payloads (prevents tight refresh loops on skewed clocks)
 *   and drops `prev` if it is also expiring.
 * - Keeps an active connected socket's `prev` token while >60s remain to avoid WebSocket churn.
 * - Adopts a newly minted `latestHub` token whenever the socket is disconnected, the URL changed,
 *   or the previous token is within 60s of expiry.
 */
export function selectNextSyncHubInfo(
  prev: SyncHubInfo | null,
  latestHub: SyncHubInfo,
  isConnected: boolean,
  nowMs = Date.now(),
): SyncHubInfo | null {
  if (isSyncHubInfoExpiring(latestHub, nowMs)) {
    return prev && !isSyncHubInfoExpiring(prev, nowMs) ? prev : null;
  }
  if (
    prev &&
    prev.wsUrl === latestHub.wsUrl &&
    ((prev.token === latestHub.token &&
      prev.expiresAt === latestHub.expiresAt) ||
      (isConnected && prev.expiresAt * 1000 > nowMs + SYNC_HUB_ROTATE_WINDOW_MS))
  ) {
    return prev;
  }
  return latestHub;
}
