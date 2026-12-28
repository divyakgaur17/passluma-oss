import type { SyncAck, SyncMutation, SyncPage } from "@passluma/vault-core";
import { describe, expect, it, vi } from "vitest";
import { MobileApiError } from "./api-client";
import {
  isSyncHubInfoExpiring,
  nextSyncHubAuthRefreshDelayMs,
  runMobileSyncCycle,
  selectNextSyncHubInfo,
  type SyncEngineStorage,
  type SyncEngineTransport,
} from "./sync-engine";

const SAMPLE_MUTATION: SyncMutation = {
  kind: "delete",
  vaultId: "vault_12345678",
  keyVersion: 1,
  itemId: "item_12345678",
  mutationId: "mut_00000001",
  expectedRevision: 2,
  submittedAt: 1765000000,
};

function makeMemoryStorage(initial: SyncMutation[] = []): {
  storage: SyncEngineStorage;
  pending: SyncMutation[];
  acked: { mutationId: string; ack: SyncAck }[];
  conflicts: SyncMutation[];
  cursor: string | undefined;
} {
  const state = {
    pending: [...initial],
    acked: [] as { mutationId: string; ack: SyncAck }[],
    conflicts: [] as SyncMutation[],
    cursor: "cursor-v1.sig" as string | undefined,
  };
  const storage: SyncEngineStorage = {
    listPendingMutations: async () => [...state.pending],
    ackPendingMutation: async (id, ack) => {
      state.acked.push({ mutationId: id, ack });
      state.pending = state.pending.filter((m) => m.mutationId !== id);
    },
    removePendingMutation: async (id) => {
      state.pending = state.pending.filter((m) => m.mutationId !== id);
    },
    getCursor: async () => state.cursor,
    clearCursor: async () => {
      state.cursor = undefined;
    },
    applyPulledPages: async (_pages: readonly SyncPage[], nextCursor: string) => {
      state.cursor = nextCursor;
    },
    recordConflictCopy: async (m) => {
      state.conflicts.push(m);
    },
  };
  return {
    storage,
    ...state,
    get pending() {
      return state.pending;
    },
    get acked() {
      return state.acked;
    },
    get conflicts() {
      return state.conflicts;
    },
    get cursor() {
      return state.cursor;
    },
  };
}

describe("mobile offline sync-engine", () => {
  it("drains pending mutations FIFO and removes them on ack", async () => {
    const mem = makeMemoryStorage([SAMPLE_MUTATION]);
    const transport: SyncEngineTransport = {
      pullAllPages: vi.fn().mockResolvedValue({ pages: [], finalCursor: "c2", head: 2 }),
      pushSyncMutation: vi.fn().mockResolvedValue({
        itemId: SAMPLE_MUTATION.itemId,
        revision: 3,
        sequence: 5,
      }),
    };

    const res = await runMobileSyncCycle("vault_12345678", transport, mem.storage);
    expect(res).toEqual({
      status: "ok",
      pushed: 1,
      conflicts: 0,
      pulledPages: 0,
      pulledChanges: 0,
      changedItemIds: [],
      deletedItemIds: [],
      fullReset: false,
    });
    expect(mem.pending).toHaveLength(0);
    expect(mem.acked).toEqual([
      {
        mutationId: SAMPLE_MUTATION.mutationId,
        ack: { itemId: SAMPLE_MUTATION.itemId, revision: 3, sequence: 5 },
      },
    ]);
  });

  it("preserves conflict copy on 409 item_revision_conflict without losing data (INV-05)", async () => {
    const mem = makeMemoryStorage([SAMPLE_MUTATION]);
    const transport: SyncEngineTransport = {
      pullAllPages: vi.fn().mockResolvedValue({ pages: [], finalCursor: "c2", head: 3 }),
      pushSyncMutation: vi
        .fn()
        .mockRejectedValue(new MobileApiError(409, "item_revision_conflict")),
    };

    const res = await runMobileSyncCycle("vault_12345678", transport, mem.storage);
    expect(res).toEqual({
      status: "ok",
      pushed: 0,
      conflicts: 1,
      pulledPages: 0,
      pulledChanges: 0,
      changedItemIds: [],
      deletedItemIds: [],
      fullReset: false,
    });
    expect(mem.conflicts).toHaveLength(1);
    expect(mem.pending).toHaveLength(0);
  });

  it("restarts snapshot on 410 cursor_expired while preserving unsent pending mutations", async () => {
    const mem = makeMemoryStorage([SAMPLE_MUTATION]);
    const pullAllPages = vi
      .fn()
      .mockRejectedValueOnce(new MobileApiError(410, "cursor_expired"))
      .mockResolvedValueOnce({ pages: [], finalCursor: "fresh-cursor", head: 4 });
    const transport: SyncEngineTransport = {
      pullAllPages,
      pushSyncMutation: vi.fn().mockResolvedValue({
        itemId: SAMPLE_MUTATION.itemId,
        revision: 5,
        sequence: 6,
      }),
    };

    const res = await runMobileSyncCycle("vault_12345678", transport, mem.storage);
    expect(pullAllPages).toHaveBeenNthCalledWith(1, "cursor-v1.sig");
    expect(pullAllPages).toHaveBeenNthCalledWith(2, undefined);
    expect(res).toEqual({
      status: "ok",
      pushed: 1,
      conflicts: 0,
      pulledPages: 0,
      pulledChanges: 0,
      changedItemIds: [],
      deletedItemIds: [],
      fullReset: true,
    });
  });

  it("keeps mutation queued with same mutationId on 503 sync_retry for idempotent replay", async () => {
    const mem = makeMemoryStorage([SAMPLE_MUTATION]);
    const transport: SyncEngineTransport = {
      pullAllPages: vi.fn().mockResolvedValue({ pages: [], finalCursor: "c2", head: 2 }),
      pushSyncMutation: vi
        .fn()
        .mockRejectedValue(new MobileApiError(503, "sync_retry")),
    };

    const res = await runMobileSyncCycle("vault_12345678", transport, mem.storage);
    expect(res).toEqual({ status: "retry_later", pushed: 0, reason: "sync_retry" });
    expect(mem.pending).toHaveLength(1);
    expect(mem.pending[0].mutationId).toBe(SAMPLE_MUTATION.mutationId);
  });

  it("returns reunlock_required on 409 vault_key_changed", async () => {
    const mem = makeMemoryStorage([SAMPLE_MUTATION]);
    const transport: SyncEngineTransport = {
      pullAllPages: vi
        .fn()
        .mockRejectedValue(new MobileApiError(409, "vault_key_changed")),
      pushSyncMutation: vi.fn(),
    };

    const res = await runMobileSyncCycle("vault_12345678", transport, mem.storage);
    expect(res).toEqual({
      status: "reunlock_required",
      reason: "vault_key_changed",
    });
    expect(mem.pending).toHaveLength(1);
  });

  it("handles 410 cursor_expired retry failure safely and maps 429 to retry_later (F-10/F-18)", async () => {
    const mem = makeMemoryStorage([SAMPLE_MUTATION]);
    const transport: SyncEngineTransport = {
      pullAllPages: vi
        .fn()
        .mockRejectedValueOnce(new MobileApiError(410, "cursor_expired"))
        .mockRejectedValueOnce(new MobileApiError(429, "rate_limited")),
      pushSyncMutation: vi.fn(),
    };

    const res = await runMobileSyncCycle("vault_12345678", transport, mem.storage);
    expect(res).toEqual({ status: "retry_later", pushed: 0, reason: "rate_limited" });
    expect(mem.cursor).toBe("cursor-v1.sig");
    expect(mem.pending).toHaveLength(1);
  });
});

describe("selectNextSyncHubInfo & isSyncHubInfoExpiring", () => {
  const nowMs = 1_700_000_000_000;
  const wsUrl = "wss://sync.passluma.com/hub/v_123";

  it("adopts newly minted token when disconnected even if prev has >60s remaining", () => {
    const prev = {
      wsUrl,
      token: "stale-rejected-token",
      expiresAt: Math.floor((nowMs + 300_000) / 1000),
    };
    const latest = {
      wsUrl,
      token: "fresh-token",
      expiresAt: Math.floor((nowMs + 600_000) / 1000),
    };

    expect(selectNextSyncHubInfo(prev, latest, false, nowMs)).toBe(latest);
  });

  it("keeps prev token when actively connected and >60s remain", () => {
    const prev = {
      wsUrl,
      token: "active-token",
      expiresAt: Math.floor((nowMs + 120_000) / 1000),
    };
    const latest = {
      wsUrl,
      token: "new-token",
      expiresAt: Math.floor((nowMs + 600_000) / 1000),
    };

    expect(selectNextSyncHubInfo(prev, latest, true, nowMs)).toBe(prev);
  });

  it("rotates to latest token when connected and prev is within 60s of expiry", () => {
    const prev = {
      wsUrl,
      token: "expiring-soon",
      expiresAt: Math.floor((nowMs + 45_000) / 1000),
    };
    const latest = {
      wsUrl,
      token: "fresh-token",
      expiresAt: Math.floor((nowMs + 600_000) / 1000),
    };

    expect(selectNextSyncHubInfo(prev, latest, true, nowMs)).toBe(latest);
  });

  it("ignores already-expiring latestHub to prevent refresh spin loops and drops expiring prev", () => {
    const expiredLatest = {
      wsUrl,
      token: "expired-token",
      expiresAt: Math.floor((nowMs + 10_000) / 1000),
    };
    const expiredPrev = {
      wsUrl,
      token: "old-expired-token",
      expiresAt: Math.floor((nowMs + 5_000) / 1000),
    };
    const freshPrev = {
      wsUrl,
      token: "still-fresh",
      expiresAt: Math.floor((nowMs + 120_000) / 1000),
    };

    expect(isSyncHubInfoExpiring(expiredLatest, nowMs)).toBe(true);
    expect(selectNextSyncHubInfo(null, expiredLatest, false, nowMs)).toBeNull();
    expect(selectNextSyncHubInfo(expiredPrev, expiredLatest, false, nowMs)).toBeNull();
    expect(selectNextSyncHubInfo(freshPrev, expiredLatest, true, nowMs)).toBe(freshPrev);
  });

  it("backs off consecutive auth/revocation refreshes while running the first immediately", () => {
    const step1 = nextSyncHubAuthRefreshDelayMs(0);
    expect(step1).toEqual({ delayMs: 0, nextBackoffMs: 1_500 });

    const step2 = nextSyncHubAuthRefreshDelayMs(step1.nextBackoffMs);
    expect(step2).toEqual({ delayMs: 1_500, nextBackoffMs: 3_000 });

    const step3 = nextSyncHubAuthRefreshDelayMs(step2.nextBackoffMs);
    expect(step3).toEqual({ delayMs: 3_000, nextBackoffMs: 6_000 });

    const capped = nextSyncHubAuthRefreshDelayMs(24_000);
    expect(capped).toEqual({ delayMs: 24_000, nextBackoffMs: 30_000 });
  });
});
