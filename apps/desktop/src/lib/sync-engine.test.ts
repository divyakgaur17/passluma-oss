import { afterEach, describe, expect, it, vi } from "vitest";
import type { SyncMutation, SyncPage } from "@passluma/vault-core";
import { DesktopApiError } from "./api-client";
import { createInMemoryNativeAdapter } from "./native-bridge";
import {
  DesktopSyncHubClient,
  runDesktopSyncCycle,
  type DesktopSyncTransport,
} from "./sync-engine";
import { createDesktopSyncStorage } from "./vault-service";

describe("desktop offline-first sync engine & Sync Hub WebSocket", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("pulls remote pages, pushes pending mutations FIFO, and recovers from 410 cursor_expired", async () => {
    const native = createInMemoryNativeAdapter();
    const vaultId = "vault_sync_1";
    const storage = createDesktopSyncStorage(native, vaultId);

    const pendingMutation: SyncMutation = {
      mutationId: "mut_1",
      vaultId,
      itemId: "item_local_1",
      kind: "delete",
      expectedRevision: 1,
      keyVersion: 1,
      submittedAt: 1000,
    };
    await native.dbEnqueueMutation({
      mutationId: "mut_1",
      itemId: "item_local_1",
      vaultId,
      keyVersion: 1,
      kind: "delete",
      expectedRevision: 1,
      payloadJson: JSON.stringify(pendingMutation),
      submittedAt: 1000,
      createdAt: 1000,
    });

    const snapshotPage: SyncPage = {
      mode: "snapshot",
      vaultId,
      keyVersion: 1,
      head: 5,
      nextCursor: "cur_5",
      hasMore: false,
      changes: [],
      syncHub: {
        wsUrl: "wss://sync.passluma.com/ws",
        token: "hub-token-abc",
        expiresAt: Math.floor(Date.now() / 1000) + 300,
      },
    };

    let pullCalls = 0;
    const transport: DesktopSyncTransport = {
      pullAllPages: vi.fn(async (cursor?: string) => {
        pullCalls += 1;
        if (pullCalls === 1 && cursor === undefined) {
          throw new DesktopApiError(410, "cursor_expired");
        }
        return { pages: [snapshotPage], finalCursor: "cur_5", head: 5 };
      }),
      pushSyncMutation: vi.fn(async (m: SyncMutation) => ({
        mutationId: m.mutationId,
        itemId: m.itemId,
        revision: 2,
        sequence: 6,
        applied: true,
        duplicate: false,
      })),
    };

    const result = await runDesktopSyncCycle(vaultId, transport, storage);
    expect(result.status).toBe("ok");
    if (result.status === "ok") {
      expect(result.pushed).toBe(1);
      expect(result.pulledPages).toBe(1);
      expect(result.latestSyncHub?.wsUrl).toBe("wss://sync.passluma.com/ws");
    }
    expect(await native.dbListPendingMutations(vaultId)).toHaveLength(0);
    expect(await native.dbGetSyncCursor(vaultId)).toBe("cur_5");
  });

  it("connects Sync Hub WebSocket using Sec-WebSocket-Protocol and triggers nudges + auth refresh", () => {
    vi.useFakeTimers();
    const constructed: Array<{ url: string; protocols: string | string[] }> = [];
    let latestSocket: FakeWebSocket | null = null;

    class FakeWebSocket {
      static readonly OPEN = 1;
      readyState = 0;
      onopen: (() => void) | null = null;
      onmessage: ((e: { data: string }) => void) | null = null;
      onclose: ((e: { code: number }) => void) | null = null;
      closed = false;

      constructor(url: string, protocols: string | string[]) {
        constructed.push({ url, protocols });
        // eslint-disable-next-line @typescript-eslint/no-this-alias
        latestSocket = this;
      }

      close() {
        this.closed = true;
      }
    }

    const onNudge = vi.fn();
    const onAuthRefresh = vi.fn();
    const states: string[] = [];

    const client = new DesktopSyncHubClient(
      onNudge,
      onAuthRefresh,
      (s) => states.push(s),
      FakeWebSocket as unknown as typeof WebSocket,
    );

    client.connect({
      wsUrl: "wss://sync.passluma.com/room",
      token: "room-tok-123",
      expiresAt: Math.floor(Date.now() / 1000) + 600,
    });

    expect(constructed).toEqual([
      {
        url: "wss://sync.passluma.com/room",
        protocols: ["passluma-sync-v1", "bearer.room-tok-123"],
      },
    ]);

    latestSocket!.readyState = FakeWebSocket.OPEN;
    latestSocket!.onopen?.();
    expect(states).toContain("connected");

    latestSocket!.onmessage?.({ data: JSON.stringify({ type: "vault_changed" }) });
    expect(onNudge).toHaveBeenCalledTimes(1);

    // 4001 close triggers auth refresh after backoff
    latestSocket!.onclose?.({ code: 4001 });
    vi.advanceTimersByTime(2_000);
    expect(onAuthRefresh).toHaveBeenCalledTimes(1);

    client.disconnect();
  });

  it("self-heals legacy millisecond submittedAt, drops invalid unsynced deletes, and recovers from bad cursors", async () => {
    const native = createInMemoryNativeAdapter();
    const vaultId = "vault_sync_heal";
    const storage = createDesktopSyncStorage(native, vaultId);

    // Seed a stored cursor that the server rejects with 400 invalid_request
    await storage.applyPulledPages(
      [
        {
          mode: "snapshot",
          vaultId,
          keyVersion: 1,
          head: 1,
          nextCursor: "bad_cursor",
          hasMore: false,
          changes: [],
        },
      ],
      "bad_cursor",
      1,
    );

    // Legacy mutation with millisecond submittedAt (caused 400 invalid_request)
    const legacyMs = Date.now();
    await native.dbEnqueueMutation({
      mutationId: "mut_legacy_ms_123456",
      itemId: "item_legacy_1",
      vaultId,
      keyVersion: 1,
      kind: "delete",
      expectedRevision: 2,
      payloadJson: JSON.stringify({
        mutationId: "mut_legacy_ms_123456",
        vaultId,
        itemId: "item_legacy_1",
        kind: "delete",
        expectedRevision: 2,
        keyVersion: 1,
        submittedAt: legacyMs,
      }),
      submittedAt: legacyMs,
      createdAt: legacyMs,
    });

    // Invalid unsynced delete (expectedRevision: 0) should be dropped cleanly
    await native.dbEnqueueMutation({
      mutationId: "mut_unsynced_del_12345",
      itemId: "item_unsynced_1",
      vaultId,
      keyVersion: 1,
      kind: "delete",
      expectedRevision: 0,
      payloadJson: JSON.stringify({
        mutationId: "mut_unsynced_del_12345",
        vaultId,
        itemId: "item_unsynced_1",
        kind: "delete",
        expectedRevision: 0,
        keyVersion: 1,
        submittedAt: Math.floor(legacyMs / 1000),
      }),
      submittedAt: Math.floor(legacyMs / 1000),
      createdAt: legacyMs + 1,
    });

    const pushedMutations: SyncMutation[] = [];
    const transport: DesktopSyncTransport = {
      pullAllPages: vi.fn(async (cursor?: string) => {
        if (cursor === "bad_cursor") {
          throw new DesktopApiError(400, "invalid_request");
        }
        return {
          pages: [
            {
              mode: "snapshot" as const,
              vaultId,
              keyVersion: 1,
              head: 2,
              nextCursor: "fresh_cur",
              hasMore: false,
              changes: [],
            },
          ],
          finalCursor: "fresh_cur",
          head: 2,
        };
      }),
      pushSyncMutation: vi.fn(async (m: SyncMutation) => {
        pushedMutations.push(m);
        return {
          mutationId: m.mutationId,
          itemId: m.itemId,
          revision: 3,
          sequence: 3,
          applied: true,
          duplicate: false,
        };
      }),
    };

    const result = await runDesktopSyncCycle(vaultId, transport, storage);
    expect(result.status).toBe("ok");
    if (result.status === "ok") {
      expect(result.pushed).toBe(1);
    }
    expect(pushedMutations).toHaveLength(1);
    expect(pushedMutations[0]!.submittedAt).toBeLessThan(1e11);
    expect(await native.dbListPendingMutations(vaultId)).toHaveLength(0);
    expect(await native.dbGetSyncCursor(vaultId)).toBe("fresh_cur");
  });
});
