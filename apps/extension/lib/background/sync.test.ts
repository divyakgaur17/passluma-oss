import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SyncHubInfo } from "../vault-sync-protocol";

const { runtimeSendMessage, alarmsCreate, synchronizeVaultMock, recordSyncOutcomeMock } =
  vi.hoisted(() => ({
    runtimeSendMessage: vi.fn(async () => undefined),
    alarmsCreate: vi.fn(async () => undefined),
    synchronizeVaultMock: vi.fn(),
    recordSyncOutcomeMock: vi.fn(async () => false),
  }));

vi.mock("wxt/browser", () => ({
  browser: {
    runtime: {
      id: "ext-id",
      sendMessage: runtimeSendMessage,
    },
    alarms: {
      create: alarmsCreate,
    },
  },
}));

vi.mock("../vault-sync", () => ({
  synchronizeVault: synchronizeVaultMock,
}));

vi.mock("../vault-store", () => ({
  ownerStorageKey: (o: { issuer: string; subject: string }) =>
    `${o.issuer}|${o.subject}`,
  readVault: vi.fn(async () => null),
  recordSyncOutcome: recordSyncOutcomeMock,
  resolveSyncConflict: vi.fn(async () => undefined),
  syncConflicts: vi.fn(async () => ({
    ready: true,
    pending: false,
    blocked: false,
    conflicts: [],
  })),
}));

import { createSyncDomain } from "./sync";
import type { AccountSessionClient, UnlockedSession } from "./types";

class FakeWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;

  readonly CONNECTING = 0;
  readonly OPEN = 1;
  readonly CLOSING = 2;
  readonly CLOSED = 3;

  readyState = FakeWebSocket.CONNECTING;
  readonly url: string;
  readonly protocols: string | string[] | undefined;
  readonly closeCalls: Array<{
    code?: number | undefined;
    reason?: string | undefined;
  }> = [];
  private listeners = new Map<string, Set<(ev: Event) => void>>();

  constructor(url: string, protocols?: string | string[]) {
    this.url = url;
    this.protocols = protocols;
    sockets.push(this);
  }

  addEventListener(type: string, listener: (ev: Event) => void) {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  emit(type: string, event: Event = new Event(type)) {
    for (const listener of this.listeners.get(type) ?? []) {
      listener(event);
    }
  }

  send() {}

  close(code?: number, reason?: string) {
    this.closeCalls.push({ code, reason });
    this.readyState = FakeWebSocket.CLOSED;
  }
}

let sockets: FakeWebSocket[] = [];
const originalWebSocket = globalThis.WebSocket;

function makeUnlocked(): UnlockedSession {
  return {
    owner: { issuer: "https://issuer.test", subject: "sub-1" },
    vaultId: "v_123",
    vaultMode: "cloud",
    key: {} as CryptoKey,
    keyVersion: 1,
    expiresAt: Date.now() + 600_000,
    recordEncryptionCount: 0,
  } as unknown as UnlockedSession;
}

describe("createSyncDomain Sync Hub WebSocket lifecycle", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    sockets = [];
    synchronizeVaultMock.mockReset();
    recordSyncOutcomeMock.mockClear();
    runtimeSendMessage.mockClear();
    alarmsCreate.mockClear();
    globalThis.WebSocket = FakeWebSocket as unknown as typeof WebSocket;
  });

  afterEach(() => {
    vi.useRealTimers();
    globalThis.WebSocket = originalWebSocket;
  });

  it("preserves CloseEvent.code 4001/4003 when error fires before close and triggers immediate sync without stale reconnect", async () => {
    const hub1: SyncHubInfo = {
      wsUrl: "wss://sync.passluma.com/hub/v_123",
      token: "tok-initial",
      expiresAt: Math.floor((Date.now() + 300_000) / 1000),
    };
    const hub2: SyncHubInfo = {
      wsUrl: "wss://sync.passluma.com/hub/v_123",
      token: "tok-refreshed",
      expiresAt: Math.floor((Date.now() + 300_000) / 1000),
    };

    let syncCall = 0;
    synchronizeVaultMock.mockImplementation(
      async (
        _vault: unknown,
        _req: unknown,
        _isActive: unknown,
        _onItems: unknown,
        _onNotify: unknown,
        onHub?: (hub: SyncHubInfo, head: number) => void,
      ) => {
        syncCall++;
        onHub?.(syncCall === 1 ? hub1 : hub2, syncCall);
        return false;
      },
    );

    const unlocked = makeUnlocked();
    const accounts = {
      status: vi.fn(async () => ({
        session: { sessionId: "sess-1" },
      })),
      syncRequest: vi.fn(),
    } as unknown as AccountSessionClient;

    const domain = createSyncDomain({
      config: { vaultSync: true } as never,
      accounts,
      getReady: async () => undefined,
      getUnlocked: () => unlocked,
      invalidateDecryptedCache: () => undefined,
      purgeRevokedVault: async () => undefined,
      lock: async () => true,
    });

    await domain.runSync();
    expect(sockets).toHaveLength(1);
    const ws1 = sockets[0]!;
    expect(ws1.url).toBe("wss://sync.passluma.com/hub/v_123");
    expect(ws1.protocols).toEqual(["passluma-sync-v1", "bearer.tok-initial"]);

    ws1.readyState = FakeWebSocket.OPEN;
    ws1.emit("open");

    // Simulate runtime emitting `error` right before `close` with 4003 (revoked).
    ws1.readyState = FakeWebSocket.CLOSED;
    ws1.emit("error");
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(1);

    const closeEv = Object.assign(new Event("close"), { code: 4003 });
    ws1.emit("close", closeEv);

    // Immediate scheduleSync(0) fires on timer tick and refreshes to tok-refreshed.
    await vi.advanceTimersByTimeAsync(10);
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(2);
    expect(sockets).toHaveLength(2);
    expect(sockets[1]!.protocols).toEqual(["passluma-sync-v1", "bearer.tok-refreshed"]);

    // Verify 4001 (token_expired) follows the exact same immediate path after a stable open.
    const ws2 = sockets[1]!;
    ws2.readyState = FakeWebSocket.OPEN;
    ws2.emit("open");
    await vi.advanceTimersByTimeAsync(5_000);
    ws2.readyState = FakeWebSocket.CLOSED;
    ws2.emit("error");
    ws2.emit("close", Object.assign(new Event("close"), { code: 4001 }));
    await vi.advanceTimersByTimeAsync(10);
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(3);

    domain.resetSync();
  });

  it("backs off consecutive immediate 4001/4003 closes instead of spinning at 0ms", async () => {
    let tokenSeq = 0;
    synchronizeVaultMock.mockImplementation(
      async (
        _vault: unknown,
        _req: unknown,
        _isActive: unknown,
        _onItems: unknown,
        _onNotify: unknown,
        onHub?: (hub: SyncHubInfo, head: number) => void,
      ) => {
        tokenSeq++;
        onHub?.(
          {
            wsUrl: "wss://sync.passluma.com/hub/v_123",
            token: `tok-${tokenSeq}`,
            expiresAt: Math.floor((Date.now() + 300_000) / 1000),
          },
          tokenSeq,
        );
        return false;
      },
    );

    const unlocked = makeUnlocked();
    const accounts = {
      status: vi.fn(async () => ({ session: { sessionId: "sess-1" } })),
      syncRequest: vi.fn(),
    } as unknown as AccountSessionClient;

    const domain = createSyncDomain({
      config: { vaultSync: true } as never,
      accounts,
      getReady: async () => undefined,
      getUnlocked: () => unlocked,
      invalidateDecryptedCache: () => undefined,
      purgeRevokedVault: async () => undefined,
      lock: async () => true,
    });

    await domain.runSync();
    expect(sockets).toHaveLength(1);

    // 1st immediate 4001 close runs refresh immediately (0ms).
    sockets[0]!.readyState = FakeWebSocket.CLOSED;
    sockets[0]!.emit("close", Object.assign(new Event("close"), { code: 4001 }));
    await vi.advanceTimersByTimeAsync(10);
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(2);
    expect(sockets).toHaveLength(2);

    // 2nd immediate 4001 close (before 5s stable open) must back off 1500ms, not spin at 0ms.
    sockets[1]!.readyState = FakeWebSocket.CLOSED;
    sockets[1]!.emit("close", Object.assign(new Event("close"), { code: 4001 }));
    await vi.advanceTimersByTimeAsync(1_400);
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(200);
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(3);

    domain.resetSync();
  });

  it("refreshes credentials when cached hubInfo expires while waiting for reconnect backoff", async () => {
    let call = 0;
    synchronizeVaultMock.mockImplementation(
      async (
        _vault: unknown,
        _req: unknown,
        _isActive: unknown,
        _onItems: unknown,
        _onNotify: unknown,
        onHub?: (hub: SyncHubInfo, head: number) => void,
      ) => {
        call++;
        onHub?.(
          {
            wsUrl: "wss://sync.passluma.com/hub/v_123",
            token: call === 1 ? "tok-short" : "tok-fresh",
            expiresAt: Math.floor((Date.now() + (call === 1 ? 16_000 : 300_000)) / 1000),
          },
          call,
        );
        return false;
      },
    );

    const unlocked = makeUnlocked();
    const accounts = {
      status: vi.fn(async () => ({ session: { sessionId: "sess-1" } })),
      syncRequest: vi.fn(),
    } as unknown as AccountSessionClient;

    const domain = createSyncDomain({
      config: { vaultSync: true } as never,
      accounts,
      getReady: async () => undefined,
      getUnlocked: () => unlocked,
      invalidateDecryptedCache: () => undefined,
      purgeRevokedVault: async () => undefined,
      lock: async () => true,
    });

    await domain.runSync();
    expect(sockets).toHaveLength(1);

    // Socket drops with 1006 while 16s remain (>15s), scheduling a 1500ms reconnect timer.
    sockets[0]!.readyState = FakeWebSocket.CLOSED;
    sockets[0]!.emit("close", Object.assign(new Event("close"), { code: 1006 }));
    // When 1500ms elapses, only 14.5s remain (<=15s): must trigger sync refresh instead of stalling.
    await vi.advanceTimersByTimeAsync(1_600);
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(2);
    expect(sockets).toHaveLength(2);
    expect(sockets[1]!.protocols).toEqual(["passluma-sync-v1", "bearer.tok-fresh"]);

    domain.resetSync();
  });

  it("rotates an open socket once its original token drops below 60s instead of overwriting hubInfo early", async () => {
    const startMs = Date.now();
    const hubs: SyncHubInfo[] = [
      {
        wsUrl: "wss://sync.passluma.com/hub/v_123",
        token: "tok-1",
        expiresAt: Math.floor((startMs + 120_000) / 1000),
      },
      {
        wsUrl: "wss://sync.passluma.com/hub/v_123",
        token: "tok-2",
        expiresAt: Math.floor((startMs + 600_000) / 1000),
      },
      {
        wsUrl: "wss://sync.passluma.com/hub/v_123",
        token: "tok-3",
        expiresAt: Math.floor((startMs + 900_000) / 1000),
      },
    ];
    let call = 0;
    synchronizeVaultMock.mockImplementation(
      async (
        _vault: unknown,
        _req: unknown,
        _isActive: unknown,
        _onItems: unknown,
        _onNotify: unknown,
        onHub?: (hub: SyncHubInfo, head: number) => void,
      ) => {
        onHub?.(hubs[Math.min(call, hubs.length - 1)]!, call + 1);
        call++;
        return false;
      },
    );

    const unlocked = makeUnlocked();
    const accounts = {
      status: vi.fn(async () => ({ session: { sessionId: "sess-1" } })),
      syncRequest: vi.fn(),
    } as unknown as AccountSessionClient;

    const domain = createSyncDomain({
      config: { vaultSync: true } as never,
      accounts,
      getReady: async () => undefined,
      getUnlocked: () => unlocked,
      invalidateDecryptedCache: () => undefined,
      purgeRevokedVault: async () => undefined,
      lock: async () => true,
    });

    await domain.runSync();
    expect(sockets).toHaveLength(1);
    sockets[0]!.readyState = FakeWebSocket.OPEN;
    sockets[0]!.emit("open");

    // Second sync arrives while tok-1 still has >60s left: keep socket on tok-1.
    await domain.runSync();
    expect(sockets).toHaveLength(1);

    // Advance 70s so tok-1 has only 50s remaining (<60s); next sync must rotate to tok-3.
    await vi.advanceTimersByTimeAsync(70_000);
    await domain.runSync();
    expect(sockets).toHaveLength(2);
    expect(sockets[1]!.protocols).toEqual(["passluma-sync-v1", "bearer.tok-3"]);

    domain.resetSync();
  });

  it("closes an OPEN socket on error and reconnects with backoff on transient 1006 drop", async () => {
    const hub: SyncHubInfo = {
      wsUrl: "wss://sync.passluma.com/hub/v_123",
      token: "tok-live",
      expiresAt: Math.floor((Date.now() + 300_000) / 1000),
    };

    synchronizeVaultMock.mockImplementation(
      async (
        _vault: unknown,
        _req: unknown,
        _isActive: unknown,
        _onItems: unknown,
        _onNotify: unknown,
        onHub?: (hub: SyncHubInfo, head: number) => void,
      ) => {
        onHub?.(hub, 1);
        return false;
      },
    );

    const unlocked = makeUnlocked();
    const accounts = {
      status: vi.fn(async () => ({ session: { sessionId: "sess-1" } })),
      syncRequest: vi.fn(),
    } as unknown as AccountSessionClient;

    const domain = createSyncDomain({
      config: { vaultSync: true } as never,
      accounts,
      getReady: async () => undefined,
      getUnlocked: () => unlocked,
      invalidateDecryptedCache: () => undefined,
      purgeRevokedVault: async () => undefined,
      lock: async () => true,
    });

    await domain.runSync();
    expect(sockets).toHaveLength(1);
    const ws1 = sockets[0]!;
    ws1.readyState = FakeWebSocket.OPEN;
    ws1.emit("open");

    // Error while still OPEN should call ws.close() without clearing hubSocket before close fires.
    ws1.emit("error");
    expect(ws1.closeCalls).toHaveLength(1);
    expect(sockets).toHaveLength(1);

    // Subsequent 1006 close should schedule backoff reconnect (1500ms), not immediate sync.
    ws1.emit("close", Object.assign(new Event("close"), { code: 1006 }));
    await vi.advanceTimersByTimeAsync(1_400);
    expect(sockets).toHaveLength(1);
    expect(synchronizeVaultMock).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(200);
    expect(sockets).toHaveLength(2);
    expect(sockets[1]!.protocols).toEqual(["passluma-sync-v1", "bearer.tok-live"]);

    domain.resetSync();
  });
});
