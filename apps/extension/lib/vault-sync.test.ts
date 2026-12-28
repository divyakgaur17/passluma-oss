import { encryptRecord, importAesGcmKey } from "@passluma/crypto";
import { beforeEach, expect, test, vi } from "vitest";
import { synchronizeVault } from "./vault-sync";
import type { SyncMutation } from "./vault-sync-protocol";

const storeMocks = vi.hoisted(() => ({
  queue: [] as Array<{
    itemId: string;
    conflictRevision?: number;
    flight?: SyncMutation;
  }>,
  mutations: new Map<string, SyncMutation>(),
  completed: [] as string[],
  recordsChangedOnComplete: false,
}));

vi.mock("./vault-store", () => ({
  ownerStorageKey: (owner: { issuer: string; subject: string }) =>
    `${owner.issuer}\n${owner.subject}`,
  initializeSync: vi.fn(async () => ({
    blocked: false,
    cursor: "cursor_initial_01.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    appliedSequence: 0,
    knownHead: 0,
  })),
  applySyncChanges: vi.fn(async () => false),
  readSyncQueue: vi.fn(async () => storeMocks.queue),
  freezeSyncMutations: vi.fn(
    async (_vault: unknown, itemIds: readonly string[]) =>
      itemIds
        .map((itemId) => storeMocks.mutations.get(itemId))
        .filter((item): item is SyncMutation => Boolean(item)),
  ),
  completeSyncMutations: vi.fn(
    async (
      _vault: unknown,
      entries: ReadonlyArray<{ flight: SyncMutation }>,
    ) => {
      for (const { flight } of entries) {
        storeMocks.completed.push(flight.itemId);
      }
      return { recordsChanged: storeMocks.recordsChangedOnComplete };
    },
  ),
  pauseSync: vi.fn(async () => {}),
}));

beforeEach(() => {
  storeMocks.queue = [];
  storeMocks.mutations.clear();
  storeMocks.completed = [];
  storeMocks.recordsChangedOnComplete = false;
});

async function makeSyncSetup(count = 2) {
  const owner = { issuer: "https://issuer.example", subject: "sub-1" };
  const vaultId = "vault_sync_test_01";
  const key = await importAesGcmKey(
    crypto.getRandomValues(new Uint8Array(32)),
    false,
  );
  const vault = { owner, vaultId, keyVersion: 1, key };

  for (let index = 0; index < count; index++) {
    const itemId = `item_batch_${String(index + 1).padStart(2, "0")}`;
    const envelope = await encryptRecord({
      vaultKey: key,
      owner,
      vaultId,
      itemId,
      keyVersion: 1,
      clientRevision: 1,
      encryptionCount: index,
      plaintext: {
        schema: 1,
        title: `Site ${index + 1}`,
        url: `https://site${index + 1}.example`,
        username: "alice",
        password: "correct-horse-battery",
        notes: "",
        favorite: false,
        custom: [],
        updatedAt: "2026-11-29T12:00:00.000Z",
      },
    });
    storeMocks.queue.push({ itemId });
    storeMocks.mutations.set(itemId, {
      vaultId,
      keyVersion: 1,
      itemId,
      mutationId: crypto.randomUUID(),
      expectedRevision: 0,
      submittedAt: 1_795_000_000,
      kind: "upsert",
      clientRevision: 1,
      envelope,
    });
  }
  return vault;
}

test("drains multiple batches in one pass without redundant pulls or cache invalidations", async () => {
  const vault = await makeSyncSetup(45);
  const batchSizes: number[] = [];
  let pulls = 0;
  let seq = 0;
  const onApplied = vi.fn();
  const onProgress = vi.fn();

  const more = await synchronizeVault(
    vault,
    async (request) => {
      if ("mutations" in request) {
        batchSizes.push(request.mutations.length);
        return {
          ok: true,
          status: 200,
          result: {
            results: request.mutations.map((mutation) => ({
              status: 200,
              body: {
                itemId: mutation.itemId,
                revision: 1,
                sequence: ++seq,
              },
            })),
          },
        };
      }
      if ("mutation" in request) {
        throw new Error("Unexpected single mutation");
      }
      pulls += 1;
      return {
        ok: true,
        status: 200,
        result: {
          vaultId: vault.vaultId,
          keyVersion: 1,
          mode: "changes",
          head: 0,
          changes: [],
          nextCursor:
            "cursor_next_0001.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          hasMore: false,
        },
      };
    },
    () => true,
    onApplied,
    onProgress,
  );

  expect(more).toBe(false);
  expect(pulls).toBe(1);
  expect(batchSizes).toEqual([20, 20, 5]);
  expect(storeMocks.completed).toHaveLength(45);
  expect(onApplied).not.toHaveBeenCalled();
  expect(onProgress).toHaveBeenCalledTimes(3);
});

test("falls back to single-item push when batch push is rejected with recent_sign_in_required", async () => {
  const vault = await makeSyncSetup(2);
  const requests: unknown[] = [];
  let seq = 0;

  const more = await synchronizeVault(
    vault,
    async (request) => {
      requests.push(request);
      if ("mutations" in request) {
        return {
          ok: false,
          status: 403,
          result: { error: "recent_sign_in_required" },
        };
      }
      if ("mutation" in request) {
        seq += 1;
        return {
          ok: true,
          status: 200,
          result: {
            itemId: request.mutation.itemId,
            revision: 1,
            sequence: seq,
          },
        };
      }
      return {
        ok: true,
        status: 200,
        result: {
          vaultId: vault.vaultId,
          keyVersion: 1,
          mode: "changes",
          head: 0,
          changes: [],
          nextCursor:
            "cursor_next_0001.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          hasMore: false,
        },
      };
    },
    () => true,
    () => {},
  );

  expect(more).toBe(false);
  expect(requests).toHaveLength(4);
  expect("mutations" in (requests[1] as object)).toBe(true);
  expect("mutation" in (requests[2] as object)).toBe(true);
  expect("mutation" in (requests[3] as object)).toBe(true);
  expect(storeMocks.completed).toEqual(["item_batch_01", "item_batch_02"]);
});

test("surfaces account verification guidance when 403 persists without falling through remaining items", async () => {
  const vault = await makeSyncSetup(2);
  let pushCalls = 0;

  await expect(
    synchronizeVault(
      vault,
      async (request) => {
        if ("mutations" in request) {
          pushCalls += 1;
          return {
            ok: false,
            status: 403,
            result: { error: "device_authorization_denied" },
          };
        }
        if ("mutation" in request) {
          pushCalls += 1;
          return { ok: false, status: 403, result: { error: "forbidden" } };
        }
        return {
          ok: true,
          status: 200,
          result: {
            vaultId: vault.vaultId,
            keyVersion: 1,
            mode: "changes",
            head: 0,
            changes: [],
            nextCursor:
              "cursor_next_0001.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            hasMore: false,
          },
        };
      },
      () => true,
      () => {},
    ),
  ).rejects.toThrow("Settings → Account & devices");

  expect(pushCalls).toBe(1);
});

test("surfaces update guidance when server returns 426 client_update_required", async () => {
  const vault = await makeSyncSetup(1);
  await expect(
    synchronizeVault(
      vault,
      async () => ({
        ok: false,
        status: 426,
        result: { error: "client_update_required", minReaderVersion: 3 },
      }),
      () => true,
      () => {},
    ),
  ).rejects.toThrow("Update PassLuma to sync this vault");
});
