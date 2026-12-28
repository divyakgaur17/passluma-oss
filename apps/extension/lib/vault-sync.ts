import {
  decryptRecord,
  MAX_BACKUP_ITEMS,
  recordRequiresReaderVersion,
  UnsupportedVaultRecordError,
} from "@passluma/crypto";
import {
  applySyncChanges,
  completeSyncMutations,
  freezeSyncMutations,
  initializeSync,
  ownerStorageKey,
  pauseSync,
  readSyncQueue,
  type StoredEncryptedRecord,
  type SyncMutationOutcome,
  type ValidatedChange,
} from "./vault-store";
import {
  syncAckSchema,
  syncBatchPushSchema,
  syncPageSchema,
  type SyncHubInfo,
  type SyncMutation,
  type SyncPage,
  type SyncVault,
} from "./vault-sync-protocol";

type Request =
  | { cursor?: string; largePage?: boolean }
  | { mutation: SyncMutation }
  | { mutations: SyncMutation[] };
type Reply = {
  ok: boolean;
  status: number;
  result: Record<string, unknown> | null;
};

async function validateRecord(
  vault: SyncVault & { key: CryptoKey },
  input: {
    itemId: string;
    clientRevision: number;
    keyVersion: number;
    envelope: StoredEncryptedRecord["envelope"];
  },
): Promise<StoredEncryptedRecord> {
  if (input.keyVersion !== vault.keyVersion)
    throw new Error("Vault key changed. Unlock the updated vault to sync.");
  const plaintext = await decryptRecord({
    vaultKey: vault.key,
    owner: vault.owner,
    vaultId: vault.vaultId,
    ...input,
  }).catch((cause: unknown) => {
    if (cause instanceof UnsupportedVaultRecordError) {
      throw new Error(
        "Sync found an unsupported vault item. Update PassLuma and sync again.",
        { cause },
      );
    }
    throw new Error(
      "Sync couldn’t authenticate or read an encrypted vault item. Your local changes are safe.",
      { cause },
    );
  });
  const requiredReaderVersion = recordRequiresReaderVersion(plaintext);
  return {
    ownerKey: ownerStorageKey(vault.owner),
    itemId: input.itemId,
    keyVersion: input.keyVersion,
    revision: input.clientRevision,
    updatedAt: plaintext.updatedAt,
    ciphertextBytes: input.envelope.ciphertext.length,
    envelope: input.envelope,
    ...(requiredReaderVersion === 2 ? { requiredReaderVersion: 2 as const } : {}),
  };
}

function failure(reply: Reply, mutation?: SyncMutation) {
  if (reply.status === 426 || reply.result?.error === "client_update_required")
    return new Error(
      "Update PassLuma to sync this vault. Your local changes are saved.",
    );
  if (
    reply.status === 400 &&
    reply.result?.error === "invalid_request" &&
    mutation?.kind === "upsert" &&
    mutation.requiredReaderVersion === 2
  )
    return new Error(
      "The vault service needs an update to sync new item types. Your pending changes are saved.",
    );
  if (reply.result?.error === "authenticator_required")
    return new Error("Verify your authenticator in Account to resume sync.");
  if (reply.result?.error === "vault_key_changed")
    return new Error("Vault key changed. Unlock the updated vault to sync.");
  if (reply.status === 401 || reply.status === 403)
    return new Error(
      "Sync needs account verification. Sign in again under Settings → Account & devices; your local passwords are saved.",
    );
  if (reply.status === 404)
    return new Error(
      "Sync is unavailable on the vault service. Your local passwords are saved.",
    );
  return new Error(
    "Sync couldn’t reach the vault service. Your pending changes are saved.",
  );
}

export async function synchronizeVault(
  vault: SyncVault & { key: CryptoKey },
  call: (request: Request) => Promise<Reply>,
  isActive: () => boolean,
  onApplied: () => void,
  onProgress?: () => void,
  onSyncHub?: (hub: SyncHubInfo, head: number) => void,
): Promise<boolean> {
  function checkActive() {
    if (!isActive()) throw new Error("Vault sync paused.");
  }
  async function send(request: Request) {
    checkActive();
    const reply = await call(request);
    checkActive();
    return reply;
  }

  try {
    const state = await initializeSync(vault);
    if (state.blocked) return false;
    let cursor = state.cursor;
    let applied = state.appliedSequence;
    let floor = state.knownHead;
    let snapshotHead: number | undefined;
    const snapshot = new Map<string, ValidatedChange>();
    let snapshotItemCount = 0;
    let replacedExpiredCursor = false;
    let largePage = true;
    let throttleRetries = 0;
    for (;;) {
      const response = await send({ ...(cursor ? { cursor } : {}), largePage });
      if (
        largePage &&
        response.status === 400 &&
        response.result?.error === "invalid_request"
      ) {
        largePage = false;
        continue;
      }
      if (response.status === 429 && throttleRetries < 4) {
        await new Promise((resolve) =>
          setTimeout(resolve, 250 * 2 ** throttleRetries++),
        );
        continue;
      }
      throttleRetries = 0;
      if (response.result?.error === "sync_rollback")
        throw new Error("sync_rollback");
      if (response.result?.error === "snapshot_changed")
        throw new Error(
          "The vault changed during the snapshot. Sync will retry.",
        );
      if (
        response.result?.error === "cursor_expired" &&
        cursor &&
        !replacedExpiredCursor
      ) {
        cursor = undefined;
        snapshotHead = undefined;
        snapshot.clear();
        snapshotItemCount = 0;
        replacedExpiredCursor = true;
        continue;
      }
      if (!response.ok) throw failure(response);
      const page: SyncPage = syncPageSchema.parse(response.result);
      if (page.syncHub && onSyncHub) {
        onSyncHub(page.syncHub, page.head);
      }
      if (page.vaultId !== vault.vaultId || page.head < floor)
        throw new Error("sync_rollback");
      if (
        page.keyVersion !== undefined &&
        page.keyVersion !== vault.keyVersion
      ) {
        throw new Error("Vault key changed. Unlock the updated vault to sync.");
      }
      if (page.nextCursor === cursor && page.hasMore)
        throw new Error("Invalid vault sync page.");
      const snapshotMode = !cursor || snapshotHead !== undefined;
      if ((page.mode === "snapshot") !== snapshotMode)
        throw new Error("Invalid vault sync page.");
      for (const change of page.changes) {
        if (change.sequence > page.head)
          throw new Error("Invalid vault sync sequence.");
        if (page.mode === "changes" && change.kind === "fence")
          throw new Error("Invalid vault sync change.");
        if (page.mode === "changes" && change.sequence !== ++applied)
          throw new Error("Invalid vault sync sequence.");
      }
      const incoming: ValidatedChange[] = await Promise.all(
        page.changes.map(async (change) =>
          change.kind === "upsert"
            ? { change, record: await validateRecord(vault, change) }
            : { change },
        ),
      );
      checkActive();

      if (page.mode === "snapshot") {
        snapshotHead ??= page.head;
        if (snapshotHead !== page.head)
          throw new Error("Invalid vault snapshot.");
        for (const entry of incoming) {
          if (snapshot.has(entry.change.itemId))
            throw new Error("Invalid vault snapshot.");
          snapshot.set(entry.change.itemId, entry);
          if (entry.record) snapshotItemCount++;
        }
        if (snapshotItemCount > MAX_BACKUP_ITEMS)
          throw new Error(
            "The vault snapshot exceeds the supported item limit.",
          );
        if (!page.hasMore) {
          await applySyncChanges(vault, [...snapshot.values()], {
            cursor: page.nextCursor,
            knownHead: page.head,
            appliedSequence: page.head,
            snapshot: true,
            complete: true,
          });
          onApplied();
        }
      } else {
        if (
          page.hasMore !== applied < page.head ||
          (page.hasMore && incoming.length === 0)
        )
          throw new Error("Invalid vault sync sequence.");
        const recordsChanged = await applySyncChanges(vault, incoming, {
          cursor: page.nextCursor,
          knownHead: page.head,
          appliedSequence: applied,
          snapshot: false,
          complete: !page.hasMore,
        });
        if (recordsChanged) onApplied();
        floor = page.head;
      }
      cursor = page.nextCursor;
      if (!page.hasMore) break;
    }

    const queue = await readSyncQueue(vault);
    // Reconcile uncertain writes before creating a new flight.
    const ready = queue
      .filter((item) => item.flight || (!item.attachmentExpired && item.conflictRevision === undefined))
      .sort((a, b) => Number(Boolean(b.flight)) - Number(Boolean(a.flight)));
    let needsPull = false;

    async function prepareOutcome(
      mutation: SyncMutation,
      ok: boolean,
      status: number,
      result: Record<string, unknown> | null,
    ): Promise<{ flight: SyncMutation; outcome: SyncMutationOutcome }> {
      if (ok) {
        const ack = syncAckSchema.parse(result);
        if (
          ack.itemId !== mutation.itemId ||
          ack.revision !== mutation.expectedRevision + 1 ||
          ack.sequence < ack.revision
        )
          throw new Error("Invalid vault sync acknowledgement.");
        const record =
          mutation.kind === "upsert"
            ? await validateRecord(vault, mutation)
            : undefined;
        checkActive();
        return {
          flight: mutation,
          outcome: { ack, ...(record ? { record } : {}) },
        };
      }
      if (result?.error === "attachment_upload_expired") {
        return { flight: mutation, outcome: { attachmentExpired: true } };
      }
      if (
        result?.error === "item_revision_conflict" ||
        result?.error === "mutation_expired"
      ) {
        const revision = result.currentRevision;
        needsPull = true;
        return {
          flight: mutation,
          outcome: {
            conflictRevision:
              typeof revision === "number" &&
              Number.isSafeInteger(revision) &&
              revision >= 0
                ? revision
                : mutation.expectedRevision,
          },
        };
      }
      throw failure({ ok, status, result }, mutation);
    }

    async function commitBatchOutcomes(
      outcomes: ReadonlyArray<{
        flight: SyncMutation;
        outcome: SyncMutationOutcome;
      }>,
    ) {
      if (outcomes.length === 0) return;
      checkActive();
      const { recordsChanged } = await completeSyncMutations(vault, outcomes);
      if (recordsChanged) onApplied();
      else onProgress?.();
    }

    // Drain up to one pull-page (100 items) per pass so acknowledged witnesses
    // stay bounded and the UI updates without invalidating the decrypted cache.
    const maxItemsPerPass = 100;
    let offset = 0;
    let singleOnly = false;
    while (offset < ready.length && offset < maxItemsPerPass && !needsPull) {
      checkActive();
      const slice = ready.slice(offset, offset + 20);
      offset += slice.length;
      const batch = await freezeSyncMutations(
        vault,
        slice.map((item) => item.itemId),
      );
      if (batch.length === 0) continue;

      let fallbackToSingle = singleOnly || batch.length <= 1;
      if (!fallbackToSingle) {
        let batchResponse: Reply | undefined;
        for (let retries = 0; retries < 4; retries++) {
          batchResponse = await send({ mutations: batch });
          if (batchResponse.status !== 429) break;
          await new Promise((resolve) =>
            setTimeout(resolve, 250 * 2 ** retries),
          );
        }
        if (
          batchResponse &&
          ((batchResponse.status === 400 &&
            batchResponse.result?.error === "invalid_request") ||
            (batchResponse.status === 403 &&
              batchResponse.result?.error === "recent_sign_in_required"))
        ) {
          fallbackToSingle = true;
          singleOnly = true;
        } else if (!batchResponse?.ok) {
          throw failure(
            batchResponse ?? { ok: false, status: 503, result: null },
          );
        } else {
          const parsed = syncBatchPushSchema.parse(batchResponse.result);
          if (parsed.results.length !== batch.length) {
            throw new Error("Invalid batch vault sync response.");
          }
          const outcomes = await Promise.all(
            batch.map((mutation, index) => {
              const entry = parsed.results[index]!;
              return prepareOutcome(
                mutation,
                entry.status >= 200 && entry.status < 300,
                entry.status,
                entry.body,
              );
            }),
          );
          await commitBatchOutcomes(outcomes);
        }
      }

      if (fallbackToSingle) {
        const outcomes: Array<{
          flight: SyncMutation;
          outcome: SyncMutationOutcome;
        }> = [];
        try {
          for (const mutation of batch) {
            const response = await send({ mutation });
            outcomes.push(
              await prepareOutcome(
                mutation,
                response.ok,
                response.status,
                response.result,
              ),
            );
          }
        } finally {
          if (outcomes.length > 0 && isActive()) {
            await commitBatchOutcomes(outcomes).catch(() => {});
          }
        }
      }
    }
    if ((await readSyncQueue(vault)).some((item) => item.attachmentExpired)) {
      throw new Error("Sync is waiting for you to remove or replace an expired attachment.");
    }
    return needsPull || offset < ready.length;
  } catch (error) {
    if (
      error instanceof Error &&
      error.message === "sync_rollback" &&
      isActive()
    ) {
      await pauseSync(vault);
      throw new Error(
        "Sync paused because the cloud vault history changed. Your local data was kept.",
        { cause: error },
      );
    }
    throw error;
  }
}
