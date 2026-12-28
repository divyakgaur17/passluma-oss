import { browser } from "wxt/browser";
import type { AuthConfig } from "../config";
import {
  assertNonceBudget,
  encryptRecord,
  getVaultRecordType,
  isVaultItemRecord,
  isVaultSettingsRecord,
  recordRequiresReaderVersion,
  type VaultOwner,
  type VaultRecordPlaintext,
} from "../vault-crypto";
import type { VaultRequest, VaultResult } from "../vault-messages";
import {
  ownerStorageKey,
  readVault,
  recordSyncOutcome,
  resolveSyncConflict,
  syncConflicts,
  type StoredEncryptedRecord,
} from "../vault-store";
import { synchronizeVault } from "../vault-sync";
import type { SyncHubInfo } from "../vault-sync-protocol";
import {
  SYNC_ALARM,
  type AccountSessionClient,
  type DomainMessageHandler,
  type UnlockedSession,
  type UnlockedVaultActionContext,
} from "./types";

export type SyncDomainDeps = {
  config: AuthConfig | null | undefined;
  accounts: AccountSessionClient;
  extensionOrigin?: string;
  getReady: () => Promise<void>;
  getUnlocked: () => UnlockedSession | undefined;
  invalidateDecryptedCache: () => void;
  onSyncApplied?: (vault: UnlockedSession) => void;
  purgeRevokedVault: (owner: VaultOwner) => Promise<void>;
  lock: () => Promise<boolean>;
};

export function createSyncDomain(deps: SyncDomainDeps) {
  let syncTimer: ReturnType<typeof setTimeout> | undefined;
  let syncAbort: AbortController | undefined;
  let syncing = false;
  let syncRequested = false;
  let retryDelay = 1_000;
  let syncMessage = "";

  // Real-time zero-knowledge sync-nudge WebSocket (Cloudflare Durable Object).
  let hubSocket: WebSocket | undefined;
  let hubPingTimer: ReturnType<typeof setInterval> | undefined;
  let hubStableTimer: ReturnType<typeof setTimeout> | undefined;
  let hubReconnectTimer: ReturnType<typeof setTimeout> | undefined;
  let hubInfo: SyncHubInfo | undefined;
  let hubVaultId = "";
  let hubKnownHead = 0;
  let hubBackoffMs = 1_500;
  let hubAuthRefreshBackoffMs = 0;

  function closeSyncHub() {
    if (hubPingTimer !== undefined) clearInterval(hubPingTimer);
    hubPingTimer = undefined;
    if (hubStableTimer !== undefined) clearTimeout(hubStableTimer);
    hubStableTimer = undefined;
    if (hubReconnectTimer !== undefined) clearTimeout(hubReconnectTimer);
    hubReconnectTimer = undefined;
    if (hubSocket) {
      const ws = hubSocket;
      hubSocket = undefined;
      try {
        ws.close(1000, "reset");
      } catch {
        // Ignore already-closed sockets.
      }
    }
  }

  function connectSyncHub(info: SyncHubInfo, vaultId: string, head: number) {
    hubKnownHead = Math.max(hubKnownHead, head);
    // Ignore already-expiring payloads before mutating active hub credentials.
    if (info.expiresAt * 1000 <= Date.now() + 15_000) return;
    // PERF-1: Keep an already-open WebSocket on the same vault/URL instead of
    // tearing it down whenever a freshly minted token string arrives, unless the
    // existing token is within 60s of expiry. Keep `hubInfo` aligned with the
    // active socket's token so expiry rotation checks reflect the real socket TTL.
    const existingTokenFresh =
      hubInfo !== undefined && hubInfo.expiresAt * 1000 > Date.now() + 60_000;
    const sameTarget =
      hubVaultId === vaultId &&
      hubInfo?.wsUrl === info.wsUrl &&
      (hubInfo?.token === info.token || existingTokenFresh);
    if (
      sameTarget &&
      hubSocket &&
      (hubSocket.readyState === WebSocket.OPEN ||
        hubSocket.readyState === WebSocket.CONNECTING)
    ) {
      return;
    }
    hubInfo = info;
    hubVaultId = vaultId;
    if (typeof WebSocket === "undefined") return;

    closeSyncHub();
    try {
      const ws = new WebSocket(info.wsUrl, [
        "passluma-sync-v1",
        `bearer.${info.token}`,
      ]);
      hubSocket = ws;
      ws.addEventListener("open", () => {
        if (hubSocket !== ws) return;
        hubBackoffMs = 1_500;
        if (hubStableTimer !== undefined) clearTimeout(hubStableTimer);
        hubStableTimer = setTimeout(() => {
          hubStableTimer = undefined;
          if (hubSocket === ws) hubAuthRefreshBackoffMs = 0;
        }, 5_000);
        if (hubPingTimer !== undefined) clearInterval(hubPingTimer);
        // Edge-level ping/pong keeps MV3 WebSocket alive with zero DO wakeups.
        hubPingTimer = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            try {
              ws.send("ping");
            } catch {
              // Ignore closed socket.
            }
          }
        }, 25_000);
      });
      ws.addEventListener("message", (event) => {
        if (hubSocket !== ws || typeof event.data !== "string") return;
        if (event.data === "pong") return;
        try {
          const msg = JSON.parse(event.data) as {
            type?: unknown;
            head?: unknown;
          };
          if (
            msg.type === "head" &&
            typeof msg.head === "number" &&
            msg.head > hubKnownHead
          ) {
            hubKnownHead = msg.head;
            scheduleSync(0);
          } else if (msg.type === "shares") {
            void browser.runtime
              .sendMessage({ type: "passluma_shares_updated" })
              .catch(() => {});
          }
        } catch {
          // Ignore malformed non-JSON frames.
        }
      });
      const handleClose = (event?: Event) => {
        if (hubSocket !== ws) return;
        const closeCode =
          event && "code" in event && typeof event.code === "number"
            ? event.code
            : undefined;
        closeSyncHub();
        if (closeCode === 4001 || closeCode === 4003) {
          // Server closed room on token expiry (4001) or revocation (4003);
          // clear stale credentials and refresh immediately on first drop, with
          // exponential backoff if consecutive drops occur before a stable open.
          hubInfo = undefined;
          const refreshDelay = hubAuthRefreshBackoffMs;
          hubAuthRefreshBackoffMs =
            refreshDelay === 0 ? 1_500 : Math.min(refreshDelay * 2, 30_000);
          scheduleSync(refreshDelay);
          return;
        }
        const unlocked = deps.getUnlocked();
        if (
          !unlocked ||
          unlocked.vaultMode !== "cloud" ||
          unlocked.vaultId !== hubVaultId ||
          unlocked.expiresAt <= Date.now()
        ) {
          return;
        }
        if (!hubInfo || hubInfo.expiresAt * 1000 <= Date.now() + 15_000) {
          hubInfo = undefined;
          scheduleSync(0);
          return;
        }
        const wait = hubBackoffMs;
        hubBackoffMs = Math.min(hubBackoffMs * 2, 30_000);
        hubReconnectTimer = setTimeout(() => {
          hubReconnectTimer = undefined;
          if (!hubInfo || hubInfo.expiresAt * 1000 <= Date.now() + 15_000) {
            hubInfo = undefined;
            scheduleSync(0);
            return;
          }
          connectSyncHub(hubInfo, hubVaultId, hubKnownHead);
        }, wait);
      };
      ws.addEventListener("close", handleClose);
      ws.addEventListener("error", () => {
        // Wait for the subsequent `close` event so `CloseEvent.code` (e.g. 4001/4003)
        // is preserved; if the socket is still OPEN after an error, initiate close.
        if (hubSocket === ws && ws.readyState === WebSocket.OPEN) {
          try {
            ws.close();
          } catch {
            // Ignore already-closing socket.
          }
        }
      });
    } catch {
      // Fall back silently to periodic/focus sync if WebSocket construction fails.
    }
  }

  function notifySync(itemsChanged = false, inboxChanged = false) {
    void browser.runtime
      .sendMessage({ vaultSyncChanged: true, itemsChanged, inboxChanged })
      .catch(() => {});
  }

  function resetSync() {
    closeSyncHub();
    hubInfo = undefined;
    hubVaultId = "";
    hubKnownHead = 0;
    hubBackoffMs = 1_500;
    hubAuthRefreshBackoffMs = 0;
    syncAbort?.abort();
    if (syncTimer !== undefined) clearTimeout(syncTimer);
    syncTimer = undefined;
    syncRequested = false;
    retryDelay = 1_000;
    syncMessage = "";
  }

  function scheduleSync(delay = 0) {
    const unlocked = deps.getUnlocked();
    if (
      !deps.config?.vaultSync ||
      !deps.accounts ||
      unlocked?.vaultMode !== "cloud"
    ) {
      return;
    }
    if (syncing) {
      syncRequested = true;
      return;
    }
    if (syncTimer !== undefined) clearTimeout(syncTimer);
    syncTimer = undefined;
    const wsOpen = hubSocket?.readyState === WebSocket.OPEN;
    // PERF-1: When the real-time Sync Hub WebSocket is open and this is only a
    // long-interval heartbeat, rely on MV3 browser.alarms instead of holding a
    // setTimeout so the service worker can suspend cleanly between nudges.
    if (delay < 60_000 || !wsOpen) {
      syncTimer = setTimeout(() => {
        syncTimer = undefined;
        void runSync();
      }, delay);
    }
    // Backup MV3 alarm ensures periodic sync resumes after service worker suspension.
    void Promise.resolve(
      browser.alarms?.create?.(SYNC_ALARM, {
        when: Date.now() + Math.max(delay, 30_000),
      }),
    ).catch(() => {});
  }

  async function runSync() {
    const vault = deps.getUnlocked();
    if (!deps.accounts || !vault || vault.vaultMode !== "cloud" || syncing) {
      return;
    }
    const isActive = () =>
      deps.getUnlocked() === vault && vault.expiresAt > Date.now();
    if (!isActive()) return;
    syncing = true;
    const controller = new AbortController();
    syncAbort = controller;
    let delay = 30_000;
    let inboxChanged = false;
    let itemsChanged = false;
    try {
      const accountStatus = await deps.accounts.status();
      if (!isActive()) return;
      if (!accountStatus.session) {
        syncMessage =
          accountStatus.offlineSession && accountStatus.canRetryConnection
            ? "Offline. Pending changes are saved locally and will sync automatically when you reconnect."
            : "Sign in again under Settings → Account & devices to resume cloud sync. Your local vault is available.";
        return;
      }
      notifySync();
      const more = await synchronizeVault(
        vault,
        async (input) =>
          await deps.accounts!.syncRequest(
            accountStatus.session!.sessionId,
            vault.owner,
            input,
            () => deps.purgeRevokedVault(vault.owner),
            controller.signal,
          ),
        isActive,
        () => {
          itemsChanged = true;
        },
        () => {
          notifySync();
        },
        (hub, head) => {
          if (isActive()) {
            connectSyncHub(hub, vault.vaultId, head);
          }
        },
      );
      if (!isActive()) return;
      inboxChanged = await recordSyncOutcome(vault, false).catch(() => false);
      if (!isActive()) return;
      syncMessage = "";
      retryDelay = 1_000;
      // PERF-1: When real-time Sync Hub WebSocket is connected, drop HTTP fallback
      // heartbeat to 5 minutes (instead of 10s polling).
      if (more) {
        delay = 0;
      } else if (hubSocket?.readyState === WebSocket.OPEN) {
        delay = 300_000;
      } else {
        delay = 30_000;
      }
    } catch (error) {
      if (!isActive()) return;
      inboxChanged = await recordSyncOutcome(vault, true).catch(() => false);
      if (!isActive()) return;
      syncMessage =
        error instanceof Error &&
        (error.message.startsWith("Sync paused because") ||
          error.message.startsWith("Verify your authenticator") ||
          error.message.startsWith("Vault key changed") ||
          error.message.startsWith("Update PassLuma") ||
          error.message.startsWith("Sync "))
          ? error.message
          : "Sync will retry. Your pending changes are saved.";
      delay = retryDelay;
      retryDelay = Math.min(retryDelay * 2, 60_000);
    } finally {
      syncing = false;
      syncAbort = undefined;
      const requested = syncRequested;
      syncRequested = false;
      if (itemsChanged) {
        deps.invalidateDecryptedCache();
        if (isActive()) deps.onSyncApplied?.(vault);
      }
      if (isActive()) {
        notifySync(itemsChanged, inboxChanged);
        scheduleSync(requested ? 0 : delay);
      } else if (requested) scheduleSync();
    }
  }

  async function flushSyncNow(): Promise<void> {
    const unlocked = deps.getUnlocked();
    if (
      !deps.config?.vaultSync ||
      !deps.accounts ||
      unlocked?.vaultMode !== "cloud"
    ) {
      return;
    }
    if (syncTimer !== undefined) {
      clearTimeout(syncTimer);
      syncTimer = undefined;
    }
    if (syncing) {
      syncRequested = true;
      while (syncing) {
        await new Promise((resolve) => setTimeout(resolve, 40));
      }
    }
    await runSync();
  }

  async function abortAndWaitForIdle(): Promise<boolean> {
    if (syncing) {
      syncAbort?.abort();
      for (let i = 0; i < 40 && syncing; i++) {
        await new Promise((resolve) => setTimeout(resolve, 50));
      }
    }
    return !syncing;
  }

  async function runExclusiveSync<T>(
    fn: (signal: AbortSignal) => Promise<T>,
  ): Promise<T> {
    syncing = true;
    const controller = new AbortController();
    syncAbort = controller;
    try {
      return await fn(controller.signal);
    } finally {
      syncing = false;
      syncAbort = undefined;
    }
  }

  async function handleVaultAction(
    request: VaultRequest,
    ctx: UnlockedVaultActionContext,
  ): Promise<VaultResult | null> {
    if (
      request.action !== "sync-now" &&
      request.action !== "sync-status" &&
      request.action !== "resolve-sync"
    ) {
      return null;
    }
    const {
      activeVault,
      version,
      vaultActive,
      config,
      runExclusive,
      decryptStoredItem,
      invalidateDecryptedCache,
      syncSessionUnlockState,
      secureNotesEnabled,
    } = ctx;

    if (!config?.vaultSync || activeVault.vaultMode !== "cloud") {
      return { error: "Sync is unavailable for this vault." };
    }
    if (request.action === "sync-now") {
      scheduleSync();
      return { syncScheduled: true };
    }

    async function decryptConflict(
      record: StoredEncryptedRecord | undefined,
    ) {
      return record ? decryptStoredItem(activeVault, record) : null;
    }

    function noteConflictOptions(
      local: VaultRecordPlaintext | null,
      cloud: VaultRecordPlaintext | null,
    ) {
      const localV2 = local?.schema === 2 ? local : undefined;
      const cloudV2 = cloud?.schema === 2 ? cloud : undefined;
      const localTrashed =
        local && isVaultItemRecord(local) ? Boolean(local.trashedAt) : false;
      const cloudTrashed =
        cloud && isVaultItemRecord(cloud) ? Boolean(cloud.trashedAt) : false;
      const sameType =
        local !== null &&
        cloud !== null &&
        getVaultRecordType(local) === getVaultRecordType(cloud);
      const blockKeepLocal = Boolean(
        (localV2 || cloudV2) &&
          (!secureNotesEnabled(activeVault) ||
            !sameType ||
            (cloudTrashed && !localTrashed)),
      );
      return {
        ...(localV2 || cloudV2 ? { secureNote: true as const } : {}),
        ...(blockKeepLocal ? { blockKeepLocal: true as const } : {}),
        ...(localV2 && !cloud && secureNotesEnabled(activeVault)
          ? { copyAfterDeletion: true as const }
          : {}),
      };
    }

    if (request.action === "resolve-sync") {
      return runExclusive(version, async () => {
        const { conflicts } = await syncConflicts(activeVault);
        const conflict = conflicts.find(
          (entry) =>
            entry.itemId === request.itemId &&
            entry.mutationId === request.mutationId &&
            entry.cloudRevision === request.cloudRevision,
        );
        if (!conflict) {
          return {
            error: "This conflict changed. Refresh the vault and try again.",
          };
        }
        const [localItem, cloud] = await Promise.all([
          decryptConflict(conflict.local),
          decryptConflict(conflict.remote),
        ]);
        const options = noteConflictOptions(localItem, cloud);
        let choice:
          | "local"
          | "cloud"
          | {
              copy: StoredEncryptedRecord;
              sourceNonce: string;
              afterDeletion?: true;
            };
        if (request.choice === "local" && options.blockKeepLocal) {
          return {
            error:
              "Use the cloud version or save your changes as a new note.",
          };
        }
        if (request.choice === "both") {
          const local = conflict.local;
          if (!local || !localItem || (!cloud && !options.copyAfterDeletion)) {
            return { error: "There is no local item to copy." };
          }
          if (localItem.schema === 2 && !secureNotesEnabled(activeVault)) {
            return { error: "Secure Notes is disabled for this vault." };
          }
          const persisted = await readVault(activeVault.owner);
          const encryptionCount =
            persisted?.version === 2
              ? (persisted.recordEncryptionCount ?? 0)
              : 0;
          assertNonceBudget(encryptionCount);
          const now = new Date().toISOString();
          const plaintext =
            localItem.schema === 2
              ? { ...localItem, createdAt: now, updatedAt: now }
              : localItem;
          const itemId = "item_" + crypto.randomUUID().replaceAll("-", "");
          const envelope = await encryptRecord({
            vaultKey: activeVault.key,
            owner: activeVault.owner,
            vaultId: activeVault.vaultId,
            itemId,
            keyVersion: activeVault.keyVersion,
            clientRevision: 1,
            plaintext,
            encryptionCount,
          });
          const reqVer = recordRequiresReaderVersion(plaintext);
          choice = {
            sourceNonce: local.envelope.nonce,
            ...(options.copyAfterDeletion
              ? { afterDeletion: true as const }
              : {}),
            copy: {
              ...local,
              itemId,
              revision: 1,
              updatedAt: plaintext.updatedAt,
              envelope,
              ciphertextBytes: envelope.ciphertext.length,
              ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
            },
          };
        } else {
          choice = request.choice;
        }
        if (!vaultActive()) return { state: "locked" };
        await resolveSyncConflict(
          activeVault,
          request.itemId,
          request.mutationId,
          request.cloudRevision,
          choice,
        );
        if (typeof choice !== "string") {
          activeVault.recordEncryptionCount++;
          void syncSessionUnlockState(activeVault, true);
        }
        invalidateDecryptedCache();
        notifySync(true);
        scheduleSync();
        return { syncScheduled: true };
      });
    }

    const info = await syncConflicts(activeVault);
    const conflicts = await Promise.all(
      info.conflicts.map(async ({ local, remote, ...entry }) => {
        const [localItem, cloud] = await Promise.all([
          decryptConflict(local),
          decryptConflict(remote),
        ]);
        const differences: string[] = [];
        if (localItem && cloud) {
          if (getVaultRecordType(localItem) !== getVaultRecordType(cloud)) {
            differences.push("item type");
          }
          if (
            !isVaultSettingsRecord(localItem) &&
            !isVaultSettingsRecord(cloud) &&
            localItem.title !== cloud.title
          ) {
            differences.push("title");
          }
          if (isVaultItemRecord(localItem) && isVaultItemRecord(cloud)) {
            if (localItem.notes !== cloud.notes) differences.push("notes");
            if (localItem.favorite !== cloud.favorite) {
              differences.push("favorite");
            }
            if (
              JSON.stringify(localItem.custom) !== JSON.stringify(cloud.custom)
            ) {
              differences.push("custom fields");
            }
            if (Boolean(localItem.trashedAt) !== Boolean(cloud.trashedAt)) {
              differences.push("Trash status");
            }
            if (
              JSON.stringify(localItem.collectionIds ?? []) !==
              JSON.stringify(cloud.collectionIds ?? [])
            ) {
              differences.push("collections");
            }
          }
        }
        if (localItem?.schema === 1 && cloud?.schema === 1) {
          if (localItem.username !== cloud.username) {
            differences.push("username");
          }
          if (
            localItem.url !== cloud.url ||
            JSON.stringify(localItem.additionalUrls ?? []) !==
              JSON.stringify(cloud.additionalUrls ?? []) ||
            Boolean(localItem.onlyAutofillAddedWebsites) !==
              Boolean(cloud.onlyAutofillAddedWebsites)
          ) {
            differences.push("websites");
          }
          if ((localItem.email ?? "") !== (cloud.email ?? "")) {
            differences.push("email");
          }
          if (
            (localItem.alternateUsername ?? "") !==
            (cloud.alternateUsername ?? "")
          ) {
            differences.push("alternate username");
          }
          if (
            JSON.stringify(localItem.collections ?? []) !==
            JSON.stringify(cloud.collections ?? [])
          ) {
            differences.push("collections");
          }
          if ((localItem.totp ?? "") !== (cloud.totp ?? "")) {
            differences.push("verification code setup");
          }
          if (localItem.password !== cloud.password) {
            differences.push("password");
          }
        } else if (
          localItem &&
          cloud &&
          localItem.schema === 2 &&
          cloud.schema === 2 &&
          localItem.type === cloud.type &&
          differences.length === 0 &&
          JSON.stringify({ ...localItem, updatedAt: "" }) !==
            JSON.stringify({ ...cloud, updatedAt: "" })
        ) {
          differences.push("item details");
        }
        return {
          ...entry,
          differences,
          ...noteConflictOptions(localItem, cloud),
          local: localItem
            ? {
                title: isVaultSettingsRecord(localItem)
                  ? "Vault settings"
                  : localItem.title,
                username: localItem.schema === 1 ? localItem.username : "",
              }
            : null,
          cloud: cloud
            ? {
                title: isVaultSettingsRecord(cloud)
                  ? "Vault settings"
                  : cloud.title,
                username: cloud.schema === 1 ? cloud.username : "",
              }
            : null,
        };
      }),
    );
    if (!vaultActive()) return { state: "locked" };
    return {
      sync: {
        ready: info.ready,
        needsAttention: Boolean(syncMessage) || info.blocked,
        pending: info.pending,
        blocked: info.blocked,
        message: info.blocked
          ? "Sync paused because the cloud vault history changed. Your local data was kept."
          : syncMessage ||
            (syncing
              ? "Synchronizing encrypted passwords…"
              : info.pending
                ? "Changes are waiting to sync."
                : info.ready
                  ? "The local queue is up to date."
                  : "Waiting for the first sync."),
        conflicts,
      },
    };
  }

  const handleMessage: DomainMessageHandler = (message, sender) => {
    if (message?.vaultAccountChanged === true && deps.accounts) {
      // SEC-40: Only accept account-change signals from privileged extension
      // pages (never from untrusted web content scripts).
      const senderUrl = sender?.url ?? "";
      const isPrivilegedExtensionPage =
        sender?.id === browser.runtime.id &&
        (!deps.extensionOrigin ||
          senderUrl.startsWith(`${deps.extensionOrigin}/`));
      if (!isPrivilegedExtensionPage) return "handled";
      void deps.getReady()
        .then(() => deps.accounts!.activeAccount())
        .then((active) => {
          const unlocked = deps.getUnlocked();
          if (!unlocked) return;
          if (
            !active ||
            ownerStorageKey(unlocked.owner) !== ownerStorageKey(active.owner)
          ) {
            return deps.lock();
          }
        })
        .catch(() => {});
      return "handled";
    }
    return false;
  };

  return {
    notifySync,
    scheduleSync,
    runSync,
    flushSyncNow,
    resetSync,
    abortAndWaitForIdle,
    runExclusiveSync,
    getSyncMessage: () => syncMessage,
    setSyncMessage: (msg: string) => {
      syncMessage = msg;
    },
    handleVaultAction,
    handleMessage,
  };
}
