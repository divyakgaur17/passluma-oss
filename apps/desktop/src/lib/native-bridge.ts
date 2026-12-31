import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export type BiometricsStatus = {
  available: boolean;
  biometryType: "touch_id" | "face_id" | "optic_id" | "watch" | "none" | string;
  watchAvailable: boolean;
  secureEnclaveAvailable: boolean;
};

export type HardwarePublicJwk = {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
};

export type StoredVaultItemRow = {
  itemId: string;
  vaultId: string;
  keyVersion: number;
  revision: number;
  sequence: number;
  clientRevision: number;
  envelopeJson: string;
  deletedAt: number | null;
  isFence: number;
};

export type StoredPendingMutation = {
  mutationId: string;
  itemId: string;
  vaultId: string;
  keyVersion: number;
  kind: "upsert" | "delete" | string;
  expectedRevision: number;
  payloadJson: string;
  submittedAt: number;
  createdAt: number;
};

export type SyncChangeInput = {
  kind: "upsert" | "delete" | "fence";
  itemId: string;
  keyVersion?: number;
  revision: number;
  sequence: number;
  clientRevision?: number;
  envelopeJson?: string;
  deletedAt?: number;
};

export type SyncPageInput = {
  vaultId: string;
  keyVersion?: number;
  mode: "snapshot" | "changes";
  changes: SyncChangeInput[];
};

export type DesktopNativeAdapter = {
  isTauriRuntime: () => boolean;
  dbSaveVaultMeta: (params: {
    ownerKey: string;
    vaultId: string;
    keyVersion: number;
    revision: number;
    envelopeJson: string;
  }) => Promise<void>;
  dbLoadVaultMeta: (ownerKey: string) => Promise<string | null>;
  dbListVaultItems: (vaultId: string) => Promise<StoredVaultItemRow[]>;
  dbUpsertVaultItem: (params: {
    itemId: string;
    vaultId: string;
    keyVersion: number;
    revision: number;
    clientRevision: number;
    envelopeJson: string;
  }) => Promise<void>;
  dbMarkItemDeleted: (itemId: string, deletedAt: number) => Promise<void>;
  dbEnqueueMutation: (mutation: StoredPendingMutation) => Promise<void>;
  dbListPendingMutations: (vaultId: string) => Promise<StoredPendingMutation[]>;
  dbAckMutation: (params: {
    mutationId: string;
    itemId: string;
    revision: number;
    sequence: number;
  }) => Promise<void>;
  dbRemoveMutation: (mutationId: string) => Promise<void>;
  dbGetSyncCursor: (vaultId: string) => Promise<string | null>;
  dbClearSyncCursor: (vaultId: string) => Promise<void>;
  dbApplySyncPages: (params: {
    pages: SyncPageInput[];
    finalCursor: string;
    head: number;
  }) => Promise<void>;
  dbWipeAll: () => Promise<void>;

  biometricsStatus: () => Promise<BiometricsStatus>;
  biometricsAuthenticate: (reason: string) => Promise<boolean>;
  biometricsStoreVaultKey: (
    account: string,
    secret: string,
  ) => Promise<boolean>;
  biometricsHasVaultKey: (account: string) => Promise<boolean>;
  biometricsLoadVaultKey: (
    account: string,
    reason: string,
  ) => Promise<string | null>;
  biometricsClearVaultKey: (account?: string) => Promise<boolean>;

  seDpopHasKey: () => Promise<boolean>;
  seDpopGetOrCreatePublicJwk: () => Promise<HardwarePublicJwk | null>;
  seDpopSign: (payloadB64Url: string) => Promise<string>;
  seDpopDeleteKey: () => Promise<boolean>;

  clipboardCopyConcealed: (
    text: string,
    clearAfterSeconds: number,
    localOnly?: boolean,
  ) => Promise<boolean>;
  clipboardClear: (onlyIfUnchanged: boolean) => Promise<boolean>;

  sessionStoreSave: (key: string, value: string) => Promise<boolean>;
  sessionStoreLoad: (key: string) => Promise<string | null>;
  sessionStoreDelete: (key: string) => Promise<boolean>;
  sessionStoreWipe: () => Promise<boolean>;

  onSystemLock: (callback: (reason: string) => void) => Promise<() => void>;
  onQuickAccess: (callback: () => void) => Promise<() => void>;
  onDeepLink: (callback: (url: string) => void) => Promise<() => void>;
  writeSafariSyncState: (
    signedIn: boolean,
    email?: string | null,
  ) => Promise<boolean>;
  syncAutofillCatalog: (catalogJson: string) => Promise<boolean>;
  clearAutofillCatalog: () => Promise<boolean>;
  runTurnstileSecurityCheck: (verifyUrl: string) => Promise<string>;
  closeTurnstileSecurityCheck: () => Promise<void>;
};

export function isTauriEnvironment(): boolean {
  return (
    typeof window !== "undefined" &&
    "__TAURI_INTERNALS__" in (window as unknown as Record<string, unknown>)
  );
}

/**
 * Creates a pure in-memory fallback adapter for unit tests and browser previews
 * outside the Tauri shell (zero plaintext persisted to localStorage).
 */
export function createInMemoryNativeAdapter(): DesktopNativeAdapter {
  const vaultMeta = new Map<string, string>();
  const vaultItems = new Map<string, StoredVaultItemRow>();
  const pendingMutations = new Map<string, StoredPendingMutation>();
  const syncCursors = new Map<string, string>();
  const sessionStore = new Map<string, string>();
  const biometricKeys = new Map<string, string>();
  const lockListeners = new Set<(reason: string) => void>();
  let clipboardTimer: ReturnType<typeof setTimeout> | undefined;

  return {
    isTauriRuntime: () => false,
    async dbSaveVaultMeta(params) {
      vaultMeta.set(params.ownerKey, params.envelopeJson);
    },
    async dbLoadVaultMeta(ownerKey) {
      return vaultMeta.get(ownerKey) ?? null;
    },
    async dbListVaultItems(vaultId) {
      return [...vaultItems.values()].filter(
        (row) =>
          row.vaultId === vaultId &&
          row.isFence === 0 &&
          row.deletedAt === null,
      );
    },
    async dbUpsertVaultItem(params) {
      const existing = vaultItems.get(params.itemId);
      vaultItems.set(params.itemId, {
        itemId: params.itemId,
        vaultId: params.vaultId,
        keyVersion: params.keyVersion,
        revision: params.revision,
        sequence: existing?.sequence ?? 0,
        clientRevision: params.clientRevision,
        envelopeJson: params.envelopeJson,
        deletedAt: null,
        isFence: 0,
      });
    },
    async dbMarkItemDeleted(itemId, deletedAt) {
      const existing = vaultItems.get(itemId);
      if (existing) {
        vaultItems.set(itemId, {
          ...existing,
          deletedAt,
          envelopeJson: "{}",
          isFence: 0,
        });
      }
    },
    async dbEnqueueMutation(mutation) {
      pendingMutations.set(mutation.mutationId, mutation);
    },
    async dbListPendingMutations(vaultId) {
      return [...pendingMutations.values()]
        .filter((m) => m.vaultId === vaultId)
        .sort((a, b) => a.createdAt - b.createdAt);
    },
    async dbAckMutation(params) {
      pendingMutations.delete(params.mutationId);
      const existing = vaultItems.get(params.itemId);
      if (existing) {
        vaultItems.set(params.itemId, {
          ...existing,
          revision: params.revision,
          sequence: Math.max(existing.sequence, params.sequence),
        });
      }
    },
    async dbRemoveMutation(mutationId) {
      pendingMutations.delete(mutationId);
    },
    async dbGetSyncCursor(vaultId) {
      return syncCursors.get(vaultId) ?? null;
    },
    async dbClearSyncCursor(vaultId) {
      syncCursors.delete(vaultId);
    },
    async dbApplySyncPages(params) {
      if (params.pages.length === 0) return;
      const first = params.pages[0]!;
      const isSnapshot = first.mode === "snapshot";
      const pendingItemIds = new Set(
        [...pendingMutations.values()].map((m) => m.itemId),
      );
      const snapshotIds = new Set<string>();
      for (const page of params.pages) {
        for (const change of page.changes) {
          if (isSnapshot) snapshotIds.add(change.itemId);
          if (pendingItemIds.has(change.itemId)) continue;
          const prev = vaultItems.get(change.itemId);
          if (prev && prev.sequence > 0 && change.sequence < prev.sequence) {
            continue;
          }
          if (change.kind === "upsert") {
            vaultItems.set(change.itemId, {
              itemId: change.itemId,
              vaultId: page.vaultId,
              keyVersion: change.keyVersion ?? page.keyVersion ?? 1,
              revision: change.revision,
              sequence: change.sequence,
              clientRevision: change.clientRevision ?? change.revision,
              envelopeJson: change.envelopeJson ?? "{}",
              deletedAt: null,
              isFence: 0,
            });
          } else {
            vaultItems.set(change.itemId, {
              itemId: change.itemId,
              vaultId: page.vaultId,
              keyVersion: page.keyVersion ?? 1,
              revision: change.revision,
              sequence: change.sequence,
              clientRevision: 0,
              envelopeJson: "{}",
              deletedAt: change.deletedAt ?? Date.now(),
              isFence: change.kind === "fence" ? 1 : 0,
            });
          }
        }
      }
      if (isSnapshot) {
        for (const [id, row] of vaultItems.entries()) {
          if (
            row.vaultId === first.vaultId &&
            !snapshotIds.has(id) &&
            !pendingItemIds.has(id)
          ) {
            vaultItems.delete(id);
          }
        }
      }
      syncCursors.set(first.vaultId, params.finalCursor);
    },
    async dbWipeAll() {
      vaultMeta.clear();
      vaultItems.clear();
      pendingMutations.clear();
      syncCursors.clear();
    },

    async biometricsStatus() {
      return {
        available: false,
        biometryType: "none",
        watchAvailable: false,
        secureEnclaveAvailable: false,
      };
    },
    async biometricsAuthenticate() {
      return false;
    },
    async biometricsStoreVaultKey(account, secret) {
      biometricKeys.set(account, secret);
      return true;
    },
    async biometricsHasVaultKey(account) {
      return biometricKeys.has(account);
    },
    async biometricsLoadVaultKey(account) {
      return biometricKeys.get(account) ?? null;
    },
    async biometricsClearVaultKey(account) {
      if (account) biometricKeys.delete(account);
      else biometricKeys.clear();
      return true;
    },

    async seDpopHasKey() {
      return false;
    },
    async seDpopGetOrCreatePublicJwk() {
      return null;
    },
    async seDpopSign() {
      throw new Error("Secure Enclave unavailable in browser preview");
    },
    async seDpopDeleteKey() {
      return true;
    },

    async clipboardCopyConcealed(text, clearAfterSeconds) {
      if (clipboardTimer !== undefined) {
        clearTimeout(clipboardTimer);
        clipboardTimer = undefined;
      }
      try {
        await globalThis.navigator?.clipboard?.writeText?.(text);
      } catch {
        // Best effort outside Tauri
      }
      if (clearAfterSeconds > 0) {
        clipboardTimer = setTimeout(() => {
          clipboardTimer = undefined;
          void globalThis.navigator?.clipboard?.writeText?.("").catch(() => {});
        }, clearAfterSeconds * 1000);
      }
      return true;
    },
    async clipboardClear() {
      if (clipboardTimer !== undefined) {
        clearTimeout(clipboardTimer);
        clipboardTimer = undefined;
      }
      try {
        await globalThis.navigator?.clipboard?.writeText?.("");
      } catch {
        // Ignore
      }
      return true;
    },

    async sessionStoreSave(key, value) {
      sessionStore.set(key, value);
      return true;
    },
    async sessionStoreLoad(key) {
      return sessionStore.get(key) ?? null;
    },
    async sessionStoreDelete(key) {
      sessionStore.delete(key);
      return true;
    },
    async sessionStoreWipe() {
      sessionStore.clear();
      biometricKeys.clear();
      return true;
    },

    async onSystemLock(callback) {
      lockListeners.add(callback);
      return () => {
        lockListeners.delete(callback);
      };
    },
    async onQuickAccess() {
      return () => {};
    },
    async onDeepLink() {
      return () => {};
    },
    async writeSafariSyncState() {
      return false;
    },
    async syncAutofillCatalog() {
      return false;
    },
    async clearAutofillCatalog() {
      return true;
    },
    async runTurnstileSecurityCheck() {
      throw new Error("Security check requires the PassLuma macOS app.");
    },
    async closeTurnstileSecurityCheck() {},
  };
}

export function createTauriNativeAdapter(): DesktopNativeAdapter {
  return {
    isTauriRuntime: () => true,
    dbSaveVaultMeta: (params) => invoke("db_save_vault_meta", params),
    dbLoadVaultMeta: (ownerKey) => invoke("db_load_vault_meta", { ownerKey }),
    dbListVaultItems: (vaultId) => invoke("db_list_vault_items", { vaultId }),
    dbUpsertVaultItem: (params) => invoke("db_upsert_vault_item", params),
    dbMarkItemDeleted: (itemId, deletedAt) =>
      invoke("db_mark_item_deleted", { itemId, deletedAt }),
    dbEnqueueMutation: (mutation) =>
      invoke("db_enqueue_mutation", { mutation }),
    dbListPendingMutations: (vaultId) =>
      invoke("db_list_pending_mutations", { vaultId }),
    dbAckMutation: (params) => invoke("db_ack_mutation", params),
    dbRemoveMutation: (mutationId) =>
      invoke("db_remove_mutation", { mutationId }),
    dbGetSyncCursor: (vaultId) => invoke("db_get_sync_cursor", { vaultId }),
    dbClearSyncCursor: (vaultId) => invoke("db_clear_sync_cursor", { vaultId }),
    dbApplySyncPages: (params) => invoke("db_apply_sync_pages", params),
    dbWipeAll: () => invoke("db_wipe_all"),

    biometricsStatus: () => invoke("biometrics_status"),
    biometricsAuthenticate: (reason) =>
      invoke("biometrics_authenticate", { reason }),
    biometricsStoreVaultKey: (account, secret) =>
      invoke("biometrics_store_vault_key", { account, secret }),
    biometricsHasVaultKey: (account) =>
      invoke("biometrics_has_vault_key", { account }),
    biometricsLoadVaultKey: (account, reason) =>
      invoke("biometrics_load_vault_key", { account, reason }),
    biometricsClearVaultKey: (account) =>
      invoke("biometrics_clear_vault_key", { account: account ?? null }),

    seDpopHasKey: () => invoke("se_dpop_has_key"),
    seDpopGetOrCreatePublicJwk: () =>
      invoke("se_dpop_get_or_create_public_jwk"),
    seDpopSign: (payloadB64Url) =>
      invoke("se_dpop_sign", { payloadB64url: payloadB64Url }),
    seDpopDeleteKey: () => invoke("se_dpop_delete_key"),

    clipboardCopyConcealed: (text, clearAfterSeconds, localOnly = true) =>
      invoke("clipboard_copy_concealed", {
        text,
        clearAfterSeconds,
        localOnly,
      }),
    clipboardClear: (onlyIfUnchanged) =>
      invoke("clipboard_clear", { onlyIfUnchanged }),

    sessionStoreSave: (key, value) =>
      invoke("session_store_save", { key, value }),
    sessionStoreLoad: (key) => invoke("session_store_load", { key }),
    sessionStoreDelete: (key) => invoke("session_store_delete", { key }),
    sessionStoreWipe: () => invoke("session_store_wipe"),

    async onSystemLock(callback) {
      const unlisten = await listen<string>(
        "passluma://system-lock",
        (event) => {
          callback(event.payload || "system_lock");
        },
      );
      return unlisten;
    },
    async onQuickAccess(callback) {
      const unlisten = await listen("passluma://quick-access", () => {
        callback();
      });
      return unlisten;
    },
    async onDeepLink(callback) {
      const unlisten = await listen<string>("passluma://deep-link", (event) => {
        if (typeof event.payload === "string" && event.payload) {
          callback(event.payload);
        }
      });
      return unlisten;
    },
    writeSafariSyncState: (signedIn, email) =>
      invoke<boolean>("write_safari_sync_state", {
        signedIn,
        email: email ?? null,
      }).catch(() => false),
    syncAutofillCatalog: (catalogJson) =>
      invoke<boolean>("sync_autofill_catalog", { catalogJson }).catch(
        () => false,
      ),
    clearAutofillCatalog: () =>
      invoke<boolean>("clear_autofill_catalog").catch(() => false),
    async runTurnstileSecurityCheck(verifyUrl) {
      return new Promise<string>((resolve, reject) => {
        let settled = false;
        let unlistenFn: (() => void) | null = null;
        const cleanup = () => {
          if (unlistenFn) {
            unlistenFn();
            unlistenFn = null;
          }
        };
        void listen<{
          ok: boolean;
          token?: string | null;
          reason?: string | null;
        }>("passluma://turnstile-result", (event) => {
          if (settled) return;
          settled = true;
          cleanup();
          if (event.payload?.ok && event.payload.token) {
            resolve(event.payload.token);
          } else if (event.payload?.reason === "cancelled") {
            reject(new Error("Security check cancelled."));
          } else {
            reject(
              new Error(
                "Security verification could not be completed. Please try again.",
              ),
            );
          }
        })
          .then((unlisten) => {
            if (settled) {
              unlisten();
              return;
            }
            unlistenFn = unlisten;
            return invoke("auth_open_turnstile_check", { verifyUrl });
          })
          .catch((err) => {
            if (settled) return;
            settled = true;
            cleanup();
            reject(
              err instanceof Error
                ? err
                : new Error("Could not open security check."),
            );
          });
      });
    },
    async closeTurnstileSecurityCheck() {
      await invoke("auth_close_turnstile_check").catch(() => {});
    },
  };
}

let activeAdapter: DesktopNativeAdapter | null = null;

export function getDesktopNative(): DesktopNativeAdapter {
  if (!activeAdapter) {
    activeAdapter = isTauriEnvironment()
      ? createTauriNativeAdapter()
      : createInMemoryNativeAdapter();
  }
  return activeAdapter;
}

export function setDesktopNativeForTests(
  adapter: DesktopNativeAdapter | null,
): void {
  activeAdapter = adapter;
}

export async function saveExport(
  data: Uint8Array<ArrayBuffer>,
  extension: "zip" | "json",
) {
  if (isTauriEnvironment()) {
    const result = await invoke<boolean>("save_export", { data, extension });
    if (!result) throw new Error("Save cancelled.");
    return;
  }
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([data]));
  link.download = "PassLuma." + extension;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export async function saveFileBytes(
  data: Uint8Array,
  fileName: string,
): Promise<boolean> {
  if (isTauriEnvironment()) {
    return invoke<boolean>("save_file_bytes", {
      data: Array.from(data),
      fileName,
    });
  }
  const bytes = new Uint8Array(data.byteLength);
  bytes.set(data);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([bytes]));
  link.download = fileName;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  return true;
}
