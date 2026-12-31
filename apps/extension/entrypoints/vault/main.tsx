import {
  ActionToastViewport,
  useActionToast,
  useDismissActionToasts,
} from "../../components/action-toast";
import { NotificationsPanel } from "./notifications-panel";
import type { VaultInbox } from "../../lib/vault-notifications";
import { VaultPasswordGenerator } from "../../components/vault-password-generator";
import { VaultSyncSummary } from "./vault-sync-panel";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { browser } from "wxt/browser";
import { Lock, Menu, Search, X } from "lucide-react";
import {
  DEFAULT_VAULT_PREFERENCES,
  analyzePasswordHealth,
  parseUrlInfo,
  vaultItemCategory,
  type UniversalSearchResult,
  type VaultPreferences,
} from "@passluma/vault-core";
import { getVaultRecordType, type VaultItemType } from "@passluma/crypto";
import {
  Button,
  FloatingLabelInput,
  ModalDialog,
  PassLumaLoader,
  PassLumaMark,
  RichIconsProvider,
} from "@passluma/ui";
import {
  accountSession,
  type AccountSessionStatus,
} from "../../lib/account-session";
import { startBackgroundRetry } from "../../lib/background-retry";
import { resolveVaultFeatureFlags } from "../../lib/config";
import { EnrollmentError } from "../../lib/device-enrollment";
import { EmailAuthError, registration } from "../../lib/registration";
import { safariEnsureOriginPermission } from "../../lib/safari-native-bridge";
import {
  applyThemePreference,
  copyWithAutoClear,
  readPreferences,
  subscribePreferences,
  writePreferences,
} from "../../lib/preferences";
import { completeSignOutFlow, startSignOutFlow } from "../../lib/sign-out";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
  type DecryptedVaultItem,
  type SignOutMode,
  type SignOutStatus,
  type VaultResult,
  type VaultSyncStatus,
  type VaultUnlockedStatus,
} from "../../lib/vault-messages";
import {
  useVaultUiStore,
  type SettingsTab,
  type VaultNavSection,
} from "../../lib/vault-ui-store";
import { ExtensionErrorBoundary } from "../../components/error-boundary";
import { SignOutDialog } from "../../components/sign-out-dialog";
import { CollectionsWorkspace } from "./collections-workspace";
import { CredentialWorkspace } from "./credential-workspace";
import { FavoritesWorkspace } from "./favorites-workspace";
import { IdsWorkspace } from "./ids-workspace";
import { PasskeysWorkspace } from "./passkeys-workspace";
import {
  PasswordHealthPanel,
  type HealthCategoryFilter,
} from "./password-health-panel";
import { PaymentsWorkspace } from "./payments-workspace";
import { PersonalInfoWorkspace } from "./personal-info-workspace";
import { VaultAuthShell } from "./vault-auth-views";
import { VaultSearch } from "./vault-search";
import { SecureNotes } from "./secure-notes";
import { ShareItemsModal, type SharePickerTab } from "./share-item-picker";
import { SharingCenter } from "./sharing-center";
import { VaultSidebar } from "./vault-sidebar";
import { VaultSettingsPanel } from "./vault-settings";
import "../styles/app.css";
import "./vault-layout.css";

const config = __PASSLUMA_AUTH__;
const featureFlags = resolveVaultFeatureFlags(config);
const accounts = config?.deviceEnrollment ? accountSession(config) : null;
const signup = config && accounts ? registration(config) : null;

const sectionHashes: Record<VaultNavSection, string> = {
  all: "",
  passkeys: "#passkeys",
  payments: "#payments",
  notes: "#notes",
  personal: "#personal",
  ids: "#ids",
  favorites: "#favorites",
  sharing: "#sharing",
  collections: "#collections",
  notifications: "#notifications",
  health: "#health",
  generator: "#generator",
  settings: "#settings",
};

function settingsHashForTab(tab: SettingsTab): string {
  return tab === "general" ? "#settings" : `#settings/${tab}`;
}

function parseSettingsTabHash(hash: string): SettingsTab | undefined {
  if (hash === "#settings" || hash === "#settings/general") return "general";
  if (hash === "#settings/security") return "security";
  if (hash === "#settings/account") return "account";
  if (hash === "#settings/backup") return "backup";
  return undefined;
}

function writeSectionHash(section: VaultNavSection, tab?: SettingsTab) {
  const hash =
    section === "settings"
      ? settingsHashForTab(tab ?? useVaultUiStore.getState().settingsTab)
      : sectionHashes[section];
  if (window.location.hash !== hash) {
    const url = hash || window.location.pathname + window.location.search;
    window.history.pushState(null, "", url);
  }
}

function draftTitleFromHostname(hostname: string): string {
  const bare = hostname.replace(/^www\./i, "");
  if (!bare || /^[0-9.]+$/.test(bare) || bare.startsWith("[")) return bare;
  const label = bare.split(".")[0] ?? bare;
  return label ? label[0]!.toUpperCase() + label.slice(1) : bare;
}

function parseNewLoginHash(
  hash: string,
): { url: string; title: string } | undefined {
  const queryIndex = hash.indexOf("?");
  if (queryIndex < 0) return undefined;
  const website = new URLSearchParams(hash.slice(queryIndex + 1))
    .get("website")
    ?.trim();
  if (!website) return undefined;
  const parsed = parseUrlInfo(website);
  if (!parsed.valid || !parsed.safeHref) return undefined;
  return {
    url: parsed.safeHref,
    title: draftTitleFromHostname(parsed.hostname),
  };
}

type EmptyCloudState =
  | "loading"
  | "setup"
  | "transfer"
  | "browser-password"
  | "browser-verification"
  | "active-browser-verification"
  | "browser-sign-in-failed"
  | "fresh-sign-in-needed"
  | "emergency-recovery"
  | "continue-browser"
  | "approval-needed"
  | "recovery-needed";

function Vault() {
  const [status, setStatus] =
    useState<Exclude<VaultResult, { error: string }>>();
  const [syncStatus, setSyncStatus] = useState<VaultSyncStatus>();
  const [emptyCloudState, setEmptyCloudState] =
    useState<EmptyCloudState>("loading");
  const [setupNote, setSetupNote] = useState("");
  const [sessionId, setSessionId] = useState("");
  const [accessRevision, setAccessRevision] = useState(0);
  const approvalSession = useRef("");
  const [accountEmail, setAccountEmail] = useState<string | undefined>();
  const [offlineSession, setOfflineSession] = useState(false);
  const [canRetryConnection, setCanRetryConnection] = useState(false);
  const retriedRevokedSession = useRef("");
  const [signOutPrompt, setSignOutPrompt] = useState<SignOutStatus | null>(
    null,
  );
  const showSignOutError = useActionToast("error");
  const [items, setItems] = useState<DecryptedVaultItem[]>([]);
  const [vaultItems, setVaultItems] = useState<DecryptedUniversalItem[]>([]);
  const [vaultCollections, setVaultCollections] = useState<
    DecryptedCollection[]
  >([]);
  const [inbox, setInbox] = useState<VaultInbox | null>(null);
  const [healthReport, setHealthReport] = useState(() =>
    analyzePasswordHealth([]),
  );
  const [breachesCheckedAt, setBreachesCheckedAt] = useState<string | null>(
    null,
  );
  const [healthInitialFilter, setHealthInitialFilter] =
    useState<HealthCategoryFilter>("all");
  const [feedRetry, setFeedRetry] = useState(0);
  const [itemsReady, setItemsReady] = useState(false);
  const [listError, setListError] = useState("");
  const canAttemptInitialSync = Boolean(sessionId && !offlineSession);
  const isCloudUnlocked = Boolean(
    config?.vaultSync &&
      status &&
      "state" in status &&
      status.state === "unlocked" &&
      status.vaultMode === "cloud",
  );
  const needsFirstSync =
    canAttemptInitialSync &&
    isCloudUnlocked &&
    !syncStatus?.ready &&
    vaultItems.length === 0;
  const firstSyncError =
    needsFirstSync &&
    syncStatus?.needsAttention &&
    !syncStatus.message.startsWith("Offline.")
      ? syncStatus.message
      : "";
  const loadingLogins =
    !itemsReady || Boolean(needsFirstSync && !firstSyncError && !listError);
  const [prefs, setPrefs] = useState<VaultPreferences>(
    DEFAULT_VAULT_PREFERENCES,
  );
  const [draftPassword, setDraftPassword] = useState<string | undefined>();
  const [draftLogin, setDraftLogin] = useState<
    { url: string; title: string } | undefined
  >();
  const showNotice = useActionToast();
  const dismissActionToasts = useDismissActionToasts();
  const [busy, setBusy] = useState(false);
  const [error, setFormError] = useState("");
  const notifyError = useActionToast("error");
  const setError = useCallback(
    (message: string) => {
      setFormError(message);
      notifyError(message);
    },
    [notifyError],
  );
  const [selectedCollection, setSelectedCollection] = useState<string>();
  const [selectedCollectionId, setSelectedCollectionId] = useState<string>();
  const [createCollectionOpen, setCreateCollectionOpen] = useState(false);
  const [sidebarCollectionEdit, setSidebarCollectionEdit] = useState<
    | { kind: "v2"; collection: DecryptedCollection; title: string }
    | { kind: "legacy"; name: string; title: string }
  >();
  const [sidebarCollectionDelete, setSidebarCollectionDelete] = useState<
    | { kind: "v2"; collection: DecryptedCollection }
    | { kind: "legacy"; name: string }
  >();
  const [focusedTypedItemId, setFocusedTypedItemId] = useState<string>();
  const [shareDraftItemIds, setShareDraftItemIds] =
    useState<readonly string[]>();
  const [sharePickerTab, setSharePickerTab] = useState<SharePickerTab>();
  const [sharingPendingCount, setSharingPendingCount] = useState(0);
  const [searchOpen, setSearchOpen] = useState(false);
  const itemReadId = useRef(0);

  const {
    navSection,
    settingsTab,
    editorMode,
    mobileNavOpen,
    setNavSection: setSection,
    setSettingsTab,
    selectItem,
    startCreate,
    startEdit,
    setMobileNavOpen,
    resetSensitiveSelection,
  } = useVaultUiStore();

  useEffect(() => {
    void readPreferences().then((loaded) => {
      setPrefs(loaded);
      applyThemePreference(loaded.theme);
    });
    return subscribePreferences((next) => setPrefs(next));
  }, []);

  const vaultUnlocked =
    status && "state" in status && status.state === "unlocked";
  const openSearch = useCallback(() => setSearchOpen(true), []);

  useEffect(() => {
    if (!isCloudUnlocked) {
      setSyncStatus(undefined);
      return;
    }
    let active = true;
    let request = 0;
    async function refreshSyncStatus() {
      const current = ++request;
      const result = await requestVault({ action: "sync-status" }).catch(
        () => null,
      );
      if (active && current === request && result && "sync" in result) {
        setSyncStatus(result.sync);
      }
    }
    function onSyncChanged(message: { vaultSyncChanged?: boolean }) {
      if (message.vaultSyncChanged) void refreshSyncStatus();
    }
    browser.runtime.onMessage.addListener(onSyncChanged);
    void refreshSyncStatus();
    return () => {
      active = false;
      browser.runtime.onMessage.removeListener(onSyncChanged);
    };
  }, [isCloudUnlocked]);

  useEffect(() => {
    if (!vaultUnlocked) return;
    function handleSearchShortcut(event: KeyboardEvent) {
      if (document.querySelector("dialog:modal")) return;
      const target = event.target as HTMLElement | null;
      const typing = Boolean(
        target?.closest("input, textarea, select, [contenteditable=true]"),
      );
      const shortcut =
        (event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k";
      if (shortcut || (!typing && event.key === "/")) {
        event.preventDefault();
        openSearch();
      }
    }
    window.addEventListener("keydown", handleSearchShortcut);
    return () => window.removeEventListener("keydown", handleSearchShortcut);
  }, [vaultUnlocked, openSearch]);

  const setNavSection = useCallback(
    (section: VaultNavSection) => {
      writeSectionHash(section);
      setSection(section);
    },
    [setSection],
  );

  function openCsvImport() {
    setSettingsTab("backup");
    setNavSection("settings");
  }

  const applyHashRoute = useCallback(
    (hash: string): boolean => {
      if (hash === "#new" || hash.startsWith("#new?")) {
        setDraftLogin(parseNewLoginHash(hash));
        setSection("all");
        startCreate();
        return true;
      }
      const typedRoutes: ReadonlyArray<
        readonly [prefix: string, section: VaultNavSection]
      > = [
        ["#passkey=", "passkeys"],
        ["#payments=", "payments"],
        ["#notes=", "notes"],
        ["#personal=", "personal"],
        ["#ids=", "ids"],
      ];
      for (const [prefix, targetSection] of typedRoutes) {
        if (hash.startsWith(prefix)) {
          const targetId = decodeURIComponent(hash.slice(prefix.length));
          if (targetId) {
            selectItem(undefined);
            setSelectedCollection(undefined);
            setSelectedCollectionId(undefined);
            setShareDraftItemIds(undefined);
            setSharePickerTab(undefined);
            setSearchOpen(false);
            setFocusedTypedItemId(targetId);
            setSection(targetSection);
            return true;
          }
          return false;
        }
      }
      if (hash.startsWith("#item=")) {
        const targetId = decodeURIComponent(hash.slice("#item=".length));
        if (targetId) {
          setSection("all");
          selectItem(targetId);
          return true;
        }
        return false;
      }
      if (hash.startsWith("#edit=")) {
        const targetId = decodeURIComponent(hash.slice("#edit=".length));
        if (targetId) {
          startEdit(targetId);
          return true;
        }
        return false;
      }
      if (hash === "#search") {
        openSearch();
        return true;
      }
      if (hash === "#import") {
        setSettingsTab("backup");
        setSection("settings");
        return true;
      }
      const parsedSettingsTab = parseSettingsTabHash(hash);
      if (parsedSettingsTab) {
        selectItem(undefined);
        setSelectedCollection(undefined);
        setSelectedCollectionId(undefined);
        setFocusedTypedItemId(undefined);
        setShareDraftItemIds(undefined);
        setSharePickerTab(undefined);
        setSearchOpen(false);
        setSettingsTab(parsedSettingsTab);
        setSection("settings");
        return true;
      }
      const section = (Object.keys(sectionHashes) as VaultNavSection[]).find(
        (section) => sectionHashes[section] === (hash === "#welcome" ? "" : hash),
      );
      if (section && (section !== "sharing" || featureFlags.sharingCenter)) {
        selectItem(undefined);
        setSelectedCollection(undefined);
        setSelectedCollectionId(undefined);
        setFocusedTypedItemId(undefined);
        setShareDraftItemIds(undefined);
        setSharePickerTab(undefined);
        setSearchOpen(false);
        setSection(section);
        return true;
      }
      return false;
    },
    [
      openSearch,
      selectItem,
      setSection,
      setSettingsTab,
      startCreate,
      startEdit,
    ],
  );

  useEffect(() => {
    if (navSection !== "settings") return;
    const expected = settingsHashForTab(settingsTab);
    if (window.location.hash !== expected) {
      window.history.replaceState(null, "", expected);
    }
  }, [navSection, settingsTab]);

  useEffect(() => {
    const applyHash = () => {
      void applyHashRoute(window.location.hash);
    };
    applyHash();
    window.addEventListener("hashchange", applyHash);
    return () => window.removeEventListener("hashchange", applyHash);
  }, [applyHashRoute]);

  useEffect(() => {
    if (!itemsReady) return;
    const hash = window.location.hash;
    const prefix = hash.startsWith("#edit=")
      ? "#edit="
      : hash.startsWith("#item=")
        ? "#item="
        : null;
    if (!prefix) return;
    const targetId = decodeURIComponent(hash.slice(prefix.length));
    if (!targetId || items.some((i) => i.itemId === targetId)) return;
    const typedMatch = vaultItems.find((i) => i.itemId === targetId);
    if (!typedMatch) return;
    const type = getVaultRecordType(typedMatch.plaintext) as VaultItemType;
    const category = vaultItemCategory(type);
    if (category === "logins") return;
    selectItem(undefined);
    setSelectedCollection(undefined);
    setSelectedCollectionId(undefined);
    setFocusedTypedItemId(typedMatch.itemId);
    setSection(category);
  }, [itemsReady, items, vaultItems, selectItem, setSection]);

  const collections = useMemo(
    () =>
      [
        ...new Set(
          items
            .flatMap((item) => item.plaintext.collections ?? [])
            .filter(Boolean),
        ),
      ].sort((a, b) => a.localeCompare(b)),
    [items],
  );
  const legacyCollections = useMemo(
    () =>
      collections.filter(
        (name) =>
          !vaultCollections.some(
            (col) =>
              col.plaintext.title.trim().toLowerCase() ===
              name.trim().toLowerCase(),
          ),
      ),
    [collections, vaultCollections],
  );
  const collectionFilter =
    navSection === "all" &&
    selectedCollection &&
    collections.includes(selectedCollection)
      ? selectedCollection
      : undefined;

  async function handleUpdatePrefs(patch: Partial<VaultPreferences>) {
    setPrefs((prev) => {
      const optimistic = { ...prev, ...patch };
      applyThemePreference(optimistic.theme);
      return optimistic;
    });
    const next = await writePreferences(patch);
    setPrefs(next);
    applyThemePreference(next.theme);
    if (vaultUnlocked) {
      void requestVault({
        action: "sync-preferences",
        preferences: next,
      }).catch(() => {});
    }
  }

  useEffect(() => {
    if (!isCloudUnlocked) {
      setSyncStatus(undefined);
      return;
    }
    let active = true;
    let request = 0;
    async function refreshSyncStatus() {
      const current = ++request;
      const result = await requestVault({ action: "sync-status" }).catch(
        () => null,
      );
      if (active && current === request && result && "sync" in result) {
        setSyncStatus(result.sync);
      }
    }
    function onSyncChanged(message: { vaultSyncChanged?: boolean }) {
      if (message.vaultSyncChanged) void refreshSyncStatus();
    }
    browser.runtime.onMessage.addListener(onSyncChanged);
    void refreshSyncStatus();
    return () => {
      active = false;
      browser.runtime.onMessage.removeListener(onSyncChanged);
    };
  }, [isCloudUnlocked]);

  useEffect(() => {
    if (!vaultUnlocked) return;
    let lastKick = 0;
    const kickSync = () => {
      if (document.visibilityState === "hidden") return;
      const now = Date.now();
      if (now - lastKick < 3_000) return;
      lastKick = now;
      void requestVault({ action: "sync-now" }).catch(() => {});
    };
    const onVisible = () => {
      if (document.visibilityState === "visible") kickSync();
    };
    window.addEventListener("focus", kickSync);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.removeEventListener("focus", kickSync);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [vaultUnlocked]);

  async function refreshItems(
    backgroundRefresh = false,
    isCurrent = () => true,
  ): Promise<DecryptedVaultItem[]> {
    const readId = ++itemReadId.current;
    const read = () =>
      requestVault({
        action: "list-vault-items",
        backgroundRefresh,
      }).catch(() => null);
    let res = await read();
    // A save can trigger both a sync broadcast and a foreground list refresh.
    // Retry only the newest read, and never repopulate state after a lock.
    for (const delay of [50, 100, 200, 400, 800]) {
      if (!res || !("busy" in res) || !res.busy) break;
      await new Promise((resolve) => setTimeout(resolve, delay));
      if (readId !== itemReadId.current || !isCurrent()) return [];
      res = await read();
    }
    if (readId === itemReadId.current && isCurrent()) {
      setItemsReady(true);
      if (res && "vaultItems" in res) {
        const activeLogins = res.vaultItems.filter(
          (item): item is DecryptedVaultItem =>
            item.plaintext.schema === 1 && !item.plaintext.trashedAt,
        );
        setVaultItems(res.vaultItems);
        setVaultCollections(res.collections);
        setItems(activeLogins);
        setInbox(res.inbox ?? null);
        setHealthReport(res.healthReport);
        setBreachesCheckedAt(res.breachesCheckedAt ?? null);
        setListError("");
        return activeLogins;
      } else {
        setListError(
          res && "error" in res
            ? res.error
            : "PassLuma couldn’t read the vault.",
        );
      }
    }
    return res && "vaultItems" in res
      ? res.vaultItems.filter(
          (item): item is DecryptedVaultItem =>
            item.plaintext.schema === 1 && !item.plaintext.trashedAt,
        )
      : [];
  }

  useEffect(() => {
    if (!isCloudUnlocked) {
      setSyncStatus(undefined);
      return;
    }
    let active = true;
    let request = 0;
    async function refreshSyncStatus() {
      const current = ++request;
      const result = await requestVault({ action: "sync-status" }).catch(
        () => null,
      );
      if (active && current === request && result && "sync" in result) {
        setSyncStatus(result.sync);
      }
    }
    function onSyncChanged(message: { vaultSyncChanged?: boolean }) {
      if (message.vaultSyncChanged) void refreshSyncStatus();
    }
    browser.runtime.onMessage.addListener(onSyncChanged);
    void refreshSyncStatus();
    return () => {
      active = false;
      browser.runtime.onMessage.removeListener(onSyncChanged);
    };
  }, [isCloudUnlocked]);

  useEffect(() => {
    if (!vaultUnlocked) return;
    let timer: ReturnType<typeof setTimeout>;
    function schedule() {
      const midnight = new Date();
      midnight.setUTCHours(24, 0, 0, 0);
      timer = setTimeout(() => {
        void refreshItems(true);
        schedule();
      }, midnight.getTime() - Date.now() + 1);
    }
    schedule();
    return () => clearTimeout(timer);
  }, [vaultUnlocked]);

  useEffect(() => {
    if (!accounts || !offlineSession || !canRetryConnection) return;
    let active = true;
    const stop = startBackgroundRetry({
      immediate: false,
      initialRetryDelayMs: 2_000,
      maxRetryDelayMs: 60_000,
      run: async () => {
        const next = await accounts.status();
        if (!active) return "stop";
        if (next.session) {
          setSessionId(next.session.sessionId);
          setAccountEmail(next.session.email);
          setOfflineSession(false);
          setCanRetryConnection(false);
          if (config?.vaultSync)
            void requestVault({ action: "sync-now" }).catch(() => {});
          if (!vaultUnlocked)
            setAccessRevision((revision) => revision + 1);
          return "stop";
        }
        if (!next.offlineSession || !next.canRetryConnection) {
          setOfflineSession(next.offlineSession);
          setCanRetryConnection(next.canRetryConnection === true);
          if (!vaultUnlocked)
            setAccessRevision((revision) => revision + 1);
          return "stop";
        }
        return "retry";
      },
    });
    return () => {
      active = false;
      stop();
    };
  }, [offlineSession, canRetryConnection, vaultUnlocked]);

  const viewingNotifications = navSection === "notifications";
  useEffect(() => {
    if (
      !config?.accountManagement ||
      !config.deviceSessions ||
      !vaultUnlocked ||
      !sessionId ||
      offlineSession
    )
      return;
    let active = true;
    const stop = startBackgroundRetry({
      immediate: true,
      successIntervalMs: 5 * 60_000,
      initialRetryDelayMs: 2_000,
      maxRetryDelayMs: 5 * 60_000,
      run: async () => {
        const reply = await requestVault({
          action: "refresh-account-events",
          sessionId,
        });
        if (!active) return "stop";
        if ("state" in reply && reply.state === "locked") return "stop";
        if (!("accountEventsRefreshed" in reply)) return "retry";
        await refreshItems(true, () => active);
        return "done";
      },
    });
    return () => {
      active = false;
      stop();
    };
  }, [vaultUnlocked, sessionId, offlineSession, viewingNotifications, feedRetry]);

  const sharingSessionId =
    vaultUnlocked && status.vaultMode === "cloud" && !offlineSession
      ? sessionId
      : "";
  useEffect(() => {
    if (!featureFlags.sharingCenter || !sharingSessionId) return;
    let active = true;
    void requestVault({
      action: "sharing-overview",
      sessionId: sharingSessionId,
      refresh: true,
    })
      .then((res) => {
        if (!active || !("sharingOverview" in res)) return;
        const pending = res.sharingOverview.incoming.filter(
          (s) => s.status === "pending" && !s.expired,
        ).length;
        setSharingPendingCount(pending);
        void refreshItems(true, () => active);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [sharingSessionId, feedRetry]);

  const openShareForItems = useCallback(
    (itemIds: readonly string[]) => {
      if (!featureFlags.sharingCenter || itemIds.length === 0) return;
      selectItem(undefined);
      setFocusedTypedItemId(undefined);
      setSharePickerTab(undefined);
      setShareDraftItemIds(itemIds);
      setNavSection("sharing");
    },
    [selectItem, setNavSection],
  );

  const openShareForItem = useCallback(
    (itemId: string) => {
      openShareForItems([itemId]);
    },
    [openShareForItems],
  );

  const openShareForCollection = useCallback(
    (collection: DecryptedCollection) => {
      if (!featureFlags.sharingCenter) return;
      const shareableIds = vaultItems
        .filter(
          ({ plaintext }) =>
            !plaintext.trashedAt &&
            plaintext.collectionIds?.includes(collection.itemId) &&
            (plaintext.schema === 1 ||
              (plaintext.schema === 2 && plaintext.type === "SECURE_NOTE")),
        )
        .map((item) => item.itemId);
      if (shareableIds.length === 0) {
        notifyError(
          "Only logins and secure notes in a collection can be shared.",
        );
        return;
      }
      openShareForItems(shareableIds);
    },
    [vaultItems, notifyError, openShareForItems],
  );

  function clearVaultData() {
    itemReadId.current++;
    setItems([]);
    setInbox(null);
    setHealthReport(analyzePasswordHealth([]));
    setBreachesCheckedAt(null);
    setHealthInitialFilter("all");
    setVaultItems([]);
    setVaultCollections([]);
    setSharingPendingCount(0);
    setSyncStatus(undefined);
    setItemsReady(false);
    setListError("");
  }

  function clearSecretsFromView() {
    dismissActionToasts?.();
    setFormError("");
    clearVaultData();
    setDraftPassword(undefined);

    resetSensitiveSelection();
    setSelectedCollection(undefined);
    setSelectedCollectionId(undefined);
    setCreateCollectionOpen(false);
    setFocusedTypedItemId(undefined);
    setShareDraftItemIds(undefined);
    setSharePickerTab(undefined);
    setSearchOpen(false);
  }

  useEffect(() => {
    let active = true;
    let requestId = 0;
    let observedSessionId: string | null | undefined;

    function syncObservedSession(next: AccountSessionStatus) {
      observedSessionId = next.session?.sessionId ?? null;
      if (active) {
        setSessionId(next.session?.sessionId ?? "");
        setAccountEmail(next.session?.email ?? next.savedEmail);
        setOfflineSession(next.offlineSession);
        setCanRetryConnection(next.canRetryConnection === true);
      }
    }

    async function update(background = false) {
      const current = ++requestId;
      try {
        const reply = await requestVault({ action: "status" });
        if (!active || current !== requestId) return;
        if ("error" in reply) throw new Error(reply.error);
        if (
          "state" in reply &&
          (reply.state === "empty" ||
            reply.state === "locked" ||
            reply.state === "unlocked")
        ) {
          if (reply.state === "unlocked") {
            const accountStatus = await accounts?.status();
            if (!active || current !== requestId) return;
            if (accountStatus) syncObservedSession(accountStatus);
            setStatus(reply);
            void refreshItems(false, () => active && current === requestId);
            if (accountStatus) {
              if (
                active &&
                current === requestId &&
                accountStatus.session &&
                reply.email !== accountStatus.session.email
              ) {
                const synced = await requestVault({
                  action: "sync-email",
                  sessionId: accountStatus.session.sessionId,
                }).catch(() => null);
                if (
                  active &&
                  current === requestId &&
                  synced &&
                  "state" in synced &&
                  synced.state === "unlocked"
                ) {
                  setStatus(synced);
                }
              }
            }
            return;
          } else {
            setStatus(reply);
            clearVaultData();
          }
        }

        if ("state" in reply && reply.state === "locked" && accounts) {
          const accountStatus = await accounts.status();
          if (!active || current !== requestId) return;
          syncObservedSession(accountStatus);
          const session = accountStatus.session;
          if (!session && !accountStatus.offlineSession) {
            setStatus({ state: "empty" });
            setSetupNote("");
            setEmptyCloudState("recovery-needed");
            return;
          }
          const isFresh = session
            ? await accounts.hasFreshSignIn(session.sessionId)
            : false;
          if (!active || current !== requestId) return;
          if (session && isFresh && config?.browserSignIn && config?.vaultApi) {
            if (!background) {
              setEmptyCloudState("loading");
              setSetupNote("Checking your account vault…");
            }
            try {
              await accounts.checkDevice(session.sessionId);
              const remote = await accounts.getVault(session.sessionId);
              if (!active || current !== requestId) return;
              if (!remote) {
                await requestVault({
                  action: "clear-revoked-cache",
                  sessionId: session.sessionId,
                });
                await accounts
                  .consumeFreshSignIn(session.sessionId)
                  .catch(() => {});
                if (!active || current !== requestId) return;
                setStatus({ state: "empty" });
                setSetupNote("");
                setEmptyCloudState("setup");
                return;
              }
              await accounts
                .consumeFreshSignIn(session.sessionId)
                .catch(() => {});
              setSetupNote("");
              return;
            } catch (err) {
              if (!active || current !== requestId) return;
              if (
                err instanceof EnrollmentError &&
                err.code === "device_revoked"
              ) {
                await requestVault({
                  action: "clear-revoked-cache",
                  sessionId: session.sessionId,
                });
                await accounts
                  .consumeFreshSignIn(session.sessionId)
                  .catch(() => {});
                if (retriedRevokedSession.current !== session.sessionId) {
                  retriedRevokedSession.current = session.sessionId;
                  setAccessRevision((revision) => revision + 1);
                  return;
                }
              }
              if (
                err instanceof EnrollmentError &&
                err.code === "authenticator_required"
              ) {
                setEmptyCloudState("active-browser-verification");
                setSetupNote("");
                return;
              }
              if (
                err instanceof EnrollmentError &&
                err.code === "browser_unregistered"
              ) {
                setStatus({ state: "empty" });
                try {
                  await accounts.prepareVaultBrowser(session.sessionId);
                  if (!active || current !== requestId) return;
                  setEmptyCloudState("browser-password");
                  setSetupNote("");
                  return;
                } catch (failure) {
                  if (!active || current !== requestId) return;
                  if (
                    failure instanceof EnrollmentError &&
                    failure.code === "authenticator_required"
                  ) {
                    setEmptyCloudState("browser-verification");
                    setSetupNote("");
                    return;
                  }
                  if (
                    failure instanceof EnrollmentError &&
                    failure.code === "vault_not_found"
                  ) {
                    await requestVault({
                      action: "clear-revoked-cache",
                      sessionId: session.sessionId,
                    }).catch(() => {});
                    await accounts
                      .consumeFreshSignIn(session.sessionId)
                      .catch(() => {});
                    if (!active || current !== requestId) return;
                    setEmptyCloudState("setup");
                    setSetupNote("");
                    return;
                  }
                  setEmptyCloudState(
                    failure instanceof EnrollmentError &&
                      failure.code === "recent_sign_in_required"
                      ? "fresh-sign-in-needed"
                      : "browser-sign-in-failed",
                  );
                  setSetupNote(
                    failure instanceof EnrollmentError
                      ? failure.message
                      : "Couldn’t check your vault. Try again.",
                  );
                  return;
                }
              }
              setSetupNote("");
            }
          } else {
            setSetupNote("");
          }
          return;
        }

        if ("state" in reply && reply.state === "empty" && accounts) {
          const accountStatus = await accounts.status();
          if (!active || current !== requestId) return;
          syncObservedSession(accountStatus);
          const session = accountStatus.session;
          if (!session) {
            setSetupNote("");
            setEmptyCloudState("recovery-needed");
            return;
          }

          if (config?.vaultApi && window.location.hash === "#recover") {
            setSetupNote("");
            setEmptyCloudState("emergency-recovery");
            return;
          }

          if (config?.vaultApi) {
            if (!background) {
              setEmptyCloudState("loading");
              setSetupNote("Checking your account vault…");
            }
            try {
              await accounts.checkDevice(session.sessionId);
              const remote = await accounts.getVault(session.sessionId);
              if (!active || current !== requestId) return;
              setSetupNote("");
              setEmptyCloudState(remote ? "transfer" : "setup");
            } catch (err) {
              if (!active || current !== requestId) return;
              if (
                err instanceof EnrollmentError &&
                err.code === "device_revoked" &&
                config.browserSignIn
              ) {
                const isFresh = await accounts.hasFreshSignIn(
                  session.sessionId,
                );
                if (!active || current !== requestId) return;
                if (
                  isFresh &&
                  retriedRevokedSession.current !== session.sessionId
                ) {
                  retriedRevokedSession.current = session.sessionId;
                  await requestVault({
                    action: "clear-revoked-cache",
                    sessionId: session.sessionId,
                  });
                  await accounts
                    .consumeFreshSignIn(session.sessionId)
                    .catch(() => {});
                  setAccessRevision((revision) => revision + 1);
                  return;
                }
                await requestVault({
                  action: "sign-out",
                  mode: "discard-cache",
                }).catch(() => accounts.logout());
                if (!active || current !== requestId) return;
                setSessionId("");
                setAccountEmail(undefined);
                setOfflineSession(false);
                showNotice(
                  "This browser’s access was revoked. Sign in again with your email to continue.",
                );
                setEmptyCloudState("recovery-needed");
                setSetupNote("");
                return;
              }
              if (
                err instanceof EnrollmentError &&
                err.code === "browser_unregistered"
              ) {
                if (config.browserSignIn) {
                  try {
                    await accounts.prepareVaultBrowser(session.sessionId);
                    if (!active || current !== requestId) return;
                    setEmptyCloudState("browser-password");
                    setSetupNote("");
                    return;
                  } catch (failure) {
                    if (!active || current !== requestId) return;
                    if (
                      failure instanceof EnrollmentError &&
                      failure.code === "authenticator_required"
                    ) {
                      setEmptyCloudState("browser-verification");
                      setSetupNote("");
                      return;
                    }
                    if (
                      failure instanceof EnrollmentError &&
                      failure.code === "vault_not_found"
                    ) {
                      setEmptyCloudState("setup");
                      setSetupNote("");
                      return;
                    }
                    setEmptyCloudState(
                      failure instanceof EnrollmentError &&
                        failure.code === "recent_sign_in_required"
                        ? "fresh-sign-in-needed"
                        : "browser-sign-in-failed",
                    );
                    setSetupNote(
                      failure instanceof EnrollmentError
                        ? failure.message
                        : "Couldn’t check your vault. Try again.",
                    );
                    return;
                  }
                }
                const needsApproval =
                  window.location.hash === "#pair" ||
                  approvalSession.current === session.sessionId;
                setEmptyCloudState(
                  needsApproval ? "approval-needed" : "continue-browser",
                );
                setSetupNote("");
                return;
              }
              if (
                config.browserSignIn &&
                err instanceof EnrollmentError &&
                err.code === "authenticator_required"
              ) {
                setEmptyCloudState("active-browser-verification");
                setSetupNote("");
                return;
              }
              if (config.browserSignIn) {
                setEmptyCloudState("browser-sign-in-failed");
                setSetupNote(
                  err instanceof EnrollmentError
                    ? err.message
                    : "Couldn’t check your vault. Try again.",
                );
                return;
              }
              setEmptyCloudState("recovery-needed");
              setSetupNote(
                err instanceof EnrollmentError
                  ? err.message
                  : "Open your account to register or approve this browser, or recover with your recovery key below.",
              );
            }
            return;
          }

          if (config?.deviceSessions) {
            if (!background) {
              setSessionId("");
              setSetupNote("Checking this browser’s registration…");
            }
            let registrationState;
            try {
              registrationState = await accounts.checkDevice(session.sessionId);
            } catch {
              /* The account page handles registration and retry. */
            }
            if (!active || current !== requestId) return;
            if (registrationState !== "first") {
              setSessionId("");
              setSetupNote(
                registrationState === "additional"
                  ? "This browser is approved. Open your vault on the original browser until encrypted vault transfer is available."
                  : "Open your account to check or register this browser before vault setup.",
              );
              return;
            }
          }
          setSetupNote("");
          setSessionId(session.sessionId);
        }
      } catch (cause) {
        console.error(
          "[PassLuma vault] Failed to load vault state:",
          cause instanceof Error ? cause.name : typeof cause,
        );
        if (active && current === requestId)
          setFormError("Couldn’t read the local vault.");
      }
    }

    function changed(message: {
      vaultLocked?: boolean;
      vaultAccountChanged?: boolean;
      vaultSyncChanged?: boolean;
      itemsChanged?: boolean;
      inboxChanged?: boolean;
    }) {
      if (message.vaultSyncChanged && (message.itemsChanged || message.inboxChanged))
        void refreshItems(true);
      if (
        message.vaultLocked === true ||
        (!accounts && message.vaultAccountChanged === true)
      ) {
        clearSecretsFromView();
        void update();
      }
    }

    void update();
    const onFocusOrVisible = () => {
      if (document.visibilityState !== "visible") return;
      if (config?.vaultSync)
        void requestVault({ action: "sync-now" }).catch(() => {});
      void update(true);
    };
    window.addEventListener("focus", onFocusOrVisible);
    document.addEventListener("visibilitychange", onFocusOrVisible);
    const onOnline = () => {
      if (config?.vaultSync)
        void requestVault({ action: "sync-now" }).catch(() => {});
      void update(true);
    };
    window.addEventListener("online", onOnline);
    browser.runtime.onMessage.addListener(changed);
    const unsubscribe = accounts?.subscribe(() => {
      void (async () => {
        const next = await accounts.status();
        if (!active) return;
        const nextId = next.session?.sessionId ?? null;
        const signedOut = !next.session && !next.offlineSession;
        const switchedSession = Boolean(
          observedSessionId && nextId && nextId !== observedSessionId,
        );
        if (signedOut || switchedSession) {
          clearSecretsFromView();
          void update();
          return;
        }
        if (nextId !== observedSessionId) {
          syncObservedSession(next);
          if (next.session && config?.vaultSync)
            void requestVault({ action: "sync-now" }).catch(() => {});
          void update();
        }
      })();
    });
    return () => {
      active = false;
      unsubscribe?.();
      window.removeEventListener("focus", onFocusOrVisible);
      document.removeEventListener("visibilitychange", onFocusOrVisible);
      window.removeEventListener("online", onOnline);
      browser.runtime.onMessage.removeListener(changed);
    };
  }, [accessRevision, dismissActionToasts, showNotice]);

  useEffect(() => {
    if (!status || !("state" in status) || status.state !== "unlocked") return;
    const port = browser.runtime.connect({ name: "vault-state" });
    function locked() {
      clearSecretsFromView();
      setStatus(undefined);
      setAccessRevision((revision) => revision + 1);
    }
    function disconnected() {
      void requestVault({ action: "status" })
        .then((reply) => {
          if ("state" in reply && reply.state === "unlocked") {
            setStatus(reply);
            return;
          }
          locked();
        })
        .catch(() => locked());
    }
    port.onDisconnect.addListener(disconnected);
    const remaining = Math.max(0, status.expiresAt - Date.now());
    const timer =
      status.autoLockMinutes === 0 && !status.remembered
        ? undefined
        : setTimeout(locked, Math.min(remaining, 2_147_483_647));
    return () => {
      if (timer !== undefined) clearTimeout(timer);
      port.onDisconnect.removeListener(disconnected);
      port.disconnect();
    };
  }, [status]);

  function applyUnlocked(next: VaultUnlockedStatus) {
    setStatus(next);
    void refreshItems();
  }

  async function continueOnBrowser() {
    if (!accounts || !sessionId) return;
    setBusy(true);
    setError("");
    try {
      await accounts.enroll(sessionId);
      setEmptyCloudState("loading");
      setSetupNote("Checking your vault…");
      setAccessRevision((revision) => revision + 1);
    } catch (cause) {
      if (
        cause instanceof EnrollmentError &&
        cause.code === "first_device_exists"
      ) {
        approvalSession.current = sessionId;
        setAccessRevision((revision) => revision + 1);
      } else {
        setError(
          cause instanceof EnrollmentError
            ? cause.message
            : "Couldn’t set up this browser. Try again.",
        );
      }
    } finally {
      setBusy(false);
    }
  }

  function applySignOutResult() {
    clearSecretsFromView();
    setSignOutPrompt(null);

    setStatus(undefined);
    setSessionId("");
    setAccountEmail(undefined);
    setOfflineSession(false);
    setEmptyCloudState("recovery-needed");
    setSetupNote("");
    showNotice("Signed out.");
    setAccessRevision((revision) => revision + 1);
  }

  async function logOut() {
    try {
      setBusy(true);

      const outcome = await startSignOutFlow();
      if (outcome.kind === "error") {
        setError(outcome.message);
        return;
      }
      if (outcome.kind === "prompt") {
        setSignOutPrompt(outcome.status);
        return;
      }
      applySignOutResult();
    } catch {
      setError("Couldn’t sign out. Try again.");
    } finally {
      setBusy(false);
    }
  }

  async function handleConfirmSignOut(mode: SignOutMode) {
    try {
      setBusy(true);

      const outcome = await completeSignOutFlow(mode);
      if (outcome.kind === "error") {
        showSignOutError(outcome.message);
        return;
      }
      applySignOutResult();
    } catch {
      showSignOutError("Couldn’t sign out. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const stateName = status && "state" in status ? status.state : undefined;
  const setup =
    stateName === "empty" &&
    (!config?.vaultApi ? Boolean(sessionId) : emptyCloudState === "setup");
  const transfer =
    stateName === "empty" &&
    Boolean(config?.vaultApi) &&
    (emptyCloudState === "transfer" || emptyCloudState === "browser-password");
  const needsBrowserCode =
    emptyCloudState === "browser-verification" ||
    emptyCloudState === "active-browser-verification";
  const signOutModal = (
    <SignOutDialog
      prompt={signOutPrompt}
      busy={busy}
      onChoose={(mode) => void handleConfirmSignOut(mode)}
      onCancel={() => {
        setSignOutPrompt(null);
      }}
    />
  );

  if (stateName !== "unlocked" || !status || !("state" in status)) {
    return (
      <>
        <VaultAuthShell
          stateName={
            stateName === "empty" || stateName === "locked"
              ? stateName
              : undefined
          }
          hasRecoveryKey={
            status && "state" in status && status.state === "locked"
              ? status.hasRecoveryKey
              : undefined
          }
          setup={setup}
          transfer={transfer}
          browserPasswordSignIn={emptyCloudState === "browser-password"}
          onBrowserSignInRetry={() =>
            setAccessRevision((revision) => revision + 1)
          }
          freshSignInNeeded={emptyCloudState === "fresh-sign-in-needed"}
          showSignInEntry={!sessionId}
          trustedBrowserEmail={
            status && "trustedBrowserEmail" in status
              ? status.trustedBrowserEmail
              : undefined
          }
          trustedBrowserEmails={
            status && "trustedBrowserEmails" in status
              ? status.trustedBrowserEmails
              : undefined
          }
          browserSignInFailed={emptyCloudState === "browser-sign-in-failed"}
          showDeviceRecovery={
            !config?.browserSignIn || emptyCloudState === "emergency-recovery"
          }
          emergencyDeviceRecovery={emptyCloudState === "emergency-recovery"}
          {...(needsBrowserCode && accounts
            ? {
                onVerifyBrowser: async (code: string) => {
                  try {
                    if (emptyCloudState === "browser-verification")
                      await accounts.prepareVaultBrowser(sessionId, code);
                    else await accounts.verifyAuthenticator(sessionId, code);
                    setEmptyCloudState("loading");
                    setSetupNote("Checking your vault…");
                    setAccessRevision((revision) => revision + 1);
                  } catch (cause) {
                    if (
                      cause instanceof EnrollmentError &&
                      cause.code === "recent_sign_in_required"
                    ) {
                      setSetupNote("Verify your email again to continue.");
                      setEmptyCloudState("fresh-sign-in-needed");
                      return;
                    }
                    throw cause;
                  }
                },
              }
            : {})}
          setupNote={setupNote}
          checkingBrowser={Boolean(
            sessionId && emptyCloudState === "loading" && config?.vaultApi,
          )}
          canPairBrowser={Boolean(
            config?.deviceSessions && !config?.browserSignIn,
          )}
          needsBrowserApproval={emptyCloudState === "approval-needed"}
          {...(emptyCloudState === "continue-browser"
            ? { onContinueBrowser: continueOnBrowser }
            : {})}
          hasVaultApi={Boolean(config?.vaultApi)}
          inlineSignIn={Boolean(config?.inlineSignIn)}
          accountEmail={
            accountEmail ??
            (status && "state" in status && status.state === "locked"
              ? status.email
              : undefined)
          }
          offlineSession={offlineSession}
          {...(accounts
            ? {
                onStartEmailSignIn: async (email: string) => {
                  const allowed = await safariEnsureOriginPermission(
                    config?.turnstileVerifyUrl,
                  );
                  if (!allowed) {
                    throw new EmailAuthError(
                      "SafariSiteAccessRequiredException",
                      "Allow PassLuma on passluma.com in Safari Settings to complete security verification.",
                    );
                  }
                  return accounts.startInlineSignIn(email);
                },
                onVerifyEmailCode: async (challenge, code) => {
                  const signedIn = await accounts.completeInlineSignIn(
                    challenge,
                    code,
                  );
                  setSessionId(signedIn.sessionId);
                  setAccountEmail(signedIn.email);
                  setOfflineSession(false);

                  setError("");
                  setAccessRevision((revision) => revision + 1);
                },
                ...(signup
                  ? {
                      onConfirmSignupCode: async (
                        email: string,
                        code: string,
                      ) => {
                        const confirmation = await signup.confirm(email, code);
                        if (!confirmation)
                          throw new Error("Signup session unavailable");
                        const signedIn = await accounts.continueSignup(
                          email,
                          confirmation,
                        );
                        setSessionId(signedIn.sessionId);
                        setAccountEmail(signedIn.email);
                        setOfflineSession(false);

                        setError("");
                        setAccessRevision((revision) => revision + 1);
                      },
                      onResendSignupCode: (email: string) =>
                        signup.resend(email),
                    }
                  : {}),
                onSignOut: () => void logOut(),
              }
            : {})}
          sessionId={sessionId}
          busy={busy}
          error={error}
          onUnlockSuccess={(next) => {
            if (accounts) {
              setStatus(undefined);
              setAccessRevision((revision) => revision + 1);
            } else {
              applyUnlocked(next);
            }
            if (!applyHashRoute(window.location.hash)) setSection("all");
          }}
          onStateChange={(next) => {
            setStatus(next);
            setAccessRevision((revision) => revision + 1);
          }}
          setBusy={setBusy}
          setError={setError}
        />
      {featureFlags.sharingCenter && (
        <ShareItemsModal
          open={Boolean(sharePickerTab)}
          initialTab={sharePickerTab ?? "logins"}
          items={vaultItems}
          onClose={() => setSharePickerTab(undefined)}
          onNext={openShareForItems}
        />
      )}
      {signOutModal}
      </>
    );
  }

  if (loadingLogins && !listError && !firstSyncError) {
    return (
      <>
        <PassLumaLoader
          fullScreen
          label={
            needsFirstSync
              ? "Syncing your encrypted vault…"
              : "Opening your vault…"
          }
        />
        {signOutModal}
      </>
    );
  }

  const unlockedStatus = status as VaultUnlockedStatus;

  function openUniversalItem(item: DecryptedUniversalItem) {
    setSearchOpen(false);
    setSelectedCollection(undefined);
    setSelectedCollectionId(undefined);
    const type = getVaultRecordType(item.plaintext) as VaultItemType;
    const category = vaultItemCategory(type);
    if (category === "logins") {
      setFocusedTypedItemId(undefined);
      setNavSection("all");
      useVaultUiStore.getState().setHostnameFilter("");
      selectItem(item.itemId);
      return;
    }
    selectItem(undefined);
    setFocusedTypedItemId(item.itemId);
    setNavSection(category);
  }

  function openSearchResult(result: UniversalSearchResult) {
    setSearchOpen(false);
    setSelectedCollection(undefined);
    if (result.group === "collections") {
      selectItem(undefined);
      setFocusedTypedItemId(undefined);
      setSelectedCollectionId(result.itemId);
      setNavSection("collections");
      return;
    }
    if (result.group === "logins") {
      setSelectedCollectionId(undefined);
      setFocusedTypedItemId(undefined);
      setNavSection("all");
      useVaultUiStore.getState().setHostnameFilter("");
      selectItem(result.itemId);
      return;
    }
    selectItem(undefined);
    setSelectedCollectionId(undefined);
    setFocusedTypedItemId(result.itemId);
    setNavSection(result.group);
  }

  async function lockNow() {
    await requestVault({ action: "lock" }).then(
      (result) => {
        clearSecretsFromView();
        if ("error" in result) {
          setError(result.error);
        } else if ("state" in result) {
          setStatus(result);
        }
        setAccessRevision((revision) => revision + 1);
      },
      () => setError("Couldn’t reach the vault."),
    );
  }

  const showCloudSyncSummary = Boolean(
    config?.vaultSync &&
      unlockedStatus.vaultMode === "cloud" &&
      (navSection === "all" ||
        navSection === "passkeys" ||
        navSection === "payments" ||
        navSection === "notes" ||
        navSection === "personal" ||
        navSection === "ids" ||
        navSection === "favorites" ||
        navSection === "collections"),
  );

  return (
    <RichIconsProvider value={prefs.showRichIcons}>
      <div className="h-dvh flex flex-col lg:flex-row bg-bg text-fg overflow-hidden">
      <header className="flex lg:hidden items-center justify-between gap-3 border-b border-border-subtle bg-rail px-4 py-3">
        <div className="flex items-center gap-2.5">
          <PassLumaMark size={26} />
          <h1 className="text-base font-medium text-heading m-0">PassLuma</h1>
        </div>
        <div className="flex items-center gap-2">
          <Button
            size="icon"
            variant="ghost"
            aria-label="Search vault"
            onClick={openSearch}
          >
            <Search aria-hidden="true" />
          </Button>
          <Button size="sm" variant="neutral" onClick={() => void lockNow()}>
            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            Lock vault
          </Button>
          <Button
            size="icon"
            variant="ghost"
            aria-label={mobileNavOpen ? "Close navigation" : "Open navigation"}
            aria-expanded={mobileNavOpen}
            onClick={() => setMobileNavOpen(!mobileNavOpen)}
          >
            {mobileNavOpen ? (
              <X className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Menu className="h-4 w-4" aria-hidden="true" />
            )}
          </Button>
        </div>
      </header>

      <VaultSidebar
        section={navSection}
        unreadCount={inbox?.entries.filter((entry) => !entry.read).length ?? 0}
        sharingPendingCount={sharingPendingCount}
        featureFlags={featureFlags}
        collections={vaultCollections}
        legacyCollections={legacyCollections}
        selectedCollectionId={
          navSection === "collections" ? selectedCollectionId : undefined
        }
        selectedLegacyCollection={collectionFilter}
        onSelectCollection={(collectionId) => {
          selectItem(undefined);
          setSelectedCollection(undefined);
          setSelectedCollectionId(collectionId);
          setFocusedTypedItemId(undefined);
          setSearchOpen(false);
          setNavSection("collections");
          setMobileNavOpen(false);
        }}
        onSelectLegacyCollection={(name) => {
          selectItem(undefined);
          setSelectedCollectionId(undefined);
          setFocusedTypedItemId(undefined);
          setSearchOpen(false);
          setNavSection("all");
          setSelectedCollection(name);
          setMobileNavOpen(false);
        }}
        onCreateCollection={() => {
          selectItem(undefined);
          setSelectedCollection(undefined);
          setSelectedCollectionId(undefined);
          setFocusedTypedItemId(undefined);
          setSearchOpen(false);
          setNavSection("collections");
          setCreateCollectionOpen(true);
          setMobileNavOpen(false);
        }}
        {...(featureFlags.sharingCenter
          ? { onShareCollection: openShareForCollection }
          : {})}
        onEditCollection={(col) =>
          setSidebarCollectionEdit({
            kind: "v2",
            collection: col,
            title: col.plaintext.title,
          })
        }
        onDeleteCollection={(col) =>
          setSidebarCollectionDelete({ kind: "v2", collection: col })
        }
        onEditLegacyCollection={(name) =>
          setSidebarCollectionEdit({ kind: "legacy", name, title: name })
        }
        onDeleteLegacyCollection={(name) =>
          setSidebarCollectionDelete({ kind: "legacy", name })
        }
        mobileOpen={mobileNavOpen}
        email={accountEmail ?? unlockedStatus.email}
        cloud={unlockedStatus.vaultMode === "cloud"}
        onNavigate={(section: VaultNavSection) => {
          if (navSection !== section || collectionFilter) selectItem(undefined);
          setSelectedCollection(undefined);
          setSelectedCollectionId(undefined);
          setFocusedTypedItemId(undefined);
          setSearchOpen(false);
          setNavSection(section);
          setMobileNavOpen(false);
        }}
        onOpenAccountSettings={() => {
          selectItem(undefined);
          setSelectedCollection(undefined);
          setSelectedCollectionId(undefined);
          setFocusedTypedItemId(undefined);
          setSearchOpen(false);
          setSettingsTab("account");
          setNavSection("settings");
          setMobileNavOpen(false);
        }}
        onExportData={() => {
          selectItem(undefined);
          setSelectedCollection(undefined);
          setSelectedCollectionId(undefined);
          setFocusedTypedItemId(undefined);
          setSearchOpen(false);
          setSettingsTab("backup");
          setNavSection("settings");
          setMobileNavOpen(false);
        }}
        onSearch={openSearch}
        onLogout={() => void logOut()}
      />

      <main
        className="flex-1 min-w-0 min-h-0 flex flex-col overflow-y-auto"
        onClick={() => {
          if (mobileNavOpen) setMobileNavOpen(false);
        }}
      >
        <span role="status" className="sr-only">
          Vault unlocked.
        </span>

        {showCloudSyncSummary && syncStatus && (
          <VaultSyncSummary
            status={syncStatus}
            suppressAttention={Boolean(firstSyncError)}
          />
        )}

        {navSection === "all" && (
          <div className="flex flex-1 min-h-0 flex-col">
            <CredentialWorkspace
              items={items}
              vaultCollections={vaultCollections}
              legacyCollections={legacyCollections}
              health={healthReport}
              loading={loadingLogins}
              loadError={listError || firstSyncError}
              onRetry={() => {
                if (firstSyncError) {
                  void requestVault({ action: "sync-now" }).catch(() => {});
                } else {
                  setItemsReady(false);
                  void refreshItems();
                }
              }}
              collectionFilter={collectionFilter}
              filter="all"
              busy={busy}
              clipboardClearSeconds={prefs.clipboardClearSeconds}
              draftPassword={draftPassword}
              draftLogin={draftLogin}
              onClearDraftPassword={() => {
                setDraftPassword(undefined);
                setDraftLogin(undefined);
              }}
              onImport={openCsvImport}
              onAttachmentsChanged={async () => {
                await refreshItems();
              }}
              {...(featureFlags.sharingCenter
                ? {
                    onShareItem: openShareForItem,
                    onOpenSharePicker: () => setSharePickerTab("logins"),
                  }
                : {})}
              onOpenPasswordHealth={(filter = "all") => {
                setHealthInitialFilter(filter);
                setNavSection("health");
                writeSectionHash("health");
              }}
              onSave={async (itemId, plaintext, editToken) => {
                setBusy(true);
                setError("");

                const prevIds = new Set(items.map((item) => item.itemId));
                try {
                  const res = await requestVault({
                    action: "save-item",
                    ...(itemId ? { itemId } : {}),
                    ...(editToken ? { editToken } : {}),
                    plaintext,
                  });
                  if ("error" in res) {
                    setError(res.error);
                    return undefined;
                  }
                  if ("state" in res && res.state === "unlocked") {
                    setStatus(res);
                    const refreshed = await refreshItems();
                    const savedId =
                      itemId ??
                      refreshed.find((entry) => !prevIds.has(entry.itemId))
                        ?.itemId;
                    if (res.historyWarning)
                      setError(
                        "Login saved. The previous password couldn’t be added to history.",
                      );
                    else showNotice("Login saved.");
                    return { itemId: savedId };
                  }
                  return undefined;
                } catch {
                  setError("Couldn’t save the login. Try again.");
                  return undefined;
                } finally {
                  setBusy(false);
                }
              }}
              onDelete={async (itemId, editToken) => {
                setBusy(true);
                setError("");

                try {
                  const res = await requestVault({
                    action: "delete-item",
                    itemId,
                    editToken,
                  });
                  if ("error" in res) {
                    setError(res.error);
                    return false;
                  }
                  if ("state" in res && res.state === "unlocked") {
                    setStatus(res);
                    await refreshItems();
                    selectItem(undefined);
                    showNotice("Login deleted.");
                    return true;
                  }
                  setError("Couldn’t delete the login. Try again.");
                  return false;
                } catch {
                  setError(
                    "Couldn’t confirm deletion. Refresh your vault before trying again.",
                  );
                  return false;
                } finally {
                  setBusy(false);
                }
              }}
              onDuplicate={async (item) => {
                setBusy(true);
                setError("");

                try {
                  const res = await requestVault({
                    action: "change-vault-item",
                    operation: "duplicate",
                    itemId: item.itemId,
                    editToken: item.editToken,
                  });
                  if ("error" in res) {
                    setError(res.error);
                    return;
                  }
                  await refreshItems();
                  showNotice("Login duplicated.");
                } catch {
                  setError("Couldn’t duplicate the login. Try again.");
                } finally {
                  setBusy(false);
                }
              }}
              onBulkAddCollection={async (targets, collectionId) => {
                setBusy(true);
                setError("");

                try {
                  const res = await requestVault({
                    action: "bulk-change-vault-items",
                    operation: "add-collection",
                    collectionId,
                    targets: targets.map((t) => ({
                      itemId: t.itemId,
                      editToken: t.editToken,
                    })),
                  });
                  if ("error" in res) {
                    setError(res.error);
                    return;
                  }
                  await refreshItems();
                  showNotice(
                    `Added ${targets.length} ${targets.length === 1 ? "login" : "logins"} to collection.`,
                  );
                } catch {
                  setError("Couldn’t update collections. Try again.");
                } finally {
                  setBusy(false);
                }
              }}
            />
          </div>
        )}

        {navSection === "passkeys" && (
          <PasskeysWorkspace
            vaultItems={vaultItems}
            loading={!itemsReady}
            loadError={listError || firstSyncError}
            {...(focusedTypedItemId
              ? { initialSelectedItemId: focusedTypedItemId }
              : {})}
            onConsumedInitialSelection={() => setFocusedTypedItemId(undefined)}
            onRefresh={async () => {
              await refreshItems();
            }}
            passkeysEnabled={prefs.passkeysEnabled}
            onOpenSettings={() => {
              setSettingsTab("general");
              setNavSection("settings");
            }}
          />
        )}

        {navSection === "payments" && (
          <PaymentsWorkspace
            vaultItems={vaultItems}
            collections={vaultCollections}
            loading={!itemsReady}
            loadError={listError || firstSyncError}
            {...(focusedTypedItemId
              ? { initialSelectedItemId: focusedTypedItemId }
              : {})}
            onConsumedInitialSelection={() => setFocusedTypedItemId(undefined)}
            onRefresh={async () => {
              await refreshItems();
            }}
            clipboardClearSeconds={prefs.clipboardClearSeconds}
          />
        )}

        {navSection === "notes" && (
          <SecureNotes
            vaultItems={vaultItems}
            collections={vaultCollections}
            loading={!itemsReady}
            loadError={listError || firstSyncError}
            {...(focusedTypedItemId
              ? { initialSelectedItemId: focusedTypedItemId }
              : {})}
            onConsumedInitialSelection={() => setFocusedTypedItemId(undefined)}
            onRefresh={async () => {
              await refreshItems();
            }}
            clipboardClearSeconds={prefs.clipboardClearSeconds}
            {...(sessionId ? { sessionId } : {})}
            fileAttachmentsEnabled={featureFlags.fileAttachments}
            {...(featureFlags.sharingCenter
              ? {
                  onShareItem: openShareForItem,
                  onOpenSharePicker: () => setSharePickerTab("notes"),
                }
              : {})}
          />
        )}

        {navSection === "personal" && (
          <PersonalInfoWorkspace
            vaultItems={vaultItems}
            collections={vaultCollections}
            loading={!itemsReady}
            loadError={listError || firstSyncError}
            {...(focusedTypedItemId
              ? { initialSelectedItemId: focusedTypedItemId }
              : {})}
            onConsumedInitialSelection={() => setFocusedTypedItemId(undefined)}
            onRefresh={async () => {
              await refreshItems();
            }}
            clipboardClearSeconds={prefs.clipboardClearSeconds}
            {...(sessionId ? { sessionId } : {})}
            fileAttachmentsEnabled={featureFlags.fileAttachments}
          />
        )}

        {navSection === "ids" && (
          <IdsWorkspace
            vaultItems={vaultItems}
            collections={vaultCollections}
            loading={!itemsReady}
            loadError={listError || firstSyncError}
            {...(focusedTypedItemId
              ? { initialSelectedItemId: focusedTypedItemId }
              : {})}
            onConsumedInitialSelection={() => setFocusedTypedItemId(undefined)}
            onRefresh={async () => {
              await refreshItems();
            }}
            clipboardClearSeconds={prefs.clipboardClearSeconds}
            {...(sessionId ? { sessionId } : {})}
            fileAttachmentsEnabled={featureFlags.fileAttachments}
          />
        )}

        {navSection === "sharing" && featureFlags.sharingCenter && (
          <SharingCenter
            {...(sharingSessionId ? { sessionId: sharingSessionId } : {})}
            vaultItems={vaultItems}
            clipboardClearSeconds={prefs.clipboardClearSeconds}
            {...(shareDraftItemIds?.length
              ? { initialShareItemIds: shareDraftItemIds }
              : {})}
            onConsumeInitialShareItem={() => setShareDraftItemIds(undefined)}
            onPendingCountChange={(count) => {
              setSharingPendingCount((prev) => {
                if (prev !== count) {
                  void refreshItems(true);
                }
                return count;
              });
            }}
          />
        )}

        {navSection === "favorites" && (
          <FavoritesWorkspace
            vaultItems={vaultItems}
            collections={vaultCollections}
            loading={loadingLogins}
            loadError={listError || firstSyncError}
            onOpenItem={openUniversalItem}
            onRefresh={async () => {
              await refreshItems();
            }}
          />
        )}

        {navSection === "collections" && (
          <CollectionsWorkspace
            collections={vaultCollections}
            vaultItems={vaultItems}
            {...(selectedCollectionId ? { selectedCollectionId } : {})}
            createModalOpen={createCollectionOpen}
            onCloseCreateModal={() => setCreateCollectionOpen(false)}
            onOpenCreateModal={() => setCreateCollectionOpen(true)}
            onSelectCollection={setSelectedCollectionId}
            onOpenItem={openUniversalItem}
            {...(featureFlags.sharingCenter
              ? { onShareCollection: openShareForCollection }
              : {})}
            onRefresh={async () => {
              await refreshItems();
            }}
          />
        )}

        {navSection === "notifications" && (
          <NotificationsPanel
            inbox={inbox}
            items={vaultItems}
            loading={!itemsReady}
            loadError={listError}
            onOpenSync={() => {
              setSettingsTab("backup");
              setNavSection("settings");
            }}
            {...(featureFlags.sharingCenter
              ? { onOpenSharing: () => setNavSection("sharing") }
              : {})}
            onOpenItem={openUniversalItem}
            onRefresh={() => {
              setFeedRetry(value => value + 1);
              return refreshItems();
            }}
            onChange={async (scope, change) => {
              const response = await requestVault({
                action: "change-notification",
                scope,
                change,
              });
              if (!("notificationChanged" in response)) {
                throw new Error(
                  "error" in response ? response.error : "Unlock your vault to update notifications.",
                );
              }
              await refreshItems();
            }}
          />
        )}

        {navSection === "health" && (
          <PasswordHealthPanel
            items={items}
            report={healthReport}
            busy={busy}
            breachChecksEnabled={prefs.breachChecksEnabled}
            breachesCheckedAt={breachesCheckedAt}
            initialFilter={healthInitialFilter}
            onEditItem={(itemId) => {
              setSelectedCollection(undefined);
              writeSectionHash("all");
              startEdit(itemId);
            }}
            onCreateFirst={() => {
              writeSectionHash("all");
              startCreate();
            }}
          />
        )}

        {navSection === "generator" && (
          <section
            aria-label="Password Generator"
            className="w-full py-2"
          >
            <VaultPasswordGenerator
              onCopyPassword={(pw) =>
                copyWithAutoClear(pw, prefs.clipboardClearSeconds, true)
              }
              onUsePassword={(pw) => {
                setDraftPassword(pw);
                writeSectionHash("all");
                startCreate();
              }}
            />
          </section>
        )}

        {navSection === "settings" && (
          <VaultSettingsPanel
            accounts={accounts}
            sessionId={sessionId}
            accountEmail={accountEmail}
            offlineSession={offlineSession}
            canRetryConnection={canRetryConnection}
            status={unlockedStatus}
            items={items}
            vaultItems={vaultItems}
            collections={vaultCollections}
            prefs={prefs}
            onUpdatePrefs={handleUpdatePrefs}
            hasVaultApi={Boolean(config?.vaultApi)}
            busy={busy}
            setBusy={setBusy}
            onStatusUpdate={applyUnlocked}
            onItemsChanged={async () => {
              await refreshItems();
            }}
            onLogout={() => void logOut()}
            onRetryConnection={() =>
              setAccessRevision((revision) => revision + 1)
            }
            onError={setError}
            onNotice={showNotice}
          />
        )}
      </main>
      {searchOpen && (
        <VaultSearch
          vaultItems={vaultItems}
          collections={vaultCollections}
          loading={loadingLogins}
          loadError={listError || firstSyncError}
          editing={editorMode === "edit"}
          busy={busy}
          onClose={() => setSearchOpen(false)}
          onOpenResult={openSearchResult}
        />
      )}
      {sidebarCollectionEdit && (
        <ModalDialog
          open
          dismissible={!busy}
          title="Edit collection"
          onClose={() => setSidebarCollectionEdit(undefined)}
        >
          <form
            className="space-y-4"
            onSubmit={(event) => {
              event.preventDefault();
              const trimmed = sidebarCollectionEdit.title.trim();
              if (!trimmed || busy) return;
              const target = sidebarCollectionEdit;
              void (async () => {
                setBusy(true);
                try {
                  if (target.kind === "v2") {
                    const res = await requestVault({
                      action: "save-collection",
                      target: {
                        itemId: target.collection.itemId,
                        editToken: target.collection.editToken,
                      },
                      title: trimmed,
                      ...(target.collection.plaintext.description
                        ? { description: target.collection.plaintext.description }
                        : {}),
                    });
                    if ("error" in res) {
                      setError(res.error);
                      return;
                    }
                  } else {
                    const oldLower = target.name.trim().toLowerCase();
                    const matching = items.filter((it) =>
                      it.plaintext.collections?.some(
                        (c) => c.trim().toLowerCase() === oldLower,
                      ),
                    );
                    for (const it of matching) {
                      const nextCols = Array.from(
                        new Set(
                          (it.plaintext.collections ?? []).map((c) =>
                            c.trim().toLowerCase() === oldLower ? trimmed : c,
                          ),
                        ),
                      );
                      const res = await requestVault({
                        action: "save-item",
                        itemId: it.itemId,
                        editToken: it.editToken,
                        plaintext: { ...it.plaintext, collections: nextCols },
                      });
                      if ("error" in res) {
                        setError(res.error);
                        return;
                      }
                    }
                    if (selectedCollection === target.name) {
                      setSelectedCollection(trimmed);
                    }
                  }
                  setSidebarCollectionEdit(undefined);
                  showNotice("Collection renamed.");
                  await refreshItems();
                } finally {
                  setBusy(false);
                }
              })();
            }}
          >
            <FloatingLabelInput
              id="sidebar-collection-rename"
              label="Collection name"
              required
              autoFocus
              maxLength={128}
              disabled={busy}
              value={sidebarCollectionEdit.title}
              onChange={(e) =>
                setSidebarCollectionEdit((prev) =>
                  prev ? { ...prev, title: e.target.value } : undefined,
                )
              }
            />
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                disabled={busy}
                onClick={() => setSidebarCollectionEdit(undefined)}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant="primary"
                disabled={busy || !sidebarCollectionEdit.title.trim()}
              >
                Save
              </Button>
            </div>
          </form>
        </ModalDialog>
      )}
      {sidebarCollectionDelete && (
        <ModalDialog
          open
          dismissible={!busy}
          title="Delete collection?"
          description="This will permanently delete the collection from your Vault. We won't delete any of the items inside this collection."
          onClose={() => setSidebarCollectionDelete(undefined)}
        >
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setSidebarCollectionDelete(undefined)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy}
              onClick={() => {
                const target = sidebarCollectionDelete;
                void (async () => {
                  setBusy(true);
                  try {
                    if (target.kind === "v2") {
                      const res = await requestVault({
                        action: "delete-collection",
                        itemId: target.collection.itemId,
                        editToken: target.collection.editToken,
                      });
                      if ("error" in res) {
                        setError(res.error);
                        return;
                      }
                      if (selectedCollectionId === target.collection.itemId) {
                        setSelectedCollectionId(undefined);
                      }
                    } else {
                      const targetLower = target.name.trim().toLowerCase();
                      const matching = items.filter((it) =>
                        it.plaintext.collections?.some(
                          (c) => c.trim().toLowerCase() === targetLower,
                        ),
                      );
                      for (const it of matching) {
                        const nextCols = (it.plaintext.collections ?? []).filter(
                          (c) => c.trim().toLowerCase() !== targetLower,
                        );
                        const { collections: _removed, ...rest } = it.plaintext;
                        void _removed;
                        const res = await requestVault({
                          action: "save-item",
                          itemId: it.itemId,
                          editToken: it.editToken,
                          plaintext:
                            nextCols.length > 0
                              ? { ...rest, collections: nextCols }
                              : rest,
                        });
                        if ("error" in res) {
                          setError(res.error);
                          return;
                        }
                      }
                      if (selectedCollection === target.name) {
                        setSelectedCollection(undefined);
                      }
                    }
                    setSidebarCollectionDelete(undefined);
                    showNotice("Collection deleted. All vault items were kept.");
                    await refreshItems();
                  } finally {
                    setBusy(false);
                  }
                })();
              }}
            >
              Delete
            </Button>
          </div>
        </ModalDialog>
      )}
      {featureFlags.sharingCenter && (
        <ShareItemsModal
          open={Boolean(sharePickerTab)}
          initialTab={sharePickerTab ?? "logins"}
          items={vaultItems}
          onClose={() => setSharePickerTab(undefined)}
          onNext={openShareForItems}
        />
      )}
      {signOutModal}
      </div>
    </RichIconsProvider>
  );
}

createRoot(document.getElementById("root")!).render(
  <ExtensionErrorBoundary>
    <ActionToastViewport>
      <Vault />
    </ActionToastViewport>
  </ExtensionErrorBoundary>,
);
