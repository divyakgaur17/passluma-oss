import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  Building2,
  CreditCard,
  FileText,
  Globe,
  Home,
  IdCard,
  KeyRound,
  Lock,
  Mail,
  MapPin,
  PanelLeft,
  Phone,
  Plus,
  Search,
  Settings,
  ShieldCheck,
  Sparkles,
  UserCheck,
  UserRound,
  Users,
  Wifi,
  X,
} from "lucide-react";
import {
  browserEnrollmentMaterial,
  browserEnrollmentMessage,
  toBase64Url,
  utf8Bytes,
  validateKdfParams,
  validateVaultId,
  type CollectionRecordPlaintext,
  type CredentialRecordPlaintext,
  type VaultAttachmentRefV1,
  type VaultItemPlaintext,
} from "@passluma/crypto";
import {
  analyzePasswordHealth,
  checkVaultPasswordBreaches,
  isValidTotpSetup,
  parseCredentialCsv,
} from "@passluma/vault-core";
import {
  RichIconsProvider,
  SiteAvatar,
  VaultItemIcon,
  getSecureNoteColorHex,
} from "@passluma/ui";
import {
  DesktopApiClient,
  DesktopApiError,
  buildInitializeVaultPayload,
  refreshDesktopSession,
  startEmailOtpSignIn,
  verifyEmailOtpSignIn,
  type CloudVaultMetadata,
  type DesktopShareRecord,
  type EmailOtpChallenge,
  type StoredOnlineSession,
} from "./lib/api-client";
import { cognitoIssuer, loadDesktopConfig } from "./lib/desktop-config";
import {
  entryMatchesSection,
  entrySubtitle,
  entryTitle,
  getPersonalSubtype,
  groupVaultEntries,
  isItemProtected,
  type DesktopNavSection,
  type NewItemDraftSpec,
} from "./lib/desktop-helpers";
import {
  deleteDesktopDPoPKeys,
  getOrCreateDesktopDPoPKeyPair,
  type DesktopDPoPKeyPair,
} from "./lib/dpop";
import { getDesktopNative, type BiometricsStatus } from "./lib/native-bridge";
import {
  DesktopSyncHubClient,
  runDesktopSyncCycle,
  type SyncHubConnectionState,
} from "./lib/sync-engine";
import {
  buildDesktopAutofillCatalogJson,
  createDesktopSyncStorage,
  deleteEncryptedVaultItem,
  loadDecryptedVaultData,
  loadStoredVaultMetadata,
  ownerStorageKey,
  saveCloudVaultMetadata,
  saveEncryptedVaultItem,
  unlockVaultWithBiometrics,
  unlockVaultWithMasterPassword,
  type DesktopVaultCollection,
  type DesktopVaultEntry,
  type UnlockedDesktopVault,
} from "./lib/vault-service";
import {
  downloadAndSaveDesktopAttachment,
  uploadDesktopAttachment,
} from "./lib/attachments";
import {
  isQrPairingExpired,
  parseQrPairingUri,
  type ParsedQrPairingPayload,
} from "./lib/qr-pairing";
import { ItemDetailPane } from "./components/ItemDetailPane";
import { ItemEditorModal } from "./components/ItemEditorModal";
import { NewItemModal } from "./components/NewItemModal";
import { QuickAccessModal } from "./components/QuickAccessModal";
import { SettingsModal } from "./components/SettingsModal";
import {
  AuthenticatorView,
  ForYouView,
  PasswordGeneratorView,
  PasswordHealthView,
  SharingCenterView,
} from "./components/ToolsViews";
import {
  BiometricsOnboardingScreen,
  UnlockScreen,
  type AuthStep,
} from "./components/UnlockScreen";
import { VaultLoadingOverlay } from "./components/VaultLoadingOverlay";

import { isCurrentShare, type DesktopOutgoingShare } from "./lib/api-client";
import { readSharedItem, prepareAcceptance, saveAccess } from "./lib/sharing";

const emptyHints: Record<string, string> = {
  logins: "Save a username and password to sign in to a website or app.",
  passkeys:
    "Create a passkey on a supported website to sign in without a password.",
  payments: "Save cards and bank accounts for faster checkout.",
  notes: "Keep private notes and recovery codes in your vault.",
  personal: "Save names, addresses and contact details for forms.",
  ids: "Store a passport, driver’s license or other ID.",
  wifi: "Save a network name and its Wi-Fi password.",
};

import {
  fromBase64Url,
  MAX_PIN_ATTEMPTS,
  unwrapVaultKeyWithPin,
  wrapVaultKeyWithPin,
  type PinWrappedBlob,
  exportEncryptedBackup,
  importEncryptedBackup,
  isVaultItemRecord,
} from "@passluma/crypto";
import { buildZipArchive, exportVaultCsvFiles } from "@passluma/vault-core";
import { updateAccountKey } from "./lib/account";
import { saveExport } from "./lib/native-bridge";

const SESSION_KEY = "passluma.desktop.online-session.v1";
const BIO_ONBOARDED_KEY = "passluma.desktop.bio-onboarded.v1";

export function App() {
  const native = useMemo(() => getDesktopNative(), []);
  const config = useMemo(() => loadDesktopConfig(), []);

  const [booting, setBooting] = useState(true);
  const [biometrics, setBiometrics] = useState<BiometricsStatus>({
    available: false,
    biometryType: "none",
    watchAvailable: false,
    secureEnclaveAvailable: false,
  });
  const [biometricsEnrolled, setBiometricsEnrolled] = useState(false);
  const [showBioOnboarding, setShowBioOnboarding] = useState(false);
  const [securityCheckActive, setSecurityCheckActive] = useState(false);
  const [dpopKeyPair, setDpopKeyPair] = useState<DesktopDPoPKeyPair | null>(
    null,
  );
  const [onlineSession, setOnlineSession] =
    useState<StoredOnlineSession | null>(null);
  const [otpChallenge, setOtpChallenge] = useState<EmailOtpChallenge | null>(
    null,
  );
  const [needsVaultSetup, setNeedsVaultSetup] = useState(false);
  const [requireEnrollTotp, setRequireEnrollTotp] = useState(false);
  const [unlocked, setUnlocked] = useState<UnlockedDesktopVault | null>(null);
  const [entries, setEntries] = useState<DesktopVaultEntry[]>([]);
  const [collections, setCollections] = useState<DesktopVaultCollection[]>([]);

  // 2-column navigation & view state
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [activeSection, setActiveSection] = useState<DesktopNavSection>("all");
  const [detailEntryId, setDetailEntryId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState("");

  // Centered macOS modals
  const [newItemModalOpen, setNewItemModalOpen] = useState(false);
  const [editorOpen, setEditorOpen] = useState(false);
  const [draftSpec, setDraftSpec] = useState<NewItemDraftSpec | null>(null);
  const [editingEntry, setEditingEntry] = useState<DesktopVaultEntry | null>(
    null,
  );
  const vaultSession = useRef<UnlockedDesktopVault | null>(null);
  vaultSession.current = unlocked;
  const pinInFlight = useRef(false);
  const [bioRecovery, setBioRecovery] = useState(false);
  const [pinEnabled, setPinEnabled] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [quickAccessOpen, setQuickAccessOpen] = useState(false);
  const [newCollectionModalOpen, setNewCollectionModalOpen] = useState(false);
  const [newCollectionTitle, setNewCollectionTitle] = useState("");
  const [totpSetupEntry, setTotpSetupEntry] =
    useState<DesktopVaultEntry | null>(null);
  const [totpSetupCode, setTotpSetupCode] = useState("");
  const [totpSetupError, setTotpSetupError] = useState<string | null>(null);
  const [pendingQrPair, setPendingQrPair] =
    useState<ParsedQrPairingPayload | null>(null);
  const [qrPairBusy, setQrPairBusy] = useState(false);
  const [qrPairError, setQrPairError] = useState<string | null>(null);
  const [qrPairPassword, setQrPairPassword] = useState("");

  // Protected-item Touch ID / Master Password fallback modal
  const [protectedPromptEntry, setProtectedPromptEntry] =
    useState<DesktopVaultEntry | null>(null);
  const [protectedPassword, setProtectedPassword] = useState("");
  const [protectedError, setProtectedError] = useState<string | null>(null);

  const [busy, setBusy] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [lockReason, setLockReason] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [richIcons, setRichIcons] = useState(
    () => localStorage.getItem("richIcons") === "true",
  );
  const [lockOnExit, setLockOnExit] = useState(
    () => localStorage.getItem("lockOnExit") === "true",
  );
  const [universalClipboard, setUniversalClipboard] = useState(
    () => localStorage.getItem("universalClipboard") === "true",
  );
  const [autoLockOnSleep, setAutoLockOnSleep] = useState(
    () => localStorage.getItem("lockOnSleep") !== "false",
  );
  const [autoLockMinutes, setAutoLockMinutes] = useState(() => {
    const raw = localStorage.getItem("autoLockMinutesV2");
    if (raw === null) return 0;
    const value = Number(raw);
    return [0, 5, 15, 30, 60].includes(value) ? value : 0;
  });
  const [clipboardClearSeconds, setClipboardClearSeconds] = useState(() => {
    const value = Number(localStorage.getItem("clipboardSeconds"));
    return [15, 30, 60, 120, 300].includes(value) ? value : 30;
  });
  const [theme, setTheme] = useState<"system" | "light" | "dark">(() => {
    const value = localStorage.getItem("appearance");
    return value === "system" || value === "light" ? value : "dark";
  });
  const [syncState, setSyncState] =
    useState<SyncHubConnectionState>("disconnected");
  const [syncingVault, setSyncingVault] = useState(false);
  const [initialSyncDone, setInitialSyncDone] = useState(false);
  const [sharesLoaded, setSharesLoaded] = useState(false);
  const [breachCounts, setBreachCounts] = useState<Record<string, number>>({});
  const [breachBusy, setBreachBusy] = useState(false);
  const [sharingItemId, setSharingItemId] = useState("");
  const [incomingShares, setIncomingShares] = useState<DesktopShareRecord[]>(
    [],
  );
  const [outgoingShares, setOutgoingShares] = useState<DesktopOutgoingShare[]>(
    [],
  );

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const syncHubRef = useRef<DesktopSyncHubClient | null>(null);
  const syncRetryTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  );
  const syncRetryBackoffRef = useRef<number>(5_000);
  const lastFocusSyncAtRef = useRef<number>(0);
  const lastActivityRef = useRef<number>(Date.now());
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(
    undefined,
  );

  const activeOwner = useMemo(
    () =>
      onlineSession
        ? { issuer: cognitoIssuer(config), subject: onlineSession.subject }
        : null,
    [config, onlineSession],
  );

  const recoveryAccount = activeOwner
    ? "recovery:" + ownerStorageKey(activeOwner)
    : "";
  useEffect(() => {
    let active = true;
    setBioRecovery(false);
    if (recoveryAccount && native.isTauriRuntime())
      void native
        .biometricsHasVaultKey(recoveryAccount)
        .then((value) => {
          if (active) setBioRecovery(value);
        })
        .catch(() => {});
    return () => {
      active = false;
    };
  }, [recoveryAccount, native, biometricsEnrolled]);
  const pinAccount = activeOwner ? "pin:" + ownerStorageKey(activeOwner) : "";
  useEffect(() => {
    let active = true;
    setPinEnabled(false);
    if (pinAccount)
      void native
        .sessionStoreLoad(pinAccount)
        .then((value) => {
          if (!active || !value) return;
          const { blob } = JSON.parse(value);
          setPinEnabled(
            blob?.v === 2 &&
              Number.isInteger(blob.failedAttempts) &&
              blob.failedAttempts >= 0 &&
              blob.failedAttempts < MAX_PIN_ATTEMPTS,
          );
        })
        .catch(() => {});
    return () => {
      active = false;
    };
  }, [pinAccount, native]);

  const showToast = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current !== undefined) {
      clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = setTimeout(() => setToast(null), 2600);
  }, []);

  const lockVault = useCallback(
    (reason?: string) => {
      syncHubRef.current?.disconnect();
      if (syncRetryTimerRef.current !== undefined) {
        clearTimeout(syncRetryTimerRef.current);
        syncRetryTimerRef.current = undefined;
      }
      syncRetryBackoffRef.current = 5_000;
      vaultSession.current = null;
      setUnlocked(null);
      setInitialSyncDone(false);
      setSharesLoaded(false);
      setIncomingShares([]);
      setOutgoingShares([]);
      setSharingItemId("");
      setSearchQuery("");
      setEntries([]);
      setCollections([]);
      setDetailEntryId(null);
      setNewItemModalOpen(false);
      setEditorOpen(false);
      setDraftSpec(null);
      setSettingsOpen(false);
      setQuickAccessOpen(false);
      setEditingEntry(null);
      setProtectedPromptEntry(null);
      setProtectedPassword("");
      setProtectedError(null);
      setPendingQrPair(null);
      setQrPairError(null);
      setQrPairPassword("");
      setLockReason(reason ?? null);
      void native.writeSafariSyncState(false, null).catch(() => {});
      void native.clipboardClear(false).catch(() => {});
    },
    [native],
  );

  useEffect(() => {
    localStorage.setItem("richIcons", String(richIcons));
    localStorage.setItem("lockOnExit", String(lockOnExit));
    localStorage.setItem("lockOnSleep", String(autoLockOnSleep));
    localStorage.setItem("autoLockMinutesV2", String(autoLockMinutes));
    localStorage.setItem("clipboardSeconds", String(clipboardClearSeconds));
    localStorage.setItem("universalClipboard", String(universalClipboard));
    localStorage.setItem("appearance", theme);
  }, [
    autoLockMinutes,
    autoLockOnSleep,
    clipboardClearSeconds,
    theme,
    universalClipboard,
    lockOnExit,
    richIcons,
  ]);

  useEffect(() => {
    if (!unlocked || !lockOnExit) return;
    const lockOnHide = () => {
      if (document.hidden) lockVault("Locked when PassLuma was hidden.");
    };
    document.addEventListener("visibilitychange", lockOnHide);
    return () => document.removeEventListener("visibilitychange", lockOnHide);
  }, [lockOnExit, lockVault, unlocked]);

  // Color scheme preference
  useEffect(() => {
    const meta = document.querySelector('meta[name="color-scheme"]');
    const content = theme === "system" ? "light dark" : theme;
    meta?.setAttribute("content", content);
    document.documentElement.style.colorScheme = content;
  }, [theme]);

  // Initial bootstrap
  useEffect(() => {
    let mounted = true;
    void (async () => {
      try {
        const [bio, kp, savedSessionRaw] = await Promise.all([
          native.biometricsStatus().catch(() => ({
            available: false,
            biometryType: "none",
            watchAvailable: false,
            secureEnclaveAvailable: false,
          })),
          getOrCreateDesktopDPoPKeyPair(native).catch(() => null),
          native.sessionStoreLoad(SESSION_KEY).catch(() => null),
        ]);
        if (!mounted) return;
        setBiometrics(bio);
        setDpopKeyPair(kp);

        let parsedSession: StoredOnlineSession | null = null;
        if (savedSessionRaw) {
          try {
            parsedSession = JSON.parse(savedSessionRaw) as StoredOnlineSession;
          } catch {
            // Ignore malformed session
          }
        }
        setOnlineSession(parsedSession);

        if (parsedSession) {
          const owner = {
            issuer: cognitoIssuer(config),
            subject: parsedSession.subject,
          };
          const [, hasBio] = await Promise.all([
            loadStoredVaultMetadata(native, owner),
            native
              .biometricsHasVaultKey(ownerStorageKey(owner))
              .catch(() => false),
          ]);
          if (!mounted) return;
          setNeedsVaultSetup(false);
          setBiometricsEnrolled(hasBio);
        }
      } finally {
        if (mounted) setBooting(false);
      }
    })();
    return () => {
      mounted = false;
    };
  }, [config, native]);

  // macOS sleep / screen lock events
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void native
      .onSystemLock((reason) => {
        if (!autoLockOnSleep && reason !== "menu_bar_lock") return;
        const label =
          reason === "screen_locked"
            ? "Locked automatically when your Mac screen locked."
            : "Locked automatically when your Mac went to sleep.";
        lockVault(label);
      })
      .then((fn) => {
        unlisten = fn;
      });
    return () => {
      unlisten?.();
    };
  }, [autoLockOnSleep, lockVault, native]);

  // macOS Menu Bar & Cmd+Shift+L Quick Access
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void native
      .onQuickAccess(() => {
        if (unlocked) setQuickAccessOpen(true);
      })
      .then((fn) => {
        unlisten = fn;
      });
    return () => {
      unlisten?.();
    };
  }, [native, unlocked]);

  // Keep Safari Web Extension App Group sync state current while unlocked
  useEffect(() => {
    if (!unlocked) {
      void native.writeSafariSyncState(false, null).catch(() => {});
      return;
    }
    void native
      .writeSafariSyncState(true, onlineSession?.email ?? null)
      .catch(() => {});
  }, [native, onlineSession?.email, unlocked]);

  // Idle auto-lock timer (0 = stay unlocked until the app is quit)
  useEffect(() => {
    if (!unlocked || autoLockMinutes <= 0) return;
    lastActivityRef.current = Date.now();
    const touch = () => {
      lastActivityRef.current = Date.now();
    };
    window.addEventListener("pointerdown", touch);
    window.addEventListener("keydown", touch);
    window.addEventListener("focus", touch);
    const interval = setInterval(() => {
      if (Date.now() - lastActivityRef.current >= autoLockMinutes * 60_000) {
        lockVault("Locked automatically after inactivity.");
      }
    }, 15_000);
    return () => {
      window.removeEventListener("pointerdown", touch);
      window.removeEventListener("keydown", touch);
      window.removeEventListener("focus", touch);
      clearInterval(interval);
    };
  }, [autoLockMinutes, lockVault, unlocked]);

  // Desktop keyboard shortcuts (⌘K search, ⌘N new item, ⌘L lock, Escape back)
  useEffect(() => {
    if (!unlocked) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setDetailEntryId(null);
        searchInputRef.current?.focus();
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        setNewItemModalOpen(true);
      } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        lockVault();
      } else if (
        e.key === "Escape" &&
        detailEntryId &&
        !newItemModalOpen &&
        !editorOpen &&
        !settingsOpen &&
        !quickAccessOpen
      ) {
        setDetailEntryId(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    detailEntryId,
    editorOpen,
    lockVault,
    newItemModalOpen,
    quickAccessOpen,
    settingsOpen,
    unlocked,
  ]);

  const reloadVaultItems = useCallback(
    async (vault: UnlockedDesktopVault) => {
      const data = await loadDecryptedVaultData(native, vault);
      setEntries(data.entries);
      setCollections(data.collections);
      void native
        .syncAutofillCatalog(buildDesktopAutofillCatalogJson(data.entries))
        .catch(() => {});
    },
    [native],
  );

  const sessionRef = useRef<StoredOnlineSession | null>(null);
  sessionRef.current = onlineSession;
  const dpopKeyPairRef = useRef<DesktopDPoPKeyPair | null>(null);
  dpopKeyPairRef.current = dpopKeyPair;

  const getFreshAccessToken = useCallback(async () => {
    const cur = sessionRef.current;
    if (!cur) throw new DesktopApiError(401, "not_authenticated");
    if (cur.expiresAt > Date.now() + 60_000) {
      return cur.accessToken;
    }
    const refreshed = await refreshDesktopSession(config, cur);
    sessionRef.current = refreshed;
    setOnlineSession(refreshed);
    await native
      .sessionStoreSave(SESSION_KEY, JSON.stringify(refreshed))
      .catch(() => {});
    return refreshed.accessToken;
  }, [config, native]);

  const apiClient = useMemo(() => {
    if (!onlineSession || !dpopKeyPair) return null;
    return new DesktopApiClient(
      config.apiOrigin,
      getFreshAccessToken,
      async () => dpopKeyPair,
    );
  }, [config.apiOrigin, dpopKeyPair, getFreshAccessToken, onlineSession]);

  const runCloudSync = useCallback(
    async (
      vault: UnlockedDesktopVault,
      options?: { overrideClient?: DesktopApiClient; manual?: boolean },
    ): Promise<"ok" | "retry" | "locked"> => {
      let client = options?.overrideClient ?? apiClient;
      if (!client && sessionRef.current) {
        const kp =
          dpopKeyPairRef.current ??
          (await getOrCreateDesktopDPoPKeyPair(native));
        dpopKeyPairRef.current = kp;
        setDpopKeyPair(kp);
        client = new DesktopApiClient(
          config.apiOrigin,
          getFreshAccessToken,
          async () => kp,
        );
      }
      if (!client || vault.mode !== "cloud") {
        setInitialSyncDone(true);
        setSharesLoaded(true);
        return "ok";
      }
      if (syncRetryTimerRef.current !== undefined) {
        clearTimeout(syncRetryTimerRef.current);
        syncRetryTimerRef.current = undefined;
      }

      const scheduleQuietRetry = () => {
        if (vaultSession.current?.vaultId !== vault.vaultId) return;
        const delay = syncRetryBackoffRef.current;
        syncRetryBackoffRef.current = Math.min(delay * 2, 30_000);
        syncRetryTimerRef.current = setTimeout(() => {
          syncRetryTimerRef.current = undefined;
          const active = vaultSession.current;
          if (active && active.vaultId === vault.vaultId && !document.hidden) {
            void runCloudSync(active);
          }
        }, delay);
      };

      setSyncingVault(true);
      let outcome: "ok" | "retry" | "locked" = "ok";
      try {
        const storage = createDesktopSyncStorage(native, vault.vaultId);
        const res = await runDesktopSyncCycle(vault.vaultId, client, storage);
        if (vaultSession.current?.vaultId !== vault.vaultId) {
          return "locked";
        }
        if (res.status === "ok") {
          syncRetryBackoffRef.current = 5_000;
          await reloadVaultItems(vault);
          if (res.latestSyncHub) {
            if (!syncHubRef.current) {
              syncHubRef.current = new DesktopSyncHubClient(
                () => {
                  const active = vaultSession.current;
                  if (active) void runCloudSync(active);
                },
                () => {
                  const active = vaultSession.current;
                  if (active) void runCloudSync(active);
                },
                setSyncState,
              );
            }
            syncHubRef.current.connect(res.latestSyncHub);
          }
        } else if (res.status === "reunlock_required") {
          lockVault(
            "Vault key changed on another device. Please unlock again.",
          );
          return "locked";
        } else if (res.status === "retry_later") {
          outcome = "retry";
          scheduleQuietRetry();
        }
        try {
          const shares = await client.listShares();
          if (
            !vaultSession.current ||
            vaultSession.current.vaultId !== vault.vaultId
          )
            return "locked";
          setIncomingShares(shares.incoming ?? []);
          setOutgoingShares(shares.outgoing ?? []);
        } catch {
          // Offline or shares unavailable — retry silently on next cycle
        } finally {
          if (vaultSession.current?.vaultId === vault.vaultId) {
            setSharesLoaded(true);
          }
        }
      } catch (err) {
        if (err instanceof DesktopApiError && err.code === "device_revoked") {
          lockVault("This device was revoked. Please sign in again.");
          return "locked";
        }
        // Keep background sync silent; schedule automatic background retry instead of showing error toasts.
        outcome = "retry";
        scheduleQuietRetry();
      } finally {
        if (vaultSession.current?.vaultId === vault.vaultId) {
          setInitialSyncDone(true);
          setSharesLoaded(true);
        }
        setSyncingVault(false);
      }
      return outcome;
    },
    [
      apiClient,
      config.apiOrigin,
      getFreshAccessToken,
      lockVault,
      native,
      reloadVaultItems,
    ],
  );

  // Sync silently in the background whenever the window regains focus while unlocked
  useEffect(() => {
    if (!unlocked || unlocked.mode !== "cloud") return;
    const onFocus = () => {
      const now = Date.now();
      if (now - lastFocusSyncAtRef.current < 2_500) return;
      lastFocusSyncAtRef.current = now;
      void runCloudSync(unlocked);
    };
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [runCloudSync, unlocked]);

  // Periodic background fallback sync (30s when Sync Hub WS disconnected, 3m when connected)
  useEffect(() => {
    if (!unlocked || unlocked.mode !== "cloud") return;
    const intervalMs = syncState === "connected" ? 180_000 : 30_000;
    const timer = setInterval(() => {
      if (document.hidden) return;
      void runCloudSync(unlocked);
    }, intervalMs);
    return () => clearInterval(timer);
  }, [runCloudSync, syncState, unlocked]);

  // Clean up background retry timer on unmount
  useEffect(() => {
    return () => {
      if (syncRetryTimerRef.current !== undefined) {
        clearTimeout(syncRetryTimerRef.current);
      }
    };
  }, []);

  // macOS Custom URL Scheme Deep Links (passluma://pair & passluma://tools/sharing)
  useEffect(() => {
    let unlisten: (() => void) | undefined;
    void native
      .onDeepLink((rawUrl) => {
        if (!unlocked) {
          showToast("Unlock PassLuma to continue.");
          return;
        }
        const parsedPair = parseQrPairingUri(rawUrl);
        if (parsedPair) {
          if (isQrPairingExpired(parsedPair)) {
            showToast("That device pairing link has expired.");
            return;
          }
          setQrPairError(null);
          setQrPairPassword("");
          setPendingQrPair(parsedPair);
          return;
        }
        try {
          const parsed = new URL(rawUrl);
          if (
            (parsed.protocol === "passluma:" &&
              (parsed.hostname === "tools" ||
                parsed.pathname.includes("sharing"))) ||
            (parsed.protocol === "https:" &&
              parsed.hostname.endsWith("passluma.com") &&
              parsed.pathname.startsWith("/shared"))
          ) {
            setDetailEntryId(null);
            setActiveSection("sharing");
            void runCloudSync(unlocked);
          }
        } catch {
          // Ignore malformed deep links
        }
      })
      .then((fn) => {
        unlisten = fn;
      });
    return () => {
      unlisten?.();
    };
  }, [native, runCloudSync, showToast, unlocked]);

  async function maybeOfferBioOnboarding() {
    if (!biometrics.available || biometricsEnrolled) return;
    const seen = await native
      .sessionStoreLoad(BIO_ONBOARDED_KEY)
      .catch(() => null);
    if (!seen) {
      setShowBioOnboarding(true);
    }
  }

  async function handleUnlockPassword(password: string, totpCode?: string) {
    if (!activeOwner) return;
    setBusy(true);
    setAuthError(null);
    try {
      let meta = await loadStoredVaultMetadata(native, activeOwner);
      if (!meta && apiClient) {
        try {
          meta = await apiClient.getVaultMetadata();
          await saveCloudVaultMetadata(native, activeOwner, meta);
        } catch (err) {
          if (
            err instanceof DesktopApiError &&
            err.status === 403 &&
            err.code === "device_authorization_denied"
          ) {
            const pair =
              dpopKeyPair ?? (await getOrCreateDesktopDPoPKeyPair(native));
            setDpopKeyPair(pair);
            const { challenge, candidateDeviceId, vault } =
              await apiClient.requestBrowserEnrollmentChallenge({
                x: pair.publicJwk.x,
                y: pair.publicJwk.y,
                ...(totpCode ? { totpCode } : {}),
              });
            const vaultId = validateVaultId(vault.vaultId);
            const { signingKey } = await browserEnrollmentMaterial(
              activeOwner,
              vaultId,
              { ...validateKdfParams(vault), salt: vault.salt },
              password,
            );
            const proof = utf8Bytes(
              browserEnrollmentMessage(challenge, candidateDeviceId),
            );
            const [deviceSig, recoverySig] = await Promise.all([
              pair.signRaw(proof),
              crypto.subtle.sign("Ed25519", signingKey, proof),
            ]);
            const enrolled = await apiClient.enrollBrowserDevice({
              challenge,
              deviceSignature: toBase64Url(deviceSig),
              recoverySignature: toBase64Url(new Uint8Array(recoverySig)),
            });
            meta = enrolled.vault;
            setRequireEnrollTotp(false);
            await saveCloudVaultMetadata(native, activeOwner, meta);
          } else if (
            err instanceof DesktopApiError &&
            (err.status === 404 || err.code === "vault_not_found")
          ) {
            setNeedsVaultSetup(true);
            setAuthError(
              "No vault exists yet for this account. Create a Master Password to continue.",
            );
            return;
          } else {
            throw err;
          }
        }
      }
      const vault = await unlockVaultWithMasterPassword({
        native,
        owner: activeOwner,
        masterPassword: password,
        mode: "cloud",
        ...(meta ? { metaOverride: meta } : {}),
      });
      setInitialSyncDone(vault.mode !== "cloud");
      setSharesLoaded(vault.mode !== "cloud");
      await reloadVaultItems(vault);
      vaultSession.current = vault;
      setUnlocked(vault);
      setLockReason(null);
      setRequireEnrollTotp(false);
      lastActivityRef.current = Date.now();
      void runCloudSync(vault);
      await maybeOfferBioOnboarding();
    } catch (err) {
      if (err instanceof DesktopApiError) {
        if (err.code === "invalid_recovery_signature") {
          setAuthError("Incorrect Master Password. Try again.");
        } else if (err.code === "authenticator_required") {
          setRequireEnrollTotp(true);
          setAuthError(
            "Enter your 6-digit authenticator code along with your Master Password.",
          );
        } else if (err.code === "recent_sign_in_required") {
          await handleSwitchAccount();
          setAuthError("Your sign-in expired. Please verify your email again.");
        } else if (err.code === "device_revoked") {
          await handleLogOut();
          setAuthError("This device was revoked. Please sign in again.");
        } else if (err.code === "rate_limited" || err.status === 429) {
          setAuthError(
            "Too many attempts. Please wait a moment and try again.",
          );
        } else if (
          err.code === "forbidden" ||
          err.code === "account_deleting" ||
          err.status === 403
        ) {
          setAuthError(
            "This account is currently disabled or scheduled for deletion.",
          );
        } else if (err.code === "unauthorized" || err.status === 401) {
          await handleSwitchAccount();
          setAuthError("Your sign-in expired. Please verify your email again.");
        } else if (err.status >= 500) {
          setAuthError("Could not connect to PassLuma. Please try again.");
        } else {
          setAuthError("Incorrect Master Password or couldn’t unlock your vault. Please try again.");
        }
      } else {
        const raw =
          err instanceof Error
            ? err.message
            : typeof err === "string"
              ? err
              : "";
        const lower = raw.toLowerCase();
        if (
          !raw ||
          lower.includes("cipher") ||
          lower.includes("decrypt") ||
          lower.includes("operationerror") ||
          lower.includes("gcm") ||
          lower.includes("auth tag")
        ) {
          setAuthError("Incorrect Master Password. Try again.");
        } else {
          setAuthError(raw);
        }
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlockBiometrics(
    pinOrOpts?: string | { silentCancel?: boolean },
  ): Promise<boolean> {
    const pin = typeof pinOrOpts === "string" ? pinOrOpts : undefined;
    const silentCancel =
      typeof pinOrOpts === "object" && Boolean(pinOrOpts?.silentCancel);
    if (!activeOwner || busy || pinInFlight.current) return false;
    pinInFlight.current = true;
    setBusy(true);
    setAuthError(null);
    try {
      const vault = await unlockVaultWithBiometrics({
        ...(pin
          ? {
              loadKey: async (meta: CloudVaultMetadata) => {
                const saved = await native.sessionStoreLoad(pinAccount);
                if (!saved) return null;
                const record = JSON.parse(saved) as {
                  blob: PinWrappedBlob;
                  vaultId: string;
                  keyVersion: number;
                };
                if (
                  record.vaultId !== meta.vaultId ||
                  record.keyVersion !== meta.keyVersion ||
                  record.blob.v !== 2 ||
                  !Number.isInteger(record.blob.failedAttempts) ||
                  record.blob.failedAttempts < 0 ||
                  record.blob.failedAttempts >= MAX_PIN_ATTEMPTS
                )
                  return null;
                record.blob.failedAttempts++;
                await native.sessionStoreSave(
                  pinAccount,
                  JSON.stringify(record),
                );
                try {
                  const raw = await unwrapVaultKeyWithPin(record.blob, pin);
                  try {
                    record.blob.failedAttempts = 0;
                    await native.sessionStoreSave(
                      pinAccount,
                      JSON.stringify(record),
                    );
                    return toBase64Url(raw);
                  } finally {
                    raw.fill(0);
                  }
                } catch {
                  if (record.blob.failedAttempts >= MAX_PIN_ATTEMPTS) {
                    setPinEnabled(false);
                    await native.sessionStoreDelete(pinAccount);
                  }
                  throw new Error("PIN unlock failed.");
                }
              },
            }
          : {}),
        native,
        owner: activeOwner,
        mode: "cloud",
      });
      if (!vault) {
        if (pin) {
          setPinEnabled(false);
          setAuthError("Enter your Master Password to unlock.");
        } else if (!silentCancel) {
          setAuthError("Enter your Master Password to unlock.");
        }
        return false;
      }
      setInitialSyncDone(vault.mode !== "cloud");
      setSharesLoaded(vault.mode !== "cloud");
      await reloadVaultItems(vault);
      vaultSession.current = vault;
      setUnlocked(vault);
      setLockReason(null);
      lastActivityRef.current = Date.now();
      void runCloudSync(vault);
      return true;
    } catch {
      if (pin) {
        setAuthError(
          "PIN couldn’t unlock this vault. Try your Master Password.",
        );
      } else if (!silentCancel) {
        setAuthError("Enter your Master Password to unlock.");
      }
      return false;
    } finally {
      pinInFlight.current = false;
      setBusy(false);
    }
  }

  async function handleInitializeCloudVault(password: string) {
    if (!activeOwner || !apiClient) return;
    setBusy(true);
    setAuthError(null);
    try {
      const { rawKey, payload } = await buildInitializeVaultPayload({
        owner: activeOwner,
        password,
      });
      rawKey.fill(0);
      const meta = await apiClient.initializeVault(payload);
      await saveCloudVaultMetadata(native, activeOwner, meta);
      setNeedsVaultSetup(false);
      const vault = await unlockVaultWithMasterPassword({
        native,
        owner: activeOwner,
        masterPassword: password,
        mode: "cloud",
        metaOverride: meta,
      });
      setInitialSyncDone(false);
      setSharesLoaded(false);
      await reloadVaultItems(vault);
      vaultSession.current = vault;
      setUnlocked(vault);
      lastActivityRef.current = Date.now();
      void runCloudSync(vault);
      await maybeOfferBioOnboarding();
    } catch (err) {
      setAuthError(
        err instanceof Error ? err.message : "Could not create your vault.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleStartCloudEmail(email: string) {
    setBusy(true);
    setAuthError(null);
    try {
      let turnstileToken: string | undefined;
      if (native.isTauriRuntime()) {
        setSecurityCheckActive(true);
        const verifyUrl = `${config.turnstileVerifyUrl}?redirect_uri=${encodeURIComponent("passluma://turnstile")}&mode=app&theme=${theme === "light" ? "light" : "dark"}`;
        try {
          turnstileToken = await native.runTurnstileSecurityCheck(verifyUrl);
        } finally {
          setSecurityCheckActive(false);
        }
      }
      const challenge = await startEmailOtpSignIn(
        config,
        email,
        turnstileToken,
      );
      setOtpChallenge(challenge);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg === "Security check cancelled.") {
        return;
      }
      if (err instanceof DesktopApiError) {
        if (err.code === "human_verification_required") {
          setAuthError("Please complete the security check to continue.");
        } else if (err.code === "rate_limited" || err.status === 429) {
          setAuthError(
            "Too many attempts. Please wait a moment and try again.",
          );
        } else {
          setAuthError("Could not send verification code. Please try again.");
        }
      } else {
        setAuthError(msg || "Could not send verification code.");
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleVerifyCloudOtp(code: string) {
    if (!otpChallenge) return;
    setBusy(true);
    setAuthError(null);
    let session: StoredOnlineSession;
    try {
      session = await verifyEmailOtpSignIn(config, otpChallenge, code);
    } catch (err) {
      if (err instanceof DesktopApiError) {
        if (err.code === "invalid_code") {
          setAuthError("That code didn’t match. Try again.");
        } else if (err.code === "expired_code") {
          setAuthError("That code expired. Go back and request a new code.");
        } else if (err.code === "rate_limited" || err.status === 429) {
          setAuthError("Too many attempts. Wait a moment and try again.");
        } else {
          setAuthError("Could not verify code. Please try again.");
        }
      } else {
        setAuthError(
          err instanceof Error
            ? err.message
            : typeof err === "string"
              ? err
              : "Could not verify code.",
        );
      }
      setBusy(false);
      return;
    }

    try {
      await native.sessionStoreSave(SESSION_KEY, JSON.stringify(session));
      sessionRef.current = session;
      setOnlineSession(session);
      setOtpChallenge(null);
      setRequireEnrollTotp(false);

      const kp = dpopKeyPair ?? (await getOrCreateDesktopDPoPKeyPair(native));
      setDpopKeyPair(kp);
      const client = new DesktopApiClient(
        config.apiOrigin,
        async () => session.accessToken,
        async () => kp,
      );

      let requiresMasterPasswordEnrollment = false;
      try {
        await client.createDeviceSession();
      } catch (sessionErr) {
        if (
          sessionErr instanceof DesktopApiError &&
          sessionErr.status === 403 &&
          sessionErr.code === "device_authorization_denied"
        ) {
          requiresMasterPasswordEnrollment = true;
        } else {
          // Proceed to Master Password screen where enrollment/unlock will surface any specific error cleanly
          requiresMasterPasswordEnrollment = true;
        }
      }

      const owner = { issuer: cognitoIssuer(config), subject: session.subject };
      if (requiresMasterPasswordEnrollment) {
        setNeedsVaultSetup(false);
      } else {
        try {
          const meta = await client.getVaultMetadata();
          await saveCloudVaultMetadata(native, owner, meta);
          setNeedsVaultSetup(false);
        } catch (metaErr) {
          if (
            metaErr instanceof DesktopApiError &&
            (metaErr.status === 404 || metaErr.code === "vault_not_found")
          ) {
            setNeedsVaultSetup(true);
          } else {
            setNeedsVaultSetup(false);
          }
        }
      }
    } catch (err) {
      setAuthError(
        err instanceof Error
          ? err.message
          : typeof err === "string"
            ? err
            : "Could not complete sign-in. Please try again.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleSwitchAccount() {
    syncHubRef.current?.disconnect();
    await native.sessionStoreDelete(SESSION_KEY).catch(() => {});
    setOnlineSession(null);
    setOtpChallenge(null);
    setNeedsVaultSetup(false);
    setAuthError(null);
    setLockReason(null);
  }

  async function handleCompleteBioOnboarding(enableTouchId: boolean) {
    setBusy(true);
    try {
      await native.sessionStoreSave(BIO_ONBOARDED_KEY, "1").catch(() => {});
      if (enableTouchId && unlocked) {
        await handleToggleBiometrics(true);
      }
      setShowBioOnboarding(false);
    } finally {
      setBusy(false);
    }
  }

  async function handleCopy(value: string, label: string, isSecret: boolean) {
    await native.clipboardCopyConcealed(
      value,
      isSecret ? clipboardClearSeconds : 0,
      !universalClipboard,
    );
    showToast(
      isSecret
        ? `${label} copied (clears in ${clipboardClearSeconds}s)`
        : `${label} copied`,
    );
  }

  async function handleSaveItem(
    plaintext: VaultItemPlaintext,
    existing?: DesktopVaultEntry,
  ) {
    if (!unlocked) return;
    setBusy(true);
    try {
      const saved = await saveEncryptedVaultItem({
        native,
        vault: unlocked,
        ...(existing
          ? { itemId: existing.id, previousRevision: existing.revision }
          : {}),
        plaintext,
        queueCloudMutation: unlocked.mode === "cloud",
      });
      await reloadVaultItems(unlocked);
      setEditorOpen(false);
      setEditingEntry(null);
      setDraftSpec(null);
      if (existing) {
        setDetailEntryId(saved.itemId);
      }
      showToast(existing ? "Item updated" : "Item saved");
      if (unlocked.mode === "cloud") void runCloudSync(unlocked);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateCollection(
    title: string,
  ): Promise<DesktopVaultCollection | null> {
    if (!unlocked) return null;
    const trimmed = title.trim();
    if (!trimmed) return null;
    const now = new Date().toISOString();
    const record: CollectionRecordPlaintext = {
      schema: 2,
      type: "COLLECTION",
      title: trimmed,
      createdAt: now,
      updatedAt: now,
    };
    const saved = await saveEncryptedVaultItem({
      native,
      vault: unlocked,
      plaintext: record,
      queueCloudMutation: unlocked.mode === "cloud",
    });
    await reloadVaultItems(unlocked);
    showToast(`Collection "${trimmed}" created`);
    if (unlocked.mode === "cloud") void runCloudSync(unlocked);
    return {
      id: saved.itemId,
      revision: saved.revision,
      title: trimmed,
      createdAt: Date.now(),
      updatedAt: Date.now(),
    };
  }

  async function handleImportCsvFile(file: File) {
    if (!unlocked) return;
    try {
      const text = await file.text();
      const parsed = parseCredentialCsv(text);
      if (parsed.entries.length === 0) {
        showToast("No valid login rows found in that CSV");
        return;
      }
      setBusy(true);
      const now = new Date().toISOString();
      for (const cred of parsed.entries) {
        const pt: CredentialRecordPlaintext = {
          schema: 1,
          title: cred.title || cred.url || "Imported login",
          url: cred.url,
          username: cred.username,
          password: cred.password,
          notes: cred.notes,
          favorite: false,
          custom: [],
          ...(cred.totp ? { totp: cred.totp } : {}),
          createdAt: now,
          updatedAt: now,
        };
        await saveEncryptedVaultItem({
          native,
          vault: unlocked,
          plaintext: pt,
          queueCloudMutation: unlocked.mode === "cloud",
        });
      }
      await reloadVaultItems(unlocked);
      setNewItemModalOpen(false);
      setSettingsOpen(false);
      showToast(
        `Imported ${parsed.entries.length} login${parsed.entries.length === 1 ? "" : "s"}`,
      );
      if (unlocked.mode === "cloud") void runCloudSync(unlocked);
    } catch {
      showToast("Could not import CSV file");
    } finally {
      setBusy(false);
    }
  }

  async function handleDeleteItem(entry: DesktopVaultEntry) {
    if (!unlocked) return;
    await deleteEncryptedVaultItem({
      native,
      vault: unlocked,
      itemId: entry.id,
      expectedRevision: entry.revision,
      queueCloudMutation: unlocked.mode === "cloud",
    });
    await reloadVaultItems(unlocked);
    setDetailEntryId(null);
    showToast("Item deleted");
    if (unlocked.mode === "cloud") void runCloudSync(unlocked);
  }

  async function handleOpenEntry(entry: DesktopVaultEntry) {
    if (!isItemProtected(entry.item)) {
      setDetailEntryId(entry.id);
      return;
    }
    // Screenshot 10: Touch ID gate for protected Secure Notes
    if (biometrics.available) {
      const ok = await native
        .biometricsAuthenticate("Unlock this secure item")
        .catch(() => false);
      if (ok) {
        setDetailEntryId(entry.id);
        return;
      }
    }
    setProtectedPassword("");
    setProtectedError(null);
    setProtectedPromptEntry(entry);
  }

  async function handleVerifyProtectedPassword() {
    if (!protectedPromptEntry || !unlocked) return;
    try {
      await unlockVaultWithMasterPassword({
        native,
        owner: unlocked.owner,
        masterPassword: protectedPassword,
        mode: unlocked.mode,
      });
      const targetId = protectedPromptEntry.id;
      setProtectedPromptEntry(null);
      setProtectedPassword("");
      setProtectedError(null);
      setDetailEntryId(targetId);
    } catch {
      setProtectedError("Master password did not match.");
    }
  }

  async function handleToggleBiometrics(enabled: boolean) {
    if (!unlocked) return;
    const account = ownerStorageKey(unlocked.owner);
    if (enabled) {
      const ok = await native.biometricsAuthenticate(
        "Enable Touch ID unlock for PassLuma",
      );
      if (!ok) return;
      if (
        !(await native.biometricsStoreVaultKey(
          account,
          unlocked.rawKeyBase64Url,
        ))
      )
        throw new Error("Touch ID key could not be stored.");
      setBiometricsEnrolled(true);
      showToast("Touch ID unlock enabled");
    } else {
      if (bioRecovery) {
        await native.biometricsClearVaultKey(recoveryAccount);
        setBioRecovery(false);
      }
      await native.biometricsClearVaultKey(account);
      setBiometricsEnrolled(false);
      showToast("Touch ID unlock disabled");
    }
  }

  async function handleRunBreachCheck() {
    setBreachBusy(true);
    try {
      const logins = entries
        .filter(
          (e): e is DesktopVaultEntry & { item: CredentialRecordPlaintext } =>
            e.item.schema === 1,
        )
        .map((e) => ({
          itemId: e.id,
          revision: e.revision,
          plaintext: e.item,
        }));
      const report = await checkVaultPasswordBreaches(logins);
      setBreachCounts(report.compromisedByItemId);
      showToast("Compromised password check complete");
    } finally {
      setBreachBusy(false);
    }
  }

  async function handleUploadAttachment(entry: DesktopVaultEntry, file: File) {
    if (!unlocked || !apiClient || unlocked.mode !== "cloud") {
      showToast("Sign in online to attach encrypted files");
      return;
    }
    try {
      const ref = await uploadDesktopAttachment({
        client: apiClient,
        vault: unlocked,
        entry,
        file,
      });
      const nextAttachments = [...(entry.item.attachments ?? []), ref];
      await saveEncryptedVaultItem({
        native,
        vault: unlocked,
        itemId: entry.id,
        previousRevision: entry.revision,
        plaintext: {
          ...entry.item,
          attachments: nextAttachments,
          updatedAt: new Date().toISOString(),
        },
        queueCloudMutation: true,
        attachmentIds: nextAttachments.map((a) => a.attachmentId),
        stagedAttachmentIds: [ref.attachmentId],
      });
      await reloadVaultItems(unlocked);
      showToast(`Attached ${ref.fileName}`);
      void runCloudSync(unlocked);
    } catch (err) {
      showToast(
        err instanceof Error ? err.message : "Could not attach file",
      );
    }
  }

  async function handleDownloadAttachment(ref: VaultAttachmentRefV1) {
    if (!unlocked || !apiClient) return;
    try {
      const saved = await downloadAndSaveDesktopAttachment({
        client: apiClient,
        vault: unlocked,
        ref,
      });
      if (saved) showToast(`Saved ${ref.fileName}`);
    } catch (err) {
      showToast(
        err instanceof Error ? err.message : "Could not download attachment",
      );
    }
  }

  async function handleDeleteAttachment(
    entry: DesktopVaultEntry,
    ref: VaultAttachmentRefV1,
  ) {
    if (!unlocked || !apiClient) return;
    try {
      const nextAttachments = (entry.item.attachments ?? []).filter(
        (a) => a.attachmentId !== ref.attachmentId,
      );
      await saveEncryptedVaultItem({
        native,
        vault: unlocked,
        itemId: entry.id,
        previousRevision: entry.revision,
        plaintext: {
          ...entry.item,
          ...(nextAttachments.length > 0
            ? { attachments: nextAttachments }
            : { attachments: [] }),
          updatedAt: new Date().toISOString(),
        },
        queueCloudMutation: unlocked.mode === "cloud",
        attachmentIds: nextAttachments.map((a) => a.attachmentId),
        removedAttachmentIds: [ref.attachmentId],
      });
      await apiClient
        .deleteAttachment(
          { vaultId: unlocked.vaultId, attachmentId: ref.attachmentId },
          `attdel_${crypto.randomUUID()}`,
        )
        .catch(() => {});
      await reloadVaultItems(unlocked);
      showToast(`Removed ${ref.fileName}`);
      if (unlocked.mode === "cloud") void runCloudSync(unlocked);
    } catch (err) {
      showToast(
        err instanceof Error ? err.message : "Could not delete attachment",
      );
    }
  }

  async function handleApproveQrPairing() {
    if (!pendingQrPair || !unlocked || !apiClient || qrPairBusy) return;
    if (isQrPairingExpired(pendingQrPair)) {
      setQrPairError("This pairing code expired. Generate a new QR code.");
      return;
    }
    setQrPairBusy(true);
    setQrPairError(null);
    try {
      if (biometrics.available) {
        const ok = await native
          .biometricsAuthenticate("Approve new PassLuma device")
          .catch(() => false);
        if (!ok) {
          setQrPairError("Authentication cancelled.");
          return;
        }
      } else {
        if (!qrPairPassword) {
          setQrPairError("Enter your Master Password to approve this device.");
          return;
        }
        await unlockVaultWithMasterPassword({
          native,
          owner: unlocked.owner,
          masterPassword: qrPairPassword,
          mode: unlocked.mode,
        });
      }
      const sess = await apiClient.createDeviceSession();
      if (!sess.session) {
        throw new Error("Could not create device approval session.");
      }
      await apiClient.confirmQrDeviceApproval({
        session: sess.session,
        pairing: pendingQrPair.pairing,
        challengeId: pendingQrPair.challengeId,
        nonce: pendingQrPair.nonce,
        candidatePubKeyThumbprint: pendingQrPair.candidatePubKeyThumbprint,
      });
      setPendingQrPair(null);
      setQrPairPassword("");
      showToast("New device approved");
    } catch (err) {
      setQrPairError(
        err instanceof Error ? err.message : "Could not approve device.",
      );
    } finally {
      setQrPairBusy(false);
    }
  }

  async function handleLogOut() {
    syncHubRef.current?.disconnect();
    setPinEnabled(false);
    setBioRecovery(false);
    await Promise.all([
      native.dbWipeAll(),
      native.sessionStoreWipe(),
      native.clipboardClear(false),
      native.writeSafariSyncState(false, null).catch(() => false),
      native.clearAutofillCatalog().catch(() => false),
      deleteDesktopDPoPKeys(native),
    ]);
    setOnlineSession(null);
    setOtpChallenge(null);
    setNeedsVaultSetup(false);
    setBiometricsEnrolled(false);
    lockVault();
  }

  const healthReport = useMemo(() => {
    const logins = entries
      .filter(
        (e): e is DesktopVaultEntry & { item: CredentialRecordPlaintext } =>
          e.item.schema === 1,
      )
      .map((e) => ({
        itemId: e.id,
        revision: e.revision,
        plaintext: e.item,
      }));
    return analyzePasswordHealth(logins, {
      compromisedBreachCounts: breachCounts,
    });
  }, [breachCounts, entries]);

  // Sidebar live counts (Screenshots 6 & 9)
  const counts = useMemo(() => {
    const c = {
      logins: 0,
      passkeys: 0,
      payments: 0,
      notes: 0,
      personal: 0,
      ids: 0,
      wifi: 0,
    };
    const byCol: Record<string, number> = {};
    for (const e of entries) {
      if (e.item.trashedAt) continue;
      if (entryMatchesSection(e, "logins")) c.logins++;
      else if (entryMatchesSection(e, "passkeys")) c.passkeys++;
      else if (entryMatchesSection(e, "payments")) c.payments++;
      else if (entryMatchesSection(e, "notes")) c.notes++;
      else if (entryMatchesSection(e, "personal")) c.personal++;
      else if (entryMatchesSection(e, "ids")) c.ids++;
      else if (entryMatchesSection(e, "wifi")) c.wifi++;

      for (const cid of e.item.collectionIds ?? []) {
        byCol[cid] = (byCol[cid] ?? 0) + 1;
      }
    }
    return { ...c, byCol };
  }, [entries]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((entry) => {
      if (!entryMatchesSection(entry, activeSection)) return false;
      if (!q) return true;
      const item = entry.item;
      const haystack = [
        entryTitle(item),
        entrySubtitle(item),
        item.schema === 1 ? item.username : "",
        item.schema === 1 ? (item.email ?? "") : "",
        item.schema === 1 ? item.url : "",
        item.notes,
      ]
        .join(" ")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [activeSection, entries, searchQuery]);

  const groupedSections = useMemo(
    () => groupVaultEntries(filteredEntries, activeSection),
    [activeSection, filteredEntries],
  );

  const detailEntry = useMemo(
    () =>
      detailEntryId
        ? (entries.find((e) => e.id === detailEntryId) ?? null)
        : null,
    [detailEntryId, entries],
  );

  const hasUnreadForYou =
    incomingShares.some((s) => s.status === "pending" && !s.expired) ||
    healthReport.compromisedItemIds.length > 0 ||
    (biometrics.available && !biometricsEnrolled);

  if (booting) {
    return <VaultLoadingOverlay visible />;
  }

  if (!unlocked) {
    const authStep: AuthStep = otpChallenge
      ? "otp"
      : onlineSession
        ? needsVaultSetup
          ? "setup-vault"
          : "unlock"
        : "email";
    return (
      <UnlockScreen
        step={authStep}
        hasBiometricKey={biometricsEnrolled}
        biometrics={biometrics}
        {...(onlineSession?.email ? { accountEmail: onlineSession.email } : {})}
        pendingOtpEmail={otpChallenge?.email ?? null}
        lockReason={lockReason}
        requireTotp={requireEnrollTotp}
        busy={busy}
        securityCheckActive={securityCheckActive}
        error={authError}
        onStartCloudEmail={handleStartCloudEmail}
        onVerifyCloudOtp={handleVerifyCloudOtp}
        onCancelOtp={() => {
          setOtpChallenge(null);
          setAuthError(null);
        }}
        onUnlockPassword={handleUnlockPassword}
        pinEnabled={pinEnabled && !requireEnrollTotp}
        onUnlockPin={(pin) => handleUnlockBiometrics(pin)}
        onUnlockBiometrics={(opts) => handleUnlockBiometrics(opts)}
        onInitializeCloudVault={handleInitializeCloudVault}
        onSwitchAccount={() => void handleSwitchAccount()}
      />
    );
  }

  if (showBioOnboarding) {
    return (
      <BiometricsOnboardingScreen
        biometrics={biometrics}
        busy={busy}
        onComplete={handleCompleteBioOnboarding}
      />
    );
  }

  const sectionTitle = (() => {
    if (activeSection.startsWith("collection:")) {
      const colId = activeSection.slice("collection:".length);
      return collections.find((c) => c.id === colId)?.title ?? "Collection";
    }
    const titles: Record<string, string> = {
      all: "Vault",
      "for-you": "For you",
      logins: "Logins",
      passkeys: "Passkeys",
      payments: "Payments",
      notes: "Secure Notes",
      personal: "Personal Info",
      ids: "IDs",
      wifi: "Wi-Fi",
      sharing: "Sharing",
      health: "Password Health",
      generator: "Generator",
      authenticator: "Authenticator",
    };
    return titles[activeSection] ?? "Vault";
  })();

  const isSpecialView =
    activeSection === "for-you" ||
    activeSection === "sharing" ||
    activeSection === "health" ||
    activeSection === "generator" ||
    activeSection === "authenticator";

  const showAlphaIndex =
    !isSpecialView &&
    !detailEntry &&
    activeSection !== "payments" &&
    activeSection !== "personal" &&
    activeSection !== "ids" &&
    groupedSections.length > 0;

  function renderRowIcon(entry: DesktopVaultEntry) {
    const item = entry.item;
    if (item.schema === 1) {
      return <SiteAvatar title={item.title} url={item.url} size="sm" />;
    }
    if (item.type === "SECURE_NOTE") {
      return (
        <VaultItemIcon
          type="SECURE_NOTE"
          title={item.title}
          innerBackground={getSecureNoteColorHex(item.color)}
          size="sm"
        />
      );
    }
    if (item.type === "PERSONAL_IDENTITY" || item.type === "ADDRESS") {
      const sub = getPersonalSubtype(item);
      const subIcon =
        sub === "email" ? (
          <Mail size={14} />
        ) : sub === "phone" ? (
          <Phone size={14} />
        ) : sub === "address" ? (
          <MapPin size={14} />
        ) : sub === "company" ? (
          <Building2 size={14} />
        ) : sub === "website" ? (
          <Globe size={14} />
        ) : (
          <UserRound size={14} />
        );
      return (
        <VaultItemIcon
          type={item.type}
          title={item.title}
          icon={subIcon}
          size="sm"
        />
      );
    }
    return <VaultItemIcon type={item.type} title={item.title} size="sm" />;
  }

  const initialVaultLoadingVisible =
    unlocked.mode === "cloud" && !initialSyncDone && entries.length === 0;

  return (
    <RichIconsProvider value={richIcons}>
      <div className="relative flex h-full w-full bg-[var(--background)] text-[var(--text-primary)]">
        <VaultLoadingOverlay visible={initialVaultLoadingVisible} />

        {/* LEFT SIDEBAR — Exact macOS rail with smooth slide collapse/expand */}
        <aside
          aria-hidden={!sidebarOpen}
          className={`pl-mac-sidebar flex shrink-0 flex-col border-r border-[var(--border-subtle)] bg-[var(--sidebar-background)] ${
            sidebarOpen ? "" : "pl-mac-sidebar-closed"
          }`}
        >
            {/* Top Bar below traffic lights: Settings gear + Collapse button */}
            <div className="pl-desktop-drag flex h-[72px] shrink-0 items-center justify-end gap-2 px-3.5 pb-2 pt-8">
              <button
                type="button"
                aria-label="Settings"
                tabIndex={sidebarOpen ? 0 : -1}
                onClick={() => setSettingsOpen(true)}
                className="pl-mac-circle-btn pl-desktop-no-drag"
              >
                <Settings size={15} />
              </button>
              <button
                type="button"
                aria-label="Collapse sidebar"
                tabIndex={sidebarOpen ? 0 : -1}
                onClick={() => setSidebarOpen(false)}
                className="pl-mac-circle-btn pl-desktop-no-drag"
              >
                <PanelLeft size={15} />
              </button>
            </div>

            <nav className="pl-desktop-scroll flex-1 space-y-5 px-2.5 pb-5 pt-1">
              {/* Primary Top Group: Vault + For you */}
              <div className="space-y-0.5">
                <button
                  type="button"
                  onClick={() => {
                    setActiveSection("all");
                    setDetailEntryId(null);
                  }}
                  className={`flex w-full items-center gap-2.5 rounded-[10px] px-3 py-2 text-[13.5px] font-medium transition ${
                    activeSection === "all"
                      ? "bg-[var(--surface-active)] text-[var(--accent-text)]"
                      : "text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
                  }`}
                >
                  <Home size={16} />
                  <span>Vault</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setActiveSection("for-you");
                    setDetailEntryId(null);
                  }}
                  className={`flex w-full items-center justify-between rounded-[10px] px-3 py-2 text-[13.5px] font-medium transition ${
                    activeSection === "for-you"
                      ? "bg-[var(--surface-active)] text-[var(--accent-text)]"
                      : "text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
                  }`}
                >
                  <span className="flex items-center gap-2.5">
                    <UserCheck size={16} />
                    <span>For you</span>
                  </span>
                  {hasUnreadForYou && (
                    <span className="h-2 w-2 rounded-full bg-[#FF453A]" />
                  )}
                </button>
              </div>

              {/* Vault Categories */}
              <div>
                <div className="mb-1.5 px-3 text-[11.5px] font-medium text-[var(--text-muted)]">
                  Vault
                </div>
                <div className="space-y-0.5">
                  {(
                    [
                      ["logins", "Logins", Lock, counts.logins],
                      ["passkeys", "Passkeys", KeyRound, counts.passkeys],
                      ["payments", "Payments", CreditCard, counts.payments],
                      ["notes", "Secure Notes", FileText, counts.notes],
                      ["personal", "Personal Info", UserRound, counts.personal],
                      ["ids", "IDs", IdCard, counts.ids],
                      ["wifi", "Wi-Fi", Wifi, counts.wifi],
                      [
                        "sharing",
                        "Sharing",
                        Users,
                        incomingShares.filter(isCurrentShare).length,
                      ],
                    ] as const
                  ).map(([id, label, Icon, count]) => {
                    const active = activeSection === id;
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => {
                          setSharingItemId("");
                          setActiveSection(id);
                          setDetailEntryId(null);
                        }}
                        className={`flex w-full items-center justify-between rounded-[10px] px-3 py-2 text-[13.5px] font-medium transition ${
                          active
                            ? "bg-[var(--surface-active)] text-[var(--accent-text)]"
                            : "text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
                        }`}
                      >
                        <span className="flex items-center gap-2.5">
                          <Icon size={16} />
                          <span>{label}</span>
                        </span>
                        {count > 0 && (
                          <span
                            className={`text-[12.5px] ${
                              active
                                ? "text-[var(--accent-text)]"
                                : "text-[var(--text-muted)]"
                            }`}
                          >
                            {count}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Tools */}
              <div>
                <div className="mb-1.5 px-3 text-[11.5px] font-medium text-[var(--text-muted)]">
                  Tools
                </div>
                <div className="space-y-0.5">
                  {(
                    [
                      ["health", "Password Health", Activity],
                      ["generator", "Password Generator", Sparkles],
                      ["authenticator", "Authenticator", ShieldCheck],
                    ] as const
                  ).map(([id, label, Icon]) => {
                    const active = activeSection === id;
                    return (
                      <button
                        key={id}
                        type="button"
                        onClick={() => {
                          setSharingItemId("");
                          setActiveSection(id);
                          setDetailEntryId(null);
                        }}
                        className={`flex w-full items-center gap-2.5 rounded-[10px] px-3 py-2 text-[13.5px] font-medium transition ${
                          active
                            ? "bg-[var(--surface-active)] text-[var(--accent-text)]"
                            : "text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
                        }`}
                      >
                        <Icon size={16} />
                        <span>{label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>

              {/* Collections */}
              <div>
                <div className="mb-1.5 flex items-center justify-between px-3">
                  <span className="text-[11.5px] font-medium text-[var(--text-muted)]">
                    Collections
                  </span>
                  <button
                    type="button"
                    aria-label="Create collection"
                    onClick={() => {
                      setNewCollectionTitle("");
                      setNewCollectionModalOpen(true);
                    }}
                    className="rounded p-0.5 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                  >
                    <Plus size={14} />
                  </button>
                </div>
                <div className="space-y-0.5">
                  {collections.length === 0 ? (
                    <button
                      type="button"
                      onClick={() => {
                        setNewCollectionTitle("");
                        setNewCollectionModalOpen(true);
                      }}
                      className="w-full rounded-[10px] px-3 py-1.5 text-left text-[12.5px] text-[var(--text-muted)] hover:bg-[var(--surface-hover)] hover:text-[var(--text-primary)]"
                    >
                      + New collection
                    </button>
                  ) : (
                    collections.map((col) => {
                      const navKey: DesktopNavSection = `collection:${col.id}`;
                      const active = activeSection === navKey;
                      const cnt = counts.byCol[col.id] ?? 0;
                      return (
                        <button
                          key={col.id}
                          type="button"
                          onClick={() => {
                            setActiveSection(navKey);
                            setDetailEntryId(null);
                          }}
                          className={`flex w-full items-center justify-between rounded-[10px] px-3 py-2 text-[13.5px] font-medium transition ${
                            active
                              ? "bg-[var(--surface-active)] text-[var(--accent-text)]"
                              : "text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
                          }`}
                        >
                          <span className="truncate">{col.title}</span>
                          <span
                            className={`text-[12.5px] ${
                              active
                                ? "text-[var(--accent-text)]"
                                : "text-[var(--text-muted)]"
                            }`}
                          >
                            {cnt}
                          </span>
                        </button>
                      );
                    })
                  )}
                </div>
              </div>
            </nav>
        </aside>

        {/* RIGHT WORKSPACE — Single full-width pane (Screenshots 6, 9, 11, 12) */}
        <main className="relative flex min-w-0 flex-1 flex-col bg-[var(--background)]">
          {/* Collapsed Sidebar Toggle — Exact macOS: single sidebar icon directly below traffic lights, aligned with header row */}
          {!sidebarOpen && (
            <div className="pl-desktop-no-drag absolute left-4 top-8 z-20 flex items-center">
              <button
                type="button"
                aria-label="Expand sidebar"
                onClick={() => setSidebarOpen(true)}
                className="pl-mac-circle-btn"
              >
                <PanelLeft size={15} />
              </button>
            </div>
          )}

          {detailEntry ? (
            <ItemDetailPane
              entry={detailEntry}
              sidebarOpen={sidebarOpen}
              sharedWith={outgoingShares
                .filter(
                  (s) =>
                    isCurrentShare(s) &&
                    s.sourceVaultId === unlocked.vaultId &&
                    s.sourceItemId === detailEntry.id,
                )
                .map((s) => s.recipientEmail)}
              collections={collections}
              onBack={() => setDetailEntryId(null)}
              onEdit={(entry) => {
                setEditingEntry(entry);
                setDraftSpec(null);
                setEditorOpen(true);
              }}
              onDelete={(entry) => void handleDeleteItem(entry)}
              onCopy={(val, label, isSecret) =>
                void handleCopy(val, label, isSecret)
              }
              onUpdateCollections={(entry, nextIds) => {
                void handleSaveItem(
                  {
                    ...entry.item,
                    collectionIds: nextIds,
                    updatedAt: new Date().toISOString(),
                  },
                  entry,
                );
              }}
              onToggleProtectItem={(entry, protect) => {
                if (
                  entry.item.schema === 2 &&
                  entry.item.type === "SECURE_NOTE"
                ) {
                  void handleSaveItem(
                    {
                      ...entry.item,
                      requireMasterPassword: protect,
                      updatedAt: new Date().toISOString(),
                    },
                    entry,
                  );
                }
              }}
              onOpenSharing={() => {
                setSharingItemId(detailEntry.id);
                setDetailEntryId(null);
                setActiveSection("sharing");
              }}
              attachmentsSupported={
                unlocked.mode === "cloud" && Boolean(apiClient)
              }
              onUploadAttachment={handleUploadAttachment}
              onDownloadAttachment={handleDownloadAttachment}
              onDeleteAttachment={handleDeleteAttachment}
            />
          ) : activeSection === "for-you" ? (
            <div key="for-you" className="pl-anim-view h-full">
              <ForYouView
              entries={entries}
              collections={collections}
              incomingShares={incomingShares}
              biometricsEnrolled={biometricsEnrolled}
              healthReport={healthReport}
              onOpenNewItem={() => setNewItemModalOpen(true)}
              onOpenHealth={() => setActiveSection("health")}
              onOpenSharing={() => {
                setSharingItemId("");
                setActiveSection("sharing");
              }}
              onOpenSettings={() => setSettingsOpen(true)}
              onCreateCollection={() => {
                setNewCollectionTitle("");
                setNewCollectionModalOpen(true);
              }}
            />
            </div>
          ) : activeSection === "generator" ? (
            <div key="generator" className="pl-anim-view h-full">
              <PasswordGeneratorView
                onCopy={(val, label, isSecret) =>
                  void handleCopy(val, label, isSecret)
                }
              />
            </div>
          ) : activeSection === "health" ? (
            <div key="health" className="pl-anim-view h-full">
              <PasswordHealthView
                report={healthReport}
                entries={entries}
                breachBusy={breachBusy}
                onRunBreachCheck={() => void handleRunBreachCheck()}
                onOpenEntry={(entry) => void handleOpenEntry(entry)}
              />
            </div>
          ) : activeSection === "sharing" ? (
            <div key="sharing" className="pl-anim-view relative flex h-full flex-col">
              <VaultLoadingOverlay
                visible={
                  unlocked.mode === "cloud" &&
                  !sharesLoaded &&
                  incomingShares.length === 0 &&
                  outgoingShares.length === 0
                }
                contained
              />
              <SharingCenterView
              mode={unlocked.mode}
              incoming={incomingShares}
              outgoing={outgoingShares}
              entries={entries.filter(
                (entry) =>
                  !isItemProtected(entry.item) || sharingItemId === entry.id,
              )}
              initialItemId={sharingItemId}
              onShowAll={() => setSharingItemId("")}
              onRead={async (share) => {
                if (!apiClient)
                  throw new Error("Sign in to view shared items.");
                return readSharedItem(apiClient, unlocked, share);
              }}
              onSaveAccess={async (target, email, permission, resend) => {
                if (!apiClient || unlocked.mode !== "cloud")
                  throw new Error("Sign in online to share.");
                if ("item" in target && isItemProtected(target.item)) {
                  if (
                    !biometrics.available ||
                    !(await native.biometricsAuthenticate(
                      "Share protected note",
                    ))
                  )
                    throw new Error("Authenticate to share this note.");
                }
                await saveAccess(
                  apiClient,
                  unlocked,
                  target,
                  email,
                  permission,
                  resend,
                );
                setSharingItemId("");
                showToast("Sharing updated");
                await runCloudSync(unlocked);
              }}
              onAccept={async (id) => {
                if (!apiClient) throw new Error("Sign in online to accept.");
                await prepareAcceptance(apiClient, unlocked);
                await apiClient.respondToShare(id, "accept");
                await runCloudSync(unlocked);
              }}
              onDecline={(id) =>
                apiClient?.respondToShare(id, "decline").then(async () => {
                  await runCloudSync(unlocked);
                })
              }
              onRevoke={(id) =>
                apiClient?.revokeShare(id).then(async () => {
                  await runCloudSync(unlocked);
                })
              }
            />
            </div>
          ) : activeSection === "authenticator" ? (
            <div key="authenticator" className="pl-anim-view h-full">
              <AuthenticatorView
                onSetup={(entry) => {
                  if (!entry) {
                    setEditingEntry(null);
                    setDraftSpec({ kind: "login", label: "Add a login" });
                    setEditorOpen(true);
                    return;
                  }
                  setTotpSetupEntry(entry);
                  setTotpSetupCode(
                    entry.item.schema === 1 ? (entry.item.totp ?? "") : "",
                  );
                  setTotpSetupError(null);
                }}
                entries={entries}
                onCopy={(val, label, isSecret) =>
                  void handleCopy(val, label, isSecret)
                }
                onOpenEntry={(entry) => void handleOpenEntry(entry)}
              />
            </div>
          ) : (
            /* STANDARD VAULT LIST VIEW (Exact Screenshots 6 & 9) */
            <div key={activeSection} className="pl-anim-view flex h-full flex-col">
              {/* Header Bar: centered title + top-right circular + button aligned with sidebar top bar */}
              <div className="pl-desktop-drag relative flex h-[72px] shrink-0 items-center justify-center px-6 pb-2 pt-8">
                <h1 className="text-[15px] font-semibold text-[var(--text-heading)]">
                  {sectionTitle}
                </h1>
                <button
                  type="button"
                  aria-label="Add new item"
                  onClick={() => setNewItemModalOpen(true)}
                  className="pl-mac-circle-btn pl-desktop-no-drag absolute right-5 top-8"
                >
                  <Plus size={18} strokeWidth={2.2} />
                </button>
              </div>

              {/* Full-width pill search bar */}
              <div className="px-5 pb-3 pt-1">
                <div className="relative flex items-center">
                  <Search
                    size={15}
                    className="pointer-events-none absolute left-3.5 text-[var(--text-muted)]"
                  />
                  <input
                    ref={searchInputRef}
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search in your vault"
                    className="h-9 w-full rounded-full border border-[var(--border)] bg-[var(--surface)] pl-10 pr-8 text-[13.5px] text-[var(--text-primary)] outline-none transition-colors placeholder:text-[var(--text-muted)] focus:border-[var(--border-interactive)]"
                  />
                  {searchQuery && (
                    <button
                      type="button"
                      aria-label="Clear search"
                      onClick={() => setSearchQuery("")}
                      className="absolute right-3 text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    >
                      <X size={14} />
                    </button>
                  )}
                </div>
              </div>

              {/* Scrollable Alphabetical / Grouped List + Vertical Right A-Z Index */}
              <div className="relative flex min-h-0 flex-1">
                <div className="pl-desktop-scroll flex-1 space-y-4 pb-10 pl-5 pr-2 pt-1">
                  {groupedSections.length === 0 ? (
                    syncingVault && !initialSyncDone && !searchQuery ? (
                      <VaultLoadingOverlay visible contained />
                    ) : (
                      <div className="flex flex-col items-center justify-center py-24 text-center">
                        <div className="flex h-12 w-12 items-center justify-center rounded-[14px] bg-[var(--surface)] text-[var(--accent-text)]">
                          <Lock size={22} />
                        </div>
                        <div className="mt-3 text-[15px] font-semibold text-[var(--text-heading)]">
                          {searchQuery
                            ? "No matching items"
                            : `No items in ${sectionTitle}`}
                        </div>
                        <p className="mt-1 max-w-[320px] text-[13px] text-[var(--text-secondary)]">
                          {searchQuery
                            ? "Try a different keyword or clear the search filter."
                            : (emptyHints[activeSection] ??
                              "Add an item to save it in your vault.")}
                        </p>
                        {!searchQuery && (
                          <button
                            type="button"
                            onClick={() => setNewItemModalOpen(true)}
                            className="pl-mac-pill-btn mt-5 h-9 px-5 text-[13.5px]"
                          >
                            <Plus size={15} />
                            Add item
                          </button>
                        )}
                      </div>
                    )
                  ) : (
                    groupedSections.map((group) => (
                      <section
                        key={group.key}
                        id={`pl-group-${group.key}`}
                        className="space-y-1.5"
                      >
                        <div className="px-1 text-[12px] font-medium text-[var(--text-muted)]">
                          {group.label}
                        </div>
                        <div className="pl-mac-card divide-y divide-[var(--border-subtle)]">
                          {group.entries.map((entry) => {
                            const sub = entrySubtitle(entry.item);
                            return (
                              <button
                                key={entry.id}
                                type="button"
                                onClick={() => void handleOpenEntry(entry)}
                                className="flex w-full items-center gap-3.5 px-3.5 py-2 text-left transition hover:bg-[var(--surface-hover)]"
                              >
                                {renderRowIcon(entry)}
                                <div className="min-w-0 flex-1">
                                  <div className="truncate text-[14px] font-medium text-[var(--text-heading)]">
                                    {entryTitle(entry.item)}
                                  </div>
                                  {sub && (
                                    <div className="truncate text-[12px] text-[var(--text-secondary)]">
                                      {sub}
                                    </div>
                                  )}
                                </div>
                              </button>
                            );
                          })}
                        </div>
                      </section>
                    ))
                  )}
                </div>

                {/* Subtle right-edge vertical A-Z jump index (Screenshots 6 & 9) */}
                {showAlphaIndex && (
                  <div
                    aria-label="Alphabetical index"
                    className="flex w-5 shrink-0 flex-col items-center justify-center gap-0.5 pr-1 text-[10px] font-semibold text-[var(--accent-text)] select-none"
                  >
                    {groupedSections.map((group) => (
                      <button
                        key={group.key}
                        type="button"
                        onClick={() => {
                          document
                            .getElementById(`pl-group-${group.key}`)
                            ?.scrollIntoView({
                              behavior: "smooth",
                              block: "start",
                            });
                        }}
                        className="leading-[13px] opacity-80 hover:opacity-100"
                      >
                        {group.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}
        </main>

        {/* MODALS */}
        <NewItemModal
          open={newItemModalOpen}
          onClose={() => setNewItemModalOpen(false)}
          onPick={(spec) => {
            setNewItemModalOpen(false);
            setEditingEntry(null);
            setDraftSpec(spec);
            setEditorOpen(true);
          }}
          onImportCsvFile={(file) => void handleImportCsvFile(file)}
        />

        <ItemEditorModal
          open={editorOpen}
          draftSpec={draftSpec}
          editing={editingEntry}
          collections={collections}
          busy={busy}
          onClose={() => {
            setEditorOpen(false);
            setEditingEntry(null);
            setDraftSpec(null);
          }}
          onSave={handleSaveItem}
          onCreateCollection={handleCreateCollection}
        />

        <SettingsModal
          key={String(settingsOpen)}
          richIcons={richIcons}
          onRichIcons={setRichIcons}
          recoveryEnabled={bioRecovery}
          onSetRecovery={async (password) => {
            if (!password) {
              await native.biometricsClearVaultKey(recoveryAccount);
              setBioRecovery(false);
              return;
            }
            if (
              !native.isTauriRuntime() ||
              !recoveryAccount ||
              !biometricsEnrolled ||
              !(await native.biometricsAuthenticate(
                "Set up biometric recovery",
              ))
            )
              throw new Error("Enable Touch ID and authenticate to continue.");
            if (vaultSession.current !== unlocked)
              throw new Error("Unlock again to continue.");
            if (
              !(await native.biometricsStoreVaultKey(recoveryAccount, password))
            )
              throw new Error(
                "Couldn’t enable biometric recovery on this Mac.",
              );
            setBioRecovery(true);
          }}
          pinEnabled={pinEnabled}
          onPin={async (pin) => {
            if (!pinAccount) throw new Error("Sign in to set up a PIN.");
            if (pin) {
              const raw = fromBase64Url(unlocked.rawKeyBase64Url);
              try {
                const blob = await wrapVaultKeyWithPin(raw, pin);
                if (vaultSession.current !== unlocked)
                  throw new Error("Unlock again to enable PIN.");
                await native.sessionStoreSave(
                  pinAccount,
                  JSON.stringify({
                    vaultId: unlocked.vaultId,
                    keyVersion: unlocked.keyVersion,
                    blob,
                  }),
                );
              } finally {
                raw.fill(0);
              }
            } else await native.sessionStoreDelete(pinAccount);
            setPinEnabled(Boolean(pin));
          }}
          client={apiClient}
          lockOnExit={lockOnExit}
          onLockOnExit={setLockOnExit}
          universalClipboard={universalClipboard}
          onUniversalClipboard={setUniversalClipboard}
          onVerify={async (masterPassword) => {
            const checked = await unlockVaultWithMasterPassword({
              native,
              owner: unlocked.owner,
              masterPassword,
              mode: unlocked.mode,
            });
            if (
              vaultSession.current !== unlocked ||
              checked.rawKeyBase64Url !== unlocked.rawKeyBase64Url
            )
              throw new Error("Unlock your current vault again.");
          }}
          onUpdateKey={async (current, next) => {
            if (!apiClient)
              throw new Error("Sign in online to manage your account.");
            if (!current && next !== undefined && bioRecovery) {
              const verified = await native.biometricsLoadVaultKey(
                recoveryAccount,
                "Reset your Master Password",
              );
              if (!verified || vaultSession.current !== unlocked)
                throw new Error("Touch ID verification failed.");
              current = verified;
            }
            const key = await updateAccountKey(
              apiClient,
              unlocked,
              native,
              current,
              next,
            );
            if (next !== undefined && bioRecovery) {
              await native.biometricsClearVaultKey(recoveryAccount);
              setBioRecovery(false);
            }
            if (next !== undefined && pinEnabled) {
              await native.sessionStoreDelete(pinAccount);
              setPinEnabled(false);
            }
            return key;
          }}
          onExport={async () => {
            if (vaultSession.current !== unlocked)
              throw new Error("Unlock again to export.");
            const names = new Map(collections.map((c) => [c.id, c.title]));
            const files = exportVaultCsvFiles(
              entries.filter((e) => !e.item.trashedAt).map((e) => e.item),
              names,
            );
            await saveExport(buildZipArchive(files), "zip");
          }}
          onBackup={async (backupPassword, file) => {
            const { owner, vaultId, keyVersion } = unlocked;
            if (!file) {
              const items = entries
                .filter((e) => !e.item.trashedAt)
                .map((e) => ({
                  itemId: e.id,
                  revision: e.revision,
                  plaintext: e.item,
                }));
              const data = await exportEncryptedBackup({
                owner,
                vaultId,
                keyVersion,
                backupPassword,
                items,
              });
              if (vaultSession.current !== unlocked)
                throw new Error("Unlock again to export.");
              await saveExport(new TextEncoder().encode(data), "json");
              return "Encrypted backup saved.";
            }
            if (file.size > 10 * 1024 * 1024)
              throw new Error("Backup exceeds 10 MiB.");
            const data = await importEncryptedBackup({
              owner,
              backupPassword,
              serializedBackup: await file.text(),
            });
            const existing = new Set(
              (await native.dbListVaultItems(vaultId)).map((row) => row.itemId),
            );
            let restored = 0;
            try {
              for (const { itemId, plaintext } of data.items) {
                if (
                  !isVaultItemRecord(plaintext) ||
                  existing.has(itemId) ||
                  plaintext.trashedAt
                )
                  continue;
                if (vaultSession.current !== unlocked)
                  throw new Error("Unlock your vault to continue restoring.");
                await saveEncryptedVaultItem({
                  native,
                  vault: unlocked,
                  itemId,
                  plaintext,
                  queueCloudMutation: unlocked.mode === "cloud",
                });
                restored++;
              }
            } finally {
              if (vaultSession.current === unlocked)
                await reloadVaultItems(unlocked);
              if (
                vaultSession.current === unlocked &&
                restored &&
                unlocked.mode === "cloud"
              )
                void runCloudSync(unlocked);
            }
            return "Restored " + restored + " missing items.";
          }}
          open={settingsOpen}
          onClose={() => setSettingsOpen(false)}
          {...(onlineSession?.email
            ? { accountEmail: onlineSession.email }
            : {})}
          syncState={syncState}
          itemCount={entries.length}
          biometrics={biometrics}
          biometricsEnrolled={biometricsEnrolled}
          autoLockOnSleep={autoLockOnSleep}
          autoLockMinutes={autoLockMinutes}
          clipboardClearSeconds={clipboardClearSeconds}
          theme={theme}
          onToggleBiometrics={handleToggleBiometrics}
          onChangeAutoLockOnSleep={setAutoLockOnSleep}
          onChangeAutoLockMinutes={setAutoLockMinutes}
          onChangeClipboardClearSeconds={setClipboardClearSeconds}
          onChangeTheme={setTheme}
          onSyncNow={async () => {
            const outcome = await runCloudSync(unlocked, { manual: true });
            if (outcome === "ok") {
              showToast("Vault synced");
            } else if (outcome === "retry") {
              showToast("Will finish syncing in the background");
            }
          }}
          onImportCsvFile={(file) => void handleImportCsvFile(file)}
          onLockNow={() => lockVault()}
          onLogOut={handleLogOut}
        />

        <QuickAccessModal
          open={quickAccessOpen}
          entries={entries}
          onClose={() => setQuickAccessOpen(false)}
          onCopy={(val, label, isSecret) =>
            void handleCopy(val, label, isSecret)
          }
          onSelectEntry={(entry) => {
            setActiveSection("all");
            void handleOpenEntry(entry);
          }}
        />

        {/* Create Collection Modal */}
        {newCollectionModalOpen && (
          <div
            className="pl-mac-modal-backdrop"
            onClick={() => setNewCollectionModalOpen(false)}
          >
            <form
              role="dialog"
              aria-modal="true"
              aria-label="New collection"
              onClick={(e) => e.stopPropagation()}
              onSubmit={(e) => {
                e.preventDefault();
                void handleCreateCollection(newCollectionTitle).then(() => {
                  setNewCollectionModalOpen(false);
                });
              }}
              className="pl-mac-modal max-w-[360px] p-5"
            >
              <div className="flex items-center justify-between">
                <h2 className="text-[16px] font-semibold text-[var(--text-heading)]">
                  New collection
                </h2>
                <button
                  type="button"
                  onClick={() => setNewCollectionModalOpen(false)}
                  className="pl-mac-circle-btn h-7 w-7"
                >
                  <X size={14} />
                </button>
              </div>
              <div className="pl-auth-input-box mt-4">
                <label className="block text-[11px] font-medium text-[var(--accent-text)]">
                  Collection name
                </label>
                <input
                  value={newCollectionTitle}
                  onChange={(e) => setNewCollectionTitle(e.target.value)}
                  placeholder="e.g. Work, Finance, Travel"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <button
                type="submit"
                disabled={!newCollectionTitle.trim()}
                className="pl-mac-pill-btn mt-4 w-full"
              >
                Create collection
              </button>
            </form>
          </div>
        )}

        {/* Protected Secure Note Master Password Fallback Modal */}
        {protectedPromptEntry && (
          <div
            className="pl-mac-modal-backdrop"
            onClick={() => setProtectedPromptEntry(null)}
          >
            <form
              role="dialog"
              aria-modal="true"
              aria-label="Unlock secure item"
              onClick={(e) => e.stopPropagation()}
              onSubmit={(e) => {
                e.preventDefault();
                void handleVerifyProtectedPassword();
              }}
              className="pl-mac-modal max-w-[360px] p-5"
            >
              <h2 className="text-[16px] font-semibold text-[var(--text-heading)]">
                Unlock this secure item
              </h2>
              <p className="mt-1 text-[13px] text-[var(--text-secondary)]">
                Enter your Master Password to view &ldquo;
                {entryTitle(protectedPromptEntry.item)}&rdquo;.
              </p>
              {protectedError && (
                <div className="mt-3 rounded-[10px] bg-[var(--status-danger-surface)] px-3 py-2 text-[12.5px] text-[var(--danger)]">
                  {protectedError}
                </div>
              )}
              <div className="pl-auth-input-box mt-4">
                <label className="block text-[11px] font-medium text-[var(--accent-text)]">
                  Master Password
                </label>
                <input
                  type="password"
                  value={protectedPassword}
                  onChange={(e) => setProtectedPassword(e.target.value)}
                  placeholder="Enter Master Password"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="mt-4 flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setProtectedPromptEntry(null)}
                  className="pl-mac-pill-secondary h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={!protectedPassword}
                  className="pl-mac-pill-btn h-9 px-5 text-[13.5px]"
                >
                  Unlock
                </button>
              </div>
            </form>
          </div>
        )}

        {/* QR Device Pairing Approval Modal (from passluma://pair deep link) */}
        {pendingQrPair && (
          <div
            className="pl-mac-modal-backdrop"
            onClick={() => !qrPairBusy && setPendingQrPair(null)}
          >
            <form
              role="dialog"
              aria-modal="true"
              aria-label="Approve new device"
              onClick={(e) => e.stopPropagation()}
              onSubmit={(e) => {
                e.preventDefault();
                void handleApproveQrPairing();
              }}
              className="pl-mac-modal max-w-[380px] p-5"
            >
              <div className="flex items-center justify-between">
                <h2 className="text-[16px] font-semibold text-[var(--text-heading)]">
                  Approve new device
                </h2>
                <button
                  type="button"
                  aria-label="Close"
                  disabled={qrPairBusy}
                  onClick={() => setPendingQrPair(null)}
                  className="pl-mac-circle-btn h-7 w-7"
                >
                  <X size={14} />
                </button>
              </div>
              <p className="mt-1.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
                Allow{" "}
                <strong className="font-semibold text-[var(--text-heading)]">
                  {pendingQrPair.deviceLabel ?? "this new PassLuma device"}
                </strong>{" "}
                to access your encrypted account?
              </p>
              {qrPairError && (
                <div className="mt-3 rounded-[10px] bg-[var(--status-danger-surface)] px-3 py-2 text-[12.5px] text-[var(--danger)]">
                  {qrPairError}
                </div>
              )}
              {!biometrics.available && (
                <div className="pl-auth-input-box mt-4">
                  <label className="block text-[11px] font-medium text-[var(--accent-text)]">
                    Master Password
                  </label>
                  <input
                    type="password"
                    value={qrPairPassword}
                    onChange={(e) => setQrPairPassword(e.target.value)}
                    placeholder="Enter Master Password"
                    autoFocus
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
              )}
              <div className="mt-4 flex justify-end gap-2">
                <button
                  type="button"
                  disabled={qrPairBusy}
                  onClick={() => setPendingQrPair(null)}
                  className="pl-mac-pill-secondary h-9 px-4"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={qrPairBusy}
                  className="pl-mac-pill-btn h-9 px-5 text-[13.5px]"
                >
                  {qrPairBusy ? "Approving…" : "Approve device"}
                </button>
              </div>
            </form>
          </div>
        )}

        {/* Dedicated Add 2FA Token Modal (from Authenticator tab) */}
        {totpSetupEntry && totpSetupEntry.item.schema === 1 && (
          <div
            className="pl-mac-modal-backdrop"
            onClick={() => setTotpSetupEntry(null)}
          >
            <form
              role="dialog"
              aria-modal="true"
              aria-label="Add 2FA token"
              onClick={(e) => e.stopPropagation()}
              onSubmit={(e) => {
                e.preventDefault();
                const cleaned = totpSetupCode.trim();
                if (!cleaned || !isValidTotpSetup(cleaned)) {
                  setTotpSetupError(
                    "Enter a valid Base32 setup code or otpauth:// URI.",
                  );
                  return;
                }
                const target = totpSetupEntry;
                if (target.item.schema !== 1) return;
                void handleSaveItem(
                  {
                    ...target.item,
                    totp: cleaned,
                    updatedAt: new Date().toISOString(),
                  },
                  target,
                ).then(() => {
                  setTotpSetupEntry(null);
                  setTotpSetupCode("");
                  setTotpSetupError(null);
                  showToast("2FA token added");
                });
              }}
              className="pl-mac-modal max-w-[380px] p-5"
            >
              <div className="flex items-center justify-between">
                <h2 className="text-[16px] font-semibold text-[var(--text-heading)]">
                  Add 2FA token for {entryTitle(totpSetupEntry.item)}
                </h2>
                <button
                  type="button"
                  aria-label="Close"
                  onClick={() => setTotpSetupEntry(null)}
                  className="pl-mac-circle-btn h-7 w-7"
                >
                  <X size={14} />
                </button>
              </div>
              <p className="mt-1.5 text-[13px] leading-relaxed text-[var(--text-secondary)]">
                Look for &ldquo;Can&apos;t scan the QR code?&rdquo; on the
                site&apos;s security settings and paste the setup key below.
              </p>
              {totpSetupError && (
                <div className="mt-3 rounded-[10px] bg-[var(--status-danger-surface)] px-3 py-2 text-[12.5px] text-[var(--danger)]">
                  {totpSetupError}
                </div>
              )}
              <div className="pl-auth-input-box mt-4">
                <label className="block text-[11px] font-medium text-[var(--accent-text)]">
                  Setup code
                </label>
                <input
                  value={totpSetupCode}
                  onChange={(e) => {
                    setTotpSetupCode(e.target.value);
                    setTotpSetupError(null);
                  }}
                  placeholder="Setup code"
                  autoFocus
                  autoComplete="off"
                  className="pl-mac-inline-input mt-0.5 font-mono text-[13.5px]"
                />
              </div>
              <button
                type="submit"
                disabled={!totpSetupCode.trim() || busy}
                className="pl-mac-pill-btn mt-4 w-full"
              >
                Add 2FA token
              </button>
            </form>
          </div>
        )}

        {/* Subtle Floating Toast */}
        {toast && (
          <div
            role="status"
            className="pl-anim-toast fixed bottom-5 right-5 z-50 rounded-full border border-[var(--border)] bg-[var(--surface-elevated)] px-4 py-2 text-[13px] font-medium text-[var(--text-heading)] shadow-xl"
          >
            {toast}
          </div>
        )}
      </div>
    </RichIconsProvider>
  );
}
