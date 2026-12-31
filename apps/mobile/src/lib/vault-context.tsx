import {
  MAX_ATTACHMENT_CIPHERTEXT_BYTES,
  MAX_ITEM_ATTACHMENTS,
  browserEnrollmentMaterial,
  browserEnrollmentMessage,
  claimPendingEmailInviteShare,
  createEncryptedSharePackage,
  createKeylessPendingEmailInvitePackage,
  createSharingIdentity,
  decryptAttachmentBlob,
  decryptSharedItemPackage,
  encryptAttachmentBlob,
  fromBase64Url,
  importAesGcmKey,
  openSharingKeyring,
  parseRecoveryKey,
  passwordChangeMessage,
  recoveryChallengeDeviceMessage,
  recoveryEnvelopeChangeMessage,
  rewrapCloudVaultPassword,
  rotateCloudRecoveryMaterial,
  rotateKeylessPendingEmailInvitePackage,
  rotateSharePackageKey,
  sanitizeAttachmentFileName,
  sealSharingKeyring,
  sharePermissionAllowsShare,
  signRecoveryProof,
  toBase64Url,
  unwrapRawVaultKeyWithPassword,
  unwrapRawVaultKeyWithRecoverySecret,
  updateSharedItemPackage,
  utf8Bytes,
  validateKdfParams,
  validateKeyEnvelopeV1,
  validateRecoveryEnvelopeV1,
  validateVaultId,
  wrapRawVaultKeyWithPassword,
  type SharePermission,
  type SharingKeyringPlaintextV1,
  type SharingPublicKeyBundleV1,
  type VaultAttachmentRefV1,
  type VaultItemPlaintext,
  type VaultOwner,
} from "@passluma/crypto";
import {
  clearPwnedPrefixCache,
  type SyncHubInfo,
} from "@passluma/vault-core";
import { usePreventScreenCapture } from "expo-screen-capture";
import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { Alert, AppState, type AppStateStatus } from "react-native";
import {
  MobileApiError,
  buildInitializeVaultPayload,
  createMobileApiClient,
  isVaultAlreadyInitializedError,
  isVaultNotFoundError,
  type CloudVaultMetadata,
  type RawIncomingShare,
  type RawOutgoingShare,
} from "./api-client";
import {
  previewDecryptedAttachment,
  purgeDecryptedAttachmentPreviews,
  type PickedAttachmentFile,
} from "./attachments";
import {
  clearAutofillIndex,
  clearPendingCredentialExchange,
  consumePendingCredentialExchange,
  drainAutofillRecentUses,
  drainPendingAutofillSaves,
  drainPendingPasskeySaves,
  syncAutofillIndex,
} from "./autofill-sync";
import {
  disableBiometricRecovery,
  disableBiometricUnlock,
  enableBiometricRecovery,
  enableBiometricSecrets,
  enableBiometricUnlock,
  loadBiometricRecoveryPassword,
  unlockWithBiometrics,
} from "./biometrics";
import {
  fetchWithTimeout,
  isAllowedAttachmentPresignedUrl,
} from "./fetch-timeout";
import {
  hydrateBreachCacheFromDisk,
  resetMobileNotificationsMemoryCache,
} from "./mobile-cache-stores";
import {
  configureClipboardPreferences,
  copySensitiveToClipboard,
} from "./clipboard";
import { getMobileAttestProvider } from "./app-attest";
import { dismissTurnstileOverlay } from "./turnstile-bridge";
import {
  completeCognitoEmailOtp,
  refreshCognitoSession,
  startCognitoEmailOtp,
  type CognitoOtpChallenge,
} from "./cognito-auth";
import {
  exportDPoPPrivateJwk,
  generateDeviceDPoPKeyPair,
  importDPoPKeyPair,
  signWithDPoPKey,
  type DPoPKeyPair,
} from "./dpop";
import { clearSharesCache, wipeLocalVaultDb } from "./local-db";
import {
  loadMobileRuntimeConfig,
  type MobileRuntimeConfig,
} from "./mobile-config";
import {
  DEFAULT_AUTO_LOCK_MS,
  cacheAutofillVaultContext,
  clearAutofillVaultContext,
  clearNativeUnlockedSession,
  deleteHardwareDPoPKey,
  getNativeAutoLockTimeoutMs,
  getOrCreateHardwareDPoPKeyPair,
  hasHardwareDPoPKey,
  setNativeAutoLockTimeoutMs,
  setNativeUnlockedSession,
  writeIosSafariSyncState,
} from "./native-autofill";
import {
  clearPinVaultKey,
  hasStoredPin,
  loadVaultKeyWithPin,
  savePinVaultKey,
} from "./pin-unlock";
import {
  DEFAULT_MOBILE_PREFS,
  clearDeviceKeyJwk,
  clearOnlineSession,
  loadAccountHint,
  loadDeviceKeyJwk,
  loadMobilePrefs,
  loadOnlineSession,
  saveAccountHint,
  saveDeviceKeyJwk,
  saveMobilePrefs,
  saveOnlineSession,
  wipeAllSecureSecrets,
  type StoredMobilePrefs,
} from "./secure-storage";
import {
  isSyncHubInfoExpiring,
  nextSyncHubAuthRefreshDelayMs,
  runMobileSyncCycle,
  selectNextSyncHubInfo,
} from "./sync-engine";
import {
  entryTitle,
  isLoginItem,
  type MobileVaultEntry,
} from "./vault-helpers";
import { createSqliteSyncStorage } from "./vault-snapshot";
import {
  loadDecryptedVaultData,
  loadDecryptedVaultItemsByIds,
  loadEncryptedSharesCache,
  loadVaultMetadata,
  persistAndQueueCollectionUpsert,
  persistAndQueueDelete,
  persistAndQueueUpsert,
  persistAndQueueUpsertBatch,
  saveEncryptedSharesCache,
  saveVaultMetadata,
  type MobileVaultCollection,
} from "./vault-storage";

export type MobileAuthState =
  | "UNAUTHENTICATED"
  | "EMAIL_OTP"
  | "VAULT_LOCKED"
  | "VAULT_UNLOCKED"
  | "REVOKED_WIPING";

export type MobileIncomingShare = {
  shareId: string;
  ownerSubject: string;
  ownerEmail: string;
  inviteMode?: "direct" | "email_invite";
  itemLabel?: string;
  itemType?: "login" | "note";
  status: RawIncomingShare["status"];
  expired: boolean;
  permission: SharePermission;
  expiresAt?: number;
  createdAt: string;
  updatedAt: string;
  plaintext?: VaultItemPlaintext;
  raw: RawIncomingShare;
};

export type MobileOutgoingShare = {
  shareId: string;
  recipientSubject: string;
  recipientEmail: string;
  inviteMode?: "direct" | "email_invite";
  itemLabel?: string;
  itemType?: "login" | "note";
  sourceItemId?: string;
  status: RawOutgoingShare["status"];
  expired: boolean;
  permission: SharePermission;
  expiresAt?: number;
  createdAt: string;
  updatedAt: string;
  plaintext?: VaultItemPlaintext;
  raw: RawOutgoingShare;
};

export type MobileShareLink = {
  linkId: string;
  expiresAt: number;
};

export type LiveShareBanner = {
  shareId: string;
  ownerEmail: string;
  itemTitle: string;
};

export type MobileApiClient = ReturnType<typeof createMobileApiClient>;

export type VaultContextValue = {
  runtimeConfig: MobileRuntimeConfig | null;
  apiClient: MobileApiClient | null;
  authState: MobileAuthState;
  authReady: boolean;
  email: string | null;
  owner: VaultOwner | null;
  vaultMeta: CloudVaultMetadata | null;
  needsVaultSetup: boolean;
  checkingVaultSetup: boolean;
  biometricsEnabled: boolean;
  pinEnabled: boolean;
  hardwareDeviceKeyActive: boolean;
  autoLockMs: number;
  setAutoLockMs: (timeoutMs: number) => Promise<void>;
  lockOnExit: boolean;
  setLockOnExit: (enabled: boolean) => Promise<void>;
  showRichIcons: boolean;
  setShowRichIcons: (enabled: boolean) => Promise<void>;
  clearClipboardAfter5Min: boolean;
  setClearClipboardAfter5Min: (enabled: boolean) => Promise<void>;
  universalClipboard: boolean;
  setUniversalClipboard: (enabled: boolean) => Promise<void>;
  biometricRecovery: boolean;
  setBiometricRecovery: (
    enabled: boolean,
    currentPassword?: string,
  ) => Promise<void>;
  completeBiometricsOnboarding: (opts: {
    enableBiometrics: boolean;
    enableBiometricRecovery: boolean;
  }) => Promise<void>;
  clearPendingOnboardingPassword: () => void;
  pendingAutofillPrompt: boolean;
  markPendingAutofillPrompt: () => void;
  consumePendingAutofillPrompt: () => void;
  receiveEmails: boolean;
  setReceiveEmails: (enabled: boolean) => Promise<void>;
  entries: MobileVaultEntry[];
  collections: MobileVaultCollection[];
  createCollection: (title: string) => Promise<MobileVaultCollection>;
  renameCollection: (collectionId: string, newTitle: string) => Promise<void>;
  deleteCollection: (collectionId: string) => Promise<void>;
  incomingShares: MobileIncomingShare[];
  outgoingShares: MobileOutgoingShare[];
  shareLinks: MobileShareLink[];
  sharesLoading: boolean;
  liveShareBanner: LiveShareBanner | null;
  dismissLiveShareBanner: () => void;
  refreshShares: (opts?: { silent?: boolean }) => Promise<void>;
  shareVaultItem: (params: {
    itemId: string;
    recipients: { email: string; publicBundle?: SharingPublicKeyBundleV1 }[];
    permission: SharePermission;
  }) => Promise<void>;
  updateOutgoingSharePermission: (
    share: MobileOutgoingShare,
    nextPermission: SharePermission,
    options?: { resendInvite?: boolean },
  ) => Promise<void>;
  resendOutgoingShareInvite: (share: MobileOutgoingShare) => Promise<void>;
  respondToIncomingShare: (
    shareId: string,
    decision: "accept" | "decline",
    claimSecret?: string,
  ) => Promise<void>;
  updateSharedItem: (
    shareId: string,
    nextPlaintext: VaultItemPlaintext,
  ) => Promise<void>;
  revokeShareById: (shareId: string) => Promise<void>;
  revokeSharedOwnerAccess: (share: MobileIncomingShare) => Promise<string>;
  updateSharedOwnerPermission: (
    share: MobileIncomingShare,
    nextPermission: SharePermission,
  ) => Promise<string>;
  createOneTimeShareLink: (itemId: string) => Promise<string>;
  revokeShareLinkById: (linkId: string) => Promise<void>;
  lastSyncedAt: number | null;
  initialSyncDone: boolean;
  syncing: boolean;
  syncProgress: string | null;
  syncError: string | null;
  beginEmailSignIn: (email: string) => Promise<"EMAIL_OTP" | "VAULT_LOCKED">;
  resendEmailOtp: () => Promise<void>;
  verifyEmailOtp: (code: string) => Promise<void>;
  createVaultWithMasterPassword: (password: string) => Promise<void>;
  unlockWithMasterPassword: (password: string) => Promise<void>;
  unlockWithBiometric: () => Promise<boolean>;
  unlockWithPin: (pin: string) => Promise<void>;
  recoverWithRecoveryKey: (
    recoveryKey: string,
    newPassword: string,
    totpCode?: string,
  ) => Promise<void>;
  recoverWithBiometrics: (newPassword: string) => Promise<void>;
  verifyMasterPassword: (password: string) => Promise<boolean>;
  changeMasterPassword: (
    currentPassword: string,
    newPassword: string,
  ) => Promise<void>;
  rotateRecoveryKey: (currentPassword: string) => Promise<string>;
  setBiometricsEnabled: (enabled: boolean) => Promise<void>;
  enablePin: (pin: string) => Promise<void>;
  disablePin: () => Promise<void>;
  syncNow: () => Promise<void>;
  lockVault: () => void;
  returnToWelcome: () => void;
  signOut: () => Promise<void>;
  handleDeviceRevoked: () => Promise<void>;
  markItemUsed: (id: string) => void;
  upsertEntry: (entry: MobileVaultEntry) => Promise<void>;
  upsertEntriesBatch: (entries: MobileVaultEntry[]) => Promise<void>;
  softDeleteEntry: (id: string) => Promise<void>;
  restoreEntry: (id: string) => Promise<void>;
  permanentlyDeleteEntry: (id: string) => Promise<void>;
  uploadAttachment: (
    itemId: string,
    file: PickedAttachmentFile,
  ) => Promise<VaultAttachmentRefV1>;
  downloadAndPreviewAttachment: (ref: VaultAttachmentRefV1) => Promise<void>;
  renameItemAttachment: (
    itemId: string,
    attachmentId: string,
    newFileName: string,
  ) => Promise<void>;
  deleteItemAttachment: (itemId: string, attachmentId: string) => Promise<void>;
};

const VaultContext = createContext<VaultContextValue | null>(null);
const ShowRichIconsContext = createContext<boolean>(true);

export function VaultProvider({ children }: { children: ReactNode }) {
  usePreventScreenCapture();

  const runtimeConfig = useMemo(() => {
    try {
      return loadMobileRuntimeConfig();
    } catch {
      return null;
    }
  }, []);

  const [authState, setAuthState] =
    useState<MobileAuthState>("UNAUTHENTICATED");
  const [authReady, setAuthReady] = useState(false);
  const [email, setEmail] = useState<string | null>(null);
  const [subject, setSubject] = useState<string | null>(null);
  const [vaultMeta, setVaultMeta] = useState<CloudVaultMetadata | null>(null);
  const [needsVaultSetup, setNeedsVaultSetup] = useState(false);
  const [checkingVaultSetup, setCheckingVaultSetup] = useState(false);
  const [biometricsEnabled, setBiometricsState] = useState(false);
  const [pinEnabled, setPinEnabled] = useState(false);
  const [hardwareDeviceKeyActive, setHardwareDeviceKeyActive] = useState(false);
  const [pendingAutofillPrompt, setPendingAutofillPrompt] = useState(false);
  const [autoLockMs, setAutoLockMsState] = useState<number>(DEFAULT_AUTO_LOCK_MS);
  const [mobilePrefs, setMobilePrefs] = useState<StoredMobilePrefs>({
    ...DEFAULT_MOBILE_PREFS,
  });
  const [entries, setEntries] = useState<MobileVaultEntry[]>([]);
  const [collections, setCollections] = useState<MobileVaultCollection[]>([]);
  const [incomingShares, setIncomingShares] = useState<MobileIncomingShare[]>([]);
  const [outgoingShares, setOutgoingShares] = useState<MobileOutgoingShare[]>([]);
  const [shareLinks, setShareLinks] = useState<MobileShareLink[]>([]);
  const [sharesLoading, setSharesLoading] = useState(false);
  const [liveShareBanner, setLiveShareBanner] =
    useState<LiveShareBanner | null>(null);
  const [lastSyncedAt, setLastSyncedAt] = useState<number | null>(null);
  const [initialSyncDone, setInitialSyncDone] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [syncProgress, setSyncProgress] = useState<string | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const backgroundedAtRef = useRef<number | null>(null);
  const otpChallengeRef = useRef<CognitoOtpChallenge | null>(null);
  const deviceKeyRef = useRef<DPoPKeyPair | null>(null);
  const vaultKeyRef = useRef<CryptoKey | null>(null);
  const rawVaultKeyRef = useRef<Uint8Array | null>(null);
  const sharingKeyringRef = useRef<SharingKeyringPlaintextV1 | null>(null);
  const pendingOnboardingPasswordRef = useRef<string | null>(null);
  const vaultMetaRef = useRef<CloudVaultMetadata | null>(null);
  const syncHubConnectedRef = useRef(false);
  const syncHubAuthRefreshBackoffRef = useRef(0);
  const syncHubAuthRefreshTimerRef = useRef<ReturnType<typeof setTimeout> | null>(
    null,
  );
  const resetSyncHubAuthRefreshState = useCallback(() => {
    if (syncHubAuthRefreshTimerRef.current) {
      clearTimeout(syncHubAuthRefreshTimerRef.current);
      syncHubAuthRefreshTimerRef.current = null;
    }
    syncHubAuthRefreshBackoffRef.current = 0;
  }, []);
  const lastMetaRefreshAtRef = useRef(0);
  const lastSyncedAtRef = useRef<number | null>(null);
  const lastSharesFingerprintRef = useRef("");
  const lastPollAtRef = useRef(0);
  const syncNowRef = useRef<(opts?: { silent?: boolean }) => Promise<void>>(
    async () => undefined,
  );
  const refreshSharesRef = useRef<
    (opts?: { silent?: boolean }) => Promise<void>
  >(async () => undefined);
  const initialSharesHydratedRef = useRef(false);
  const knownPendingShareIdsRef = useRef<Set<string>>(new Set());
  const entriesRef = useRef<MobileVaultEntry[]>([]);
  const outgoingSharesRef = useRef<MobileOutgoingShare[]>([]);
  const processedOwnerRevocationsRef = useRef<Set<string>>(new Set());
  const updateSharedItemRef = useRef<
    (shareId: string, nextPlaintext: VaultItemPlaintext) => Promise<void>
  >(async () => undefined);
  const upsertEntryRef = useRef<
    (
      next: MobileVaultEntry,
      opts?: { skipShareSync?: boolean },
    ) => Promise<void>
  >(async () => undefined);
  const permanentlyDeleteEntryRef = useRef<(id: string) => Promise<void>>(
    async () => undefined,
  );
  const showRichIconsRef = useRef<boolean>(DEFAULT_MOBILE_PREFS.showRichIcons);
  const drainPendingSavesRef = useRef<() => Promise<void>>(async () => undefined);
  const [syncHubInfo, setSyncHubInfo] = useState<SyncHubInfo | null>(null);
  const knownSyncHeadRef = useRef(0);

  useEffect(() => {
    entriesRef.current = entries;
  }, [entries]);

  useEffect(() => {
    outgoingSharesRef.current = outgoingShares;
  }, [outgoingShares]);

  useEffect(() => {
    showRichIconsRef.current = mobilePrefs.showRichIcons;
    if (vaultKeyRef.current && entriesRef.current.length > 0) {
      void syncAutofillIndex(entriesRef.current, {
        showRichIcons: mobilePrefs.showRichIcons,
      });
    }
  }, [mobilePrefs.showRichIcons]);

  useEffect(() => {
    void writeIosSafariSyncState(
      authState === "VAULT_UNLOCKED",
      authState === "VAULT_UNLOCKED" ? email : null,
    );
  }, [authState, email]);

  const owner = useMemo<VaultOwner | null>(
    () =>
      runtimeConfig && subject
        ? { issuer: runtimeConfig.issuer, subject }
        : subject
          ? { issuer: "https://passluma.local", subject }
          : null,
    [runtimeConfig, subject],
  );

  const clearInMemoryKeys = useCallback(() => {
    vaultKeyRef.current = null;
    sharingKeyringRef.current = null;
    pendingOnboardingPasswordRef.current = null;
    if (rawVaultKeyRef.current) {
      rawVaultKeyRef.current.fill(0);
      rawVaultKeyRef.current = null;
    }
    initialSharesHydratedRef.current = false;
    knownPendingShareIdsRef.current.clear();
    processedOwnerRevocationsRef.current.clear();
    setLiveShareBanner(null);
    void clearNativeUnlockedSession();
  }, []);

  useEffect(() => {
    let active = true;
    // SEC-35: Sweep any stale temp preview/export files left in app cache on startup.
    purgeDecryptedAttachmentPreviews();
    void Promise.all([
      loadAccountHint(),
      getNativeAutoLockTimeoutMs(),
      hasStoredPin(),
      hasHardwareDPoPKey(),
      loadMobilePrefs(),
    ]).then(([hint, timeout, hasPin, hasHwKey, prefs]) => {
      if (!active) return;
      const effectiveTimeout = prefs.autoLockMs ?? timeout;
      setMobilePrefs(prefs);
      setAutoLockMsState(effectiveTimeout);
      configureClipboardPreferences({
        clearAfter5Min: prefs.clearClipboardAfter5Min,
        universalClipboard: prefs.universalClipboard,
      });
      setPinEnabled(hasPin);
      setHardwareDeviceKeyActive(hasHwKey);
      if (hint) {
        setEmail(hint.email);
        setSubject(hint.subject);
        setBiometricsState(hint.biometricsEnabled);
        setAuthState("VAULT_LOCKED");
      }
      setAuthReady(true);
    });
    return () => {
      active = false;
    };
  }, []);

  // INV-02: Zero/discard keys, decrypted entries, and temp attachment previews synchronously on lock.
  const lockVault = useCallback(() => {
    clearInMemoryKeys();
    purgeDecryptedAttachmentPreviews();
    resetMobileNotificationsMemoryCache();
    clearPwnedPrefixCache();
    setSyncHubInfo(null);
    syncHubConnectedRef.current = false;
    resetSyncHubAuthRefreshState();
    lastMetaRefreshAtRef.current = 0;
    lastSyncedAtRef.current = null;
    lastSharesFingerprintRef.current = "";
    knownSyncHeadRef.current = 0;
    setEntries([]);
    setCollections([]);
    setIncomingShares([]);
    setOutgoingShares([]);
    setShareLinks([]);
    setInitialSyncDone(false);
    setAuthState((prev) =>
      prev === "VAULT_UNLOCKED" ? "VAULT_LOCKED" : prev,
    );
  }, [clearInMemoryKeys, resetSyncHubAuthRefreshState]);

  // INV-04: Immediate lock + local SQLite + SecureStore + hardware key + clipboard wipe on `403 device_revoked`.
  const handleDeviceRevoked = useCallback(async () => {
    setAuthState("REVOKED_WIPING");
    clearInMemoryKeys();
    purgeDecryptedAttachmentPreviews();
    resetMobileNotificationsMemoryCache();
    clearPwnedPrefixCache();
    setSyncHubInfo(null);
    syncHubConnectedRef.current = false;
    resetSyncHubAuthRefreshState();
    lastMetaRefreshAtRef.current = 0;
    lastSharesFingerprintRef.current = "";
    knownSyncHeadRef.current = 0;
    deviceKeyRef.current = null;
    vaultMetaRef.current = null;
    setVaultMeta(null);
    setNeedsVaultSetup(false);
    setCheckingVaultSetup(false);
    setEntries([]);
    setCollections([]);
    setIncomingShares([]);
    setOutgoingShares([]);
    setShareLinks([]);
    setEmail(null);
    setSubject(null);
    setBiometricsState(false);
    setPinEnabled(false);
    setHardwareDeviceKeyActive(false);
    setPendingAutofillPrompt(false);
    setMobilePrefs({ ...DEFAULT_MOBILE_PREFS });
    setLastSyncedAt(null);
    setInitialSyncDone(false);
    setSyncError(null);
    try {
      await Promise.all([
        wipeLocalVaultDb().catch(() => undefined),
        wipeAllSecureSecrets().catch(() => undefined),
        deleteHardwareDPoPKey().catch(() => undefined),
        clearAutofillIndex().catch(() => undefined),
        clearPendingCredentialExchange().catch(() => undefined),
        clearAutofillVaultContext().catch(() => undefined),
        copySensitiveToClipboard("", 0).catch(() => undefined),
      ]);
    } finally {
      setAuthState("UNAUTHENTICATED");
    }
  }, [clearInMemoryKeys, resetSyncHubAuthRefreshState]);

  const getOrCreateDeviceKeyPair = useCallback(async (): Promise<DPoPKeyPair> => {
    if (deviceKeyRef.current) return deviceKeyRef.current;

    // 1. Prefer existing hardware-locked Android Keystore EC P-256 key (F-03)
    if (await hasHardwareDPoPKey()) {
      const hw = await getOrCreateHardwareDPoPKeyPair();
      if (hw) {
        deviceKeyRef.current = hw;
        setHardwareDeviceKeyActive(true);
        return hw;
      }
    }

    // 2. Preserve existing enrolled software key so live sessions stay unbroken until next sign-in
    const stored = await loadDeviceKeyJwk();
    if (stored) {
      const imported = await importDPoPKeyPair(stored);
      deviceKeyRef.current = imported;
      setHardwareDeviceKeyActive(false);
      return imported;
    }

    // 3. Fresh device enrollment: generate hardware-locked non-exportable Keystore P-256 key first
    const hw = await getOrCreateHardwareDPoPKeyPair();
    if (hw) {
      deviceKeyRef.current = hw;
      setHardwareDeviceKeyActive(true);
      return hw;
    }

    // 4. Platform fallback (iOS/web)
    const generated = await generateDeviceDPoPKeyPair();
    const privateJwk = await exportDPoPPrivateJwk(generated.privateKey!);
    await saveDeviceKeyJwk(privateJwk);
    const nonExtractable = await importDPoPKeyPair(privateJwk);
    deviceKeyRef.current = nonExtractable;
    setHardwareDeviceKeyActive(false);
    return nonExtractable;
  }, []);

  const getValidAccessToken = useCallback(async (): Promise<string> => {
    if (!runtimeConfig) throw new Error("Live backend is not configured.");
    const session = await loadOnlineSession();
    if (!session) throw new Error("Not signed in. Please sign in again.");
    if (session.expiresAt > Date.now() + 60_000) {
      return session.accessToken;
    }
    const refreshed = await refreshCognitoSession(runtimeConfig, session);
    await saveOnlineSession(refreshed);
    return refreshed.accessToken;
  }, [runtimeConfig]);

  const apiClient = useMemo<MobileApiClient | null>(() => {
    if (!runtimeConfig) return null;
    return createMobileApiClient({
      apiOrigin: runtimeConfig.apiOrigin,
      getAccessToken: getValidAccessToken,
      getDeviceKeyPair: getOrCreateDeviceKeyPair,
      onDeviceRevoked: handleDeviceRevoked,
    });
  }, [
    runtimeConfig,
    getValidAccessToken,
    getOrCreateDeviceKeyPair,
    handleDeviceRevoked,
  ]);

  useEffect(() => {
    const onAppStateChange = (nextState: AppStateStatus) => {
      if (nextState === "background" || nextState === "inactive") {
        if (nextState === "background") {
          // SEC-35: Sweep temporary decrypted previews/exports when backgrounded.
          purgeDecryptedAttachmentPreviews();
        }
        if (mobilePrefs.lockOnExit || autoLockMs === 0) {
          lockVault();
        } else {
          backgroundedAtRef.current = Date.now();
        }
      } else if (nextState === "active") {
        const bgAt = backgroundedAtRef.current;
        backgroundedAtRef.current = null;
        if (autoLockMs > 0 && bgAt && Date.now() - bgAt >= autoLockMs) {
          lockVault();
        } else if (vaultKeyRef.current) {
          void drainPendingSavesRef.current();
          setTimeout(() => {
            void drainPendingSavesRef.current();
          }, 1000);
          if (entriesRef.current.length > 0) {
            void syncAutofillIndex(entriesRef.current, {
              showRichIcons: showRichIconsRef.current,
            });
          }
          void syncNowRef
            .current({ silent: true })
            .finally(() => {
              if (vaultKeyRef.current) {
                void refreshSharesRef.current({ silent: true });
              }
            });
        }
      }
    };
    const sub = AppState.addEventListener("change", onAppStateChange);
    return () => sub.remove();
  }, [autoLockMs, lockVault, mobilePrefs.lockOnExit]);

  const updateMobilePrefs = useCallback(
    async (patch: Partial<StoredMobilePrefs>) => {
      setMobilePrefs((prev) => {
        // PERF-2: Bail out of state update and SecureStore write when unchanged.
        let changed = false;
        for (const key of Object.keys(patch) as Array<keyof StoredMobilePrefs>) {
          if (patch[key] !== undefined && prev[key] !== patch[key]) {
            changed = true;
            break;
          }
        }
        if (!changed) return prev;
        const next = { ...prev, ...patch };
        configureClipboardPreferences({
          clearAfter5Min: next.clearClipboardAfter5Min,
          universalClipboard: next.universalClipboard,
        });
        void saveMobilePrefs(next);
        return next;
      });
    },
    [],
  );

  const syncWithKey = useCallback(
    async (
      activeKey: CryptoKey,
      activeOwner: VaultOwner,
      activeMeta: CloudVaultMetadata,
      forceReload = false,
      silent = false,
    ) => {
      if (!apiClient) return;
      if (!silent) {
        setSyncing(true);
        setSyncProgress("Downloading encrypted pages...");
      }
      setSyncError((prev) => (prev === null ? prev : null));
      try {
        // PERF-2: Throttle metadata & profile pref refreshes to at most once every 5 minutes
        // during silent background polls, and skip setVaultMeta when nothing changed.
        const nowMs = Date.now();
        const shouldRefreshMeta =
          !silent || nowMs - lastMetaRefreshAtRef.current >= 5 * 60_000;
        if (shouldRefreshMeta) {
          lastMetaRefreshAtRef.current = nowMs;
          void apiClient
            .getUserProfile()
            .then((profile) => {
              if (typeof profile.marketingEmailsEnabled === "boolean") {
                void updateMobilePrefs({
                  receiveEmails: profile.marketingEmailsEnabled,
                });
              }
            })
            .catch(() => undefined);
          void apiClient
            .getVault()
            .then(async (remote) => {
              const prev = vaultMetaRef.current;
              const metaUnchanged =
                prev !== null &&
                prev.vaultId === remote.vaultId &&
                prev.revision === remote.revision &&
                prev.keyVersion === remote.keyVersion &&
                Boolean(prev.recoveryEnvelope) ===
                  Boolean(remote.recoveryEnvelope);
              if (!metaUnchanged) {
                await saveVaultMetadata(activeOwner, remote);
                vaultMetaRef.current = remote;
                setVaultMeta(remote);
              }
            })
            .catch(() => undefined);
        }

        const storage = createSqliteSyncStorage(async () => {
          // Conflict copy preserved during sync pull reload
        });
        const transport = {
          pushSyncMutation: apiClient.pushSyncMutation.bind(apiClient),
          pullAllPages: async (cursor?: string) => {
            const pulled = await apiClient.pullAllPages(cursor, 200, (count, page) => {
              setSyncProgress(`Downloaded ${count} records (page ${page})...`);
            });
            knownSyncHeadRef.current = Math.max(
              knownSyncHeadRef.current,
              pulled.head,
            );
            const latestHub = pulled.pages
              .map((p) => p.syncHub)
              .filter((h): h is SyncHubInfo => Boolean(h))
              .at(-1);
            if (latestHub) {
              setSyncHubInfo((prev) =>
                selectNextSyncHubInfo(
                  prev,
                  latestHub,
                  syncHubConnectedRef.current,
                ),
              );
            }
            return pulled;
          },
        };
        const res = await runMobileSyncCycle(
          activeMeta.vaultId,
          transport,
          storage,
        );
        if (res.status === "reunlock_required") {
          lockVault();
          return;
        }
        if (res.status === "retry_later" || res.status === "paused") {
          if (typeof __DEV__ !== "undefined" && __DEV__) {
            console.warn(`[PassLuma sync] ${res.status}: ${res.reason}`);
          }
          setSyncError("Check your connection and try again.");
        }
        const canIncrementalDelta =
          !forceReload &&
          res.status === "ok" &&
          !res.fullReset &&
          res.conflicts === 0 &&
          res.pulledChanges > 0 &&
          res.changedItemIds.length + res.deletedItemIds.length <= 50;
        const shouldFullReload =
          forceReload ||
          (res.status === "ok" &&
            (res.conflicts > 0 || (res.pulledChanges > 0 && !canIncrementalDelta)));

        if (canIncrementalDelta && res.status === "ok") {
          // PERF-10: Decrypt only changed item IDs and patch state in memory instead
          // of re-decrypting the entire SQLite vault on single-item sync updates.
          const delta = await loadDecryptedVaultItemsByIds({
            vaultKey: activeKey,
            owner: activeOwner,
            vaultId: activeMeta.vaultId,
            itemIds: res.changedItemIds,
          });
          const deletedSet = new Set(res.deletedItemIds);
          const upsertedEntries = new Map(delta.entries.map((e) => [e.id, e]));
          const upsertedCols = new Map(delta.collections.map((c) => [c.id, c]));
          if (upsertedEntries.size > 0 || deletedSet.size > 0) {
            setEntries((prev) => {
              const next: MobileVaultEntry[] = [];
              for (const existing of prev) {
                if (deletedSet.has(existing.id)) continue;
                const replacement = upsertedEntries.get(existing.id);
                if (replacement) {
                  next.push(replacement);
                  upsertedEntries.delete(existing.id);
                } else {
                  next.push(existing);
                }
              }
              for (const added of upsertedEntries.values()) {
                next.unshift(added);
              }
              void syncAutofillIndex(next, {
                showRichIcons: showRichIconsRef.current,
              });
              return next;
            });
          }
          if (upsertedCols.size > 0 || deletedSet.size > 0) {
            setCollections((prev) => {
              const next: MobileVaultCollection[] = [];
              for (const col of prev) {
                if (deletedSet.has(col.id)) continue;
                const replacement = upsertedCols.get(col.id);
                if (replacement) {
                  next.push(replacement);
                  upsertedCols.delete(col.id);
                } else {
                  next.push(col);
                }
              }
              for (const added of upsertedCols.values()) {
                next.push(added);
              }
              return next.sort((a, b) => a.title.localeCompare(b.title));
            });
          }
        } else if (shouldFullReload) {
          setSyncProgress("Decrypting vault items...");
          const rawKeyB64 = rawVaultKeyRef.current
            ? toBase64Url(rawVaultKeyRef.current)
            : undefined;
          const decrypted = await loadDecryptedVaultData({
            vaultKey: activeKey,
            rawVaultKeyBase64: rawKeyB64,
            owner: activeOwner,
            vaultId: activeMeta.vaultId,
          });
          setEntries(decrypted.entries);
          setCollections(decrypted.collections);
          void syncAutofillIndex(decrypted.entries, {
            showRichIcons: showRichIconsRef.current,
          });
        }
        if (
          res.status === "ok" &&
          (!silent ||
            shouldFullReload ||
            canIncrementalDelta ||
            res.pushed > 0 ||
            lastSyncedAtRef.current === null)
        ) {
          const syncedAt = Date.now();
          lastSyncedAtRef.current = syncedAt;
          setLastSyncedAt(syncedAt);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (typeof __DEV__ !== "undefined" && __DEV__) {
          console.warn("[PassLuma sync]", msg);
        }
        setSyncError(msg);
      } finally {
        setInitialSyncDone(true);
        if (!silent) {
          setSyncing(false);
          setSyncProgress(null);
        }
      }
    },
    [apiClient, lockVault, updateMobilePrefs],
  );

  const syncNow = useCallback(
    async (opts?: { silent?: boolean }) => {
      if (!vaultKeyRef.current || !owner || !vaultMetaRef.current) return;
      await syncWithKey(
        vaultKeyRef.current,
        owner,
        vaultMetaRef.current,
        false,
        opts?.silent ?? false,
      );
    },
    [owner, syncWithKey],
  );

  useEffect(() => {
    syncNowRef.current = syncNow;
  }, [syncNow]);

  // PERF-2: When real-time Sync Hub WebSocket is connected, drop fallback polling
  // to every 3 minutes (instead of 15s) to eliminate unnecessary HTTP/DynamoDB churn
  // and app-wide React re-renders. When disconnected, fall back to 30s polling.
  useEffect(() => {
    if (authState !== "VAULT_UNLOCKED" || !apiClient) return;
    let pollInFlight = false;
    let cancelled = false;
    const timer = setInterval(() => {
      if (AppState.currentState !== "active" || pollInFlight) return;
      const minGapMs = syncHubConnectedRef.current ? 180_000 : 30_000;
      if (Date.now() - lastPollAtRef.current < minGapMs) return;
      pollInFlight = true;
      lastPollAtRef.current = Date.now();
      void (async () => {
        try {
          await syncNowRef.current({ silent: true });
          if (!cancelled && AppState.currentState === "active") {
            await refreshSharesRef.current({ silent: true });
          }
        } finally {
          pollInFlight = false;
        }
      })();
    }, 15_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [apiClient, authState, syncError]);

  useEffect(() => {
    if (authState !== "VAULT_UNLOCKED") {
      resetSyncHubAuthRefreshState();
    }
    return resetSyncHubAuthRefreshState;
  }, [authState, resetSyncHubAuthRefreshState]);

  // Real-time zero-knowledge sync-nudge WebSocket (Cloudflare Durable Object).
  // Connects while unlocked & foregrounded; edge ping/pong avoids DO wakeups.
  useEffect(() => {
    if (authState !== "VAULT_UNLOCKED" || !syncHubInfo) return;
    if (syncHubAuthRefreshTimerRef.current) {
      clearTimeout(syncHubAuthRefreshTimerRef.current);
      syncHubAuthRefreshTimerRef.current = null;
    }
    let disposed = false;
    let ws: WebSocket | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;
    let stableTimer: ReturnType<typeof setTimeout> | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let backoffMs = 1_500;

    const closeSocket = () => {
      syncHubConnectedRef.current = false;
      if (pingTimer) clearInterval(pingTimer);
      pingTimer = null;
      if (stableTimer) clearTimeout(stableTimer);
      stableTimer = null;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      reconnectTimer = null;
      if (ws) {
        const current = ws;
        ws = null;
        try {
          current.close(1000, "cleanup");
        } catch {
          // Already closed.
        }
      }
    };

    const scheduleAuthRefresh = () => {
      if (syncHubAuthRefreshTimerRef.current) {
        clearTimeout(syncHubAuthRefreshTimerRef.current);
        syncHubAuthRefreshTimerRef.current = null;
      }
      const { delayMs, nextBackoffMs } = nextSyncHubAuthRefreshDelayMs(
        syncHubAuthRefreshBackoffRef.current,
      );
      syncHubAuthRefreshBackoffRef.current = nextBackoffMs;
      setSyncHubInfo(null);
      if (delayMs === 0) {
        void syncNowRef.current({ silent: true });
      } else {
        syncHubAuthRefreshTimerRef.current = setTimeout(() => {
          syncHubAuthRefreshTimerRef.current = null;
          if (AppState.currentState === "active") {
            void syncNowRef.current({ silent: true });
          }
        }, delayMs);
      }
    };

    const connect = () => {
      if (disposed || AppState.currentState !== "active") return;
      if (isSyncHubInfoExpiring(syncHubInfo)) {
        closeSocket();
        scheduleAuthRefresh();
        return;
      }
      closeSocket();
      try {
        const socket = new WebSocket(syncHubInfo.wsUrl, [
          "passluma-sync-v1",
          `bearer.${syncHubInfo.token}`,
        ]);
        ws = socket;
        socket.onopen = () => {
          if (ws !== socket) return;
          syncHubConnectedRef.current = true;
          backoffMs = 1_500;
          stableTimer = setTimeout(() => {
            stableTimer = null;
            if (ws === socket) syncHubAuthRefreshBackoffRef.current = 0;
          }, 5_000);
          pingTimer = setInterval(() => {
            if (socket.readyState === WebSocket.OPEN) {
              try {
                socket.send("ping");
              } catch {
                // Ignore closed socket.
              }
            }
          }, 25_000);
        };
        socket.onmessage = (event) => {
          if (ws !== socket || typeof event.data !== "string") return;
          if (event.data === "pong") return;
          try {
            const msg = JSON.parse(event.data) as {
              type?: unknown;
              head?: unknown;
            };
            if (
              msg.type === "head" &&
              typeof msg.head === "number" &&
              msg.head > knownSyncHeadRef.current
            ) {
              knownSyncHeadRef.current = msg.head;
              void syncNowRef.current({ silent: true });
            } else if (msg.type === "shares") {
              void refreshSharesRef.current({ silent: true });
            }
          } catch {
            // Ignore non-JSON frames.
          }
        };
        const onDrop = (event?: { code?: number }) => {
          if (ws !== socket) return;
          closeSocket();
          if (event?.code === 4001 || event?.code === 4003) {
            // Server closed room on token expiry (4001) or revocation (4003);
            // clear stale credentials and refresh with bounded backoff on consecutive drops.
            scheduleAuthRefresh();
            return;
          }
          if (disposed || AppState.currentState !== "active") return;
          const wait = backoffMs;
          backoffMs = Math.min(backoffMs * 2, 30_000);
          reconnectTimer = setTimeout(connect, wait);
        };
        socket.onclose = onDrop;
        socket.onerror = () => {
          // Wait for the subsequent `close` event so `CloseEvent.code` (e.g. 4001/4003)
          // is preserved; if the socket is still OPEN after an error, initiate close.
          if (ws === socket && socket.readyState === WebSocket.OPEN) {
            try {
              socket.close();
            } catch {
              // Ignore already-closing socket.
            }
          }
        };
      } catch {
        // Fallback polling remains active.
      }
    };

    connect();
    const sub = AppState.addEventListener("change", (next) => {
      if (next === "active") {
        connect();
      } else {
        closeSocket();
      }
    });
    return () => {
      disposed = true;
      sub.remove();
      closeSocket();
    };
  }, [authState, syncHubInfo]);

  const beginEmailSignIn = useCallback(
    async (nextEmail: string): Promise<"EMAIL_OTP" | "VAULT_LOCKED"> => {
      const normalized = nextEmail.trim().toLowerCase();
      // If this device is already signed in (locked, not explicitly logged out)
      // for this email, skip OTP and return straight to Master Password unlock.
      const [hint, existingSession] = await Promise.all([
        loadAccountHint(),
        loadOnlineSession(),
      ]);
      const existingEmail = (
        existingSession?.email ??
        hint?.email ??
        ""
      ).toLowerCase();
      const existingSubject = existingSession?.subject ?? hint?.subject;
      if (existingEmail === normalized && existingSubject) {
        setEmail(existingEmail);
        setSubject(existingSubject);
        setAuthState("VAULT_LOCKED");
        return "VAULT_LOCKED";
      }

      setEmail(normalized);
      if (!runtimeConfig) {
        throw new Error(
          "Live backend env vars (EXPO_PUBLIC_PASSLUMA_*) are not configured.",
        );
      }
      const attestProvider = await getMobileAttestProvider();
      const challenge = await startCognitoEmailOtp(
        runtimeConfig,
        normalized,
        fetch,
        attestProvider,
      );
      otpChallengeRef.current = challenge;
      setAuthState("EMAIL_OTP");
      return "EMAIL_OTP";
    },
    [runtimeConfig],
  );

  const resendEmailOtp = useCallback(async (): Promise<void> => {
    const normalized = email?.trim().toLowerCase();
    if (!normalized) {
      throw new Error("Sign-in session expired. Enter your email again.");
    }
    if (!runtimeConfig) {
      throw new Error(
        "Live backend env vars (EXPO_PUBLIC_PASSLUMA_*) are not configured.",
      );
    }
    const attestProvider = await getMobileAttestProvider();
    try {
      const challenge = await startCognitoEmailOtp(
        runtimeConfig,
        normalized,
        fetch,
        attestProvider,
      );
      otpChallengeRef.current = challenge;
    } finally {
      dismissTurnstileOverlay();
    }
  }, [email, runtimeConfig]);

  const verifyEmailOtp = useCallback(
    async (code: string): Promise<void> => {
      if (!runtimeConfig || !apiClient || !otpChallengeRef.current) {
        throw new Error("Sign-in session expired. Enter your email again.");
      }
      const session = await completeCognitoEmailOtp(
        runtimeConfig,
        otpChallengeRef.current,
        code,
      );
      otpChallengeRef.current = null;
      await saveOnlineSession(session);
      setEmail(session.email);
      setSubject(session.subject);
      await saveAccountHint({
        email: session.email,
        subject: session.subject,
        biometricsEnabled,
      });

      // Upgrade legacy software device key to non-exportable Hardware Keystore on fresh email-OTP sign-in (F-03)
      const hw = await getOrCreateHardwareDPoPKeyPair();
      if (hw) {
        await clearDeviceKeyJwk();
        deviceKeyRef.current = hw;
        setHardwareDeviceKeyActive(true);
      }

      // Enroll first device on brand-new accounts; for existing accounts with
      // other enrolled devices, backend returns device_authorization_denied and
      // Master Password verification enrolls this mobile device securely (SEC-2).
      let requiresMasterPasswordEnrollment = false;
      try {
        await apiClient.createDeviceSession();
      } catch (err) {
        if (
          err instanceof MobileApiError &&
          err.status === 403 &&
          err.code === "device_authorization_denied"
        ) {
          requiresMasterPasswordEnrollment = true;
        } else {
          throw err;
        }
      }

      // Detect whether this account already has a cloud vault or needs initial setup.
      const nextOwner: VaultOwner = {
        issuer: runtimeConfig.issuer,
        subject: session.subject,
      };
      if (requiresMasterPasswordEnrollment) {
        vaultMetaRef.current = null;
        setVaultMeta(null);
        setNeedsVaultSetup(false);
      } else {
        try {
          const remote = await apiClient.getVault();
          await saveVaultMetadata(nextOwner, remote);
          vaultMetaRef.current = remote;
          setVaultMeta(remote);
          setNeedsVaultSetup(false);
        } catch (err) {
          if (isVaultNotFoundError(err)) {
            vaultMetaRef.current = null;
            setVaultMeta(null);
            setNeedsVaultSetup(true);
          }
        }
      }
      setAuthState("VAULT_LOCKED");
    },
    [runtimeConfig, apiClient, biometricsEnabled],
  );

  // Cold-start / reload probe: if signed in with no cached vault metadata, check if vault setup is needed.
  useEffect(() => {
    if (
      !authReady ||
      authState !== "VAULT_LOCKED" ||
      !owner ||
      vaultMetaRef.current ||
      needsVaultSetup
    ) {
      return;
    }
    let active = true;
    setCheckingVaultSetup(true);
    void (async () => {
      try {
        const cached = await loadVaultMetadata(owner);
        if (!active) return;
        if (cached) {
          vaultMetaRef.current = cached;
          setVaultMeta(cached);
          setNeedsVaultSetup(false);
          return;
        }
        if (!apiClient) return;
        const remote = await apiClient.getVault();
        if (!active) return;
        await saveVaultMetadata(owner, remote);
        vaultMetaRef.current = remote;
        setVaultMeta(remote);
        setNeedsVaultSetup(false);
      } catch (err) {
        if (active && isVaultNotFoundError(err)) {
          setNeedsVaultSetup(true);
        }
      } finally {
        if (active) setCheckingVaultSetup(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [authReady, authState, owner, apiClient, needsVaultSetup]);

  const resolveVaultMeta = useCallback(
    async (activeOwner: VaultOwner): Promise<CloudVaultMetadata> => {
      // Load cached SQLite metadata first (~1ms) so unlock never blocks on network latency
      const cached = await loadVaultMetadata(activeOwner);
      if (cached) {
        vaultMetaRef.current = cached;
        setVaultMeta(cached);
        return cached;
      }
      if (apiClient) {
        const remote = await apiClient.getVault();
        await saveVaultMetadata(activeOwner, remote);
        vaultMetaRef.current = remote;
        setVaultMeta(remote);
        return remote;
      }
      throw new Error(
        "No vault found on this device or online. Connect to the internet to fetch your vault.",
      );
    },
    [apiClient],
  );

  const unlockWithRawKey = useCallback(
    async (
      rawKey: Uint8Array,
      activeOwner: VaultOwner,
      activeMeta: CloudVaultMetadata,
      rawKeyB64Hint?: string,
    ) => {
      const rawKeyB64 = rawKeyB64Hint ?? toBase64Url(rawKey);
      const cryptoKey = await importAesGcmKey(rawKey, false);
      const [localData, cachedShares] = await Promise.all([
        loadDecryptedVaultData({
          vaultKey: cryptoKey,
          rawVaultKeyBase64: rawKeyB64,
          owner: activeOwner,
          vaultId: activeMeta.vaultId,
        }),
        loadEncryptedSharesCache<MobileIncomingShare, MobileOutgoingShare>({
          vaultKey: cryptoKey,
          owner: activeOwner,
          vaultId: activeMeta.vaultId,
        }),
      ]);
      const localEntries = localData.entries;
      clearInMemoryKeys();
      vaultKeyRef.current = cryptoKey;
      rawVaultKeyRef.current = new Uint8Array(rawKey);
      setEntries(localEntries);
      setCollections(localData.collections);
      if (cachedShares) {
        setIncomingShares(cachedShares.incoming);
        setOutgoingShares(cachedShares.outgoing);
      }
      setAuthState("VAULT_UNLOCKED");
      // Keep native RAM autofill session unlocked only when Lock-on-Exit is disabled (SEC-20)
      void setNativeUnlockedSession(
        rawKeyB64,
        activeOwner.issuer,
        activeOwner.subject,
        activeMeta.vaultId,
        mobilePrefs.lockOnExit ? 0 : autoLockMs,
      );
      if (biometricsEnabled) {
        void cacheAutofillVaultContext(
          rawKeyB64,
          activeOwner.issuer,
          activeOwner.subject,
          activeMeta.vaultId,
        );
      }
      if (localEntries.length > 0) {
        setTimeout(() => {
          void syncAutofillIndex(localEntries, {
            showRichIcons: showRichIconsRef.current,
          });
        }, 0);
      }
      void drainPendingSavesRef.current();
      setTimeout(() => {
        void drainPendingSavesRef.current();
      }, 1000);
      void syncWithKey(
        cryptoKey,
        activeOwner,
        activeMeta,
        localEntries.length === 0,
      );
    },
    [
      autoLockMs,
      biometricsEnabled,
      clearInMemoryKeys,
      mobilePrefs.lockOnExit,
      syncWithKey,
    ],
  );

  const createVaultWithMasterPassword = useCallback(
    async (password: string) => {
      if (!owner || !apiClient) {
        throw new Error("Sign in online to create your vault.");
      }
      const { rawKey, payload } = await buildInitializeVaultPayload({
        owner,
        password,
      });
      try {
        const idempotencyKey =
          typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `init_${Date.now().toString(36)}`;
        let created: CloudVaultMetadata;
        try {
          created = await apiClient.initializeVault(payload, idempotencyKey);
        } catch (err) {
          if (isVaultAlreadyInitializedError(err)) {
            setNeedsVaultSetup(false);
            const existing = await apiClient.getVault().catch(() => null);
            if (existing) {
              await saveVaultMetadata(owner, existing);
              vaultMetaRef.current = existing;
              setVaultMeta(existing);
            }
            throw new Error(
              "A vault already exists for this account. Enter your Master Password to unlock it.",
              { cause: err },
            );
          }
          throw err;
        }
        await saveVaultMetadata(owner, created);
        vaultMetaRef.current = created;
        setVaultMeta(created);
        setNeedsVaultSetup(false);
        await unlockWithRawKey(rawKey, owner, created);
        pendingOnboardingPasswordRef.current = password;
      } finally {
        rawKey.fill(0);
      }
    },
    [owner, apiClient, unlockWithRawKey],
  );

  const unlockWithMasterPassword = useCallback(
    async (password: string) => {
      if (!owner) throw new Error("No signed-in account.");
      let meta: CloudVaultMetadata;
      try {
        meta = await resolveVaultMeta(owner);
      } catch (err) {
        if (
          err instanceof MobileApiError &&
          err.status === 403 &&
          err.code === "device_authorization_denied" &&
          apiClient
        ) {
          // SEC-2: Enroll this additional mobile device by proving knowledge of the
          // Master Password via POST /api/v1/vault/browser/challenge + /enroll.
          const pair = await getOrCreateDeviceKeyPair();
          const { challenge, candidateDeviceId, vault } =
            await apiClient.requestBrowserEnrollmentChallenge({
              x: pair.publicJwk.x,
              y: pair.publicJwk.y,
            });
          const vaultId = validateVaultId(vault.vaultId);
          const { signingKey } = await browserEnrollmentMaterial(
            owner,
            vaultId,
            { ...validateKdfParams(vault), salt: vault.salt },
            password,
          );
          const proof = utf8Bytes(
            browserEnrollmentMessage(challenge, candidateDeviceId),
          );
          const [deviceSig, recoverySig] = await Promise.all([
            signWithDPoPKey(pair, proof),
            crypto.subtle.sign("Ed25519", signingKey, proof),
          ]);
          const enrolled = await apiClient.enrollBrowserDevice({
            challenge,
            deviceSignature: toBase64Url(deviceSig),
            recoverySignature: toBase64Url(new Uint8Array(recoverySig)),
          });
          await saveVaultMetadata(owner, enrolled.vault);
          vaultMetaRef.current = enrolled.vault;
          setVaultMeta(enrolled.vault);
          meta = enrolled.vault;
        } else if (isVaultNotFoundError(err)) {
          setNeedsVaultSetup(true);
          throw new Error(
            "No vault exists yet for this account. Create a Master Password to set up your vault.",
            { cause: err },
          );
        } else {
          throw err;
        }
      }
      const envelope = validateKeyEnvelopeV1(meta.keyEnvelope);
      let rawKey: Uint8Array;
      try {
        rawKey = await unwrapRawVaultKeyWithPassword(
          envelope,
          owner,
          meta.vaultId,
          meta.keyVersion,
          password,
        );
      } catch (err) {
        throw new Error("Incorrect Master Password. Please try again.", {
          cause: err,
        });
      }
      try {
        await unlockWithRawKey(rawKey, owner, meta);
        // SEC-20: Only stage the Master Password briefly for initial biometrics onboarding
        // when biometrics aren't configured yet; never retain it on normal unlocks.
        pendingOnboardingPasswordRef.current = biometricsEnabled
          ? null
          : password;
      } finally {
        rawKey.fill(0);
      }
    },
    [biometricsEnabled, owner, resolveVaultMeta, unlockWithRawKey],
  );

  const unlockWithBiometric = useCallback(async (): Promise<boolean> => {
    if (!owner) return false;
    const encoded = await unlockWithBiometrics();
    if (!encoded) return false;
    const rawKey = fromBase64Url(encoded);
    try {
      const meta = await resolveVaultMeta(owner);
      await unlockWithRawKey(rawKey, owner, meta, encoded);
      return true;
    } finally {
      rawKey.fill(0);
    }
  }, [owner, resolveVaultMeta, unlockWithRawKey]);

  const unlockWithPin = useCallback(
    async (pin: string) => {
      if (!owner) throw new Error("No signed-in account.");
      const res = await loadVaultKeyWithPin(pin);
      if ("error" in res) {
        if (res.wiped) setPinEnabled(false);
        throw new Error(res.error);
      }
      try {
        const meta = await resolveVaultMeta(owner);
        await unlockWithRawKey(res.rawKey, owner, meta);
      } finally {
        res.rawKey.fill(0);
      }
    },
    [owner, resolveVaultMeta, unlockWithRawKey],
  );

  const enablePin = useCallback(async (pin: string) => {
    if (!rawVaultKeyRef.current) {
      throw new Error("Unlock your vault before setting up a PIN.");
    }
    await savePinVaultKey(rawVaultKeyRef.current, pin);
    setPinEnabled(true);
  }, []);

  const disablePin = useCallback(async () => {
    await clearPinVaultKey();
    setPinEnabled(false);
  }, []);

  const recoverWithRecoveryKey = useCallback(
    async (
      recoveryKeyInput: string,
      newPassword: string,
      totpCode?: string,
    ): Promise<void> => {
      if (!owner || !apiClient) {
        throw new Error("Sign in with your email first to recover your vault.");
      }
      const recoverySecret = parseRecoveryKey(recoveryKeyInput);
      try {
        let remote: CloudVaultMetadata;
        try {
          remote = await apiClient.getVault();
        } catch (err) {
          if (
            err instanceof MobileApiError &&
            err.status === 403 &&
            err.code === "device_authorization_denied"
          ) {
            const pair = await getOrCreateDeviceKeyPair();
            const { challenge, candidateDeviceId } =
              await apiClient.requestRecoveryChallenge({
                x: pair.publicJwk.x,
                y: pair.publicJwk.y,
                ...(totpCode ? { totpCode } : {}),
              });
            const deviceSig = await signWithDPoPKey(
              pair,
              utf8Bytes(recoveryChallengeDeviceMessage(challenge)),
            );
            const { signature: recoverySignature } = await signRecoveryProof(
              recoverySecret,
              owner,
              challenge,
              candidateDeviceId,
            );
            const enrolled = await apiClient.enrollRecoveryDevice({
              challenge,
              deviceSignature: toBase64Url(deviceSig),
              recoverySignature,
            });
            remote = enrolled.vault;
          } else {
            throw err;
          }
        }

        if (!remote.recoveryEnvelope) {
          throw new Error("No Recovery Key is configured for this account.");
        }
        let rawKey: Uint8Array;
        try {
          rawKey = await unwrapRawVaultKeyWithRecoverySecret(
            validateRecoveryEnvelopeV1(remote.recoveryEnvelope),
            owner,
            remote.vaultId,
            remote.keyVersion,
            recoverySecret,
          );
        } catch (err) {
          throw new Error(
            "Invalid Recovery Key. Double-check the key and try again.",
            { cause: err },
          );
        }
        try {
          const newKeyEnvelope = await wrapRawVaultKeyWithPassword(
            rawKey,
            owner,
            remote.vaultId,
            remote.keyVersion,
            newPassword,
          );
          let browserPublicKey: string | undefined;
          if (remote.passwordChangeProofSupported) {
            browserPublicKey = (
              await browserEnrollmentMaterial(
                owner,
                remote.vaultId,
                newKeyEnvelope,
                newPassword,
              )
            ).publicKey;
          }
          const updated = await apiClient.updateVaultKeyEnvelope(
            {
              expectedRevision: remote.revision,
              keyVersion: remote.keyVersion,
              keyEnvelope: newKeyEnvelope,
              ...(browserPublicKey ? { browserPublicKey } : {}),
            },
            crypto.randomUUID(),
          );
          await saveVaultMetadata(owner, updated);
          vaultMetaRef.current = updated;
          setVaultMeta(updated);
          await unlockWithRawKey(rawKey, owner, updated);
          if (biometricsEnabled) {
            await enableBiometricSecrets({
              vaultKeyBase64: toBase64Url(rawKey),
              ...(mobilePrefs.biometricRecovery
                ? { recoveryPassword: newPassword }
                : {}),
              skipPrompt: true,
            }).catch(() => undefined);
          } else if (mobilePrefs.biometricRecovery) {
            await enableBiometricRecovery(newPassword, {
              skipPrompt: true,
            }).catch(() => undefined);
          }
        } finally {
          rawKey.fill(0);
        }
      } finally {
        recoverySecret.fill(0);
      }
    },
    [
      owner,
      apiClient,
      biometricsEnabled,
      mobilePrefs.biometricRecovery,
      getOrCreateDeviceKeyPair,
      unlockWithRawKey,
    ],
  );

  const verifyMasterPassword = useCallback(
    async (password: string): Promise<boolean> => {
      if (!owner || !vaultMetaRef.current) return false;
      try {
        const envelope = validateKeyEnvelopeV1(vaultMetaRef.current.keyEnvelope);
        const raw = await unwrapRawVaultKeyWithPassword(
          envelope,
          owner,
          vaultMetaRef.current.vaultId,
          vaultMetaRef.current.keyVersion,
          password,
        );
        raw.fill(0);
        return true;
      } catch {
        return false;
      }
    },
    [owner],
  );

  const changeMasterPassword = useCallback(
    async (currentPassword: string, newPassword: string): Promise<void> => {
      if (!owner || !apiClient) {
        throw new Error("Sign in online before changing your Master Password.");
      }
      const remote = await apiClient.getVault();
      const currentEnvelope = validateKeyEnvelopeV1(remote.keyEnvelope);
      let newKeyEnvelope: Awaited<ReturnType<typeof rewrapCloudVaultPassword>>;
      try {
        newKeyEnvelope = await rewrapCloudVaultPassword({
          owner,
          vaultId: remote.vaultId,
          keyVersion: remote.keyVersion,
          currentEnvelope,
          currentPassword,
          newPassword,
        });
      } catch (err) {
        throw new Error(
          "Incorrect current Master Password. Please try again.",
          { cause: err },
        );
      }

      let browserPublicKey: string | undefined;
      let passwordProof: string | undefined;
      if (remote.passwordChangeProofSupported) {
        const nextMat = await browserEnrollmentMaterial(
          owner,
          remote.vaultId,
          newKeyEnvelope,
          newPassword,
        );
        browserPublicKey = nextMat.publicKey;
        const currMat = await browserEnrollmentMaterial(
          owner,
          remote.vaultId,
          currentEnvelope,
          currentPassword,
        );
        const msg = passwordChangeMessage(
          owner,
          remote.vaultId,
          remote.revision,
          remote.keyVersion,
          newKeyEnvelope,
          browserPublicKey,
        );
        passwordProof = toBase64Url(
          new Uint8Array(
            await crypto.subtle.sign("Ed25519", currMat.signingKey, msg),
          ),
        );
      }

      const idempotencyKey = crypto.randomUUID();
      const updated = await apiClient.updateVaultKeyEnvelope(
        {
          expectedRevision: remote.revision,
          keyVersion: remote.keyVersion,
          keyEnvelope: newKeyEnvelope,
          ...(browserPublicKey ? { browserPublicKey } : {}),
          ...(passwordProof ? { passwordProof } : {}),
        },
        idempotencyKey,
      );
      await saveVaultMetadata(owner, updated);
      vaultMetaRef.current = updated;
      setVaultMeta(updated);

      if (biometricsEnabled && rawVaultKeyRef.current) {
        await enableBiometricSecrets({
          vaultKeyBase64: toBase64Url(rawVaultKeyRef.current),
          ...(mobilePrefs.biometricRecovery
            ? { recoveryPassword: newPassword }
            : {}),
          skipPrompt: true,
        });
      } else if (mobilePrefs.biometricRecovery) {
        await enableBiometricRecovery(newPassword, { skipPrompt: true }).catch(
          () => undefined,
        );
      }
    },
    [owner, apiClient, biometricsEnabled, mobilePrefs.biometricRecovery],
  );

  const recoverWithBiometrics = useCallback(
    async (newPassword: string): Promise<void> => {
      if (!owner || !apiClient) {
        throw new Error("Sign in with your email first to recover your vault.");
      }
      const storedPassword = await loadBiometricRecoveryPassword();
      if (!storedPassword) {
        throw new Error(
          "Biometric verification was cancelled or is unavailable. Use your Recovery Key instead.",
        );
      }
      try {
        await changeMasterPassword(storedPassword, newPassword);
      } catch (err) {
        const msg = err instanceof Error ? err.message.toLowerCase() : "";
        if (
          msg.includes("decrypt") ||
          msg.includes("invalid") ||
          msg.includes("password") ||
          msg.includes("authentication tag")
        ) {
          throw new Error(
            "Your Master Password was changed on another device. Use your Recovery Key instead.",
            { cause: err },
          );
        }
        throw err;
      }
      await unlockWithMasterPassword(newPassword);
      pendingOnboardingPasswordRef.current = null;
      if (biometricsEnabled && rawVaultKeyRef.current) {
        await enableBiometricSecrets({
          vaultKeyBase64: toBase64Url(rawVaultKeyRef.current),
          ...(mobilePrefs.biometricRecovery
            ? { recoveryPassword: newPassword }
            : {}),
          skipPrompt: true,
        }).catch(() => undefined);
      } else if (mobilePrefs.biometricRecovery) {
        await enableBiometricRecovery(newPassword, { skipPrompt: true }).catch(
          () => undefined,
        );
      }
    },
    [
      owner,
      apiClient,
      biometricsEnabled,
      mobilePrefs.biometricRecovery,
      changeMasterPassword,
      unlockWithMasterPassword,
    ],
  );

  const rotateRecoveryKey = useCallback(
    async (currentPassword: string): Promise<string> => {
      if (!owner || !apiClient) {
        throw new Error("Sign in online before rotating your Recovery Key.");
      }
      const remote = await apiClient.getVault();
      const currentEnvelope = validateKeyEnvelopeV1(remote.keyEnvelope);
      let rotated: Awaited<ReturnType<typeof rotateCloudRecoveryMaterial>>;
      try {
        rotated = await rotateCloudRecoveryMaterial({
          owner,
          vaultId: remote.vaultId,
          keyVersion: remote.keyVersion,
          currentEnvelope,
          password: currentPassword,
        });
      } catch (err) {
        throw new Error("Incorrect Master Password. Please try again.", {
          cause: err,
        });
      }

      let passwordProof: string | undefined;
      if (remote.passwordChangeProofSupported) {
        const currMat = await browserEnrollmentMaterial(
          owner,
          remote.vaultId,
          currentEnvelope,
          currentPassword,
        );
        const msg = recoveryEnvelopeChangeMessage(
          owner,
          remote.vaultId,
          remote.revision,
          {
            recoveryEnvelope: rotated.recoveryEnvelope,
            recoveryPublicKey: rotated.recoveryPublicKey,
          },
        );
        passwordProof = toBase64Url(
          new Uint8Array(
            await crypto.subtle.sign("Ed25519", currMat.signingKey, msg),
          ),
        );
      }

      const idempotencyKey = crypto.randomUUID();
      const updated = await apiClient.updateRecoveryEnvelope(
        {
          expectedRevision: remote.revision,
          recoveryEnvelope: rotated.recoveryEnvelope,
          recoveryPublicKey: rotated.recoveryPublicKey,
          ...(passwordProof ? { passwordProof } : {}),
        },
        idempotencyKey,
      );
      await saveVaultMetadata(owner, updated);
      vaultMetaRef.current = updated;
      setVaultMeta(updated);
      return rotated.recoveryKeyFormatted;
    },
    [owner, apiClient],
  );

  const setAutoLockMs = useCallback(
    async (timeoutMs: number) => {
      setAutoLockMsState(timeoutMs);
      await updateMobilePrefs({ autoLockMs: timeoutMs });
      await setNativeAutoLockTimeoutMs(timeoutMs);
      if (
        !mobilePrefs.lockOnExit &&
        timeoutMs !== 0 &&
        rawVaultKeyRef.current &&
        owner &&
        vaultMetaRef.current
      ) {
        void setNativeUnlockedSession(
          toBase64Url(rawVaultKeyRef.current),
          owner.issuer,
          owner.subject,
          vaultMetaRef.current.vaultId,
          timeoutMs,
        );
      }
    },
    [mobilePrefs.lockOnExit, owner, updateMobilePrefs],
  );

  const setLockOnExit = useCallback(
    async (enabled: boolean) => {
      await updateMobilePrefs({ lockOnExit: enabled });
      await setNativeAutoLockTimeoutMs(enabled ? 0 : autoLockMs);
    },
    [autoLockMs, updateMobilePrefs],
  );

  const setShowRichIcons = useCallback(
    async (enabled: boolean) => {
      await updateMobilePrefs({ showRichIcons: enabled });
    },
    [updateMobilePrefs],
  );

  const setClearClipboardAfter5Min = useCallback(
    async (enabled: boolean) => {
      await updateMobilePrefs({ clearClipboardAfter5Min: enabled });
    },
    [updateMobilePrefs],
  );

  const setUniversalClipboard = useCallback(
    async (enabled: boolean) => {
      await updateMobilePrefs({ universalClipboard: enabled });
    },
    [updateMobilePrefs],
  );

  const setBiometricsEnabled = useCallback(
    async (enabled: boolean) => {
      if (!email || !subject) return;
      if (enabled) {
        if (!rawVaultKeyRef.current) {
          throw new Error("Unlock your vault with your Master Password first.");
        }
        const b64 = toBase64Url(rawVaultKeyRef.current);
        await enableBiometricUnlock(b64);
        if (owner && vaultMetaRef.current) {
          void cacheAutofillVaultContext(
            b64,
            owner.issuer,
            owner.subject,
            vaultMetaRef.current.vaultId,
          );
        }
      } else {
        await Promise.all([
          disableBiometricUnlock(),
          disableBiometricRecovery(),
        ]);
        void clearAutofillVaultContext();
        await updateMobilePrefs({ biometricRecovery: false });
      }
      setBiometricsState(enabled);
      await saveAccountHint({ email, subject, biometricsEnabled: enabled });
    },
    [email, owner, subject, updateMobilePrefs],
  );

  const setBiometricRecovery = useCallback(
    async (enabled: boolean, currentPassword?: string) => {
      if (!enabled) {
        await disableBiometricRecovery();
        // Also rewrite BIOMETRIC_VAULT_KEY without any legacy bundled recoverySecret.
        if (biometricsEnabled && rawVaultKeyRef.current) {
          await enableBiometricUnlock(toBase64Url(rawVaultKeyRef.current), {
            skipPrompt: true,
          }).catch(() => undefined);
        }
        await updateMobilePrefs({ biometricRecovery: false });
        return;
      }
      // SEC-20: Always require and verify the current Master Password when enabling
      // Biometric Recovery outside the onboarding flow.
      if (!currentPassword) {
        throw new Error(
          "Enter your current Master Password to enable biometric recovery.",
        );
      }
      const valid = await verifyMasterPassword(currentPassword);
      if (!valid) {
        throw new Error("Incorrect Master Password.");
      }
      if (!rawVaultKeyRef.current) {
        throw new Error("Unlock your vault with your Master Password first.");
      }
      const b64 = toBase64Url(rawVaultKeyRef.current);
      if (biometricsEnabled) {
        await enableBiometricRecovery(currentPassword);
      } else {
        await enableBiometricSecrets({
          vaultKeyBase64: b64,
          recoveryPassword: currentPassword,
        });
      }
      if (owner && vaultMetaRef.current) {
        void cacheAutofillVaultContext(
          b64,
          owner.issuer,
          owner.subject,
          vaultMetaRef.current.vaultId,
        );
      }
      if (!biometricsEnabled && email && subject) {
        setBiometricsState(true);
        await saveAccountHint({ email, subject, biometricsEnabled: true });
      }
      await updateMobilePrefs({ biometricRecovery: true });
    },
    [
      biometricsEnabled,
      email,
      owner,
      subject,
      updateMobilePrefs,
      verifyMasterPassword,
    ],
  );

  const completeBiometricsOnboarding = useCallback(
    async (opts: {
      enableBiometrics: boolean;
      enableBiometricRecovery: boolean;
    }) => {
      if (opts.enableBiometrics) {
        if (!email || !subject) return;
        if (!rawVaultKeyRef.current) {
          throw new Error("Unlock your vault with your Master Password first.");
        }
        const b64 = toBase64Url(rawVaultKeyRef.current);
        const recoveryPassword =
          opts.enableBiometricRecovery && pendingOnboardingPasswordRef.current
            ? pendingOnboardingPasswordRef.current
            : undefined;
        // Single biometric prompt saves both vault unlock key and optional recovery password.
        await enableBiometricSecrets({
          vaultKeyBase64: b64,
          ...(recoveryPassword ? { recoveryPassword } : {}),
        });
        if (owner && vaultMetaRef.current) {
          void cacheAutofillVaultContext(
            b64,
            owner.issuer,
            owner.subject,
            vaultMetaRef.current.vaultId,
          );
        }
        setBiometricsState(true);
        await saveAccountHint({ email, subject, biometricsEnabled: true });
        if (recoveryPassword) {
          await updateMobilePrefs({ biometricRecovery: true });
        }
      }
      pendingOnboardingPasswordRef.current = null;
    },
    [email, owner, subject, updateMobilePrefs],
  );

  const clearPendingOnboardingPassword = useCallback(() => {
    pendingOnboardingPasswordRef.current = null;
  }, []);

  const markPendingAutofillPrompt = useCallback(() => {
    setPendingAutofillPrompt(true);
  }, []);

  const consumePendingAutofillPrompt = useCallback(() => {
    setPendingAutofillPrompt(false);
  }, []);

  const setReceiveEmails = useCallback(
    async (enabled: boolean) => {
      const previous = mobilePrefs.receiveEmails;
      await updateMobilePrefs({ receiveEmails: enabled });
      if (!apiClient) return;
      try {
        const res = await apiClient.updateEmailPreferences(enabled);
        await updateMobilePrefs({ receiveEmails: res.marketingEmailsEnabled });
      } catch (err) {
        await updateMobilePrefs({ receiveEmails: previous });
        throw err;
      }
    },
    [apiClient, mobilePrefs.receiveEmails, updateMobilePrefs],
  );

  const returnToWelcome = useCallback(() => {
    otpChallengeRef.current = null;
    clearInMemoryKeys();
    setNeedsVaultSetup(false);
    setEntries([]);
    setCollections([]);
    setInitialSyncDone(false);
    setAuthState("UNAUTHENTICATED");
  }, [clearInMemoryKeys]);

  const signOut = useCallback(async () => {
    clearInMemoryKeys();
    purgeDecryptedAttachmentPreviews();
    resetMobileNotificationsMemoryCache();
    clearPwnedPrefixCache();
    setSyncHubInfo(null);
    syncHubConnectedRef.current = false;
    resetSyncHubAuthRefreshState();
    lastMetaRefreshAtRef.current = 0;
    lastSyncedAtRef.current = null;
    lastSharesFingerprintRef.current = "";
    knownSyncHeadRef.current = 0;
    setNeedsVaultSetup(false);
    setEntries([]);
    setCollections([]);
    setIncomingShares([]);
    setOutgoingShares([]);
    setShareLinks([]);
    setInitialSyncDone(false);
    await Promise.all([
      clearOnlineSession().catch(() => undefined),
      clearSharesCache().catch(() => undefined),
      clearAutofillIndex().catch(() => undefined),
      clearAutofillVaultContext().catch(() => undefined),
    ]);
    setAuthState("VAULT_LOCKED");
  }, [clearInMemoryKeys, resetSyncHubAuthRefreshState]);

  const createCollection = useCallback(
    async (rawTitle: string): Promise<MobileVaultCollection> => {
      const title = rawTitle.trim();
      if (!title) {
        throw new Error("Collection name cannot be empty.");
      }
      const existing = collections.find(
        (c) => c.title.trim().toLowerCase() === title.toLowerCase(),
      );
      if (existing) return existing;

      const now = Date.now();
      const rawUuid =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID().replace(/-/g, "")
          : `${now.toString(36)}${Math.random().toString(36).slice(2, 10)}`;
      const id = `col_${rawUuid}`;
      const created: MobileVaultCollection = {
        id,
        revision: 1,
        title,
        createdAt: now,
        updatedAt: now,
      };
      setCollections((prev) =>
        [...prev, created].sort((a, b) => a.title.localeCompare(b.title)),
      );
      if (vaultKeyRef.current && owner && vaultMetaRef.current) {
        await persistAndQueueCollectionUpsert({
          vaultKey: vaultKeyRef.current,
          owner,
          vaultId: vaultMetaRef.current.vaultId,
          keyVersion: vaultMetaRef.current.keyVersion,
          expectedRevision: 0,
          collection: created,
        });
        void syncNow();
      }
      return created;
    },
    [collections, owner, syncNow],
  );

  const renameCollection = useCallback(
    async (collectionId: string, rawTitle: string): Promise<void> => {
      const title = rawTitle.trim();
      if (!title) {
        throw new Error("Collection name cannot be empty.");
      }
      const existing = collections.find((c) => c.id === collectionId);
      if (!existing) {
        throw new Error("Collection not found.");
      }
      const duplicate = collections.find(
        (c) =>
          c.id !== collectionId &&
          c.title.trim().toLowerCase() === title.toLowerCase(),
      );
      if (duplicate) {
        throw new Error(`A collection named "${duplicate.title}" already exists.`);
      }
      const updated: MobileVaultCollection = {
        ...existing,
        title,
        revision: existing.revision + 1,
        updatedAt: Date.now(),
      };
      setCollections((prev) =>
        prev
          .map((c) => (c.id === collectionId ? updated : c))
          .sort((a, b) => a.title.localeCompare(b.title)),
      );
      if (vaultKeyRef.current && owner && vaultMetaRef.current) {
        await persistAndQueueCollectionUpsert({
          vaultKey: vaultKeyRef.current,
          owner,
          vaultId: vaultMetaRef.current.vaultId,
          keyVersion: vaultMetaRef.current.keyVersion,
          expectedRevision: existing.revision,
          collection: updated,
        });
        void syncNow();
      }
    },
    [collections, owner, syncNow],
  );

  const deleteCollection = useCallback(
    async (collectionId: string): Promise<void> => {
      const existing = collections.find((c) => c.id === collectionId);
      setCollections((prev) => prev.filter((c) => c.id !== collectionId));

      if (existing && vaultMetaRef.current) {
        await persistAndQueueDelete({
          vaultId: vaultMetaRef.current.vaultId,
          keyVersion: vaultMetaRef.current.keyVersion,
          itemId: existing.id,
          expectedRevision: existing.revision,
        });
      }

      // Strip the deleted collection from any items referencing it
      const affected = entriesRef.current.filter((e) =>
        (e.item.collectionIds ?? []).includes(collectionId),
      );
      const now = Date.now();
      const iso = new Date(now).toISOString();
      for (const entry of affected) {
        const nextIds = (entry.item.collectionIds ?? []).filter(
          (cid) => cid !== collectionId,
        );
        const nextItem = {
          ...entry.item,
          updatedAt: iso,
        };
        if (nextIds.length > 0) {
          nextItem.collectionIds = nextIds;
        } else {
          delete nextItem.collectionIds;
        }
        const updatedEntry: MobileVaultEntry = {
          ...entry,
          revision: entry.revision + 1,
          updatedAt: now,
          item: nextItem,
        };
        setEntries((prev) =>
          prev.map((e) => (e.id === entry.id ? updatedEntry : e)),
        );
        if (vaultKeyRef.current && owner && vaultMetaRef.current) {
          await persistAndQueueUpsert({
            vaultKey: vaultKeyRef.current,
            owner,
            vaultId: vaultMetaRef.current.vaultId,
            keyVersion: vaultMetaRef.current.keyVersion,
            expectedRevision: entry.revision,
            entry: updatedEntry,
          });
        }
      }
      if (vaultMetaRef.current) {
        void syncNow();
      }
    },
    [collections, owner, syncNow],
  );

  const persistEntry = useCallback(
    async (
      next: MobileVaultEntry,
      expectedRevision: number,
      attachmentOpts?: {
        attachmentIds?: string[];
        stagedAttachmentIds?: string[];
        removedAttachmentIds?: string[];
      },
    ) => {
      if (vaultKeyRef.current && owner && vaultMetaRef.current) {
        await persistAndQueueUpsert({
          vaultKey: vaultKeyRef.current,
          owner,
          vaultId: vaultMetaRef.current.vaultId,
          keyVersion: vaultMetaRef.current.keyVersion,
          expectedRevision,
          entry: next,
          ...attachmentOpts,
        });
        void syncNow();
      }
    },
    [owner, syncNow],
  );

  const uploadAttachment = useCallback(
    async (
      itemId: string,
      file: PickedAttachmentFile,
    ): Promise<VaultAttachmentRefV1> => {
      if (!apiClient || !vaultMetaRef.current || !vaultKeyRef.current || !owner) {
        throw new Error("Sign in online and unlock your vault to upload files.");
      }
      const existing = entries.find((e) => e.id === itemId);
      if (!existing) {
        throw new Error("Target vault item not found.");
      }
      const currentAttachments = existing.item.attachments ?? [];
      if (currentAttachments.length >= MAX_ITEM_ATTACHMENTS) {
        throw new Error(`Maximum ${MAX_ITEM_ATTACHMENTS} attachments per item reached.`);
      }

      const encrypted = await encryptAttachmentBlob({
        plaintextBytes: file.bytes,
        fileName: file.fileName,
        mimeType: file.mimeType,
      });

      const uploadMeta = await apiClient.requestAttachmentUploadUrl(
        {
          vaultId: vaultMetaRef.current.vaultId,
          attachmentId: encrypted.ref.attachmentId,
          itemId,
          ciphertextBytes: encrypted.ref.ciphertextBytes,
          ciphertextSha256: encrypted.ref.ciphertextSha256,
        },
        crypto.randomUUID(),
      );

      if (
        !isAllowedAttachmentPresignedUrl(
          uploadMeta.uploadUrl,
          runtimeConfig?.apiOrigin,
        )
      ) {
        throw new Error("Blocked untrusted attachment upload URL.");
      }

      const putRes = await fetchWithTimeout(
        fetch,
        uploadMeta.uploadUrl,
        {
          method: "PUT",
          headers: {
            "Content-Type": "application/octet-stream",
            "If-None-Match": "*",
            ...(uploadMeta.checksumSha256Base64
              ? { "x-amz-checksum-sha256": uploadMeta.checksumSha256Base64 }
              : {}),
          },
          body: encrypted.encryptedBytes,
          redirect: "error",
        },
        120_000,
      );
      if (!putRes.ok) {
        throw new Error(`Encrypted storage upload failed (HTTP ${putRes.status}).`);
      }

      await apiClient.completeAttachmentUpload(
        {
          vaultId: vaultMetaRef.current.vaultId,
          attachmentId: encrypted.ref.attachmentId,
        },
        crypto.randomUUID(),
      );

      const nextAttachments = [...currentAttachments, encrypted.ref];
      const now = Date.now();
      const updatedEntry: MobileVaultEntry = {
        ...existing,
        revision: existing.revision + 1,
        updatedAt: now,
        item: {
          ...existing.item,
          attachments: nextAttachments,
          updatedAt: new Date(now).toISOString(),
        },
      };

      await persistEntry(updatedEntry, existing.revision, {
        attachmentIds: nextAttachments.map((a) => a.attachmentId),
        stagedAttachmentIds: [encrypted.ref.attachmentId],
      });
      setEntries((prev) =>
        prev.map((e) => (e.id === itemId ? updatedEntry : e)),
      );
      return encrypted.ref;
    },
    [apiClient, entries, owner, persistEntry, runtimeConfig?.apiOrigin],
  );

  const downloadAndPreviewAttachment = useCallback(
    async (ref: VaultAttachmentRefV1): Promise<void> => {
      if (!apiClient || !vaultMetaRef.current) {
        throw new Error("Sign in online to download encrypted attachments.");
      }
      const meta = await apiClient.requestAttachmentDownloadUrl({
        vaultId: vaultMetaRef.current.vaultId,
        attachmentId: ref.attachmentId,
      });
      if (
        !isAllowedAttachmentPresignedUrl(
          meta.downloadUrl,
          runtimeConfig?.apiOrigin,
        )
      ) {
        throw new Error("Blocked untrusted attachment download URL.");
      }
      const res = await fetchWithTimeout(
        fetch,
        meta.downloadUrl,
        {
          method: "GET",
          redirect: "error",
        },
        120_000,
      );
      if (!res.ok) {
        throw new Error(`Encrypted download failed (HTTP ${res.status}).`);
      }
      const declaredLen = Number(res.headers.get("content-length") ?? "0");
      if (
        Number.isFinite(declaredLen) &&
        declaredLen > MAX_ATTACHMENT_CIPHERTEXT_BYTES
      ) {
        await res.body?.cancel?.().catch(() => {});
        throw new Error("Downloaded attachment exceeds maximum allowed size.");
      }
      const encryptedBytes = new Uint8Array(await res.arrayBuffer());
      if (encryptedBytes.byteLength > MAX_ATTACHMENT_CIPHERTEXT_BYTES) {
        throw new Error("Downloaded attachment exceeds maximum allowed size.");
      }
      const plainBytes = await decryptAttachmentBlob({ encryptedBytes, ref });
      try {
        await previewDecryptedAttachment(plainBytes, ref);
      } finally {
        plainBytes.fill(0);
      }
    },
    [apiClient, runtimeConfig?.apiOrigin],
  );

  const renameItemAttachment = useCallback(
    async (
      itemId: string,
      attachmentId: string,
      newFileName: string,
    ): Promise<void> => {
      const existing = entries.find((e) => e.id === itemId);
      if (!existing) return;
      const safeName = sanitizeAttachmentFileName(newFileName);
      const currentAttachments = existing.item.attachments ?? [];
      if (!currentAttachments.some((a) => a.attachmentId === attachmentId)) {
        return;
      }
      const nextAttachments = currentAttachments.map((a) =>
        a.attachmentId === attachmentId ? { ...a, fileName: safeName } : a,
      );
      const now = Date.now();
      const updatedEntry: MobileVaultEntry = {
        ...existing,
        revision: existing.revision + 1,
        updatedAt: now,
        item: {
          ...existing.item,
          attachments: nextAttachments,
          updatedAt: new Date(now).toISOString(),
        },
      };
      await persistEntry(updatedEntry, existing.revision, {
        attachmentIds: nextAttachments.map((a) => a.attachmentId),
      });
      setEntries((prev) =>
        prev.map((e) => (e.id === itemId ? updatedEntry : e)),
      );
    },
    [entries, persistEntry],
  );

  const deleteItemAttachment = useCallback(
    async (itemId: string, attachmentId: string): Promise<void> => {
      const existing = entries.find((e) => e.id === itemId);
      if (!existing || !vaultMetaRef.current) return;
      const remaining = (existing.item.attachments ?? []).filter(
        (a) => a.attachmentId !== attachmentId,
      );
      const now = Date.now();
      const nextItem = {
        ...existing.item,
        updatedAt: new Date(now).toISOString(),
      };
      if (remaining.length > 0) {
        nextItem.attachments = remaining;
      } else {
        delete nextItem.attachments;
      }
      const updatedEntry: MobileVaultEntry = {
        ...existing,
        revision: existing.revision + 1,
        updatedAt: now,
        item: nextItem,
      };
      await persistEntry(updatedEntry, existing.revision, {
        attachmentIds: remaining.map((a) => a.attachmentId),
        removedAttachmentIds: [attachmentId],
      });
      setEntries((prev) =>
        prev.map((e) => (e.id === itemId ? updatedEntry : e)),
      );
      if (apiClient) {
        await apiClient
          .deleteAttachment(
            { vaultId: vaultMetaRef.current.vaultId, attachmentId },
            crypto.randomUUID(),
          )
          .catch(() => undefined);
      }
    },
    [apiClient, entries, persistEntry],
  );

  const upsertEntry = useCallback(
    async (next: MobileVaultEntry, opts?: { skipShareSync?: boolean }) => {
      const existing = entries.find((e) => e.id === next.id);
      const expectedRevision = existing?.revision ?? 0;
      await persistEntry(next, expectedRevision);
      setEntries((prev) => {
        const idx = prev.findIndex((e) => e.id === next.id);
        const updated =
          idx === -1
            ? [next, ...prev]
            : prev.map((e, i) => (i === idx ? next : e));
        void syncAutofillIndex(updated, {
          showRichIcons: showRichIconsRef.current,
        });
        return updated;
      });
      if (!opts?.skipShareSync) {
        const linkedOutgoing = outgoingSharesRef.current.filter(
          (s) =>
            s.sourceItemId === next.id &&
            (s.status === "pending" || s.status === "accepted") &&
            !s.expired,
        );
        if (linkedOutgoing.length > 0) {
          void Promise.all(
            linkedOutgoing.map((s) =>
              updateSharedItemRef
                .current(s.shareId, next.item)
                .catch(() => undefined),
            ),
          );
        }
      }
    },
    [entries, persistEntry],
  );

  const upsertEntriesBatch = useCallback(
    async (batch: MobileVaultEntry[]) => {
      if (batch.length === 0) return;
      if (!vaultKeyRef.current || !owner || !vaultMetaRef.current) return;
      const existingById = new Map(entriesRef.current.map((e) => [e.id, e]));
      const items = batch.map((entry) => ({
        entry,
        expectedRevision: existingById.get(entry.id)?.revision ?? 0,
      }));
      await persistAndQueueUpsertBatch({
        vaultKey: vaultKeyRef.current,
        owner,
        vaultId: vaultMetaRef.current.vaultId,
        keyVersion: vaultMetaRef.current.keyVersion,
        items,
      });
      setEntries((prev) => {
        const incomingById = new Map(batch.map((e) => [e.id, e]));
        const next: MobileVaultEntry[] = [];
        for (const existing of prev) {
          const replacement = incomingById.get(existing.id);
          if (replacement) {
            next.push(replacement);
            incomingById.delete(existing.id);
          } else {
            next.push(existing);
          }
        }
        const added = [...incomingById.values()];
        const merged = added.length > 0 ? [...added, ...next] : next;
        void syncAutofillIndex(merged, {
          showRichIcons: showRichIconsRef.current,
        });
        return merged;
      });
      void syncNow();
    },
    [owner, syncNow],
  );

  useEffect(() => {
    upsertEntryRef.current = upsertEntry;
  }, [upsertEntry]);

  useEffect(() => {
    drainPendingSavesRef.current = async () => {
      if (!vaultKeyRef.current || !vaultMetaRef.current) return;
      const [pending, pendingPasskeys, recentUses] = await Promise.all([
        drainPendingAutofillSaves(),
        drainPendingPasskeySaves(),
        drainAutofillRecentUses(),
      ]);
      const toUpsert: MobileVaultEntry[] = [];
      const upsertedIds = new Set<string>();
      for (const saved of pending) {
        const now = Date.now();
        const iso = new Date(saved.createdAt || now).toISOString();
        const savedUser = saved.username.trim().toLowerCase();
        const savedHost = (() => {
          try {
            return new URL(
              saved.url.includes("://") ? saved.url : `https://${saved.url}`,
            ).hostname
              .toLowerCase()
              .replace(/^www\./, "");
          } catch {
            return saved.url.trim().toLowerCase();
          }
        })();
        const hostMatchesEntry = (entry: MobileVaultEntry) => {
          if (!isLoginItem(entry.item)) return false;
          const urls = [
            entry.item.url,
            ...(entry.item.additionalUrls ?? []),
          ].filter(Boolean);
          return urls.some((u) => {
            try {
              const h = new URL(u.includes("://") ? u : `https://${u}`).hostname
                .toLowerCase()
                .replace(/^www\./, "");
              if (h === savedHost) return true;
              if (
                savedHost.includes(".") &&
                h.includes(".") &&
                (h.endsWith(`.${savedHost}`) || savedHost.endsWith(`.${h}`))
              ) {
                return true;
              }
              const hParts = h.split(".");
              const sParts = savedHost.split(".");
              if (hParts.length >= 2 && sParts.length >= 2) {
                return hParts.slice(-2).join(".") === sParts.slice(-2).join(".");
              }
              return false;
            } catch {
              return false;
            }
          });
        };
        const existing =
          entriesRef.current.find((entry) => {
            if (!isLoginItem(entry.item)) return false;
            if (entry.id === saved.itemId) return true;
            if (!hostMatchesEntry(entry)) return false;
            if (!savedUser) return true;
            const identifiers = [
              entry.item.username,
              entry.item.email,
              entry.item.alternateUsername,
            ]
              .map((v) => (v ?? "").trim().toLowerCase())
              .filter(Boolean);
            return identifiers.includes(savedUser);
          }) ??
          entriesRef.current.find(
            (entry) =>
              isLoginItem(entry.item) &&
              hostMatchesEntry(entry) &&
              entry.item.password === saved.password,
          );
        if (existing && isLoginItem(existing.item)) {
          if (existing.item.password === saved.password) {
            // Password unchanged — skip duplicate creation, just record usage if newer.
            const usedTs = saved.createdAt || now;
            if (usedTs > (existing.lastUsedAt ?? 0)) {
              upsertedIds.add(existing.id);
              toUpsert.push({
                ...existing,
                revision: existing.revision + 1,
                lastUsedAt: usedTs,
                item: {
                  ...existing.item,
                  lastUsedAt: new Date(usedTs).toISOString(),
                },
              });
            }
            continue;
          }
          const prevPassword = existing.item.password;
          const prevHistory = existing.item.passwordHistory ?? [];
          const nextHistory = prevPassword
            ? [
                prevPassword,
                ...prevHistory.filter((p) => p !== prevPassword),
              ].slice(0, 10)
            : prevHistory;
          upsertedIds.add(existing.id);
          toUpsert.push({
            ...existing,
            revision: existing.revision + 1,
            updatedAt: now,
            lastUsedAt: now,
            item: {
              ...existing.item,
              password: saved.password,
              passwordHistory: nextHistory,
              updatedAt: new Date(now).toISOString(),
              lastUsedAt: new Date(now).toISOString(),
            },
          });
          continue;
        }
        const isEmail = saved.username.includes("@");
        upsertedIds.add(saved.itemId);
        toUpsert.push({
          id: saved.itemId,
          revision: 1,
          createdAt: saved.createdAt || now,
          updatedAt: now,
          lastUsedAt: saved.createdAt || now,
          item: {
            schema: 1,
            title: saved.title || saved.url,
            url: saved.url,
            username: saved.username,
            ...(isEmail ? { email: saved.username } : {}),
            password: saved.password,
            notes: "",
            favorite: false,
            custom: [],
            createdAt: iso,
            updatedAt: iso,
            lastUsedAt: iso,
          },
        });
      }
      for (const pk of pendingPasskeys) {
        const iso = new Date(pk.createdAt || Date.now()).toISOString();
        upsertedIds.add(pk.itemId);
        toUpsert.push({
          id: pk.itemId,
          revision: 1,
          createdAt: pk.createdAt || Date.now(),
          updatedAt: Date.now(),
          item: {
            schema: 2,
            type: "PASSKEY",
            title: pk.title || pk.rpId,
            credentialId: pk.credentialId,
            rpId: pk.rpId,
            rpName: pk.rpName || pk.rpId,
            origin: `https://${pk.rpId}`,
            userHandle: pk.userHandle,
            userName: pk.userName,
            userDisplayName: pk.userDisplayName || pk.userName,
            algorithm: -7,
            privateKeyPkcs8: pk.privateKeyPkcs8,
            publicKeySpki: pk.publicKeySpki,
            signCount: 0,
            backupEligible: true,
            backupState: true,
            discoverable: true,
            transports: ["internal", "hybrid"],
            aaguid: "a8f5c7e2-4b91-4d3a-9c6e-1f2a3b4c5d6e",
            notes: "",
            favorite: false,
            custom: [],
            createdAt: iso,
            updatedAt: iso,
          },
        });
      }
      for (const [itemId, usedTs] of Object.entries(recentUses)) {
        if (upsertedIds.has(itemId)) continue;
        const existing = entriesRef.current.find((e) => e.id === itemId);
        if (!existing || usedTs <= (existing.lastUsedAt ?? 0)) continue;
        upsertedIds.add(itemId);
        toUpsert.push({
          ...existing,
          revision: existing.revision + 1,
          lastUsedAt: usedTs,
          item: {
            ...existing.item,
            lastUsedAt: new Date(usedTs).toISOString(),
          },
        });
      }
      if (toUpsert.length > 0) {
        await upsertEntriesBatch(toUpsert).catch(() => undefined);
      }

      // Check for iOS 26 native FIDO Credential Exchange batches (Apple Passwords / other apps)
      const cxfBatches = await consumePendingCredentialExchange();
      for (const batch of cxfBatches) {
        const count = batch.entries.length;
        Alert.alert(
          `Import from ${batch.exporterDisplayName}?`,
          `Ready to import ${count} ${count === 1 ? "item" : "items"} into your encrypted PassLuma vault.`,
          [
            { text: "Cancel", style: "cancel" },
            {
              text: `Import ${count} ${count === 1 ? "item" : "items"}`,
              onPress: () => {
                void (async () => {
                  try {
                    await upsertEntriesBatch(batch.entries);
                    Alert.alert(
                      "Import complete",
                      `Imported ${batch.entries.length} ${batch.entries.length === 1 ? "item" : "items"} from ${batch.exporterDisplayName}.`,
                    );
                  } catch {
                    Alert.alert(
                      "Import failed",
                      `Could not import items from ${batch.exporterDisplayName}.`,
                    );
                  }
                })();
              },
            },
          ],
        );
      }
    };
  }, [upsertEntriesBatch]);

  const softDeleteEntry = useCallback(
    async (id: string) => {
      const existing = entries.find((e) => e.id === id);
      if (!existing) return;
      const updated: MobileVaultEntry = {
        ...existing,
        revision: existing.revision + 1,
        updatedAt: Date.now(),
        item: { ...existing.item, trashedAt: new Date().toISOString() },
      };
      await persistEntry(updated, existing.revision);
      setEntries((prev) => {
        const nextList = prev.map((e) => (e.id === id ? updated : e));
        void syncAutofillIndex(nextList, {
          showRichIcons: showRichIconsRef.current,
        });
        return nextList;
      });
    },
    [entries, persistEntry],
  );

  const restoreEntry = useCallback(
    async (id: string) => {
      const existing = entries.find((e) => e.id === id);
      if (!existing) return;
      const restored = { ...existing.item };
      delete restored.trashedAt;
      const updated: MobileVaultEntry = {
        ...existing,
        revision: existing.revision + 1,
        updatedAt: Date.now(),
        item: restored,
      };
      await persistEntry(updated, existing.revision);
      setEntries((prev) => {
        const nextList = prev.map((e) => (e.id === id ? updated : e));
        void syncAutofillIndex(nextList, {
          showRichIcons: showRichIconsRef.current,
        });
        return nextList;
      });
    },
    [entries, persistEntry],
  );

  const permanentlyDeleteEntry = useCallback(
    async (id: string) => {
      const existing = entries.find((e) => e.id === id);
      if (existing && vaultMetaRef.current) {
        await persistAndQueueDelete({
          vaultId: vaultMetaRef.current.vaultId,
          keyVersion: vaultMetaRef.current.keyVersion,
          itemId: id,
          expectedRevision: existing.revision,
        });
        void syncNow();
      }
      setEntries((prev) => {
        const nextList = prev.filter((e) => e.id !== id);
        void syncAutofillIndex(nextList, {
          showRichIcons: showRichIconsRef.current,
        });
        return nextList;
      });
    },
    [entries, syncNow],
  );

  useEffect(() => {
    permanentlyDeleteEntryRef.current = permanentlyDeleteEntry;
  }, [permanentlyDeleteEntry]);

  const markItemUsed = useCallback(
    (id: string) => {
      const now = Date.now();
      const existing = entriesRef.current.find((entry) => entry.id === id);
      if (!existing) return;
      if (now - (existing.lastUsedAt ?? 0) < 10_000) return;
      const next: MobileVaultEntry = {
        ...existing,
        revision: existing.revision + 1,
        lastUsedAt: now,
        item: {
          ...existing.item,
          lastUsedAt: new Date(now).toISOString(),
        },
      };
      setEntries((prev) =>
        prev.map((entry) => (entry.id === id ? next : entry)),
      );
      void persistEntry(next, existing.revision).catch(() => undefined);
    },
    [persistEntry],
  );

  const ensureSharingKeyring = useCallback(async (): Promise<SharingKeyringPlaintextV1> => {
    if (sharingKeyringRef.current) return sharingKeyringRef.current;
    if (!apiClient || !vaultKeyRef.current || !owner || !vaultMetaRef.current) {
      throw new Error("Sign in online and unlock your vault to use sharing.");
    }
    const vaultKey = vaultKeyRef.current;
    const meta = vaultMetaRef.current;
    try {
      const existing = await apiClient.getSharingIdentity();
      const keyring = await openSharingKeyring({
        envelope: existing.encryptedKeyring,
        vaultKey,
        owner,
        vaultId: meta.vaultId,
        vaultKeyVersion: meta.keyVersion,
      });
      sharingKeyringRef.current = keyring;
      return keyring;
    } catch (err) {
      if (
        !(err instanceof MobileApiError) ||
        err.status !== 404 ||
        err.code !== "sharing_identity_not_found"
      ) {
        throw err;
      }
      const { keyring, publicBundle } = await createSharingIdentity({ owner });
      const encryptedKeyring = await sealSharingKeyring({
        keyring,
        vaultKey,
        owner,
        vaultId: meta.vaultId,
        vaultKeyVersion: meta.keyVersion,
      });
      const idem =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `shid_${Date.now().toString(36)}`;
      await apiClient.putSharingIdentity(
        { publicBundle, encryptedKeyring },
        idem,
      );
      sharingKeyringRef.current = keyring;
      return keyring;
    }
  }, [apiClient, owner]);

  const dismissLiveShareBanner = useCallback(() => {
    setLiveShareBanner(null);
  }, []);

  const refreshShares = useCallback(async (opts?: { silent?: boolean }) => {
    if (!apiClient || !owner || !vaultKeyRef.current || !vaultMetaRef.current) {
      return;
    }
    const silent = opts?.silent === true;
    if (!silent) {
      setSharesLoading(true);
    }
    try {
      const keyring = await ensureSharingKeyring().catch(() => null);
      const sharesRes = await apiClient.listShares();
      const linksRes = await apiClient
        .listShareLinks()
        .catch(() => ({ links: [] }));

      const decryptedIncoming: MobileIncomingShare[] = await Promise.all(
        (sharesRes.incoming ?? []).map(async (raw) => {
          let plaintext: VaultItemPlaintext | undefined;
          if (
            keyring &&
            raw.encryptedItem &&
            raw.recipientWrappedKey &&
            raw.status !== "revoked" &&
            raw.status !== "declined" &&
            !raw.expired
          ) {
            try {
              plaintext = await decryptSharedItemPackage({
                share: {
                  shareId: raw.shareId,
                  ownerSubject: raw.ownerSubject,
                  recipientSubject: raw.recipientSubject,
                  status: raw.status,
                  permission: raw.permission,
                  ...(raw.expiresAt !== undefined
                    ? { expiresAt: raw.expiresAt }
                    : {}),
                  shareKeyVersion: raw.shareKeyVersion,
                  itemRevision: raw.itemRevision,
                  encryptedItem: raw.encryptedItem,
                  recipientWrappedKey: raw.recipientWrappedKey,
                  ...(raw.manifestRecipientSubject
                    ? { manifestRecipientSubject: raw.manifestRecipientSubject }
                    : {}),
                  ...(raw.manifestRecipientEncryptionThumbprint
                    ? {
                        manifestRecipientEncryptionThumbprint:
                          raw.manifestRecipientEncryptionThumbprint,
                      }
                    : {}),
                  recipientKeyVersion: raw.recipientKeyVersion,
                  recipientEncryptionThumbprint:
                    raw.recipientEncryptionThumbprint,
                  ownerSigningPublicKey: raw.ownerSigningPublicKey,
                  ...(raw.recipientSigningPublicKey
                    ? {
                        recipientSigningPublicKey:
                          raw.recipientSigningPublicKey,
                      }
                    : {}),
                  authorSubject: raw.authorSubject,
                  signature: raw.signature,
                },
                viewerSubject: owner.subject,
                viewerKeyring: keyring,
              });
            } catch {
              plaintext = undefined;
            }
          }
          return {
            shareId: raw.shareId,
            ownerSubject: raw.ownerSubject,
            ownerEmail: raw.ownerEmail,
            inviteMode: raw.inviteMode,
            itemLabel: raw.itemLabel,
            itemType: raw.itemType,
            status: raw.status,
            expired: raw.expired,
            permission: raw.permission,
            expiresAt: raw.expiresAt,
            createdAt: raw.createdAt,
            updatedAt: raw.updatedAt,
            plaintext,
            raw,
          };
        }),
      );

      const decryptedOutgoing: MobileOutgoingShare[] = await Promise.all(
        (sharesRes.outgoing ?? []).map(async (raw) => {
          let plaintext: VaultItemPlaintext | undefined;
          if (
            keyring &&
            raw.ownerWrappedKey &&
            raw.status !== "revoked" &&
            raw.status !== "declined" &&
            !raw.expired
          ) {
            try {
              plaintext = await decryptSharedItemPackage({
                share: raw,
                viewerSubject: owner.subject,
                viewerKeyring: keyring,
              });
            } catch {
              plaintext = undefined;
            }
          }
          return {
            shareId: raw.shareId,
            recipientSubject: raw.recipientSubject,
            recipientEmail: raw.recipientEmail,
            inviteMode: raw.inviteMode,
            itemLabel: raw.itemLabel,
            itemType: raw.itemType,
            sourceItemId: raw.sourceItemId,
            status: raw.status,
            expired: raw.expired,
            permission: raw.permission,
            expiresAt: raw.expiresAt,
            createdAt: raw.createdAt,
            updatedAt: raw.updatedAt,
            plaintext,
            raw,
          };
        }),
      );

      const nextLinks = linksRes.links ?? [];
      const sharesFingerprint = [
        decryptedIncoming
          .map(
            (s) =>
              `${s.shareId}:${s.status}:${s.permission}:${s.expired ? 1 : 0}:${s.updatedAt}:${s.raw.itemRevision}`,
          )
          .join(","),
        decryptedOutgoing
          .map(
            (s) =>
              `${s.shareId}:${s.status}:${s.permission}:${s.expired ? 1 : 0}:${s.updatedAt}:${s.raw.itemRevision}:${s.raw.recipientWrappedKey ? 1 : 0}`,
          )
          .join(","),
        nextLinks.map((l) => `${l.linkId}:${l.expiresAt}`).join(","),
      ].join("|");
      const sharesChanged =
        sharesFingerprint !== lastSharesFingerprintRef.current;
      if (sharesChanged) {
        lastSharesFingerprintRef.current = sharesFingerprint;
        setIncomingShares(decryptedIncoming);
        setOutgoingShares(decryptedOutgoing);
        setShareLinks(nextLinks);
      }

      // Detect newly arrived pending incoming shares while the app is open and
      // surface an instant in-app notification banner.
      const pendingNow = decryptedIncoming.filter(
        (s) => s.status === "pending" && !s.expired,
      );
      if (!initialSharesHydratedRef.current) {
        for (const s of pendingNow) {
          knownPendingShareIdsRef.current.add(s.shareId);
        }
        initialSharesHydratedRef.current = true;
      } else {
        const brandNew = pendingNow.find(
          (s) => !knownPendingShareIdsRef.current.has(s.shareId),
        );
        for (const s of pendingNow) {
          knownPendingShareIdsRef.current.add(s.shareId);
        }
        if (brandNew) {
          setLiveShareBanner({
            shareId: brandNew.shareId,
            ownerEmail: brandNew.ownerEmail,
            itemTitle: brandNew.plaintext
              ? entryTitle(brandNew.plaintext)
              : brandNew.itemLabel || "a shared item",
          });
        }
      }

      // 1. Honor owner-revocations initiated by a Full access co-owner:
      // remove the revoked sourceItemId from this owner's vault automatically.
      for (const out of decryptedOutgoing) {
        if (
          out.status === "revoked" &&
          out.raw.ownerRevoked &&
          out.sourceItemId &&
          !processedOwnerRevocationsRef.current.has(out.shareId)
        ) {
          processedOwnerRevocationsRef.current.add(out.shareId);
          if (entriesRef.current.some((e) => e.id === out.sourceItemId)) {
            void permanentlyDeleteEntryRef
              .current(out.sourceItemId)
              .catch(() => undefined);
          }
        }
      }

      // 2. Two-way edit sync: apply newer edits made by Can edit / Full access
      // recipients back into the owner's local vault entry.
      for (const out of decryptedOutgoing) {
        if (
          out.status === "accepted" &&
          !out.expired &&
          out.sourceItemId &&
          out.plaintext &&
          out.raw.authorSubject !== owner.subject
        ) {
          const localEntry = entriesRef.current.find(
            (e) => e.id === out.sourceItemId && !e.item.trashedAt,
          );
          if (localEntry) {
            const sharedUpdatedMs = Date.parse(out.plaintext.updatedAt);
            const localUpdatedMs = Math.max(
              localEntry.updatedAt,
              Date.parse(localEntry.item.updatedAt) || 0,
            );
            if (
              Number.isFinite(sharedUpdatedMs) &&
              sharedUpdatedMs > localUpdatedMs + 500
            ) {
              const mergedItem: VaultItemPlaintext = {
                ...out.plaintext,
                ...(localEntry.item.collectionIds
                  ? { collectionIds: localEntry.item.collectionIds }
                  : {}),
                favorite: localEntry.item.favorite,
              };
              void upsertEntryRef
                .current(
                  {
                    ...localEntry,
                    revision: localEntry.revision + 1,
                    updatedAt: sharedUpdatedMs,
                    item: mergedItem,
                  },
                  { skipShareSync: true },
                )
                .catch(() => undefined);
            }
          }
        }
      }

      if (sharesChanged && vaultKeyRef.current && vaultMetaRef.current) {
        void saveEncryptedSharesCache({
          vaultKey: vaultKeyRef.current,
          owner,
          vaultId: vaultMetaRef.current.vaultId,
          incoming: decryptedIncoming,
          outgoing: decryptedOutgoing,
        }).catch(() => undefined);
      }

      // Silently upgrade any pending OR in-app-accepted email_invite outgoing shares
      // whose recipient has now created a PassLuma account & published a sharing identity.
      if (keyring) {
        const upgradeCandidates = decryptedOutgoing.filter(
          (s) =>
            (s.status === "pending" || s.status === "accepted") &&
            !s.expired &&
            !s.raw.recipientWrappedKey &&
            (s.raw.recipientSubject.startsWith("pending:") ||
              s.raw.manifestRecipientSubject?.startsWith("pending:")) &&
            Boolean(s.recipientEmail),
        );
        if (upgradeCandidates.length > 0) {
          void (async () => {
            let upgradedAny = false;
            for (const pendingShare of upgradeCandidates.slice(0, 5)) {
              try {
                const lookup = await apiClient.lookupShareRecipient(
                  pendingShare.recipientEmail,
                );
                const rotated = await rotateSharePackageKey({
                  share: pendingShare.raw,
                  ownerKeyring: keyring,
                  recipientBundle: lookup.publicBundle,
                  expectedRecipientEmail: pendingShare.recipientEmail,
                });
                const idem =
                  typeof crypto !== "undefined" &&
                  typeof crypto.randomUUID === "function"
                    ? crypto.randomUUID()
                    : `shupg_${Date.now().toString(36)}`;
                await apiClient.updateShareAccess(
                  {
                    shareId: rotated.shareId,
                    expectedShareKeyVersion: pendingShare.raw.shareKeyVersion,
                    ...(pendingShare.raw.recipientSubject.startsWith("pending:")
                      ? { recipientSubject: lookup.publicBundle.subject }
                      : {}),
                    permission: rotated.permission,
                    ...(rotated.expiresAt !== undefined
                      ? { expiresAt: rotated.expiresAt }
                      : {}),
                    shareKeyVersion: rotated.shareKeyVersion,
                    itemRevision: rotated.itemRevision,
                    encryptedItem: rotated.encryptedItem,
                    ownerWrappedKey: rotated.ownerWrappedKey,
                    recipientWrappedKey: rotated.recipientWrappedKey,
                    recipientKeyVersion: rotated.recipientKeyVersion,
                    recipientEncryptionThumbprint:
                      rotated.recipientEncryptionThumbprint,
                    ownerSigningPublicKey: rotated.ownerSigningPublicKey,
                    signature: rotated.signature,
                  },
                  idem,
                );
                upgradedAny = true;
              } catch {
                // Recipient has not initialized sharing yet
              }
            }
            if (upgradedAny) {
              const refreshed = await apiClient.listShares().catch(() => null);
              if (refreshed) {
                setOutgoingShares((prev) =>
                  prev.map((item) => {
                    const next = refreshed.outgoing.find(
                      (o) => o.shareId === item.shareId,
                    );
                    if (!next) return item;
                    return {
                      ...item,
                      recipientSubject: next.recipientSubject,
                      inviteMode: next.inviteMode,
                      updatedAt: next.updatedAt,
                      raw: next,
                    };
                  }),
                );
              }
            }
          })();
        }
      }
    } catch {
      // Non-fatal while offline
    } finally {
      if (!silent) {
        setSharesLoading(false);
      }
    }
  }, [apiClient, ensureSharingKeyring, owner]);

  useEffect(() => {
    refreshSharesRef.current = refreshShares;
  }, [refreshShares]);

  // Periodically check for pending email-invite key handoffs when either side
  // is waiting for an E2EE upgrade so accepted shares unlock automatically.
  // (Note: the primary 15s foreground poll above already refreshes shares silently,
  // including awaiting key handoffs, so we intentionally avoid a duplicate overlapping timer.)

  useEffect(() => {
    if (authState === "VAULT_UNLOCKED") {
      void hydrateBreachCacheFromDisk();
    }
    if (authState === "VAULT_UNLOCKED" && apiClient && owner) {
      void refreshShares();
    }
  }, [authState, apiClient, owner, refreshShares]);

  const shareVaultItem = useCallback(
    async (params: {
      itemId: string;
      recipients: { email: string; publicBundle?: SharingPublicKeyBundleV1 }[];
      permission: SharePermission;
    }) => {
      if (!apiClient || !owner || !vaultMetaRef.current) {
        throw new Error("Sign in online and unlock your vault to share items.");
      }
      const sharedMatchId = params.itemId.startsWith("share:")
        ? params.itemId.slice(6)
        : null;
      const incomingMatch = sharedMatchId
        ? incomingShares.find(
            (s) =>
              s.shareId === sharedMatchId &&
              s.status === "accepted" &&
              !s.expired &&
              sharePermissionAllowsShare(s.permission) &&
              Boolean(s.plaintext),
          )
        : undefined;
      const targetItem =
        entriesRef.current.find((e) => e.id === params.itemId)?.item ??
        incomingMatch?.plaintext;
      if (!targetItem) {
        throw new Error("Item not found in your unlocked vault.");
      }
      const ownerKeyring = await ensureSharingKeyring();
      const sourceVaultId = vaultMetaRef.current.vaultId;
      const sourceItemId = incomingMatch
        ? incomingMatch.shareId
        : params.itemId;
      const itemType: "login" | "note" = isLoginItem(targetItem)
        ? "login"
        : "note";

      for (const recipient of params.recipients) {
        const idem =
          typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
            ? crypto.randomUUID()
            : `sh_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;

        if (recipient.publicBundle) {
          const pkg = await createEncryptedSharePackage({
            ownerSubject: owner.subject,
            ownerKeyring,
            recipientBundle: recipient.publicBundle,
            itemPlaintext: targetItem,
            permission: params.permission,
          });
          await apiClient.createShare(
            {
              shareId: pkg.shareId,
              recipientSubject: pkg.recipientSubject,
              recipientEmail: recipient.email.trim().toLowerCase(),
              inviteMode: "direct",
              itemType,
              sourceVaultId,
              ...(sourceItemId ? { sourceItemId } : {}),
              permission: pkg.permission,
              ...(pkg.expiresAt !== undefined
                ? { expiresAt: pkg.expiresAt }
                : {}),
              shareKeyVersion: pkg.shareKeyVersion,
              itemRevision: pkg.itemRevision,
              encryptedItem: pkg.encryptedItem,
              ownerWrappedKey: pkg.ownerWrappedKey,
              recipientWrappedKey: pkg.recipientWrappedKey,
              recipientKeyVersion: pkg.recipientKeyVersion,
              recipientEncryptionThumbprint: pkg.recipientEncryptionThumbprint,
              ownerSigningPublicKey: pkg.ownerSigningPublicKey,
              signature: pkg.signature,
            },
            idem,
          );
        } else {
          const pkg = await createKeylessPendingEmailInvitePackage({
            ownerSubject: owner.subject,
            ownerKeyring,
            recipientEmail: recipient.email,
            itemPlaintext: targetItem,
            permission: params.permission,
          });
          await apiClient.createShare(
            {
              shareId: pkg.shareId,
              recipientSubject: pkg.recipientSubject,
              recipientEmail: recipient.email.trim().toLowerCase(),
              inviteMode: "email_invite",
              itemType,
              sourceVaultId,
              ...(sourceItemId ? { sourceItemId } : {}),
              permission: pkg.permission,
              ...(pkg.expiresAt !== undefined
                ? { expiresAt: pkg.expiresAt }
                : {}),
              shareKeyVersion: pkg.shareKeyVersion,
              itemRevision: pkg.itemRevision,
              encryptedItem: pkg.encryptedItem,
              ownerWrappedKey: pkg.ownerWrappedKey,
              recipientKeyVersion: pkg.recipientKeyVersion,
              recipientEncryptionThumbprint: pkg.recipientEncryptionThumbprint,
              ownerSigningPublicKey: pkg.ownerSigningPublicKey,
              signature: pkg.signature,
            },
            idem,
          );
        }
      }
      await refreshShares();
    },
    [apiClient, ensureSharingKeyring, incomingShares, owner, refreshShares],
  );

  const updateOutgoingSharePermission = useCallback(
    async (
      share: MobileOutgoingShare,
      nextPermission: SharePermission,
      options?: { resendInvite?: boolean },
    ) => {
      if (!apiClient || !owner) {
        throw new Error("Sign in online to update permissions.");
      }
      const ownerKeyring = await ensureSharingKeyring();
      const idem =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `shup_${Date.now().toString(36)}`;

      let recipientBundle: SharingPublicKeyBundleV1 | null = null;
      try {
        const lookup = await apiClient.lookupShareRecipient(
          share.recipientEmail,
        );
        recipientBundle = lookup.publicBundle;
      } catch (err) {
        if (
          !(
            err instanceof MobileApiError &&
            err.status === 404 &&
            err.code === "recipient_sharing_unavailable" &&
            share.recipientSubject.startsWith("pending:")
          )
        ) {
          throw err;
        }
      }

      if (recipientBundle) {
        const rotated = await rotateSharePackageKey({
          share: share.raw,
          ownerKeyring,
          recipientBundle,
          expectedRecipientEmail: share.recipientEmail,
          nextPermission,
        });
        await apiClient.updateShareAccess(
          {
            shareId: rotated.shareId,
            expectedShareKeyVersion: share.raw.shareKeyVersion,
            ...(share.recipientSubject.startsWith("pending:")
              ? { recipientSubject: recipientBundle.subject }
              : {}),
            permission: rotated.permission,
            ...(rotated.expiresAt !== undefined
              ? { expiresAt: rotated.expiresAt }
              : {}),
            shareKeyVersion: rotated.shareKeyVersion,
            itemRevision: rotated.itemRevision,
            encryptedItem: rotated.encryptedItem,
            ownerWrappedKey: rotated.ownerWrappedKey,
            recipientWrappedKey: rotated.recipientWrappedKey,
            recipientKeyVersion: rotated.recipientKeyVersion,
            recipientEncryptionThumbprint:
              rotated.recipientEncryptionThumbprint,
            ownerSigningPublicKey: rotated.ownerSigningPublicKey,
            signature: rotated.signature,
            ...(options?.resendInvite ? { resendInvite: true } : {}),
          },
          idem,
        );
      } else {
        const rotated = await rotateKeylessPendingEmailInvitePackage({
          share: share.raw,
          ownerKeyring,
          recipientEmail: share.recipientEmail,
          nextPermission,
        });
        await apiClient.updateShareAccess(
          {
            shareId: rotated.shareId,
            expectedShareKeyVersion: share.raw.shareKeyVersion,
            permission: rotated.permission,
            ...(rotated.expiresAt !== undefined
              ? { expiresAt: rotated.expiresAt }
              : {}),
            shareKeyVersion: rotated.shareKeyVersion,
            itemRevision: rotated.itemRevision,
            encryptedItem: rotated.encryptedItem,
            ownerWrappedKey: rotated.ownerWrappedKey,
            resendInvite: true,
            recipientKeyVersion: rotated.recipientKeyVersion,
            recipientEncryptionThumbprint:
              rotated.recipientEncryptionThumbprint,
            ownerSigningPublicKey: rotated.ownerSigningPublicKey,
            signature: rotated.signature,
          },
          idem,
        );
      }
      await refreshShares();
    },
    [apiClient, ensureSharingKeyring, incomingShares, owner, refreshShares],
  );

  const resendOutgoingShareInvite = useCallback(
    async (share: MobileOutgoingShare) => {
      await updateOutgoingSharePermission(share, share.permission, {
        resendInvite: true,
      });
    },
    [updateOutgoingSharePermission],
  );

  const respondToIncomingShare = useCallback(
    async (
      shareId: string,
      decision: "accept" | "decline",
      claimSecret?: string,
    ) => {
      if (!apiClient || !owner) {
        throw new Error("Sign in online to respond to shares.");
      }
      const idem =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `shres_${Date.now().toString(36)}`;

      let rawTarget = incomingShares.find((s) => s.shareId === shareId)?.raw;

      if (decision === "accept") {
        // Guarantee our P-256 sharing identity is published before accepting.
        const keyring = await ensureSharingKeyring();

        // Check fresh server state first in case the sender already auto-upgraded
        // a pending email invite to a direct E2EE share moments ago.
        if (
          rawTarget &&
          !rawTarget.recipientWrappedKey &&
          !claimSecret
        ) {
          const freshList = await apiClient.listShares().catch(() => null);
          const freshMatch = freshList?.incoming?.find(
            (s) => s.shareId === shareId,
          );
          if (freshMatch) {
            rawTarget = freshMatch;
          }
        }

        if (
          claimSecret &&
          rawTarget &&
          !rawTarget.recipientWrappedKey &&
          rawTarget.inviteWrappedKey &&
          rawTarget.encryptedItem
        ) {
          const recipientEmail = rawTarget.recipientEmail ?? email;
          if (!recipientEmail) {
            throw new Error("Unable to verify your account email.");
          }
          const claimed = await claimPendingEmailInviteShare({
            share: {
              shareId: rawTarget.shareId,
              ownerSubject: rawTarget.ownerSubject,
              recipientSubject: rawTarget.recipientSubject,
              status: rawTarget.status,
              permission: rawTarget.permission,
              ...(rawTarget.expiresAt !== undefined
                ? { expiresAt: rawTarget.expiresAt }
                : {}),
              shareKeyVersion: rawTarget.shareKeyVersion,
              itemRevision: rawTarget.itemRevision,
              encryptedItem: rawTarget.encryptedItem,
              inviteWrappedKey: rawTarget.inviteWrappedKey,
              ...(rawTarget.manifestRecipientSubject
                ? { manifestRecipientSubject: rawTarget.manifestRecipientSubject }
                : {}),
              ...(rawTarget.manifestRecipientEncryptionThumbprint
                ? {
                    manifestRecipientEncryptionThumbprint:
                      rawTarget.manifestRecipientEncryptionThumbprint,
                  }
                : {}),
              recipientKeyVersion: rawTarget.recipientKeyVersion,
              recipientEncryptionThumbprint:
                rawTarget.recipientEncryptionThumbprint,
              ownerSigningPublicKey: rawTarget.ownerSigningPublicKey,
              authorSubject: rawTarget.authorSubject,
              signature: rawTarget.signature,
            },
            inviteWrappedKey: rawTarget.inviteWrappedKey,
            inviteClaimSecret: claimSecret,
            recipientEmail,
            recipientSubject: owner.subject,
            recipientKeyring: keyring,
          });
          await apiClient.respondToShare(shareId, decision, idem, {
            recipientWrappedKey: claimed.recipientWrappedKey,
            recipientKeyVersion: claimed.recipientKeyVersion,
            recipientEncryptionThumbprint: claimed.recipientEncryptionThumbprint,
          });
        } else {
          // Direct share OR in-app mobile accept of a pending email invite:
          // binds the recipient's account & public key immediately; if the sender
          // hasn't wrapped a P-256 key yet, the sender's app automatically delivers
          // it on next sync (and the email link still unlocks offline anytime).
          await apiClient.respondToShare(shareId, decision, idem);
        }
      } else {
        await apiClient.respondToShare(shareId, decision, idem);
      }
      await refreshShares();
    },
    [apiClient, email, ensureSharingKeyring, incomingShares, owner, refreshShares],
  );

  const updateSharedItem = useCallback(
    async (shareId: string, nextPlaintext: VaultItemPlaintext) => {
      if (!apiClient || !owner) {
        throw new Error("Sign in online to edit shared items.");
      }
      const editorKeyring = await ensureSharingKeyring();
      const listed = await apiClient.listShares();
      const rawShare =
        listed.incoming.find((s) => s.shareId === shareId) ??
        listed.outgoing.find((s) => s.shareId === shareId);
      if (!rawShare || !rawShare.encryptedItem) {
        throw new Error("Shared item is no longer available.");
      }
      const sharePkg = {
        shareId: rawShare.shareId,
        ownerSubject: rawShare.ownerSubject,
        recipientSubject: rawShare.recipientSubject,
        status: rawShare.status,
        permission: rawShare.permission,
        ...(rawShare.expiresAt !== undefined
          ? { expiresAt: rawShare.expiresAt }
          : {}),
        shareKeyVersion: rawShare.shareKeyVersion,
        itemRevision: rawShare.itemRevision,
        encryptedItem: rawShare.encryptedItem,
        ...("ownerWrappedKey" in rawShare && rawShare.ownerWrappedKey
          ? { ownerWrappedKey: rawShare.ownerWrappedKey }
          : {}),
        ...(rawShare.recipientWrappedKey
          ? { recipientWrappedKey: rawShare.recipientWrappedKey }
          : {}),
        ...(rawShare.manifestRecipientSubject
          ? { manifestRecipientSubject: rawShare.manifestRecipientSubject }
          : {}),
        ...(rawShare.manifestRecipientEncryptionThumbprint
          ? {
              manifestRecipientEncryptionThumbprint:
                rawShare.manifestRecipientEncryptionThumbprint,
            }
          : {}),
        recipientKeyVersion: rawShare.recipientKeyVersion,
        recipientEncryptionThumbprint: rawShare.recipientEncryptionThumbprint,
        ownerSigningPublicKey: rawShare.ownerSigningPublicKey,
        ...(rawShare.recipientSigningPublicKey
          ? { recipientSigningPublicKey: rawShare.recipientSigningPublicKey }
          : {}),
        authorSubject: rawShare.authorSubject,
        signature: rawShare.signature,
      };
      const edited = await updateSharedItemPackage({
        share: sharePkg,
        editorSubject: owner.subject,
        editorKeyring,
        nextPlaintext,
      });
      const idem =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `shed_${Date.now().toString(36)}`;
      await apiClient.updateShareItem(
        {
          shareId,
          expectedItemRevision: rawShare.itemRevision,
          shareKeyVersion: rawShare.shareKeyVersion,
          itemRevision: edited.itemRevision,
          encryptedItem: edited.encryptedItem,
          authorSubject: edited.authorSubject,
          signature: edited.signature,
        },
        idem,
      );
      await refreshShares();
    },
    [apiClient, ensureSharingKeyring, owner, refreshShares],
  );

  useEffect(() => {
    updateSharedItemRef.current = updateSharedItem;
  }, [updateSharedItem]);

  const revokeShareById = useCallback(
    async (shareId: string) => {
      if (!apiClient) throw new Error("Sign in online to revoke shares.");
      const idem =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `shrev_${Date.now().toString(36)}`;
      await apiClient.revokeShare(shareId, idem);
      const nextOutgoing = outgoingShares.filter((s) => s.shareId !== shareId);
      const nextIncoming = incomingShares
        .filter((s) => s.shareId !== shareId)
        .map((s) =>
          s.raw.coParticipants?.some((cp) => cp.shareId === shareId)
            ? {
                ...s,
                raw: {
                  ...s.raw,
                  coParticipants: s.raw.coParticipants.filter(
                    (cp) => cp.shareId !== shareId,
                  ),
                },
              }
            : s,
        );
      setOutgoingShares(nextOutgoing);
      setIncomingShares(nextIncoming);
      if (vaultKeyRef.current && owner && vaultMetaRef.current) {
        void saveEncryptedSharesCache({
          vaultKey: vaultKeyRef.current,
          owner,
          vaultId: vaultMetaRef.current.vaultId,
          incoming: nextIncoming,
          outgoing: nextOutgoing,
        }).catch(() => undefined);
      }
    },
    [apiClient, incomingShares, outgoingShares, owner],
  );

  const revokeSharedOwnerAccess = useCallback(
    async (share: MobileIncomingShare): Promise<string> => {
      if (!apiClient || !owner || !vaultMetaRef.current) {
        throw new Error("Sign in online and unlock your vault first.");
      }
      if (
        share.status !== "accepted" ||
        !sharePermissionAllowsShare(share.permission) ||
        !share.plaintext
      ) {
        throw new Error("Full access is required to revoke the owner.");
      }
      const now = Date.now();
      const iso = new Date(now).toISOString();
      const newOwnedItemId =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `item_${now.toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
      const clonedPlaintext: VaultItemPlaintext = {
        ...share.plaintext,
        updatedAt: iso,
      };
      await upsertEntry(
        {
          id: newOwnedItemId,
          revision: 1,
          createdAt: now,
          updatedAt: now,
          item: clonedPlaintext,
        },
        { skipShareSync: true },
      );
      const idem =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `shrevo_${now.toString(36)}`;
      await apiClient.revokeShare(share.shareId, idem, { target: "owner" });
      await refreshShares();
      return newOwnedItemId;
    },
    [apiClient, owner, refreshShares, upsertEntry],
  );

  const updateSharedOwnerPermission = useCallback(
    async (
      share: MobileIncomingShare,
      nextPermission: SharePermission,
    ): Promise<string> => {
      if (!apiClient || !owner || !vaultMetaRef.current) {
        throw new Error("Sign in online and unlock your vault first.");
      }
      if (
        share.status !== "accepted" ||
        !sharePermissionAllowsShare(share.permission) ||
        !share.plaintext
      ) {
        throw new Error("Full access is required to change permissions.");
      }
      if (nextPermission === "full") {
        return `share:${share.shareId}`;
      }
      const ownerKeyring = await ensureSharingKeyring();
      const lookup = await apiClient.lookupShareRecipient(share.ownerEmail);
      const now = Date.now();
      const iso = new Date(now).toISOString();
      const newOwnedItemId =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `item_${now.toString(36)}_${Math.random().toString(36).slice(2, 10)}`;
      const clonedPlaintext: VaultItemPlaintext = {
        ...share.plaintext,
        updatedAt: iso,
      };
      await upsertEntry(
        {
          id: newOwnedItemId,
          revision: 1,
          createdAt: now,
          updatedAt: now,
          item: clonedPlaintext,
        },
        { skipShareSync: true },
      );
      const pkg = await createEncryptedSharePackage({
        ownerSubject: owner.subject,
        ownerKeyring,
        recipientBundle: lookup.publicBundle,
        itemPlaintext: clonedPlaintext,
        permission: nextPermission,
      });
      const idem =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `shxfer_${now.toString(36)}`;
      await apiClient.createShare(
        {
          shareId: pkg.shareId,
          recipientSubject: pkg.recipientSubject,
          recipientEmail: share.ownerEmail.trim().toLowerCase(),
          inviteMode: "direct",
          itemType: isLoginItem(clonedPlaintext) ? "login" : "note",
          sourceVaultId: vaultMetaRef.current.vaultId,
          sourceItemId: newOwnedItemId,
          replaceOwnerShareId: share.shareId,
          permission: pkg.permission,
          ...(pkg.expiresAt !== undefined ? { expiresAt: pkg.expiresAt } : {}),
          shareKeyVersion: pkg.shareKeyVersion,
          itemRevision: pkg.itemRevision,
          encryptedItem: pkg.encryptedItem,
          ownerWrappedKey: pkg.ownerWrappedKey,
          recipientWrappedKey: pkg.recipientWrappedKey,
          recipientKeyVersion: pkg.recipientKeyVersion,
          recipientEncryptionThumbprint: pkg.recipientEncryptionThumbprint,
          ownerSigningPublicKey: pkg.ownerSigningPublicKey,
          signature: pkg.signature,
        },
        idem,
      );
      await refreshShares();
      return newOwnedItemId;
    },
    [apiClient, ensureSharingKeyring, owner, refreshShares, upsertEntry],
  );

  const createOneTimeShareLink = useCallback(
    async (itemId: string): Promise<string> => {
      if (!apiClient) {
        throw new Error("Sign in online to create a one-time share link.");
      }
      const target = entriesRef.current.find((e) => e.id === itemId);
      if (!target) {
        throw new Error("Select a vault item to share.");
      }
      const fields: string[][] = [];
      if (isLoginItem(target.item)) {
        if (target.item.username) fields.push(["Username", target.item.username]);
        if (target.item.password) fields.push(["Password", target.item.password]);
        if (target.item.url) fields.push(["Website", target.item.url]);
      } else if (target.item.type === "SECURE_NOTE") {
        fields.push(["Note", target.item.notes]);
      } else if (target.item.notes) {
        fields.push(["Notes", target.item.notes]);
      }
      const clear = utf8Bytes(
        JSON.stringify({ title: entryTitle(target.item), fields }),
      );
      if (clear.length > 74_000) {
        throw new Error("This item is too large to share by link.");
      }
      const key = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        true,
        ["encrypt"],
      );
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const encrypted = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv },
        key,
        clear,
      );
      const res = await apiClient.createShareLink(
        toBase64Url(new Uint8Array(encrypted)),
        toBase64Url(iv),
      );
      const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", key));
      const url = `https://passluma.com/share#${res.token}.${toBase64Url(rawKey)}`;
      rawKey.fill(0);
      setShareLinks((prev) => [
        { linkId: res.linkId, expiresAt: res.expiresAt },
        ...prev,
      ]);
      return url;
    },
    [apiClient],
  );

  const revokeShareLinkById = useCallback(
    async (linkId: string) => {
      if (!apiClient) throw new Error("Sign in online to revoke share links.");
      await apiClient.revokeShareLink(linkId);
      setShareLinks((prev) => prev.filter((l) => l.linkId !== linkId));
    },
    [apiClient],
  );

  const value = useMemo<VaultContextValue>(
    () => ({
      runtimeConfig,
      apiClient,
      authState,
      authReady,
      email,
      owner,
      vaultMeta,
      needsVaultSetup,
      checkingVaultSetup,
      biometricsEnabled,
      pinEnabled,
      hardwareDeviceKeyActive,
      autoLockMs,
      setAutoLockMs,
      lockOnExit: mobilePrefs.lockOnExit,
      setLockOnExit,
      showRichIcons: mobilePrefs.showRichIcons,
      setShowRichIcons,
      clearClipboardAfter5Min: mobilePrefs.clearClipboardAfter5Min,
      setClearClipboardAfter5Min,
      universalClipboard: mobilePrefs.universalClipboard,
      setUniversalClipboard,
      biometricRecovery: mobilePrefs.biometricRecovery,
      setBiometricRecovery,
      completeBiometricsOnboarding,
      clearPendingOnboardingPassword,
      pendingAutofillPrompt,
      markPendingAutofillPrompt,
      consumePendingAutofillPrompt,
      receiveEmails: mobilePrefs.receiveEmails,
      setReceiveEmails,
      entries,
      collections,
      createCollection,
      renameCollection,
      deleteCollection,
      incomingShares,
      outgoingShares,
      shareLinks,
      sharesLoading,
      liveShareBanner,
      dismissLiveShareBanner,
      refreshShares,
      shareVaultItem,
      updateOutgoingSharePermission,
      resendOutgoingShareInvite,
      respondToIncomingShare,
      updateSharedItem,
      revokeShareById,
      revokeSharedOwnerAccess,
      updateSharedOwnerPermission,
      createOneTimeShareLink,
      revokeShareLinkById,
      lastSyncedAt,
      initialSyncDone,
      syncing,
      syncProgress,
      syncError,
      beginEmailSignIn,
      resendEmailOtp,
      verifyEmailOtp,
      createVaultWithMasterPassword,
      unlockWithMasterPassword,
      unlockWithBiometric,
      unlockWithPin,
      recoverWithRecoveryKey,
      recoverWithBiometrics,
      verifyMasterPassword,
      changeMasterPassword,
      rotateRecoveryKey,
      setBiometricsEnabled,
      enablePin,
      disablePin,
      syncNow,
      lockVault,
      returnToWelcome,
      signOut,
      handleDeviceRevoked,
      markItemUsed,
      upsertEntry,
      upsertEntriesBatch,
      softDeleteEntry,
      restoreEntry,
      permanentlyDeleteEntry,
      uploadAttachment,
      downloadAndPreviewAttachment,
      renameItemAttachment,
      deleteItemAttachment,
    }),
    [
      runtimeConfig,
      apiClient,
      authState,
      authReady,
      email,
      owner,
      vaultMeta,
      needsVaultSetup,
      checkingVaultSetup,
      biometricsEnabled,
      pinEnabled,
      hardwareDeviceKeyActive,
      autoLockMs,
      setAutoLockMs,
      mobilePrefs,
      setLockOnExit,
      setShowRichIcons,
      setClearClipboardAfter5Min,
      setUniversalClipboard,
      setBiometricRecovery,
      completeBiometricsOnboarding,
      clearPendingOnboardingPassword,
      pendingAutofillPrompt,
      markPendingAutofillPrompt,
      consumePendingAutofillPrompt,
      setReceiveEmails,
      entries,
      collections,
      createCollection,
      renameCollection,
      deleteCollection,
      incomingShares,
      outgoingShares,
      shareLinks,
      sharesLoading,
      liveShareBanner,
      dismissLiveShareBanner,
      refreshShares,
      shareVaultItem,
      updateOutgoingSharePermission,
      resendOutgoingShareInvite,
      respondToIncomingShare,
      updateSharedItem,
      revokeShareById,
      revokeSharedOwnerAccess,
      updateSharedOwnerPermission,
      createOneTimeShareLink,
      revokeShareLinkById,
      lastSyncedAt,
      initialSyncDone,
      syncing,
      syncProgress,
      syncError,
      beginEmailSignIn,
      resendEmailOtp,
      verifyEmailOtp,
      createVaultWithMasterPassword,
      unlockWithMasterPassword,
      unlockWithBiometric,
      unlockWithPin,
      recoverWithRecoveryKey,
      recoverWithBiometrics,
      verifyMasterPassword,
      changeMasterPassword,
      rotateRecoveryKey,
      setBiometricsEnabled,
      enablePin,
      disablePin,
      syncNow,
      lockVault,
      returnToWelcome,
      signOut,
      handleDeviceRevoked,
      markItemUsed,
      upsertEntry,
      upsertEntriesBatch,
      softDeleteEntry,
      restoreEntry,
      permanentlyDeleteEntry,
      uploadAttachment,
      downloadAndPreviewAttachment,
      renameItemAttachment,
      deleteItemAttachment,
    ],
  );

  return (
    <ShowRichIconsContext.Provider value={mobilePrefs.showRichIcons}>
      <VaultContext.Provider value={value}>{children}</VaultContext.Provider>
    </ShowRichIconsContext.Provider>
  );
}

export function useShowRichIcons(): boolean {
  return useContext(ShowRichIconsContext);
}

export function useVault(): VaultContextValue {
  const ctx = useContext(VaultContext);
  if (!ctx) throw new Error("useVault must be used within VaultProvider");
  return ctx;
}
