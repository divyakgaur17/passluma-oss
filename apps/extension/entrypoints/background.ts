import type { SyncedNotificationState } from "../lib/account-events-schema";
import {
  deleteVaultInbox,
  notificationChangeSchema,
  privateFindings,
  vaultInbox,
} from "../lib/vault-notifications";
import { BrowserVerificationRequired } from "../lib/inline-auth";
import { browser } from "wxt/browser";
import { z } from "zod";
import {
  type AccountSecurityEvent,
  AUTHENTICATOR_RECOVERY_CODE_LENGTH,
  fromBase64Url,
  importAesGcmKey,
  passwordChangeMessage,
  recoveryEnvelopeChangeMessage,
  SECURE_NOTE_COLORS,
  toBase64Url,
  utf8Bytes,
} from "@passluma/crypto";
import {
  analyzePasswordHealth,
  AUTO_LOCK_MINUTES_OPTIONS,
  buildVaultSearchIndex,
  checkPasswordBreach,
  checkVaultPasswordBreaches,
  clearPwnedPrefixCache,
  credentialAccountMatchKey,
  credentialDetailsSchema,
  credentialDuplicateKey,
  credentialLoginIdentifier,
  exportCredentialsCsv,
  generateTotp,
  isRelatedSaveRedirectOrigin,
  matchCredentialsByOrigin,
  parseUrlInfo,
  validateMasterPasswordStrength,
  vaultPreferencesSchema,
  type AutoLockMinutes,
  type VaultPreferences,
} from "@passluma/vault-core";
import { accountSession } from "../lib/account-session";
import {
  activeHttpsTab,
  fillPersonalInfoOnTab,
  fillTotpOnTab,
  loginTargetSchema,
  probeLoginFrame,
} from "../lib/browser-autofill";
import { syncBrowserPasswordManagerOverride } from "../lib/browser-password-manager";
import {
  deleteAllItemUsage,
  deleteItemHistory,
  deleteItemRevisionEntry,
  ITEM_USAGE_EVENTS,
  mergeLastUsedTimestamp,
  readItemRevisions,
  readItemUsageMap,
  recordItemRevision,
  recordItemUsage,
  removeItemUsage,
  shouldPersistUsageTimestamp,
  type ItemUsageEvent,
  type ItemUsageRecord,
} from "../lib/item-history";
import {
  deletePasswordHistory,
  listAllPasswordHistory,
  mergePasswordHistory,
  passwordHistory,
} from "../lib/password-history";
import type { PopupPasskeySummary } from "../lib/passkey-protocol";
import {
  createSiteLoginPrompts,
  mergeSubmittedCustomFields,
  parsePageUrl,
} from "../lib/site-login-prompts";
import { deleteDeviceKey } from "../lib/device-key";
import { EnrollmentError } from "../lib/device-enrollment";
import {
  PREFERENCES_STORAGE_KEY,
  readPreferences,
  writePreferences,
} from "../lib/preferences";
import {
  assertNonceBudget,
  createVault,
  decryptRecord,
  encryptRecord,
  exportEncryptedBackup,
  importEncryptedBackup,
  initializeCloudVaultKeyMaterial,
  parseRecoveryKey,
  rewrapCloudVaultPassword,
  rewrapLocalVaultPassword,
  rotateCloudRecoveryMaterial,
  rotateCloudVaultKeyMaterial,
  browserEnrollmentMaterial,
  isCollectionRecord,
  isVaultItemRecord,
  isVaultSettingsRecord,
  MAX_GENERATED_PASSWORD_HISTORY,
  MAX_ITEM_PASSWORD_HISTORY,
  recordRequiresReaderVersion,
  unlockCloudVaultWithPassword,
  unlockCloudVaultWithRecoveryKey,
  unlockVault,
  VAULT_SETTINGS_ITEM_ID,
  validateVaultRecordPlaintext,
  validMasterPassword,
  type CollectionRecordPlaintext,
  type CredentialRecordPlaintext,
  type LocalSyncedVaultEnvelopeV2,
  type SessionKeySealer,
  type StoredVaultEnvelope,
  type SyncedVaultPreferences,
  type VaultItemPlaintext,
  type VaultOwner,
  type VaultRecordPlaintext,
  type VaultSettingsRecordPlaintext,
} from "../lib/vault-crypto";
import {
  commitRecordMutation,
  commitVaultKeyRotation,
  detachLocalVault,
  finishCloudMigration,
  inspectLocalVaultState,
  listEncryptedRecords,
  ownerStorageKey,
  purgeVaultForOwner as purgeStoredVaultForOwner,
  readCloudMigration,
  readEncryptedRecord,
  readRememberedUnlock,
  readSyncFailure,
  readSessionSealRecord,
  readVault,
  readVaultAccountEmail,
  readVaultRotationSnapshot,
  replaceVault,
  saveCloudMigration,
  saveNewVault,
  syncConflicts,
  writeRememberedUnlock,
  writeSessionSealRecord,
  writeVaultAccountEmail,
  type RememberedUnlock,
  type StoredEncryptedRecord,
} from "../lib/vault-store";
import {
  deleteLocalSharingState,
  migrateSharingStateOnVaultKeyRotation,
  readLocalSharingState,
} from "../lib/vault-sharing";
import { resolveVaultFeatureFlags } from "../lib/config";
import {
  canPageChangeVault,
  canRunLifecycleAction,
  checkPreAuthVaultActionGate,
  isAutofillVaultAction,
  isSiteVaultAction,
} from "../lib/background-gates";
import type {
  DecryptedCollection,
  DecryptedSecureNote,
  DecryptedUniversalItem,
  DecryptedVaultItem,
  SignOutMode,
  VaultRequest,
  VaultResult,
  VaultUnlockedStatus,
} from "../lib/vault-messages";
import type { CloudVaultMetadata } from "../lib/vault-api";
import {
  createCloudMigration,
  prepareMigrationRecords,
} from "../lib/vault-migration";
import { synchronizeVault } from "../lib/vault-sync";
import { handleAttachmentAction } from "../lib/background/attachments";
import { createInlineAutofillDomain } from "../lib/background/inline-autofill";
import { createPopupAuthDomain } from "../lib/background/popup-auth";
import { createMessageRouter } from "../lib/background/router";
import { handleSharingAction } from "../lib/background/sharing";
import { createSyncDomain } from "../lib/background/sync";
import {
  carryOverKeyPrefix,
  CONTEXT_FRAME_KEY,
  inlineContentSender,
  inlineFrameSender,
  loginObserverSender,
  PENDING_PROMPTS_SESSION_KEY,
  PENDING_WEBAUTHN_SESSION_KEY,
  stepIdentifierKeyPrefix,
  SYNC_ALARM,
  type CachedVaultItem,
  type DecryptedVaultCache,
  type DomainMessageHandler,
  type UnlockedSession,
  type UnlockedVaultActionContext,
} from "../lib/background/types";
import { createWebAuthnDomain } from "../lib/background/webauthn";

const DEFAULT_LOCK_MINUTES: AutoLockMinutes = 0;
const RESTART_ONLY_EXPIRY_MS = 365 * 24 * 60 * 60 * 1000;
const REMEMBERED_UNLOCK_MS = 14 * 24 * 60 * 60 * 1000;
const REMEMBERED_UNLOCK_ALARM = "remembered-vault-expiry";
const AUTO_LOCK_ALARM = "vault-auto-lock";
const BREACH_CHECK_ALARM = "passluma-breach-check";
const BREACH_CHECK_INTERVAL_MS = 60 * 60 * 1000;
const SESSION_UNLOCK_KEY = "passluma.sessionUnlock.v1";
const LOCAL_V1_VAULT_ID = "local_v1_vault";
const pendingKeyRotationMessage =
  "Your vault encryption key changed while this browser had unsynced changes. Keep this cache. Unlock offline with your previous vault password and export an encrypted backup before switching to the new key.";


type PendingSessionSeal = {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  sealingKey: CryptoKey;
  iv: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
};

type SealedSessionUnlock = {
  owner: VaultOwner;
  vaultId: string;
  keyVersion: number;
  revision: number;
  vaultMode: "local" | "cloud";
  recordEncryptionCount: number;
  hasRecoveryKey: boolean;
  remembered: boolean;
  autoLockMinutes: AutoLockMinutes;
  expiresAt: number;
  email?: string;
  iv: string;
  ciphertext: string;
};



function sessionUnlockAad(
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify([
      "passluma-session-unlock",
      1,
      owner.issuer,
      owner.subject,
      vaultId,
      keyVersion,
    ]),
  );
}

function createSessionSealer(
  owner: VaultOwner,
  vaultId: string,
  keyVersion: number,
): {
  sealer: SessionKeySealer;
  read: () => PendingSessionSeal | undefined;
} {
  let pending: PendingSessionSeal | undefined;
  return {
    sealer: async (seal) => {
      const sealingKey = await crypto.subtle.generateKey(
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
      const { iv, ciphertext } = await seal(
        sealingKey,
        sessionUnlockAad(owner, vaultId, keyVersion),
      );
      pending = { owner, vaultId, keyVersion, sealingKey, iv, ciphertext };
    },
    read: () => pending,
  };
}

const ownerSchema = z.object({
  issuer: z.string().min(1).max(512),
  subject: z.string().min(1).max(512),
});

const customFieldInputSchema = z.object({
  label: z.string().max(128),
  value: z.string().max(2048),
  hidden: z.boolean().optional(),
});

const itemIdSchema = z.string().regex(/^[A-Za-z0-9_-]{8,128}$/);

const vaultRecordInputSchema = z.object({
  ...credentialDetailsSchema.shape,
  title: z.string().max(256),
  url: z.string().max(2048),
  username: z.string().max(512),
  password: z.string().max(4096),
  notes: z.string().max(16384),
  favorite: z.boolean(),
  custom: z.array(customFieldInputSchema).max(20),
  collectionIds: z.array(itemIdSchema).max(20).optional(),
  createdAt: z.string().max(64).optional(),
  trashedAt: z.string().max(64).optional(),
  passwordChangedAt: z.string().max(64).optional(),
  lastUsedAt: z.string().max(64).optional(),
});



const autoLockMinutesSchema = z.union([
  z.literal(0),
  z.literal(1),
  z.literal(5),
  z.literal(15),
  z.literal(30),
  z.literal(60),
]);

const noteTargetSchema = z.object({
  itemId: z.string().min(1).max(128),
  editToken: z.string().min(1).max(128),
});

const vaultRequestSchema = z.discriminatedUnion("action", [
  z.object({ action: z.literal("refresh-account-events"), sessionId: z.string().min(1).max(256) }),
  z.object({
    action: z.literal("change-notification"),
    scope: z.uuid(),
    change: notificationChangeSchema,
  }),
  z.object({
    action: z.literal("list-notes"),
    backgroundRefresh: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("list-vault-items"),
    backgroundRefresh: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("save-note"),
    target: noteTargetSchema.optional(),
    plaintext: z.object({
      title: z.string().trim().min(1).max(256),
      notes: z.string().max(16384),
      favorite: z.boolean(),
      custom: z
        .array(
          customFieldInputSchema.extend({
            label: z.string().trim().min(1).max(128),
          }),
        )
        .max(20),
      template: z
        .enum([
          "private_note",
          "server_credentials",
          "database_credentials",
          "recovery_codes",
          "custom_secret",
        ])
        .optional(),
      collectionIds: z.array(itemIdSchema).max(20).optional(),
      color: z.enum(SECURE_NOTE_COLORS).optional(),
      requireMasterPassword: z.boolean().optional(),
    }).strict(),
  }),
  z.object({
    action: z.literal("verify-master-password"),
    password: z.string().min(1).max(1024),
  }),
  noteTargetSchema.extend({
    action: z.literal("change-note"),
    operation: z.enum(["duplicate", "trash", "restore", "delete"]),
  }),
  z.object({
    action: z.literal("save-vault-item"),
    target: noteTargetSchema.optional(),
    plaintext: z.record(z.string(), z.unknown()),
  }),
  noteTargetSchema.extend({
    action: z.literal("change-vault-item"),
    operation: z.enum([
      "duplicate",
      "trash",
      "restore",
      "delete",
      "toggle-favorite",
    ]),
  }),
  z.object({
    action: z.literal("bulk-change-vault-items"),
    targets: z.array(noteTargetSchema).min(1).max(200),
    operation: z.enum([
      "trash",
      "restore",
      "delete",
      "favorite",
      "unfavorite",
      "add-collection",
      "remove-collection",
    ]),
    collectionId: itemIdSchema.optional(),
  }),
  z.object({
    action: z.literal("save-collection"),
    target: noteTargetSchema.optional(),
    title: z.string().trim().min(1).max(128),
    description: z.string().max(512).optional(),
  }),
  noteTargetSchema.extend({
    action: z.literal("delete-collection"),
  }),
  z.object({ action: z.literal("probe-form-autofill") }),
  z.object({
    action: z.literal("fill-payment-card"),
    origin: z.url().max(2048),
    formSignature: z.uuid(),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
  }),
  z.object({
    action: z.literal("fill-personal-info"),
    origin: z.url().max(2048),
    formSignature: z.uuid(),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
  }),
  z.object({
    action: z.literal("fill-totp"),
    origin: z.url().max(2048),
    formSignature: z.uuid(),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
  }),
  z.object({
    action: z.literal("item-history"),
    itemId: z.string().min(1).max(128),
  }),
  z.object({
    action: z.literal("restore-item-revision"),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
    revisionId: z.uuid(),
  }),
  z.object({
    action: z.literal("delete-item-revision"),
    itemId: z.string().min(1).max(128),
    revisionId: z.uuid().optional(),
  }),
  z.object({ action: z.literal("clear-all-item-history") }),
  z.object({
    action: z.literal("record-item-usage"),
    itemId: z.string().min(1).max(128),
    event: z.enum(ITEM_USAGE_EVENTS),
  }),
  z.object({ action: z.literal("list-paused-autofill-origins") }),
  z.object({ action: z.literal("status") }),
  z.object({ action: z.literal("lock") }),
  z.object({ action: z.literal("sign-out-status") }),
  z.object({
    action: z.literal("sign-out"),
    mode: z.enum(["sync", "keep-cache", "discard-cache"]),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("clear-revoked-cache"),
    sessionId: z.string().min(1).max(256),
  }),
  z.object({
    action: z.literal("list-items"),
    backgroundRefresh: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("list-passkeys"),
    backgroundRefresh: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("list-popup-data"),
    backgroundRefresh: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("probe-login"),
    allowFrames: z.boolean().optional(),
  }),
  z
    .object({
      action: z.literal("password-history"),
      generated: z.string().min(1).max(128).optional(),
      itemId: z.string().min(1).max(128).optional(),
    })
    .refine((request) => !request.itemId || !request.generated),
  z.object({ action: z.literal("list-all-password-history") }),
  z.object({ action: z.literal("inline-autofill-status") }),
  z.object({
    action: z.enum(["pause-inline-autofill", "resume-inline-autofill"]),
    origin: z.url().max(2048),
  }),
  z.object({ action: z.literal("site-login-status") }),
  z.object({
    action: z.enum(["enable-site-login", "disable-site-login"]),
    origin: z.url().max(2048),
  }),
  z.object({ action: z.literal("discard-site-login"), proposalId: z.uuid() }),
  z.object({
    action: z.literal("confirm-site-login"),
    proposalId: z.uuid(),
    editToken: z.string().min(1).max(128).optional(),
  }),
  z.object({
    action: z.literal("fill-login"),
    target: loginTargetSchema,
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
  }),
  z.object({ action: z.literal("sync-now") }),
  z.object({ action: z.literal("sync-status") }),
  z.object({
    action: z.literal("refresh-vault"),
    sessionId: z.string().min(1).max(256),
  }),
  z.object({
    action: z.literal("sync-email"),
    sessionId: z.string().min(1).max(256),
  }),
  z.object({
    action: z.literal("resolve-sync"),
    itemId: z.string().min(1).max(128),
    mutationId: z.string().uuid(),
    cloudRevision: z.number().int().nonnegative(),
    choice: z.enum(["local", "cloud", "both"]),
  }),
  z.object({ action: z.literal("lock-device"), owner: ownerSchema }),
  z.object({ action: z.literal("purge-account"), owner: ownerSchema }),
  z.object({
    action: z.literal("set-auto-lock"),
    autoLockMinutes: autoLockMinutesSchema,
  }),
  z.object({
    action: z.literal("sync-preferences"),
    preferences: vaultPreferencesSchema,
  }),
  z.object({
    action: z.literal("setup"),
    sessionId: z.string().min(1).max(256),
    password: z.string().max(2048),
  }),
  z.object({
    action: z.literal("unlock"),
    password: z.string().max(2048),
    sessionId: z.string().min(1).max(256).optional(),
    keepUnlocked: z.boolean().optional(),
    trustedBrowserEmail: z.email().max(254).optional(),
  }),
  z.object({
    action: z.literal("sign-in-browser"),
    password: z.string().max(2048),
    sessionId: z.string().min(1).max(256),
  }),
  z.object({
    action: z.literal("unlock-recovery"),
    recoveryKey: z.string().min(1).max(256),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("upgrade-cloud"),
    sessionId: z.string().min(1).max(256),
    password: z.string().max(2048),
  }),
  z.object({
    action: z.literal("recover-device"),
    sessionId: z.string().min(1).max(256),
    recoveryKey: z.string().min(1).max(256),
    totpCode: z.string().max(AUTHENTICATOR_RECOVERY_CODE_LENGTH).optional(),
  }),
  z.object({
    action: z.literal("change-password"),
    sessionId: z.string().min(1).max(256).optional(),
    currentPassword: z.string().max(2048),
    newPassword: z.string().max(2048),
  }),
  z.object({
    action: z.literal("rotate-key"),
    sessionId: z.string().min(1).max(256),
    currentPassword: z.string().max(2048),
    newPassword: z.string().max(2048).optional(),
  }),
  z.object({
    action: z.literal("confirm-master-password"),
    sessionId: z.string().min(1).max(256),
    password: z.string().min(1).max(2048),
  }),
  z
    .object({
      action: z.literal("rotate-recovery"),
      sessionId: z.string().min(1).max(256).optional(),
      password: z.string().max(2048),
      recoveryKey: z.string().min(1).max(256).optional(),
      disable: z.literal(true).optional(),
      expectedRevision: z.number().int().positive(),
    })
    .refine(
      (request) => Boolean(request.disable) !== Boolean(request.recoveryKey),
    ),
  z.object({
    action: z.literal("save-item"),
    itemId: z.string().min(1).max(128).optional(),
    editToken: z.string().min(1).max(32).optional(),
    plaintext: vaultRecordInputSchema,
  }),
  z.object({
    action: z.literal("delete-item"),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(32).optional(),
  }),
  z.object({
    action: z.literal("export-csv"),
    password: z.string().min(1).max(2048),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("export-backup"),
    backupPassword: z.string().max(2048),
  }),
  z.object({
    action: z.literal("import-backup"),
    backupPassword: z.string().max(2048),
    serializedBackup: z.string(),
  }),
  z.object({
    action: z.literal("import-credentials"),
    entries: z.array(vaultRecordInputSchema).min(1).max(10_000),
    skipDuplicates: z.boolean().optional(),
    duplicateMode: z.enum(["skip", "merge", "keep-both"]).optional(),
    createCollections: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("attachment-quota"),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("check-password-breaches"),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("upload-item-attachment"),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
    fileName: z.string().min(1).max(512),
    mimeType: z.string().max(256),
    base64Data: z.string().min(1).max(16 * 1024 * 1024),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("download-item-attachment"),
    itemId: z.string().min(1).max(128),
    attachmentId: z.string().min(1).max(128),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("delete-item-attachment"),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
    attachmentId: z.string().min(1).max(128),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("sharing-overview"),
    sessionId: z.string().min(1).max(256).optional(),
    refresh: z.boolean().optional(),
  }),
  z.object({
    action: z.literal("sharing-rotate-identity"),
    sessionId: z.string().min(1).max(256).optional(),
  }),
  z.object({
    action: z.literal("sharing-lookup-recipient"),
    sessionId: z.string().min(1).max(256),
    email: z.string().min(3).max(254),
  }),
  z.object({ action: z.literal("sharing-create-link"), sessionId: z.string().min(1).max(256), itemId: z.string().min(1).max(128) }),
  z.object({ action: z.literal("sharing-list-links"), sessionId: z.string().min(1).max(256) }),
  z.object({ action: z.literal("sharing-revoke-link"), sessionId: z.string().min(1).max(256), linkId: z.string().regex(/^[0-9a-f]{64}$/) }),
  z.object({
    action: z.literal("sharing-create"),
    sessionId: z.string().min(1).max(256),
    itemId: z.string().min(1).max(128),
    recipientEmail: z.string().min(3).max(254),
    recipientBundle: z.record(z.string(), z.unknown()),
    verifiedFingerprint: z.boolean(),
    permission: z.enum(["read", "edit"]),
    expiresAt: z.number().int().positive().optional(),
  }),
  z.object({
    action: z.literal("sharing-respond"),
    sessionId: z.string().min(1).max(256),
    shareId: z.string().min(1).max(128),
    decision: z.enum(["accept", "decline"]),
  }),
  z.object({
    action: z.literal("sharing-update-item"),
    sessionId: z.string().min(1).max(256),
    shareId: z.string().min(1).max(128),
    plaintext: z.record(z.string(), z.unknown()),
  }),
  z.object({
    action: z.literal("sharing-update-access"),
    sessionId: z.string().min(1).max(256),
    shareId: z.string().min(1).max(128),
    recipientEmail: z.string().min(3).max(254),
    permission: z.enum(["read", "edit"]),
    expiresAt: z.number().int().positive().nullable().optional(),
  }),
  z.object({
    action: z.literal("sharing-revoke"),
    sessionId: z.string().min(1).max(256),
    shareId: z.string().min(1).max(128),
  }),
  z.object({
    action: z.literal("sharing-history"),
    sessionId: z.string().min(1).max(256),
    shareId: z.string().min(1).max(128),
  }),
]);

export default defineBackground(() => {
  const contextMenuId = "passluma-fill-login";

  void syncBrowserPasswordManagerOverride();

  browser.runtime.onStartup?.addListener?.(() => {
    void syncBrowserPasswordManagerOverride();
  });

  browser.runtime.onInstalled?.addListener?.((details) => {
    void syncBrowserPasswordManagerOverride();
    browser.contextMenus?.create(
      {
        id: contextMenuId,
        title: "Fill with PassLuma",
        contexts: ["editable"],
        documentUrlPatterns: ["http://*/*", "https://*/*"],
      },
      () => {
        void browser.runtime.lastError;
      },
    );
    if (details.reason !== "install") return;
    const onboardingUrl = browser.runtime.getURL("/get-started.html");
    void browser.tabs
      ?.create?.({ url: onboardingUrl, active: true })
      ?.catch?.(() => {});
  });
  const config = __PASSLUMA_AUTH__;
  const accounts = config?.deviceEnrollment ? accountSession(config) : null;
  const vaultPage = browser.runtime.getURL("/vault.html");
  const accountPage = browser.runtime.getURL("/account.html");
  const popupPage = browser.runtime.getURL("/popup.html");
  const loginPrompts = createSiteLoginPrompts();
  const trustedLoginStorage =
    browser.storage?.local
      ?.setAccessLevel({
        accessLevel: "TRUSTED_CONTEXTS",
      })
      .then(
        () => true,
        () => false,
      ) ?? Promise.resolve(false);
  void browser.storage?.session
    ?.setAccessLevel?.({
      accessLevel: "TRUSTED_CONTEXTS",
    })
    ?.catch?.(() => {});
  const loginObservers = new Set<ReturnType<typeof browser.runtime.connect>>();
  const inlinePickers = new Set<ReturnType<typeof browser.runtime.connect>>();


  async function verifyStoredVaultMasterPassword(
    existing: Awaited<ReturnType<typeof readVault>>,
    owner: { issuer: string; subject: string },
    password: string,
    remote?: {
      vaultId: string;
      keyVersion: number;
      keyEnvelope: Parameters<typeof unlockCloudVaultWithPassword>[0]["keyEnvelope"];
    } | null,
  ): Promise<boolean> {
    if (!existing) return false;
    try {
      if (remote) {
        await unlockCloudVaultWithPassword({
          owner,
          vaultId: remote.vaultId,
          keyVersion: remote.keyVersion,
          keyEnvelope: remote.keyEnvelope,
          password,
        });
      } else if (existing.version === 2) {
        await unlockCloudVaultWithPassword({
          owner,
          vaultId: existing.vaultId,
          keyVersion: existing.keyVersion,
          keyEnvelope: existing.keyEnvelope,
          password,
        });
      } else {
        await unlockVault(existing, password);
      }
      return true;
    } catch {
      return false;
    }
  }



  const inlineSearchPage = browser.runtime.getURL("/inline-search.html");
  const passkeyPromptPage = browser.runtime.getURL("/passkey-prompt.html");
  const clipboardClearPage = browser.runtime.getURL("/clipboard-clear.html");
  const extensionOrigin = browser.runtime.getURL("/").slice(0, -1);
  const CLIPBOARD_CLEAR_ALARM = "passluma-clipboard-clear";
  const CLIPBOARD_CLEAR_PENDING_SESSION_KEY =
    "passluma.clipboardClearPending.v1";
  const PENDING_SHARE_CLAIM_SESSION_KEY = "passluma.pendingShareClaim";
  const PROTECTED_UNLOCK_SESSION_KEY = "passluma_protected_unlocked_until";
  let clipboardClearTimer: ReturnType<typeof setTimeout> | undefined;
  let clipboardClearPending = false;

  async function clearClipboardViaOffscreen() {
    clipboardClearPending = false;
    if (clipboardClearTimer !== undefined) {
      clearTimeout(clipboardClearTimer);
      clipboardClearTimer = undefined;
    }
    void browser.alarms?.clear?.(CLIPBOARD_CLEAR_ALARM)?.catch?.(() => {});
    void browser.storage?.session
      ?.remove?.(CLIPBOARD_CLEAR_PENDING_SESSION_KEY)
      ?.catch?.(() => {});
    const offscreen = (
      globalThis as typeof globalThis & {
        chrome?: {
          offscreen?: {
            hasDocument?: () => Promise<boolean>;
            createDocument: (opts: {
              url: string;
              reasons: string[];
              justification: string;
            }) => Promise<void>;
            closeDocument: () => Promise<void>;
          };
        };
      }
    ).chrome?.offscreen;
    if (!offscreen) return;
    let created = false;
    try {
      const hasDoc = offscreen.hasDocument
        ? await offscreen.hasDocument()
        : false;
      if (!hasDoc) {
        await offscreen.createDocument({
          url: clipboardClearPage,
          reasons: ["CLIPBOARD"],
          justification: "Clear copied PassLuma secret from clipboard after timeout or vault lock.",
        });
        created = true;
      }
      await browser.runtime.sendMessage({
        passLumaOffscreenClearClipboard: true,
      });
    } catch {
      // Offscreen document unavailable in non-Chrome or test runtimes.
    } finally {
      if (created) {
        await offscreen.closeDocument().catch(() => {});
      }
    }
  }

  function scheduleClipboardClear(delaySeconds: number) {
    const clamped = Math.min(600, Math.max(1, Math.round(delaySeconds)));
    clipboardClearPending = true;
    const clearAt = Date.now() + clamped * 1000;
    if (clipboardClearTimer !== undefined) {
      clearTimeout(clipboardClearTimer);
      clipboardClearTimer = undefined;
    }
    // SEC-32: Persist pending clipboard clear in session storage so a lock()
    // after MV3 service-worker suspension still clears copied secrets.
    void browser.storage?.session
      ?.set?.({ [CLIPBOARD_CLEAR_PENDING_SESSION_KEY]: clearAt })
      ?.catch?.(() => {});
    void Promise.resolve(
      browser.alarms?.create?.(CLIPBOARD_CLEAR_ALARM, {
        when: clearAt,
      }),
    ).catch(() => {});
    clipboardClearTimer = setTimeout(() => {
      clipboardClearTimer = undefined;
      void clearClipboardViaOffscreen();
    }, clamped * 1000);
  }

  const handleClipboardClearMessage: DomainMessageHandler = (
    message,
    sender,
    respond,
  ) => {
    const req = message?.passLumaScheduleClipboardClear as
      | { delaySeconds?: unknown }
      | undefined;
    if (!req || typeof req !== "object") return false;
    const senderPage = sender?.url?.split(/[?#]/, 1)[0];
    const trustedPage =
      sender?.id === browser.runtime.id &&
      (senderPage === popupPage ||
        senderPage === vaultPage ||
        senderPage === accountPage ||
        Boolean(inlineContentSender(sender)));
    if (
      !trustedPage ||
      typeof req.delaySeconds !== "number" ||
      !Number.isFinite(req.delaySeconds) ||
      req.delaySeconds <= 0
    ) {
      respond({ ok: false });
      return "handled";
    }
    scheduleClipboardClear(req.delaySeconds);
    respond({ ok: true });
    return "handled";
  };
  let unlocked: UnlockedSession | undefined;
  let decryptedCache: DecryptedVaultCache | undefined;
  let decryptedCacheEpoch = 0;
  let decryptedCacheInFlight:
    | { vault: UnlockedSession; epoch: number; promise: Promise<DecryptedVaultCache> }
    | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let lockVersion = 0;
  let busy = false;
  let breachCheckInFlight: Promise<void> | null = null;
  let generatorHistoryQueue = Promise.resolve();
  let pendingInboxWrite: Promise<void> = Promise.resolve();
  const accountFeeds = new WeakMap<UnlockedSession, AccountSecurityEvent[]>();
  const remoteNotificationStates = new WeakMap<
    UnlockedSession,
    { loaded: true; state?: SyncedNotificationState }
  >();
  const fetchingFeed = new WeakMap<
    UnlockedSession,
    Promise<{
      events: AccountSecurityEvent[];
      notificationState?: SyncedNotificationState;
    }>
  >();
  const inboxScopes = new WeakMap<UnlockedSession, string>();
  let configuredLockMinutes: AutoLockMinutes = DEFAULT_LOCK_MINUTES;
  let lastPersistedExpiry = 0;
  let lastPersistedAutoLock: AutoLockMinutes | undefined;

  function invalidateDecryptedCache() {
    decryptedCacheEpoch += 1;
    decryptedCache = undefined;
    decryptedCacheInFlight = undefined;
  }

  function cacheMatchesVault(
    cache: DecryptedVaultCache | undefined,
    vault: UnlockedSession,
  ): cache is DecryptedVaultCache {
    return Boolean(
      cache &&
      cache.ownerKey === ownerStorageKey(vault.owner) &&
      cache.vaultId === vault.vaultId &&
      cache.keyVersion === vault.keyVersion,
    );
  }

  function buildDecryptedCache(
    vault: UnlockedSession,
    items: CachedVaultItem[],
    previousCache?: DecryptedVaultCache,
  ): DecryptedVaultCache {
    const sorted = [...items].sort((a, b) =>
      b.plaintext.updatedAt.localeCompare(a.plaintext.updatedAt),
    );
    const logins = sorted.filter(
      (item): item is DecryptedVaultItem =>
        item.plaintext.schema === 1 && !item.plaintext.trashedAt,
    );
    let compromisedBreachCounts: Record<string, number> | undefined;
    let breachesCheckedAt: string | undefined;
    if (previousCache?.compromisedBreachCounts) {
      const preserved: Record<string, number> = {};
      for (const login of logins) {
        const prevCount = previousCache.compromisedBreachCounts[login.itemId];
        if (typeof prevCount !== "number" || prevCount <= 0) continue;
        const prevLogin = previousCache.byId.get(login.itemId);
        if (prevLogin && prevLogin.plaintext.password === login.plaintext.password) {
          preserved[login.itemId] = prevCount;
        }
      }
      compromisedBreachCounts = preserved;
      breachesCheckedAt = previousCache.breachesCheckedAt;
    }
    return {
      ownerKey: ownerStorageKey(vault.owner),
      vaultId: vault.vaultId,
      keyVersion: vault.keyVersion,
      allItems: sorted,
      items: logins,
      byId: new Map(logins.map((item) => [item.itemId, item])),
      searchIndex: buildVaultSearchIndex(logins),
      ...(compromisedBreachCounts ? { compromisedBreachCounts } : {}),
      ...(breachesCheckedAt ? { breachesCheckedAt } : {}),
    };
  }

  function decryptStoredItem(
    vault: UnlockedSession,
    record: StoredEncryptedRecord,
  ) {
    return decryptRecord({
      vaultKey: vault.key,
      owner: vault.owner,
      vaultId: vault.vaultId,
      itemId: record.itemId,
      keyVersion: record.keyVersion,
      clientRevision: record.revision,
      envelope: record.envelope,
    });
  }

  async function ensureDecryptedCache(
    vault: UnlockedSession,
  ): Promise<DecryptedVaultCache> {
    if (cacheMatchesVault(decryptedCache, vault)) {
      return decryptedCache;
    }
    // PERF-13: Coalesce concurrent cold-cache decrypts (e.g. popup + autofill
    // waking the MV3 service worker simultaneously) into a single pass.
    if (decryptedCacheInFlight && decryptedCacheInFlight.vault === vault) {
      return decryptedCacheInFlight.promise;
    }
    const epoch = decryptedCacheEpoch;
    const promise = (async () => {
      const stored = await listEncryptedRecords(vault.owner);
      const items = await Promise.all(
        stored.map(async (rec) => {
          const plaintext = await decryptStoredItem(vault, rec);
          return {
            itemId: rec.itemId,
            revision: rec.revision,
            editToken: rec.envelope.nonce,
            plaintext,
          } satisfies CachedVaultItem;
        }),
      );
      const cache = buildDecryptedCache(vault, items);
      if (
        decryptedCacheEpoch === epoch &&
        unlocked === vault &&
        vault.expiresAt > Date.now()
      ) {
        decryptedCache = cache;
      }
      return cache;
    })();
    const entry = { vault, epoch, promise };
    decryptedCacheInFlight = entry;
    try {
      return await promise;
    } finally {
      if (decryptedCacheInFlight === entry) {
        decryptedCacheInFlight = undefined;
      }
    }
  }

  function upsertCachedItems(vault: UnlockedSession, items: CachedVaultItem[]) {
    if (!items.length || !cacheMatchesVault(decryptedCache, vault)) return;
    const prev = decryptedCache;
    const replaced = new Set(items.map((item) => item.itemId));
    const merged = prev.allItems.filter(
      (entry) => !replaced.has(entry.itemId),
    );
    merged.push(...items);
    decryptedCache = buildDecryptedCache(vault, merged, prev);
  }

  function upsertCachedItem(vault: UnlockedSession, item: CachedVaultItem) {
    upsertCachedItems(vault, [item]);
  }

  function removeCachedItems(vault: UnlockedSession, itemIds: Iterable<string>) {
    if (!cacheMatchesVault(decryptedCache, vault)) return;
    const removed = new Set(itemIds);
    if (!removed.size) return;
    const prev = decryptedCache;
    decryptedCache = buildDecryptedCache(
      vault,
      prev.allItems.filter((entry) => !removed.has(entry.itemId)),
      prev,
    );
  }

  function removeCachedItem(vault: UnlockedSession, itemId: string) {
    removeCachedItems(vault, [itemId]);
  }

  let ready: Promise<void> = Promise.resolve();

  function armLoginObservers(armed: boolean) {
    for (const port of loginObservers) {
      if (armed && port.sender?.origin) {
        const vault = unlocked;
        void loginPrompts
          .enabled(port.sender.origin)
          .then((enabled) => {
            if (!loginObservers.has(port)) return;
            const active = Boolean(
              enabled &&
              vault &&
              vault === unlocked &&
              vault.expiresAt > Date.now(),
            );
            try {
              port.postMessage(active);
            } catch {
              loginObservers.delete(port);
            }
          })
          .catch(() => {});
      } else {
        try {
          port.postMessage(false);
        } catch {
          loginObservers.delete(port);
        }
      }
    }
  }



  async function verifyOrUnlockVaultWithMasterPassword(
    password: string,
    expectedLockVersion: number,
  ): Promise<
    | { ok: true; vault: UnlockedSession }
    | { ok: false; error: string; retryable: boolean }
  > {
    if (!validMasterPassword(password)) {
      return {
        ok: false,
        error: "Enter your master password.",
        retryable: true,
      };
    }
    if (unlocked && unlocked.expiresAt > Date.now()) {
      const activeVault = unlocked;
      const existing = await readVault(activeVault.owner);
      if (!existing) {
        return {
          ok: false,
          error: "PassLuma vault is unavailable.",
          retryable: false,
        };
      }
      try {
        if (existing.version === 2) {
          await unlockCloudVaultWithPassword({
            owner: activeVault.owner,
            vaultId: existing.vaultId,
            keyVersion: existing.keyVersion,
            keyEnvelope: existing.keyEnvelope,
            password,
          });
        } else {
          await unlockVault(existing, password);
        }
      } catch {
        return {
          ok: false,
          error: "Master password didn’t match.",
          retryable: true,
        };
      }
      if (
        expectedLockVersion !== lockVersion ||
        unlocked !== activeVault ||
        activeVault.expiresAt <= Date.now()
      ) {
        return {
          ok: false,
          error: "PassLuma vault was locked. Try again.",
          retryable: true,
        };
      }
      resetLockTimer(true);
      return { ok: true, vault: activeVault };
    }

    // Vault is currently locked: verify master password and unlock it.
    const active = accounts
      ? await accounts.activeAccount().catch(() => null)
      : null;
    const existing = active
      ? await readVault(active.owner)
      : !accounts
        ? await readVault()
        : undefined;
    if (!existing) {
      return {
        ok: false,
        error: "No PassLuma vault is available on this browser.",
        retryable: false,
      };
    }
    const owner = { issuer: existing.issuer, subject: existing.subject };
    const vaultId =
      existing.version === 2 ? existing.vaultId : LOCAL_V1_VAULT_ID;
    const keyVersion = existing.version === 2 ? existing.keyVersion : 1;
    const sessionSealer = createSessionSealer(owner, vaultId, keyVersion);
    let key: CryptoKey;
    try {
      if (existing.version === 2) {
        key = await unlockCloudVaultWithPassword({
          owner,
          vaultId: existing.vaultId,
          keyVersion: existing.keyVersion,
          keyEnvelope: existing.keyEnvelope,
          password,
          rememberSessionKey: sessionSealer.sealer,
        });
      } else {
        key = await unlockVault(
          existing,
          password,
          undefined,
          sessionSealer.sealer,
        );
      }
    } catch {
      return {
        ok: false,
        error: "Master password didn’t match.",
        retryable: true,
      };
    }
    const opened = await setUnlockedFromEnvelope(
      key,
      existing,
      expectedLockVersion,
      undefined,
      sessionSealer.read(),
    );
    if (!opened || !unlocked) {
      return {
        ok: false,
        error: "Couldn’t unlock the vault. Try again.",
        retryable: true,
      };
    }
    return { ok: true, vault: unlocked };
  }

  function lock() {
    lockVersion++;
    unlocked = undefined;
    invalidateDecryptedCache();
    clearPwnedPrefixCache();
    lastPersistedExpiry = 0;
    lastPersistedAutoLock = undefined;
    loginPrompts.clear();
    inlineAutofillDomain.clearOnLock();
    webAuthnDomain.clear();
    armLoginObservers(false);
    for (const port of inlinePickers) port.disconnect();
    inlinePickers.clear();
    syncDomain.resetSync();
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    void browser.alarms?.clear?.(AUTO_LOCK_ALARM)?.catch?.(() => {});
    void browser.alarms?.clear?.(REMEMBERED_UNLOCK_ALARM)?.catch?.(() => {});
    void browser.alarms?.clear?.(SYNC_ALARM)?.catch?.(() => {});
    void browser.alarms?.clear?.(BREACH_CHECK_ALARM)?.catch?.(() => {});
    if (clipboardClearPending) {
      void clearClipboardViaOffscreen();
    } else {
      // SEC-32: If the MV3 service worker restarted after a secret was copied,
      // check session storage so locking still clears the clipboard.
      void browser.storage?.session
        ?.get?.(CLIPBOARD_CLEAR_PENDING_SESSION_KEY)
        ?.then?.((bag) => {
          const pendingUntil = bag?.[CLIPBOARD_CLEAR_PENDING_SESSION_KEY];
          if (typeof pendingUntil === "number" && pendingUntil > 0) {
            return clearClipboardViaOffscreen();
          }
        })
        ?.catch?.(() => {});
    }
    void browser.runtime.sendMessage({ vaultLocked: true }).catch(() => {});
    const forgotten = Promise.all([
      writeRememberedUnlock(),
      writeSessionSealRecord(),
      browser.storage?.session
        ?.remove?.([
          SESSION_UNLOCK_KEY,
          PENDING_PROMPTS_SESSION_KEY,
          PENDING_WEBAUTHN_SESSION_KEY,
          CONTEXT_FRAME_KEY,
          PROTECTED_UNLOCK_SESSION_KEY,
          PENDING_SHARE_CLAIM_SESSION_KEY,
          CLIPBOARD_CLEAR_PENDING_SESSION_KEY,
        ])
        ?.catch?.(() => {}),
      browser.storage.session
        .get(null)
        .then((stored) => {
          const keys = Object.keys(stored).filter(
            (key) =>
              key.startsWith(carryOverKeyPrefix) ||
              key.startsWith(stepIdentifierKeyPrefix),
          );
          if (keys.length) return browser.storage.session.remove(keys);
        })
        .catch(() => {}),
    ]).then(() => false);
    void forgotten.catch(() => {});
    return forgotten;
  }

  browser.alarms.onAlarm.addListener(({ name }) => {
    if (name === CLIPBOARD_CLEAR_ALARM) {
      void clearClipboardViaOffscreen();
      return;
    }
    if (
      name !== REMEMBERED_UNLOCK_ALARM &&
      name !== AUTO_LOCK_ALARM &&
      name !== SYNC_ALARM &&
      name !== BREACH_CHECK_ALARM
    )
      return;
    void ready
      .then(() => {
        if (!unlocked) return;
        if (name === BREACH_CHECK_ALARM) {
          if (unlocked.expiresAt > Date.now()) {
            scheduleAutomaticBreachCheck(unlocked, true);
          }
          return;
        }
        if (name === SYNC_ALARM) {
          if (
            config?.vaultSync &&
            accounts &&
            unlocked.vaultMode === "cloud" &&
            unlocked.expiresAt > Date.now()
          ) {
            scheduleSync(0);
          }
          return;
        }
        if (name === REMEMBERED_UNLOCK_ALARM) {
          if (unlocked.remembered && unlocked.expiresAt <= Date.now())
            return lock();
          return;
        }
        if (!unlocked.remembered && unlocked.autoLockMinutes > 0) {
          if (unlocked.expiresAt <= Date.now()) return lock();
          void Promise.resolve(
            browser.alarms.create(AUTO_LOCK_ALARM, {
              when: unlocked.expiresAt,
            }),
          ).catch(() => {});
        }
      })
      .catch(() => {});
  });

  if (typeof globalThis.addEventListener === "function") {
    globalThis.addEventListener("online", () => {
      if (
        config?.vaultSync &&
        unlocked?.vaultMode === "cloud" &&
        unlocked.expiresAt > Date.now()
      ) {
        scheduleSync(0);
      }
    });
  }



  async function purgeVaultForOwner(owner: VaultOwner) {
    await Promise.all([generatorHistoryQueue, pendingInboxWrite]);
    const [, cleared] = await Promise.all([
      deletePasswordHistory(ownerStorageKey(owner)).catch(() => {}),
      purgeStoredVaultForOwner(owner),
      deleteVaultInbox(ownerStorageKey(owner)),
      deleteItemHistory(ownerStorageKey(owner)).catch(() => {}),
      deleteAllItemUsage(ownerStorageKey(owner)).catch(() => {}),
      deleteLocalSharingState(ownerStorageKey(owner)).catch(() => {}),
    ]);
    return cleared;
  }

  async function purgeRevokedVault(owner: VaultOwner) {
    const matchesUnlocked =
      unlocked?.owner.subject === owner.subject &&
      unlocked.owner.issuer === owner.issuer;
    if (matchesUnlocked) {
      lockVersion++;
      unlocked = undefined;
      invalidateDecryptedCache();
    }
    if (config?.browserSignIn) {
      await accounts?.clearRevokedSession(owner).catch(() => {});
      await deleteDeviceKey(owner).catch(() => {});
    }
    await purgeVaultForOwner(owner);
    if (matchesUnlocked) await lock();
  }

  const syncDomain = createSyncDomain({
    config,
    accounts,
    extensionOrigin,
    getReady: () => ready,
    getUnlocked: () => unlocked,
    invalidateDecryptedCache,
    onSyncApplied: (vault) => {
      void applySyncedPreferences(vault).catch(() => {});
    },
    purgeRevokedVault,
    lock,
  });
  const { notifySync, scheduleSync, flushSyncNow } = syncDomain;

  function scheduleAutomaticBreachCheck(
    vault: UnlockedSession,
    force = false,
  ) {
    if (unlocked !== vault || vault.expiresAt <= Date.now()) return;
    if (typeof navigator !== "undefined" && navigator.onLine === false) return;
    void Promise.resolve(
      browser.alarms?.create?.(BREACH_CHECK_ALARM, {
        periodInMinutes: 60,
      }),
    ).catch(() => {});
    if (breachCheckInFlight) return;
    const checkVersion = lockVersion;
    const task = (async () => {
      try {
        const prefs = await readPreferences();
        if (!prefs.breachChecksEnabled) return;
        if (
          lockVersion !== checkVersion ||
          unlocked !== vault ||
          vault.expiresAt <= Date.now()
        ) {
          return;
        }
        const cache = await ensureDecryptedCache(vault);
        if (
          lockVersion !== checkVersion ||
          unlocked !== vault ||
          vault.expiresAt <= Date.now()
        ) {
          return;
        }
        if (!force && cache.breachesCheckedAt) {
          const checkedMs = Date.parse(cache.breachesCheckedAt);
          if (
            Number.isFinite(checkedMs) &&
            Date.now() - checkedMs < BREACH_CHECK_INTERVAL_MS
          ) {
            return;
          }
        }
        const snapshot = cache.items.map((item) => ({
          itemId: item.itemId,
          revision: item.revision,
          plaintext: item.plaintext,
        }));
        const breachReport = await checkVaultPasswordBreaches(snapshot, {
          cacheTtlMs: BREACH_CHECK_INTERVAL_MS,
        });
        if (
          lockVersion !== checkVersion ||
          unlocked !== vault ||
          vault.expiresAt <= Date.now()
        ) {
          return;
        }
        const latestCache = await ensureDecryptedCache(vault);
        if (
          lockVersion !== checkVersion ||
          unlocked !== vault ||
          vault.expiresAt <= Date.now()
        ) {
          return;
        }
        const validCounts: Record<string, number> = {};
        for (const item of snapshot) {
          const count = breachReport.compromisedByItemId[item.itemId];
          if (typeof count !== "number" || count <= 0) continue;
          const current = latestCache.byId.get(item.itemId);
          if (current && current.plaintext.password === item.plaintext.password) {
            validCounts[item.itemId] = count;
          }
        }
        latestCache.compromisedBreachCounts = validCounts;
        latestCache.breachesCheckedAt = breachReport.checkedAt;
        latestCache.healthReport = analyzePasswordHealth(latestCache.items, {
          now: new Date(),
          maxPasswordAgeDays: prefs.passwordMaxAgeDays,
          compromisedBreachCounts: validCounts,
        });
        notifySync(true);
      } catch {
        // Non-blocking background breach check; next hourly alarm retries.
      }
    })().finally(() => {
      if (breachCheckInFlight === task) {
        breachCheckInFlight = null;
      }
    });
    breachCheckInFlight = task;
  }

  function checkSavedItemBreach(
    vault: UnlockedSession,
    itemId: string,
    password: string,
  ) {
    if (!password || unlocked !== vault || vault.expiresAt <= Date.now()) {
      return;
    }
    const checkVersion = lockVersion;
    void (async () => {
      try {
        const prefs = await readPreferences();
        if (!prefs.breachChecksEnabled) return;
        const result = await checkPasswordBreach(password, {
          timeoutMs: 2500,
          cacheTtlMs: BREACH_CHECK_INTERVAL_MS,
        });
        if (
          !result.checked ||
          lockVersion !== checkVersion ||
          unlocked !== vault ||
          vault.expiresAt <= Date.now()
        ) {
          return;
        }
        const latestCache = await ensureDecryptedCache(vault);
        const current = latestCache.byId.get(itemId);
        if (!current || current.plaintext.password !== password) return;
        const nextCounts = { ...(latestCache.compromisedBreachCounts ?? {}) };
        if (result.compromised) {
          nextCounts[itemId] = result.breachCount;
        } else {
          delete nextCounts[itemId];
        }
        latestCache.compromisedBreachCounts = nextCounts;
        latestCache.healthReport = analyzePasswordHealth(latestCache.items, {
          now: new Date(),
          maxPasswordAgeDays: prefs.passwordMaxAgeDays,
          compromisedBreachCounts: nextCounts,
        });
        notifySync(true);
      } catch {
        // Ignore transient offline errors; hourly sweep will catch up.
      }
    })();
  }

  let settingsPersistQueue: Promise<void> = Promise.resolve();

  function toSyncedPreferences(prefs: VaultPreferences): SyncedVaultPreferences {
    return {
      theme: prefs.theme,
      autoLockMinutes: prefs.autoLockMinutes,
      clipboardClearSeconds: prefs.clipboardClearSeconds,
      historyRetentionLimit: prefs.historyRetentionLimit,
      passwordMaxAgeDays: prefs.passwordMaxAgeDays,
      passkeysEnabled: prefs.passkeysEnabled,
      showRichIcons: prefs.showRichIcons,
    };
  }

  async function readSyncedVaultSettings(
    vault: UnlockedSession,
  ): Promise<VaultSettingsRecordPlaintext | undefined> {
    const stored = await readEncryptedRecord(vault.owner, VAULT_SETTINGS_ITEM_ID);
    if (!stored || unlocked !== vault || vault.expiresAt <= Date.now()) {
      return undefined;
    }
    const decrypted = await decryptStoredItem(vault, stored).catch(() => undefined);
    return decrypted && isVaultSettingsRecord(decrypted) ? decrypted : undefined;
  }

  async function applySyncedPreferences(vault: UnlockedSession): Promise<void> {
    const settings = await readSyncedVaultSettings(vault);
    if (
      !settings?.preferences ||
      unlocked !== vault ||
      vault.expiresAt <= Date.now()
    ) {
      return;
    }
    const current = await readPreferences();
    const incoming = settings.preferences;
    const incomingShowRichIcons = incoming.showRichIcons ?? current.showRichIcons;
    const changed =
      current.theme !== incoming.theme ||
      current.autoLockMinutes !== incoming.autoLockMinutes ||
      current.clipboardClearSeconds !== incoming.clipboardClearSeconds ||
      current.historyRetentionLimit !== incoming.historyRetentionLimit ||
      current.passwordMaxAgeDays !== incoming.passwordMaxAgeDays ||
      current.passkeysEnabled !== incoming.passkeysEnabled ||
      current.showRichIcons !== incomingShowRichIcons;
    if (!changed) return;
    await writePreferences({
      theme: incoming.theme,
      autoLockMinutes: incoming.autoLockMinutes,
      clipboardClearSeconds: incoming.clipboardClearSeconds,
      historyRetentionLimit: incoming.historyRetentionLimit,
      passwordMaxAgeDays: incoming.passwordMaxAgeDays,
      passkeysEnabled: incoming.passkeysEnabled,
      showRichIcons: incomingShowRichIcons,
    });
    if (unlocked === vault && vault.expiresAt > Date.now()) {
      configuredLockMinutes = incoming.autoLockMinutes;
      applyLockTimer(configuredLockMinutes, false);
    }
  }

  function updateSyncedVaultSettings(
    vault: UnlockedSession,
    updater: (
      existing: VaultSettingsRecordPlaintext | undefined,
      now: string,
    ) => VaultSettingsRecordPlaintext | undefined,
  ): Promise<VaultSettingsRecordPlaintext | undefined> {
    const task = async (): Promise<VaultSettingsRecordPlaintext | undefined> => {
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return undefined;
      const stored = await readEncryptedRecord(
        vault.owner,
        VAULT_SETTINGS_ITEM_ID,
      );
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return undefined;
      let existing: VaultSettingsRecordPlaintext | undefined;
      if (stored) {
        const decrypted = await decryptStoredItem(vault, stored);
        if (!isVaultSettingsRecord(decrypted)) return undefined;
        existing = decrypted;
      }
      const now = new Date().toISOString();
      const nextPlaintext = updater(existing, now);
      if (!nextPlaintext) return existing;
      const persisted = await readVault(vault.owner);
      const encryptionCount =
        persisted?.version === 2
          ? (persisted.recordEncryptionCount ?? 0)
          : vault.recordEncryptionCount;
      assertNonceBudget(encryptionCount);
      const clientRevision = (stored?.revision ?? 0) + 1;
      const envelope = await encryptRecord({
        vaultKey: vault.key,
        owner: vault.owner,
        vaultId: vault.vaultId,
        itemId: VAULT_SETTINGS_ITEM_ID,
        keyVersion: vault.keyVersion,
        clientRevision,
        plaintext: nextPlaintext,
        encryptionCount,
      });
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return undefined;
      const recordVault = {
        owner: vault.owner,
        vaultId: vault.vaultMode === "cloud" ? vault.vaultId : undefined,
        keyVersion: vault.keyVersion,
      };
      const record: StoredEncryptedRecord = {
        ownerKey: ownerStorageKey(vault.owner),
        itemId: VAULT_SETTINGS_ITEM_ID,
        revision: clientRevision,
        keyVersion: vault.keyVersion,
        updatedAt: nextPlaintext.updatedAt,
        ciphertextBytes: envelope.ciphertext.length,
        envelope,
        requiredReaderVersion: 2,
      };
      await commitRecordMutation(recordVault, {
        kind: "upsert",
        records: [record],
        ...(stored ? { editToken: stored.envelope.nonce } : {}),
      });
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return undefined;
      vault.recordEncryptionCount = encryptionCount + 1;
      upsertCachedItem(vault, {
        itemId: VAULT_SETTINGS_ITEM_ID,
        revision: clientRevision,
        editToken: envelope.nonce,
        plaintext: nextPlaintext,
      });
      scheduleSync(150);
      return nextPlaintext;
    };
    const next = settingsPersistQueue.catch(() => {}).then(task);
    settingsPersistQueue = next.then(
      () => {},
      () => {},
    );
    return next;
  }

  async function syncPreferencesToVault(
    vault: UnlockedSession,
    prefs: VaultPreferences,
  ): Promise<void> {
    const synced = toSyncedPreferences(prefs);
    await updateSyncedVaultSettings(vault, (existing, now) => {
      const prev = existing?.preferences;
      if (
        prev &&
        prev.theme === synced.theme &&
        prev.autoLockMinutes === synced.autoLockMinutes &&
        prev.clipboardClearSeconds === synced.clipboardClearSeconds &&
        prev.historyRetentionLimit === synced.historyRetentionLimit &&
        prev.passwordMaxAgeDays === synced.passwordMaxAgeDays &&
        prev.passkeysEnabled === synced.passkeysEnabled &&
        (prev.showRichIcons ?? true) === (synced.showRichIcons ?? true)
      ) {
        return undefined;
      }
      return {
        schema: 2,
        type: "VAULT_SETTINGS",
        ...(existing?.generatedPasswords?.length
          ? { generatedPasswords: existing.generatedPasswords }
          : {}),
        preferences: synced,
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
    });
  }

  async function recordSyncedGeneratedPassword(
    vault: UnlockedSession,
    generated?: string,
  ): Promise<string[]> {
    const localHistory = await passwordHistory(
      vault.key,
      ownerStorageKey(vault.owner),
      vault.vaultId,
      vault.keyVersion,
      undefined,
      generated,
    ).catch(() => [] as string[]);
    if (!generated) {
      const settings = await readSyncedVaultSettings(vault).catch(
        () => undefined,
      );
      return mergePasswordHistory(
        settings?.generatedPasswords,
        localHistory,
        MAX_GENERATED_PASSWORD_HISTORY,
      );
    }
    const updated = await updateSyncedVaultSettings(vault, (existing, now) => {
      const merged = mergePasswordHistory(
        [generated],
        mergePasswordHistory(
          existing?.generatedPasswords,
          localHistory,
          MAX_GENERATED_PASSWORD_HISTORY,
        ),
        MAX_GENERATED_PASSWORD_HISTORY,
      );
      return {
        schema: 2,
        type: "VAULT_SETTINGS",
        ...(existing?.preferences ? { preferences: existing.preferences } : {}),
        generatedPasswords: merged,
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
    }).catch(() => undefined);
    return mergePasswordHistory(
      updated?.generatedPasswords,
      localHistory,
      MAX_GENERATED_PASSWORD_HISTORY,
    );
  }

  let usagePersistQueue: Promise<void> = Promise.resolve();

  function persistUsageLastUsedAt(
    vault: UnlockedSession,
    itemId: string,
    lastUsedAt: string,
  ): Promise<void> {
    const task = async () => {
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return;
      const stored = await readEncryptedRecord(vault.owner, itemId);
      if (!stored || unlocked !== vault || vault.expiresAt <= Date.now()) return;
      const decrypted = await decryptStoredItem(vault, stored);
      if (
        !isVaultItemRecord(decrypted) ||
        decrypted.trashedAt ||
        !shouldPersistUsageTimestamp(decrypted.lastUsedAt, lastUsedAt)
      ) {
        return;
      }
      const nextPlaintext: VaultItemPlaintext = {
        ...decrypted,
        lastUsedAt,
      };
      const persisted = await readVault(vault.owner);
      const encryptionCount =
        persisted?.version === 2
          ? (persisted.recordEncryptionCount ?? 0)
          : vault.recordEncryptionCount;
      assertNonceBudget(encryptionCount);
      const clientRevision = stored.revision + 1;
      const envelope = await encryptRecord({
        vaultKey: vault.key,
        owner: vault.owner,
        vaultId: vault.vaultId,
        itemId,
        keyVersion: vault.keyVersion,
        clientRevision,
        plaintext: nextPlaintext,
        encryptionCount,
      });
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return;
      const reqVer = recordRequiresReaderVersion(nextPlaintext);
      const recordVault = {
        owner: vault.owner,
        vaultId: vault.vaultMode === "cloud" ? vault.vaultId : undefined,
        keyVersion: vault.keyVersion,
      };
      const record: StoredEncryptedRecord = {
        ownerKey: ownerStorageKey(vault.owner),
        itemId,
        revision: clientRevision,
        keyVersion: vault.keyVersion,
        updatedAt: nextPlaintext.updatedAt,
        ciphertextBytes: envelope.ciphertext.length,
        envelope,
        ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
      };
      await commitRecordMutation(recordVault, {
        kind: "upsert",
        records: [record],
        editToken: stored.envelope.nonce,
      });
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return;
      vault.recordEncryptionCount = encryptionCount + 1;
      upsertCachedItem(vault, {
        itemId,
        revision: clientRevision,
        editToken: envelope.nonce,
        plaintext: nextPlaintext,
      });
      scheduleSync(150);
    };
    const next = usagePersistQueue.catch(() => {}).then(task);
    usagePersistQueue = next.catch(() => {});
    return next;
  }

  async function recordAndSyncItemUsage(
    vault: UnlockedSession,
    itemId: string,
    event: ItemUsageEvent,
    options?: { incrementCount?: boolean; syncRecord?: boolean },
  ): Promise<ItemUsageRecord> {
    const recorded = await recordItemUsage(
      vault.key,
      ownerStorageKey(vault.owner),
      vault.vaultId,
      vault.keyVersion,
      itemId,
      event,
      undefined,
      options?.incrementCount !== undefined
        ? { incrementCount: options.incrementCount }
        : undefined,
    );
    if (options?.syncRecord !== false) {
      await persistUsageLastUsedAt(vault, itemId, recorded.lastUsedAt).catch(
        () => {},
      );
    }
    notifySync(true);
    return recorded;
  }

  const webAuthnDomain = createWebAuthnDomain({
    getReady: () => ready,
    accounts,
    passkeyPromptPage,
    extensionOrigin,
    getUnlocked: () => unlocked,
    getLockVersion: () => lockVersion,
    unlockedStatus,
    resolveStatus,
    ensureDecryptedCache,
    verifyOrUnlockVaultWithMasterPassword,
    runExclusive,
    upsertCachedItem,
    resetLockTimer,
    notifySync,
    scheduleSync,
    recordUsage: recordAndSyncItemUsage,
    nextLocalRecordRevision,
  });

  const inlineAutofillDomain = createInlineAutofillDomain({
    getReady: () => ready,
    vaultPage,
    popupPage,
    inlineSearchPage,
    extensionOrigin,
    trustedLoginStorage,
    loginPrompts,
    inlinePickers,
    getUnlocked: () => unlocked,
    getLockVersion: () => lockVersion,
    armLoginObservers,
    ensureDecryptedCache,
    runExclusive,
    upsertCachedItem,
    resetLockTimer,
    notifySync,
    scheduleSync,
    recordUsage: recordAndSyncItemUsage,
    recordGeneratedPassword: recordSyncedGeneratedPassword,
    nextLocalRecordRevision,
  });

  const popupAuthDomain = createPopupAuthDomain({
    accounts,
    popupPage,
    accountPage,
  });

  ready = (async () => {
    const restored = await restoreSessionUnlock().catch(() => false);
    if (!restored) {
      await restoreRememberedUnlock().catch(() => {});
    }
    await Promise.all([
      inlineAutofillDomain.restore().catch(() => {}),
      webAuthnDomain.restore().catch(() => {}),
    ]);
  })();

  async function persistSessionUnlock(
    vault: UnlockedSession,
    seal: PendingSessionSeal,
  ) {
    if (
      unlocked !== vault ||
      vault.expiresAt <= Date.now() ||
      seal.vaultId !== vault.vaultId ||
      seal.keyVersion !== vault.keyVersion
    ) {
      return;
    }
    try {
      await writeSessionSealRecord({
        ownerKey: ownerStorageKey(vault.owner),
        vaultId: vault.vaultId,
        keyVersion: vault.keyVersion,
        sealingKey: seal.sealingKey,
      });
      if (unlocked !== vault || vault.expiresAt <= Date.now()) return;
      const payload: SealedSessionUnlock = {
        owner: vault.owner,
        vaultId: vault.vaultId,
        keyVersion: vault.keyVersion,
        revision: vault.revision,
        vaultMode: vault.vaultMode,
        recordEncryptionCount: vault.recordEncryptionCount,
        hasRecoveryKey: vault.hasRecoveryKey,
        remembered: vault.remembered,
        autoLockMinutes: vault.autoLockMinutes,
        expiresAt: vault.expiresAt,
        ...(vault.email ? { email: vault.email } : {}),
        iv: toBase64Url(seal.iv),
        ciphertext: toBase64Url(seal.ciphertext),
      };
      await browser.storage?.session?.set?.({ [SESSION_UNLOCK_KEY]: payload });
      lastPersistedExpiry = vault.expiresAt;
      lastPersistedAutoLock = vault.autoLockMinutes;
    } catch {
      // Ignore storage session failure; in-memory unlock remains active.
    }
  }

  async function syncSessionUnlockState(vault: UnlockedSession, force = false) {
    if (unlocked !== vault || vault.expiresAt <= Date.now()) return;
    if (
      !force &&
      !vault.remembered &&
      vault.autoLockMinutes > 0 &&
      lastPersistedAutoLock === vault.autoLockMinutes &&
      Math.abs(vault.expiresAt - lastPersistedExpiry) < 10_000
    ) {
      return;
    }
    try {
      const existing = (
        await browser.storage?.session?.get?.(SESSION_UNLOCK_KEY)
      )?.[SESSION_UNLOCK_KEY] as SealedSessionUnlock | undefined;
      if (
        !existing ||
        unlocked !== vault ||
        vault.expiresAt <= Date.now() ||
        ownerStorageKey(existing.owner) !== ownerStorageKey(vault.owner) ||
        existing.vaultId !== vault.vaultId ||
        existing.keyVersion !== vault.keyVersion
      ) {
        return;
      }
      await browser.storage.session.set({
        [SESSION_UNLOCK_KEY]: {
          ...existing,
          revision: vault.revision,
          recordEncryptionCount: vault.recordEncryptionCount,
          hasRecoveryKey: vault.hasRecoveryKey,
          remembered: vault.remembered,
          autoLockMinutes: vault.autoLockMinutes,
          expiresAt: vault.expiresAt,
          ...(vault.email ? { email: vault.email } : {}),
        } satisfies SealedSessionUnlock,
      });
      lastPersistedExpiry = vault.expiresAt;
      lastPersistedAutoLock = vault.autoLockMinutes;
    } catch {
      // Best-effort sync of session unlock metadata.
    }
  }

  function applyLockTimer(minutes: AutoLockMinutes, forcePersist = false) {
    const vault = unlocked;
    if (!vault) return;
    vault.autoLockMinutes = minutes;
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
    if (vault.remembered) {
      void browser.alarms?.clear?.(AUTO_LOCK_ALARM)?.catch?.(() => {});
      void Promise.resolve(
        browser.alarms?.create?.(REMEMBERED_UNLOCK_ALARM, {
          when: vault.expiresAt,
        }),
      ).catch(() => {});
      timer = setTimeout(
        lock,
        Math.min(Math.max(0, vault.expiresAt - Date.now()), 2_147_483_647),
      );
      if (forcePersist) void syncSessionUnlockState(vault, true);
      return;
    }
    if (minutes === 0) {
      vault.expiresAt = Date.now() + RESTART_ONLY_EXPIRY_MS;
      void browser.alarms?.clear?.(AUTO_LOCK_ALARM)?.catch?.(() => {});
      void syncSessionUnlockState(vault, forcePersist || lastPersistedAutoLock !== 0);
      return;
    }
    const durationMs = minutes * 60 * 1000;
    vault.expiresAt = Date.now() + durationMs;
    timer = setTimeout(lock, durationMs);
    void Promise.resolve(
      browser.alarms?.create?.(AUTO_LOCK_ALARM, { when: vault.expiresAt }),
    ).catch(() => {});
    void syncSessionUnlockState(vault, forcePersist);
  }

  function resetLockTimer(forcePersist = false) {
    applyLockTimer(configuredLockMinutes, forcePersist);
  }

  const accountSessionStorageKey = config
    ? "account.session.v1." + config.poolId + "." + config.clientId
    : "";

  browser.storage.onChanged.addListener((changes, area) => {
    if (area === "local" && Object.hasOwn(changes, PREFERENCES_STORAGE_KEY)) {
      const candidate = (
        changes[PREFERENCES_STORAGE_KEY]?.newValue as {
          autoLockMinutes?: unknown;
        }
      )?.autoLockMinutes;
      if (
        typeof candidate === "number" &&
        (AUTO_LOCK_MINUTES_OPTIONS as readonly number[]).includes(candidate)
      ) {
        configuredLockMinutes = candidate as AutoLockMinutes;
        if (unlocked) applyLockTimer(configuredLockMinutes);
      }
    }
    if (
      area === "session" &&
      accountSessionStorageKey &&
      Object.hasOwn(changes, accountSessionStorageKey) &&
      unlocked
    ) {
      const nextSession = changes[accountSessionStorageKey]?.newValue as
        { subject?: string } | undefined;
      if (
        !nextSession ||
        (nextSession.subject && nextSession.subject !== unlocked.owner.subject)
      ) {
        void lock();
      }
    }
  });

  function secureNotesEnabled(vault: UnlockedSession) {
    return Boolean(vault.vaultId);
  }

  function unlockedStatus(): VaultUnlockedStatus {
    return {
      state: "unlocked",
      expiresAt: unlocked!.expiresAt,
      autoLockMinutes: unlocked!.autoLockMinutes,
      remembered: unlocked!.remembered,
      vaultMode: unlocked!.vaultMode,
      vaultId: unlocked!.vaultId,
      revision: unlocked!.revision,
      recordEncryptionCount: unlocked!.recordEncryptionCount,
      hasRecoveryKey: unlocked!.hasRecoveryKey,
      ...(secureNotesEnabled(unlocked!)
        ? { secureNotesPilot: true as const }
        : {}),
      ...(unlocked!.email ? { email: unlocked!.email } : {}),
    };
  }

  function status(
    existing: StoredVaultEnvelope | undefined,
    emailOverride?: string,
  ): VaultResult {
    if (unlocked && unlocked.expiresAt > Date.now()) {
      return unlockedStatus();
    }
    if (unlocked) lock();
    if (!existing) return { state: "empty" };
    return {
      state: "locked",
      ...(emailOverride ? { email: emailOverride } : {}),
      ...(existing.version === 2
        ? {
            hasRecoveryKey: Boolean(
              existing.recoveryEnvelope && existing.recoveryPublicKey,
            ),
          }
        : {}),
    };
  }

  async function resolveStatus(): Promise<VaultResult> {
    if (!accounts) {
      return status(await readVault());
    }
    const active = await accounts.activeAccount();
    if (!active) {
      if (unlocked) await lock();
      const trustedBrowserEmail = await accounts
        .trustedBrowserEmail()
        .catch(() => undefined);
      return {
        state: "empty",
        ...(trustedBrowserEmail ? { trustedBrowserEmail } : {}),
      };
    }
    if (
      unlocked &&
      ownerStorageKey(unlocked.owner) !== ownerStorageKey(active.owner)
    ) {
      await lock();
    }
    if (unlocked && unlocked.expiresAt > Date.now()) {
      if (active.email && !unlocked.email) unlocked.email = active.email;
      return unlockedStatus();
    }
    if (unlocked) await lock();
    const existing = await readVault(active.owner);
    if (!existing) return { state: "empty" };
    const email =
      active.email ||
      (await readVaultAccountEmail(active.owner).catch(() => undefined));
    return status(existing, email);
  }

  async function syncAccountEmailForOwner(
    owner: VaultOwner,
    sessionId?: string,
  ): Promise<string | undefined> {
    if (!accounts || !sessionId) return undefined;
    try {
      const [current, sessionOwner] = await Promise.all([
        accounts.current(),
        accounts.ownerForSession(sessionId),
      ]);
      if (
        current?.sessionId === sessionId &&
        current.email &&
        ownerStorageKey(sessionOwner) === ownerStorageKey(owner)
      ) {
        await writeVaultAccountEmail(owner, current.email).catch(() => {});
        if (
          unlocked &&
          ownerStorageKey(unlocked.owner) === ownerStorageKey(owner)
        ) {
          unlocked.email = current.email;
        }
        return current.email;
      }
    } catch {
      // Offline or expired session; keep any existing cached email.
    }
    return undefined;
  }

  async function setUnlockedFromEnvelope(
    key: CryptoKey,
    envelope: Awaited<ReturnType<typeof readVault>>,
    expectedLockVersion?: number,
    remembered?: RememberedUnlock,
    sessionSeal?: PendingSessionSeal,
  ) {
    if (!envelope) throw new Error("Missing vault envelope");
    const owner = { issuer: envelope.issuer, subject: envelope.subject };
    const [prefs, cachedEmail] = await Promise.all([
      readPreferences(),
      readVaultAccountEmail(owner).catch(() => undefined),
    ]);
    const version = expectedLockVersion ?? lockVersion;
    if (version !== lockVersion) return false;
    if (!remembered && unlocked?.remembered) {
      await writeRememberedUnlock();
      if (version !== lockVersion) return false;
    }
    invalidateDecryptedCache();
    configuredLockMinutes = prefs.autoLockMinutes;
    const isCloud = envelope.version === 2;
    const nextVault: UnlockedSession = {
      key,
      expiresAt:
        remembered?.expiresAt ??
        Date.now() +
          (DEFAULT_LOCK_MINUTES === 0
            ? RESTART_ONLY_EXPIRY_MS
            : DEFAULT_LOCK_MINUTES * 60 * 1000),
      remembered: Boolean(remembered),
      autoLockMinutes: configuredLockMinutes,
      owner,
      vaultMode: isCloud ? "cloud" : "local",
      vaultId: isCloud ? envelope.vaultId : LOCAL_V1_VAULT_ID,
      keyVersion: isCloud ? envelope.keyVersion : 1,
      revision: isCloud ? envelope.revision : 1,
      recordEncryptionCount: isCloud
        ? (envelope.recordEncryptionCount ?? 0)
        : 0,
      hasRecoveryKey:
        isCloud &&
        Boolean(envelope.recoveryEnvelope && envelope.recoveryPublicKey),
      ...(cachedEmail ? { email: cachedEmail } : {}),
    };
    unlocked = nextVault;
    resetLockTimer(true);
    if (remembered) {
      void Promise.resolve(
        browser.alarms.create(REMEMBERED_UNLOCK_ALARM, {
          when: remembered.expiresAt,
        }),
      ).catch(() => {});
    }
    if (sessionSeal) {
      await persistSessionUnlock(nextVault, sessionSeal);
    }
    armLoginObservers(true);
    void applySyncedPreferences(nextVault).catch(() => {});
    scheduleSync();
    return true;
  }

  async function restoreSessionUnlock(): Promise<boolean> {
    const saved = (
      await browser.storage?.session?.get?.(SESSION_UNLOCK_KEY)
    )?.[SESSION_UNLOCK_KEY] as SealedSessionUnlock | undefined;
    if (!saved) {
      await writeSessionSealRecord().catch(() => {});
      return false;
    }
    try {
      if (
        !saved.owner?.issuer ||
        !saved.owner?.subject ||
        !saved.vaultId ||
        !Number.isSafeInteger(saved.keyVersion) ||
        saved.keyVersion < 1 ||
        typeof saved.expiresAt !== "number" ||
        saved.expiresAt <= Date.now() ||
        typeof saved.iv !== "string" ||
        typeof saved.ciphertext !== "string"
      ) {
        throw new Error("Invalid session unlock payload");
      }
      const active = accounts
        ? await accounts.activeAccount().catch(() => null)
        : null;
      if (accounts && !active) {
        throw new Error("No active account");
      }
      if (
        active &&
        ownerStorageKey(active.owner) !== ownerStorageKey(saved.owner)
      ) {
        throw new Error("Session unlock belongs to another account");
      }
      const envelope = await readVault(saved.owner);
      if (!envelope) throw new Error("Missing vault envelope");
      const envelopeVaultId =
        envelope.version === 2 ? envelope.vaultId : LOCAL_V1_VAULT_ID;
      const envelopeKeyVersion =
        envelope.version === 2 ? envelope.keyVersion : 1;
      if (
        envelopeVaultId !== saved.vaultId ||
        envelopeKeyVersion !== saved.keyVersion
      ) {
        throw new Error("Vault envelope changed");
      }
      const sealRecord = await readSessionSealRecord(saved.owner);
      if (
        !sealRecord ||
        sealRecord.vaultId !== saved.vaultId ||
        sealRecord.keyVersion !== saved.keyVersion
      ) {
        throw new Error("Missing session seal key");
      }
      const rawBuffer = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: fromBase64Url(saved.iv, 12),
          additionalData: sessionUnlockAad(
            saved.owner,
            saved.vaultId,
            saved.keyVersion,
          ),
          tagLength: 128,
        },
        sealRecord.sealingKey,
        fromBase64Url(saved.ciphertext, 48),
      );
      const rawVaultKey = new Uint8Array(rawBuffer);
      let key: CryptoKey;
      try {
        key = await importAesGcmKey(rawVaultKey, false);
      } finally {
        rawVaultKey.fill(0);
      }
      if (saved.expiresAt <= Date.now()) {
        throw new Error("Session unlock expired");
      }
      const prefs = await readPreferences();
      configuredLockMinutes = prefs.autoLockMinutes;
      const isCloud = envelope.version === 2;
      const email =
        active?.email ||
        saved.email ||
        (await readVaultAccountEmail(saved.owner).catch(() => undefined));
      const restored: UnlockedSession = {
        key,
        expiresAt: saved.expiresAt,
        remembered: Boolean(saved.remembered),
        autoLockMinutes: saved.autoLockMinutes,
        owner: { issuer: envelope.issuer, subject: envelope.subject },
        vaultMode: isCloud ? "cloud" : "local",
        vaultId: envelopeVaultId,
        keyVersion: envelopeKeyVersion,
        revision: isCloud ? envelope.revision : 1,
        recordEncryptionCount: isCloud
          ? (envelope.recordEncryptionCount ?? 0)
          : 0,
        hasRecoveryKey:
          isCloud &&
          Boolean(envelope.recoveryEnvelope && envelope.recoveryPublicKey),
        ...(email ? { email } : {}),
      };
      unlocked = restored;
      lastPersistedExpiry = saved.expiresAt;
      lastPersistedAutoLock = saved.autoLockMinutes;
      if (timer !== undefined) {
        clearTimeout(timer);
        timer = undefined;
      }
      const remaining = Math.max(0, restored.expiresAt - Date.now());
      if (restored.remembered) {
        timer = setTimeout(lock, Math.min(remaining, 2_147_483_647));
        void Promise.resolve(
          browser.alarms.create(REMEMBERED_UNLOCK_ALARM, {
            when: restored.expiresAt,
          }),
        ).catch(() => {});
      } else if (restored.autoLockMinutes > 0) {
        timer = setTimeout(lock, Math.min(remaining, 2_147_483_647));
        void Promise.resolve(
          browser.alarms.create(AUTO_LOCK_ALARM, {
            when: restored.expiresAt,
          }),
        ).catch(() => {});
      }
      armLoginObservers(true);
      void applySyncedPreferences(restored).catch(() => {});
      scheduleSync();
      return true;
    } catch {
      await Promise.all([
        writeSessionSealRecord().catch(() => {}),
        browser.storage?.session?.remove?.(SESSION_UNLOCK_KEY)?.catch?.(() => {}),
        browser.alarms?.clear?.(AUTO_LOCK_ALARM)?.catch?.(() => {}),
      ]);
      return false;
    }
  }

  async function restoreRememberedUnlock() {
    const active = accounts
      ? await accounts.activeAccount().catch(() => null)
      : null;
    if (accounts && !active) {
      await writeRememberedUnlock().catch(() => {});
      return;
    }
    const [envelope, remembered] = await readRememberedUnlock(active?.owner);
    if (!remembered) return;
    try {
      const remaining = remembered.expiresAt - Date.now();
      if (
        !envelope ||
        !(remaining > 0 && remaining <= REMEMBERED_UNLOCK_MS) ||
        !(remembered.wrappingKey instanceof CryptoKey) ||
        remembered.wrappingKey.extractable
      ) {
        throw new Error("Invalid remembered unlock");
      }
      if (
        active &&
        ownerStorageKey(active.owner) !== ownerStorageKey(envelope)
      ) {
        throw new Error("Remembered unlock belongs to another account");
      }
      const owner = { issuer: envelope.issuer, subject: envelope.subject };
      const vaultId =
        envelope.version === 2 ? envelope.vaultId : LOCAL_V1_VAULT_ID;
      const keyVersion = envelope.version === 2 ? envelope.keyVersion : 1;
      const sessionSealer = createSessionSealer(owner, vaultId, keyVersion);
      const key = await unlockVault(
        envelope,
        remembered.wrappingKey,
        undefined,
        sessionSealer.sealer,
      );
      if (remembered.expiresAt <= Date.now())
        throw new Error("Remembered unlock expired");
      await setUnlockedFromEnvelope(
        key,
        envelope,
        undefined,
        remembered,
        sessionSealer.read(),
      );
    } catch {
      await writeRememberedUnlock();
    }
  }

  function cloudEnvelopeFromMetadata(
    owner: VaultOwner,
    cloud: CloudVaultMetadata,
    recordEncryptionCount = 0,
  ): LocalSyncedVaultEnvelopeV2 {
    return {
      issuer: owner.issuer,
      subject: owner.subject,
      version: 2,
      vaultId: cloud.vaultId,
      revision: cloud.revision,
      keyVersion: cloud.keyVersion,
      keyEnvelope: cloud.keyEnvelope,
      ...(cloud.recoveryEnvelope && cloud.recoveryPublicKey
        ? {
            recoveryEnvelope: cloud.recoveryEnvelope,
            recoveryPublicKey: cloud.recoveryPublicKey,
          }
        : {}),
      recordEncryptionCount,
    };
  }

  async function requireActiveSession(sessionId: string) {
    if (!accounts) throw new Error("Sign in to continue.");
    const current = await accounts.current();
    if (current?.sessionId !== sessionId) {
      throw new EnrollmentError("Sign in again to continue.");
    }
  }

  async function prepareRotatedVaultCache(
    existing: LocalSyncedVaultEnvelopeV2,
    remote: Pick<CloudVaultMetadata, "vaultId" | "keyVersion">,
  ) {
    if (existing.vaultId === remote.vaultId && existing.keyVersion === remote.keyVersion)
      return;
    if ((await inspectLocalVaultState(existing)).unsyncedCount > 0)
      throw new EnrollmentError(pendingKeyRotationMessage);
    await purgeVaultForOwner(existing);
  }

  async function cacheEnrolledBrowser(
    account: NonNullable<typeof accounts>,
    sessionId: string,
    password: string,
    existing: LocalSyncedVaultEnvelopeV2 | undefined,
    version: number,
    rememberWrappingKey?: (key: CryptoKey) => void,
    withSessionSealer = true,
  ) {
    const ownerHint = withSessionSealer
      ? await account.ownerForSession(sessionId)
      : undefined;
    let readSessionSeal: (() => PendingSessionSeal | undefined) | undefined;
    const { owner, key, vault } = await account.enrollVaultBrowser(
      sessionId,
      password,
      rememberWrappingKey,
      ownerHint
        ? (vaultId, keyVersion) => {
            const created = createSessionSealer(ownerHint, vaultId, keyVersion);
            readSessionSeal = created.read;
            return created.sealer;
          }
        : undefined,
    );
    await requireActiveSession(sessionId);
    if (version !== lockVersion) return;
    if (existing && ownerStorageKey(existing) !== ownerStorageKey(owner)) {
      throw new EnrollmentError("Sign in again to continue.");
    }
    if (existing) await prepareRotatedVaultCache(existing, vault);
    const encryptionCount =
      existing?.vaultId === vault.vaultId && existing.keyVersion === vault.keyVersion
        ? (existing.recordEncryptionCount ?? 0)
        : 0;
    const cached = cloudEnvelopeFromMetadata(owner, vault, encryptionCount);
    await replaceVault(cached);
    return { key, cached, sessionSeal: readSessionSeal?.() };
  }

  async function nextLocalRecordRevision(
    owner: VaultOwner,
    itemId: string,
    existingRecords: readonly StoredEncryptedRecord[],
  ): Promise<number> {
    const match = existingRecords.find(
      (rec) => rec.ownerKey === ownerStorageKey(owner) && rec.itemId === itemId,
    );
    return match ? match.revision + 1 : 1;
  }

  async function runExclusive(
    versionCheck: number,
    fn: () => Promise<VaultResult>,
  ): Promise<VaultResult> {
    if (busy) {
      return {
        error: "Another vault operation is in progress. Try again in a moment.",
        busy: true,
      };
    }
    busy = true;
    try {
      const result = await fn();
      if (
        versionCheck !== lockVersion &&
        (("state" in result && result.state === "unlocked") ||
          "items" in result ||
          "passkeys" in result ||
          "vaultItems" in result ||
          "notes" in result ||
          "noteChanged" in result ||
          "serializedBackup" in result ||
          "csv" in result ||
          "passwordHistory" in result)
      ) {
        return await resolveStatus();
      }
      return result;
    } catch (error) {
      return {
        error:
          error instanceof EnrollmentError
            ? error.message
            : error instanceof Error && error.message
              ? error.message
              : "Couldn’t complete the vault operation.",
      };
    } finally {
      busy = false;
    }
  }

  async function handle(
    rawRequest: unknown,
    page: string,
    fromToolbar: boolean,
  ): Promise<VaultResult> {
    const parsedRequest = vaultRequestSchema.safeParse(rawRequest);
    if (!parsedRequest.success) {
      return { error: "Invalid vault request." };
    }
    const request = parsedRequest.data as VaultRequest;
    const autofill = isAutofillVaultAction(request.action);
    const siteAction = isSiteVaultAction(request.action);
    const preAuthGate = checkPreAuthVaultActionGate(
      request.action,
      page,
      fromToolbar,
      { vaultPage, popupPage },
    );
    if (!preAuthGate.ok) {
      return { error: preAuthGate.error };
    }
    if ([vaultPage, popupPage, accountPage].includes(page)) await ready;

    const preAuthInline = await inlineAutofillDomain.handlePreAuthVaultAction(
      request,
      page,
    );
    if (preAuthInline) return preAuthInline;

    if (
      (request.action === "lock-device" ||
        request.action === "purge-account") &&
      canRunLifecycleAction(request.action, page, {
        accountPage,
        vaultPage,
        popupPage,
      })
    ) {
      const envelope = request.owner
        ? await readVault(request.owner)
        : await readVault();
      const matchesStored =
        envelope &&
        envelope.issuer === request.owner?.issuer &&
        envelope.subject === request.owner?.subject;
      const matchesMemory =
        unlocked &&
        unlocked.owner.issuer === request.owner?.issuer &&
        unlocked.owner.subject === request.owner?.subject;
      const forgotten = matchesStored || matchesMemory ? lock() : undefined;
      if (request.owner?.issuer && request.owner?.subject) {
        await purgeVaultForOwner(request.owner);
        if (request.action === "purge-account" || config?.browserSignIn)
          await deleteDeviceKey(request.owner);
      }
      await forgotten;
      return await resolveStatus();
    }

    const version = lockVersion;

    if (
      request.action === "clear-revoked-cache" &&
      (page === vaultPage || page === popupPage)
    ) {
      if (!accounts) return { clearedRevokedCache: false };
      return runExclusive(version, async () => {
        await requireActiveSession(request.sessionId);
        const owner = await accounts.ownerForSession(request.sessionId);
        if (
          unlocked &&
          ownerStorageKey(unlocked.owner) === ownerStorageKey(owner)
        ) {
          await lock();
        }
        const cleared = await purgeVaultForOwner(owner);
        if (config?.browserSignIn) await deleteDeviceKey(owner).catch(() => {});
        return { clearedRevokedCache: cleared };
      });
    }

    if (
      request.action === "sign-out-status" &&
      (page === vaultPage || page === popupPage || page === accountPage)
    ) {
      const active = accounts ? await accounts.activeAccount() : null;
      if (!active) {
        return {
          signOut: {
            signedIn: false,
            hasCachedVault: false,
            unsyncedCount: 0,
            localOnlyCount: 0,
            canSyncNow: false,
            blocked: false,
          },
        };
      }
      const summary = await inspectLocalVaultState(active.owner);
      return {
        signOut: {
          signedIn: true,
          email: active.email,
          hasCachedVault: summary.hasCachedVault,
          unsyncedCount: summary.vaultVersion === 2 ? summary.unsyncedCount : 0,
          localOnlyCount:
            summary.vaultVersion === 1 ? summary.cachedRecordCount : 0,
          canSyncNow: Boolean(
            config?.vaultSync &&
            active.session &&
            summary.vaultVersion === 2 &&
            !summary.blocked &&
            unlocked &&
            unlocked.expiresAt > Date.now() &&
            ownerStorageKey(unlocked.owner) === ownerStorageKey(active.owner),
          ),
          blocked: summary.blocked,
        },
      };
    }

    if (
      request.action === "sign-out" &&
      (page === vaultPage || page === popupPage || page === accountPage)
    ) {
      const mode: SignOutMode = request.mode;
      return runExclusive(version, async () => {
        const active = accounts ? await accounts.activeAccount() : null;
        const owner = active?.owner ?? unlocked?.owner;
        if (mode === "sync") {
          const vault = unlocked;
          if (!vault || vault.expiresAt <= Date.now()) {
            return {
              error:
                "Unlock your vault first to finish syncing before signing out.",
            };
          }
          if (vault.vaultMode === "cloud") {
            const session = accounts ? await accounts.current() : null;
            if (!session) {
              return {
                error:
                  "You are offline. Keep your encrypted cache or discard unsynced edits to sign out.",
              };
            }
            if (!(await syncDomain.abortAndWaitForIdle())) {
              return {
                error: "Sync is currently busy. Try again in a moment.",
              };
            }
            try {
              await syncDomain.runExclusiveSync(async (signal) => {
                let more = true;
                while (more) {
                  more = await synchronizeVault(
                    vault,
                    async (input) =>
                      await accounts!.syncRequest(
                        session.sessionId,
                        vault.owner,
                        input,
                        () => purgeRevokedVault(vault.owner),
                        signal,
                      ),
                    () => unlocked === vault && vault.expiresAt > Date.now(),
                    () => notifySync(true),
                    () => notifySync(),
                  );
                }
              });
            } catch (err) {
              const msg =
                err instanceof Error && err.message
                  ? err.message
                  : "Couldn’t finish syncing your edits.";
              return { error: msg };
            }
            const remaining = await inspectLocalVaultState(vault.owner);
            if (remaining.unsyncedCount > 0 || remaining.blocked) {
              return {
                error:
                  syncDomain.getSyncMessage() ||
                  "Some edits still need to sync. Keep your encrypted cache or discard them before signing out.",
              };
            }
          }
        }
        await lock();
        const revoked = accounts
          ? await accounts.logout().catch(() => false)
          : true;
        if (mode === "discard-cache" || mode === "sync") {
          if (owner) await purgeVaultForOwner(owner);
          await detachLocalVault(owner);
        } else {
          await detachLocalVault(owner);
        }
        return { signedOut: true, ...(revoked ? {} : { tokenRevoked: false }) };
      });
    }

    if (
      request.action === "lock" &&
      (page === vaultPage || page === popupPage || page === accountPage)
    ) {
      await lock();
      return await resolveStatus();
    }

    if (
      request.action === "status" &&
      [vaultPage, popupPage, accountPage].includes(page)
    ) {
      return await resolveStatus();
    }

    if (request.action === "confirm-master-password") {
      if (
        !accounts ||
        !config?.accountManagement ||
        ![vaultPage, accountPage].includes(page)
      ) {
        return {
          error: "Open your vault to manage two-factor authentication.",
        };
      }
      return runExclusive(version, async () => {
        const vault = unlocked;
        if (!vault || vault.expiresAt <= Date.now()) {
          return { error: "Unlock your vault first, then try again." };
        }
        await requireActiveSession(request.sessionId);
        const owner = await accounts.ownerForSession(request.sessionId);
        const existing = await readVault(vault.owner);
        if (
          !existing ||
          ownerStorageKey(owner) !== ownerStorageKey(vault.owner)
        ) {
          return {
            error: "Sign in to the account for this vault, then try again.",
          };
        }
        const remote =
          existing.version === 2
            ? await accounts.getVault(request.sessionId, () =>
                purgeRevokedVault(owner),
              )
            : undefined;
        if (
          existing.version === 2 &&
          (!remote || remote.vaultId !== vault.vaultId)
        ) {
          return {
            error:
              "Couldn’t check the current cloud vault. Reconnect and try again.",
          };
        }
        if (
          !(await verifyStoredVaultMasterPassword(
            existing,
            owner,
            request.password,
            remote,
          ))
        ) {
          return { error: "Master password didn’t match." };
        }
        if (
          version !== lockVersion ||
          unlocked !== vault ||
          vault.expiresAt <= Date.now()
        ) {
          return { error: "Unlock your vault first, then try again." };
        }
        await requireActiveSession(request.sessionId);
        return { masterPasswordConfirmed: true };
      });
    }

    if (
      !canPageChangeVault(request.action, page, { vaultPage, popupPage }) &&
      !autofill &&
      !siteAction
    ) {
      return { error: "This page cannot change the vault." };
    }

    if (request.action === "set-auto-lock") {
      const vault = unlocked;
      if (vault?.remembered) {
        await writeRememberedUnlock();
        if (unlocked === vault && vault.expiresAt > Date.now())
          vault.remembered = false;
      }
      configuredLockMinutes = request.autoLockMinutes;
      const updatedPrefs = await writePreferences({
        autoLockMinutes: request.autoLockMinutes,
      });
      if (unlocked && unlocked.expiresAt > Date.now()) {
        await syncPreferencesToVault(unlocked, updatedPrefs).catch(() => {});
        applyLockTimer(configuredLockMinutes, true);
        return unlockedStatus();
      }
      return await resolveStatus();
    }

    if (request.action === "sync-preferences") {
      if (!unlocked || unlocked.expiresAt <= Date.now()) {
        return { preferencesSynced: true };
      }
      await syncPreferencesToVault(unlocked, request.preferences).catch(
        () => {},
      );
      return { preferencesSynced: true };
    }

    async function readCloudVaultEnrollingFirst(
      sessionId: string,
      owner: { issuer: string; subject: string },
      currentVersion: number,
    ): Promise<CloudVaultMetadata | null | undefined> {
      const onRevoked = () => purgeRevokedVault(owner);
      try {
        return await accounts!.getVault(sessionId, onRevoked);
      } catch (err) {
        if (
          !(err instanceof EnrollmentError) ||
          err.code !== "browser_unregistered"
        ) {
          throw err;
        }
        try {
          await accounts!.enroll(sessionId);
        } catch (cause) {
          if (
            config?.browserSignIn &&
            cause instanceof EnrollmentError &&
            cause.code === "first_device_exists"
          ) {
            throw new EnrollmentError(
              "Finish creating your vault where you started, then sign in here again.",
              "first_device_exists",
            );
          }
          throw cause;
        }
        if (currentVersion !== lockVersion) return undefined;
        return await accounts!.getVault(sessionId, onRevoked);
      }
    }

    if (request.action === "setup") {
      if (!validMasterPassword(request.password)) {
        return { error: "Enter a valid master password." };
      }
      const strengthCheck = validateMasterPasswordStrength(request.password);
      if (!strengthCheck.ok) {
        return { error: strengthCheck.message };
      }
      return runExclusive(version, async () => {
        if (!accounts || typeof request.sessionId !== "string") {
          return { error: "Sign in to set up this browser." };
        }
        await requireActiveSession(request.sessionId);
        const owner = await accounts.ownerForSession(request.sessionId);
        const existing = await readVault(owner);
        if (existing) return await resolveStatus();

        if (!config?.vaultApi) {
          await accounts.enroll(request.sessionId);
          if (version !== lockVersion) return await resolveStatus();
          const sealer = createSessionSealer(owner, LOCAL_V1_VAULT_ID, 1);
          const created = await createVault(
            owner,
            request.password,
            sealer.sealer,
          );
          if (version !== lockVersion) return await resolveStatus();
          await saveNewVault(created.envelope);
          if (
            !(await setUnlockedFromEnvelope(
              created.key,
              created.envelope,
              version,
              undefined,
              sealer.read(),
            ))
          )
            return await resolveStatus();
          await accounts.consumeFreshSignIn(request.sessionId).catch(() => {});
          await syncAccountEmailForOwner(owner, request.sessionId);
          return unlockedStatus();
        }

        let cloudExisting: CloudVaultMetadata | null | undefined;
        try {
          cloudExisting = await readCloudVaultEnrollingFirst(
            request.sessionId,
            owner,
            version,
          );
        } catch (cause) {
          if (
            config.browserSignIn &&
            cause instanceof EnrollmentError &&
            cause.code === "first_device_exists"
          ) {
            return { error: cause.message };
          }
          throw cause;
        }
        if (cloudExisting === undefined) return await resolveStatus();
        if (cloudExisting) {
          return {
            error:
              "A synced vault already exists for this account. Unlock it with your master password.",
          };
        }

        const vaultId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
        const sealer = createSessionSealer(owner, vaultId, 1);
        const material = await initializeCloudVaultKeyMaterial({
          owner,
          vaultId,
          keyVersion: 1,
          password: request.password,
          rememberSessionKey: sealer.sealer,
        });
        if (version !== lockVersion) return await resolveStatus();
        const cloud = await accounts.initializeVault(
          request.sessionId,
          {
            vaultId: material.vaultId,
            keyVersion: material.keyVersion,
            keyEnvelope: material.keyEnvelope,
            ...(config.browserSignIn
              ? {
                  browserPublicKey: (
                    await browserEnrollmentMaterial(
                      owner,
                      material.vaultId,
                      material.keyEnvelope,
                      request.password,
                    )
                  ).publicKey,
                }
              : {}),
          },
          undefined,
          () => purgeRevokedVault(owner),
        );
        const localV2 = cloudEnvelopeFromMetadata(owner, cloud, 0);
        await saveNewVault(localV2);
        if (
          !(await setUnlockedFromEnvelope(
            material.vaultKey,
            localV2,
            version,
            undefined,
            sealer.read(),
          ))
        )
          return await resolveStatus();
        await accounts.consumeFreshSignIn(request.sessionId).catch(() => {});
        await syncAccountEmailForOwner(owner, request.sessionId);
        return unlockedStatus();
      });
    }

    if (request.action === "upgrade-cloud") {
      if (!config?.vaultApi || !accounts) {
        return { error: "Cloud vault upgrade is unavailable." };
      }
      if (!validMasterPassword(request.password)) {
        return { error: "Enter your master password." };
      }
      return runExclusive(version, async () => {
        await requireActiveSession(request.sessionId);
        const sessionOwner = await accounts.ownerForSession(request.sessionId);
        const existing = await readVault(sessionOwner);
        if (!existing || existing.version !== 1) {
          return { error: "Local vault is already synced or missing." };
        }
        let localKey: CryptoKey;
        try {
          localKey = await unlockVault(existing, request.password);
        } catch {
          return {
            error: "Couldn’t verify your current master password.",
          };
        }
        const owner = { issuer: existing.issuer, subject: existing.subject };
        if (
          owner.issuer !== sessionOwner.issuer ||
          owner.subject !== sessionOwner.subject
        ) {
          return {
            error: "Sign in to this vault’s account before upgrading it.",
          };
        }
        const isActive = () => version === lockVersion;
        const onRevoked = () => purgeRevokedVault(owner);
        const migrationPromise = readCloudMigration(existing);
        let cloud: CloudVaultMetadata | null | undefined;
        try {
          cloud = await readCloudVaultEnrollingFirst(
            request.sessionId,
            owner,
            version,
          );
        } catch (cause) {
          if (
            config.browserSignIn &&
            cause instanceof EnrollmentError &&
            cause.code === "first_device_exists"
          ) {
            return { error: cause.message };
          }
          throw cause;
        }
        if (cloud === undefined || !isActive()) return await resolveStatus();
        let migration = await migrationPromise;
        if (cloud && migration?.cloud.vaultId !== cloud.vaultId) {
          return {
            error:
              "This account already has a different cloud vault. Export an encrypted backup to move these credentials.",
          };
        }
        if (!migration) {
          migration = await createCloudMigration(owner, request.password);
          if (!isActive()) return await resolveStatus();
          await saveCloudMigration(existing, migration);
        }
        const candidate = migration.cloud;
        const source = await listEncryptedRecords(owner);
        const sealer = createSessionSealer(
          owner,
          candidate.vaultId,
          candidate.keyVersion,
        );
        const prepared = await prepareMigrationRecords(
          migration,
          request.password,
          localKey,
          LOCAL_V1_VAULT_ID,
          source,
          isActive,
          sealer.sealer,
        );
        if (!isActive()) return await resolveStatus();
        if (!cloud) {
          cloud = await accounts.initializeVault(
            request.sessionId,
            {
              vaultId: candidate.vaultId,
              keyVersion: candidate.keyVersion,
              keyEnvelope: candidate.keyEnvelope,
              ...(candidate.recoveryEnvelope && candidate.recoveryPublicKey
                ? {
                    recoveryEnvelope: candidate.recoveryEnvelope,
                    recoveryPublicKey: candidate.recoveryPublicKey,
                  }
                : {}),
              ...(config.browserSignIn
                ? {
                    browserPublicKey: (
                      await browserEnrollmentMaterial(
                        owner,
                        candidate.vaultId,
                        candidate.keyEnvelope,
                        request.password,
                      )
                    ).publicKey,
                  }
                : {}),
            },
            candidate.vaultId,
            onRevoked,
          );
        }
        if (
          cloud.vaultId !== candidate.vaultId ||
          cloud.keyVersion !== candidate.keyVersion ||
          cloud.recoveryPublicKey !== candidate.recoveryPublicKey ||
          JSON.stringify(cloud.keyEnvelope) !==
            JSON.stringify(candidate.keyEnvelope) ||
          JSON.stringify(cloud.recoveryEnvelope) !==
            JSON.stringify(candidate.recoveryEnvelope)
        )
          return {
            error:
              "The cloud vault changed during migration. The local credentials are still available.",
          };
        if (!isActive()) return await resolveStatus();
        const localV2 = cloudEnvelopeFromMetadata(
          owner,
          cloud,
          prepared.records.length + 1,
        );
        await finishCloudMigration(
          existing,
          localV2,
          source,
          prepared.records,
          isActive,
        );
        if (!isActive()) return await resolveStatus();
        if (
          !(await setUnlockedFromEnvelope(
            prepared.key,
            localV2,
            version,
            undefined,
            sealer.read(),
          ))
        )
          return await resolveStatus();
        await syncAccountEmailForOwner(owner, request.sessionId);
        return unlockedStatus();
      });
    }

    if (request.action === "sign-in-browser") {
      if (!config?.browserSignIn || !accounts)
        return { error: "New-browser sign-in is unavailable." };
      if (!validMasterPassword(request.password))
        return { error: "Enter a valid master password." };
      return runExclusive(version, async () => {
        try {
          await requireActiveSession(request.sessionId);
          const sessionOwner = await accounts.ownerForSession(
            request.sessionId,
          );
          const existing = await readVault(sessionOwner);
          if (existing?.version === 1) return await resolveStatus();
          const enrolled = await cacheEnrolledBrowser(
            accounts,
            request.sessionId,
            request.password,
            existing,
            version,
          );
          if (
            !enrolled ||
            !(await setUnlockedFromEnvelope(
              enrolled.key,
              enrolled.cached,
              version,
              undefined,
              enrolled.sessionSeal,
            ))
          )
            return await resolveStatus();
          await accounts.consumeFreshSignIn(request.sessionId).catch(() => {});
          await syncAccountEmailForOwner(enrolled.cached, request.sessionId);
          return unlockedStatus();
        } catch (cause) {
          return {
            error:
              cause instanceof EnrollmentError
                ? cause.message
                : "Couldn’t complete sign-in. Reopen the vault and try again.",
            ...(!(cause instanceof EnrollmentError) || cause.code
              ? { retryBrowserSignIn: true }
              : {}),
          };
        }
      });
    }

    if (request.action === "unlock") {
      if (!validMasterPassword(request.password)) {
        return { error: "Enter a valid master password." };
      }
      const { trustedBrowserEmail } = request;
      if (trustedBrowserEmail && ![popupPage, vaultPage].includes(page)) {
        return { error: "Open PassLuma to sign in on this browser." };
      }
      return runExclusive(version, async () => {
        let unlockSessionId = request.sessionId;
        if (trustedBrowserEmail) {
          try {
            const signedIn = await accounts?.signInWithTrustedBrowser(
              trustedBrowserEmail,
              request.password,
            );
            if (!signedIn) throw new Error("Sign-in unavailable");
            unlockSessionId = signedIn.sessionId;
          } catch (error) {
            if (error instanceof BrowserVerificationRequired) {
              return {
                error: "This browser needs verification before signing in.",
                browserVerificationRequired: true,
              };
            }
            return {
              error:
                "Couldn’t sign in. Check your master password and try again.",
            };
          }
        }
        let wrappingKey: CryptoKey | undefined;
        let pendingSessionSeal: PendingSessionSeal | undefined;
        const makeSessionSealer = (
          sealOwner: VaultOwner,
          sealVaultId: string,
          sealKeyVersion: number,
        ): SessionKeySealer => {
          const created = createSessionSealer(
            sealOwner,
            sealVaultId,
            sealKeyVersion,
          );
          return async (seal) => {
            await created.sealer(seal);
            pendingSessionSeal = created.read();
          };
        };
        const rememberWrappingKey = request.keepUnlocked
          ? (key: CryptoKey) => {
              wrappingKey = key;
            }
          : undefined;
        async function finishPasswordUnlock(
          key: CryptoKey,
          envelope: StoredVaultEnvelope,
        ) {
          if (trustedBrowserEmail && unlockSessionId)
            await requireActiveSession(unlockSessionId);
          if (version !== lockVersion) return await resolveStatus();
          const remembered = wrappingKey
            ? { wrappingKey, expiresAt: Date.now() + REMEMBERED_UNLOCK_MS }
            : undefined;
          if (remembered) {
            let saved: boolean;
            try {
              saved = await writeRememberedUnlock({
                envelope,
                unlock: remembered,
                isActive: () => version === lockVersion,
              });
            } catch {
              return { error: "Couldn’t save the 14-day unlock. Try again." };
            }
            if (!saved) return await resolveStatus();
            await accounts?.rememberCurrent().catch(() => {});
          }
          if (
            !(await setUnlockedFromEnvelope(
              key,
              envelope,
              version,
              remembered,
              pendingSessionSeal,
            ))
          ) {
            return await resolveStatus();
          }
          if (unlockSessionId) {
            await accounts?.consumeFreshSignIn(unlockSessionId).catch(() => {});
            await syncAccountEmailForOwner(
              { issuer: envelope.issuer, subject: envelope.subject },
              unlockSessionId,
            );
          }
          return unlockedStatus();
        }
        const active = accounts ? await accounts.activeAccount() : null;
        if (
          trustedBrowserEmail &&
          active?.session?.sessionId !== unlockSessionId
        ) {
          return { error: "Sign in again to continue." };
        }
        if (accounts && !active) {
          if (unlocked) await lock();
          return { error: "Sign in to your account to unlock this vault." };
        }
        let existing = active
          ? await readVault(active.owner)
          : await readVault();
        let legacyBrowserEnrollment: CloudVaultMetadata | undefined;
        let remoteVaultAuthoritative = false;

        if (config?.vaultApi && accounts && unlockSessionId) {
          try {
            const current = await accounts.current();
            if (current?.sessionId === unlockSessionId) {
              const owner = await accounts.ownerForSession(unlockSessionId);
              if (
                !existing ||
                ownerStorageKey(existing) !== ownerStorageKey(owner)
              ) {
                existing = await readVault(owner);
              }
              const remote = await accounts.getVault(unlockSessionId, () =>
                purgeRevokedVault(owner),
              );
              if (!remote) {
                if (existing?.version === 2) {
                  await purgeVaultForOwner(owner);
                  existing = undefined;
                  return await resolveStatus();
                }
              } else {
                if (
                  !existing ||
                  (existing.version === 2 &&
                    (existing.vaultId !== remote.vaultId ||
                      existing.keyVersion !== remote.keyVersion))
                ) {
                  if (existing?.version === 2 && (await inspectLocalVaultState(owner)).unsyncedCount > 0) {
                    return { error: pendingKeyRotationMessage };
                  }
                  remoteVaultAuthoritative = true;
                  const unwrappedKey = await unlockCloudVaultWithPassword({
                    owner,
                    vaultId: remote.vaultId,
                    keyVersion: remote.keyVersion,
                    keyEnvelope: remote.keyEnvelope,
                    password: request.password,
                    ...(rememberWrappingKey ? { rememberWrappingKey } : {}),
                    rememberSessionKey: makeSessionSealer(
                      owner,
                      remote.vaultId,
                      remote.keyVersion,
                    ),
                  });
                  if (
                    existing?.version === 2 &&
                    (existing.vaultId !== remote.vaultId ||
                      existing.keyVersion !== remote.keyVersion)
                  ) {
                    await purgeVaultForOwner(owner);
                  }
                  const cached = cloudEnvelopeFromMetadata(owner, remote, 0);
                  await saveNewVault(cached);
                  return await finishPasswordUnlock(unwrappedKey, cached);
                } else if (
                  existing.version === 2 &&
                  existing.issuer === owner.issuer &&
                  existing.subject === owner.subject &&
                  existing.vaultId === remote.vaultId &&
                  remote.revision > existing.revision
                ) {
                  existing = cloudEnvelopeFromMetadata(
                    owner,
                    remote,
                    existing.recordEncryptionCount ?? 0,
                  );
                  await replaceVault(existing);
                }
                if (
                  config.browserSignIn &&
                  existing.version === 2 &&
                  existing.issuer === owner.issuer &&
                  existing.subject === owner.subject &&
                  existing.vaultId === remote.vaultId &&
                  existing.revision === remote.revision &&
                  remote.browserSignInEligible &&
                  !remote.browserPublicKey
                ) {
                  legacyBrowserEnrollment = remote;
                }
              }
            }
          } catch (err) {
            if (
              page === popupPage &&
              config.browserSignIn &&
              !trustedBrowserEmail &&
              existing?.version !== 1 &&
              err instanceof EnrollmentError &&
              err.code === "browser_unregistered"
            ) {
              try {
                const enrolled = await cacheEnrolledBrowser(
                  accounts,
                  unlockSessionId,
                  request.password,
                  existing,
                  version,
                  rememberWrappingKey,
                );
                if (enrolled) {
                  pendingSessionSeal = enrolled.sessionSeal;
                  return await finishPasswordUnlock(
                    enrolled.key,
                    enrolled.cached,
                  );
                }
                return await resolveStatus();
              } catch (cause) {
                if (cause instanceof EnrollmentError) {
                  if (cause.code === "vault_not_found") {
                    return { error: cause.message, vaultNotFound: true };
                  }
                  throw cause;
                }
                return {
                  error:
                    "Couldn’t sign in on this browser. Open the vault to finish setup.",
                };
              }
            }
            if (
              page === popupPage &&
              err instanceof EnrollmentError &&
              err.code === "authenticator_required"
            )
              throw err;
            if (
              err instanceof EnrollmentError &&
              (err.code === "device_revoked" || err.message.includes("revoked"))
            ) {
              throw err;
            }
            if (!existing || remoteVaultAuthoritative || trustedBrowserEmail) {
              if (err instanceof EnrollmentError) throw err;
              return {
                error: remoteVaultAuthoritative
                  ? "Couldn’t unlock the vault. Check your master password."
                  : "Couldn’t unlock the synced vault. Check your master password and connection.",
              };
            }
          }
        }

        if (!existing) {
          return page === popupPage && config?.vaultApi
            ? { error: "Open the full vault to set up this account." }
            : await resolveStatus();
        }
        try {
          const key = await unlockVault(
            existing,
            request.password,
            rememberWrappingKey,
            makeSessionSealer(
              { issuer: existing.issuer, subject: existing.subject },
              existing.version === 2 ? existing.vaultId : LOCAL_V1_VAULT_ID,
              existing.version === 2 ? existing.keyVersion : 1,
            ),
          );
          if (version !== lockVersion) return await resolveStatus();
          if (
            legacyBrowserEnrollment &&
            unlockSessionId &&
            accounts &&
            existing.version === 2
          ) {
            const owner = {
              issuer: existing.issuer,
              subject: existing.subject,
            };
            try {
              const remote = legacyBrowserEnrollment;
              const { publicKey } = await browserEnrollmentMaterial(
                owner,
                remote.vaultId,
                remote.keyEnvelope,
                request.password,
              );
              if (version !== lockVersion) return await resolveStatus();
              const updated = await accounts.updateVaultKeyEnvelope(
                unlockSessionId,
                {
                  expectedRevision: remote.revision,
                  keyVersion: remote.keyVersion,
                  keyEnvelope: remote.keyEnvelope,
                  browserPublicKey: publicKey,
                },
              );
              if (version !== lockVersion) return await resolveStatus();
              existing = cloudEnvelopeFromMetadata(
                owner,
                updated,
                existing.recordEncryptionCount ?? 0,
              );
              await replaceVault(existing);
            } catch {
              // Offline or expired online sessions can still unlock the local vault.
            }
          }
          if (version !== lockVersion) return await resolveStatus();
          return await finishPasswordUnlock(key, existing);
        } catch {
          return {
            error: "Couldn’t unlock the vault. Check your master password.",
          };
        }
      });
    }

    if (request.action === "unlock-recovery") {
      return runExclusive(version, async () => {
        let secret: Uint8Array;
        try {
          secret = parseRecoveryKey(request.recoveryKey);
        } catch {
          return { error: "Enter a valid 52-character recovery key." };
        }
        try {
          const active = accounts ? await accounts.activeAccount() : null;
          if (accounts && !active) {
            if (unlocked) await lock();
            return { error: "Sign in to your account to unlock this vault." };
          }
          let existing = active
            ? await readVault(active.owner)
            : await readVault();
          if (!existing && config?.vaultApi && accounts && request.sessionId) {
            await requireActiveSession(request.sessionId);
            const owner = await accounts.ownerForSession(request.sessionId);
            const remote = await accounts.getVault(request.sessionId, () =>
              purgeRevokedVault(owner),
            );
            if (!remote) {
              return { error: "No synced vault exists for this account yet." };
            }
            if (!remote.recoveryEnvelope) {
              return {
                error: "No recovery key has been generated for this vault yet.",
              };
            }
            const sealer = createSessionSealer(
              owner,
              remote.vaultId,
              remote.keyVersion,
            );
            const key = await unlockCloudVaultWithRecoveryKey({
              owner,
              vaultId: remote.vaultId,
              keyVersion: remote.keyVersion,
              recoveryEnvelope: remote.recoveryEnvelope,
              recoveryKeyInput: request.recoveryKey,
              rememberSessionKey: sealer.sealer,
            });
            const cached = cloudEnvelopeFromMetadata(owner, remote, 0);
            await saveNewVault(cached);
            if (
              !(await setUnlockedFromEnvelope(
                key,
                cached,
                version,
                undefined,
                sealer.read(),
              ))
            )
              return await resolveStatus();
            await accounts
              .consumeFreshSignIn(request.sessionId)
              .catch(() => {});
            await syncAccountEmailForOwner(owner, request.sessionId);
            return unlockedStatus();
          }

          if (!existing || existing.version !== 2) {
            return {
              error: "Recovery key unlock requires a synced vault envelope.",
            };
          }

          if (config?.vaultApi && accounts && request.sessionId) {
            const owner = {
              issuer: existing.issuer,
              subject: existing.subject,
            };
            try {
              const sessionOwner = await accounts.ownerForSession(
                request.sessionId,
              );
              if (
                sessionOwner.issuer === owner.issuer &&
                sessionOwner.subject === owner.subject
              ) {
                const remote = await accounts.getVault(request.sessionId, () =>
                  purgeRevokedVault(owner),
                );
                if (!remote) {
                  await purgeVaultForOwner(owner);
                  return {
                    error: "No synced vault exists for this account yet.",
                  };
                }
                if (
                  remote.vaultId !== existing.vaultId ||
                  remote.keyVersion !== existing.keyVersion
                ) {
                  if ((await inspectLocalVaultState(owner)).unsyncedCount > 0) {
                    return { error: pendingKeyRotationMessage };
                  }
                  if (!remote.recoveryEnvelope) {
                    return {
                      error:
                        "No recovery key has been generated for this vault yet.",
                    };
                  }
                  const sealer = createSessionSealer(
                    owner,
                    remote.vaultId,
                    remote.keyVersion,
                  );
                  const key = await unlockCloudVaultWithRecoveryKey({
                    owner,
                    vaultId: remote.vaultId,
                    keyVersion: remote.keyVersion,
                    recoveryEnvelope: remote.recoveryEnvelope,
                    recoveryKeyInput: request.recoveryKey,
                    rememberSessionKey: sealer.sealer,
                  });
                  await purgeVaultForOwner(owner);
                  const cached = cloudEnvelopeFromMetadata(owner, remote, 0);
                  await saveNewVault(cached);
                  if (
                    !(await setUnlockedFromEnvelope(
                      key,
                      cached,
                      version,
                      undefined,
                      sealer.read(),
                    ))
                  )
                    return await resolveStatus();
                  await accounts
                    .consumeFreshSignIn(request.sessionId)
                    .catch(() => {});
                  await syncAccountEmailForOwner(owner, request.sessionId);
                  return unlockedStatus();
                }
                if (
                  remote.vaultId === existing.vaultId &&
                  remote.revision > existing.revision
                ) {
                  existing = cloudEnvelopeFromMetadata(
                    owner,
                    remote,
                    existing.recordEncryptionCount ?? 0,
                  );
                  await replaceVault(existing);
                }
              }
            } catch (error) {
              if (
                error instanceof EnrollmentError &&
                error.code === "device_revoked"
              )
                throw error;
              /* Allow offline recovery-key unlock using local recoveryEnvelope */
            }
          }
          if (version !== lockVersion) return await resolveStatus();

          if (!existing.recoveryEnvelope) {
            return {
              error: "No recovery key has been generated for this vault yet.",
            };
          }
          const owner = { issuer: existing.issuer, subject: existing.subject };
          const sealer = createSessionSealer(
            owner,
            existing.vaultId,
            existing.keyVersion,
          );
          const key = await unlockCloudVaultWithRecoveryKey({
            owner,
            vaultId: existing.vaultId,
            keyVersion: existing.keyVersion,
            recoveryEnvelope: existing.recoveryEnvelope,
            recoveryKeyInput: request.recoveryKey,
            rememberSessionKey: sealer.sealer,
          });
          if (
            !(await setUnlockedFromEnvelope(
              key,
              existing,
              version,
              undefined,
              sealer.read(),
            ))
          )
            return await resolveStatus();
          if (request.sessionId) {
            await accounts
              ?.consumeFreshSignIn(request.sessionId)
              .catch(() => {});
            await syncAccountEmailForOwner(
              { issuer: existing.issuer, subject: existing.subject },
              request.sessionId,
            );
          }
          return unlockedStatus();
        } catch (error) {
          if (error instanceof EnrollmentError) throw error;
          return {
            error:
              "Couldn’t unlock with that recovery key. Check that all 52 characters match.",
          };
        } finally {
          secret.fill(0);
        }
      });
    }

    if (request.action === "recover-device") {
      if (!config?.vaultApi || !accounts) {
        return { error: "Recovery enrollment is unavailable." };
      }
      return runExclusive(version, async () => {
        let secret: Uint8Array;
        try {
          secret = parseRecoveryKey(request.recoveryKey);
        } catch {
          return { error: "Enter a valid 52-character recovery key." };
        }
        try {
          await requireActiveSession(request.sessionId);
          const result = await accounts.recoverVaultDevice(
            request.sessionId,
            secret,
            request.totpCode,
          );
          if (!result.vault.recoveryEnvelope) {
            return {
              error: "No recovery key has been generated for this vault yet.",
            };
          }
          const sealer = createSessionSealer(
            result.owner,
            result.vault.vaultId,
            result.vault.keyVersion,
          );
          const key = await unlockCloudVaultWithRecoveryKey({
            owner: result.owner,
            vaultId: result.vault.vaultId,
            keyVersion: result.vault.keyVersion,
            recoveryEnvelope: result.vault.recoveryEnvelope,
            recoveryKeyInput: request.recoveryKey,
            rememberSessionKey: sealer.sealer,
          });
          const existing = await readVault(result.owner);
          if (existing?.version === 2) await prepareRotatedVaultCache(existing, result.vault);
          const recordCount =
            existing?.version === 2 &&
            existing.issuer === result.owner.issuer &&
            existing.subject === result.owner.subject &&
            existing.vaultId === result.vault.vaultId &&
            existing.keyVersion === result.vault.keyVersion
              ? (existing.recordEncryptionCount ?? 0)
              : 0;
          const cached = cloudEnvelopeFromMetadata(
            result.owner,
            result.vault,
            recordCount,
          );
          await replaceVault(cached);
          if (
            !(await setUnlockedFromEnvelope(
              key,
              cached,
              version,
              undefined,
              sealer.read(),
            ))
          )
            return await resolveStatus();
          await accounts.consumeFreshSignIn(request.sessionId).catch(() => {});
          await syncAccountEmailForOwner(result.owner, request.sessionId);
          return unlockedStatus();
        } finally {
          secret.fill(0);
        }
      });
    }

    if (request.action === "change-password") {
      if (!validMasterPassword(request.currentPassword)) {
        return { error: "Enter your current master password." };
      }
      const strengthCheck = validateMasterPasswordStrength(request.newPassword);
      if (!strengthCheck.ok) {
        return { error: strengthCheck.message };
      }
      return runExclusive(version, async () => {
        if (!unlocked || unlocked.expiresAt <= Date.now()) {
          return { error: "Unlock your vault before changing the password." };
        }
        const existing = await readVault(unlocked.owner);
        if (!existing) {
          return { error: "Set up a vault before changing the password." };
        }
        if (existing.version === 1) {
          if (accounts && request.sessionId) {
            await requireActiveSession(request.sessionId);
          }
          let nextLocalV1;
          try {
            nextLocalV1 = await rewrapLocalVaultPassword({
              envelope: existing,
              currentPassword: request.currentPassword,
              newPassword: request.newPassword,
            });
          } catch {
            return { error: "Current master password didn’t match." };
          }
          if (version !== lockVersion || !unlocked) return await resolveStatus();
          if (unlocked.remembered) {
            await writeRememberedUnlock().catch(() => {});
          }
          await replaceVault({ ...nextLocalV1, localPasswordChangedAt: Date.now() });
          unlocked.remembered = false;
          resetLockTimer(true);
          return unlockedStatus();
        }
        if (!config?.vaultApi || !accounts || !request.sessionId) {
          return {
            error: "Synced master password change requires the vault API.",
          };
        }
        await requireActiveSession(request.sessionId);
        const remote =
          (await accounts.getVault(request.sessionId)) ??
          cloudMetadataFromLocal(existing);
        if (remote.vaultId !== existing.vaultId || remote.keyVersion !== existing.keyVersion) {
          return {
            error: (await inspectLocalVaultState(existing)).unsyncedCount > 0
              ? pendingKeyRotationMessage
              : "The vault encryption key changed. Reopen the vault before changing your password.",
          };
        }
        let newKeyEnvelope;
        try {
          newKeyEnvelope = await rewrapCloudVaultPassword({
            owner: { issuer: existing.issuer, subject: existing.subject },
            vaultId: remote.vaultId,
            keyVersion: remote.keyVersion,
            currentEnvelope: remote.keyEnvelope,
            currentPassword: request.currentPassword,
            newPassword: request.newPassword,
          });
        } catch {
          return { error: "Current master password didn’t match." };
        }
        const owner = { issuer: existing.issuer, subject: existing.subject };
        const browserPublicKey = config.browserSignIn
          ? (await browserEnrollmentMaterial(
              owner,
              remote.vaultId,
              newKeyEnvelope,
              request.newPassword,
            )).publicKey
          : undefined;
        let passwordProof: string | undefined;
        if (browserPublicKey && remote.passwordChangeProofSupported) {
          const { signingKey } = await browserEnrollmentMaterial(
            owner,
            remote.vaultId,
            remote.keyEnvelope,
            request.currentPassword,
          );
          passwordProof = toBase64Url(
            new Uint8Array(
              await crypto.subtle.sign(
                "Ed25519",
                signingKey,
                passwordChangeMessage(
                  owner,
                  remote.vaultId,
                  remote.revision,
                  remote.keyVersion,
                  newKeyEnvelope,
                  browserPublicKey,
                ),
              ),
            ),
          );
        }
        if (version !== lockVersion || !unlocked || unlocked.expiresAt <= Date.now())
          return await resolveStatus();
        const updated = await accounts.updateVaultKeyEnvelope(request.sessionId, {
          expectedRevision: remote.revision,
          keyVersion: remote.keyVersion,
          keyEnvelope: newKeyEnvelope,
          ...(browserPublicKey ? { browserPublicKey } : {}),
          ...(passwordProof ? { passwordProof } : {}),
        });
        const nextLocal = cloudEnvelopeFromMetadata(
          { issuer: existing.issuer, subject: existing.subject },
          updated,
          existing.recordEncryptionCount ?? 0,
        );
        await replaceVault(nextLocal);
        if (version !== lockVersion || !unlocked) return await resolveStatus();
        if (unlocked.remembered) {
          await writeRememberedUnlock().catch(() => {});
        }
        unlocked.remembered = false;
        unlocked.revision = updated.revision;
        unlocked.hasRecoveryKey = Boolean(
          updated.recoveryEnvelope && updated.recoveryPublicKey,
        );
        resetLockTimer(true);
        return unlockedStatus();
      });
    }

    if (request.action === "rotate-key") {
      if (!config?.vaultApi || !accounts) {
        return {
          error: "Vault encryption key rotation requires the vault API.",
        };
      }
      if (!validMasterPassword(request.currentPassword)) {
        return { error: "Enter your current master password." };
      }
      if (request.newPassword !== undefined) {
        const strengthCheck = validateMasterPasswordStrength(
          request.newPassword,
        );
        if (!strengthCheck.ok) {
          return { error: strengthCheck.message };
        }
      }
      return runExclusive(version, async () => {
        const activeVault = unlocked;
        const isActive = () =>
          activeVault &&
          unlocked === activeVault &&
          activeVault.expiresAt > Date.now();
        if (!activeVault || !isActive()) {
          return {
            error: "Unlock your vault before rotating encryption keys.",
          };
        }
        await requireActiveSession(request.sessionId);
        const existing = await readVault(activeVault.owner);
        if (!existing || existing.version !== 2) {
          return {
            error:
              "Upgrade to a synced cloud vault before rotating encryption keys.",
          };
        }
        const owner = { issuer: existing.issuer, subject: existing.subject };
        const onRevoked = () => purgeRevokedVault(owner);

        let snapshot: Awaited<ReturnType<typeof readVaultRotationSnapshot>>;
        if (config.vaultSync) {
          if (!(await syncDomain.abortAndWaitForIdle())) {
            return {
              error: "Sync is currently busy. Try again in a moment.",
            };
          }
          const preConflicts = await syncConflicts(activeVault);
          if (preConflicts.blocked || preConflicts.conflicts.length > 0) {
            return {
              error:
                "Resolve sync conflicts before rotating the vault encryption key.",
            };
          }
          let pulledOrChanged = false;
          try {
            await syncDomain.runExclusiveSync(async (signal) => {
              // Pull again after the final push so the cursor covers acknowledged writes.
              for (let attempt = 0; attempt < 6; attempt++) {
                const more = await synchronizeVault(
                  activeVault,
                  async (input) =>
                    await accounts!.syncRequest(
                      request.sessionId,
                      owner,
                      input,
                      onRevoked,
                      signal,
                    ),
                  () => Boolean(isActive()),
                  () => {
                    pulledOrChanged = true;
                  },
                );
                snapshot = await readVaultRotationSnapshot(activeVault);
                if (!more && snapshot) break;
              }
            });
          } catch (err) {
            const msg =
              err instanceof Error && err.message
                ? err.message
                : "Couldn’t sync your credentials before key rotation.";
            return { error: msg };
          } finally {
            if (pulledOrChanged) invalidateDecryptedCache();
          }
          if (!isActive()) return await resolveStatus();
          if (!snapshot) {
            return {
              error:
                "Finish syncing and resolve conflicts before rotating the vault encryption key.",
            };
          }
        }

        const remote = await accounts.getVault(request.sessionId, onRevoked);
        if (
          !remote ||
          remote.vaultId !== existing.vaultId ||
          remote.keyVersion !== existing.keyVersion
        ) {
          return {
            error: "The cloud vault key changed. Unlock the vault again.",
          };
        }
        const sourceRecords = snapshot?.records ?? await listEncryptedRecords(activeVault.owner);
        if (!snapshot && sourceRecords.length) {
          return { error: "Sync the vault before rotating its encryption key." };
        }
        const items = await Promise.all(sourceRecords.map(async (record) => ({
          itemId: record.itemId,
          revision: record.revision,
          plaintext: await decryptStoredItem(activeVault, record),
        })));
        if (!isActive()) return await resolveStatus();

        const nextKeyVersion = remote.keyVersion + 1;
        const sealer = createSessionSealer(
          owner,
          remote.vaultId,
          nextKeyVersion,
        );
        let rotated;
        try {
          rotated = await rotateCloudVaultKeyMaterial({
            owner,
            vaultId: remote.vaultId,
            currentKeyVersion: remote.keyVersion,
            nextKeyVersion,
            currentEnvelope: remote.keyEnvelope,
            currentPassword: request.currentPassword,
            ...(request.newPassword !== undefined
              ? { newPassword: request.newPassword }
              : {}),
            generateRecovery: Boolean(
              remote.recoveryEnvelope && remote.recoveryPublicKey,
            ),
            items,
            rememberSessionKey: sealer.sealer,
          });
        } catch {
          return { error: "Current master password didn’t match." };
        }
        if (!isActive()) return await resolveStatus();

        const rotationId = crypto.randomUUID().replaceAll("-", "");
        for (let i = 0; i < rotated.encryptedItems.length; i += 20) {
          const batch = rotated.encryptedItems.slice(i, i + 20);
          await accounts.rotateVaultKeyStage(
            request.sessionId,
            {
              expectedRevision: remote.revision,
              keyVersion: nextKeyVersion,
              rotationId,
              ...(snapshot ? { sourceCursor: snapshot.cursor } : {}),
              items: batch,
            },
            onRevoked,
          );
          if (!isActive()) return await resolveStatus();
        }

        const passwordForEnrollment =
          request.newPassword ?? request.currentPassword;
        const browserPublicKey = config.browserSignIn
          ? (
              await browserEnrollmentMaterial(
                owner,
                remote.vaultId,
                rotated.keyEnvelope,
                passwordForEnrollment,
              )
            ).publicKey
          : undefined;

        const updatedVault = await accounts.rotateVaultKeyCommit(
          request.sessionId,
          {
            expectedRevision: remote.revision,
            keyVersion: nextKeyVersion,
            rotationId,
            ...(snapshot ? { sourceCursor: snapshot.cursor } : {}),
            itemCount: rotated.encryptedItems.length,
            keyEnvelope: rotated.keyEnvelope,
            ...(rotated.recoveryEnvelope && rotated.recoveryPublicKey
              ? {
                  recoveryEnvelope: rotated.recoveryEnvelope,
                  recoveryPublicKey: rotated.recoveryPublicKey,
                }
              : remote.recoveryEnvelope
                ? { disableRecovery: true as const }
                : {}),
            ...(browserPublicKey ? { browserPublicKey } : {}),
          },
          onRevoked,
        );
        const ownerKey = ownerStorageKey(owner);
        const updatedAtByItem = new Map(
          items.map((item) => [item.itemId, item.plaintext.updatedAt]),
        );
        const rotatedStoredRecords: StoredEncryptedRecord[] =
          rotated.encryptedItems.map((entry) => ({
            ownerKey,
            itemId: entry.itemId,
            revision: entry.clientRevision,
            keyVersion: nextKeyVersion,
            updatedAt:
              updatedAtByItem.get(entry.itemId) ?? new Date().toISOString(),
            ciphertextBytes: entry.envelope.ciphertext.length,
            envelope: entry.envelope,
          }));
        const nextLocal = cloudEnvelopeFromMetadata(
          owner,
          updatedVault,
          rotated.encryptedItems.length,
        );
        const previousUnlockedKey =
          unlocked?.owner.subject === owner.subject &&
          unlocked.owner.issuer === owner.issuer &&
          unlocked.keyVersion === remote.keyVersion
            ? unlocked.key
            : undefined;
        await commitVaultKeyRotation(
          existing,
          nextLocal,
          rotatedStoredRecords,
        );
        if (previousUnlockedKey) {
          const migratedSharing = await migrateSharingStateOnVaultKeyRotation({
            previousVaultKey: previousUnlockedKey,
            nextVaultKey: rotated.vaultKey,
            owner,
            vaultId: remote.vaultId,
            previousKeyVersion: remote.keyVersion,
            nextKeyVersion,
          }).catch(() => null);
          if (migratedSharing) {
            await accounts
              .withVaultApi(
                request.sessionId,
                (api) => api.putSharingIdentity(migratedSharing),
                onRevoked,
              )
              .catch(() => {});
          }
        }
        if (
          !(await setUnlockedFromEnvelope(
            rotated.vaultKey,
            nextLocal,
            version,
            undefined,
            sealer.read(),
          ))
        ) {
          return await resolveStatus();
        }
        return {
          ...unlockedStatus(),
          ...(rotated.recoveryKeyFormatted
            ? { recoveryKeyFormatted: rotated.recoveryKeyFormatted }
            : {}),
        };
      });
    }

    if (request.action === "rotate-recovery") {
      if (!config?.vaultApi || !accounts) {
        return { error: "Recovery key generation requires the vault API." };
      }
      if (!validMasterPassword(request.password)) {
        return {
          error: "Enter your master password to generate a recovery key.",
        };
      }
      return runExclusive(version, async () => {
        const vault = unlocked;
        const isActive = () =>
          vault && unlocked === vault && vault.expiresAt > Date.now();
        if (!vault || !isActive()) {
          return { error: "Unlock your vault first." };
        }
        const session = await accounts.current();
        if (
          !session ||
          (request.sessionId && request.sessionId !== session.sessionId)
        ) {
          return {
            error:
              "Your online session ended. Reconnect your account to save this change.",
          };
        }
        const { sessionId } = session;
        const existing = await readVault(vault.owner);
        if (!existing || existing.version !== 2) {
          return { error: "Upgrade to a synced cloud vault first." };
        }
        const owner = await accounts.ownerForSession(sessionId);
        if (
          owner.issuer !== existing.issuer ||
          owner.subject !== existing.subject
        ) {
          return {
            error:
              "Sign in to this vault’s account to update its recovery key.",
          };
        }
        const onRevoked = () => purgeRevokedVault(owner);
        const remote =
          (await accounts.getVault(sessionId, onRevoked)) ??
          cloudMetadataFromLocal(existing);
        if (
          remote.vaultId !== vault.vaultId ||
          remote.keyVersion !== vault.keyVersion
        ) {
          return {
            error: "The cloud vault key changed. Unlock the vault again.",
          };
        }
        if (request.expectedRevision !== remote.revision) {
          return {
            error: "The cloud vault changed. Reload the vault and start again.",
          };
        }
        let rotated:
          Awaited<ReturnType<typeof rotateCloudRecoveryMaterial>> | undefined;
        try {
          if ("disable" in request) {
            await unlockCloudVaultWithPassword({
              owner,
              vaultId: remote.vaultId,
              keyVersion: remote.keyVersion,
              keyEnvelope: remote.keyEnvelope,
              password: request.password,
            });
          } else {
            rotated = await rotateCloudRecoveryMaterial({
              owner,
              vaultId: remote.vaultId,
              keyVersion: remote.keyVersion,
              currentEnvelope: remote.keyEnvelope,
              password: request.password,
              recoveryKey: request.recoveryKey,
            });
          }
        } catch {
          return { error: "Master password didn’t match." };
        }
        if (!isActive()) return await resolveStatus();
        let passwordProof: string | undefined;
        if (remote.passwordChangeProofSupported) {
          const { signingKey } = await browserEnrollmentMaterial(
            owner,
            remote.vaultId,
            remote.keyEnvelope,
            request.password,
          );
          passwordProof = toBase64Url(
            new Uint8Array(
              await crypto.subtle.sign(
                "Ed25519",
                signingKey,
                recoveryEnvelopeChangeMessage(
                  owner,
                  remote.vaultId,
                  remote.revision,
                  rotated
                    ? {
                        recoveryEnvelope: rotated.recoveryEnvelope,
                        recoveryPublicKey: rotated.recoveryPublicKey,
                      }
                    : { disable: true },
                ),
              ),
            ),
          );
        }
        if (!isActive()) return await resolveStatus();
        let updated: CloudVaultMetadata;
        try {
          updated = await accounts.rotateVaultRecovery(
            sessionId,
            {
              expectedRevision: remote.revision,
              ...(passwordProof ? { passwordProof } : {}),
              ...(rotated
                ? {
                    recoveryEnvelope: rotated.recoveryEnvelope,
                    recoveryPublicKey: rotated.recoveryPublicKey,
                  }
                : { disable: true as const }),
            },
            onRevoked,
          );
        } catch (err) {
          if (
            err instanceof EnrollmentError &&
            err.code === "vault_revision_conflict"
          ) {
            const latest = await accounts
              .getVault(sessionId, onRevoked)
              .catch(() => null);
            if (
              latest &&
              latest.vaultId === existing.vaultId &&
              latest.keyVersion === existing.keyVersion &&
              latest.revision > existing.revision
            ) {
              await replaceVault(
                cloudEnvelopeFromMetadata(
                  { issuer: existing.issuer, subject: existing.subject },
                  latest,
                  existing.recordEncryptionCount ?? 0,
                ),
              );
              if (isActive()) {
                vault.revision = latest.revision;
                vault.hasRecoveryKey = Boolean(
                  latest.recoveryEnvelope && latest.recoveryPublicKey,
                );
              }
            }
          }
          throw err;
        }
        const nextLocal = cloudEnvelopeFromMetadata(
          { issuer: existing.issuer, subject: existing.subject },
          updated,
          existing.recordEncryptionCount ?? 0,
        );
        if (version !== lockVersion) return await resolveStatus();
        await replaceVault(nextLocal);
        if (!isActive()) return await resolveStatus();
        vault.revision = updated.revision;
        vault.hasRecoveryKey = Boolean(
          updated.recoveryEnvelope && updated.recoveryPublicKey,
        );
        resetLockTimer();
        return unlockedStatus();
      });
    }

    if (request.action === "refresh-vault") {
      if (!unlocked || unlocked.expiresAt <= Date.now()) {
        if (unlocked) await lock();
        return await resolveStatus();
      }
      if (!config?.vaultApi || !accounts || unlocked.vaultMode !== "cloud") {
        return unlockedStatus();
      }
      return runExclusive(version, async () => {
        if (!unlocked || unlocked.expiresAt <= Date.now()) {
          return await resolveStatus();
        }
        try {
          const current = await accounts.current();
          if (current?.sessionId !== request.sessionId) {
            return unlockedStatus();
          }
          const existing = await readVault(unlocked.owner);
          if (!existing || existing.version !== 2) {
            return unlockedStatus();
          }
          const sessionOwner = await accounts.ownerForSession(
            request.sessionId,
          );
          if (ownerStorageKey(sessionOwner) !== ownerStorageKey(existing))
            return await resolveStatus();
          if (current.email) {
            await writeVaultAccountEmail(existing, current.email).catch(
              () => {},
            );
            unlocked.email = current.email;
          }
          const remote = await accounts.getVault(request.sessionId, () =>
            purgeRevokedVault(existing),
          );
          if (!remote) {
            await purgeRevokedVault(existing);
            return await resolveStatus();
          }
          if (
            remote.vaultId !== existing.vaultId ||
            remote.keyVersion !== existing.keyVersion
          ) {
            if ((await inspectLocalVaultState(existing)).unsyncedCount > 0) {
              syncDomain.setSyncMessage(pendingKeyRotationMessage);
              notifySync();
              return { error: pendingKeyRotationMessage };
            }
            await lock();
            await purgeVaultForOwner(existing);
            if (remote.vaultId === existing.vaultId) {
              await saveNewVault(
                cloudEnvelopeFromMetadata(
                  { issuer: existing.issuer, subject: existing.subject },
                  remote,
                  0,
                ),
              );
            }
            return await resolveStatus();
          }
          if (remote.revision > existing.revision) {
            const updated = cloudEnvelopeFromMetadata(
              { issuer: existing.issuer, subject: existing.subject },
              remote,
              existing.recordEncryptionCount ?? 0,
            );
            await replaceVault(updated);
            unlocked.revision = updated.revision;
            unlocked.hasRecoveryKey = Boolean(
              updated.recoveryEnvelope && updated.recoveryPublicKey,
            );
          }
        } catch {
          // Offline or transient errors keep the cached vault status intact.
        }
        return await resolveStatus();
      });
    }

    if (request.action === "sync-email") {
      if (!unlocked || unlocked.expiresAt <= Date.now()) {
        if (unlocked) await lock();
        return await resolveStatus();
      }
      await syncAccountEmailForOwner(unlocked.owner, request.sessionId);
      return await resolveStatus();
    }

    // All credential record and backup operations require an actively unlocked vault key.
    if (!unlocked || unlocked.expiresAt <= Date.now()) {
      if (unlocked) await lock();
      return await resolveStatus();
    }

    const activeVault = unlocked;
    const vaultActive = () =>
      version === lockVersion && unlocked === activeVault && activeVault.expiresAt > Date.now();
    const historyScope = [
      activeVault.key,
      ownerStorageKey(activeVault.owner),
      activeVault.vaultId,
      activeVault.keyVersion,
    ] as const;
    if (request.action === "list-all-password-history") {
      if (page !== vaultPage) return { error: "Open the vault to view history." };
      return runExclusive(version, async () => {
        if (!vaultActive()) return await resolveStatus();
        const [cache, rows] = await Promise.all([
          ensureDecryptedCache(activeVault),
          listAllPasswordHistory(...historyScope),
        ]);
        if (!vaultActive()) return await resolveStatus();
        const entries: Array<{
          kind: "modified" | "unsaved";
          password: string;
          itemId?: string;
          title: string;
          subtitle: string;
          url?: string;
          modifiedAt?: string;
        }> = [];
        const localByItemId = new Map<string, string[]>();
        let localUnsaved: string[] = [];
        for (const row of rows) {
          if (row.itemId) {
            localByItemId.set(
              row.itemId,
              mergePasswordHistory(
                localByItemId.get(row.itemId),
                row.passwords,
                MAX_ITEM_PASSWORD_HISTORY,
              ),
            );
          } else {
            localUnsaved = mergePasswordHistory(
              localUnsaved,
              row.passwords,
              MAX_GENERATED_PASSWORD_HISTORY,
            );
          }
        }
        for (const item of cache.items) {
          const passwords = mergePasswordHistory(
            item.plaintext.passwordHistory,
            localByItemId.get(item.itemId),
            MAX_ITEM_PASSWORD_HISTORY,
          );
          if (!passwords.length) continue;
          const subtitle =
            credentialLoginIdentifier(item.plaintext) ||
            parseUrlInfo(item.plaintext.url).displayLabel ||
            "";
          for (const password of passwords) {
            entries.push({
              kind: "modified",
              password,
              itemId: item.itemId,
              title: item.plaintext.title || "Untitled login",
              subtitle,
              url: item.plaintext.url,
              modifiedAt:
                item.plaintext.passwordChangedAt ?? item.plaintext.updatedAt,
            });
          }
        }
        const settingsEntry = cache.allItems.find((entry) =>
          isVaultSettingsRecord(entry.plaintext),
        );
        const syncedUnsaved =
          settingsEntry && isVaultSettingsRecord(settingsEntry.plaintext)
            ? settingsEntry.plaintext.generatedPasswords
            : undefined;
        const unsavedPasswords = mergePasswordHistory(
          syncedUnsaved,
          localUnsaved,
          MAX_GENERATED_PASSWORD_HISTORY,
        );
        for (const password of unsavedPasswords) {
          entries.push({
            kind: "unsaved",
            password,
            title: "Generated password",
            subtitle: "No username or website saved.",
          });
        }
        entries.sort((a, b) => {
          const ta = a.modifiedAt ? Date.parse(a.modifiedAt) || 0 : 0;
          const tb = b.modifiedAt ? Date.parse(b.modifiedAt) || 0 : 0;
          if (ta !== tb) return tb - ta;
          if (a.kind !== b.kind) return a.kind === "modified" ? -1 : 1;
          return 0;
        });
        resetLockTimer();
        return { allPasswordHistory: entries };
      });
    }
    if (request.action === "password-history") {
      if (request.itemId && page !== vaultPage)
        return { error: "Open the login in your vault." };
      if (!request.itemId) {
        const result = generatorHistoryQueue.then(async () => {
          if (version !== lockVersion || !vaultActive())
            return await resolveStatus();
          const history = await recordSyncedGeneratedPassword(
            activeVault,
            request.generated,
          );
          return version === lockVersion && vaultActive()
            ? { passwordHistory: history }
            : await resolveStatus();
        });
        generatorHistoryQueue = result.then(
          () => {},
          () => {},
        );
        return result;
      }
      return runExclusive(version, async () => {
        if (!vaultActive()) return await resolveStatus();
        const cache = await ensureDecryptedCache(activeVault);
        const item = cache.byId.get(request.itemId!);
        if (!item) return { error: "Login not found." };
        const localHistory = await passwordHistory(
          ...historyScope,
          request.itemId,
          request.generated,
        );
        const history = mergePasswordHistory(
          item.plaintext.passwordHistory,
          localHistory,
          MAX_ITEM_PASSWORD_HISTORY,
        );
        return vaultActive()
          ? { passwordHistory: history }
          : await resolveStatus();
      });
    }
    const recordVault = {
      owner: activeVault.owner,
      vaultId:
        activeVault.vaultMode === "cloud" ? activeVault.vaultId : undefined,
      keyVersion: activeVault.keyVersion,
    };
    const vaultActionCtx: UnlockedVaultActionContext = {
      activeVault,
      version,
      vaultActive,
      recordVault,
      historyScope,
      featureFlags: resolveVaultFeatureFlags(config),
      config,
      accounts,
      runExclusive,
      decryptStoredItem,
      ensureDecryptedCache,
      upsertCachedItem,
      invalidateDecryptedCache,
      resetLockTimer,
      syncSessionUnlockState,
      purgeRevokedVault,
      notifySync,
      scheduleSync,
      flushSyncNow,
      recordUsage: recordAndSyncItemUsage,
      secureNotesEnabled,
    };

    const inlineVaultResult = await inlineAutofillDomain.handleVaultAction(
      request,
      vaultActionCtx,
    );
    if (inlineVaultResult) return inlineVaultResult;

    if (request.action === "fill-personal-info") {
      return runExclusive(version, async () => {
        const cache = await ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };
        const rec = cache.allItems.find(
          (entry) =>
            entry.itemId === request.itemId &&
            entry.editToken === request.editToken,
        );
        if (
          !rec ||
          rec.plaintext.schema !== 2 ||
          (rec.plaintext.type !== "PERSONAL_IDENTITY" &&
            rec.plaintext.type !== "ADDRESS") ||
          rec.plaintext.trashedAt
        ) {
          return { error: "Selected profile or address is no longer available." };
        }
        const p = rec.plaintext;
        const payload =
          p.type === "PERSONAL_IDENTITY"
            ? {
                fullName:
                  p.displayName ||
                  [p.firstName, p.middleName, p.lastName]
                    .filter(Boolean)
                    .join(" "),
                firstName: p.firstName,
                middleName: p.middleName,
                lastName: p.lastName,
                email: p.emails[0],
                phone: p.phones[0],
                company: p.company,
                jobTitle: p.jobTitle,
                streetLine1:
                  p.profileType === "business"
                    ? p.officeAddress || p.residentialAddress
                    : p.residentialAddress || p.officeAddress,
                city: p.city,
                state: p.state,
                postalCode: p.postalCode,
                country: p.country,
                dateOfBirth: p.dateOfBirth,
              }
            : {
                fullName: p.recipientName,
                streetLine1: p.streetLine1,
                streetLine2: p.streetLine2,
                city: p.city,
                state: p.state,
                postalCode: p.postalCode,
                country: p.country,
                phone: p.phone,
              };
        const filledFields = await fillPersonalInfoOnTab(
          request.origin,
          request.formSignature,
          payload,
        ).catch(() => 0);
        if (!vaultActive()) return { state: "locked" };
        if (filledFields === 0) {
          return {
            error:
              "Couldn’t fill the form. Refresh the page and approve autofill again.",
          };
        }
        await recordAndSyncItemUsage(
          activeVault,
          rec.itemId,
          "autofill_identity",
        ).catch(() => {});
        resetLockTimer();
        return { formFilled: true, filledFields };
      });
    }

    if (request.action === "fill-totp") {
      return runExclusive(version, async () => {
        const cache = await ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };
        const rec = cache.byId.get(request.itemId);
        if (
          !rec ||
          rec.editToken !== request.editToken ||
          !rec.plaintext.totp ||
          !matchCredentialsByOrigin([rec], request.origin).length
        ) {
          return { error: "Selected authenticator code is no longer available." };
        }
        const generated = await generateTotp(rec.plaintext.totp);
        if (!generated) {
          return { error: "Couldn’t generate a verification code." };
        }
        const filledFields = await fillTotpOnTab(
          request.origin,
          request.formSignature,
          generated.code,
        ).catch(() => 0);
        if (!vaultActive()) return { state: "locked" };
        if (filledFields === 0) {
          return {
            error:
              "Couldn’t fill the verification code. Refresh the page and try again.",
          };
        }
        await recordAndSyncItemUsage(
          activeVault,
          rec.itemId,
          "autofill_totp",
        ).catch(() => {});
        resetLockTimer();
        return { formFilled: true, filledFields };
      });
    }

    if (request.action === "record-item-usage") {
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        const cache = await ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };
        const exists = cache.allItems.some(
          (entry) =>
            entry.itemId === request.itemId &&
            isVaultItemRecord(entry.plaintext),
        );
        if (!exists) return { error: "Item not found." };
        const recorded = await recordAndSyncItemUsage(
          activeVault,
          request.itemId,
          request.event,
        );
        resetLockTimer();
        return { usageRecorded: true, lastUsedAt: recorded.lastUsedAt };
      });
    }

    if (request.action === "item-history") {
      if (page !== vaultPage) return { error: "Open the item in your vault." };
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        const cache = await ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };
        const exists = cache.allItems.some(
          (entry) =>
            entry.itemId === request.itemId &&
            isVaultItemRecord(entry.plaintext),
        );
        if (!exists) return { error: "Item not found." };
        const itemRevisions = await readItemRevisions(
          ...historyScope,
          request.itemId,
        ).catch(() => []);
        if (!vaultActive()) return { state: "locked" };
        resetLockTimer();
        return { itemRevisions };
      });
    }

    if (request.action === "delete-item-revision") {
      if (page !== vaultPage) return { error: "Open the item in your vault." };
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        if (request.revisionId) {
          const itemRevisions = await deleteItemRevisionEntry(
            ...historyScope,
            request.itemId,
            request.revisionId,
          );
          resetLockTimer();
          return { itemRevisions };
        }
        await deleteItemHistory(ownerStorageKey(activeVault.owner), {
          vaultId: activeVault.vaultId,
          keyVersion: activeVault.keyVersion,
          itemId: request.itemId,
        });
        await deletePasswordHistory(ownerStorageKey(activeVault.owner), {
          vaultId: activeVault.vaultId,
          keyVersion: activeVault.keyVersion,
          itemId: request.itemId,
        }).catch(() => {});
        resetLockTimer();
        return { itemRevisions: [] };
      });
    }

    if (request.action === "clear-all-item-history") {
      if (page !== vaultPage) return { error: "Open Settings in your vault." };
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        await deleteItemHistory(ownerStorageKey(activeVault.owner));
        await deletePasswordHistory(ownerStorageKey(activeVault.owner)).catch(
          () => {},
        );
        await updateSyncedVaultSettings(activeVault, (existing, now) => {
          if (!existing?.generatedPasswords?.length) return undefined;
          return {
            schema: 2,
            type: "VAULT_SETTINGS",
            ...(existing.preferences ? { preferences: existing.preferences } : {}),
            createdAt: existing.createdAt,
            updatedAt: now,
          };
        }).catch(() => {});
        resetLockTimer();
        return { historyCleared: true };
      });
    }

    if (request.action === "restore-item-revision") {
      if (page !== vaultPage) return { error: "Open the item in your vault." };
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        const record = await readEncryptedRecord(
          activeVault.owner,
          request.itemId,
        );
        if (!record || record.envelope.nonce !== request.editToken) {
          return { error: "This item changed. Reopen it and try again." };
        }
        const current = await decryptStoredItem(activeVault, record);
        if (!isVaultItemRecord(current)) {
          return { error: "This record does not have item revision history." };
        }
        const revisions = await readItemRevisions(
          ...historyScope,
          request.itemId,
        );
        const match = revisions.find(
          (entry) => entry.revisionId === request.revisionId,
        );
        if (!match) {
          return { error: "That revision is no longer available." };
        }
        const now = new Date().toISOString();
        let restored: VaultItemPlaintext;
        if (current.schema === 1 && match.snapshot.schema === 1) {
          const pwChanged = current.password !== match.snapshot.password;
          restored = {
            ...match.snapshot,
            updatedAt: now,
            ...(current.createdAt ? { createdAt: current.createdAt } : {}),
            ...(pwChanged
              ? { passwordChangedAt: now }
              : current.passwordChangedAt
                ? { passwordChangedAt: current.passwordChangedAt }
                : {}),
          };
          delete restored.trashedAt;
        } else if (
          current.schema === 2 &&
          match.snapshot.schema === 2 &&
          current.type === match.snapshot.type
        ) {
          restored = {
            ...match.snapshot,
            createdAt: current.createdAt,
            updatedAt: now,
          };
          delete restored.trashedAt;
        } else {
          return { error: "Incompatible revision snapshot." };
        }
        const persisted = await readVault(activeVault.owner);
        const encryptionCount =
          persisted?.version === 2
            ? (persisted.recordEncryptionCount ?? 0)
            : activeVault.recordEncryptionCount;
        assertNonceBudget(encryptionCount);
        const nextRevision = record.revision + 1;
        const envelope = await encryptRecord({
          vaultKey: activeVault.key,
          owner: activeVault.owner,
          vaultId: activeVault.vaultId,
          itemId: record.itemId,
          keyVersion: activeVault.keyVersion,
          clientRevision: nextRevision,
          plaintext: restored,
          encryptionCount,
        });
        const reqVer = recordRequiresReaderVersion(restored);
        if (!vaultActive()) return { state: "locked" };
        await commitRecordMutation(recordVault, {
          kind: "upsert",
          records: [
            {
              ownerKey: ownerStorageKey(activeVault.owner),
              itemId: record.itemId,
              revision: nextRevision,
              keyVersion: activeVault.keyVersion,
              updatedAt: now,
              ciphertextBytes: envelope.ciphertext.length,
              envelope,
              ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
            },
          ],
          editToken: record.envelope.nonce,
        });
        const prefs = await readPreferences();
        await recordItemRevision(
          ...historyScope,
          record.itemId,
          current,
          restored,
          { retentionLimit: prefs.historyRetentionLimit, reason: "restore", now },
        ).catch(() => {});
        if (vaultActive()) {
          upsertCachedItem(activeVault, {
            itemId: record.itemId,
            revision: nextRevision,
            editToken: envelope.nonce,
            plaintext: restored,
          });
          activeVault.recordEncryptionCount = encryptionCount + 1;
          resetLockTimer(true);
        }
        notifySync(true);
        scheduleSync(150);
        return vaultActive()
          ? { itemChanged: true, itemId: record.itemId }
          : { state: "locked" };
      });
    }

    if (request.action === "verify-master-password") {
      if (!validMasterPassword(request.password)) {
        return { error: "Enter your master password." };
      }
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        const existing = await readVault(activeVault.owner);
        if (!existing) return await resolveStatus();
        if (
          !(await verifyStoredVaultMasterPassword(
            existing,
            activeVault.owner,
            request.password,
          ))
        ) {
          return { error: "Master password didn’t match." };
        }
        if (!vaultActive()) return { state: "locked" };
        resetLockTimer();
        return { masterPasswordConfirmed: true };
      });
    }

    if (request.action === "refresh-account-events") {
      if (!accounts || !config?.accountManagement) return { error: "Account activity is unavailable." };
      const load = fetchingFeed.get(activeVault) ?? accounts.listAccountEvents(request.sessionId, activeVault.owner);
      fetchingFeed.set(activeVault, load);
      try {
        const feed = await load;
        if (!vaultActive()) return { state: "locked" };
        accountFeeds.set(activeVault, feed.events);
        remoteNotificationStates.set(activeVault, {
          loaded: true,
          ...(feed.notificationState ? { state: feed.notificationState } : {}),
        });
        return { accountEventsRefreshed: true };
      } catch {
        return { error: "Couldn’t refresh account activity. Check your connection and account verification." };
      } finally {
        if (fetchingFeed.get(activeVault) === load) fetchingFeed.delete(activeVault);
      }
    }
    if (request.action === "list-vault-items" || request.action === "change-notification") {
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        const cache = await ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };
        if (request.action === "change-notification" || !request.backgroundRefresh) resetLockTimer();
        const scope = inboxScopes.get(activeVault) ?? crypto.randomUUID();
        inboxScopes.set(activeVault, scope);
        if (request.action === "change-notification" && scope !== request.scope)
          return { error: "Reopen Notifications to update this vault." };
        const prefs = await readPreferences();
        const now = new Date();
        // PERF-7: Reuse cached healthReport when vault items, max-age pref,
        // breach state, and calendar day have not changed.
        const healthReportKey = [
          prefs.passwordMaxAgeDays,
          prefs.breachChecksEnabled ? (cache.breachesCheckedAt ?? "pending") : "off",
          now.toISOString().slice(0, 10),
        ].join("|");
        const healthReport =
          cache.healthReport && cache.healthReportKey === healthReportKey
            ? cache.healthReport
            : analyzePasswordHealth(cache.items, {
                now,
                maxPasswordAgeDays: prefs.passwordMaxAgeDays,
                ...(prefs.breachChecksEnabled && cache.compromisedBreachCounts
                  ? { compromisedBreachCounts: cache.compromisedBreachCounts }
                  : {}),
              });
        cache.healthReport = healthReport;
        cache.healthReportKey = healthReportKey;
        const findings = privateFindings(cache.allItems, now);
        const events = accountFeeds.get(activeVault);
        const syncFailedAt = activeVault.vaultMode === "cloud" && config?.vaultSync
          ? await readSyncFailure(activeVault)
          : undefined;
        const localEnvelope = activeVault.vaultMode === "local" ? await readVault(activeVault.owner) : undefined;
        const usageMap = await readItemUsageMap(...historyScope).catch(
          () => ({}) as Record<string, { lastUsedAt: string }>,
        );
        const sharingState = await readLocalSharingState(
          activeVault.key,
          activeVault.owner,
          activeVault.vaultId,
          activeVault.keyVersion,
        ).catch(() => null);
        const nowSec = Math.floor(now.getTime() / 1000);
        const shareInvitations = (sharingState?.cachedIncoming ?? [])
          .filter((raw) => {
            const exp =
              typeof raw.expiresAt === "number" ? raw.expiresAt : undefined;
            return (
              raw.status === "pending" &&
              raw.expired !== true &&
              (exp === undefined || exp > nowSec)
            );
          })
          .map((raw) => ({
            shareId: String(raw.shareId ?? ""),
            ownerEmail: String(raw.ownerEmail ?? "PassLuma user"),
            createdAt: String(raw.createdAt ?? now.toISOString()),
          }))
          .filter((entry) => Boolean(entry.shareId));
        if (!vaultActive()) return { state: "locked" };
        const canSyncNotifications = Boolean(
          accounts &&
          config?.accountManagement &&
          activeVault.vaultMode === "cloud",
        );
        const previousRemote = remoteNotificationStates.get(activeVault);
        let nextSyncState: SyncedNotificationState | undefined;
        const pendingInbox = vaultInbox(
          ...historyScope,
          scope,
          findings,
          now.getTime(),
          request.action === "change-notification" ? request.change : undefined,
          { ...(events ? { accountEvents: events } : {}), ...(syncFailedAt ? { syncFailedAt } : {}),
            ...(localEnvelope?.version === 1 && localEnvelope.localPasswordChangedAt
              ? { localPasswordChangedAt: localEnvelope.localPasswordChangedAt } : {}),
            ...(shareInvitations.length ? { shareInvitations } : {}),
            ...(previousRemote?.state ? { remoteState: previousRemote.state } : {}),
            ...(previousRemote?.loaded ? { remoteStateLoaded: true } : {}),
            ...(canSyncNotifications
              ? {
                  onSyncState: (state) => {
                    nextSyncState = state;
                  },
                }
              : {}) },
        ).catch(() => null);
        pendingInboxWrite = pendingInbox.then(() => {});
        const inbox = await pendingInbox;
        if (!vaultActive()) return { state: "locked" };
        if (nextSyncState && canSyncNotifications && accounts) {
          const toUpload = nextSyncState;
          remoteNotificationStates.set(activeVault, {
            loaded: true,
            state: toUpload,
          });
          const upload = (async () => {
            const current = await accounts.current();
            if (!current) throw new Error("Offline");
            await accounts.saveNotificationState(
              current.sessionId,
              activeVault.owner,
              toUpload,
            );
          })().catch(() => {
            if (remoteNotificationStates.get(activeVault)?.state === toUpload) {
              if (previousRemote)
                remoteNotificationStates.set(activeVault, previousRemote);
              else remoteNotificationStates.delete(activeVault);
            }
          });
          if (request.action === "change-notification") await upload;
        }
        if (request.action === "change-notification") {
          return inbox ? { notificationChanged: true } : { error: "Couldn’t update notifications on this browser." };
        }
        const vaultItems: DecryptedUniversalItem[] = [];
        const collections: DecryptedCollection[] = [];
        for (const item of cache.allItems) {
          if (isVaultSettingsRecord(item.plaintext)) continue;
          if (isCollectionRecord(item.plaintext)) {
            collections.push({
              itemId: item.itemId,
              revision: item.revision,
              editToken: item.editToken,
              plaintext: item.plaintext,
            });
          } else {
            const lastUsedAt = mergeLastUsedTimestamp(
              item.plaintext.lastUsedAt,
              usageMap[item.itemId]?.lastUsedAt,
            );
            vaultItems.push({
              itemId: item.itemId,
              revision: item.revision,
              editToken: item.editToken,
              plaintext: item.plaintext,
              ...(lastUsedAt ? { lastUsedAt } : {}),
            });
          }
        }
        collections.sort((a, b) =>
          a.plaintext.title.localeCompare(b.plaintext.title, undefined, {
            sensitivity: "base",
          }),
        );
        if (prefs.breachChecksEnabled) {
          scheduleAutomaticBreachCheck(activeVault);
        }
        return {
          vaultItems,
          collections,
          healthReport,
          breachesCheckedAt: prefs.breachChecksEnabled
            ? (cache.breachesCheckedAt ?? null)
            : null,
          ...(page === popupPage ? {} : { inbox }),
        };
      });
    }

    if (request.action === "check-password-breaches") {
      const prefs = await readPreferences();
      if (!prefs.breachChecksEnabled) {
        return {
          error: "Compromised password checks are turned off in Settings.",
        };
      }
      if (!vaultActive()) return { state: "locked" };
      const cache = await ensureDecryptedCache(activeVault);
      if (!vaultActive()) return { state: "locked" };
      const snapshot = cache.items.map((item) => ({
        itemId: item.itemId,
        revision: item.revision,
        plaintext: item.plaintext,
      }));
      const breachReport = await checkVaultPasswordBreaches(snapshot);
      if (!vaultActive()) return { state: "locked" };
      const latestCache = await ensureDecryptedCache(activeVault);
      if (!vaultActive()) return { state: "locked" };
      const validCounts: Record<string, number> = {};
      for (const item of snapshot) {
        const count = breachReport.compromisedByItemId[item.itemId];
        if (typeof count !== "number" || count <= 0) continue;
        const current = latestCache.byId.get(item.itemId);
        if (current && current.plaintext.password === item.plaintext.password) {
          validCounts[item.itemId] = count;
        }
      }
      latestCache.compromisedBreachCounts = validCounts;
      latestCache.breachesCheckedAt = breachReport.checkedAt;
      const healthReport = analyzePasswordHealth(latestCache.items, {
        now: new Date(),
        maxPasswordAgeDays: prefs.passwordMaxAgeDays,
        compromisedBreachCounts: validCounts,
      });
      latestCache.healthReport = healthReport;
      resetLockTimer();
      return {
        breachCheck: {
          healthReport,
          checkedCount: breachReport.checkedCount,
          failedPrefixes: breachReport.failedPrefixes,
          checkedAt: breachReport.checkedAt,
        },
      };
    }

    if (
      request.action === "save-vault-item" ||
      request.action === "change-vault-item"
    ) {
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        const target =
          request.action === "save-vault-item" ? request.target : request;
        const record =
          target &&
          (await readEncryptedRecord(activeVault.owner, target.itemId));
        if (target && (!record || record.envelope.nonce !== target.editToken))
          return { error: "This item changed. Reopen it and try again." };
        const previous =
          record && (await decryptStoredItem(activeVault, record));
        if (previous && !isVaultItemRecord(previous))
          return { error: "This record cannot be edited as a vault item." };

        const now = new Date().toISOString();
        let plaintext: VaultItemPlaintext;
        if (request.action === "save-vault-item") {
          if (previous?.trashedAt)
            return { error: "Restore this item before editing it." };
          if (previous?.schema === 1)
            return { error: "Use the login editor to update login items." };
          if (!previous && request.plaintext.type === "PASSKEY") {
            return {
              error:
                "Passkeys can only be created through a website's passkey setup flow.",
            };
          }
          const preservedPasskeyFields =
            previous && previous.schema === 2 && previous.type === "PASSKEY"
              ? {
                  type: "PASSKEY" as const,
                  credentialId: previous.credentialId,
                  rpId: previous.rpId,
                  rpName: previous.rpName,
                  ...(previous.origin !== undefined
                    ? { origin: previous.origin }
                    : {}),
                  userHandle: previous.userHandle,
                  userName: previous.userName,
                  userDisplayName: previous.userDisplayName,
                  algorithm: previous.algorithm,
                  privateKeyPkcs8: previous.privateKeyPkcs8,
                  publicKeySpki: previous.publicKeySpki,
                  signCount: previous.signCount,
                  backupEligible: previous.backupEligible,
                  backupState: previous.backupState,
                  discoverable: previous.discoverable,
                  ...(previous.transports !== undefined
                    ? { transports: previous.transports }
                    : {}),
                  ...(previous.aaguid !== undefined
                    ? { aaguid: previous.aaguid }
                    : {}),
                }
              : {};
          const raw = {
            ...(previous?.attachments
              ? { attachments: previous.attachments }
              : {}),
            ...(previous?.lastUsedAt
              ? { lastUsedAt: previous.lastUsedAt }
              : {}),
            ...request.plaintext,
            ...preservedPasskeyFields,
            schema: 2,
            createdAt:
              previous && previous.schema === 2 ? previous.createdAt : now,
            updatedAt: now,
          };
          let validated: VaultRecordPlaintext;
          try {
            validated = validateVaultRecordPlaintext(raw);
          } catch (cause) {
            return {
              error:
                cause instanceof Error
                  ? cause.message
                  : "Invalid vault item details.",
            };
          }
          if (!isVaultItemRecord(validated) || validated.schema !== 2) {
            return { error: "Unsupported vault item type." };
          }
          if (previous && previous.type !== validated.type) {
            return { error: "Item type cannot be changed after creation." };
          }
          plaintext = validated;
        } else {
          if (!previous || !record || !isVaultItemRecord(previous))
            return { error: "This item was removed." };
          if (request.operation === "delete") {
            if (!vaultActive()) return { state: "locked" };
            await commitRecordMutation(recordVault, {
              kind: "delete",
              itemId: record.itemId,
              editToken: request.editToken,
              removedAttachmentIds: (previous.attachments ?? []).map((att) => att.attachmentId),
            });
            if (previous.schema === 1) {
              await deletePasswordHistory(ownerStorageKey(activeVault.owner), {
                vaultId: activeVault.vaultId,
                keyVersion: activeVault.keyVersion,
                itemId: record.itemId,
              }).catch(() => {});
            }
            await deleteItemHistory(ownerStorageKey(activeVault.owner), {
              vaultId: activeVault.vaultId,
              keyVersion: activeVault.keyVersion,
              itemId: record.itemId,
            }).catch(() => {});
            await removeItemUsage(...historyScope, record.itemId).catch(
              () => {},
            );
            removeCachedItem(activeVault, record.itemId);
            notifySync(true);
            scheduleSync(150);
            if (!vaultActive()) return { state: "locked" };
            resetLockTimer();
            return { itemChanged: true, itemId: record.itemId };
          }
          if (request.operation === "toggle-favorite") {
            if (previous.trashedAt)
              return { error: "Restore this item before changing favorites." };
            plaintext = {
              ...previous,
              favorite: !previous.favorite,
              updatedAt: now,
            };
          } else {
            if (
              request.operation === "duplicate" &&
              previous.schema === 2 &&
              previous.type === "PASSKEY"
            ) {
              return { error: "Passkeys cannot be duplicated." };
            }
            const { trashedAt, ...content } = previous;
            if ((request.operation === "restore") !== Boolean(trashedAt))
              return { error: "This item changed. Reopen it and try again." };
            if (content.schema === 1) {
              const { attachments: _dupAtts, ...loginWithoutAtts } = content;
              void _dupAtts;
              plaintext = {
                ...(request.operation === "duplicate"
                  ? loginWithoutAtts
                  : content),
                ...(request.operation === "duplicate"
                  ? { title: `${content.title || "Login"} (copy)`, createdAt: now }
                  : {}),
                updatedAt: now,
                ...(request.operation === "trash" ? { trashedAt: now } : {}),
              };
            } else {
              const { attachments: _dupAtts, ...typedWithoutAtts } = content;
              void _dupAtts;
              plaintext = {
                ...(request.operation === "duplicate"
                  ? typedWithoutAtts
                  : content),
                ...(request.operation === "duplicate"
                  ? { title: `${content.title} (copy)`, createdAt: now }
                  : {}),
                updatedAt: now,
                ...(request.operation === "trash" ? { trashedAt: now } : {}),
              };
            }
          }
        }

        const source =
          request.action === "change-vault-item" &&
          request.operation === "duplicate"
            ? undefined
            : record;
        const itemId =
          source?.itemId ?? "item_" + crypto.randomUUID().replaceAll("-", "");
        const revision = (source?.revision ?? 0) + 1;
        const persisted = await readVault(activeVault.owner);
        const encryptionCount =
          persisted?.version === 2
            ? (persisted.recordEncryptionCount ?? 0)
            : activeVault.recordEncryptionCount;
        const envelope = await encryptRecord({
          vaultKey: activeVault.key,
          owner: activeVault.owner,
          vaultId: activeVault.vaultId,
          itemId,
          keyVersion: activeVault.keyVersion,
          clientRevision: revision,
          plaintext,
          encryptionCount,
        });
        const reqVer = recordRequiresReaderVersion(plaintext);
        if (!vaultActive()) return { state: "locked" };
        await commitRecordMutation(recordVault, {
          kind: "upsert",
          records: [
            {
              ownerKey: ownerStorageKey(activeVault.owner),
              itemId,
              revision,
              keyVersion: activeVault.keyVersion,
              updatedAt: now,
              ciphertextBytes: envelope.ciphertext.length,
              envelope,
              ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
            },
          ],
          ...(source
            ? { editToken: source.envelope.nonce }
            : { expectedNonces: new Map() }),
        });
        if (
          vaultActive() &&
          request.action === "save-vault-item" &&
          previous &&
          isVaultItemRecord(previous)
        ) {
          const prefs = await readPreferences();
          await recordItemRevision(
            ...historyScope,
            itemId,
            previous,
            plaintext,
            { retentionLimit: prefs.historyRetentionLimit, now },
          ).catch(() => {});
        }
        if (vaultActive()) {
          upsertCachedItem(activeVault, {
            itemId,
            revision,
            editToken: envelope.nonce,
            plaintext,
          });
          activeVault.recordEncryptionCount = encryptionCount + 1;
          resetLockTimer(true);
        }
        notifySync(true);
        scheduleSync(150);
        return vaultActive()
          ? { itemChanged: true, itemId, editToken: envelope.nonce }
          : { state: "locked" };
      });
    }

    if (request.action === "bulk-change-vault-items") {
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        if (
          (request.operation === "add-collection" ||
            request.operation === "remove-collection") &&
          !request.collectionId
        ) {
          return { error: "Select a collection first." };
        }
        const now = new Date().toISOString();
        if (request.operation === "delete") {
          const deletedIds: string[] = [];
          for (const target of request.targets) {
            const record = await readEncryptedRecord(
              activeVault.owner,
              target.itemId,
            );
            if (!record || record.envelope.nonce !== target.editToken) continue;
            const prev = await decryptStoredItem(activeVault, record);
            if (!isVaultItemRecord(prev) || !prev.trashedAt) continue;
            if (!vaultActive()) return { state: "locked" };
            await commitRecordMutation(recordVault, {
              kind: "delete",
              itemId: record.itemId,
              editToken: target.editToken,
              removedAttachmentIds: (prev.attachments ?? []).map((att) => att.attachmentId),
            });
            deletedIds.push(record.itemId);
          }
          if (deletedIds.length > 0) {
            removeCachedItems(activeVault, deletedIds);
            notifySync(true);
            scheduleSync(150);
          }
          if (!vaultActive()) return { state: "locked" };
          resetLockTimer();
          return { updatedCount: deletedIds.length };
        }

        const persisted = await readVault(activeVault.owner);
        let encryptionCount =
          persisted?.version === 2
            ? (persisted.recordEncryptionCount ?? 0)
            : activeVault.recordEncryptionCount;
        const staged: StoredEncryptedRecord[] = [];
        const expectedNonces = new Map<string, string>();
        const updatedCache: CachedVaultItem[] = [];

        for (const target of request.targets) {
          const record = await readEncryptedRecord(
            activeVault.owner,
            target.itemId,
          );
          if (!record || record.envelope.nonce !== target.editToken) continue;
          const prev = await decryptStoredItem(activeVault, record);
          if (!isVaultItemRecord(prev)) continue;
          let next: VaultItemPlaintext | undefined;
          if (request.operation === "trash" && !prev.trashedAt) {
            next = { ...prev, trashedAt: now, updatedAt: now };
          } else if (request.operation === "restore" && prev.trashedAt) {
            const rest = { ...prev };
            delete rest.trashedAt;
            next = { ...rest, updatedAt: now };
          } else if (request.operation === "favorite" && !prev.favorite) {
            next = { ...prev, favorite: true, updatedAt: now };
          } else if (request.operation === "unfavorite" && prev.favorite) {
            next = { ...prev, favorite: false, updatedAt: now };
          } else if (
            request.operation === "add-collection" &&
            request.collectionId
          ) {
            const current = prev.collectionIds ?? [];
            if (
              !current.includes(request.collectionId) &&
              current.length < 20
            ) {
              next = {
                ...prev,
                collectionIds: [...current, request.collectionId],
                updatedAt: now,
              };
            }
          } else if (
            request.operation === "remove-collection" &&
            request.collectionId
          ) {
            const current = prev.collectionIds ?? [];
            if (current.includes(request.collectionId)) {
              const filtered = current.filter(
                (id) => id !== request.collectionId,
              );
              const rest = { ...prev };
              delete rest.collectionIds;
              next = {
                ...rest,
                ...(filtered.length ? { collectionIds: filtered } : {}),
                updatedAt: now,
              };
            }
          }
          if (!next) continue;
          assertNonceBudget(encryptionCount);
          const revision = record.revision + 1;
          const envelope = await encryptRecord({
            vaultKey: activeVault.key,
            owner: activeVault.owner,
            vaultId: activeVault.vaultId,
            itemId: record.itemId,
            keyVersion: activeVault.keyVersion,
            clientRevision: revision,
            plaintext: next,
            encryptionCount,
          });
          const reqVer = recordRequiresReaderVersion(next);
          staged.push({
            ownerKey: ownerStorageKey(activeVault.owner),
            itemId: record.itemId,
            revision,
            keyVersion: activeVault.keyVersion,
            updatedAt: now,
            ciphertextBytes: envelope.ciphertext.length,
            envelope,
            ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
          });
          expectedNonces.set(record.itemId, record.envelope.nonce);
          updatedCache.push({
            itemId: record.itemId,
            revision,
            editToken: envelope.nonce,
            plaintext: next,
          });
          encryptionCount++;
        }

        if (!vaultActive()) return { state: "locked" };
        if (staged.length > 0) {
          await commitRecordMutation(recordVault, {
            kind: "upsert",
            records: staged,
            expectedNonces,
          });
          upsertCachedItems(activeVault, updatedCache);
          activeVault.recordEncryptionCount = encryptionCount;
          notifySync(true);
          scheduleSync(150);
        }
        resetLockTimer(true);
        return { updatedCount: staged.length };
      });
    }

    if (
      request.action === "save-collection" ||
      request.action === "delete-collection"
    ) {
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        const target =
          request.action === "save-collection" ? request.target : request;
        const record =
          target &&
          (await readEncryptedRecord(activeVault.owner, target.itemId));
        if (target && (!record || record.envelope.nonce !== target.editToken))
          return { error: "This collection changed. Refresh and try again." };
        const previous =
          record && (await decryptStoredItem(activeVault, record));
        if (previous && !isCollectionRecord(previous))
          return { error: "The selected record is not a collection." };

        if (request.action === "delete-collection") {
          if (!record || !previous)
            return { error: "This collection was already removed." };
          if (!vaultActive()) return { state: "locked" };
          // Deleting a collection NEVER deletes the vault items belonging to it.
          await commitRecordMutation(recordVault, {
            kind: "delete",
            itemId: record.itemId,
            editToken: request.editToken,
          });
          removeCachedItem(activeVault, record.itemId);
          notifySync(true);
          scheduleSync(150);
          if (!vaultActive()) return { state: "locked" };
          resetLockTimer();
          return { collectionChanged: true, itemId: record.itemId };
        }

        const now = new Date().toISOString();
        const trimmedTitle = request.title.trim();
        const trimmedDesc = request.description?.trim();
        const plaintext: CollectionRecordPlaintext = {
          schema: 2,
          type: "COLLECTION",
          title: trimmedTitle,
          ...(trimmedDesc ? { description: trimmedDesc } : {}),
          createdAt: previous?.createdAt ?? now,
          updatedAt: now,
        };
        const itemId =
          record?.itemId ?? "item_" + crypto.randomUUID().replaceAll("-", "");
        const revision = (record?.revision ?? 0) + 1;
        const persisted = await readVault(activeVault.owner);
        const encryptionCount =
          persisted?.version === 2
            ? (persisted.recordEncryptionCount ?? 0)
            : activeVault.recordEncryptionCount;
        const envelope = await encryptRecord({
          vaultKey: activeVault.key,
          owner: activeVault.owner,
          vaultId: activeVault.vaultId,
          itemId,
          keyVersion: activeVault.keyVersion,
          clientRevision: revision,
          plaintext,
          encryptionCount,
        });
        if (!vaultActive()) return { state: "locked" };
        await commitRecordMutation(recordVault, {
          kind: "upsert",
          records: [
            {
              ownerKey: ownerStorageKey(activeVault.owner),
              itemId,
              revision,
              keyVersion: activeVault.keyVersion,
              updatedAt: now,
              ciphertextBytes: envelope.ciphertext.length,
              envelope,
              requiredReaderVersion: 2,
            },
          ],
          ...(record
            ? { editToken: record.envelope.nonce }
            : { expectedNonces: new Map() }),
        });
        if (vaultActive()) {
          upsertCachedItem(activeVault, {
            itemId,
            revision,
            editToken: envelope.nonce,
            plaintext,
          });
          activeVault.recordEncryptionCount = encryptionCount + 1;
          resetLockTimer(true);
        }
        notifySync(true);
        scheduleSync(150);
        return vaultActive()
          ? { collectionChanged: true, itemId }
          : { state: "locked" };
      });
    }

    if (
      request.action === "list-notes" ||
      request.action === "save-note" ||
      request.action === "change-note"
    ) {
      if (!secureNotesEnabled(activeVault))
        return { error: "Secure Notes is disabled for this vault." };
      return runExclusive(version, async () => {
        if (!vaultActive()) return { state: "locked" };
        if (request.action === "list-notes") {
          const cache = await ensureDecryptedCache(activeVault);
          if (!vaultActive()) return { state: "locked" };
          if (!request.backgroundRefresh) resetLockTimer();
          return {
            notes: cache.allItems.filter(
              (item): item is DecryptedSecureNote =>
                item.plaintext.schema === 2 &&
                item.plaintext.type === "SECURE_NOTE",
            ),
          };
        }

        const target =
          request.action === "save-note" ? request.target : request;
        const record =
          target &&
          (await readEncryptedRecord(activeVault.owner, target.itemId));
        if (target && (!record || record.envelope.nonce !== target.editToken))
          return { error: "This note changed. Reopen it and try again." };
        const previous =
          record && (await decryptStoredItem(activeVault, record));
        if (
          previous &&
          (previous.schema !== 2 || previous.type !== "SECURE_NOTE")
        )
          return { error: "The selected item isn’t a Secure Note." };

        const now = new Date().toISOString();
        let plaintext: DecryptedSecureNote["plaintext"];
        if (request.action === "save-note") {
          if (previous?.trashedAt)
            return { error: "Restore this note before editing it." };
          plaintext = {
            schema: 2,
            type: "SECURE_NOTE",
            ...(previous?.attachments
              ? { attachments: previous.attachments }
              : {}),
            ...request.plaintext,
            createdAt: previous?.createdAt ?? now,
            updatedAt: now,
          };
        } else {
          if (!previous || !record) return { error: "This note was removed." };
          if (request.operation === "delete") {
            if (!previous.trashedAt)
              return {
                error:
                  "Move this note to Trash before deleting it permanently.",
              };
            if (!vaultActive()) return { state: "locked" };
            await commitRecordMutation(recordVault, {
              kind: "delete",
              itemId: record.itemId,
              editToken: request.editToken,
              removedAttachmentIds: (previous.attachments ?? []).map((att) => att.attachmentId),
            });
            removeCachedItem(activeVault, record.itemId);
            notifySync(true);
            scheduleSync(150);
            if (!vaultActive()) return { state: "locked" };
            resetLockTimer();
            return { noteChanged: true, itemId: record.itemId };
          }
          const { trashedAt, ...content } = previous;
          if ((request.operation === "restore") !== Boolean(trashedAt))
            return { error: "This note changed. Reopen it and try again." };
          const { attachments: _noteAtts, ...noteWithoutAtts } = content;
          void _noteAtts;
          plaintext = {
            ...(request.operation === "duplicate" ? noteWithoutAtts : content),
            createdAt:
              request.operation === "duplicate" ? now : content.createdAt,
            updatedAt: now,
            ...(request.operation === "trash" ? { trashedAt: now } : {}),
          };
        }
        const source =
          request.action === "change-note" && request.operation === "duplicate"
            ? undefined
            : record;
        const itemId =
          source?.itemId ?? "item_" + crypto.randomUUID().replaceAll("-", "");
        const revision = (source?.revision ?? 0) + 1;
        const persisted = await readVault(activeVault.owner);
        const encryptionCount =
          persisted?.version === 2
            ? (persisted.recordEncryptionCount ?? 0)
            : activeVault.recordEncryptionCount;
        const envelope = await encryptRecord({
          vaultKey: activeVault.key,
          owner: activeVault.owner,
          vaultId: activeVault.vaultId,
          itemId,
          keyVersion: activeVault.keyVersion,
          clientRevision: revision,
          plaintext,
          encryptionCount,
        });
        if (!vaultActive()) return { state: "locked" };
        await commitRecordMutation(recordVault, {
          kind: "upsert",
          records: [
            {
              ownerKey: ownerStorageKey(activeVault.owner),
              itemId,
              revision,
              keyVersion: activeVault.keyVersion,
              updatedAt: now,
              ciphertextBytes: envelope.ciphertext.length,
              envelope,
              requiredReaderVersion: 2,
            },
          ],
          ...(source
            ? { editToken: source.envelope.nonce }
            : { expectedNonces: new Map() }),
        });
        if (vaultActive() && request.action === "save-note" && previous) {
          const prefs = await readPreferences();
          await recordItemRevision(
            ...historyScope,
            itemId,
            previous,
            plaintext,
            { retentionLimit: prefs.historyRetentionLimit, now },
          ).catch(() => {});
        }
        if (vaultActive()) {
          upsertCachedItem(activeVault, {
            itemId,
            revision,
            editToken: envelope.nonce,
            plaintext,
          });
          activeVault.recordEncryptionCount = encryptionCount + 1;
          resetLockTimer(true);
        }
        notifySync(true);
        scheduleSync(150);
        return vaultActive()
          ? { noteChanged: true, itemId, editToken: envelope.nonce }
          : { state: "locked" };
      });
    }

    const syncVaultResult = await syncDomain.handleVaultAction(
      request,
      vaultActionCtx,
    );
    if (syncVaultResult) return syncVaultResult;

    if (request.action === "list-popup-data") {
      return runExclusive(version, async () => {
        const cache = await ensureDecryptedCache(activeVault);
        const usageMap = await readItemUsageMap(...historyScope).catch(
          () =>
            ({}) as Record<
              string,
              { lastUsedAt: string; useCount?: number | undefined }
            >,
        );
        if (!vaultActive()) return await resolveStatus();
        if (!request.backgroundRefresh) resetLockTimer();

        const items = cache.items.map((item) => {
          const usage = usageMap[item.itemId];
          const lastUsedAt = mergeLastUsedTimestamp(
            item.plaintext.lastUsedAt,
            usage?.lastUsedAt,
          );
          return {
            ...item,
            ...(lastUsedAt ? { lastUsedAt } : {}),
            ...(usage?.useCount !== undefined
              ? { useCount: usage.useCount }
              : {}),
          };
        });

        const vaultItems: DecryptedUniversalItem[] = [];
        const passkeys: PopupPasskeySummary[] = [];
        for (const item of cache.allItems) {
          if (
            isVaultSettingsRecord(item.plaintext) ||
            isCollectionRecord(item.plaintext)
          ) {
            continue;
          }
          const lastUsedAt = mergeLastUsedTimestamp(
            item.plaintext.lastUsedAt,
            usageMap[item.itemId]?.lastUsedAt,
          );
          vaultItems.push({
            itemId: item.itemId,
            revision: item.revision,
            editToken: item.editToken,
            plaintext: item.plaintext,
            ...(lastUsedAt ? { lastUsedAt } : {}),
          });
          if (
            item.plaintext.schema === 2 &&
            item.plaintext.type === "PASSKEY" &&
            !item.plaintext.trashedAt
          ) {
            const p = item.plaintext;
            passkeys.push({
              itemId: item.itemId,
              title: p.title,
              rpId: p.rpId,
              rpName: p.rpName,
              ...(p.origin ? { origin: p.origin } : {}),
              userName: p.userName,
              userDisplayName: p.userDisplayName,
              algorithm: p.algorithm,
              createdAt: p.createdAt,
              updatedAt: p.updatedAt,
              ...(lastUsedAt ? { lastUsedAt } : {}),
            });
          }
        }
        passkeys.sort((a, b) =>
          (b.lastUsedAt ?? b.updatedAt).localeCompare(
            a.lastUsedAt ?? a.updatedAt,
          ),
        );
        return { popupData: { items, vaultItems, passkeys } };
      });
    }

    if (request.action === "list-passkeys") {
      return runExclusive(version, async () => {
        const cache = await ensureDecryptedCache(activeVault);
        const usageMap = await readItemUsageMap(...historyScope).catch(
          () =>
            ({}) as Record<
              string,
              { lastUsedAt: string; useCount?: number | undefined }
            >,
        );
        if (!vaultActive()) return await resolveStatus();
        if (!request.backgroundRefresh) resetLockTimer();
        const passkeys: PopupPasskeySummary[] = [];
        for (const item of cache.allItems) {
          if (
            item.plaintext.schema !== 2 ||
            item.plaintext.type !== "PASSKEY" ||
            item.plaintext.trashedAt
          ) {
            continue;
          }
          const p = item.plaintext;
          const lastUsedAt = mergeLastUsedTimestamp(
            p.lastUsedAt,
            usageMap[item.itemId]?.lastUsedAt,
          );
          passkeys.push({
            itemId: item.itemId,
            title: p.title,
            rpId: p.rpId,
            rpName: p.rpName,
            ...(p.origin ? { origin: p.origin } : {}),
            userName: p.userName,
            userDisplayName: p.userDisplayName,
            algorithm: p.algorithm,
            createdAt: p.createdAt,
            updatedAt: p.updatedAt,
            ...(lastUsedAt ? { lastUsedAt } : {}),
          });
        }
        passkeys.sort((a, b) =>
          (b.lastUsedAt ?? b.updatedAt).localeCompare(
            a.lastUsedAt ?? a.updatedAt,
          ),
        );
        return { passkeys };
      });
    }

    if (request.action === "list-items") {
      return runExclusive(version, async () => {
        const cache = await ensureDecryptedCache(activeVault);
        const usageMap = await readItemUsageMap(...historyScope).catch(
          () => ({}) as Record<string, { lastUsedAt: string; useCount?: number | undefined }>,
        );
        if (!vaultActive()) return await resolveStatus();
        if (!request.backgroundRefresh) resetLockTimer();
        return {
          items: cache.items.map((item) => {
            const usage = usageMap[item.itemId];
            const lastUsedAt = mergeLastUsedTimestamp(
              item.plaintext.lastUsedAt,
              usage?.lastUsedAt,
            );
            return {
              ...item,
              ...(lastUsedAt ? { lastUsedAt } : {}),
              ...(usage?.useCount !== undefined
                ? { useCount: usage.useCount }
                : {}),
            };
          }),
        };
      });
    }

    if (
      request.action === "save-item" ||
      request.action === "confirm-site-login"
    ) {
      return runExclusive(version, async () => {
        let selectedItemId: string | undefined;
        let editToken: string | undefined;
        let input: Omit<CredentialRecordPlaintext, "schema" | "updatedAt">;
        let promptTab: Awaited<ReturnType<typeof activeHttpsTab>> = null;
        let promptOrigin: string | undefined;
        const promptExpired = {
          error: "This login has changed or expired. Review it again.",
        };
        if (request.action === "confirm-site-login") {
          promptTab = await activeHttpsTab();
          if (!promptTab) return promptExpired;
          const proposal = loginPrompts.get(promptTab.id);
          if (
            !proposal ||
            proposal.id !== request.proposalId ||
            !(await loginPrompts.enabled(proposal.origin))
          )
            return promptExpired;
          promptOrigin = proposal.origin;
          const review = await inlineAutofillDomain.reviewSubmittedLogin(
            activeVault,
            proposal,
            proposal.origin,
          );
          if (review.kind === "save" && request.editToken === undefined) {
            const linkedRedirect =
              promptTab.origin !== proposal.origin &&
              isRelatedSaveRedirectOrigin(proposal.origin, promptTab.origin)
                ? [promptTab.origin]
                : undefined;
            input = {
              title: new URL(proposal.origin).hostname,
              url: proposal.origin,
              ...(linkedRedirect ? { additionalUrls: linkedRedirect } : {}),
              username: proposal.username,
              password: proposal.password,
              notes: "",
              favorite: false,
              custom: mergeSubmittedCustomFields([], proposal.customFields),
            };
          } else if (
            review.kind === "update" &&
            review.item.editToken === request.editToken
          ) {
            selectedItemId = review.item.itemId;
            editToken = review.item.editToken;
            input = {
              ...review.item.plaintext,
              password: proposal.password,
              custom: mergeSubmittedCustomFields(
                review.item.plaintext.custom,
                proposal.customFields,
              ),
            };
          } else {
            return promptExpired;
          }
        } else {
          selectedItemId = request.itemId;
          editToken = request.editToken;
          input = request.plaintext;
        }
        if (
          config?.vaultSync &&
          activeVault.vaultMode === "cloud" &&
          selectedItemId &&
          !editToken
        )
          return { error: "Reopen the credential before editing it." };
        const existingEnv = await readVault(activeVault.owner);
        const encryptionCount =
          existingEnv?.version === 2
            ? (existingEnv.recordEncryptionCount ?? 0)
            : activeVault.recordEncryptionCount;
        assertNonceBudget(encryptionCount);

        const itemId =
          selectedItemId ??
          `item_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
        const stored = await listEncryptedRecords(activeVault.owner);
        const cache = selectedItemId
          ? await ensureDecryptedCache(activeVault)
          : undefined;
        if (
          cache?.allItems.some(
            (item) => item.itemId === itemId && item.plaintext.schema !== 1,
          )
        )
          return { error: "This item cannot be edited as a login." };
        const previous = cache?.byId.get(itemId);
        const clientRevision = await nextLocalRecordRevision(
          activeVault.owner,
          itemId,
          stored,
        );
        const now = new Date().toISOString();
        const passwordChanged = previous
          ? previous.plaintext.password !== input.password
          : Boolean(input.password);
        const passwordChangedAt = passwordChanged
          ? now
          : (previous?.plaintext.passwordChangedAt ?? input.passwordChangedAt);
        const nextPasswordHistory =
          previous?.plaintext.password &&
          previous.plaintext.password !== input.password
            ? mergePasswordHistory(
                [previous.plaintext.password],
                previous.plaintext.passwordHistory,
                MAX_ITEM_PASSWORD_HISTORY,
              )
            : previous?.plaintext.passwordHistory;
        const lastUsedAt = mergeLastUsedTimestamp(
          previous?.plaintext.lastUsedAt,
          input.lastUsedAt,
        );
        const plaintext: CredentialRecordPlaintext = {
          schema: 1,
          ...(previous?.plaintext.attachments && input.attachments === undefined
            ? { attachments: previous.plaintext.attachments }
            : {}),
          ...input,
          updatedAt: now,
          ...(previous?.plaintext.createdAt
            ? { createdAt: previous.plaintext.createdAt }
            : input.createdAt
              ? { createdAt: input.createdAt }
              : {}),
          ...(passwordChangedAt ? { passwordChangedAt } : {}),
          ...(nextPasswordHistory?.length
            ? { passwordHistory: nextPasswordHistory }
            : {}),
          ...(lastUsedAt ? { lastUsedAt } : {}),
        };
        const envelope = await encryptRecord({
          vaultKey: activeVault.key,
          owner: activeVault.owner,
          vaultId: activeVault.vaultId,
          itemId,
          keyVersion: activeVault.keyVersion,
          clientRevision,
          plaintext,
          encryptionCount,
        });
        const reqVer = recordRequiresReaderVersion(plaintext);
        const record: StoredEncryptedRecord = {
          ownerKey: ownerStorageKey(activeVault.owner),
          itemId,
          revision: clientRevision,
          keyVersion: activeVault.keyVersion,
          updatedAt: plaintext.updatedAt,
          ciphertextBytes: envelope.ciphertext.length,
          envelope,
          ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
        };
        if (request.action === "confirm-site-login" && promptTab && promptOrigin) {
          const stillEnabled = await loginPrompts.enabled(promptOrigin);
          const currentTab = await activeHttpsTab();
          if (
            !stillEnabled ||
            currentTab?.id !== promptTab.id ||
            !vaultActive() ||
            loginPrompts.get(promptTab.id)?.id !== request.proposalId
          )
            return promptExpired;
        }
        await commitRecordMutation(recordVault, {
          kind: "upsert",
          records: [record],
          ...(editToken ? { editToken } : {}),
        });
        let historyWarning = false;
        if (vaultActive() && previous) {
          const prefs = await readPreferences();
          try {
            await recordItemRevision(
              ...historyScope,
              itemId,
              previous.plaintext,
              plaintext,
              { retentionLimit: prefs.historyRetentionLimit, now },
            );
          } catch {
            historyWarning = true;
          }
          if (
            previous.plaintext.password &&
            previous.plaintext.password !== plaintext.password
          ) {
            try {
              await passwordHistory(
                ...historyScope,
                itemId,
                previous.plaintext.password,
              );
            } catch {
              historyWarning = true;
            }
          }
        }
        upsertCachedItem(activeVault, {
          itemId,
          revision: clientRevision,
          editToken: envelope.nonce,
          plaintext,
        });
        if (plaintext.password) {
          checkSavedItemBreach(activeVault, itemId, plaintext.password);
        }
        if (
          request.action === "confirm-site-login" &&
          promptTab &&
          loginPrompts.get(promptTab.id)?.id === request.proposalId
        ) {
          loginPrompts.discard(promptTab.id);
        }
        activeVault.recordEncryptionCount = encryptionCount + 1;
        resetLockTimer(true);
        scheduleSync(150);
        return request.action === "confirm-site-login"
          ? {
              siteLoginHandled: true,
              ...(historyWarning ? { historyWarning } : {}),
            }
          : {
              ...unlockedStatus(),
              ...(historyWarning ? { historyWarning } : {}),
            };
      });
    }

    if (request.action === "delete-item") {
      return runExclusive(version, async () => {
        if (
          config?.vaultSync &&
          activeVault.vaultMode === "cloud" &&
          !request.editToken
        )
          return { error: "Reopen the credential before deleting it." };
        const record = await readEncryptedRecord(
          activeVault.owner,
          request.itemId,
        );
        const decryptedExisting = record
          ? await decryptStoredItem(activeVault, record)
          : undefined;
        if (decryptedExisting && decryptedExisting.schema !== 1)
          return { error: "This item cannot be deleted as a login." };
        if (!vaultActive()) return { state: "locked" };
        const editToken = request.editToken ?? record?.envelope.nonce;
        await commitRecordMutation(recordVault, {
          kind: "delete",
          itemId: request.itemId,
          ...(editToken ? { editToken } : {}),
          removedAttachmentIds: (decryptedExisting?.attachments ?? []).map((att) => att.attachmentId),
        });
        await deletePasswordHistory(ownerStorageKey(activeVault.owner), {
          vaultId: activeVault.vaultId,
          keyVersion: activeVault.keyVersion,
          itemId: request.itemId,
        }).catch(() => {});
        await deleteItemHistory(ownerStorageKey(activeVault.owner), {
          vaultId: activeVault.vaultId,
          keyVersion: activeVault.keyVersion,
          itemId: request.itemId,
        }).catch(() => {});
        await removeItemUsage(...historyScope, request.itemId).catch(() => {});
        removeCachedItem(activeVault, request.itemId);
        resetLockTimer();
        scheduleSync(150);
        return unlockedStatus();
      });
    }

    if (request.action === "export-csv") {
      return runExclusive(version, async () => {
        const existing = await readVault(activeVault.owner);
        if (!existing || !vaultActive()) return await resolveStatus();
        if (existing.version === 2) {
          if (!accounts || !request.sessionId)
            return { error: "Reconnect to verify your master password." };
          await requireActiveSession(request.sessionId);
          const owner = await accounts.ownerForSession(request.sessionId);
          if (ownerStorageKey(owner) !== ownerStorageKey(activeVault.owner)) {
            return {
              error: "Sign in to the account for this vault, then try again.",
            };
          }
          const remote = await accounts.getVault(request.sessionId, () =>
            purgeRevokedVault(owner),
          );
          if (
            !remote ||
            remote.vaultId !== activeVault.vaultId ||
            remote.keyVersion !== activeVault.keyVersion
          ) {
            return {
              error: "Couldn’t verify the current vault. Unlock it again.",
            };
          }
          if (
            !(await verifyStoredVaultMasterPassword(
              existing,
              activeVault.owner,
              request.password,
              remote,
            ))
          ) {
            return { error: "Master password didn’t match." };
          }
          await requireActiveSession(request.sessionId);
        } else {
          if (
            !(await verifyStoredVaultMasterPassword(
              existing,
              activeVault.owner,
              request.password,
            ))
          ) {
            return { error: "Master password didn’t match." };
          }
        }
        if (!vaultActive()) return await resolveStatus();
        const cache = await ensureDecryptedCache(activeVault);
        if (!vaultActive()) return await resolveStatus();
        return {
          csv: exportCredentialsCsv(
            cache.items.map(({ plaintext }) => plaintext),
          ),
        };
      });
    }

    if (request.action === "export-backup") {
      const strengthCheck = validateMasterPasswordStrength(
        request.backupPassword,
      );
      if (!strengthCheck.ok) {
        return { error: strengthCheck.message };
      }
      return runExclusive(version, async () => {
        const cache = await ensureDecryptedCache(activeVault);
        const serializedBackup = await exportEncryptedBackup({
          owner: activeVault.owner,
          vaultId: activeVault.vaultId,
          keyVersion: activeVault.keyVersion,
          backupPassword: request.backupPassword,
          items: cache.allItems,
        });
        if (!vaultActive()) return await resolveStatus();
        resetLockTimer();
        return { serializedBackup };
      });
    }

    async function commitBatchImport(
      sourceItems: ReadonlyArray<{
        itemId: string;
        revision: number;
        plaintext: VaultRecordPlaintext;
      }>,
      expectedNonces?: Map<string, string>,
    ): Promise<VaultResult> {
      const existingEnv = await readVault(activeVault.owner);
      let encryptionCount =
        existingEnv?.version === 2
          ? (existingEnv.recordEncryptionCount ?? 0)
          : activeVault.recordEncryptionCount;

      // Validate and encrypt every item in memory BEFORE mutating IndexedDB.
      const stagedRecords: StoredEncryptedRecord[] = [];
      for (const item of sourceItems) {
        assertNonceBudget(encryptionCount);
        const envelope = await encryptRecord({
          vaultKey: activeVault.key,
          owner: activeVault.owner,
          vaultId: activeVault.vaultId,
          itemId: item.itemId,
          keyVersion: activeVault.keyVersion,
          clientRevision: item.revision,
          plaintext: item.plaintext,
          encryptionCount,
        });
        const reqVer = recordRequiresReaderVersion(item.plaintext);
        stagedRecords.push({
          ownerKey: ownerStorageKey(activeVault.owner),
          itemId: item.itemId,
          revision: item.revision,
          keyVersion: activeVault.keyVersion,
          updatedAt: item.plaintext.updatedAt,
          ciphertextBytes: envelope.ciphertext.length,
          envelope,
          ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
        });
        encryptionCount += 1;
      }

      if (!vaultActive()) return { state: "locked" };
      await commitRecordMutation(recordVault, {
        kind: "upsert",
        records: stagedRecords,
        ...(expectedNonces ? { expectedNonces } : {}),
      });
      invalidateDecryptedCache();
      if (stagedRecords.length > 0) {
        activeVault.recordEncryptionCount = encryptionCount;
        notifySync(true);
        scheduleSync(150);
      }
      resetLockTimer(true);
      return { importedCount: stagedRecords.length };
    }

    if (request.action === "import-backup") {
      return runExclusive(version, async () => {
        const imported = await importEncryptedBackup({
          owner: activeVault.owner,
          backupPassword: request.backupPassword,
          serializedBackup: request.serializedBackup,
        });
        const currentRecords = await listEncryptedRecords(activeVault.owner);
        const currentById = new Map(
          currentRecords.map((record) => [record.itemId, record]),
        );
        const itemsToStage: Array<{
          itemId: string;
          revision: number;
          plaintext: VaultRecordPlaintext;
        }> = [];
        // Map imported collection IDs to fresh IDs so restored items keep collection links intact.
        const remappedCollections = new Map<string, string>();
        for (const item of imported.items) {
          if (isCollectionRecord(item.plaintext)) {
            remappedCollections.set(
              item.itemId,
              "item_" + crypto.randomUUID().replaceAll("-", ""),
            );
          }
        }
        for (const item of imported.items) {
          if (item.plaintext.schema === 2) {
            if (!secureNotesEnabled(activeVault))
              return {
                error:
                  "Restoring typed vault items is disabled for this vault.",
              };
            if (isVaultSettingsRecord(item.plaintext)) {
              const currentSettings = currentById.get(VAULT_SETTINGS_ITEM_ID);
              itemsToStage.push({
                itemId: VAULT_SETTINGS_ITEM_ID,
                revision: Math.max(
                  item.revision,
                  (currentSettings?.revision ?? 0) + 1,
                ),
                plaintext: item.plaintext,
              });
              continue;
            }
            if (isCollectionRecord(item.plaintext)) {
              itemsToStage.push({
                itemId: remappedCollections.get(item.itemId)!,
                revision: 1,
                plaintext: item.plaintext,
              });
              continue;
            }
            const remappedIds = item.plaintext.collectionIds?.map(
              (id) => remappedCollections.get(id) ?? id,
            );
            itemsToStage.push({
              itemId: "item_" + crypto.randomUUID().replaceAll("-", ""),
              revision: 1,
              plaintext: {
                ...item.plaintext,
                ...(remappedIds ? { collectionIds: remappedIds } : {}),
              },
            });
            continue;
          }
          const current = currentById.get(item.itemId);
          if (
            current &&
            (await decryptStoredItem(activeVault, current)).schema !== 1
          )
            return {
              error:
                "This backup cannot overwrite a non-login item with a login.",
            };
          const remappedLoginColIds = item.plaintext.collectionIds?.map(
            (id) => remappedCollections.get(id) ?? id,
          );
          const nextRevision = Math.max(
            item.revision,
            await nextLocalRecordRevision(
              activeVault.owner,
              item.itemId,
              currentRecords,
            ),
          );
          itemsToStage.push({
            itemId: item.itemId,
            revision: nextRevision,
            plaintext: {
              ...item.plaintext,
              ...(remappedLoginColIds
                ? { collectionIds: remappedLoginColIds }
                : {}),
            },
          });
        }
        return commitBatchImport(
          itemsToStage,
          config?.vaultSync && activeVault.vaultMode === "cloud"
            ? new Map(
                currentRecords.map((record) => [
                  record.itemId,
                  record.envelope.nonce,
                ]),
              )
            : undefined,
        );
      });
    }

    if (request.action === "import-credentials") {
      return runExclusive(version, async () => {
        const now = new Date().toISOString();
        const duplicateMode =
          request.duplicateMode ??
          (request.skipDuplicates === false ? "keep-both" : "skip");
        const shouldCreateCollections = request.createCollections !== false;
        const cache = await ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };

        const seenExact = new Set<string>();
        const existingByAccount = new Map<string, (typeof cache.items)[number]>();
        for (const item of cache.items) {
          seenExact.add(credentialDuplicateKey(item.plaintext));
          const accKey = credentialAccountMatchKey(item.plaintext);
          if (accKey && !existingByAccount.has(accKey)) {
            existingByAccount.set(accKey, item);
          }
        }

        // Map existing encrypted collections by lowercase title.
        const collectionsByTitle = new Map<string, string>();
        for (const entry of cache.allItems) {
          if (isCollectionRecord(entry.plaintext)) {
            collectionsByTitle.set(
              entry.plaintext.title.trim().toLowerCase(),
              entry.itemId,
            );
          }
        }

        const newCollectionsToStage: Array<{
          itemId: string;
          revision: number;
          plaintext: VaultRecordPlaintext;
        }> = [];

        const resolveCollectionIds = (
          names: readonly string[] | undefined,
        ): string[] => {
          if (!shouldCreateCollections || !names?.length) return [];
          const ids: string[] = [];
          for (const rawName of names) {
            const trimmed = rawName.trim().slice(0, 128);
            if (!trimmed) continue;
            const norm = trimmed.toLowerCase();
            let colId = collectionsByTitle.get(norm);
            if (!colId) {
              colId = `item_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
              collectionsByTitle.set(norm, colId);
              newCollectionsToStage.push({
                itemId: colId,
                revision: 1,
                plaintext: {
                  schema: 2,
                  type: "COLLECTION",
                  title: trimmed,
                  createdAt: now,
                  updatedAt: now,
                },
              });
            }
            if (!ids.includes(colId)) ids.push(colId);
          }
          return ids.slice(0, 20);
        };

        const itemsToStage: Array<{
          itemId: string;
          revision: number;
          plaintext: VaultRecordPlaintext;
        }> = [];
        const expectedNonces = new Map<string, string>();
        const mergeHistoryPairs: Array<{
          itemId: string;
          previous: CredentialRecordPlaintext;
          next: CredentialRecordPlaintext;
        }> = [];
        let skippedCount = 0;
        let mergedCount = 0;
        let addedCount = 0;

        for (const entry of request.entries) {
          const exactKey = credentialDuplicateKey(entry);
          if (duplicateMode !== "keep-both" && seenExact.has(exactKey)) {
            skippedCount += 1;
            continue;
          }
          const linkedColIds = resolveCollectionIds(entry.collections);

          if (duplicateMode === "merge") {
            const accKey = credentialAccountMatchKey(entry);
            const existing = accKey ? existingByAccount.get(accKey) : undefined;
            if (existing) {
              const prev = existing.plaintext;
              const mergedAdditionalUrls = [
                ...new Set([
                  ...(prev.additionalUrls ?? []),
                  ...(entry.additionalUrls ?? []),
                  ...(entry.url && entry.url !== prev.url ? [entry.url] : []),
                ]),
              ].slice(0, 20);
              const mergedColNames = [
                ...new Set([
                  ...(prev.collections ?? []),
                  ...(entry.collections ?? []),
                ]),
              ].slice(0, 20);
              const mergedColIds = [
                ...new Set([...(prev.collectionIds ?? []), ...linkedColIds]),
              ].slice(0, 20);
              const mergedCustom = [...prev.custom];
              for (const field of entry.custom) {
                if (
                  mergedCustom.length < 20 &&
                  !mergedCustom.some(
                    (c) => c.label === field.label && c.value === field.value,
                  )
                ) {
                  mergedCustom.push(field);
                }
              }
              const nextPassword = entry.password || prev.password;
              const pwChanged = Boolean(
                entry.password && entry.password !== prev.password,
              );
              const mergedPlaintext: CredentialRecordPlaintext = {
                ...prev,
                title: prev.title || entry.title,
                url: prev.url || entry.url,
                username: prev.username || entry.username,
                password: nextPassword,
                notes:
                  entry.notes && entry.notes !== prev.notes
                    ? prev.notes
                      ? `${prev.notes}\n\n${entry.notes}`.slice(0, 16384)
                      : entry.notes
                    : prev.notes,
                favorite: prev.favorite || entry.favorite,
                custom: mergedCustom,
                updatedAt: now,
                ...(prev.email || entry.email
                  ? { email: prev.email || entry.email }
                  : {}),
                ...(prev.alternateUsername || entry.alternateUsername
                  ? {
                      alternateUsername:
                        prev.alternateUsername || entry.alternateUsername,
                    }
                  : {}),
                ...(mergedAdditionalUrls.length
                  ? { additionalUrls: mergedAdditionalUrls }
                  : {}),
                ...(mergedColNames.length
                  ? { collections: mergedColNames }
                  : {}),
                ...(mergedColIds.length ? { collectionIds: mergedColIds } : {}),
                ...(prev.totp || entry.totp
                  ? { totp: prev.totp || entry.totp }
                  : {}),
                ...(pwChanged
                  ? { passwordChangedAt: now }
                  : prev.passwordChangedAt
                    ? { passwordChangedAt: prev.passwordChangedAt }
                    : {}),
              };
              const nextRev = existing.revision + 1;
              itemsToStage.push({
                itemId: existing.itemId,
                revision: nextRev,
                plaintext: mergedPlaintext,
              });
              expectedNonces.set(existing.itemId, existing.editToken);
              mergeHistoryPairs.push({
                itemId: existing.itemId,
                previous: prev,
                next: mergedPlaintext,
              });
              // Prevent a second row in the same CSV from colliding on revision/nonce
              existingByAccount.delete(accKey!);
              seenExact.add(exactKey);
              mergedCount += 1;
              continue;
            }
          }

          seenExact.add(exactKey);
          const itemId = `item_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
          itemsToStage.push({
            itemId,
            revision: 1,
            plaintext: {
              schema: 1 as const,
              ...entry,
              ...(linkedColIds.length ? { collectionIds: linkedColIds } : {}),
              updatedAt: now,
              ...(entry.password && !entry.passwordChangedAt
                ? { passwordChangedAt: now }
                : {}),
            },
          });
          addedCount += 1;
        }

        const allToStage = [...newCollectionsToStage, ...itemsToStage];
        if (!allToStage.length) {
          return {
            importedCount: 0,
            mergedCount: 0,
            skippedCount,
            collectionsCreated: 0,
          };
        }
        if (!vaultActive()) return { state: "locked" };
        const result = await commitBatchImport(
          allToStage,
          expectedNonces.size > 0 ? expectedNonces : undefined,
        );
        if ("error" in result || "state" in result) return result;
        if (mergeHistoryPairs.length > 0 && vaultActive()) {
          const prefs = await readPreferences();
          for (const pair of mergeHistoryPairs) {
            await recordItemRevision(
              ...historyScope,
              pair.itemId,
              pair.previous,
              pair.next,
              {
                retentionLimit: prefs.historyRetentionLimit,
                reason: "merge",
                now,
              },
            ).catch(() => {});
          }
        }
        return {
          importedCount: addedCount + mergedCount,
          mergedCount,
          skippedCount,
          collectionsCreated: newCollectionsToStage.length,
        };
      });
    }

    const attachmentResult = await handleAttachmentAction(
      request,
      vaultActionCtx,
    );
    if (attachmentResult) return attachmentResult;

    const sharingResult = await handleSharingAction(request, vaultActionCtx);
    if (sharingResult) return sharingResult;

    return { error: "Unsupported vault request." };
  }

  browser.contextMenus?.onClicked.addListener((info, tab) => {
    if (info.menuItemId !== contextMenuId || tab?.id === undefined) return;
    const topOrigin = parseUrlInfo(tab.url ?? info.pageUrl ?? "").origin;
    const frameId = info.frameId ?? 0;
    const origin =
      frameId === 0 ? topOrigin : parseUrlInfo(info.frameUrl ?? "").origin;
    if (!topOrigin || !origin || !topOrigin.startsWith("https://") || origin !== topOrigin)
      return;
    const frame = { tabId: tab.id, topOrigin, origin, frameId };
    void ready
      .then(async () => {
        const vault = unlocked;
        if (
          vault &&
          vault.expiresAt > Date.now() &&
          origin.startsWith("https://")
        ) {
          const { items } = await ensureDecryptedCache(vault);
          const matches = matchCredentialsByOrigin(items, origin).filter(
            ({ plaintext }) => plaintext.password,
          );
          if (matches.length === 1) {
            const target = await probeLoginFrame(frame, true).catch(() => null);
            if (target) {
              const item = matches[0]!;
              const result = await handle(
                {
                  action: "fill-login",
                  target,
                  itemId: item.itemId,
                  editToken: item.editToken,
                },
                popupPage,
                true,
              );
              if ("loginFilled" in result) return;
            }
          }
        }
        await browser.storage.session.set({
          [CONTEXT_FRAME_KEY]: { ...frame, expiresAt: Date.now() + 120_000 },
        });
        try {
          await browser.action.openPopup();
        } catch {
          await browser.action.setTitle({
            tabId: frame.tabId,
            title: "Open PassLuma and choose Autofill",
          });
        }
      })
      .catch(() => {});
  });

  browser.tabs.onRemoved.addListener((tabId) => {
    inlineAutofillDomain.onTabRemoved(tabId);
    webAuthnDomain.clearForTab(tabId);
  });
  browser.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (
      !changeInfo.url &&
      changeInfo.status !== "loading" &&
      changeInfo.status !== "complete"
    ) {
      return;
    }
    if (changeInfo.url || changeInfo.status === "loading") {
      const nextOrigin = parsePageUrl(changeInfo.url ?? tab.url ?? "")?.origin;
      webAuthnDomain.clearForTab(tabId, nextOrigin);
    }
    inlineAutofillDomain.onTabUpdated(tabId, changeInfo, tab);
  });

  browser.runtime.onConnect.addListener((port) => {
    if (port.name === "login-observer") {
      const source = loginObserverSender(port.sender);
      if (!source) {
        port.disconnect();
        return;
      }
      let disconnected = false;
      port.onDisconnect.addListener(() => {
        disconnected = true;
        loginObservers.delete(port);
      });
      void Promise.all([
        trustedLoginStorage,
        loginPrompts.enabled(source.origin),
        ready,
      ])
        .then(([trusted, enabled]) => {
          if (disconnected) return;
          if (!trusted) {
            port.disconnect();
            return;
          }
          loginObservers.add(port);
          port.postMessage(
            Boolean(enabled && unlocked && unlocked.expiresAt > Date.now()),
          );
        })
        .catch(() => {});
      return;
    }
    if (port.name === "inline-autofill") {
      if (!inlineFrameSender(port.sender)) {
        port.disconnect();
        return;
      }
      inlinePickers.add(port);
      port.onDisconnect.addListener(() => inlinePickers.delete(port));
      void ready
        .then(() => {
          if (!inlinePickers.has(port)) return;
          if (!unlocked || unlocked.expiresAt <= Date.now()) {
            inlinePickers.delete(port);
            port.disconnect();
            return;
          }
          port.postMessage(lockVersion);
        })
        .catch(() => inlinePickers.delete(port));
      return;
    }
    if (port.name !== "vault-state") return;
    const page = port.sender?.url?.split(/[?#]/, 1)[0];
    if (
      port.sender?.id !== browser.runtime.id ||
      (page !== vaultPage && page !== popupPage)
    ) {
      port.disconnect();
      return;
    }
    void ready
      .then(() => {
        if (!unlocked || unlocked.expiresAt <= Date.now()) {
          port.disconnect();
        } else {
          scheduleSync(0);
        }
      })
      .catch(() => {});
  });

  browser.permissions.onAdded.addListener(() => {
    armLoginObservers(Boolean(unlocked && unlocked.expiresAt > Date.now()));
  });

  browser.permissions.onRemoved.addListener(() => {
    armLoginObservers(Boolean(unlocked && unlocked.expiresAt > Date.now()));
  });

  const handleShareHandoffMessage = (
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    message: any,
    sender: { url?: string; frameId?: number; tab?: { active?: boolean } },
    respond: (res: unknown) => void,
  ): boolean => {
    if (!message?.passLumaShareHandoff) return false;
    // SEC-31: Parse sender URL strictly (exact origin + /shared path) and
    // require an active top-level frame so lookalike origins, iframes, or
    // background tabs cannot inject share claim secrets or open vault tabs.
    let parsedSenderUrl: URL;
    try {
      parsedSenderUrl = new URL(sender.url ?? "");
    } catch {
      return false;
    }
    if (
      parsedSenderUrl.origin !== "https://passluma.com" ||
      (parsedSenderUrl.pathname !== "/shared" &&
        parsedSenderUrl.pathname !== "/shared/") ||
      sender.frameId !== 0 ||
      sender.tab?.active !== true
    ) {
      return false;
    }
    const payload = message.passLumaShareHandoff as {
      shareId?: unknown;
      email?: unknown;
      claim?: unknown;
    };
    const shareId =
      typeof payload.shareId === "string" ? payload.shareId.slice(0, 128) : "";
    const email =
      typeof payload.email === "string" ? payload.email.slice(0, 254) : "";
    const claim =
      typeof payload.claim === "string" ? payload.claim.slice(0, 128) : "";
    void (async () => {
      if (shareId && claim) {
        await browser.storage.session
          .set({
            [PENDING_SHARE_CLAIM_SESSION_KEY]: {
              shareId,
              email,
              claim,
              storedAt: Date.now(),
            },
          })
          .catch(() => undefined);
      }
      const targetUrl = browser.runtime.getURL("/vault.html#sharing");
      await browser.tabs.create({ url: targetUrl }).catch(() => undefined);
      respond({ ok: true });
    })();
    return true;
  };

  browser.runtime.onMessage.addListener(
    createMessageRouter({
      runtimeId: browser.runtime.id,
      handlers: [
        handleClipboardClearMessage,
        handleShareHandoffMessage,
        popupAuthDomain.handleMessage,
        inlineAutofillDomain.handleMessage,
        webAuthnDomain.handleMessage,
        syncDomain.handleMessage,
      ],
      handleVault: handle,
    }),
  );
});

function cloudMetadataFromLocal(
  existing: LocalSyncedVaultEnvelopeV2,
): CloudVaultMetadata {
  if (
    Boolean(existing.recoveryEnvelope) !== Boolean(existing.recoveryPublicKey)
  ) {
    throw new Error("Incomplete local synced vault metadata");
  }
  return {
    vaultId: existing.vaultId,
    revision: existing.revision,
    keyVersion: existing.keyVersion,
    keyEnvelope: existing.keyEnvelope,
    ...(existing.recoveryEnvelope && existing.recoveryPublicKey
      ? {
          recoveryEnvelope: existing.recoveryEnvelope,
          recoveryPublicKey: existing.recoveryPublicKey,
        }
      : {}),
  };
}
