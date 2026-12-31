import type { NotificationChange, VaultInbox } from "./vault-notifications";
import type { ItemRevisionEntry, ItemUsageEvent } from "./item-history";
import type {
  RecipientLookupSummary,
  ShareHistoryEventView,
  SharingIdentityView,
  SharingOverviewResult,
} from "./vault-sharing";
import type { AttachmentQuotaSummary } from "./vault-store";
import type {
  AutoLockMinutes,
  PasswordHealthReport,
  VaultPreferences,
} from "@passluma/vault-core";
import { browser } from "wxt/browser";
import type {
  CollectionRecordPlaintext,
  SecureNoteRecordPlaintext,
  SharePermission,
  SharingPublicKeyBundleV1,
  TypedVaultItemPlaintext,
  VaultAttachmentRefV1,
  VaultItemPlaintext,
} from "@passluma/crypto";
import type { CredentialRecordPlaintext } from "./vault-crypto";
import type { LoginTarget } from "./browser-autofill";
import type { PopupPasskeySummary } from "./passkey-protocol";

export type DistributiveOmit<T, K extends PropertyKey> = T extends unknown
  ? Omit<T, K>
  : never;

export type VaultRecordInput = Omit<
  CredentialRecordPlaintext,
  "schema" | "updatedAt"
>;

export type DecryptedVaultItem = {
  itemId: string;
  revision: number;
  editToken: string;
  plaintext: CredentialRecordPlaintext;
  lastUsedAt?: string;
  useCount?: number;
};

export type SecureNoteInput = Pick<
  SecureNoteRecordPlaintext,
  | "title"
  | "notes"
  | "favorite"
  | "custom"
  | "template"
  | "collectionIds"
  | "color"
  | "requireMasterPassword"
>;

export type DecryptedSecureNote = Omit<DecryptedVaultItem, "plaintext"> & {
  plaintext: SecureNoteRecordPlaintext;
};

export type TypedItemInput = DistributiveOmit<
  TypedVaultItemPlaintext,
  "schema" | "createdAt" | "updatedAt" | "trashedAt"
>;

export type DecryptedUniversalItem = {
  itemId: string;
  revision: number;
  editToken: string;
  plaintext: VaultItemPlaintext;
  lastUsedAt?: string;
};

export type DecryptedCollection = {
  itemId: string;
  revision: number;
  editToken: string;
  plaintext: CollectionRecordPlaintext;
};

export type ItemTarget = { itemId: string; editToken: string };
type NoteTarget = ItemTarget;

export type AutofillCardSummary = {
  itemId: string;
  editToken: string;
  title: string;
  cardBrand: string;
  maskedNumber: string;
  cardholderName: string;
  expirationMonth: number;
  expirationYear: number;
  cardType: string;
};

export type AutofillIdentitySummary = {
  itemId: string;
  editToken: string;
  kind: "PERSONAL_IDENTITY" | "ADDRESS";
  title: string;
  subtitle: string;
};

export type AutofillTotpSummary = {
  itemId: string;
  editToken: string;
  title: string;
  subtitle: string;
};

export type FormAutofillCapabilities = {
  origin: string;
  hasPaymentForm: boolean;
  hasIdentityForm: boolean;
  hasAddressForm: boolean;
  hasShippingAddress?: boolean;
  hasBillingAddress?: boolean;
  hasContactForm?: boolean;
  hasTotpForm?: boolean;
  formSignature: string;
};

export type VaultUnlockedStatus = {
  state: "unlocked";
  expiresAt: number;
  autoLockMinutes: AutoLockMinutes;
  remembered?: boolean;
  historyWarning?: boolean;
  secureNotesPilot?: true;
  vaultMode: "local" | "cloud";
  vaultId?: string;
  revision?: number;
  recordEncryptionCount?: number;
  hasRecoveryKey?: boolean;
  email?: string;
};

export type SignOutMode = "sync" | "keep-cache" | "discard-cache";

export type SignOutStatus = {
  signedIn: boolean;
  email?: string;
  hasCachedVault: boolean;
  unsyncedCount: number;
  localOnlyCount: number;
  canSyncNow: boolean;
  blocked: boolean;
};

export type VaultRequest =
  | {
      action:
        "status" | "lock" | "sync-now" | "sync-status" | "sign-out-status";
    }
  | { action: "sign-out"; mode: SignOutMode; sessionId?: string }
  | {
      action: "refresh-vault" | "sync-email" | "clear-revoked-cache";
      sessionId: string;
    }
  | { action: "list-items"; backgroundRefresh?: boolean }
  | { action: "list-passkeys"; backgroundRefresh?: boolean }
  | { action: "list-popup-data"; backgroundRefresh?: boolean }
  | { action: "list-notes"; backgroundRefresh?: boolean }
  | { action: "refresh-account-events"; sessionId: string }
  | { action: "change-notification"; scope: string; change: NotificationChange }
  | { action: "list-vault-items"; backgroundRefresh?: boolean }
  | { action: "save-note"; target?: NoteTarget; plaintext: SecureNoteInput }
  | ({
      action: "change-note";
      operation: "duplicate" | "trash" | "restore" | "delete";
    } & NoteTarget)
  | {
      action: "save-vault-item";
      target?: ItemTarget;
      plaintext: TypedItemInput;
    }
  | ({
      action: "change-vault-item";
      operation: "duplicate" | "trash" | "restore" | "delete" | "toggle-favorite";
    } & ItemTarget)
  | {
      action: "bulk-change-vault-items";
      targets: ItemTarget[];
      operation:
        | "trash"
        | "restore"
        | "delete"
        | "favorite"
        | "unfavorite"
        | "add-collection"
        | "remove-collection";
      collectionId?: string;
    }
  | {
      action: "save-collection";
      target?: ItemTarget;
      title: string;
      description?: string;
    }
  | ({ action: "delete-collection" } & ItemTarget)
  | { action: "probe-login"; allowFrames?: boolean }
  | { action: "probe-form-autofill" }
  | {
      action: "fill-payment-card";
      origin: string;
      formSignature: string;
      itemId: string;
      editToken: string;
    }
  | {
      action: "fill-personal-info";
      origin: string;
      formSignature: string;
      itemId: string;
      editToken: string;
    }
  | {
      action: "fill-totp";
      origin: string;
      formSignature: string;
      itemId: string;
      editToken: string;
    }
  | { action: "password-history"; generated?: string; itemId?: string }
  | { action: "list-all-password-history" }
  | { action: "item-history"; itemId: string }
  | {
      action: "restore-item-revision";
      itemId: string;
      editToken: string;
      revisionId: string;
    }
  | { action: "delete-item-revision"; itemId: string; revisionId?: string }
  | { action: "clear-all-item-history" }
  | { action: "record-item-usage"; itemId: string; event: ItemUsageEvent }
  | { action: "inline-autofill-status" }
  | { action: "list-paused-autofill-origins" }
  | { action: "pause-inline-autofill"; origin: string }
  | { action: "resume-inline-autofill"; origin: string }
  | {
      action: "fill-login";
      target: LoginTarget;
      itemId: string;
      editToken: string;
    }
  | { action: "site-login-status" }
  | {
      action: "enable-site-login" | "disable-site-login";
      origin: string;
    }
  | { action: "discard-site-login"; proposalId: string }
  | { action: "confirm-site-login"; proposalId: string; editToken?: string }
  | {
      action: "resolve-sync";
      itemId: string;
      mutationId: string;
      cloudRevision: number;
      choice: "local" | "cloud" | "both";
    }
  | {
      action: "lock-device" | "purge-account";
      owner: { issuer: string; subject: string };
    }
  | { action: "set-auto-lock"; autoLockMinutes: AutoLockMinutes }
  | { action: "sync-preferences"; preferences: VaultPreferences }
  | { action: "setup"; sessionId: string; password: string }
  | {
      action: "unlock";
      password: string;
      sessionId?: string;
      keepUnlocked?: boolean;
      trustedBrowserEmail?: string;
    }
  | { action: "sign-in-browser"; password: string; sessionId: string }
  | { action: "unlock-biometric"; sessionId?: string }
  | { action: "unlock-recovery"; recoveryKey: string; sessionId?: string }
  | { action: "upgrade-cloud"; sessionId: string; password: string }
  | {
      action: "recover-device";
      sessionId: string;
      recoveryKey: string;
      totpCode?: string;
    }
  | {
      action: "change-password";
      sessionId?: string;
      currentPassword: string;
      newPassword: string;
    }
  | {
      action: "rotate-key";
      sessionId: string;
      currentPassword: string;
      newPassword?: string;
    }
  | { action: "confirm-master-password"; sessionId: string; password: string }
  | { action: "verify-master-password"; password: string }
  | ({
      action: "rotate-recovery";
      sessionId?: string;
      password: string;
      expectedRevision: number;
    } & ({ recoveryKey: string } | { disable: true }))
  | {
      action: "save-item";
      itemId?: string;
      editToken?: string;
      plaintext: VaultRecordInput;
    }
  | { action: "delete-item"; itemId: string; editToken?: string }
  | { action: "export-csv"; password: string; sessionId?: string }
  | { action: "export-backup"; backupPassword: string }
  | {
      action: "import-backup";
      backupPassword: string;
      serializedBackup: string;
    }
  | {
      action: "import-credentials";
      entries: VaultRecordInput[];
      skipDuplicates?: boolean;
      duplicateMode?: "skip" | "merge" | "keep-both";
      createCollections?: boolean;
    }
  | { action: "attachment-quota"; sessionId?: string }
  | { action: "check-password-breaches"; sessionId?: string }
  | {
      action: "upload-item-attachment";
      itemId: string;
      editToken: string;
      fileName: string;
      mimeType: string;
      base64Data: string;
      sessionId?: string;
    }
  | {
      action: "download-item-attachment";
      itemId: string;
      attachmentId: string;
      sessionId?: string;
    }
  | {
      action: "delete-item-attachment";
      itemId: string;
      editToken: string;
      attachmentId: string;
      sessionId?: string;
    }
  | {
      action: "sharing-overview";
      sessionId?: string;
      refresh?: boolean;
    }
  | { action: "sharing-rotate-identity"; sessionId?: string }
  | {
      action: "sharing-lookup-recipient";
      sessionId: string;
      email: string;
    }
  | { action: "sharing-create-link"; sessionId: string; itemId: string }
  | { action: "sharing-list-links"; sessionId: string }
  | { action: "sharing-revoke-link"; sessionId: string; linkId: string }
  | {
      action: "sharing-create";
      sessionId: string;
      itemId: string;
      recipientEmail: string;
      recipientBundle: SharingPublicKeyBundleV1;
      verifiedFingerprint: boolean;
      permission: SharePermission;
      expiresAt?: number;
    }
  | {
      action: "sharing-respond";
      sessionId: string;
      shareId: string;
      decision: "accept" | "decline";
    }
  | {
      action: "sharing-update-item";
      sessionId: string;
      shareId: string;
      plaintext: VaultItemPlaintext;
    }
  | {
      action: "sharing-update-access";
      sessionId: string;
      shareId: string;
      recipientEmail: string;
      permission: SharePermission;
      expiresAt?: number | null;
    }
  | { action: "sharing-revoke"; sessionId: string; shareId: string }
  | { action: "sharing-history"; sessionId: string; shareId: string };

export type VaultSyncStatus = {
  ready: boolean;
  needsAttention?: boolean;
  pending: number;
  message: string;
  blocked: boolean;
  conflicts: Array<{
    itemId: string;
    mutationId: string;
    cloudRevision: number;
    differences: string[];
    secureNote?: true;
    blockKeepLocal?: true;
    copyAfterDeletion?: true;
    local: { title: string; username: string } | null;
    cloud: { title: string; username: string } | null;
  }>;
};

export type VaultResult =
  | {
      state: "empty";
      trustedBrowserEmail?: string;
      trustedBrowserEmails?: string[];
    }
  | { state: "locked"; hasRecoveryKey?: boolean; email?: string }
  | (VaultUnlockedStatus & { recoveryKeyFormatted?: string })
  | { signOut: SignOutStatus }
  | { signedOut: true; tokenRevoked?: boolean }
  | { clearedRevokedCache: boolean }
  | { items: DecryptedVaultItem[] }
  | {
      popupData: {
        items: DecryptedVaultItem[];
        vaultItems: DecryptedUniversalItem[];
        passkeys: PopupPasskeySummary[];
      };
    }
  | { passkeys: PopupPasskeySummary[] }
  | { notes: DecryptedSecureNote[] }
  | {
      vaultItems: DecryptedUniversalItem[];
      healthReport: PasswordHealthReport;
      breachesCheckedAt?: string | null;
      inbox?: VaultInbox | null;
      collections: DecryptedCollection[];
    }
  | {
      breachCheck: {
        healthReport: PasswordHealthReport;
        checkedCount: number;
        failedPrefixes: number;
        checkedAt: string;
      };
    }
  | { accountEventsRefreshed: true }
  | { notificationChanged: true }
  | { noteChanged: true; itemId: string; editToken?: string }
  | { itemChanged: true; itemId: string; editToken?: string }
  | { updatedCount: number }
  | { collectionChanged: true; itemId: string }
  | { loginTarget: LoginTarget | null }
  | { loginFilled: true }
  | {
      formAutofill: FormAutofillCapabilities | null;
      cards: AutofillCardSummary[];
      identities: AutofillIdentitySummary[];
      totpItems?: AutofillTotpSummary[];
    }
  | { formFilled: true; filledFields: number }
  | { pausedAutofillOrigin: string | null }
  | { pausedOrigins: string[] }
  | { itemRevisions: ItemRevisionEntry[] }
  | { historyCleared: true }
  | { usageRecorded: true; lastUsedAt: string }
  | {
      siteLogin: {
        origin: string;
        enabled: boolean;
        proposal?: LoginProposal;
      } | null;
      activeOrigin?: string | null;
    }
  | { siteLoginHandled: true; historyWarning?: boolean }
  | { serializedBackup: string }
  | { csv: string }
  | { passwordHistory: string[] }
  | { preferencesSynced: true }
  | {
      allPasswordHistory: Array<{
        kind: "modified" | "unsaved";
        password: string;
        itemId?: string;
        title: string;
        subtitle: string;
        url?: string;
        modifiedAt?: string;
      }>;
    }
  | {
      importedCount: number;
      mergedCount?: number;
      skippedCount?: number;
      collectionsCreated?: number;
    }
  | { masterPasswordConfirmed: true }
  | { attachmentQuota: AttachmentQuotaSummary }
  | {
      attachmentUploaded: true;
      cloudSyncPending?: true;
      attachment: VaultAttachmentRefV1;
      editToken: string;
      quota: AttachmentQuotaSummary;
    }
  | {
      attachmentDownloaded: {
        fileName: string;
        mimeType: string;
        sizeBytes: number;
        base64Data: string;
        canPreviewRaster: boolean;
      };
    }
  | {
      attachmentDeleted: true;
      editToken: string;
      quota: AttachmentQuotaSummary;
    }
  | SharingOverviewResult
  | { sharingIdentityRotated: SharingIdentityView }
  | { recipientLookup: RecipientLookupSummary }
  | { sharingLink: { url: string; expiresAt: number; linkId?: string } }
  | { sharingLinks: { linkId: string; expiresAt: number }[] }
  | { sharingLinkRevoked: true }
  | { shareCreated: { shareId: string } }
  | { shareResponded: { shareId: string; status: string } }
  | { shareUpdated: { shareId: string } }
  | { shareRevoked: { shareId: string } }
  | { shareHistory: { shareId: string; events: ShareHistoryEventView[] } }
  | { sync: VaultSyncStatus }
  | { syncScheduled: true }
  | {
      error: string;
      busy?: true;
      retryBrowserSignIn?: true;
      browserVerificationRequired?: true;
      vaultNotFound?: true;
    };

export type LoginProposal = {
  id: string;
  username: string;
  origin?: string;
} & (
  | { kind: "save" | "ambiguous" }
  | { kind: "update"; title: string; editToken: string }
);

export function requestVault(request: VaultRequest): Promise<VaultResult> {
  return browser.runtime.sendMessage({ vault: request });
}
