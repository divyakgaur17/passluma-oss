import { z } from "zod";
import {
  AUTHENTICATOR_RECOVERY_CODE_LENGTH,
  SECURE_NOTE_COLORS,
} from "@passluma/crypto";
import {
  credentialDetailsSchema,
  vaultPreferencesSchema,
} from "@passluma/vault-core";
import { loginTargetSchema } from "../browser-autofill";
import { ITEM_USAGE_EVENTS } from "../item-history";
import { notificationChangeSchema } from "../vault-notifications";

export const ownerSchema = z.object({
  issuer: z.string().min(1).max(512),
  subject: z.string().min(1).max(512),
});

export const customFieldInputSchema = z.object({
  label: z.string().max(128),
  value: z.string().max(2048),
  hidden: z.boolean().optional(),
});

export const itemIdSchema = z.string().regex(/^[A-Za-z0-9_-]{8,128}$/);

export const vaultRecordInputSchema = z.object({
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



export const autoLockMinutesSchema = z.union([
  z.literal(0),
  z.literal(1),
  z.literal(5),
  z.literal(15),
  z.literal(30),
  z.literal(60),
]);

export const noteTargetSchema = z.object({
  itemId: z.string().min(1).max(128),
  editToken: z.string().min(1).max(128),
});

export const vaultRequestSchema = z.discriminatedUnion("action", [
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
    action: z.literal("unlock-biometric"),
    sessionId: z.string().min(1).max(256).optional(),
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

