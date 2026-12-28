import { z } from "zod";
import { parseUrlInfo } from "./origin-match.js";
import { isValidTotpSetup } from "./totp.js";
import { MAX_RECORD_CUSTOM_FIELDS } from "@passluma/crypto";

export const CREDENTIAL_LIMITS = {
  titleMax: 256,
  urlMax: 2048,
  usernameMax: 512,
  passwordMax: 4096,
  notesMax: 16384,
  customLabelMax: 128,
  customValueMax: 2048,
  customMaxFields: MAX_RECORD_CUSTOM_FIELDS,
} as const;

export const THEME_OPTIONS = ["system", "light", "dark"] as const;
export type ThemePreference = (typeof THEME_OPTIONS)[number];

export const AUTO_LOCK_MINUTES_OPTIONS = [1, 5, 15, 30, 60, 0] as const;
export type AutoLockMinutes = (typeof AUTO_LOCK_MINUTES_OPTIONS)[number];

export const CLIPBOARD_CLEAR_SECONDS_OPTIONS = [0, 15, 30, 60] as const;
export type ClipboardClearSeconds =
  (typeof CLIPBOARD_CLEAR_SECONDS_OPTIONS)[number];

export const HISTORY_RETENTION_LIMIT_OPTIONS = [0, 5, 10, 20, 50] as const;
export type HistoryRetentionLimit =
  (typeof HISTORY_RETENTION_LIMIT_OPTIONS)[number];

export const PASSWORD_MAX_AGE_DAYS_OPTIONS = [0, 90, 180, 365] as const;
export type PasswordMaxAgeDays = (typeof PASSWORD_MAX_AGE_DAYS_OPTIONS)[number];

export const customFieldSchema = z.object({
  label: z
    .string()
    .trim()
    .min(1, "Field label is required.")
    .max(
      CREDENTIAL_LIMITS.customLabelMax,
      `Label must be at most ${CREDENTIAL_LIMITS.customLabelMax} characters.`,
    ),
  value: z
    .string()
    .max(
      CREDENTIAL_LIMITS.customValueMax,
      `Value must be at most ${CREDENTIAL_LIMITS.customValueMax} characters.`,
    ),
  hidden: z.boolean().optional(),
});

const websiteSchema = z
  .string()
  .trim()
  .max(CREDENTIAL_LIMITS.urlMax)
  .refine((value) => !value || parseUrlInfo(value).valid, {
    message: "Enter a valid website domain or http(s) URL.",
  });

export const credentialDetailsSchema = z.object({
  email: z.string().trim().max(512).optional(),
  alternateUsername: z.string().trim().max(512).optional(),
  additionalUrls: z.array(websiteSchema).max(20).optional(),
  onlyAutofillAddedWebsites: z.boolean().optional(),
  collections: z.array(z.string().trim().max(128)).max(20).optional(),
  totp: z
    .string()
    .trim()
    .max(2048)
    .refine((value) => !value || isValidTotpSetup(value), {
      message: "Enter a Base32 setup key or a supported TOTP setup URL.",
    })
    .optional(),
});

export const credentialFormSchema = z.object({
  ...credentialDetailsSchema.shape,
  title: z
    .string()
    .trim()
    .min(1, "Enter a title for this credential.")
    .max(
      CREDENTIAL_LIMITS.titleMax,
      `Title must be at most ${CREDENTIAL_LIMITS.titleMax} characters.`,
    ),
  url: websiteSchema,
  username: z
    .string()
    .trim()
    .max(
      CREDENTIAL_LIMITS.usernameMax,
      `Username must be at most ${CREDENTIAL_LIMITS.usernameMax} characters.`,
    ),
  password: z
    .string()
    .max(
      CREDENTIAL_LIMITS.passwordMax,
      `Password must be at most ${CREDENTIAL_LIMITS.passwordMax} characters.`,
    ),
  notes: z
    .string()
    .max(
      CREDENTIAL_LIMITS.notesMax,
      `Notes must be at most ${CREDENTIAL_LIMITS.notesMax} characters.`,
    ),
  favorite: z.boolean(),
  custom: z
    .array(customFieldSchema)
    .max(
      CREDENTIAL_LIMITS.customMaxFields,
      `At most ${CREDENTIAL_LIMITS.customMaxFields} custom fields are allowed.`,
    ),
});

export type CredentialFormValues = z.infer<typeof credentialFormSchema>;

export const vaultPreferencesSchema = z.object({
  theme: z.enum(THEME_OPTIONS),
  autoLockMinutes: z.union([
    z.literal(1),
    z.literal(5),
    z.literal(15),
    z.literal(30),
    z.literal(60),
    z.literal(0),
  ]),
  clipboardClearSeconds: z.union([
    z.literal(0),
    z.literal(15),
    z.literal(30),
    z.literal(60),
  ]),
  pinnedExtension: z.boolean().default(false),
  historyRetentionLimit: z
    .union([
      z.literal(0),
      z.literal(5),
      z.literal(10),
      z.literal(20),
      z.literal(50),
    ])
    .default(10),
  passwordMaxAgeDays: z
    .union([z.literal(0), z.literal(90), z.literal(180), z.literal(365)])
    .default(0),
  passkeysEnabled: z.boolean().default(true),
  showRichIcons: z.boolean().default(true),
  breachChecksEnabled: z.boolean().default(true),
});

export type VaultPreferences = z.infer<typeof vaultPreferencesSchema>;

export const DEFAULT_VAULT_PREFERENCES: VaultPreferences = {
  theme: "dark",
  autoLockMinutes: 0,
  clipboardClearSeconds: 30,
  pinnedExtension: false,
  historyRetentionLimit: 10,
  passwordMaxAgeDays: 0,
  passkeysEnabled: true,
  showRichIcons: true,
  breachChecksEnabled: true,
};
