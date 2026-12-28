import { browser } from "wxt/browser";
import { z } from "zod";
import { fromBase64Url, toBase64Url, utf8Bytes } from "@passluma/crypto";
import {
  checkPasswordBreach,
  credentialLoginIdentifier,
  detectCardBrand,
  evaluatePasswordStrength,
  extractPersonalContactOptions,
  generatePassword,
  generateTotp,
  getCardExpiryStatus,
  getSiteDisplayDomain,
  getSiteVisual,
  isRelatedSaveRedirectOrigin,
  maskCardNumber,
  matchCredentialsByOrigin,
  matchInlineAutofillCredentials,
  parseUrlInfo,
  prioritizeInlineAutofillCredentials,
  sortCredentialsByUsage,
  vaultItemSubtitle,
} from "@passluma/vault-core";
import {
  isInlineSearchAllSenderValid,
  isInlineSearchClaimSenderValid,
} from "../background-gates";
import {
  activeHttpsTab,
  activeWebTab,
  fillLogin,
  fillPaymentCardOnTab,
  fillPersonalInfoOnTab,
  fillTotpOnTab,
  probeFormAutofill,
  probeLogin,
  type AutofillFrame,
} from "../browser-autofill";
import {
  ADDRESS_FIELDS,
  extractBillingPostalAndCountry,
  INLINE_LOGIN_FIELDS,
  PAYMENT_CARD_FIELDS,
  type InlineAddressFill,
  type InlinePaymentCardFill,
} from "../inline-autofill";
import {
  mergeLastUsedTimestamp,
  readItemUsageMap,
  recordItemRevision,
} from "../item-history";
import { mergePasswordHistory, passwordHistory } from "../password-history";
import { readPreferences } from "../preferences";
import {
  mergeSubmittedCustomFields,
  parsePageUrl,
  promptSite,
  type createSiteLoginPrompts,
  type SubmittedCustomField,
  type SubmittedLogin,
} from "../site-login-prompts";
import {
  assertNonceBudget,
  encryptRecord,
  isVaultItemRecord,
  MAX_ITEM_PASSWORD_HISTORY,
  recordRequiresReaderVersion,
  type CredentialRecordPlaintext,
  type VaultOwner,
} from "../vault-crypto";
import type {
  AutofillCardSummary,
  AutofillIdentitySummary,
  AutofillTotpSummary,
  DecryptedVaultItem,
  LoginProposal,
  VaultRequest,
  VaultResult,
} from "../vault-messages";
import {
  commitRecordMutation,
  listEncryptedRecords,
  ownerStorageKey,
  readVault,
  type StoredEncryptedRecord,
} from "../vault-store";
import {
  carryOverKey,
  carryOverSchema,
  CONTEXT_FRAME_KEY,
  contextFrameSchema,
  inlineContentSender,
  inlineFrameSender,
  inlinePaused,
  inlinePauseKey,
  loginObserverSender,
  PENDING_PROMPTS_SESSION_KEY,
  stepIdentifierKey,
  stepIdentifierSchema,
  stepIdentifierValueSchema,
  type CachedVaultItem,
  type DecryptedVaultCache,
  type DomainMessageHandler,
  type UnlockedSession,
  type UnlockedVaultActionContext,
} from "./types";

const submittedCustomFieldSchema = z.object({
  label: z
    .string()
    .trim()
    .min(1)
    .max(128)
    .refine((value) => !value.startsWith("_")),
  value: z.string().trim().min(1).max(512),
  hidden: z.boolean().optional(),
});

const submittedLoginSchema = z.object({
  username: z
    .string()
    .max(512)
    .refine((value) => value.trim().length > 0),
  password: z.string().min(1).max(4096),
  pageUrl: z.string().max(2048).optional(),
  customFields: z.array(submittedCustomFieldSchema).max(2).optional(),
});

const stepUsernameSchema = z
  .string()
  .max(512)
  .refine((value) => value.trim().length > 0);

const submittedPasswordSchema = z.object({
  password: z.string().min(1).max(4096),
  username: stepUsernameSchema.optional(),
  pageUrl: z.string().max(2048).optional(),
});

const stageGeneratedPasswordSchema = z.object({
  password: z.string().min(1).max(4096),
  username: z.string().max(512).optional(),
});

const commitPendingPasswordSchema = z.object({
  password: z.string().min(1).max(4096).optional(),
  username: z.string().max(512).optional(),
});

const resolvePasswordPromptSchema = z.discriminatedUnion("mode", [
  z.object({
    mode: z.literal("replace"),
    promptId: z.string().uuid(),
    itemId: z.string().min(1).max(128),
    editToken: z.string().min(1).max(128),
  }),
  z.object({
    mode: z.literal("create"),
    promptId: z.string().uuid(),
    username: z.string().max(512).default(""),
    title: z.string().max(256).optional(),
  }),
]);

const dismissPasswordPromptSchema = z.union([
  z.object({
    promptId: z.string().uuid(),
  }),
  z.object({
    confirmationOnly: z.literal(true),
  }),
]);

const inlineLinkWebsiteSchema = z.object({
  itemId: z.string().min(1).max(128),
  editToken: z.string().min(1).max(128),
});

const inlineFillSchema = z.object({
  itemId: z.string().min(1).max(128),
  editToken: z.string().min(1).max(128),
  field: z
    .enum([
      ...INLINE_LOGIN_FIELDS,
      "totp",
      "contact_email",
      "contact_phone",
      "contact_name",
      "contact_first_name",
      "contact_last_name",
    ])
    .optional(),
  customIndex: z.number().int().nonnegative().max(19).optional(),
  rememberSelection: z.boolean().optional(),
  allowCrossOrigin: z.boolean().optional(),
  contactValue: z.string().min(1).max(320).optional(),
});

const registrationFieldSchema = z.enum([
  "email",
  "phone",
  "emailOrPhone",
  "name",
  "firstName",
  "lastName",
]);

const inlinePaymentFillSchema = z.object({
  itemId: z.string().min(1).max(128),
  editToken: z.string().min(1).max(128),
  field: z.enum(PAYMENT_CARD_FIELDS).optional(),
  targetFrameId: z.number().int().nonnegative().optional(),
});

const inlineAddressFillSchema = z.object({
  itemId: z.string().min(1).max(128),
  editToken: z.string().min(1).max(128),
  field: z.enum(ADDRESS_FIELDS).optional(),
});

const registerPaymentFrameSchema = z.object({
  active: z.boolean(),
});

const openTopPaymentPickerSchema = z.object({
  inputRect: z.object({
    left: z.number().finite(),
    top: z.number().finite(),
    right: z.number().finite(),
    bottom: z.number().finite(),
    width: z.number().finite().nonnegative(),
    height: z.number().finite().nonnegative(),
  }),
  automatic: z.boolean(),
  keyboard: z.boolean().optional(),
});

const hintListSchema = z.array(stepIdentifierValueSchema).max(10);

export type InlineAutofillDomainDeps = {
  getReady: () => Promise<void>;
  vaultPage: string;
  popupPage: string;
  inlineSearchPage: string;
  extensionOrigin: string;
  trustedLoginStorage: Promise<boolean>;
  loginPrompts: ReturnType<typeof createSiteLoginPrompts>;
  inlinePickers: Set<ReturnType<typeof browser.runtime.connect>>;
  getUnlocked: () => UnlockedSession | undefined;
  getLockVersion: () => number;
  armLoginObservers: (armed: boolean) => void;
  ensureDecryptedCache: (vault: UnlockedSession) => Promise<DecryptedVaultCache>;
  runExclusive: (
    expectedVersion: number,
    action: () => Promise<VaultResult>,
  ) => Promise<VaultResult>;
  upsertCachedItem: (vault: UnlockedSession, item: CachedVaultItem) => void;
  resetLockTimer: (forcePersist?: boolean) => void;
  notifySync: (itemsChanged?: boolean, inboxChanged?: boolean) => void;
  scheduleSync: (delay?: number) => void;
  recordUsage: import("./types").RecordItemUsageFn;
  recordGeneratedPassword: (
    vault: UnlockedSession,
    password: string,
  ) => Promise<string[]>;
  nextLocalRecordRevision: (
    owner: VaultOwner,
    itemId: string,
    existingRecords: readonly StoredEncryptedRecord[],
  ) => Promise<number>;
};

export function createInlineAutofillDomain(deps: InlineAutofillDomainDeps) {
  const inlineSearchTickets = new Map<
    number,
    { token: string; origin: string; timer: ReturnType<typeof setTimeout> }
  >();
  const inlineSearchSessions = new Map<
    number,
    { origin: string; frameId: number; expiresAt: number }
  >();
  const recentAutofillUsageAt = new Map<string, number>();
  const paymentFramesByTab = new Map<
    number,
    Map<number, { origin: string; updatedAt: number }>
  >();
  const activePaymentPickerByTab = new Map<
    number,
    { frameId: number; origin: string; expiresAt: number }
  >();
  let autofillDestination: { tabId: number; expiresAt: number } | undefined;

  function resolveBillingDefaults(
    cache: DecryptedVaultCache,
    billingAddress?: string,
  ): { postalCode?: string; country?: string } {
    const parsed = extractBillingPostalAndCountry(billingAddress);
    if (parsed.postalCode && parsed.country) return parsed;
    let fallbackPostal = parsed.postalCode;
    let fallbackCountry = parsed.country;
    for (const item of cache.allItems) {
      const p = item.plaintext;
      if (p.schema !== 2 || !isVaultItemRecord(p) || p.trashedAt) continue;
      if (p.type === "ADDRESS") {
        if (!fallbackPostal && p.postalCode?.trim()) {
          fallbackPostal = p.postalCode.trim();
        }
        if (!fallbackCountry && p.country?.trim()) {
          fallbackCountry = p.country.trim();
        }
      } else if (p.type === "PERSONAL_IDENTITY") {
        if (!fallbackPostal && p.postalCode?.trim()) {
          fallbackPostal = p.postalCode.trim();
        }
        if (!fallbackCountry && p.country?.trim()) {
          fallbackCountry = p.country.trim();
        }
      }
      if (fallbackPostal && fallbackCountry) break;
    }
    return {
      ...(fallbackPostal ? { postalCode: fallbackPostal } : {}),
      ...(fallbackCountry ? { country: fallbackCountry } : {}),
    };
  }

  function hasCrossOriginPaymentFrames(tabId: number, topOrigin: string): boolean {
    const frames = paymentFramesByTab.get(tabId);
    if (!frames) return false;
    const cutoff = Date.now() - 30 * 60_000;
    for (const [frameId, info] of frames) {
      if (info.updatedAt < cutoff) {
        frames.delete(frameId);
        continue;
      }
      if (frameId > 0 && info.origin !== topOrigin) return true;
    }
    return false;
  }

  const PASSWORD_PROMPT_TTL_MS = 180_000;
  const PASSWORD_CONFIRMATION_TTL_MS = 15_000;
  const LOCKED_PROMPT_SUPPRESSED_KEY = "passluma.lockedPromptSuppressed.v1";

  async function isLockedPromptSuppressed(): Promise<boolean> {
    const stored = await browser.storage?.session
      ?.get?.(LOCKED_PROMPT_SUPPRESSED_KEY)
      .catch(() => ({}) as Record<string, unknown>);
    return stored?.[LOCKED_PROMPT_SUPPRESSED_KEY] === true;
  }
  type PendingPasswordPrompt = {
    id: string;
    origin: string;
    submittedUrl?: string;
    password: string;
    username?: string;
    customFields?: SubmittedCustomField[];
    staged: boolean;
    expiresAt: number;
    timer: ReturnType<typeof setTimeout>;
  };
  type RecentPasswordConfirmation = {
    origin: string;
    kind: "updated" | "saved";
    itemId: string;
    title: string;
    username: string;
    hostname: string;
    weakPassword?: boolean;
    compromisedPassword?: boolean;
    expiresAt: number;
    timer: ReturnType<typeof setTimeout>;
  };
  const pendingPasswordPrompts = new Map<number, PendingPasswordPrompt>();
  const recentPasswordConfirmations = new Map<
    number,
    RecentPasswordConfirmation
  >();

  function sameRegistrableSite(a: string, b: string): boolean {
    return isRelatedSaveRedirectOrigin(a, b);
  }

  function pendingPromptAad(vault: UnlockedSession): Uint8Array<ArrayBuffer> {
    return utf8Bytes(
      JSON.stringify([
        "passluma-pending-prompts",
        1,
        vault.owner.issuer,
        vault.owner.subject,
        vault.vaultId,
        vault.keyVersion,
      ]),
    );
  }

  function persistPendingPasswordPrompts() {
    const vault = deps.getUnlocked();
    if (!vault || vault.expiresAt <= Date.now() || pendingPasswordPrompts.size === 0) {
      void browser.storage?.session
        ?.remove?.(PENDING_PROMPTS_SESSION_KEY)
        ?.catch?.(() => {});
      return;
    }
    const now = Date.now();
    const rows = [...pendingPasswordPrompts.entries()]
      .filter(([, entry]) => entry.expiresAt > now)
      .map(([tabId, entry]) => ({
        tabId,
        id: entry.id,
        origin: entry.origin,
        ...(entry.submittedUrl ? { submittedUrl: entry.submittedUrl } : {}),
        password: entry.password,
        ...(entry.username ? { username: entry.username } : {}),
        ...(entry.customFields?.length
          ? { customFields: entry.customFields }
          : {}),
        staged: entry.staged,
        expiresAt: entry.expiresAt,
      }));
    if (rows.length === 0) {
      void browser.storage?.session
        ?.remove?.(PENDING_PROMPTS_SESSION_KEY)
        ?.catch?.(() => {});
      return;
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plain = utf8Bytes(JSON.stringify(rows));
    void crypto.subtle
      .encrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: pendingPromptAad(vault),
          tagLength: 128,
        },
        vault.key,
        plain,
      )
      .then((buf) => {
        if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) return;
        return browser.storage?.session?.set?.({
          [PENDING_PROMPTS_SESSION_KEY]: {
            iv: toBase64Url(iv),
            ciphertext: toBase64Url(new Uint8Array(buf)),
          },
        });
      })
      .catch(() => {})
      .finally(() => plain.fill(0));
  }

  async function restorePendingPasswordPrompts() {
    const vault = deps.getUnlocked();
    if (!vault || vault.expiresAt <= Date.now()) return;
    const saved = (
      await browser.storage?.session?.get?.(PENDING_PROMPTS_SESSION_KEY)
    )?.[PENDING_PROMPTS_SESSION_KEY] as
      | { iv?: unknown; ciphertext?: unknown }
      | undefined;
    if (!saved || typeof saved.iv !== "string" || typeof saved.ciphertext !== "string") {
      return;
    }
    try {
      const buf = await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: fromBase64Url(saved.iv, 12),
          additionalData: pendingPromptAad(vault),
          tagLength: 128,
        },
        vault.key,
        fromBase64Url(saved.ciphertext),
      );
      const raw = new Uint8Array(buf);
      try {
        const rows = JSON.parse(new TextDecoder().decode(raw)) as Array<{
          tabId: number;
          id: string;
          origin: string;
          submittedUrl?: string;
          password: string;
          username?: string;
          customFields?: SubmittedCustomField[];
          staged: boolean;
          expiresAt: number;
        }>;
        const now = Date.now();
        for (const row of rows) {
          if (
            !Number.isSafeInteger(row.tabId) ||
            typeof row.id !== "string" ||
            typeof row.origin !== "string" ||
            typeof row.password !== "string" ||
            !(row.expiresAt > now) ||
            pendingPasswordPrompts.has(row.tabId)
          ) {
            continue;
          }
          const remaining = row.expiresAt - now;
          const validCustom = Array.isArray(row.customFields)
            ? row.customFields.filter(
                (f): f is SubmittedCustomField =>
                  Boolean(
                    f &&
                      typeof f.label === "string" &&
                      typeof f.value === "string" &&
                      f.label.trim() &&
                      !f.label.startsWith("_") &&
                      f.value.trim(),
                  ),
              )
            : [];
          pendingPasswordPrompts.set(row.tabId, {
            id: row.id,
            origin: row.origin,
            ...(typeof row.submittedUrl === "string"
              ? { submittedUrl: row.submittedUrl }
              : {}),
            password: row.password,
            ...(row.username ? { username: row.username } : {}),
            ...(validCustom.length ? { customFields: validCustom } : {}),
            staged: Boolean(row.staged),
            expiresAt: row.expiresAt,
            timer: setTimeout(
              () => clearPendingPasswordPrompt(row.tabId),
              remaining,
            ),
          });
        }
      } finally {
        raw.fill(0);
      }
    } catch {
      void browser.storage?.session
        ?.remove?.(PENDING_PROMPTS_SESSION_KEY)
        ?.catch?.(() => {});
    }
  }

  function clearPendingPasswordPrompt(tabId: number) {
    const entry = pendingPasswordPrompts.get(tabId);
    if (entry) clearTimeout(entry.timer);
    pendingPasswordPrompts.delete(tabId);
    persistPendingPasswordPrompts();
  }

  function clearRecentPasswordConfirmation(tabId: number) {
    const entry = recentPasswordConfirmations.get(tabId);
    if (entry) clearTimeout(entry.timer);
    recentPasswordConfirmations.delete(tabId);
  }

  function clearAllPasswordPrompts() {
    for (const tabId of [...pendingPasswordPrompts.keys()]) {
      const entry = pendingPasswordPrompts.get(tabId);
      if (entry) clearTimeout(entry.timer);
      pendingPasswordPrompts.delete(tabId);
    }
    for (const tabId of [...recentPasswordConfirmations.keys()]) {
      clearRecentPasswordConfirmation(tabId);
    }
    void browser.storage?.session
      ?.remove?.(PENDING_PROMPTS_SESSION_KEY)
      ?.catch?.(() => {});
  }

  function setPendingPasswordPrompt(
    tabId: number,
    origin: string,
    input: {
      password: string;
      username?: string;
      submittedUrl?: string;
      customFields?: SubmittedCustomField[];
      staged: boolean;
    },
  ) {
    clearPendingPasswordPrompt(tabId);
    if (pendingPasswordPrompts.size >= 32) return null;
    const entry: PendingPasswordPrompt = {
      id: crypto.randomUUID(),
      origin,
      ...(input.submittedUrl ? { submittedUrl: input.submittedUrl } : {}),
      password: input.password,
      ...(input.username?.trim() ? { username: input.username.trim() } : {}),
      ...(input.customFields?.length
        ? { customFields: input.customFields }
        : {}),
      staged: input.staged,
      expiresAt: Date.now() + PASSWORD_PROMPT_TTL_MS,
      timer: setTimeout(
        () => clearPendingPasswordPrompt(tabId),
        PASSWORD_PROMPT_TTL_MS,
      ),
    };
    pendingPasswordPrompts.set(tabId, entry);
    persistPendingPasswordPrompts();
    return entry;
  }

  function unstagePendingPrompt(tabId: number, entry: PendingPasswordPrompt) {
    if (!entry.staged) return;
    entry.staged = false;
    persistPendingPasswordPrompts();
    if (entry.username) {
      deps.loginPrompts.offer(tabId, entry.origin, {
        username: entry.username,
        password: entry.password,
        ...(entry.customFields?.length
          ? { customFields: entry.customFields }
          : {}),
      });
    }
  }

  function setRecentPasswordConfirmation(
    tabId: number,
    input: Omit<RecentPasswordConfirmation, "expiresAt" | "timer">,
  ) {
    clearRecentPasswordConfirmation(tabId);
    if (recentPasswordConfirmations.size >= 32) return;
    recentPasswordConfirmations.set(tabId, {
      ...input,
      expiresAt: Date.now() + PASSWORD_CONFIRMATION_TTL_MS,
      timer: setTimeout(
        () => clearRecentPasswordConfirmation(tabId),
        PASSWORD_CONFIRMATION_TTL_MS,
      ),
    });
  }

  function hasConflictingSecondaryField(
    plaintext: CredentialRecordPlaintext,
    incoming?: readonly SubmittedCustomField[],
  ): boolean {
    if (!incoming?.length) return false;
    const visibleCustom = plaintext.custom.filter(
      (f) => !f.label.startsWith("_") && f.value.trim(),
    );
    const alt = plaintext.alternateUsername?.trim().toLowerCase() ?? "";
    for (const field of incoming) {
      const wantVal = field.value.trim().toLowerCase();
      const wantLabel = field.label.trim().toLowerCase().replace(/\s+/g, " ");
      const sameLabel = visibleCustom.find(
        (entry) =>
          entry.label.trim().toLowerCase().replace(/\s+/g, " ") === wantLabel,
      );
      if (sameLabel) {
        if (sameLabel.value.trim().toLowerCase() !== wantVal) return true;
        continue;
      }
      if (
        alt &&
        alt !== wantVal &&
        !visibleCustom.some((e) => e.value.trim().toLowerCase() === wantVal)
      ) {
        return true;
      }
    }
    return false;
  }

  function hasAllSubmittedCustomFields(
    plaintext: CredentialRecordPlaintext,
    incoming?: readonly SubmittedCustomField[],
  ): boolean {
    if (!incoming?.length) return true;
    const savedValues = new Set(
      [
        plaintext.alternateUsername,
        ...plaintext.custom
          .filter((f) => !f.label.startsWith("_"))
          .map((f) => f.value),
      ]
        .map((v) => v?.trim().toLowerCase() ?? "")
        .filter(Boolean),
    );
    return incoming.every((field) =>
      savedValues.has(field.value.trim().toLowerCase()),
    );
  }

  async function reviewSubmittedLogin(
    vault: UnlockedSession,
    login: SubmittedLogin,
    origin: string,
  ) {
    const cache = await deps.ensureDecryptedCache(vault);
    const matches: Array<{
      itemId: string;
      editToken: string;
      plaintext: CredentialRecordPlaintext;
    }> = [];
    for (const item of cache.items) {
      const { plaintext } = item;
      if (
        (plaintext.email === login.username ||
          credentialLoginIdentifier(plaintext) === login.username) &&
        matchCredentialsByOrigin([{ plaintext }], origin).length &&
        !hasConflictingSecondaryField(plaintext, login.customFields)
      ) {
        if (
          plaintext.password === login.password &&
          hasAllSubmittedCustomFields(plaintext, login.customFields)
        )
          return { kind: "unchanged" } as const;
        matches.push({
          itemId: item.itemId,
          editToken: item.editToken,
          plaintext,
        });
      }
    }
    if (matches.length > 1) return { kind: "ambiguous" } as const;
    return matches[0]
      ? ({ kind: "update", item: matches[0] } as const)
      : ({ kind: "save" } as const);
  }

  function clearOnLock() {
    clearAllPasswordPrompts();
    recentAutofillUsageAt.clear();
    inlineSearchSessions.clear();
    activePaymentPickerByTab.clear();
  }

  function onTabRemoved(tabId: number) {
    clearPendingPasswordPrompt(tabId);
    clearRecentPasswordConfirmation(tabId);
    inlineSearchSessions.delete(tabId);
    paymentFramesByTab.delete(tabId);
    activePaymentPickerByTab.delete(tabId);
    void browser.storage.session
      .remove([carryOverKey(tabId), stepIdentifierKey(tabId)])
      .catch(() => {});
  }

  function onTabUpdated(
    tabId: number,
    changeInfo: { url?: string | undefined; status?: string | undefined },
    tab: { url?: string | undefined },
  ) {
    const { url, status } = changeInfo;
    if (!url && status !== "loading" && status !== "complete") return;
    const nextOrigin = parsePageUrl(url ?? tab.url ?? "")?.origin;
    const isNavigating = Boolean(url) || status === "loading";
    if (isNavigating) {
      inlineSearchSessions.delete(tabId);
      paymentFramesByTab.delete(tabId);
      activePaymentPickerByTab.delete(tabId);
    }
    const pendingPrompt = pendingPasswordPrompts.get(tabId);
    if (pendingPrompt) {
      if (pendingPrompt.expiresAt <= Date.now()) {
        clearPendingPasswordPrompt(tabId);
      } else {
        const loadedDifferentUrl = Boolean(
          status === "complete" &&
            tab.url &&
            pendingPrompt.submittedUrl &&
            tab.url !== pendingPrompt.submittedUrl,
        );
        if (pendingPrompt.staged && (isNavigating || loadedDifferentUrl)) {
          unstagePendingPrompt(tabId, pendingPrompt);
        }
        if (
          status === "complete" &&
          !pendingPrompt.staged &&
          nextOrigin &&
          sameRegistrableSite(pendingPrompt.origin, nextOrigin)
        ) {
          void browser.tabs
            .sendMessage(tabId, { passLumaPasswordPromptReady: true })
            .catch(() => {});
        }
      }
    }
    const confirmation = recentPasswordConfirmations.get(tabId);
    if (
      confirmation &&
      (confirmation.expiresAt <= Date.now() ||
        (status === "complete" &&
          (!nextOrigin ||
            !sameRegistrableSite(confirmation.origin, nextOrigin))))
    ) {
      clearRecentPasswordConfirmation(tabId);
    }
    if (!isNavigating) return;
    const carryKey = carryOverKey(tabId);
    const stepKey = stepIdentifierKey(tabId);
    void browser.storage.session
      .get([carryKey, stepKey])
      .then((stored) => {
        const toRemove: string[] = [];
        const selection = carryOverSchema.safeParse(stored[carryKey]);
        if (selection.success && nextOrigin !== selection.data.origin) {
          toRemove.push(carryKey);
        }
        const step = stepIdentifierSchema.safeParse(stored[stepKey]);
        if (
          step.success &&
          (!nextOrigin || !sameRegistrableSite(step.data.origin, nextOrigin))
        ) {
          toRemove.push(stepKey);
        }
        if (toRemove.length) {
          return browser.storage.session.remove(toRemove);
        }
      })
      .catch(() => {});
  }

  async function handlePreAuthVaultAction(
    request: VaultRequest,
    page: string,
  ): Promise<VaultResult | null> {
    if (request.action === "list-paused-autofill-origins") {
      const all = await browser.storage.local.get(null);
      const prefix = "passluma.inline-pause:";
      const pausedOrigins = Object.entries(all)
        .filter(([k, v]) => k.startsWith(prefix) && v === true)
        .map(([k]) => k.slice(prefix.length))
        .sort();
      return { pausedOrigins };
    }

    if (
      request.action === "inline-autofill-status" ||
      request.action === "pause-inline-autofill" ||
      request.action === "resume-inline-autofill"
    ) {
      if (request.action === "resume-inline-autofill" && page === deps.vaultPage) {
        await browser.storage.local.remove(inlinePauseKey(request.origin));
        return { pausedAutofillOrigin: null };
      }
      const tab = await activeHttpsTab();
      if (request.action === "inline-autofill-status") {
        return {
          pausedAutofillOrigin:
            tab && (await inlinePaused(tab.origin)) ? tab.origin : null,
        };
      }
      if (
        !tab ||
        tab.origin !== request.origin ||
        !(await deps.trustedLoginStorage)
      ) {
        return {
          error:
            request.action === "pause-inline-autofill"
              ? "Couldn’t pause autofill for this site."
              : "Couldn’t resume autofill for this site.",
        };
      }
      if (request.action === "pause-inline-autofill") {
        await browser.storage.local.set({ [inlinePauseKey(tab.origin)]: true });
        for (const port of deps.inlinePickers) {
          if (port.sender?.origin !== tab.origin) continue;
          deps.inlinePickers.delete(port);
          port.disconnect();
        }
        return { pausedAutofillOrigin: tab.origin };
      }
      await browser.storage.local.remove(inlinePauseKey(tab.origin));
      return { pausedAutofillOrigin: null };
    }
    return null;
  }

  async function handleVaultAction(
    request: VaultRequest,
    ctx: UnlockedVaultActionContext,
  ): Promise<VaultResult | null> {
    const { activeVault, version, vaultActive } = ctx;
    if (request.action === "site-login-status") {
      const tab = await activeWebTab();
      if (!tab) return { siteLogin: null, activeOrigin: null };
      if (!promptSite(tab.origin))
        return { siteLogin: null, activeOrigin: tab.origin };
      const enabled = await deps.loginPrompts.enabled(tab.origin);
      const rawProposal = deps.loginPrompts.get(tab.id);
      const proposal =
        rawProposal &&
        (rawProposal.origin === tab.origin
          ? enabled
          : await deps.loginPrompts.enabled(rawProposal.origin))
          ? rawProposal
          : null;
      if (!proposal)
        return {
          siteLogin: { origin: tab.origin, enabled },
          activeOrigin: tab.origin,
        };
      const review = await reviewSubmittedLogin(
        activeVault,
        proposal,
        proposal.origin,
      );
      if (
        !vaultActive() ||
        deps.loginPrompts.get(tab.id)?.id !== proposal.id
      ) {
        return {
          siteLogin: { origin: tab.origin, enabled },
          activeOrigin: tab.origin,
        };
      }
      if (review.kind === "unchanged") {
        deps.loginPrompts.discard(tab.id);
        return {
          siteLogin: { origin: tab.origin, enabled },
          activeOrigin: tab.origin,
        };
      }
      const preview: LoginProposal = {
        id: proposal.id,
        username: proposal.username,
        origin: proposal.origin,
        ...(review.kind === "update"
          ? {
              kind: "update",
              title: review.item.plaintext.title,
              editToken: review.item.editToken,
            }
          : { kind: review.kind }),
      };
      return {
        siteLogin: { origin: tab.origin, enabled, proposal: preview },
        activeOrigin: tab.origin,
      };
    }
    if (
      request.action === "enable-site-login" ||
      request.action === "disable-site-login"
    ) {
      const tab = await activeHttpsTab();
      if (!tab || tab.origin !== request.origin || !promptSite(tab.origin)) {
        return { error: "The active site changed. Open PassLuma again." };
      }
      if (request.action === "enable-site-login") {
        if (!vaultActive() || !(await deps.loginPrompts.enable(tab.origin))) {
          return { error: "Chrome hasn’t granted site access." };
        }
        deps.armLoginObservers(true);
      } else {
        await deps.loginPrompts.disable(tab.origin);
        deps.armLoginObservers(true);
      }
      return { siteLoginHandled: true };
    }
    if (request.action === "discard-site-login") {
      const tab = await activeHttpsTab();
      if (
        tab &&
        deps.loginPrompts.get(tab.id)?.id === request.proposalId
      ) {
        deps.loginPrompts.discard(tab.id);
      }
      return { siteLoginHandled: true };
    }
    if (request.action === "probe-login") {
      let frame: AutofillFrame | undefined;
      if (request.allowFrames) {
        const previous = contextFrameSchema.safeParse(
          (await browser.storage.session.get(CONTEXT_FRAME_KEY))[CONTEXT_FRAME_KEY],
        );
        await browser.storage.session.remove(CONTEXT_FRAME_KEY);
        const active = await activeWebTab();
        if (active) {
          await browser.action.setTitle({ tabId: active.id, title: "PassLuma" }).catch(() => {});
        }
        if (previous.success && previous.data.expiresAt > Date.now())
          frame = previous.data;
      }
      const loginTarget = await probeLogin(request.allowFrames, frame).catch(
        () => null,
      );
      return vaultActive()
        ? { loginTarget }
        : { state: "locked" };
    }
    if (request.action === "fill-login") {
      return ctx.runExclusive(version, async () => {
        const { target } = request;
        const retry = {
          error: "Couldn’t fill this login. Check the page again.",
        };
        const cache = await ctx.ensureDecryptedCache(activeVault);
        if (!vaultActive()) {
          return { state: "locked" };
        }
        const record = cache.byId.get(request.itemId);
        if (!record || record.editToken !== request.editToken) return retry;
        const { plaintext } = record;
        if (
          !plaintext.password ||
          !matchCredentialsByOrigin([{ plaintext }], target.origin).length
        ) {
          return retry;
        }
        const tab = await activeWebTab();
        if (
          tab?.id !== target.tabId ||
          tab.origin !== (target.topOrigin ?? target.origin)
        )
          return retry;
        if (!vaultActive())
          return { state: "locked" };
        if (
          !(await fillLogin(
            target,
            credentialLoginIdentifier(plaintext),
            plaintext.password,
            plaintext.email,
            {
              alternateUsername: plaintext.alternateUsername,
              custom: plaintext.custom,
            },
          ).catch(() => false))
        )
          return retry;
        if (!vaultActive())
          return { state: "locked" };
        recentAutofillUsageAt.set(record.itemId, Date.now());
        await ctx
          .recordUsage(activeVault, record.itemId, "autofill_login")
          .catch(() => {});
        ctx.resetLockTimer();
        return { loginFilled: true };
      });
    }
    if (request.action === "probe-form-autofill") {
      return ctx.runExclusive(version, async () => {
        const capabilities = await probeFormAutofill().catch(() => null);
        if (!vaultActive()) return { state: "locked" };
        if (!capabilities) {
          return { formAutofill: null, cards: [], identities: [], totpItems: [] };
        }
        const cache = await ctx.ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };
        const cards: AutofillCardSummary[] = [];
        const identities: AutofillIdentitySummary[] = [];
        const totpItems: AutofillTotpSummary[] = [];
        if (capabilities.hasTotpForm) {
          const matchingLogins = matchCredentialsByOrigin(
            cache.items,
            capabilities.origin,
          ).filter((item) => Boolean(item.plaintext.totp));
          for (const login of matchingLogins) {
            totpItems.push({
              itemId: login.itemId,
              editToken: login.editToken,
              title: login.plaintext.title,
              subtitle: credentialLoginIdentifier(login.plaintext),
            });
          }
        }
        for (const item of cache.allItems) {
          const p = item.plaintext;
          if (p.schema !== 2 || !isVaultItemRecord(p) || p.trashedAt) continue;
          if (p.type === "PAYMENT_CARD" && capabilities.hasPaymentForm) {
            cards.push({
              itemId: item.itemId,
              editToken: item.editToken,
              title: p.title,
              cardBrand: p.cardBrand || detectCardBrand(p.cardNumber),
              maskedNumber: maskCardNumber(p.cardNumber),
              cardholderName: p.cardholderName,
              expirationMonth: p.expirationMonth,
              expirationYear: p.expirationYear,
              cardType: p.cardType,
            });
          } else if (
            (p.type === "PERSONAL_IDENTITY" || p.type === "ADDRESS") &&
            (capabilities.hasIdentityForm || capabilities.hasAddressForm)
          ) {
            identities.push({
              itemId: item.itemId,
              editToken: item.editToken,
              kind: p.type,
              title: p.title,
              subtitle: vaultItemSubtitle(p),
            });
          }
        }
        ctx.resetLockTimer();
        return { formAutofill: capabilities, cards, identities, totpItems };
      });
    }

    if (request.action === "fill-payment-card") {
      return ctx.runExclusive(version, async () => {
        const cache = await ctx.ensureDecryptedCache(activeVault);
        if (!vaultActive()) return { state: "locked" };
        const rec = cache.allItems.find(
          (entry) =>
            entry.itemId === request.itemId &&
            entry.editToken === request.editToken,
        );
        if (
          !rec ||
          rec.plaintext.schema !== 2 ||
          rec.plaintext.type !== "PAYMENT_CARD" ||
          rec.plaintext.trashedAt
        ) {
          return { error: "Selected payment card is no longer available." };
        }
        const filledFields = await fillPaymentCardOnTab(
          request.origin,
          request.formSignature,
          {
            cardholderName: rec.plaintext.cardholderName,
            cardNumber: rec.plaintext.cardNumber,
            expirationMonth: rec.plaintext.expirationMonth,
            expirationYear: rec.plaintext.expirationYear,
          },
        ).catch(() => 0);
        if (!vaultActive()) return { state: "locked" };
        if (filledFields === 0) {
          return {
            error:
              "Couldn’t fill the payment form. Refresh the page and approve autofill again.",
          };
        }
        await ctx
          .recordUsage(activeVault, rec.itemId, "autofill_card")
          .catch(() => {});
        ctx.resetLockTimer();
        return { formFilled: true, filledFields };
      });
    }

    if (request.action === "fill-personal-info") {
      return ctx.runExclusive(version, async () => {
        const cache = await ctx.ensureDecryptedCache(activeVault);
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
        await ctx
          .recordUsage(activeVault, rec.itemId, "autofill_identity")
          .catch(() => {});
        ctx.resetLockTimer();
        return { formFilled: true, filledFields };
      });
    }

    if (request.action === "fill-totp") {
      return ctx.runExclusive(version, async () => {
        const cache = await ctx.ensureDecryptedCache(activeVault);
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
        await ctx
          .recordUsage(activeVault, rec.itemId, "autofill_totp")
          .catch(() => {});
        ctx.resetLockTimer();
        return { formFilled: true, filledFields };
      });
    }

    return null;
  }

  const handleMessage: DomainMessageHandler = (message, sender, respond) => {
    if (message?.passLumaRegisterPaymentFrame) {
      const source = inlineFrameSender(sender);
      const parsed = registerPaymentFrameSchema.safeParse(
        message.passLumaRegisterPaymentFrame,
      );
      if (!source || !parsed.success) return "handled";
      let frames = paymentFramesByTab.get(source.tabId);
      if (parsed.data.active) {
        if (!frames) {
          frames = new Map();
          paymentFramesByTab.set(source.tabId, frames);
        }
        frames.set(source.frameId, {
          origin: source.origin,
          updatedAt: Date.now(),
        });
      } else {
        frames?.delete(source.frameId);
        if (frames && frames.size === 0) {
          paymentFramesByTab.delete(source.tabId);
        }
      }
      respond(true);
      return "handled";
    }
    if (message?.passLumaOpenTopPaymentPicker) {
      const source = inlineFrameSender(sender);
      const parsed = openTopPaymentPickerSchema.safeParse(
        message.passLumaOpenTopPaymentPicker,
      );
      if (
        !source ||
        source.frameId === 0 ||
        !sender.tab?.active ||
        !parsed.success
      ) {
        return "handled";
      }
      let frames = paymentFramesByTab.get(source.tabId);
      if (!frames) {
        frames = new Map();
        paymentFramesByTab.set(source.tabId, frames);
      }
      frames.set(source.frameId, {
        origin: source.origin,
        updatedAt: Date.now(),
      });
      activePaymentPickerByTab.set(source.tabId, {
        frameId: source.frameId,
        origin: source.origin,
        expiresAt: Date.now() + 60_000,
      });
      void browser.tabs
        .sendMessage(
          source.tabId,
          {
            passLumaShowSubframePaymentPicker: {
              frameId: source.frameId,
              frameOrigin: source.origin,
              crossOrigin: source.origin !== source.topOrigin,
              inputRect: parsed.data.inputRect,
              automatic: parsed.data.automatic,
              keyboard: parsed.data.keyboard === true,
            },
          },
          { frameId: 0 },
        )
        .then(
          () => respond(true),
          () => respond(false),
        );
      return true;
    }
    if (message?.passLumaCreateInlineSearch === true) {
      const source = inlineFrameSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      const previous = inlineSearchTickets.get(source.tabId);
      if (previous) clearTimeout(previous.timer);
      const token = crypto.randomUUID();
      const timer = setTimeout(
        () => inlineSearchTickets.delete(source.tabId),
        5_000,
      );
      inlineSearchTickets.set(source.tabId, {
        token,
        origin: source.topOrigin,
        timer,
      });
      respond(token);
      return "handled";
    }
    if (typeof message?.passLumaClaimInlineSearch === "string") {
      const tabId = sender.tab?.id;
      const ticket =
        tabId === undefined ? undefined : inlineSearchTickets.get(tabId);
      if (
        tabId === undefined ||
        !ticket ||
        !isInlineSearchClaimSenderValid(sender, {
          inlineSearchPage: deps.inlineSearchPage,
          extensionOrigin: deps.extensionOrigin,
        }) ||
        ticket.token !== message.passLumaClaimInlineSearch
      )
        return "handled";
      clearTimeout(ticket.timer);
      inlineSearchTickets.delete(tabId);
      if (sender.frameId !== undefined) {
        // SEC-40: Keep inline search sessions tight (60s); cleared on lock,
        // tab close, and navigation (do NOT delete on iframe unmount since
        // transitioning from search -> details unmounts the frame before fill).
        inlineSearchSessions.set(tabId, {
          origin: ticket.origin,
          frameId: sender.frameId,
          expiresAt: Date.now() + 60_000,
        });
      }
      respond(ticket.origin);
      return "handled";
    }
    if (message?.passLumaInlineSearchAll) {
      const tabId = sender.tab?.id;
      const session =
        tabId === undefined ? undefined : inlineSearchSessions.get(tabId);
      if (
        tabId === undefined ||
        !session ||
        !isInlineSearchAllSenderValid(sender, session, {
          inlineSearchPage: deps.inlineSearchPage,
          extensionOrigin: deps.extensionOrigin,
        })
      ) {
        return "handled";
      }
      const rawQuery =
        typeof message.passLumaInlineSearchAll.query === "string"
          ? message.passLumaInlineSearchAll.query.slice(0, 200)
          : "";
      const rawLimit = Number(message.passLumaInlineSearchAll.limit);
      const limit = Number.isSafeInteger(rawLimit)
        ? Math.max(1, Math.min(100, rawLimit))
        : 25;
      const verification = message.passLumaInlineSearchAll.verification === true;
      void Promise.all([
        deps.getReady(),
        readPreferences(),
        inlinePaused(session.origin),
      ])
        .then(async ([, { theme }, paused]) => {
          if (paused) {
            respond({ state: "paused", theme });
            return;
          }
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({
              state: "locked",
              theme,
              lockedPromptDismissed: await isLockedPromptSuppressed(),
            });
            return;
          }
          const { items } = await deps.ensureDecryptedCache(vault);
          if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
            respond({ state: "locked", theme });
            return;
          }
          const matched = verification
            ? matchCredentialsByOrigin(items, session.origin).filter(
                (item) => Boolean(item.plaintext.totp),
              )
            : matchInlineAutofillCredentials(items, session.origin);
          const matchingIds = new Set(matched.map(({ itemId }) => itemId));
          const fallbackHost = new URL(session.origin).hostname;
          const ordered = verification
            ? matched
            : [
                ...matched,
                ...items.filter(({ itemId }) => !matchingIds.has(itemId)),
              ];
          const needle = rawQuery.trim().toLowerCase();
          const mapped = ordered.map((item) => {
            const urlInfo = parseUrlInfo(item.plaintext.url);
            const matches = matchingIds.has(item.itemId);
            const isIpOrEmpty =
              !urlInfo.hostname ||
              urlInfo.hostname.startsWith("[") ||
              /^[0-9.]+$/.test(urlInfo.hostname);
            return {
              itemId: item.itemId,
              crossOrigin: !matches,
              hasTotp: Boolean(
                matches &&
                  item.plaintext.totp &&
                  matchCredentialsByOrigin([item], session.origin).length,
              ),
              editToken: item.editToken,
              title: item.plaintext.title,
              username: item.plaintext.username,
              identifier: credentialLoginIdentifier(item.plaintext),
              email: item.plaintext.email ?? "",
              displayLabel:
                urlInfo.displayLabel ||
                (matches ? fallbackHost : "No website saved"),
              initials:
                matches && isIpOrEmpty
                  ? fallbackHost.slice(0, 2).toUpperCase()
                  : getSiteVisual(item.plaintext.title, item.plaintext.url)
                      .initials,
            };
          });
          const filtered = needle
            ? mapped.filter((item) =>
                [
                  item.title,
                  item.username,
                  item.email,
                  item.identifier,
                  item.displayLabel,
                ]
                  .join(" ")
                  .toLowerCase()
                  .includes(needle),
              )
            : mapped;
          respond({
            state: "unlocked",
            theme,
            generation: deps.getLockVersion(),
            total: filtered.length,
            items: filtered.slice(0, limit),
          });
        })
        .catch(() => respond({ state: "locked", theme: "dark" }));
      return true;
    }
    const runObserverUnlocked = async (
      origin: string,
      apply: () => void,
    ): Promise<boolean> => {
      await deps.getReady();
      const vault = deps.getUnlocked();
      if (!vault || vault.expiresAt <= Date.now()) return false;
      const enabled = await deps.loginPrompts.enabled(origin);
      if (enabled && vault === deps.getUnlocked() && vault.expiresAt > Date.now()) {
        apply();
      }
      return enabled;
    };
    if (message?.passLumaStepUsername) {
      const source = loginObserverSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void runObserverUnlocked(source.origin, () => {
        const username = stepUsernameSchema.safeParse(
          message.passLumaStepUsername,
        );
        if (username.success) {
          deps.loginPrompts.rememberStepUsername(
            source.tabId,
            source.origin,
            username.data,
          );
        }
      }).then(respond, () => respond(false));
      return true;
    }
    const recordSubmittedLoginUsage = async (
      origin: string,
      tabId: number,
      explicitUsername: string | undefined,
      password: string,
    ) => {
      const vault = deps.getUnlocked();
      if (!vault || vault.expiresAt <= Date.now()) return;
      let identifier = explicitUsername?.trim();
      if (!identifier) {
        const stored = await browser.storage.session
          .get(stepIdentifierKey(tabId))
          .catch(() => ({}) as Record<string, unknown>);
        const step = stepIdentifierSchema.safeParse(
          stored[stepIdentifierKey(tabId)],
        );
        if (
          step.success &&
          step.data.expiresAt > Date.now() &&
          step.data.owner === ownerStorageKey(vault.owner) &&
          matchInlineAutofillCredentials(
            [{ plaintext: { url: step.data.origin } }],
            origin,
          ).length
        ) {
          identifier = step.data.identifier.trim();
        }
      }
      if (!identifier) return;
      const cache = await deps.ensureDecryptedCache(vault);
      if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) return;
      const targetId = identifier.toLowerCase();
      const matchedItem = cache.items.find(
        (item) =>
          item.plaintext.password === password &&
          matchInlineAutofillCredentials([item], origin).length > 0 &&
          [
            item.plaintext.email,
            item.plaintext.username,
            item.plaintext.alternateUsername,
          ].some(
            (candidate) =>
              candidate && candidate.trim().toLowerCase() === targetId,
          ),
      );
      if (!matchedItem) return;
      const lastFillAt = recentAutofillUsageAt.get(matchedItem.itemId) ?? 0;
      if (Date.now() - lastFillAt < 30_000) return;
      recentAutofillUsageAt.set(matchedItem.itemId, Date.now());
      await deps
        .recordUsage(vault, matchedItem.itemId, "autofill_login")
        .catch(() => {});
    };
    if (message?.passLumaSubmittedPassword) {
      const source = loginObserverSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void runObserverUnlocked(source.origin, () => {
        const parsed = submittedPasswordSchema.safeParse(
          message.passLumaSubmittedPassword,
        );
        if (!parsed.success) return;
        const vault = deps.getUnlocked();
        const resolveAndPrompt = async () => {
          let username =
            parsed.data.username ??
            deps.loginPrompts.takeStepUsername(source.tabId, source.origin) ??
            undefined;
          if (!username && vault) {
            const stored = await browser.storage.session
              .get(stepIdentifierKey(source.tabId))
              .catch(() => ({}) as Record<string, unknown>);
            const step = stepIdentifierSchema.safeParse(
              stored[stepIdentifierKey(source.tabId)],
            );
            if (
              step.success &&
              step.data.expiresAt > Date.now() &&
              step.data.owner === ownerStorageKey(vault.owner) &&
              sameRegistrableSite(step.data.origin, source.origin)
            ) {
              username = step.data.identifier.trim() || undefined;
            }
          }
          const liveTab = await browser.tabs
            .get(source.tabId)
            .catch(() => null);
          const alreadyNavigated = Boolean(
            liveTab &&
              (liveTab.status === "loading" ||
                (liveTab.url &&
                  parsed.data.pageUrl &&
                  liveTab.url !== parsed.data.pageUrl)),
          );
          const prompt = setPendingPasswordPrompt(source.tabId, source.origin, {
            password: parsed.data.password,
            ...(username ? { username } : {}),
            ...(parsed.data.pageUrl
              ? { submittedUrl: parsed.data.pageUrl }
              : {}),
            staged: !alreadyNavigated,
          });
          if (alreadyNavigated && prompt) {
            if (prompt.username) {
              deps.loginPrompts.offer(source.tabId, prompt.origin, {
                username: prompt.username,
                password: prompt.password,
              });
            }
            const liveOrigin = liveTab?.url
              ? parsePageUrl(liveTab.url)?.origin
              : undefined;
            if (
              liveTab?.status === "complete" &&
              liveOrigin &&
              sameRegistrableSite(prompt.origin, liveOrigin)
            ) {
              void browser.tabs
                .sendMessage(source.tabId, { passLumaPasswordPromptReady: true })
                .catch(() => {});
            }
          }
          void recordSubmittedLoginUsage(
            source.origin,
            source.tabId,
            username,
            parsed.data.password,
          );
        };
        void resolveAndPrompt();
      }).then(respond, () => respond(false));
      return true;
    }
    if (message?.passLumaSubmittedLogin) {
      const source = loginObserverSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void runObserverUnlocked(source.origin, () => {
        const login = submittedLoginSchema.safeParse(
          message.passLumaSubmittedLogin,
        );
        if (login.success) {
          const capture = async () => {
            const liveTab = await browser.tabs
              .get(source.tabId)
              .catch(() => null);
            const alreadyNavigated = Boolean(
              liveTab &&
                (liveTab.status === "loading" ||
                  (liveTab.url &&
                    login.data.pageUrl &&
                    liveTab.url !== login.data.pageUrl)),
            );
            const prompt = setPendingPasswordPrompt(
              source.tabId,
              source.origin,
              {
                password: login.data.password,
                username: login.data.username,
                ...(login.data.pageUrl
                  ? { submittedUrl: login.data.pageUrl }
                  : {}),
                ...(login.data.customFields?.length
                  ? { customFields: login.data.customFields }
                  : {}),
                staged: !alreadyNavigated,
              },
            );
            if (alreadyNavigated && prompt) {
              deps.loginPrompts.offer(source.tabId, prompt.origin, login.data);
              const liveOrigin = liveTab?.url
                ? parsePageUrl(liveTab.url)?.origin
                : undefined;
              if (
                liveTab?.status === "complete" &&
                liveOrigin &&
                sameRegistrableSite(prompt.origin, liveOrigin)
              ) {
                void browser.tabs
                  .sendMessage(source.tabId, {
                    passLumaPasswordPromptReady: true,
                  })
                  .catch(() => {});
              }
            }
            void recordSubmittedLoginUsage(
              source.origin,
              source.tabId,
              login.data.username,
              login.data.password,
            );
          };
          void capture();
        }
      }).then(respond, () => respond(false));
      return true;
    }
    if (message?.passLumaConfirmSubmittedLogin === true) {
      const source = loginObserverSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void runObserverUnlocked(source.origin, () => {
        const pending = pendingPasswordPrompts.get(source.tabId);
        if (
          !pending ||
          !pending.staged ||
          pending.expiresAt <= Date.now() ||
          !sameRegistrableSite(pending.origin, source.origin)
        ) {
          return;
        }
        unstagePendingPrompt(source.tabId, pending);
        void browser.tabs
          .sendMessage(source.tabId, { passLumaPasswordPromptReady: true })
          .catch(() => {});
      }).then(respond, () => respond(false));
      return true;
    }
    if (message?.passLumaCancelSubmittedLogin === true) {
      const source = loginObserverSender(sender);
      if (!source) return "handled";
      void browser.tabs
        .get(source.tabId)
        .catch(() => null)
        .then((liveTab) => {
          const pending = pendingPasswordPrompts.get(source.tabId);
          if (
            !pending ||
            !pending.staged ||
            !sameRegistrableSite(pending.origin, source.origin)
          ) {
            return;
          }
          // Never cancel if the tab is already navigating away from the login URL.
          if (
            liveTab &&
            (liveTab.status === "loading" ||
              (liveTab.url &&
                pending.submittedUrl &&
                liveTab.url !== pending.submittedUrl))
          ) {
            return;
          }
          clearPendingPasswordPrompt(source.tabId);
          deps.loginPrompts.discard(source.tabId);
        })
        .then(
          () => respond(true),
          () => respond(false),
        );
      return true;
    }
    if (message?.passLumaOpenVault) {
      const destination = z
        .object({
          itemId: inlineFillSchema.shape.itemId,
          edit: z.literal(true).optional(),
          section: z.enum(["payments", "personal"]).optional(),
        })
        .safeParse(message.passLumaOpenVault);
      const createLogin =
        typeof message.passLumaOpenVault === "object" &&
        message.passLumaOpenVault !== null &&
        (message.passLumaOpenVault as { createLogin?: unknown }).createLogin ===
          true;
      const search = message.passLumaOpenVault === "search";
      const personal = message.passLumaOpenVault === "personal";
      const payments = message.passLumaOpenVault === "payments";
      const isPaymentDestination =
        payments ||
        (destination.success && destination.data.section === "payments");
      const source = isPaymentDestination
        ? inlineFrameSender(sender)
        : inlineContentSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      if (
        message.passLumaOpenVault !== true &&
        !search &&
        !personal &&
        !payments &&
        !createLogin &&
        !destination.success
      )
        return "handled";
      if (createLogin) {
        const rawUrl =
          typeof sender.tab.url === "string" &&
          parsePageUrl(sender.tab.url)?.origin === source.origin
            ? sender.tab.url
            : source.origin;
        const hash = "#new?website=" + encodeURIComponent(rawUrl);
        void browser.tabs.create({ url: deps.vaultPage + hash }).then(
          () => respond(true),
          () => respond(false),
        );
        return true;
      }
      const hash = destination.success
        ? destination.data.section === "payments"
          ? "#payments=" + encodeURIComponent(destination.data.itemId)
          : destination.data.section === "personal"
            ? "#personal=" + encodeURIComponent(destination.data.itemId)
            : (destination.data.edit ? "#edit=" : "#item=") +
              encodeURIComponent(destination.data.itemId)
        : search
          ? "#search"
          : personal
            ? "#personal"
            : payments
              ? "#payments"
              : "";
      void browser.tabs.create({ url: deps.vaultPage + hash }).then(
        () => respond(true),
        () => respond(false),
      );
      return true;
    }
    if (message?.passLumaOpenPopup === true) {
      const source = inlineFrameSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      const windowId = sender.tab.windowId;
      void browser.tabs
        .get(source.tabId)
        .then(async (tab) => {
          if (
            !tab.active ||
            parsePageUrl(tab.url ?? "")?.origin !== source.topOrigin
          ) {
            return false;
          }
          if (browser.action.openPopup) {
            try {
              await browser.action.openPopup({ windowId });
              return true;
            } catch {
              // Fall back to opening the vault tab if Chrome blocks popup opening.
            }
          }
          await browser.tabs.create({ url: deps.vaultPage });
          return true;
        })
        .then(respond, () => respond(false));
      return true;
    }
    if (message?.passLumaSuppressLockedPrompt === true) {
      const source = inlineFrameSender(sender);
      if (!source) return "handled";
      void browser.storage?.session
        ?.set?.({ [LOCKED_PROMPT_SUPPRESSED_KEY]: true })
        .then(
          () => respond(true),
          () => respond(false),
        );
      return true;
    }
    if (message?.passLumaOpenAutofillPreferences === true) {
      const source = inlineFrameSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      const windowId = sender.tab.windowId;
      void browser.tabs
        .get(source.tabId)
        .then(async (tab) => {
          if (
            !tab.active ||
            parsePageUrl(tab.url ?? "")?.origin !== source.topOrigin
          )
            return false;
          autofillDestination = {
            tabId: source.tabId,
            expiresAt: Date.now() + 30_000,
          };
          if (!browser.action.openPopup) return false;
          await browser.action.openPopup({ windowId });
          return true;
        })
        .then(respond, () => respond(false));
      return true;
    }
    if (message?.passLumaConsumeAutofillDestination === true) {
      if (sender.tab || sender.url !== deps.popupPage || !autofillDestination)
        return "handled";
      void browser.tabs
        .query({ active: true, currentWindow: true })
        .then(([tab]) => {
          if (!autofillDestination || tab?.id !== autofillDestination.tabId)
            return false;
          const fresh = autofillDestination.expiresAt > Date.now();
          autofillDestination = undefined;
          return fresh;
        })
        .then(respond, () => respond(false));
      return true;
    }
    if (typeof message?.passLumaInlinePause === "boolean") {
      const source = inlineFrameSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void deps.trustedLoginStorage
        .then(async (trusted) => {
          if (!trusted) return false;
          const tab = await browser.tabs.get(source.tabId);
          if (
            !tab.active ||
            parsePageUrl(tab.url ?? "")?.origin !== source.topOrigin
          )
            return false;
          const key = inlinePauseKey(source.topOrigin);
          if (message.passLumaInlinePause) {
            await browser.storage.local.set({ [key]: true });
            for (const port of deps.inlinePickers) {
              const portTop =
                (port.sender?.tab?.url
                  ? parsePageUrl(port.sender.tab.url)?.origin
                  : undefined) ?? port.sender?.origin;
              if (
                portTop !== source.topOrigin ||
                port.sender?.tab?.id === source.tabId
              )
                continue;
              deps.inlinePickers.delete(port);
              port.disconnect();
            }
          } else {
            await browser.storage.local.remove(key);
          }
          return true;
        })
        .then(respond, () => respond(false));
      return true;
    }
    if (message?.passLumaStepIdentifier !== undefined) {
      const source = inlineContentSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      const raw = message.passLumaStepIdentifier;
      const parsed =
        raw === null
          ? { success: true as const, data: null }
          : stepIdentifierValueSchema.safeParse(raw);
      if (!parsed.success) return "handled";
      void Promise.all([deps.getReady(), inlinePaused(source.origin)])
        .then(async ([, paused]) => {
          const vault = deps.getUnlocked();
          if (paused || !vault || vault.expiresAt <= Date.now()) {
            respond(false);
            return;
          }
          const tab = await browser.tabs.get(source.tabId);
          const tabOrigin = parsePageUrl(tab.url ?? "")?.origin;
          if (
            !tab.active ||
            !tabOrigin ||
            !matchInlineAutofillCredentials(
              [{ plaintext: { url: source.origin } }],
              tabOrigin,
            ).length
          ) {
            respond(false);
            return;
          }
          const stepKey = stepIdentifierKey(source.tabId);
          const carryKey = carryOverKey(source.tabId);
          if (parsed.data === null) {
            await browser.storage.session.remove(stepKey).catch(() => {});
            respond(true);
            return;
          }
          await browser.storage.session
            .set({
              [stepKey]: {
                origin: source.origin,
                owner: ownerStorageKey(vault.owner),
                identifier: parsed.data,
                expiresAt: Date.now() + 120_000,
              },
            })
            .catch(() => {});
          await browser.storage.session.remove(carryKey).catch(() => {});
          respond(true);
        })
        .catch(() => respond(false));
      return true;
    }
    if (message?.passLumaInlineBadgeState === true) {
      const source = inlineFrameSender(sender);
      if (!source) return "handled";
      void Promise.all([deps.getReady(), inlinePaused(source.topOrigin)])
        .then(async ([, paused]) => {
          if (paused) {
            respond({
              state: "paused",
              hasLogin: false,
              hasTotp: false,
              hasEmail: false,
              hasPhone: false,
              hasName: false,
              hasPaymentCard: false,
              hasAddress: false,
            });
            return;
          }
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({
              state: "locked",
              hasLogin: false,
              hasTotp: false,
              hasEmail: false,
              hasPhone: false,
              hasName: false,
              hasPaymentCard: false,
              hasAddress: false,
            });
            return;
          }
          const cache = await deps.ensureDecryptedCache(vault);
          if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
            respond({
              state: "locked",
              hasLogin: false,
              hasTotp: false,
              hasEmail: false,
              hasPhone: false,
              hasName: false,
              hasPaymentCard: false,
              hasAddress: false,
            });
            return;
          }
          const hasPaymentCard = cache.allItems.some(
            (item) =>
              item.plaintext.schema === 2 &&
              item.plaintext.type === "PAYMENT_CARD" &&
              !item.plaintext.trashedAt,
          );
          if (source.frameId !== 0) {
            respond({
              state: "unlocked",
              hasLogin: false,
              hasTotp: false,
              hasEmail: false,
              hasPhone: false,
              hasPaymentCard,
              hasAddress: false,
            });
            return;
          }
          const hasAddress = cache.allItems.some((item) => {
            const p = item.plaintext;
            if (p.schema !== 2 || !isVaultItemRecord(p) || p.trashedAt) {
              return false;
            }
            if (p.type === "ADDRESS") return true;
            if (p.type === "PERSONAL_IDENTITY") {
              return Boolean(
                p.postalCode?.trim() ||
                  p.residentialAddress?.trim() ||
                  p.officeAddress?.trim() ||
                  p.city?.trim() ||
                  p.state?.trim(),
              );
            }
            return false;
          });
          const hasLogin =
            matchInlineAutofillCredentials(
              cache.items.filter(({ plaintext }) => Boolean(plaintext.password)),
              source.origin,
            ).length > 0;
          const hasTotp =
            matchCredentialsByOrigin(
              cache.items.filter(({ plaintext }) => Boolean(plaintext.totp)),
              source.origin,
            ).length > 0;
          const vaultItems = cache.allItems.flatMap((item) =>
            isVaultItemRecord(item.plaintext)
              ? [
                  {
                    itemId: item.itemId,
                    editToken: item.editToken,
                    plaintext: item.plaintext,
                  },
                ]
              : [],
          );
          const hasEmail =
            extractPersonalContactOptions(vaultItems, "email").length > 0;
          const hasPhone =
            extractPersonalContactOptions(vaultItems, "phone").length > 0;
          const hasName =
            extractPersonalContactOptions(vaultItems, "name").length > 0;
          respond({
            state: "unlocked",
            hasLogin,
            hasTotp,
            hasEmail,
            hasPhone,
            hasName,
            hasPaymentCard,
            hasAddress,
          });
        })
        .catch(() =>
          respond({
            state: "locked",
            hasLogin: false,
            hasTotp: false,
            hasEmail: false,
            hasPhone: false,
            hasName: false,
            hasPaymentCard: false,
            hasAddress: false,
          }),
        );
      return true;
    }
    if (
      message?.passLumaInlineSuggestions === true &&
      message.address === true
    ) {
      const source = inlineContentSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void Promise.all([
        deps.getReady(),
        readPreferences(),
        inlinePaused(source.origin),
      ])
        .then(async ([, { theme }, paused]) => {
          if (paused) {
            respond({ state: "paused", theme });
            return;
          }
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({
              state: "locked",
              theme,
              lockedPromptDismissed: await isLockedPromptSuppressed(),
            });
            return;
          }
          const cache = await deps.ensureDecryptedCache(vault);
          const tab = await browser.tabs.get(source.tabId).catch(() => undefined);
          if (
            !tab?.active ||
            parsePageUrl(tab.url ?? "")?.origin !== source.origin
          ) {
            respond({ state: "locked", theme });
            return;
          }
          if (
            (await inlinePaused(source.origin)) ||
            deps.getUnlocked() !== vault ||
            vault.expiresAt <= Date.now()
          ) {
            respond({ state: "locked", theme });
            return;
          }
          const usageMap = await readItemUsageMap(
            vault.key,
            ownerStorageKey(vault.owner),
            vault.vaultId,
            vault.keyVersion,
          ).catch(
            () =>
              ({}) as Record<
                string,
                { lastUsedAt: string; useCount?: number | undefined }
              >,
          );
          if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
            respond({ state: "locked", theme });
            return;
          }
          const addresses = cache.allItems
            .flatMap((item) => {
              const p = item.plaintext;
              if (p.schema !== 2 || !isVaultItemRecord(p) || p.trashedAt) {
                return [];
              }
              if (p.type !== "ADDRESS" && p.type !== "PERSONAL_IDENTITY") {
                return [];
              }
              const streetLine1 =
                p.type === "ADDRESS"
                  ? p.streetLine1?.trim() ?? ""
                  : (p.profileType === "business"
                      ? p.officeAddress || p.residentialAddress
                      : p.residentialAddress || p.officeAddress
                    )?.trim() ?? "";
              const streetLine2 =
                p.type === "ADDRESS" ? p.streetLine2?.trim() ?? "" : "";
              const city = p.city?.trim() ?? "";
              const state = p.state?.trim() ?? "";
              const postalCode = p.postalCode?.trim() ?? "";
              const country = p.country?.trim() ?? "";
              if (!streetLine1 && !city && !state && !postalCode) return [];
              const mergedUsage = mergeLastUsedTimestamp(
                p.lastUsedAt,
                usageMap[item.itemId]?.lastUsedAt,
              );
              const lastUsedAt = mergedUsage ? Date.parse(mergedUsage) || 0 : 0;
              const summaryParts = [
                streetLine1,
                streetLine2,
                city,
                state,
                postalCode,
                country,
              ].filter(Boolean);
              const title = p.title?.trim() || streetLine1 || postalCode || "Address";
              const subtitle = summaryParts.join(", ");
              return [
                {
                  itemId: item.itemId,
                  editToken: item.editToken,
                  title,
                  subtitle,
                  streetLine1,
                  streetLine2,
                  city,
                  state,
                  postalCode,
                  country,
                  ...(lastUsedAt > 0 ? { lastUsedAt } : {}),
                },
              ];
            })
            .sort((a, b) => {
              const ua = a.lastUsedAt ?? 0;
              const ub = b.lastUsedAt ?? 0;
              if (ub !== ua) return ub - ua;
              return a.title.localeCompare(b.title, undefined, {
                sensitivity: "base",
              });
            });
          respond({
            state: "unlocked",
            mode: "address",
            theme,
            generation: deps.getLockVersion(),
            items: [],
            addresses,
          });
        })
        .catch(() => respond({ state: "locked", theme: "dark" }));
      return true;
    }
    if (message?.passLumaInlineFillAddress) {
      const source = inlineContentSender(sender);
      const parsedFill = inlineAddressFillSchema.safeParse(
        message.passLumaInlineFillAddress,
      );
      if (!source || !sender.tab?.active || !parsedFill.success) return "handled";
      void deps
        .getReady()
        .then(async () => {
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({ error: "locked" });
            return;
          }
          const cache = await deps.ensureDecryptedCache(vault);
          const rec = cache.allItems.find(
            (item) => item.itemId === parsedFill.data.itemId,
          );
          if (
            !rec ||
            rec.editToken !== parsedFill.data.editToken ||
            rec.plaintext.schema !== 2 ||
            (rec.plaintext.type !== "ADDRESS" &&
              rec.plaintext.type !== "PERSONAL_IDENTITY") ||
            rec.plaintext.trashedAt
          ) {
            respond({ error: "missing" });
            return;
          }
          const tab = await browser.tabs.get(source.tabId);
          const paused = await inlinePaused(source.origin);
          if (
            deps.getUnlocked() !== vault ||
            paused ||
            vault.expiresAt <= Date.now() ||
            !tab.active ||
            !tab.url ||
            parsePageUrl(tab.url)?.origin !== source.origin
          ) {
            respond({ error: "forbidden" });
            return;
          }
          const p = rec.plaintext;
          const address: InlineAddressFill =
            p.type === "ADDRESS"
              ? {
                  streetLine1: p.streetLine1,
                  streetLine2: p.streetLine2,
                  city: p.city,
                  state: p.state,
                  postalCode: p.postalCode,
                  country: p.country,
                }
              : {
                  streetLine1:
                    p.profileType === "business"
                      ? p.officeAddress || p.residentialAddress
                      : p.residentialAddress || p.officeAddress,
                  city: p.city,
                  state: p.state,
                  postalCode: p.postalCode,
                  country: p.country,
                };
          deps.resetLockTimer();
          void deps
            .recordUsage(vault, rec.itemId, "autofill_identity")
            .catch(() => {});
          respond({
            address,
            ...(parsedFill.data.field ? { field: parsedFill.data.field } : {}),
          });
        })
        .catch(() => respond({ error: "failed" }));
      return true;
    }
    if (
      message?.passLumaInlineSuggestions === true &&
      message.paymentCard === true
    ) {
      const source = inlineFrameSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      const explicitCrossOrigin = message.crossOriginFrame === true;
      void Promise.all([
        deps.getReady(),
        readPreferences(),
        inlinePaused(source.topOrigin),
      ])
        .then(async ([, { theme }, paused]) => {
          if (paused) {
            respond({ state: "paused", theme });
            return;
          }
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({
              state: "locked",
              theme,
              lockedPromptDismissed: await isLockedPromptSuppressed(),
            });
            return;
          }
          const cache = await deps.ensureDecryptedCache(vault);
          const tab = await browser.tabs.get(source.tabId).catch(() => undefined);
          if (
            !tab?.active ||
            parsePageUrl(tab.url ?? "")?.origin !== source.topOrigin
          ) {
            respond({ state: "locked", theme });
            return;
          }
          if (
            (await inlinePaused(source.topOrigin)) ||
            deps.getUnlocked() !== vault ||
            vault.expiresAt <= Date.now()
          ) {
            respond({ state: "locked", theme });
            return;
          }
          const usageMap = await readItemUsageMap(
            vault.key,
            ownerStorageKey(vault.owner),
            vault.vaultId,
            vault.keyVersion,
          ).catch(
            () =>
              ({}) as Record<
                string,
                { lastUsedAt: string; useCount?: number | undefined }
              >,
          );
          if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
            respond({ state: "locked", theme });
            return;
          }
          const cards = cache.allItems
            .flatMap((item) => {
              const p = item.plaintext;
              if (
                p.schema !== 2 ||
                !isVaultItemRecord(p) ||
                p.trashedAt ||
                p.type !== "PAYMENT_CARD"
              ) {
                return [];
              }
              const digits = p.cardNumber.replace(/\D+/g, "");
              const last4 = digits.slice(-4) || "••••";
              const expiry = getCardExpiryStatus(
                p.expirationMonth,
                p.expirationYear,
              );
              const mergedUsage = mergeLastUsedTimestamp(
                p.lastUsedAt,
                usageMap[item.itemId]?.lastUsedAt,
              );
              const lastUsedAt = mergedUsage ? Date.parse(mergedUsage) || 0 : 0;
              return [
                {
                  itemId: item.itemId,
                  editToken: item.editToken,
                  title: p.title,
                  cardBrand: p.cardBrand || detectCardBrand(p.cardNumber),
                  last4,
                  cardholderName: p.cardholderName,
                  expirationMonth: p.expirationMonth,
                  expirationYear: p.expirationYear,
                  expired: expiry.status === "expired",
                  cardType: p.cardType,
                  ...(lastUsedAt > 0 ? { lastUsedAt } : {}),
                },
              ];
            })
            .sort((a, b) => {
              const ua = a.lastUsedAt ?? 0;
              const ub = b.lastUsedAt ?? 0;
              if (ub !== ua) return ub - ua;
              if (a.expired !== b.expired) return a.expired ? 1 : -1;
              return a.title.localeCompare(b.title, undefined, {
                sensitivity: "base",
              });
            });
          const crossOriginFrame =
            explicitCrossOrigin ||
            (source.frameId !== 0 && source.origin !== source.topOrigin) ||
            hasCrossOriginPaymentFrames(source.tabId, source.topOrigin);
          respond({
            state: "unlocked",
            mode: "payment",
            theme,
            generation: deps.getLockVersion(),
            crossOriginFrame,
            items: [],
            cards,
          });
        })
        .catch(() => respond({ state: "locked", theme: "dark" }));
      return true;
    }
    if (message?.passLumaInlineFillPayment) {
      const source = inlineFrameSender(sender);
      const parsedFill = inlinePaymentFillSchema.safeParse(
        message.passLumaInlineFillPayment,
      );
      if (!source || !sender.tab?.active || !parsedFill.success) return "handled";
      void deps
        .getReady()
        .then(async () => {
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({ error: "locked" });
            return;
          }
          const cache = await deps.ensureDecryptedCache(vault);
          const rec = cache.allItems.find(
            (item) => item.itemId === parsedFill.data.itemId,
          );
          if (
            !rec ||
            rec.editToken !== parsedFill.data.editToken ||
            rec.plaintext.schema !== 2 ||
            rec.plaintext.type !== "PAYMENT_CARD" ||
            rec.plaintext.trashedAt
          ) {
            respond({ error: "missing" });
            return;
          }
          const tab = await browser.tabs.get(source.tabId);
          const paused = await inlinePaused(source.topOrigin);
          if (
            deps.getUnlocked() !== vault ||
            paused ||
            vault.expiresAt <= Date.now() ||
            !tab.active ||
            !tab.url ||
            parsePageUrl(tab.url)?.origin !== source.topOrigin
          ) {
            respond({ error: "forbidden" });
            return;
          }
          const billing = resolveBillingDefaults(
            cache,
            rec.plaintext.billingAddress,
          );
          const card: InlinePaymentCardFill = {
            cardholderName: rec.plaintext.cardholderName,
            cardNumber: rec.plaintext.cardNumber,
            expirationMonth: rec.plaintext.expirationMonth,
            expirationYear: rec.plaintext.expirationYear,
            ...(billing.postalCode ? { postalCode: billing.postalCode } : {}),
            ...(billing.country ? { country: billing.country } : {}),
          };
          deps.resetLockTimer();
          void deps
            .recordUsage(vault, rec.itemId, "autofill_card")
            .catch(() => {});
          const { field, targetFrameId } = parsedFill.data;
          const registered = paymentFramesByTab.get(source.tabId);
          let targetOrigin = source.origin;
          if (targetFrameId !== undefined && targetFrameId !== source.frameId) {
            // SEC-4: Only the top-frame picker may route a payment fill to a subframe,
            // and targetFrameId must match the active, unexpired payment picker frame.
            const activePicker = activePaymentPickerByTab.get(source.tabId);
            const targetEntry =
              targetFrameId === 0
                ? { origin: source.topOrigin }
                : registered?.get(targetFrameId);
            if (
              !targetEntry ||
              (targetFrameId !== 0 &&
                (source.frameId !== 0 ||
                  !activePicker ||
                  activePicker.expiresAt <= Date.now() ||
                  activePicker.frameId !== targetFrameId ||
                  activePicker.origin !== targetEntry.origin))
            ) {
              respond({ error: "forbidden" });
              return;
            }
            if (targetFrameId !== 0) {
              activePaymentPickerByTab.delete(source.tabId);
            }
            targetOrigin = targetEntry.origin;
          }
          if (field) {
            if (targetFrameId !== undefined && targetFrameId !== source.frameId) {
              const filled = await browser.tabs
                .sendMessage(
                  source.tabId,
                  { passLumaFillPaymentCardFrame: { card, field } },
                  { frameId: targetFrameId },
                )
                .catch(() => 0);
              respond({ ok: Number(filled) > 0, filledCount: Number(filled) || 0 });
              return;
            }
            respond({ card, field });
            return;
          }
          // Full card fill: isolate strictly to frames matching targetOrigin so PANs
          // never cross between a hosted payment iframe and the merchant page or third-party frames.
          const remoteFrames = new Set<number>();
          const sameOriginSource = source.origin === targetOrigin;
          if (!sameOriginSource && targetFrameId !== undefined) {
            remoteFrames.add(targetFrameId);
          }
          if (source.frameId !== 0 && source.topOrigin === targetOrigin) {
            remoteFrames.add(0);
          }
          if (registered) {
            for (const [frameId, entry] of registered.entries()) {
              if (
                entry.origin === targetOrigin &&
                (frameId !== source.frameId || !sameOriginSource)
              ) {
                remoteFrames.add(frameId);
              }
            }
          }
          let remoteFilled = 0;
          await Promise.all(
            [...remoteFrames].map(async (frameId) => {
              const count = await browser.tabs
                .sendMessage(
                  source.tabId,
                  { passLumaFillPaymentCardFrame: { card } },
                  { frameId },
                )
                .catch(() => 0);
              if (typeof count === "number" && count > 0) {
                remoteFilled += count;
              }
            }),
          );
          if (!sameOriginSource) {
            respond({ ok: remoteFilled > 0, remoteFilled });
            return;
          }
          respond({ card, remoteFilled });
        })
        .catch(() => respond({ error: "failed" }));
      return true;
    }
    if (message?.passLumaInlineSuggestions === true) {
      const source = inlineContentSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      const verification = message.verification === true;
      const passwordStep = message.passwordStep === true;
      const registrationPassword = message.registrationPassword === true;
      const parsedRegistrationField =
        message.registrationField === undefined
          ? undefined
          : registrationFieldSchema.safeParse(message.registrationField);
      if (parsedRegistrationField && !parsedRegistrationField.success) return "handled";
      const parsedFallbackContactField =
        message.fallbackContactField === undefined
          ? undefined
          : registrationFieldSchema.safeParse(message.fallbackContactField);
      if (parsedFallbackContactField && !parsedFallbackContactField.success)
        return "handled";
      const parsedPrimaryHints = hintListSchema.safeParse(message.primaryHints);
      const parsedSecondaryHints = hintListSchema.safeParse(
        message.secondaryHints,
      );
      const parsedEnteredIdentifier = stepIdentifierValueSchema.safeParse(
        message.enteredIdentifier,
      );
      void Promise.all([deps.getReady(), readPreferences(), inlinePaused(source.origin)])
        .then(async ([, { theme }, paused]) => {
          if (paused) {
            respond({ state: "paused", theme });
            return;
          }
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({
              state: "locked",
              theme,
              lockedPromptDismissed: await isLockedPromptSuppressed(),
            });
            return;
          }
          const cache = await deps.ensureDecryptedCache(vault);
          const { items } = cache;
          const tab = await browser.tabs.get(source.tabId).catch(() => undefined);
          if (
            !tab?.active ||
            parsePageUrl(tab.url ?? "")?.origin !== source.origin
          ) {
            respond({ state: "locked", theme });
            return;
          }
          if (await inlinePaused(source.origin)) {
            respond({ state: "paused", theme });
            return;
          }
          if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
            respond({ state: "locked", theme });
            return;
          }
          const buildPersonalContacts = (
            field: z.infer<typeof registrationFieldSchema>,
            usageMap: Record<
              string,
              { lastUsedAt: string; useCount?: number | undefined }
            >,
          ) => {
            const vaultItems = cache.allItems.flatMap((item) =>
              isVaultItemRecord(item.plaintext)
                ? [
                    {
                      itemId: item.itemId,
                      editToken: item.editToken,
                      plaintext: item.plaintext,
                    },
                  ]
                : [],
            );
            const lastUsedById = new Map(
              vaultItems.map((item) => {
                const merged = mergeLastUsedTimestamp(
                  item.plaintext.lastUsedAt,
                  usageMap[item.itemId]?.lastUsedAt,
                );
                return [
                  item.itemId,
                  merged ? Date.parse(merged) || 0 : 0,
                ] as const;
              }),
            );
            return extractPersonalContactOptions(vaultItems, field)
              .map((entry, order) => ({
                entry,
                order,
                lastUsedAt: lastUsedById.get(entry.itemId) ?? 0,
              }))
              .sort((a, b) =>
                b.lastUsedAt !== a.lastUsedAt
                  ? b.lastUsedAt - a.lastUsedAt
                  : a.order - b.order,
              )
              .map(({ entry, lastUsedAt }) =>
                lastUsedAt > 0 ? { ...entry, lastUsedAt } : entry,
              );
          };
          if (
            parsedRegistrationField?.success &&
            !verification &&
            !passwordStep
          ) {
            const usageMap = await readItemUsageMap(
              vault.key,
              ownerStorageKey(vault.owner),
              vault.vaultId,
              vault.keyVersion,
            ).catch(
              () =>
                ({}) as Record<
                  string,
                  { lastUsedAt: string; useCount?: number | undefined }
                >,
            );
            if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
              respond({ state: "locked", theme });
              return;
            }
            const contacts = buildPersonalContacts(
              parsedRegistrationField.data,
              usageMap,
            );
            respond({
              state: "unlocked",
              mode: "personal",
              theme,
              generation: deps.getLockVersion(),
              items: [],
              contacts,
            });
            return;
          }
          const fillable = items.filter(({ plaintext }) =>
            verification ? plaintext.totp : plaintext.password,
          );
          let matched = verification
            ? matchCredentialsByOrigin(fillable, source.origin)
            : matchInlineAutofillCredentials(fillable, source.origin);
          const matchedIdentifierById = new Map<string, string>();
          {
            const usageMap = await readItemUsageMap(
              vault.key,
              ownerStorageKey(vault.owner),
              vault.vaultId,
              vault.keyVersion,
            ).catch(
              () =>
                ({}) as Record<
                  string,
                  { lastUsedAt: string; useCount?: number | undefined }
                >,
            );
            if (
              matched.length === 0 &&
              parsedFallbackContactField?.success &&
              !verification &&
              !passwordStep
            ) {
              if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
                respond({ state: "locked", theme });
                return;
              }
              const contacts = buildPersonalContacts(
                parsedFallbackContactField.data,
                usageMap,
              );
              if (contacts.length > 0) {
                respond({
                  state: "unlocked",
                  mode: "personal",
                  theme,
                  generation: deps.getLockVersion(),
                  items: [],
                  contacts,
                });
                return;
              }
            }
            let preferredItem:
              | { itemId: string; editToken: string }
              | undefined;
            let stepHint: string | undefined;
            if (passwordStep && !verification) {
              const carryKey = carryOverKey(source.tabId);
              const stepKey = stepIdentifierKey(source.tabId);
              const stored = await browser.storage.session.get([
                carryKey,
                stepKey,
              ]);
              const selection = carryOverSchema.safeParse(stored[carryKey]);
              const step = stepIdentifierSchema.safeParse(stored[stepKey]);
              const ownerKey = ownerStorageKey(vault.owner);
              const now = Date.now();
              if (parsedEnteredIdentifier.success) {
                stepHint = parsedEnteredIdentifier.data;
              } else {
                if (
                  selection.success &&
                  selection.data.origin === source.origin &&
                  selection.data.expiresAt > now &&
                  selection.data.owner === ownerKey
                ) {
                  preferredItem = {
                    itemId: selection.data.itemId,
                    editToken: selection.data.editToken,
                  };
                }
                if (
                  step.success &&
                  step.data.expiresAt > now &&
                  step.data.owner === ownerKey &&
                  matchInlineAutofillCredentials(
                    [{ plaintext: { url: step.data.origin } }],
                    source.origin,
                  ).length
                ) {
                  stepHint = step.data.identifier;
                }
              }
            }
            const hasExplicitHints =
              parsedPrimaryHints.success && parsedPrimaryHints.data.length > 0;
            const useHints = passwordStep || verification || hasExplicitHints;
            const prioritized = prioritizeInlineAutofillCredentials(matched, {
              ...(useHints
                ? {
                    preferredItem,
                    primaryHints: parsedPrimaryHints.success
                      ? parsedPrimaryHints.data
                      : undefined,
                    stepHint,
                    secondaryHints: parsedSecondaryHints.success
                      ? parsedSecondaryHints.data
                      : undefined,
                  }
                : {}),
              usageByItemId: usageMap,
            });
            matched = prioritized.map((entry) => {
              if (useHints && entry.matchedIdentifier) {
                matchedIdentifierById.set(
                  entry.item.itemId,
                  entry.matchedIdentifier,
                );
              }
              return entry.item;
            });
          }
          if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
            respond({ state: "locked", theme });
            return;
          }
          const fallbackHost = new URL(source.origin).hostname;
          respond({
            state: "unlocked",
            theme,
            generation: deps.getLockVersion(),
            ...(registrationPassword
              ? { generatedPassword: generatePassword({ length: 20 }) }
              : {}),
            items: matched.map((item) => {
              const urlInfo = parseUrlInfo(item.plaintext.url);
              const matchedIdentifier = matchedIdentifierById.get(item.itemId);
              const isIpOrEmpty =
                !urlInfo.hostname ||
                urlInfo.hostname.startsWith("[") ||
                /^[0-9.]+$/.test(urlInfo.hostname);
              const visibleCustom = item.plaintext.custom
                .filter(
                  (field) =>
                    !field.label.startsWith("_") && field.value.trim().length > 0,
                )
                .map((field) => ({
                  label: field.label,
                  value: field.hidden ? "" : field.value,
                  hidden: Boolean(field.hidden),
                }));
              const primaryId = credentialLoginIdentifier(item.plaintext);
              const altUser = item.plaintext.alternateUsername?.trim() ?? "";
              const secondaryContext =
                visibleCustom.find((field) => !field.hidden && field.value)
                  ?.value ||
                (altUser && altUser !== primaryId ? altUser : "");
              return {
                itemId: item.itemId,
                hasTotp: Boolean(
                  item.plaintext.totp &&
                  matchCredentialsByOrigin([item], source.origin).length,
                ),
                editToken: item.editToken,
                title: item.plaintext.title,
                username: item.plaintext.username,
                identifier: primaryId,
                email: item.plaintext.email ?? "",
                alternateUsername: altUser,
                ...(visibleCustom.length ? { custom: visibleCustom } : {}),
                ...(secondaryContext ? { secondaryContext } : {}),
                ...(matchedIdentifier ? { matchedIdentifier } : {}),
                displayLabel: urlInfo.displayLabel || fallbackHost,
                initials: isIpOrEmpty
                  ? fallbackHost.slice(0, 2).toUpperCase()
                  : getSiteVisual(item.plaintext.title, item.plaintext.url)
                      .initials,
              };
            }),
          });
        })
        .catch(() => respond({ state: "locked", theme: "dark" }));
      return true;
    }
    if (message?.passLumaInlineFill) {
      const source = inlineContentSender(sender);
      const parsedFill = inlineFillSchema.safeParse(message.passLumaInlineFill);
      if (!source || !sender.tab?.active || !parsedFill.success) return "handled";
      void deps.getReady()
        .then(async () => {
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({ error: "locked" });
            return;
          }
          const [cache, tab, paused] = await Promise.all([
            deps.ensureDecryptedCache(vault),
            browser.tabs.get(source.tabId),
            inlinePaused(source.origin),
          ]);
          if (
            deps.getUnlocked() !== vault ||
            paused ||
            vault.expiresAt <= Date.now() ||
            !tab.active ||
            !tab.url ||
            parsePageUrl(tab.url)?.origin !== source.origin
          ) {
            respond({ error: "forbidden" });
            return;
          }
          const { field, customIndex, rememberSelection, contactValue } =
            parsedFill.data;
          if (
            field === "contact_email" ||
            field === "contact_phone" ||
            field === "contact_name" ||
            field === "contact_first_name" ||
            field === "contact_last_name"
          ) {
            const contactScope =
              field === "contact_email"
                ? "email"
                : field === "contact_phone"
                  ? "phone"
                  : field === "contact_first_name"
                    ? "firstName"
                    : field === "contact_last_name"
                      ? "lastName"
                      : "name";
            const contactRec = cache.allItems.find(
              (item) => item.itemId === parsedFill.data.itemId,
            );
            if (
              !contactRec ||
              contactRec.editToken !== parsedFill.data.editToken ||
              !isVaultItemRecord(contactRec.plaintext)
            ) {
              respond({ error: "missing" });
              return;
            }
            const options = extractPersonalContactOptions(
              [
                {
                  itemId: contactRec.itemId,
                  editToken: contactRec.editToken,
                  plaintext: contactRec.plaintext,
                },
              ],
              contactScope,
            );
            const chosen = contactValue
              ? options.find((opt) => opt.value === contactValue)
              : options[0];
            if (!chosen) {
              respond({ error: "missing" });
              return;
            }
            void deps
              .recordUsage(vault, contactRec.itemId, "autofill_identity")
              .catch(() => {});
            deps.resetLockTimer();
            respond({ value: chosen.value });
            return;
          }
          const rec = cache.byId.get(parsedFill.data.itemId);
          if (!rec || rec.editToken !== parsedFill.data.editToken) {
            respond({ error: "missing" });
            return;
          }
          const { plaintext } = rec;
          if (field === "totp") {
            const result =
              plaintext.totp &&
              matchCredentialsByOrigin([rec], source.origin).length
                ? await generateTotp(plaintext.totp)
                : null;
            if (deps.getUnlocked() === vault && vault.expiresAt > Date.now() && result) {
              void deps
                .recordUsage(vault, rec.itemId, "autofill_totp")
                .catch(() => {});
              respond(result);
            } else {
              respond({ error: "forbidden" });
            }
            return;
          }
          const matchesOrigin =
            matchInlineAutofillCredentials([rec], source.origin).length > 0;
          const searchSession = inlineSearchSessions.get(source.tabId);
          const allowCrossOrigin =
            parsedFill.data.allowCrossOrigin === true &&
            Boolean(searchSession) &&
            searchSession!.origin === source.origin &&
            searchSession!.expiresAt > Date.now();
          if (!plaintext.password || (!matchesOrigin && !allowCrossOrigin)) {
            respond({ error: "forbidden" });
            return;
          }
          const key = carryOverKey(source.tabId);
          const stepKey = stepIdentifierKey(source.tabId);
          if (
            rememberSelection &&
            (!field || field !== "password") &&
            matchInlineAutofillCredentials([rec], source.origin).length
          ) {
            await browser.storage.session
              .set({
                [key]: {
                  origin: source.origin,
                  owner: ownerStorageKey(vault.owner),
                  itemId: rec.itemId,
                  editToken: rec.editToken,
                  expiresAt: Date.now() + 120_000,
                },
              })
              .catch(() => {});
            void browser.storage.session.remove(stepKey).catch(() => {});
          } else if (
            (!field && customIndex === undefined) ||
            field === "password"
          ) {
            void browser.storage.session
              .remove([key, stepKey])
              .catch(() => {});
          }
          if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
            respond({ error: "locked" });
            return;
          }
          deps.resetLockTimer();
          const isSingleField = Boolean(field) || customIndex !== undefined;
          const isLoginCompletion =
            !rememberSelection && (!isSingleField || field === "password");
          if (isLoginCompletion) {
            recentAutofillUsageAt.set(rec.itemId, Date.now());
          }
          void deps
            .recordUsage(vault, rec.itemId, "autofill_login", {
              incrementCount: isLoginCompletion,
              syncRecord: isLoginCompletion,
            })
            .catch(() => {});
          if (customIndex !== undefined) {
            const userFields = plaintext.custom.filter(
              (entry) =>
                !entry.label.startsWith("_") && entry.value.trim().length > 0,
            );
            const chosen = userFields[customIndex];
            if (!chosen) {
              respond({ error: "missing" });
              return;
            }
            respond({ value: chosen.value });
            return;
          }
          const safeCustom = plaintext.custom
            .filter(
              (entry) =>
                !entry.hidden &&
                !entry.label.startsWith("_") &&
                entry.value.trim().length > 0,
            )
            .map((entry) => ({
              label: entry.label,
              value: entry.value,
              hidden: false,
            }));
          const credentials = {
            username: credentialLoginIdentifier(plaintext),
            email: plaintext.email ?? "",
            alternateUsername: plaintext.alternateUsername ?? "",
            password: rememberSelection ? "" : plaintext.password,
            ...(safeCustom.length ? { custom: safeCustom } : {}),
          };
          respond(
            field
              ? {
                  value:
                    field === "username"
                      ? plaintext.username
                      : credentials[field],
                }
              : credentials,
          );
        })
        .catch(() => respond({ error: "failed" }));
      return true;
    }
    if (message?.passLumaInlineLinkWebsite !== undefined) {
      const source = inlineContentSender(sender);
      const parsedLink = inlineLinkWebsiteSchema.safeParse(
        message.passLumaInlineLinkWebsite,
      );
      if (!source || !parsedLink.success) return "handled";
      const expectedVersion = deps.getLockVersion();
      void deps
        .runExclusive(expectedVersion, async () => {
          const vault = deps.getUnlocked();
          if (
            !vault ||
            vault.expiresAt <= Date.now() ||
            deps.getLockVersion() !== expectedVersion
          ) {
            return { error: "locked" } as unknown as VaultResult;
          }
          const searchSession = inlineSearchSessions.get(source.tabId);
          if (
            !searchSession ||
            searchSession.origin !== source.origin ||
            searchSession.expiresAt <= Date.now()
          ) {
            return { error: "forbidden" } as unknown as VaultResult;
          }
          const tab = await browser.tabs.get(source.tabId).catch(() => null);
          if (
            !tab?.active ||
            !tab.url ||
            parsePageUrl(tab.url)?.origin !== source.origin
          ) {
            return { error: "forbidden" } as unknown as VaultResult;
          }
          const { items } = await deps.ensureDecryptedCache(vault);
          const previous = items.find(
            (item) =>
              item.itemId === parsedLink.data.itemId &&
              item.editToken === parsedLink.data.editToken,
          );
          if (!previous) {
            return { error: "stale" } as unknown as VaultResult;
          }
          const existingUrls = previous.plaintext.additionalUrls ?? [];
          const alreadyLinked = [previous.plaintext.url, ...existingUrls].some(
            (entry) => parseUrlInfo(entry).origin === source.origin,
          );
          if (alreadyLinked) {
            return {
              ok: true,
              editToken: previous.editToken,
              additionalUrls: existingUrls,
            } as unknown as VaultResult;
          }
          if (existingUrls.length >= 20) {
            return { error: "limit" } as unknown as VaultResult;
          }
          const existingRecords = await listEncryptedRecords(vault.owner);
          const clientRevision = await deps.nextLocalRecordRevision(
            vault.owner,
            previous.itemId,
            existingRecords,
          );
          const encryptionCount = vault.recordEncryptionCount;
          assertNonceBudget(encryptionCount);
          const now = new Date().toISOString();
          const additionalUrls = [...existingUrls, source.origin];
          const plaintext: CredentialRecordPlaintext = {
            ...previous.plaintext,
            additionalUrls,
            updatedAt: now,
          };
          const envelope = await encryptRecord({
            vaultKey: vault.key,
            owner: vault.owner,
            vaultId: vault.vaultId,
            itemId: previous.itemId,
            keyVersion: vault.keyVersion,
            clientRevision,
            plaintext,
            encryptionCount,
          });
          const reqVer = recordRequiresReaderVersion(plaintext);
          const record: StoredEncryptedRecord = {
            ownerKey: ownerStorageKey(vault.owner),
            itemId: previous.itemId,
            revision: clientRevision,
            keyVersion: vault.keyVersion,
            updatedAt: plaintext.updatedAt,
            ciphertextBytes: envelope.ciphertext.length,
            envelope,
            ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
          };
          await commitRecordMutation(
            {
              owner: vault.owner,
              vaultId: vault.vaultMode === "cloud" ? vault.vaultId : undefined,
              keyVersion: vault.keyVersion,
            },
            {
              kind: "upsert",
              records: [record],
              editToken: previous.editToken,
            },
          );
          if (deps.getUnlocked() === vault && vault.expiresAt > Date.now()) {
            const prefs = await readPreferences();
            await recordItemRevision(
              vault.key,
              ownerStorageKey(vault.owner),
              vault.vaultId,
              vault.keyVersion,
              previous.itemId,
              previous.plaintext,
              plaintext,
              { retentionLimit: prefs.historyRetentionLimit, now },
            ).catch(() => {});
          }
          deps.upsertCachedItem(vault, {
            itemId: previous.itemId,
            revision: clientRevision,
            editToken: envelope.nonce,
            plaintext,
          });
          vault.recordEncryptionCount = encryptionCount + 1;
          deps.resetLockTimer(true);
          deps.scheduleSync(150);
          deps.notifySync(true);
          return {
            ok: true,
            editToken: envelope.nonce,
            additionalUrls,
          } as unknown as VaultResult;
        })
        .then((res) => respond(res))
        .catch(() => respond({ error: "failed" }));
      return true;
    }
    if (message?.passLumaInlineGeneratePassword === true) {
      const source = inlineContentSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void deps.getReady()
        .then(async () => {
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({ error: "locked" });
            return;
          }
          const paused = await inlinePaused(source.origin);
          if (paused) {
            respond({ error: "paused" });
            return;
          }
          const generated = generatePassword({ length: 20 });
          if (message.previewOnly !== true) {
            void deps.recordGeneratedPassword(vault, generated).catch(() => {});
          }
          deps.resetLockTimer();
          respond({ password: generated });
        })
        .catch(() => respond({ error: "failed" }));
      return true;
    }
    async function buildPasswordPromptResponse(
      vault: UnlockedSession,
      tabId: number,
      currentOrigin: string,
      currentUrl?: string,
    ) {
      const { theme } = await readPreferences();
      if (await inlinePaused(currentOrigin)) {
        return { state: "none" as const, theme };
      }
      const pending = pendingPasswordPrompts.get(tabId);
      if (
        pending &&
        pending.staged &&
        pending.submittedUrl &&
        currentUrl &&
        currentUrl !== pending.submittedUrl &&
        pending.expiresAt > Date.now() &&
        sameRegistrableSite(pending.origin, currentOrigin)
      ) {
        unstagePendingPrompt(tabId, pending);
      }
      if (
        pending &&
        !pending.staged &&
        pending.expiresAt > Date.now() &&
        sameRegistrableSite(pending.origin, currentOrigin)
      ) {
        const cache = await deps.ensureDecryptedCache(vault);
        if (deps.getUnlocked() !== vault || vault.expiresAt <= Date.now()) {
          return { state: "none" as const, theme };
        }
        const matchingCurrent = matchInlineAutofillCredentials(
          cache.items,
          currentOrigin,
        );
        const matchingOrigin =
          pending.origin !== currentOrigin
            ? matchInlineAutofillCredentials(cache.items, pending.origin)
            : [];
        const seenMatchIds = new Set<string>();
        const matching = [...matchingOrigin, ...matchingCurrent].filter((item) => {
          if (seenMatchIds.has(item.itemId)) return false;
          seenMatchIds.add(item.itemId);
          return true;
        });
        const targetUser = pending.username?.trim().toLowerCase();
        const unchanged = matching.some((item) => {
          if (item.plaintext.password !== pending.password) return false;
          if (hasConflictingSecondaryField(item.plaintext, pending.customFields))
            return false;
          if (!hasAllSubmittedCustomFields(item.plaintext, pending.customFields))
            return false;
          if (!targetUser) return true;
          return [
            item.plaintext.email,
            item.plaintext.username,
            item.plaintext.alternateUsername,
          ].some(
            (candidate) =>
              candidate && candidate.trim().toLowerCase() === targetUser,
          );
        });
        if (unchanged) {
          clearPendingPasswordPrompt(tabId);
          deps.loginPrompts.discard(tabId);
          return { state: "none" as const, theme };
        }
        const sorted = sortCredentialsByUsage(matching);
        const fallbackHost =
          getSiteDisplayDomain(pending.origin) ||
          getSiteDisplayDomain(currentOrigin) ||
          new URL(currentOrigin).hostname;
        const candidates = sorted.map((item) => {
          const urlInfo = parseUrlInfo(item.plaintext.url);
          return {
            itemId: item.itemId,
            editToken: item.editToken,
            title: item.plaintext.title,
            identifier:
              credentialLoginIdentifier(item.plaintext) ||
              item.plaintext.title,
            displayLabel: urlInfo.displayLabel || fallbackHost,
            initials: getSiteVisual(item.plaintext.title, item.plaintext.url)
              .initials,
            ...(item.lastUsedAt ? { lastUsedAt: item.lastUsedAt } : {}),
          };
        });
        return {
          state: "prompt" as const,
          theme,
          promptId: pending.id,
          password: pending.password,
          username: pending.username ?? "",
          hostname: fallbackHost,
          candidates,
        };
      }
      const confirmation = recentPasswordConfirmations.get(tabId);
      if (
        confirmation &&
        confirmation.expiresAt > Date.now() &&
        sameRegistrableSite(confirmation.origin, currentOrigin)
      ) {
        clearRecentPasswordConfirmation(tabId);
        return {
          state: "confirmation" as const,
          theme,
          kind: confirmation.kind,
          itemId: confirmation.itemId,
          title: confirmation.title,
          username: confirmation.username,
          hostname: confirmation.hostname,
          ...(confirmation.weakPassword ? { weakPassword: true } : {}),
          ...(confirmation.compromisedPassword
            ? { compromisedPassword: true }
            : {}),
        };
      }
      return { state: "none" as const, theme };
    }
    if (message?.passLumaStageGeneratedPassword) {
      const source = inlineContentSender(sender);
      const parsed = stageGeneratedPasswordSchema.safeParse(
        message.passLumaStageGeneratedPassword,
      );
      if (!source || !sender.tab?.active || !parsed.success) return "handled";
      void deps.getReady()
        .then(async () => {
          const vault = deps.getUnlocked();
          if (
            !vault ||
            vault.expiresAt <= Date.now() ||
            (await inlinePaused(source.origin))
          ) {
            respond(false);
            return;
          }
          setPendingPasswordPrompt(source.tabId, source.origin, {
            password: parsed.data.password,
            ...(parsed.data.username ? { username: parsed.data.username } : {}),
            staged: true,
          });
          void deps
            .recordGeneratedPassword(vault, parsed.data.password)
            .catch(() => {});
          deps.resetLockTimer();
          respond(true);
        })
        .catch(() => respond(false));
      return true;
    }
    if (message?.passLumaCommitPendingPassword) {
      const source = inlineContentSender(sender);
      const parsed = commitPendingPasswordSchema.safeParse(
        message.passLumaCommitPendingPassword,
      );
      if (!source || !parsed.success) return "handled";
      void deps.getReady()
        .then(async () => {
          const vault = deps.getUnlocked();
          if (
            !vault ||
            vault.expiresAt <= Date.now() ||
            (await inlinePaused(source.origin))
          ) {
            respond({ state: "none", theme: "dark" });
            return;
          }
          const existing = pendingPasswordPrompts.get(source.tabId);
          if (
            existing &&
            existing.expiresAt > Date.now() &&
            sameRegistrableSite(existing.origin, source.origin)
          ) {
            existing.staged = false;
            if (parsed.data.password) existing.password = parsed.data.password;
            if (parsed.data.username?.trim()) {
              existing.username = parsed.data.username.trim();
            }
          } else if (parsed.data.password) {
            setPendingPasswordPrompt(source.tabId, source.origin, {
              password: parsed.data.password,
              ...(parsed.data.username
                ? { username: parsed.data.username }
                : {}),
              staged: false,
            });
          } else {
            respond({ state: "none", theme: "dark" });
            return;
          }
          const payload = await buildPasswordPromptResponse(
            vault,
            source.tabId,
            source.origin,
            sender.url ?? sender.tab?.url,
          );
          respond(payload);
        })
        .catch(() => respond({ state: "none", theme: "dark" }));
      return true;
    }
    if (message?.passLumaGetPasswordPrompt === true) {
      const source = inlineContentSender(sender);
      if (!source || !sender.tab?.active) return "handled";
      void deps.getReady()
        .then(async () => {
          const vault = deps.getUnlocked();
          if (!vault || vault.expiresAt <= Date.now()) {
            respond({ state: "none", theme: "dark" });
            return;
          }
          const payload = await buildPasswordPromptResponse(
            vault,
            source.tabId,
            source.origin,
            sender.url ?? sender.tab?.url,
          );
          respond(payload);
        })
        .catch(() => respond({ state: "none", theme: "dark" }));
      return true;
    }
    if (message?.passLumaDismissPasswordPrompt) {
      const source = inlineContentSender(sender);
      const parsed = dismissPasswordPromptSchema.safeParse(
        message.passLumaDismissPasswordPrompt,
      );
      if (!source || !parsed.success) return "handled";
      if ("promptId" in parsed.data) {
        const pending = pendingPasswordPrompts.get(source.tabId);
        if (pending && pending.id === parsed.data.promptId) {
          clearPendingPasswordPrompt(source.tabId);
          deps.loginPrompts.discard(source.tabId);
        }
      }
      clearRecentPasswordConfirmation(source.tabId);
      respond(true);
      return "handled";
    }
    if (message?.passLumaResolvePasswordPrompt) {
      const source = inlineContentSender(sender);
      const parsed = resolvePasswordPromptSchema.safeParse(
        message.passLumaResolvePasswordPrompt,
      );
      if (!source || !sender.tab?.active || !parsed.success) return "handled";
      void deps.getReady()
        .then(async () => {
          const version = deps.getLockVersion();
          const activeVault = deps.getUnlocked();
          if (!activeVault || activeVault.expiresAt <= Date.now()) {
            respond({ error: "Vault is locked." });
            return;
          }
          if (await inlinePaused(source.origin)) {
            respond({ error: "Autofill is paused for this site." });
            return;
          }
          let resolved:
            | {
                ok: true;
                kind: "updated" | "saved";
                itemId: string;
                title: string;
                username: string;
                hostname: string;
                weakPassword?: boolean;
                compromisedPassword?: boolean;
              }
            | undefined;
          let savedPasswordForBreachCheck = "";
          const outcome = await deps.runExclusive(version, async () => {
            const vaultActive = () =>
              version === deps.getLockVersion() &&
              deps.getUnlocked() === activeVault &&
              activeVault.expiresAt > Date.now();
            if (!vaultActive()) return { error: "Vault is locked." };
            const pending = pendingPasswordPrompts.get(source.tabId);
            if (
              !pending ||
              pending.id !== parsed.data.promptId ||
              pending.expiresAt <= Date.now() ||
              !sameRegistrableSite(pending.origin, source.origin)
            ) {
              return { error: "This password prompt has expired." };
            }
            const hostname =
              getSiteDisplayDomain(pending.origin) ||
              getSiteDisplayDomain(source.origin) ||
              new URL(source.origin).hostname;
            const cache = await deps.ensureDecryptedCache(activeVault);
            if (!vaultActive()) return { error: "Vault is locked." };

            let selectedItemId: string | undefined;
            let editToken: string | undefined;
            let input: Omit<CredentialRecordPlaintext, "schema" | "updatedAt">;
            let previous: DecryptedVaultItem | undefined;
            let kind: "updated" | "saved";

            if (parsed.data.mode === "replace") {
              const rec = cache.byId.get(parsed.data.itemId);
              if (
                !rec ||
                rec.editToken !== parsed.data.editToken ||
                (!matchInlineAutofillCredentials([rec], source.origin).length &&
                  !matchInlineAutofillCredentials([rec], pending.origin).length)
              ) {
                return { error: "This login changed. Try again from the vault." };
              }
              selectedItemId = rec.itemId;
              editToken = rec.editToken;
              previous = rec;
              input = {
                ...rec.plaintext,
                password: pending.password,
                custom: mergeSubmittedCustomFields(
                  rec.plaintext.custom,
                  pending.customFields,
                ),
              };
              kind = "updated";
            } else {
              const trimmedUser = parsed.data.username.trim();
              const looksLikeEmail =
                trimmedUser.includes("@") && !trimmedUser.includes(" ");
              const linkedRedirect =
                source.origin !== pending.origin &&
                isRelatedSaveRedirectOrigin(pending.origin, source.origin)
                  ? [source.origin]
                  : undefined;
              input = {
                title: parsed.data.title?.trim() || hostname,
                url: pending.origin,
                ...(linkedRedirect ? { additionalUrls: linkedRedirect } : {}),
                username: trimmedUser,
                ...(looksLikeEmail ? { email: trimmedUser } : {}),
                password: pending.password,
                notes: "",
                favorite: false,
                custom: mergeSubmittedCustomFields([], pending.customFields),
              };
              kind = "saved";
            }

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
            const clientRevision = await deps.nextLocalRecordRevision(
              activeVault.owner,
              itemId,
              stored,
            );
            const now = new Date().toISOString();
            const nextPasswordHistory =
              previous?.plaintext.password &&
              previous.plaintext.password !== input.password
                ? mergePasswordHistory(
                    [previous.plaintext.password],
                    previous.plaintext.passwordHistory,
                    MAX_ITEM_PASSWORD_HISTORY,
                  )
                : previous?.plaintext.passwordHistory;
            const plaintext: CredentialRecordPlaintext = {
              schema: 1,
              ...(previous?.plaintext.attachments
                ? { attachments: previous.plaintext.attachments }
                : {}),
              ...input,
              updatedAt: now,
              ...(previous?.plaintext.createdAt
                ? { createdAt: previous.plaintext.createdAt }
                : { createdAt: now }),
              passwordChangedAt: now,
              ...(nextPasswordHistory?.length
                ? { passwordHistory: nextPasswordHistory }
                : {}),
              ...(previous?.plaintext.lastUsedAt
                ? { lastUsedAt: previous.plaintext.lastUsedAt }
                : {}),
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
            const recordVault = {
              owner: activeVault.owner,
              vaultId:
                activeVault.vaultMode === "cloud"
                  ? activeVault.vaultId
                  : undefined,
              keyVersion: activeVault.keyVersion,
            };
            await commitRecordMutation(recordVault, {
              kind: "upsert",
              records: [record],
              ...(editToken ? { editToken } : {}),
            });
            const historyScope = [
              activeVault.key,
              ownerStorageKey(activeVault.owner),
              activeVault.vaultId,
              activeVault.keyVersion,
            ] as const;
            if (vaultActive() && previous) {
              const prefs = await readPreferences();
              await recordItemRevision(
                ...historyScope,
                itemId,
                previous.plaintext,
                plaintext,
                { retentionLimit: prefs.historyRetentionLimit, now },
              ).catch(() => {});
              if (
                previous.plaintext.password &&
                previous.plaintext.password !== plaintext.password
              ) {
                await passwordHistory(
                  ...historyScope,
                  itemId,
                  previous.plaintext.password,
                ).catch(() => {});
              }
            }
            deps.upsertCachedItem(activeVault, {
              itemId,
              revision: clientRevision,
              editToken: envelope.nonce,
              plaintext,
            });
            clearPendingPasswordPrompt(source.tabId);
            deps.loginPrompts.discard(source.tabId);
            activeVault.recordEncryptionCount = encryptionCount + 1;
            deps.resetLockTimer(true);
            deps.scheduleSync(150);
            deps.notifySync(true);

            savedPasswordForBreachCheck = plaintext.password ?? "";
            const displayUser =
              credentialLoginIdentifier(plaintext) || plaintext.title;
            const weakPassword = Boolean(
              plaintext.password &&
                evaluatePasswordStrength(plaintext.password, "credential")
                  .score <= 1,
            );
            setRecentPasswordConfirmation(source.tabId, {
              origin: source.origin,
              kind,
              itemId,
              title: plaintext.title,
              username: displayUser,
              hostname,
              ...(weakPassword ? { weakPassword: true } : {}),
            });
            resolved = {
              ok: true,
              kind,
              itemId,
              title: plaintext.title,
              username: displayUser,
              hostname,
              ...(weakPassword ? { weakPassword: true } : {}),
            };
            return { siteLoginHandled: true };
          });
          if (resolved && savedPasswordForBreachCheck) {
            const prefs = await readPreferences().catch(() => null);
            if (prefs?.breachChecksEnabled !== false) {
              const breach = await checkPasswordBreach(
                savedPasswordForBreachCheck,
                { timeoutMs: 1200 },
              ).catch(() => ({ compromised: false, breachCount: 0, checked: false }));
              if (breach.compromised) {
                resolved = { ...resolved, compromisedPassword: true };
                setRecentPasswordConfirmation(source.tabId, {
                  origin: source.origin,
                  kind: resolved.kind,
                  itemId: resolved.itemId,
                  title: resolved.title,
                  username: resolved.username,
                  hostname: resolved.hostname,
                  ...(resolved.weakPassword ? { weakPassword: true } : {}),
                  compromisedPassword: true,
                });
              }
            }
          }
          respond(
            resolved ??
              ("error" in outcome
                ? { error: outcome.error }
                : { error: "Couldn’t update the login. Try again." }),
          );
        })
        .catch(() => respond({ error: "Couldn’t update the login. Try again." }));
      return true;
    }
    return false;
  };

  return {
    restore: restorePendingPasswordPrompts,
    clearOnLock,
    onTabRemoved,
    onTabUpdated,
    reviewSubmittedLogin,
    handlePreAuthVaultAction,
    handleVaultAction,
    handleMessage,
  };
}
