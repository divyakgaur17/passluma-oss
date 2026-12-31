import { browser } from "wxt/browser";
import { z } from "zod";
import type {
  analyzePasswordHealth,
  AutoLockMinutes,
  IndexedVaultItem,
} from "@passluma/vault-core";
import type { accountSession } from "../account-session";
import type { AuthConfig, VaultFeatureFlags } from "../config";
import type { ItemUsageEvent, ItemUsageRecord } from "../item-history";
import { parsePageUrl } from "../site-login-prompts";
import type { VaultOwner, VaultRecordPlaintext } from "../vault-crypto";
import type { DecryptedVaultItem, VaultResult } from "../vault-messages";
import type { StoredEncryptedRecord } from "../vault-store";

export type AccountSessionClient = ReturnType<typeof accountSession> | null;
export type BackgroundSender = ReturnType<
  typeof browser.runtime.connect
>["sender"];
export type MessageResponder = (response?: unknown) => void;
export type MessageHandleResult = true | "handled" | false;
export type DomainMessageHandler = (
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  message: any,
  sender: NonNullable<BackgroundSender>,
  respond: MessageResponder,
) => MessageHandleResult;

export type UnlockedSession = {
  key: CryptoKey;
  expiresAt: number;
  remembered: boolean;
  autoLockMinutes: AutoLockMinutes;
  owner: VaultOwner;
  vaultMode: "local" | "cloud";
  vaultId: string;
  keyVersion: number;
  revision: number;
  recordEncryptionCount: number;
  hasRecoveryKey: boolean;
  email?: string;
};

export type CachedVaultItem = Omit<DecryptedVaultItem, "plaintext"> & {
  plaintext: VaultRecordPlaintext;
};

export type DecryptedVaultCache = {
  healthReport?: ReturnType<typeof analyzePasswordHealth>;
  healthReportKey?: string;
  compromisedBreachCounts?: Record<string, number>;
  breachesCheckedAt?: string;
  ownerKey: string;
  vaultId: string;
  keyVersion: number;
  allItems: CachedVaultItem[];
  items: DecryptedVaultItem[];
  byId: Map<string, DecryptedVaultItem>;
  searchIndex: IndexedVaultItem<DecryptedVaultItem>[];
};

export type RecordVaultRef = {
  owner: VaultOwner;
  vaultId: string | undefined;
  keyVersion: number;
};

export type RecordItemUsageFn = (
  vault: UnlockedSession,
  itemId: string,
  event: ItemUsageEvent,
  options?: { incrementCount?: boolean; syncRecord?: boolean },
) => Promise<ItemUsageRecord>;

export type UnlockedVaultActionContext = {
  activeVault: UnlockedSession;
  version: number;
  vaultActive: () => boolean;
  recordVault: RecordVaultRef;
  historyScope: readonly [CryptoKey, string, string, number];
  featureFlags: VaultFeatureFlags;
  config: AuthConfig | null | undefined;
  accounts: AccountSessionClient;
  runExclusive: (
    expectedVersion: number,
    action: () => Promise<VaultResult>,
  ) => Promise<VaultResult>;
  decryptStoredItem: (
    vault: UnlockedSession,
    record: StoredEncryptedRecord,
  ) => Promise<VaultRecordPlaintext>;
  ensureDecryptedCache: (vault: UnlockedSession) => Promise<DecryptedVaultCache>;
  upsertCachedItem: (vault: UnlockedSession, item: CachedVaultItem) => void;
  invalidateDecryptedCache: () => void;
  resetLockTimer: (forcePersist?: boolean) => void;
  syncSessionUnlockState: (
    vault: UnlockedSession,
    force?: boolean,
  ) => Promise<void>;
  purgeRevokedVault: (owner: VaultOwner) => Promise<void>;
  notifySync: (itemsChanged?: boolean, inboxChanged?: boolean) => void;
  scheduleSync: (delay?: number) => void;
  flushSyncNow: () => Promise<void>;
  recordUsage: RecordItemUsageFn;
  secureNotesEnabled: (vault: UnlockedSession) => boolean;
};

export const SYNC_ALARM = "vault-sync-poll";
export const PENDING_PROMPTS_SESSION_KEY = "passluma.pendingPrompts.v1";
export const PENDING_WEBAUTHN_SESSION_KEY = "passluma.pendingWebAuthn.v1";
export const CONTEXT_FRAME_KEY = "passluma.context-frame";

export const contextFrameSchema = z.object({
  tabId: z.number().int().nonnegative(),
  topOrigin: z.url(),
  origin: z.url(),
  frameId: z.number().int().nonnegative(),
  expiresAt: z.number(),
});

export const carryOverKeyPrefix = "passluma.inline-selection:";
export const carryOverKey = (tabId: number) => carryOverKeyPrefix + tabId;
export const carryOverSchema = z.object({
  origin: z.url(),
  owner: z.string(),
  itemId: z.string(),
  editToken: z.string(),
  expiresAt: z.number(),
});

export const stepIdentifierKeyPrefix = "passluma.inline-step-id:";
export const stepIdentifierKey = (tabId: number) =>
  stepIdentifierKeyPrefix + tabId;
export const stepIdentifierValueSchema = z
  .string()
  .trim()
  .min(1)
  .max(320)
  .refine((value) => !/[\r\n]/.test(value));
export const stepIdentifierSchema = z.object({
  origin: z.url(),
  owner: z.string(),
  identifier: stepIdentifierValueSchema,
  expiresAt: z.number(),
});

export const inlinePauseKey = (origin: string) =>
  "passluma.inline-pause:" + origin;

export async function inlinePaused(origin: string): Promise<boolean> {
  const key = inlinePauseKey(origin);
  return (await browser.storage.local.get(key))[key] === true;
}

export function isActiveDocumentLifecycle(
  sender: Pick<NonNullable<BackgroundSender>, "documentLifecycle"> | undefined,
): boolean {
  // Chromium populates documentLifecycle ("active" | "prerender" | "cached" |
  // "pending_deletion"); Firefox does not implement it (undefined). Reject any
  // explicitly non-active lifecycle while allowing Firefox's undefined value.
  return (
    sender?.documentLifecycle === undefined ||
    sender.documentLifecycle === "active"
  );
}

export function loginObserverSender(sender: BackgroundSender) {
  if (
    sender?.id !== browser.runtime.id ||
    !sender.url ||
    sender.frameId !== 0 ||
    !isActiveDocumentLifecycle(sender)
  )
    return null;
  const origin = parsePageUrl(sender.url)?.origin;
  const tabId = sender.tab?.id;
  return origin && origin === sender.origin && tabId !== undefined
    ? { origin, tabId }
    : null;
}

export function inlineContentSender(sender: BackgroundSender) {
  if (
    sender?.id !== browser.runtime.id ||
    !sender.url ||
    sender.frameId !== 0 ||
    !isActiveDocumentLifecycle(sender)
  )
    return null;
  const parsed = parsePageUrl(sender.url);
  const tabId = sender.tab?.id;
  return parsed &&
    parsed.protocol === "https:" &&
    parsed.origin === sender.origin &&
    tabId !== undefined
    ? { origin: parsed.origin, tabId }
    : null;
}

export function inlineFrameSender(sender: BackgroundSender) {
  if (
    sender?.id !== browser.runtime.id ||
    !sender.url ||
    sender.frameId === undefined ||
    sender.frameId < 0 ||
    !isActiveDocumentLifecycle(sender)
  )
    return null;
  const parsed = parsePageUrl(sender.url);
  const tabId = sender.tab?.id;
  const topParsed = sender.tab?.url ? parsePageUrl(sender.tab.url) : null;
  if (
    !parsed ||
    parsed.protocol !== "https:" ||
    parsed.origin !== sender.origin ||
    tabId === undefined
  ) {
    return null;
  }
  const topOrigin =
    sender.frameId === 0
      ? parsed.origin
      : topParsed?.protocol === "https:"
        ? topParsed.origin
        : null;
  return topOrigin
    ? { origin: parsed.origin, topOrigin, tabId, frameId: sender.frameId }
    : null;
}
