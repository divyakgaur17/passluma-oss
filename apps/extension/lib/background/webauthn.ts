import { browser } from "wxt/browser";
import {
  fromBase64Url,
  generatePasskeyCredential,
  selectPasskeyAlgorithm,
  signPasskeyAssertion,
  toBase64Url,
  type PasskeyCoseAlgorithm,
  type PasskeyRecordPlaintext,
} from "@passluma/crypto";
import {
  matchPasskeysForRequest,
  resolveEffectiveRpId,
  type ThemePreference,
} from "@passluma/vault-core";
import {
  mergeLastUsedTimestamp,
  readItemUsageMap,
} from "../item-history";
import {
  serializedCreateOptionsSchema,
  serializedGetOptionsSchema,
  webAuthnApproveCreateSchema,
  webAuthnApproveGetSchema,
  webAuthnCancelSchema,
  webAuthnUnlockForGetSchema,
  type ClaimedPasskeyPrompt,
  type PasskeyCandidateSummary,
  type SerializedCreatePublicKeyOptions,
  type SerializedGetPublicKeyOptions,
  type WebAuthnApproveCreateReply,
  type WebAuthnApproveGetReply,
  type WebAuthnBeginCreateReply,
  type WebAuthnBeginGetReply,
  type WebAuthnUnlockForGetReply,
} from "../passkey-protocol";
import { readPreferences } from "../preferences";
import { safariShouldDeferPasskeysToNative } from "../safari-native-bridge";
import { assertNonceBudget, encryptRecord, type VaultOwner } from "../vault-crypto";
import type { VaultResult, VaultUnlockedStatus } from "../vault-messages";
import {
  commitRecordMutation,
  listEncryptedRecords,
  ownerStorageKey,
  readVault,
  readVaultAccountEmail,
  type StoredEncryptedRecord,
} from "../vault-store";
import {
  inlineContentSender,
  isActiveDocumentLifecycle,
  PENDING_WEBAUTHN_SESSION_KEY,
  type AccountSessionClient,
  type BackgroundSender,
  type CachedVaultItem,
  type DecryptedVaultCache,
  type DomainMessageHandler,
  type RecordItemUsageFn,
  type UnlockedSession,
} from "./types";

export type PendingWebAuthnRequest =
  | {
      id: string;
      promptToken: string;
      claimedFrameId?: number;
      kind: "create";
      tabId: number;
      origin: string;
      theme: ThemePreference;
      accountEmail?: string;
      locked: boolean;
      rpId: string;
      rpName: string;
      replacesExisting: boolean;
      algorithm: PasskeyCoseAlgorithm;
      options: SerializedCreatePublicKeyOptions;
      expiresAt: number;
    }
  | {
      id: string;
      promptToken: string;
      claimedFrameId?: number;
      kind: "get";
      tabId: number;
      origin: string;
      theme: ThemePreference;
      accountEmail?: string;
      locked: boolean;
      masterPasswordVerified?: boolean;
      rpId: string;
      options: SerializedGetPublicKeyOptions;
      candidates: PasskeyCandidateSummary[];
      allowedItemIds: Set<string>;
      expiresAt: number;
    };

export type WebAuthnDomainDeps = {
  getReady: () => Promise<void>;
  accounts: AccountSessionClient;
  passkeyPromptPage: string;
  extensionOrigin: string;
  getUnlocked: () => UnlockedSession | undefined;
  getLockVersion: () => number;
  unlockedStatus: () => VaultUnlockedStatus;
  resolveStatus: () => Promise<VaultResult>;
  ensureDecryptedCache: (vault: UnlockedSession) => Promise<DecryptedVaultCache>;
  verifyOrUnlockVaultWithMasterPassword: (
    password: string,
    expectedLockVersion: number,
  ) => Promise<
    | { ok: true; vault: UnlockedSession }
    | { ok: false; error: string; retryable: boolean }
  >;
  runExclusive: (
    expectedVersion: number,
    action: () => Promise<VaultResult>,
  ) => Promise<VaultResult>;
  upsertCachedItem: (vault: UnlockedSession, item: CachedVaultItem) => void;
  resetLockTimer: (forcePersist?: boolean) => void;
  notifySync: (itemsChanged?: boolean, inboxChanged?: boolean) => void;
  scheduleSync: (delay?: number) => void;
  recordUsage: RecordItemUsageFn;
  nextLocalRecordRevision: (
    owner: VaultOwner,
    itemId: string,
    existingRecords: readonly StoredEncryptedRecord[],
  ) => Promise<number>;
};

const WEBAUTHN_REQUEST_TTL_MS = 180_000;

export function createWebAuthnDomain(deps: WebAuthnDomainDeps) {
  const pendingWebAuthnRequests = new Map<string, PendingWebAuthnRequest>();

  function newPasskeyPromptToken(): string {
    return toBase64Url(crypto.getRandomValues(new Uint8Array(24)));
  }

  function persistPendingWebAuthnRequests() {
    const now = Date.now();
    const serialized = [...pendingWebAuthnRequests.values()]
      .filter((entry) => entry.expiresAt > now)
      .map((entry) =>
        entry.kind === "get"
          ? { ...entry, allowedItemIds: [...entry.allowedItemIds] }
          : entry,
      );
    if (serialized.length === 0) {
      void browser.storage?.session
        ?.remove?.(PENDING_WEBAUTHN_SESSION_KEY)
        ?.catch?.(() => {});
      return;
    }
    void browser.storage?.session
      ?.set?.({ [PENDING_WEBAUTHN_SESSION_KEY]: serialized })
      ?.catch?.(() => {});
  }

  async function restorePendingWebAuthnRequests() {
    const saved = (
      await browser.storage?.session?.get?.(PENDING_WEBAUTHN_SESSION_KEY)
    )?.[PENDING_WEBAUTHN_SESSION_KEY];
    if (!Array.isArray(saved)) return;
    const now = Date.now();
    for (const raw of saved) {
      if (
        !raw ||
        typeof raw !== "object" ||
        typeof (raw as { id?: unknown }).id !== "string" ||
        typeof (raw as { expiresAt?: unknown }).expiresAt !== "number" ||
        !((raw as { expiresAt: number }).expiresAt > now) ||
        pendingWebAuthnRequests.has((raw as { id: string }).id)
      ) {
        continue;
      }
      const entry = raw as PendingWebAuthnRequest & {
        allowedItemIds?: string[];
      };
      if (entry.kind === "get") {
        pendingWebAuthnRequests.set(entry.id, {
          ...entry,
          allowedItemIds: new Set(
            Array.isArray(entry.allowedItemIds) ? entry.allowedItemIds : [],
          ),
        });
      } else if (entry.kind === "create") {
        pendingWebAuthnRequests.set(entry.id, entry);
      }
    }
  }

  function pruneExpiredWebAuthnRequests() {
    const now = Date.now();
    let changed = false;
    for (const [id, entry] of pendingWebAuthnRequests) {
      if (entry.expiresAt <= now) {
        pendingWebAuthnRequests.delete(id);
        changed = true;
      }
    }
    if (changed) persistPendingWebAuthnRequests();
  }

  function clearPendingWebAuthnRequests() {
    pendingWebAuthnRequests.clear();
    persistPendingWebAuthnRequests();
  }

  function deletePendingWebAuthnRequest(id: string) {
    if (pendingWebAuthnRequests.delete(id)) {
      persistPendingWebAuthnRequests();
    }
  }

  function clearPendingWebAuthnForTab(tabId: number, keepOrigin?: string) {
    let changed = false;
    for (const [id, entry] of pendingWebAuthnRequests) {
      if (
        entry.tabId === tabId &&
        (!keepOrigin || entry.origin !== keepOrigin)
      ) {
        pendingWebAuthnRequests.delete(id);
        changed = true;
      }
    }
    if (changed) persistPendingWebAuthnRequests();
  }

  function passkeyPromptSender(sender: BackgroundSender) {
    const tabId = sender?.tab?.id;
    const frameId = sender?.frameId;
    if (
      sender?.id !== browser.runtime.id ||
      !sender.url ||
      frameId === undefined ||
      frameId === 0 ||
      !isActiveDocumentLifecycle(sender) ||
      tabId === undefined
    ) {
      return null;
    }
    const urlWithoutHash = sender.url.split("#", 1)[0] ?? "";
    let validExtensionSubframe =
      urlWithoutHash === deps.passkeyPromptPage &&
      sender.origin === deps.extensionOrigin;
    if (!validExtensionSubframe) {
      try {
        const parsed = new URL(urlWithoutHash);
        const expectedPath = new URL(deps.passkeyPromptPage).pathname;
        // Support Chrome MV3 `use_dynamic_url: true` dynamic extension origins,
        // Firefox `moz-extension:` origins, and Safari `safari-web-extension:`
        // origins (sender.id === browser.runtime.id is enforced above).
        validExtensionSubframe =
          (parsed.protocol === "chrome-extension:" ||
            parsed.protocol === "moz-extension:" ||
            parsed.protocol === "safari-web-extension:") &&
          parsed.pathname === expectedPath &&
          sender.origin === parsed.origin;
      } catch {
        validExtensionSubframe = false;
      }
    }
    if (!validExtensionSubframe) {
      return null;
    }
    return { tabId, frameId };
  }

  async function resolvePasskeyAccountEmail(): Promise<string | undefined> {
    const unlocked = deps.getUnlocked();
    if (unlocked?.email) return unlocked.email;
    const active = deps.accounts
      ? await deps.accounts.activeAccount().catch(() => null)
      : null;
    if (active?.email) return active.email;
    const owner = unlocked?.owner ?? active?.owner;
    if (owner) {
      const saved = await readVaultAccountEmail(owner).catch(() => undefined);
      if (saved) return saved;
    }
    return undefined;
  }

  const handleMessage: DomainMessageHandler = (message, sender, respond) => {
    if (message?.passLumaWebAuthnCheck === true) {
      const source = inlineContentSender(sender);
      if (!source) {
        respond({ enabled: false });
        return "handled";
      }
      void deps.getReady()
        .then(async () => {
          const prefs = await readPreferences();
          if (
            !prefs.passkeysEnabled ||
            (await safariShouldDeferPasskeysToNative())
          ) {
            respond({ enabled: false });
            return;
          }
          const current = await deps.resolveStatus();
          const hasVault =
            "state" in current &&
            (current.state === "unlocked" || current.state === "locked");
          respond({ enabled: hasVault });
        })
        .catch(() => respond({ enabled: false }));
      return true;
    }
    if (typeof message?.passLumaClaimPasskeyPrompt === "string") {
      const source = passkeyPromptSender(sender);
      if (!source) {
        respond(null);
        return "handled";
      }
      const token = message.passLumaClaimPasskeyPrompt;
      void deps.getReady()
        .then(() => {
          pruneExpiredWebAuthnRequests();
          let match: PendingWebAuthnRequest | undefined;
          for (const entry of pendingWebAuthnRequests.values()) {
            if (
              entry.promptToken === token &&
              entry.tabId === source.tabId &&
              entry.claimedFrameId === undefined &&
              entry.expiresAt > Date.now()
            ) {
              match = entry;
              break;
            }
          }
          if (!match) {
            respond(null);
            return;
          }
          match.claimedFrameId = source.frameId;
          persistPendingWebAuthnRequests();
          const claimed: ClaimedPasskeyPrompt =
            match.kind === "create"
              ? {
                  origin: match.origin,
                  kind: "create",
                  requestId: match.id,
                  theme: match.theme,
                  ...(match.accountEmail
                    ? { accountEmail: match.accountEmail }
                    : {}),
                  locked: match.locked,
                  ...(match.options.authenticatorSelection?.userVerification ===
                  "required"
                    ? { requiresVerification: true }
                    : {}),
                  rpId: match.rpId,
                  rpName: match.rpName,
                  userName: match.options.user.name,
                  userDisplayName: match.options.user.displayName,
                  replacesExisting: match.replacesExisting,
                }
              : {
                  origin: match.origin,
                  kind: "get",
                  requestId: match.id,
                  theme: match.theme,
                  ...(match.accountEmail
                    ? { accountEmail: match.accountEmail }
                    : {}),
                  rpId: match.rpId,
                  locked: match.locked,
                  ...(match.options.userVerification === "required" &&
                  !match.masterPasswordVerified
                    ? { requiresVerification: true }
                    : {}),
                  ...(match.options.mediation === "conditional"
                    ? { conditional: true }
                    : {}),
                  candidates: match.candidates,
                };
          respond(claimed);
        })
        .catch(() => respond(null));
      return true;
    }
    if (message?.passLumaWebAuthnCancel) {
      const contentSource = inlineContentSender(sender);
      const frameSource = passkeyPromptSender(sender);
      const tabId = contentSource?.tabId ?? frameSource?.tabId;
      const parsed = webAuthnCancelSchema.safeParse(
        message.passLumaWebAuthnCancel,
      );
      void deps.getReady()
        .then(() => {
          if (tabId !== undefined && parsed.success) {
            const pending = pendingWebAuthnRequests.get(parsed.data.requestId);
            if (pending && pending.tabId === tabId) {
              deletePendingWebAuthnRequest(parsed.data.requestId);
              persistPendingWebAuthnRequests();
            }
          }
          respond({ ok: true });
        })
        .catch(() => respond({ ok: true }));
      return true;
    }
    if (message?.passLumaWebAuthnBeginCreate) {
      const source = inlineContentSender(sender);
      if (!source) {
        respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
        return "handled";
      }
      const parsed = serializedCreateOptionsSchema.safeParse(
        message.passLumaWebAuthnBeginCreate,
      );
      if (!parsed.success) {
        respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
        return "handled";
      }
      void deps.getReady()
        .then(async () => {
          pruneExpiredWebAuthnRequests();
          const prefs = await readPreferences();
          if (
            !prefs.passkeysEnabled ||
            (await safariShouldDeferPasskeysToNative())
          ) {
            respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
            return;
          }
          const options = parsed.data;
          if (
            options.authenticatorSelection?.authenticatorAttachment ===
            "cross-platform"
          ) {
            respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
            return;
          }
          const rpId = resolveEffectiveRpId(options.rp.id, source.origin);
          if (!rpId) {
            respond({
              action: "error",
              name: "SecurityError",
              message:
                "The relying party ID is not a registrable domain suffix of, nor equal to the current domain.",
            } satisfies WebAuthnBeginCreateReply);
            return;
          }
          const algorithm = selectPasskeyAlgorithm(options.pubKeyCredParams);
          if (!algorithm) {
            respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
            return;
          }
          let userHandleBytes: Uint8Array;
          try {
            userHandleBytes = fromBase64Url(options.user.id);
          } catch {
            respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
            return;
          }
          if (
            userHandleBytes.byteLength < 1 ||
            userHandleBytes.byteLength > 64
          ) {
            respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
            return;
          }
          const canonicalUserHandle = toBase64Url(userHandleBytes);
          const rpName = options.rp.name.trim() || rpId;
          const activeVault = deps.getUnlocked();
          const isUnlocked = Boolean(
            activeVault && activeVault.expiresAt > Date.now(),
          );
          let replacesExisting = false;
          let accountEmail: string | undefined;

          if (!isUnlocked) {
            const current = await deps.resolveStatus();
            if (!("state" in current) || current.state !== "locked") {
              respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
              return;
            }
            accountEmail =
              current.email ?? (await resolvePasskeyAccountEmail());
          } else {
            accountEmail = await resolvePasskeyAccountEmail();
            const cache = await deps.ensureDecryptedCache(activeVault!);
            if (
              deps.getUnlocked() !== activeVault ||
              activeVault!.expiresAt <= Date.now()
            ) {
              respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply);
              return;
            }
            const activePasskeys = cache.allItems.filter(
              (
                entry,
              ): entry is CachedVaultItem & {
                plaintext: PasskeyRecordPlaintext;
              } =>
                entry.plaintext.schema === 2 &&
                entry.plaintext.type === "PASSKEY" &&
                !entry.plaintext.trashedAt,
            );
            // Defer excludeCredentials InvalidStateError until after explicit user
            // approval in passLumaWebAuthnApproveCreate (W3C WebAuthn §5.1.3) so sites
            // cannot silently probe unlock state or existing credential IDs.
            replacesExisting = activePasskeys.some(
              (entry) =>
                entry.plaintext.rpId === rpId &&
                entry.plaintext.userHandle === canonicalUserHandle,
            );
          }

          const requestId = crypto.randomUUID();
          const promptToken = newPasskeyPromptToken();
          pendingWebAuthnRequests.set(requestId, {
            id: requestId,
            promptToken,
            kind: "create",
            tabId: source.tabId,
            origin: source.origin,
            theme: prefs.theme,
            ...(accountEmail ? { accountEmail } : {}),
            locked: !isUnlocked,
            rpId,
            rpName,
            replacesExisting,
            algorithm,
            options: {
              ...options,
              user: { ...options.user, id: canonicalUserHandle },
            },
            expiresAt: Date.now() + WEBAUTHN_REQUEST_TTL_MS,
          });
          persistPendingWebAuthnRequests();
          respond({
            action: "prompt",
            requestId,
            promptToken,
            theme: prefs.theme,
          } satisfies WebAuthnBeginCreateReply);
        })
        .catch(() =>
          respond({ action: "fallback" } satisfies WebAuthnBeginCreateReply),
        );
      return true;
    }
    if (message?.passLumaWebAuthnApproveCreate) {
      const source = passkeyPromptSender(sender);
      const parsed = webAuthnApproveCreateSchema.safeParse(
        message.passLumaWebAuthnApproveCreate,
      );
      if (!source || !parsed.success) {
        respond({
          ok: false,
          name: "NotAllowedError",
          message: "Invalid passkey approval request.",
        } satisfies WebAuthnApproveCreateReply);
        return "handled";
      }
      void deps.getReady()
        .then(async () => {
          const version = deps.getLockVersion();
          let reply: WebAuthnApproveCreateReply | undefined;
          await deps.runExclusive(version, async () => {
            const pending = pendingWebAuthnRequests.get(parsed.data.requestId);
            if (
              !pending ||
              pending.kind !== "create" ||
              pending.tabId !== source.tabId ||
              pending.claimedFrameId !== source.frameId ||
              pending.expiresAt <= Date.now()
            ) {
              deletePendingWebAuthnRequest(parsed.data.requestId);
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "This passkey request has expired.",
              };
              return { error: "Expired passkey request." };
            }

            let activeVault: UnlockedSession | undefined = deps.getUnlocked();
            const isVaultAlreadyUnlocked = Boolean(
              activeVault && activeVault.expiresAt > Date.now(),
            );
            const uvRequired =
              pending.options.authenticatorSelection?.userVerification ===
              "required";
            let userVerified = false;
            if (
              !isVaultAlreadyUnlocked ||
              uvRequired ||
              parsed.data.masterPassword !== undefined
            ) {
              if (!parsed.data.masterPassword) {
                reply = {
                  ok: false,
                  retryable: true,
                  name: "NotAllowedError",
                  message: isVaultAlreadyUnlocked
                    ? "Enter your master password to verify your identity."
                    : "Enter your master password to unlock PassLuma.",
                };
                return { error: "Master password required." };
              }
              const verified = await deps.verifyOrUnlockVaultWithMasterPassword(
                parsed.data.masterPassword,
                version,
              );
              if (!verified.ok) {
                if (!verified.retryable) {
                  deletePendingWebAuthnRequest(parsed.data.requestId);
                }
                reply = {
                  ok: false,
                  retryable: verified.retryable,
                  name: "NotAllowedError",
                  message: verified.error,
                };
                return { error: verified.error };
              }
              activeVault = verified.vault;
              userVerified = true;
            }
            if (!activeVault) {
              reply = {
                ok: false,
                retryable: true,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const vaultActive = () =>
              version === deps.getLockVersion() &&
              deps.getUnlocked() === activeVault &&
              activeVault!.expiresAt > Date.now();
            if (!vaultActive()) {
              reply = {
                ok: false,
                retryable: true,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }

            deletePendingWebAuthnRequest(parsed.data.requestId);
            const cache = await deps.ensureDecryptedCache(activeVault);
            if (!vaultActive()) {
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const activePasskeys = cache.allItems.filter(
              (
                entry,
              ): entry is CachedVaultItem & {
                plaintext: PasskeyRecordPlaintext;
              } =>
                entry.plaintext.schema === 2 &&
                entry.plaintext.type === "PASSKEY" &&
                !entry.plaintext.trashedAt,
            );
            const excludedIds = new Set(
              (pending.options.excludeCredentials ?? [])
                .filter((cred) => cred.type === "public-key")
                .map((cred) => cred.id),
            );
            if (
              excludedIds.size > 0 &&
              activePasskeys.some(
                (entry) =>
                  entry.plaintext.rpId === pending.rpId &&
                  excludedIds.has(entry.plaintext.credentialId),
              )
            ) {
              reply = {
                ok: false,
                name: "InvalidStateError",
                message:
                  "A passkey for this account already exists in PassLuma.",
              };
              return { error: "Duplicate passkey." };
            }

            const existingSameUser = activePasskeys.find(
              (entry) =>
                entry.plaintext.rpId === pending.rpId &&
                entry.plaintext.userHandle === pending.options.user.id,
            );

            const now = new Date().toISOString();
            const generated = await generatePasskeyCredential({
              rpId: pending.rpId,
              rpName: pending.options.rp.name.trim() || pending.rpId,
              origin: pending.origin,
              challenge: pending.options.challenge,
              userHandle: pending.options.user.id,
              userName: pending.options.user.name,
              userDisplayName:
                pending.options.user.displayName || pending.options.user.name,
              algorithm: pending.algorithm,
              discoverable: true,
              backupEligible: true,
              backupState: true,
              userVerified,
              now,
            });
            const plaintext: PasskeyRecordPlaintext = existingSameUser
              ? {
                  ...generated.record,
                  title:
                    existingSameUser.plaintext.title || generated.record.title,
                  notes: existingSameUser.plaintext.notes,
                  favorite: existingSameUser.plaintext.favorite,
                  custom: existingSameUser.plaintext.custom,
                  ...(existingSameUser.plaintext.collectionIds
                    ? { collectionIds: existingSameUser.plaintext.collectionIds }
                    : {}),
                  createdAt: existingSameUser.plaintext.createdAt,
                  updatedAt: now,
                }
              : generated.record;

            const persisted = await readVault(activeVault.owner);
            const encryptionCount =
              persisted?.version === 2
                ? (persisted.recordEncryptionCount ?? 0)
                : activeVault.recordEncryptionCount;
            assertNonceBudget(encryptionCount);

            const stored = await listEncryptedRecords(activeVault.owner);
            const itemId =
              existingSameUser?.itemId ??
              `item_${crypto.randomUUID().replace(/-/g, "").slice(0, 20)}`;
            const clientRevision = await deps.nextLocalRecordRevision(
              activeVault.owner,
              itemId,
              stored,
            );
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
            if (!vaultActive()) {
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const record: StoredEncryptedRecord = {
              ownerKey: ownerStorageKey(activeVault.owner),
              itemId,
              revision: clientRevision,
              keyVersion: activeVault.keyVersion,
              updatedAt: plaintext.updatedAt,
              ciphertextBytes: envelope.ciphertext.length,
              envelope,
              requiredReaderVersion: 2,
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
              ...(existingSameUser
                ? { editToken: existingSameUser.editToken }
                : { expectedNonces: new Map() }),
            });
            deps.upsertCachedItem(activeVault, {
              itemId,
              revision: clientRevision,
              editToken: envelope.nonce,
              plaintext,
            });
            activeVault.recordEncryptionCount = encryptionCount + 1;
            deps.resetLockTimer(true);
            deps.scheduleSync(150);
            deps.notifySync(true);
            reply = { ok: true, response: generated.response };
            return { itemChanged: true, itemId, editToken: envelope.nonce };
          });
          respond(
            reply ?? {
              ok: false,
              name: "NotAllowedError",
              message: "Couldn’t save passkey. Try again.",
            },
          );
        })
        .catch(() =>
          respond({
            ok: false,
            name: "NotAllowedError",
            message: "Couldn’t save passkey. Try again.",
          } satisfies WebAuthnApproveCreateReply),
        );
      return true;
    }
    if (message?.passLumaWebAuthnBeginGet) {
      const source = inlineContentSender(sender);
      if (!source) {
        respond({ action: "fallback" } satisfies WebAuthnBeginGetReply);
        return "handled";
      }
      const parsed = serializedGetOptionsSchema.safeParse(
        message.passLumaWebAuthnBeginGet,
      );
      if (!parsed.success) {
        respond({ action: "fallback" } satisfies WebAuthnBeginGetReply);
        return "handled";
      }
      void deps.getReady()
        .then(async () => {
          pruneExpiredWebAuthnRequests();
          const prefs = await readPreferences();
          if (
            !prefs.passkeysEnabled ||
            (await safariShouldDeferPasskeysToNative())
          ) {
            respond({ action: "fallback" } satisfies WebAuthnBeginGetReply);
            return;
          }
          const options = parsed.data;
          const rpId = resolveEffectiveRpId(options.rpId, source.origin);
          if (!rpId) {
            respond({
              action: "error",
              name: "SecurityError",
              message:
                "The relying party ID is not a registrable domain suffix of, nor equal to the current domain.",
            } satisfies WebAuthnBeginGetReply);
            return;
          }
          const activeVault = deps.getUnlocked();
          if (!activeVault || activeVault.expiresAt <= Date.now()) {
            if (
              options.mediation === "conditional" ||
              options.mediation === "silent"
            ) {
              respond({ action: "fallback" } satisfies WebAuthnBeginGetReply);
              return;
            }
            const current = await deps.resolveStatus();
            if ("state" in current && current.state === "locked") {
              const accountEmail =
                current.email ?? (await resolvePasskeyAccountEmail());
              const requestId = crypto.randomUUID();
              const promptToken = newPasskeyPromptToken();
              pendingWebAuthnRequests.set(requestId, {
                id: requestId,
                promptToken,
                kind: "get",
                tabId: source.tabId,
                origin: source.origin,
                theme: prefs.theme,
                ...(accountEmail ? { accountEmail } : {}),
                locked: true,
                rpId,
                options,
                candidates: [],
                allowedItemIds: new Set(),
                expiresAt: Date.now() + WEBAUTHN_REQUEST_TTL_MS,
              });
              persistPendingWebAuthnRequests();
              respond({
                action: "prompt",
                requestId,
                promptToken,
                theme: prefs.theme,
              } satisfies WebAuthnBeginGetReply);
              return;
            }
            respond({ action: "fallback" } satisfies WebAuthnBeginGetReply);
            return;
          }
          const cache = await deps.ensureDecryptedCache(activeVault);
          if (deps.getUnlocked() !== activeVault || activeVault.expiresAt <= Date.now()) {
            respond({ action: "fallback" } satisfies WebAuthnBeginGetReply);
            return;
          }
          const activePasskeys = cache.allItems.filter(
            (
              entry,
            ): entry is CachedVaultItem & { plaintext: PasskeyRecordPlaintext } =>
              entry.plaintext.schema === 2 &&
              entry.plaintext.type === "PASSKEY" &&
              !entry.plaintext.trashedAt,
          );
          const allowIds = (options.allowCredentials ?? [])
            .filter((cred) => cred.type === "public-key")
            .map((cred) => cred.id);
          const matches = matchPasskeysForRequest(
            activePasskeys,
            rpId,
            allowIds,
          );
          if (matches.length === 0) {
            respond({ action: "fallback" } satisfies WebAuthnBeginGetReply);
            return;
          }
          const usageMap = await readItemUsageMap(
            activeVault.key,
            ownerStorageKey(activeVault.owner),
            activeVault.vaultId,
            activeVault.keyVersion,
          ).catch(
            () =>
              ({}) as Record<
                string,
                { lastUsedAt: string; useCount?: number | undefined }
              >,
          );
          const candidates: PasskeyCandidateSummary[] = matches
            .map((entry) => {
              const lastUsedAt = mergeLastUsedTimestamp(
                entry.plaintext.lastUsedAt,
                usageMap[entry.itemId]?.lastUsedAt,
              );
              return {
                itemId: entry.itemId,
                credentialId: entry.plaintext.credentialId,
                rpId: entry.plaintext.rpId,
                rpName: entry.plaintext.rpName,
                userName: entry.plaintext.userName,
                userDisplayName: entry.plaintext.userDisplayName,
                algorithm: entry.plaintext.algorithm,
                createdAt: entry.plaintext.createdAt,
                ...(lastUsedAt ? { lastUsedAt } : {}),
              };
            })
            .sort((a, b) =>
              (b.lastUsedAt ?? b.createdAt).localeCompare(
                a.lastUsedAt ?? a.createdAt,
              ),
            );
          const accountEmail = await resolvePasskeyAccountEmail();
          const requestId = crypto.randomUUID();
          const promptToken = newPasskeyPromptToken();
          pendingWebAuthnRequests.set(requestId, {
            id: requestId,
            promptToken,
            kind: "get",
            tabId: source.tabId,
            origin: source.origin,
            theme: prefs.theme,
            ...(accountEmail ? { accountEmail } : {}),
            locked: false,
            rpId,
            options,
            candidates,
            allowedItemIds: new Set(candidates.map((c) => c.itemId)),
            expiresAt: Date.now() + WEBAUTHN_REQUEST_TTL_MS,
          });
          persistPendingWebAuthnRequests();
          respond({
            action: "prompt",
            requestId,
            promptToken,
            theme: prefs.theme,
            ...(options.mediation === "conditional"
              ? {
                  conditional: true,
                  ...(options.userVerification === "required"
                    ? { requiresVerification: true }
                    : {}),
                  rpId,
                  candidates,
                }
              : {}),
          } satisfies WebAuthnBeginGetReply);
        })
        .catch(() =>
          respond({ action: "fallback" } satisfies WebAuthnBeginGetReply),
        );
      return true;
    }
    if (message?.passLumaWebAuthnUnlockForGet) {
      const source = passkeyPromptSender(sender);
      const parsed = webAuthnUnlockForGetSchema.safeParse(
        message.passLumaWebAuthnUnlockForGet,
      );
      if (!source || !parsed.success) {
        respond({
          ok: false,
          name: "NotAllowedError",
          message: "Invalid passkey unlock request.",
        } satisfies WebAuthnUnlockForGetReply);
        return "handled";
      }
      void deps.getReady()
        .then(async () => {
          const version = deps.getLockVersion();
          let reply: WebAuthnUnlockForGetReply | undefined;
          await deps.runExclusive(version, async () => {
            const pending = pendingWebAuthnRequests.get(parsed.data.requestId);
            if (
              !pending ||
              pending.kind !== "get" ||
              pending.tabId !== source.tabId ||
              pending.claimedFrameId !== source.frameId ||
              pending.expiresAt <= Date.now()
            ) {
              deletePendingWebAuthnRequest(parsed.data.requestId);
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "This passkey request has expired.",
              };
              return { error: "Expired passkey request." };
            }

            let activeVault: UnlockedSession | undefined = deps.getUnlocked();
            if (!parsed.data.masterPassword) {
              reply = {
                ok: false,
                retryable: true,
                name: "NotAllowedError",
                message: "Enter your master password to unlock PassLuma.",
              };
              return { error: "Master password required." };
            }
            const verified = await deps.verifyOrUnlockVaultWithMasterPassword(
              parsed.data.masterPassword,
              version,
            );
            if (!verified.ok) {
              if (!verified.retryable) {
                deletePendingWebAuthnRequest(parsed.data.requestId);
              }
              reply = {
                ok: false,
                retryable: verified.retryable,
                name: "NotAllowedError",
                message: verified.error,
              };
              return { error: verified.error };
            }
            activeVault = verified.vault;
            if (!activeVault) {
              reply = {
                ok: false,
                retryable: true,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const vaultActive = () =>
              version === deps.getLockVersion() &&
              deps.getUnlocked() === activeVault &&
              activeVault!.expiresAt > Date.now();
            if (!vaultActive()) {
              reply = {
                ok: false,
                retryable: true,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const cache = await deps.ensureDecryptedCache(activeVault);
            if (!vaultActive()) {
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const activePasskeys = cache.allItems.filter(
              (
                entry,
              ): entry is CachedVaultItem & {
                plaintext: PasskeyRecordPlaintext;
              } =>
                entry.plaintext.schema === 2 &&
                entry.plaintext.type === "PASSKEY" &&
                !entry.plaintext.trashedAt,
            );
            const allowIds = (pending.options.allowCredentials ?? [])
              .filter((cred) => cred.type === "public-key")
              .map((cred) => cred.id);
            const matches = matchPasskeysForRequest(
              activePasskeys,
              pending.rpId,
              allowIds,
            );
            if (matches.length === 0) {
              deletePendingWebAuthnRequest(parsed.data.requestId);
              reply = { ok: true, action: "fallback" };
              return deps.unlockedStatus();
            }
            const usageMap = await readItemUsageMap(
              activeVault.key,
              ownerStorageKey(activeVault.owner),
              activeVault.vaultId,
              activeVault.keyVersion,
            ).catch(
              () =>
                ({}) as Record<
                  string,
                  { lastUsedAt: string; useCount?: number | undefined }
                >,
            );
            if (!vaultActive()) {
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const candidates: PasskeyCandidateSummary[] = matches
              .map((entry) => {
                const lastUsedAt = mergeLastUsedTimestamp(
                  entry.plaintext.lastUsedAt,
                  usageMap[entry.itemId]?.lastUsedAt,
                );
                return {
                  itemId: entry.itemId,
                  credentialId: entry.plaintext.credentialId,
                  rpId: entry.plaintext.rpId,
                  rpName: entry.plaintext.rpName,
                  userName: entry.plaintext.userName,
                  userDisplayName: entry.plaintext.userDisplayName,
                  algorithm: entry.plaintext.algorithm,
                  createdAt: entry.plaintext.createdAt,
                  ...(lastUsedAt ? { lastUsedAt } : {}),
                };
              })
              .sort((a, b) =>
                (b.lastUsedAt ?? b.createdAt).localeCompare(
                  a.lastUsedAt ?? a.createdAt,
                ),
              );
            pending.locked = false;
            pending.masterPasswordVerified = true;
            pending.candidates = candidates;
            pending.allowedItemIds = new Set(candidates.map((c) => c.itemId));
            persistPendingWebAuthnRequests();
            reply = { ok: true, action: "candidates", candidates };
            return deps.unlockedStatus();
          });
          respond(
            reply ?? {
              ok: false,
              name: "NotAllowedError",
              message: "Couldn’t unlock PassLuma. Try again.",
            },
          );
        })
        .catch(() =>
          respond({
            ok: false,
            name: "NotAllowedError",
            message: "Couldn’t unlock PassLuma. Try again.",
          } satisfies WebAuthnUnlockForGetReply),
        );
      return true;
    }
    if (message?.passLumaWebAuthnApproveGet) {
      const promptSource = passkeyPromptSender(sender);
      const contentSource = promptSource ? null : inlineContentSender(sender);
      const parsed = webAuthnApproveGetSchema.safeParse(
        message.passLumaWebAuthnApproveGet,
      );
      if ((!promptSource && !contentSource) || !parsed.success) {
        respond({
          ok: false,
          name: "NotAllowedError",
          message: "Invalid passkey sign-in request.",
        } satisfies WebAuthnApproveGetReply);
        return "handled";
      }
      void deps.getReady()
        .then(async () => {
          const version = deps.getLockVersion();
          let reply: WebAuthnApproveGetReply | undefined;
          await deps.runExclusive(version, async () => {
            const pending = pendingWebAuthnRequests.get(parsed.data.requestId);
            const uvRequired =
              pending?.kind === "get" &&
              pending.options.userVerification === "required";
            const senderAuthorized =
              pending?.kind === "get" &&
              (promptSource
                ? pending.tabId === promptSource.tabId &&
                  pending.claimedFrameId === promptSource.frameId
                : contentSource !== null &&
                  !uvRequired &&
                  pending.tabId === contentSource.tabId &&
                  pending.origin === contentSource.origin &&
                  pending.options.mediation === "conditional");
            if (
              !pending ||
              pending.kind !== "get" ||
              !senderAuthorized ||
              pending.expiresAt <= Date.now() ||
              !pending.allowedItemIds.has(parsed.data.itemId)
            ) {
              deletePendingWebAuthnRequest(parsed.data.requestId);
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "This passkey sign-in request has expired.",
              };
              return { error: "Expired passkey request." };
            }

            let activeVault: UnlockedSession | undefined = deps.getUnlocked();
            const isVaultAlreadyUnlocked = Boolean(
              activeVault && activeVault.expiresAt > Date.now(),
            );
            let userVerified = Boolean(pending.masterPasswordVerified);
            if (
              (!isVaultAlreadyUnlocked ||
                uvRequired ||
                parsed.data.masterPassword !== undefined) &&
              !pending.masterPasswordVerified
            ) {
              if (!parsed.data.masterPassword) {
                reply = {
                  ok: false,
                  retryable: true,
                  name: "NotAllowedError",
                  message: isVaultAlreadyUnlocked
                    ? "Enter your master password to verify your identity."
                    : "Enter your master password.",
                };
                return { error: "Master password required." };
              }
              const verified = await deps.verifyOrUnlockVaultWithMasterPassword(
                parsed.data.masterPassword,
                version,
              );
              if (!verified.ok) {
                if (!verified.retryable) {
                  deletePendingWebAuthnRequest(parsed.data.requestId);
                }
                reply = {
                  ok: false,
                  retryable: verified.retryable,
                  name: "NotAllowedError",
                  message: verified.error,
                };
                return { error: verified.error };
              }
              activeVault = verified.vault;
              userVerified = true;
            }

            if (!activeVault || activeVault.expiresAt <= Date.now()) {
              reply = {
                ok: false,
                retryable: true,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }

            deletePendingWebAuthnRequest(parsed.data.requestId);
            const cache = await deps.ensureDecryptedCache(activeVault);
            if (
              version !== deps.getLockVersion() ||
              deps.getUnlocked() !== activeVault ||
              activeVault.expiresAt <= Date.now()
            ) {
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "PassLuma vault is locked.",
              };
              return { error: "Vault is locked." };
            }
            const target = cache.allItems.find(
              (entry) => entry.itemId === parsed.data.itemId,
            );
            if (
              !target ||
              target.plaintext.schema !== 2 ||
              target.plaintext.type !== "PASSKEY" ||
              target.plaintext.trashedAt ||
              target.plaintext.rpId !== pending.rpId
            ) {
              reply = {
                ok: false,
                name: "NotAllowedError",
                message: "This passkey is no longer available.",
              };
              return { error: "Passkey unavailable." };
            }
            const assertion = await signPasskeyAssertion({
              record: target.plaintext,
              origin: pending.origin,
              challenge: pending.options.challenge,
              crossOrigin: false,
              userVerified,
            });
            const recorded = await deps
              .recordUsage(activeVault, target.itemId, "use_passkey")
              .catch(() => null);
            deps.resetLockTimer(true);
            reply = { ok: true, response: assertion };
            return {
              usageRecorded: true,
              lastUsedAt: recorded?.lastUsedAt ?? new Date().toISOString(),
            };
          });
          respond(
            reply ?? {
              ok: false,
              name: "NotAllowedError",
              message: "Couldn’t sign in with this passkey. Try again.",
            },
          );
        })
        .catch(() =>
          respond({
            ok: false,
            name: "NotAllowedError",
            message: "Couldn’t sign in with this passkey. Try again.",
          } satisfies WebAuthnApproveGetReply),
        );
      return true;
    }
    return false;
  };

  return {
    restore: restorePendingWebAuthnRequests,
    clear: clearPendingWebAuthnRequests,
    clearForTab: clearPendingWebAuthnForTab,
    handleMessage,
  };
}
