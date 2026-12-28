import {
  accountEventsSchema,
  type SyncedNotificationState,
} from "./account-events-schema";
import {
  ACCOUNT_EVENT_RETENTION_SECONDS,
  type AccountSecurityEvent,
  type AccountEventType,
  fromBase64Url,
  importAesGcmKey,
  toBase64Url,
  utf8Bytes,
  type VaultRecordPlaintext,
} from "@passluma/crypto";
import {
  getCardExpiryStatus,
  getDateExpiryStatus,
} from "@passluma/vault-core";
import { browser } from "wxt/browser";
import { z } from "zod";

export const notificationKinds = [
  "card",
  "document",
  "sharing",
  "account",
] as const;
type Kind = (typeof notificationKinds)[number];
type Finding = {
  itemId?: string;
  detectedAt?: number;
  kind: Kind;
  occurrence: string;
  message: string;
};

export const notificationChangeSchema = z.discriminatedUnion("operation", [
  z.object({ operation: z.literal("read"), id: z.uuid() }),
  z.object({ operation: z.literal("dismiss"), id: z.uuid() }),
  z.object({ operation: z.literal("read-all") }),
  z.object({
    operation: z.literal("preference"),
    kind: z.enum(notificationKinds),
    enabled: z.boolean(),
  }),
]);
export type NotificationChange = z.infer<typeof notificationChangeSchema>;

const eventMessages: Partial<Record<AccountEventType, string>> = {
  authenticator_disabled: "Two-factor authentication disabled",
};

// Accept legacy weak/reuse/sync mute flags in sealed storage so upgrading existing browsers won't fail parsing.
const legacyKindSchema = z.enum([...notificationKinds, "weak", "reuse", "sync"]);
const receiptEntrySchema = z.object({
  occurrence: z.string(),
  id: z.uuid(),
  detectedAt: z.number().int(),
  status: z.enum(["unread", "read", "dismissed"]),
});
const mutedKindsSchema = z
  .array(legacyKindSchema)
  .transform((kinds) =>
    kinds.filter((kind): kind is Kind =>
      (notificationKinds as readonly string[]).includes(kind),
    ),
  );
const stateSchema = z.object({
  accountEvents: accountEventsSchema.optional(),
  muted: mutedKindsSchema,
  mutedUpdatedAt: z.number().int().nonnegative().optional(),
  entries: z.array(receiptEntrySchema),
});
const syncedPayloadSchema = z.object({
  muted: mutedKindsSchema,
  mutedUpdatedAt: z.number().int().nonnegative().optional(),
  entries: z.array(receiptEntrySchema).max(200),
});
type InboxState = z.infer<typeof stateSchema>;
const STATUS_RANK = { unread: 0, read: 1, dismissed: 2 } as const;
const MAX_SYNCED_RECEIPTS = 200;

export type VaultInbox = {
  scope: string;
  muted: Kind[];
  entries: {
    id: string;
    itemId?: string;
    kind: Kind;
    message: string;
    detectedAt: number;
    read: boolean;
  }[];
};

export function privateFindings(
  items: readonly { itemId: string; plaintext: VaultRecordPlaintext }[],
  now: Date,
): Finding[] {
  const findings: Finding[] = [];
  for (const { itemId, plaintext } of items) {
    if (
      plaintext.schema !== 2 ||
      plaintext.type === "COLLECTION" ||
      plaintext.type === "VAULT_SETTINGS" ||
      plaintext.trashedAt
    )
      continue;
    let kind: Kind, expiry, date;
    if (plaintext.type === "PAYMENT_CARD") {
      kind = "card";
      date = plaintext.expirationYear + "-" + plaintext.expirationMonth;
      expiry = getCardExpiryStatus(
        plaintext.expirationMonth,
        plaintext.expirationYear,
        now,
      );
    } else if (plaintext.type === "GOVERNMENT_ID") {
      kind = "document";
      date = plaintext.expirationDate;
      expiry = getDateExpiryStatus(date, 90, now);
    } else continue;
    if (expiry.status !== "expired" && expiry.status !== "expiring_soon")
      continue;
    const subject = kind === "card" ? "Payment card" : "Identity document";
    findings.push({
      itemId,
      kind,
      occurrence: [kind, itemId, date, expiry.status].join("/"),
      message:
        subject + (expiry.status === "expired" ? " expired" : " expires soon"),
    });
  }
  return findings.sort((a, b) => a.occurrence.localeCompare(b.occurrence));
}

const ownerPrefix = (owner: string) =>
  "passluma.notifications.v1:" + encodeURIComponent(owner) + ":";

export async function deleteVaultInbox(owner: string) {
  const keys = Object.keys(await browser.storage.local.get(null)).filter(
    (key) => key.startsWith(ownerPrefix(owner)),
  );
  if (keys.length) await browser.storage.local.remove(keys);
}

type SealedBytes = { nonce: string; ciphertext: string };

async function seal(
  key: CryptoKey,
  context: string,
  clear: Uint8Array<ArrayBuffer>,
): Promise<SealedBytes> {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce, additionalData: utf8Bytes(context) },
    key,
    clear,
  );
  return {
    nonce: toBase64Url(nonce),
    ciphertext: toBase64Url(new Uint8Array(ciphertext)),
  };
}

async function unseal(key: CryptoKey, context: string, sealed: SealedBytes) {
  return new Uint8Array(
    await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(sealed.nonce, 12),
        additionalData: utf8Bytes(context),
      },
      key,
      fromBase64Url(sealed.ciphertext),
    ),
  );
}

// The caller serializes all reads and mutations, including reconciliation.
export async function vaultInbox(
  key: CryptoKey,
  owner: string,
  vaultId: string,
  keyVersion: number,
  scope: string,
  findings: Finding[],
  now: number,
  change?: NotificationChange,
  sources: {
    accountEvents?: AccountSecurityEvent[];
    syncFailedAt?: number;
    localPasswordChangedAt?: number;
    shareInvitations?: {
      shareId: string;
      ownerEmail: string;
      createdAt: string;
    }[];
    remoteState?: SyncedNotificationState;
    remoteStateLoaded?: boolean;
    onSyncState?: (state: SyncedNotificationState) => void;
  } = {},
): Promise<VaultInbox> {
  const storageKey = ownerPrefix(owner) + JSON.stringify([vaultId, keyVersion]);
  const stored = (await browser.storage.local.get(storageKey))[storageKey] as
    { wrappedKey: SealedBytes; receipts: SealedBytes } | undefined;
  let state: InboxState = { entries: [], muted: [] };
  let wrappedKey = stored?.wrappedKey;
  let receiptKey: CryptoKey | undefined;
  const keyContext = storageKey + "/receipt-key";
  if (stored !== undefined) {
    const raw = await unseal(key, keyContext, stored.wrappedKey);
    try {
      receiptKey = await importAesGcmKey(raw, false);
    } finally {
      raw.fill(0);
    }
    const clear = await unseal(receiptKey, storageKey, stored.receipts);
    try {
      state = stateSchema.parse(JSON.parse(new TextDecoder().decode(clear)));
    } finally {
      clear.fill(0);
    }
  }
  const before = JSON.stringify(state);
  let remote: z.infer<typeof syncedPayloadSchema> | undefined;
  if (
    sources.remoteState &&
    sources.remoteState.vaultId === vaultId &&
    sources.remoteState.keyVersion === keyVersion
  ) {
    try {
      const raw = await unseal(key, keyContext, sources.remoteState.wrappedKey);
      let remoteKey: CryptoKey;
      try {
        remoteKey = await importAesGcmKey(raw, false);
      } finally {
        raw.fill(0);
      }
      const clear = await unseal(
        remoteKey,
        storageKey,
        sources.remoteState.receipts,
      );
      try {
        remote = syncedPayloadSchema.parse(
          JSON.parse(new TextDecoder().decode(clear)),
        );
      } finally {
        clear.fill(0);
      }
    } catch {
      remote = undefined;
    }
  }
  const recent = (sources.accountEvents ?? state.accountEvents ?? []).filter(
    (event) => event.occurredAt > now - ACCOUNT_EVENT_RETENTION_SECONDS * 1000,
  );
  if (sources.accountEvents || state.accountEvents)
    state.accountEvents = recent;
  const all: Finding[] = [...findings];
  for (const event of recent) {
    const message = eventMessages[event.type];
    if (!message) continue;
    all.push({
      kind: "account",
      occurrence: "account/" + event.id,
      message,
      detectedAt: event.occurredAt,
    });
  }
  if (sources.shareInvitations?.length) {
    for (const invite of sources.shareInvitations) {
      const parsed = Date.parse(invite.createdAt);
      all.push({
        kind: "sharing",
        occurrence: "share-invite/" + invite.shareId,
        message: `Shared item invitation from ${invite.ownerEmail}`,
        detectedAt: Number.isNaN(parsed) ? now : parsed,
      });
    }
  }
  const retained = new Map(
    state.entries.map((entry) => [entry.occurrence, { ...entry }]),
  );
  if (remote) {
    for (const entry of remote.entries) {
      const existing = retained.get(entry.occurrence);
      if (!existing) {
        if (entry.status !== "unread") retained.set(entry.occurrence, { ...entry });
      } else {
        if (STATUS_RANK[entry.status] > STATUS_RANK[existing.status]) {
          existing.status = entry.status;
        }
        existing.detectedAt = Math.min(existing.detectedAt, entry.detectedAt);
      }
    }
    if ((remote.mutedUpdatedAt ?? 0) > (state.mutedUpdatedAt ?? 0)) {
      state.muted = [...remote.muted];
      state.mutedUpdatedAt = remote.mutedUpdatedAt;
    }
  }
  if (change?.operation === "preference") {
    const muted = new Set(state.muted);
    if (change.enabled) muted.delete(change.kind);
    else muted.add(change.kind);
    state.muted = [...muted];
    state.mutedUpdatedAt = now;
  }
  const entries: VaultInbox["entries"] = [];
  const activeOccurrences = new Set<string>();
  state.entries = all.map(
    ({ occurrence, itemId, kind, message, detectedAt }) => {
      activeOccurrences.add(occurrence);
      const receipt = retained.get(occurrence) ?? {
        occurrence,
        id: crypto.randomUUID(),
        detectedAt: detectedAt ?? now,
        status: "unread",
      };
      if (!state.muted.includes(kind) && receipt.status !== "dismissed") {
        if (
          change?.operation === "read-all" ||
          (change?.operation === "read" && change.id === receipt.id)
        )
          receipt.status = "read";
        if (change?.operation === "dismiss" && change.id === receipt.id)
          receipt.status = "dismissed";
        else
          entries.push({
            id: receipt.id,
            ...(itemId ? { itemId } : {}),
            kind,
            message,
            detectedAt: receipt.detectedAt,
            read: receipt.status === "read",
          });
      }
      return receipt;
    },
  );
  // Keep read/dismissed receipts for immutable server-fed events across partial refreshes.
  const retentionCutoff = now - ACCOUNT_EVENT_RETENTION_SECONDS * 1000;
  for (const [occurrence, receipt] of retained) {
    if (
      !activeOccurrences.has(occurrence) &&
      receipt.status !== "unread" &&
      receipt.detectedAt > retentionCutoff &&
      (occurrence.startsWith("account/") ||
        occurrence.startsWith("share-invite/"))
    ) {
      state.entries.push(receipt);
    }
  }
  const ensureReceiptKey = async () => {
    if (!receiptKey || !wrappedKey) {
      const raw = crypto.getRandomValues(new Uint8Array(32));
      try {
        wrappedKey = await seal(key, keyContext, raw);
        receiptKey = await importAesGcmKey(raw, false);
      } finally {
        raw.fill(0);
      }
    }
    return { receiptKey, wrappedKey };
  };
  const after = JSON.stringify(state);
  if (before !== after) {
    const keys = await ensureReceiptKey();
    const clear = utf8Bytes(after);
    try {
      const receipts = await seal(keys.receiptKey, storageKey, clear);
      await browser.storage.local.set({
        [storageKey]: { wrappedKey: keys.wrappedKey, receipts },
      });
    } finally {
      clear.fill(0);
    }
  }
  if (sources.onSyncState) {
    const syncEntries = state.entries
      .filter((entry) => entry.status !== "unread")
      .sort(
        (a, b) =>
          b.detectedAt - a.detectedAt || a.occurrence.localeCompare(b.occurrence),
      )
      .slice(0, MAX_SYNCED_RECEIPTS);
    const projection = (
      muted: Kind[],
      mutedUpdatedAt: number | undefined,
      list: { occurrence: string; status: string }[],
    ) =>
      JSON.stringify({
        muted: [...muted].sort(),
        mutedUpdatedAt: mutedUpdatedAt ?? 0,
        entries: list
          .filter((entry) => entry.status !== "unread")
          .map((entry) => [entry.occurrence, entry.status])
          .sort((a, b) => a[0]!.localeCompare(b[0]!)),
      });
    const localProj = projection(state.muted, state.mutedUpdatedAt, syncEntries);
    const remoteProj = projection(
      remote?.muted ?? [],
      remote?.mutedUpdatedAt,
      remote?.entries ?? [],
    );
    const hasSyncableData =
      syncEntries.length > 0 ||
      state.muted.length > 0 ||
      Boolean(state.mutedUpdatedAt);
    const shouldUpload =
      change !== undefined ||
      (sources.remoteStateLoaded &&
        localProj !== remoteProj &&
        (hasSyncableData || Boolean(remote)));
    if (shouldUpload) {
      const keys = await ensureReceiptKey();
      const syncClear = utf8Bytes(
        JSON.stringify({
          muted: [...state.muted].sort(),
          ...(state.mutedUpdatedAt !== undefined
            ? { mutedUpdatedAt: state.mutedUpdatedAt }
            : {}),
          entries: syncEntries,
        }),
      );
      try {
        const syncedReceipts = await seal(keys.receiptKey, storageKey, syncClear);
        sources.onSyncState({
          vaultId,
          keyVersion,
          wrappedKey: keys.wrappedKey,
          receipts: syncedReceipts,
          updatedAt: now,
        });
      } finally {
        syncClear.fill(0);
      }
    }
  }
  entries.sort(
    (a, b) => b.detectedAt - a.detectedAt || a.id.localeCompare(b.id),
  );
  return { scope, muted: state.muted, entries };
}
