import { createHash, randomUUID } from "node:crypto";
import {
  AdminGetUserCommand,
  CognitoIdentityProviderClient,
  UserNotFoundException,
} from "@aws-sdk/client-cognito-identity-provider";
import {
  BatchGetItemCommand,
  ConditionalCheckFailedException,
  GetItemCommand,
  QueryCommand,
  UpdateItemCommand,
  type AttributeValue,
  type DynamoDBClient,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import {
  normalizeSharingEmail,
  validateRecordEnvelopeV1,
  type EncryptedSharePackageV1,
  type InviteWrappedShareKeyV1,
  type P256PublicKeyJwk,
  type ShareHistoryEventType,
  type SharePermission,
  type ShareStatus,
  type WrappedShareKeyV1,
} from "@passluma/crypto";
import { N, S } from "../gateway.js";
import { publishSharesHubNudge } from "../sync-hub-client.js";
import {
  EMAIL_CACHE_MAX_ENTRIES,
  EMAIL_CACHE_TTL_MS,
  MAX_LISTED_SHARE_EDGES,
  MAX_PENDING_INCOMING_SHARES,
  SHARE_EMAIL_MAX_PER_RECIPIENT_DAY,
  SHARE_EMAIL_MAX_PER_SENDER_WINDOW,
  SHARE_EMAIL_RECIPIENT_WINDOW_SECONDS,
  SHARE_EMAIL_WINDOW_SECONDS,
  SHARE_RESEND_MAX_PER_SHARE_WINDOW,
} from "./constants.js";

const cognito = new CognitoIdentityProviderClient({});

export async function takeShareEmailLimitSlot(
  db: DynamoDBClient,
  accessTable: string,
  subject: string,
  recordId: string,
  limit: number,
  expiresAt: number,
): Promise<boolean> {
  try {
    await db.send(
      new UpdateItemCommand({
        TableName: accessTable,
        Key: { subject: S(subject), recordId: S(recordId) },
        ConditionExpression:
          "attribute_not_exists(attempts) OR attempts < :limit",
        UpdateExpression:
          "SET attempts = if_not_exists(attempts, :zero) + :one, expiresAt = :exp",
        ExpressionAttributeValues: {
          ":limit": N(limit),
          ":zero": N(0),
          ":one": N(1),
          ":exp": N(expiresAt),
        },
      }),
    );
    return true;
  } catch (err) {
    if (err instanceof ConditionalCheckFailedException) return false;
    throw err;
  }
}

/**
 * SEC-7: Enforce bounded SES share-email rate limits across all create & resend paths:
 * - Per-sender cap (10 emails / 15 min)
 * - Per-share resend cooldown (1 resend / 15 min)
 * - Per-recipient-email daily cap (5 emails / 24 h)
 */
export async function tryConsumeShareEmailRateLimits(
  db: DynamoDBClient,
  accessTable: string,
  params: {
    senderSubject: string;
    shareId: string;
    recipientEmail: string;
    now: number;
    isResend: boolean;
  },
): Promise<boolean> {
  const windowBucket = Math.floor(params.now / SHARE_EMAIL_WINDOW_SECONDS);
  const windowExp = (windowBucket + 2) * SHARE_EMAIL_WINDOW_SECONDS;
  const dayBucket = Math.floor(params.now / SHARE_EMAIL_RECIPIENT_WINDOW_SECONDS);
  const dayExp = (dayBucket + 2) * SHARE_EMAIL_RECIPIENT_WINDOW_SECONDS;

  try {
    if (params.isResend) {
      const shareAllowed = await takeShareEmailLimitSlot(
        db,
        accessTable,
        params.senderSubject,
        `rate#share-resend#${params.shareId}#${windowBucket}`,
        SHARE_RESEND_MAX_PER_SHARE_WINDOW,
        windowExp,
      );
      if (!shareAllowed) return false;
    }

    const senderAllowed = await takeShareEmailLimitSlot(
      db,
      accessTable,
      params.senderSubject,
      `rate#share-email-send#${windowBucket}`,
      SHARE_EMAIL_MAX_PER_SENDER_WINDOW,
      windowExp,
    );
    if (!senderAllowed) return false;

    const recipAllowed = await takeShareEmailLimitSlot(
      db,
      accessTable,
      `rate#share-email-recip#${emailHashHex(params.recipientEmail)}`,
      `day#${dayBucket}`,
      SHARE_EMAIL_MAX_PER_RECIPIENT_DAY,
      dayExp,
    );
    return recipAllowed;
  } catch {
    // Fail closed for email sending if rate-limit state cannot be verified.
    return false;
  }
}

const emailCache = new Map<string, { email: string; expiresAt: number }>();

export async function resolveCachedParticipantEmail(
  userPoolId: string,
  subject: string,
): Promise<string | null> {
  const cacheKey = `${userPoolId}:${subject}`;
  const nowMs = Date.now();
  const cached = emailCache.get(cacheKey);
  if (cached && cached.expiresAt > nowMs) return cached.email;
  if (cached) emailCache.delete(cacheKey);
  const user = await resolveCognitoUserByUsername(userPoolId, subject).catch(
    () => null,
  );
  if (!user) return null;
  if (emailCache.size >= EMAIL_CACHE_MAX_ENTRIES) {
    const oldestKey = emailCache.keys().next().value;
    if (oldestKey !== undefined) emailCache.delete(oldestKey);
  }
  emailCache.set(cacheKey, {
    email: user.email,
    expiresAt: nowMs + EMAIL_CACHE_TTL_MS,
  });
  return user.email;
}

export function emailHashHex(normalizedEmail: string): string {
  return createHash("sha256").update(normalizedEmail).digest("hex");
}

export function pendingSubjectForEmail(normalizedEmail: string): string {
  return (
    "pending:" +
    createHash("sha256").update(normalizedEmail).digest("base64url")
  );
}

/**
 * Best-effort zero-knowledge WebSocket nudge for share participants so open
 * mobile/browser sessions reflect invites, edits, permission updates, and
 * revocations immediately without polling delay.
 */
export async function notifyShareParticipants(
  db: DynamoDBClient,
  subjects: readonly (string | undefined)[],
): Promise<void> {
  const vaultsTable = process.env.VAULTS_TABLE;
  if (!vaultsTable) return;
  const uniqueSubs = [
    ...new Set(
      subjects.filter(
        (s): s is string =>
          typeof s === "string" &&
          s.length > 0 &&
          !s.startsWith("pending:"),
      ),
    ),
  ];
  if (uniqueSubs.length === 0) return;
  await Promise.allSettled(
    uniqueSubs.map(async (sub) => {
      const res = await db.send(
        new GetItemCommand({
          TableName: vaultsTable,
          Key: { subject: S(sub) },
          ProjectionExpression: "vaultId",
        }),
      );
      const vaultId = res.Item?.vaultId?.S;
      if (vaultId) {
        await publishSharesHubNudge(vaultId);
      }
    }),
  );
}

export function validateOptionalItemType(
  value: unknown,
): "login" | "note" | undefined {
  if (value === undefined) return undefined;
  if (value !== "login" && value !== "note") {
    throw new Error("Invalid itemType");
  }
  return value;
}

export async function queryEmailInviteShareIds(
  db: DynamoDBClient,
  sharingTable: string,
  normalizedEmail: string,
): Promise<string[]> {
  const ids: string[] = [];
  let cursor: Record<string, AttributeValue> | undefined;
  const pk = "EMAIL_INVITE#" + emailHashHex(normalizedEmail);
  do {
    const page = await db.send(
      new QueryCommand({
        TableName: sharingTable,
        KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
        ExpressionAttributeValues: {
          ":pk": S(pk),
          ":prefix": S("SHARE#"),
        },
        ConsistentRead: true,
        ExclusiveStartKey: cursor,
        Limit: Math.min(100, MAX_PENDING_INCOMING_SHARES - ids.length),
      }),
    );
    for (const row of page.Items ?? []) {
      const id = row.shareId?.S;
      if (id) ids.push(id);
    }
    cursor = page.LastEvaluatedKey;
  } while (cursor && ids.length < MAX_PENDING_INCOMING_SHARES);
  return ids;
}

export async function queryShareEdgeIds(
  db: DynamoDBClient,
  sharingTable: string,
  subject: string,
  prefix: "INCOMING#" | "OUTGOING#",
): Promise<string[]> {
  const ids: string[] = [];
  let cursor: Record<string, AttributeValue> | undefined;
  do {
    const page = await db.send(
      new QueryCommand({
        TableName: sharingTable,
        KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
        ExpressionAttributeValues: {
          ":pk": S("USER#" + subject),
          ":prefix": S(prefix),
        },
        ConsistentRead: true,
        ExclusiveStartKey: cursor,
        Limit: Math.min(100, MAX_LISTED_SHARE_EDGES - ids.length),
      }),
    );
    for (const row of page.Items ?? []) {
      const id = row.shareId?.S;
      if (id) ids.push(id);
    }
    cursor = page.LastEvaluatedKey;
  } while (cursor && ids.length < MAX_LISTED_SHARE_EDGES);
  return ids;
}

export type ShareSiblingSummary = {
  shareId: string;
  ownerSubject: string;
  recipientSubject: string;
  recipientEmail?: string;
  sourceItemId?: string;
  permission: SharePermission;
  status: string;
  expiresAt?: number;
};

export async function batchGetShareSiblingSummaries(
  db: DynamoDBClient,
  sharingTable: string,
  shareIds: readonly string[],
): Promise<Map<string, ShareSiblingSummary>> {
  const summaryMap = new Map<string, ShareSiblingSummary>();
  for (let i = 0; i < shareIds.length; i += 100) {
    let keys: Record<string, AttributeValue>[] = shareIds
      .slice(i, i + 100)
      .map((id) => ({ pk: S("SHARE#" + id), sk: S("META") }));
    for (let attempt = 0; attempt < 4 && keys.length > 0; attempt += 1) {
      if (attempt > 0) {
        await new Promise((resolve) => setTimeout(resolve, 25 * attempt));
      }
      const res = await db.send(
        new BatchGetItemCommand({
          RequestItems: {
            [sharingTable]: {
              Keys: keys,
              ConsistentRead: true,
              ProjectionExpression:
                "shareId, ownerSubject, recipientSubject, recipientEmail, sourceItemId, #perm, #status, expiresAt",
              ExpressionAttributeNames: {
                "#perm": "permission",
                "#status": "status",
              },
            },
          },
        }),
      );
      for (const item of res.Responses?.[sharingTable] ?? []) {
        const shareId = item.shareId?.S;
        const ownerSubject = item.ownerSubject?.S;
        const recipientSubject = item.recipientSubject?.S;
        if (!shareId || !ownerSubject || !recipientSubject) continue;
        summaryMap.set(shareId, {
          shareId,
          ownerSubject,
          recipientSubject,
          ...(item.recipientEmail?.S
            ? { recipientEmail: item.recipientEmail.S }
            : {}),
          ...(item.sourceItemId?.S
            ? { sourceItemId: item.sourceItemId.S }
            : {}),
          permission: (item.permission?.S ?? "read") as SharePermission,
          status: item.status?.S ?? "pending",
          ...(item.expiresAt?.N !== undefined
            ? { expiresAt: Number(item.expiresAt.N) }
            : {}),
        });
      }
      keys = res.UnprocessedKeys?.[sharingTable]?.Keys ?? [];
    }
    if (keys.length > 0) {
      throw new Error("Unprocessed share sibling metadata keys after retries");
    }
  }
  return summaryMap;
}

export async function batchGetShareMetadata(
  db: DynamoDBClient,
  sharingTable: string,
  shareIds: readonly string[],
): Promise<Map<string, ReturnType<typeof deserializeShareItem>>> {
  const shareMap = new Map<string, ReturnType<typeof deserializeShareItem>>();
  for (let i = 0; i < shareIds.length; i += 100) {
    let keys: Record<string, AttributeValue>[] = shareIds
      .slice(i, i + 100)
      .map((id) => ({ pk: S("SHARE#" + id), sk: S("META") }));
    for (let attempt = 0; attempt < 4 && keys.length > 0; attempt += 1) {
      if (attempt > 0) {
        await new Promise((resolve) => setTimeout(resolve, 25 * attempt));
      }
      const res = await db.send(
        new BatchGetItemCommand({
          RequestItems: {
            [sharingTable]: {
              Keys: keys,
              ConsistentRead: true,
            },
          },
        }),
      );
      for (const item of res.Responses?.[sharingTable] ?? []) {
        const share = deserializeShareItem(item);
        shareMap.set(share.shareId, share);
      }
      keys = res.UnprocessedKeys?.[sharingTable]?.Keys ?? [];
    }
    if (keys.length > 0) {
      throw new Error("Unprocessed share metadata keys after retries");
    }
  }
  return shareMap;
}

export function historyEventPut(
  sharingTable: string,
  shareId: string,
  nowIso: string,
  eventType: ShareHistoryEventType,
  actorSubject: string,
  extra: {
    permission?: SharePermission;
    expiresAt?: number;
    shareKeyVersion?: number;
    itemRevision?: number;
  } = {},
): TransactWriteItem {
  const eventId = randomUUID();
  return {
    Put: {
      TableName: sharingTable,
      Item: {
        pk: S("SHARE#" + shareId),
        sk: S(`EVENT#${nowIso}#${eventId}`),
        eventId: S(eventId),
        eventType: S(eventType),
        actorSubject: S(actorSubject),
        occurredAt: S(nowIso),
        ...(extra.permission ? { permission: S(extra.permission) } : {}),
        ...(extra.expiresAt !== undefined
          ? { expiresAt: N(extra.expiresAt) }
          : {}),
        ...(extra.shareKeyVersion !== undefined
          ? { shareKeyVersion: N(extra.shareKeyVersion) }
          : {}),
        ...(extra.itemRevision !== undefined
          ? { itemRevision: N(extra.itemRevision) }
          : {}),
      },
    },
  };
}

export async function resolveCognitoUserByUsername(
  userPoolId: string,
  username: string,
): Promise<{ subject: string; email: string } | null> {
  try {
    const res = await cognito.send(
      new AdminGetUserCommand({ UserPoolId: userPoolId, Username: username }),
    );
    if (res.Enabled === false) return null;
    const attrs = new Map(
      (res.UserAttributes ?? []).map((a) => [a.Name ?? "", a.Value ?? ""]),
    );
    const sub = attrs.get("sub") || res.Username || "";
    const email = attrs.get("email") ?? "";
    const verified = attrs.get("email_verified");
    if (!sub || !email || verified !== "true") return null;
    return { subject: sub, email: normalizeSharingEmail(email) };
  } catch (err) {
    if (err instanceof UserNotFoundException) return null;
    throw err;
  }
}

export function deserializeShareItem(
  item: Record<string, AttributeValue>,
): EncryptedSharePackageV1 & {
  sourceVaultId?: string;
  sourceItemId?: string;
  recipientEmail?: string;
  inviteMode?: "direct" | "email_invite";
  itemLabel?: string;
  itemType?: "login" | "note";
  createdAt: string;
  updatedAt: string;
  respondedAt?: string;
  revokedAt?: string;
  ownerRevoked?: boolean;
} {
  const expiresAtRaw = item.expiresAt?.N;
  const expiresAt =
    expiresAtRaw !== undefined ? Number(expiresAtRaw) : undefined;
  return {
    shareId: item.shareId!.S!,
    ownerSubject: item.ownerSubject!.S!,
    recipientSubject: item.recipientSubject!.S!,
    ...(item.recipientEmail?.S ? { recipientEmail: item.recipientEmail.S } : {}),
    ...(item.inviteMode?.S === "email_invite"
      ? { inviteMode: "email_invite" as const }
      : {}),
    ...(item.itemLabel?.S ? { itemLabel: item.itemLabel.S } : {}),
    ...(item.itemType?.S === "login" || item.itemType?.S === "note"
      ? { itemType: item.itemType.S }
      : {}),
    ...(item.sourceVaultId?.S ? { sourceVaultId: item.sourceVaultId.S } : {}),
    ...(item.sourceItemId?.S ? { sourceItemId: item.sourceItemId.S } : {}),
    status: item.status!.S as ShareStatus,
    permission: item.permission!.S as SharePermission,
    ...(expiresAt !== undefined ? { expiresAt } : {}),
    shareKeyVersion: Number(item.shareKeyVersion!.N),
    itemRevision: Number(item.itemRevision!.N),
    encryptedItem: JSON.parse(item.encryptedItem!.S!) as ReturnType<
      typeof validateRecordEnvelopeV1
    >,
    ...(item.ownerWrappedKey?.S
      ? {
          ownerWrappedKey: JSON.parse(
            item.ownerWrappedKey.S,
          ) as WrappedShareKeyV1,
        }
      : {}),
    ...(item.recipientWrappedKey?.S
      ? {
          recipientWrappedKey: JSON.parse(
            item.recipientWrappedKey.S,
          ) as WrappedShareKeyV1,
        }
      : {}),
    ...(item.inviteWrappedKey?.S
      ? {
          inviteWrappedKey: JSON.parse(
            item.inviteWrappedKey.S,
          ) as InviteWrappedShareKeyV1,
        }
      : {}),
    ...(item.manifestRecipientSubject?.S
      ? { manifestRecipientSubject: item.manifestRecipientSubject.S }
      : {}),
    ...(item.manifestRecipientEncryptionThumbprint?.S
      ? {
          manifestRecipientEncryptionThumbprint:
            item.manifestRecipientEncryptionThumbprint.S,
        }
      : {}),
    recipientKeyVersion: Number(item.recipientKeyVersion!.N),
    recipientEncryptionThumbprint: item.recipientEncryptionThumbprint!.S!,
    ownerSigningPublicKey: JSON.parse(
      item.ownerSigningPublicKey!.S!,
    ) as P256PublicKeyJwk,
    ...(item.recipientSigningPublicKey?.S
      ? {
          recipientSigningPublicKey: JSON.parse(
            item.recipientSigningPublicKey.S,
          ) as P256PublicKeyJwk,
        }
      : {}),
    authorSubject: item.authorSubject!.S!,
    signature: item.signature!.S!,
    createdAt: item.createdAt!.S!,
    updatedAt: item.updatedAt!.S!,
    ...(item.respondedAt?.S ? { respondedAt: item.respondedAt.S } : {}),
    ...(item.revokedAt?.S ? { revokedAt: item.revokedAt.S } : {}),
    ...(item.ownerRevoked?.BOOL === true ? { ownerRevoked: true } : {}),
  };
}
