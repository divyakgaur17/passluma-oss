import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  AdminGetUserCommand,
  CognitoIdentityProviderClient,
  UserNotFoundException,
} from "@aws-sdk/client-cognito-identity-provider";
import {
  BatchGetItemCommand,
  ConditionalCheckFailedException,
  DeleteItemCommand,
  GetItemCommand,
  QueryCommand,
  TransactionCanceledException,
  UpdateItemCommand,
  type AttributeValue,
  type DynamoDBClient,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import {
  isValidSharePermission,
  normalizeP256PublicKeyJwk,
  normalizeSharingEmail,
  sharePermissionAllowsEdit,
  validateInviteWrappedShareKey,
  validateItemId,
  validateRecordEnvelopeV1,
  validateShareId,
  validateSharingKeyringEnvelope,
  validateVaultId,
  validateWrappedShareKey,
  verifySharePackageSignature,
  verifySharingPublicKeyBundle,
  type EncryptedSharePackageV1,
  type InviteWrappedShareKeyV1,
  type P256PublicKeyJwk,
  type ShareHistoryEventType,
  type SharePermission,
  type ShareStatus,
  type SharingKeyringEnvelopeV1,
  type SharingPublicKeyBundleV1,
  type WrappedShareKeyV1,
} from "@passluma/crypto";
import { base64urlBytes } from "./device-proof.js";
import { sendShareInviteEmail } from "./share-email.js";
import { publishSharesHubNudge } from "./sync-hub-client.js";
import {
  N,
  S,
  assertAllowedKeys,
  header,
  isBaseAuthCancellation,
  isBusinessConditionFailure,
  parseJsonBody,
  reply,
  transactWriteWithConflictRetry,
  type GatewayEvent,
} from "./gateway.js";

const cognito = new CognitoIdentityProviderClient({});

const IDEMPOTENCY_RETENTION_SECONDS = 30 * 86400;
const IDEMPOTENCY_PATTERN = /^[\w-]{16,128}$/;
const LOOKUP_WINDOW_SECONDS = 15 * 60;
const LOOKUP_MAX_PER_WINDOW = 20;
const CREATE_SHARE_WINDOW_SECONDS = 15 * 60;
const CREATE_SHARE_MAX_PER_WINDOW = 20;
const MAX_PENDING_INCOMING_SHARES = 50;
const MAX_SHARES_RESPONSE_BYTES = 4_500_000;
const REVOKED_EDGE_TTL_SECONDS = 7 * 86400;
const MAX_LISTED_SHARE_EDGES = 1000;
const MAX_ACTIVE_SHARE_LINKS = 50;
const MAX_SCANNED_SHARE_LINK_ROWS = 250;
const SHARE_ORPHAN_TTL_SECONDS = 30 * 86400;
const EMAIL_CACHE_TTL_MS = 5 * 60 * 1000;
const EMAIL_CACHE_MAX_ENTRIES = 1000;
const COGNITO_LOOKUP_CONCURRENCY = 10;
const SHARE_EMAIL_WINDOW_SECONDS = 900;
const SHARE_EMAIL_MAX_PER_SENDER_WINDOW = 10;
const SHARE_RESEND_MAX_PER_SHARE_WINDOW = 1;
const SHARE_EMAIL_RECIPIENT_WINDOW_SECONDS = 86_400;
const SHARE_EMAIL_MAX_PER_RECIPIENT_DAY = 5;

async function takeShareEmailLimitSlot(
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
async function tryConsumeShareEmailRateLimits(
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

async function resolveCachedParticipantEmail(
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

function emailHashHex(normalizedEmail: string): string {
  return createHash("sha256").update(normalizedEmail).digest("hex");
}

function pendingSubjectForEmail(normalizedEmail: string): string {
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
async function notifyShareParticipants(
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

function validateOptionalItemType(
  value: unknown,
): "login" | "note" | undefined {
  if (value === undefined) return undefined;
  if (value !== "login" && value !== "note") {
    throw new Error("Invalid itemType");
  }
  return value;
}

async function queryEmailInviteShareIds(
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

async function queryShareEdgeIds(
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

type ShareSiblingSummary = {
  shareId: string;
  ownerSubject: string;
  recipientSubject: string;
  recipientEmail?: string;
  sourceItemId?: string;
  permission: SharePermission;
  status: string;
  expiresAt?: number;
};

async function batchGetShareSiblingSummaries(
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

async function batchGetShareMetadata(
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

export type SharingRoute =
  | { name: "sharingCreateLink"; path: "/api/v1/sharing/links"; method: "POST"; payload: { ciphertext: string; iv: string } }
  | { name: "sharingListLinks"; path: "/api/v1/sharing/links"; method: "GET" }
  | { name: "sharingRevokeLink"; path: "/api/v1/sharing/links/revoke"; method: "POST"; payload: { linkId: string } }
  | {
      name: "sharingGetIdentity";
      path: "/api/v1/sharing/identity";
      method: "GET";
    }
  | {
      name: "sharingPutIdentity";
      path: "/api/v1/sharing/identity";
      method: "POST";
      idempotencyKey: string;
      payload: {
        publicBundle: unknown;
        encryptedKeyring: SharingKeyringEnvelopeV1;
      };
    }
  | {
      name: "sharingLookupRecipient";
      path: "/api/v1/sharing/recipient/lookup";
      method: "POST";
      payload: {
        email: string;
      };
    }
  | {
      name: "sharingListShares";
      path: "/api/v1/sharing/shares";
      method: "GET";
    }
  | {
      name: "sharingCreateShare";
      path: "/api/v1/sharing/shares";
      method: "POST";
      idempotencyKey: string;
      payload: {
        shareId: string;
        recipientSubject: string;
        recipientEmail?: string;
        inviteMode?: "direct" | "email_invite";
        inviteWrappedKey?: InviteWrappedShareKeyV1;
        itemType?: "login" | "note";
        sourceVaultId?: string;
        sourceItemId?: string;
        replaceOwnerShareId?: string;
        permission: SharePermission;
        expiresAt?: number;
        shareKeyVersion: number;
        itemRevision: number;
        encryptedItem: ReturnType<typeof validateRecordEnvelopeV1>;
        ownerWrappedKey: WrappedShareKeyV1;
        recipientWrappedKey?: WrappedShareKeyV1;
        recipientKeyVersion: number;
        recipientEncryptionThumbprint: string;
        ownerSigningPublicKey: P256PublicKeyJwk;
        signature: string;
      };
    }
  | {
      name: "sharingRespond";
      path: "/api/v1/sharing/shares/respond";
      method: "POST";
      idempotencyKey: string;
      payload: {
        shareId: string;
        decision: "accept" | "decline";
        recipientWrappedKey?: WrappedShareKeyV1;
        recipientKeyVersion?: number;
        recipientEncryptionThumbprint?: string;
      };
    }
  | {
      name: "sharingUpdateItem";
      path: "/api/v1/sharing/shares/item";
      method: "PATCH";
      idempotencyKey: string;
      payload: {
        shareId: string;
        expectedItemRevision: number;
        shareKeyVersion: number;
        itemRevision: number;
        encryptedItem: ReturnType<typeof validateRecordEnvelopeV1>;
        authorSubject: string;
        signature: string;
      };
    }
  | {
      name: "sharingUpdateAccess";
      path: "/api/v1/sharing/shares/access";
      method: "PATCH";
      idempotencyKey: string;
      payload: {
        shareId: string;
        expectedShareKeyVersion: number;
        recipientSubject?: string;
        permission: SharePermission;
        expiresAt?: number;
        shareKeyVersion: number;
        itemRevision: number;
        encryptedItem: ReturnType<typeof validateRecordEnvelopeV1>;
        ownerWrappedKey: WrappedShareKeyV1;
        recipientWrappedKey?: WrappedShareKeyV1;
        inviteWrappedKey?: InviteWrappedShareKeyV1;
        resendInvite?: boolean;
        recipientKeyVersion: number;
        recipientEncryptionThumbprint: string;
        ownerSigningPublicKey: P256PublicKeyJwk;
        signature: string;
      };
    }
  | {
      name: "sharingRevoke";
      path: "/api/v1/sharing/shares/revoke";
      method: "POST";
      idempotencyKey: string;
      payload: {
        shareId: string;
        target?: "owner";
      };
    }
  | {
      name: "sharingHistory";
      path: "/api/v1/sharing/shares/history";
      method: "POST";
      payload: {
        shareId: string;
        target?: "owner";
      };
    };

export function isSharingRoute(routeKey: string | undefined): boolean {
  return (
    routeKey === "POST /api/v1/sharing/links" ||
    routeKey === "GET /api/v1/sharing/links" ||
    routeKey === "POST /api/v1/sharing/links/revoke" ||
    routeKey === "GET /api/v1/sharing/identity" ||
    routeKey === "POST /api/v1/sharing/identity" ||
    routeKey === "POST /api/v1/sharing/recipient/lookup" ||
    routeKey === "GET /api/v1/sharing/shares" ||
    routeKey === "POST /api/v1/sharing/shares" ||
    routeKey === "POST /api/v1/sharing/shares/respond" ||
    routeKey === "PATCH /api/v1/sharing/shares/item" ||
    routeKey === "PATCH /api/v1/sharing/shares/access" ||
    routeKey === "POST /api/v1/sharing/shares/revoke" ||
    routeKey === "POST /api/v1/sharing/shares/history"
  );
}

function validatePermission(value: unknown): SharePermission {
  if (!isValidSharePermission(value)) {
    throw new Error("Invalid share permission");
  }
  return value;
}

function validateOptionalEpoch(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 1_700_000_000 ||
    value > 9_999_999_999
  ) {
    throw new Error("Invalid expiresAt timestamp");
  }
  return value;
}

export function parseSharingRoute(
  event: GatewayEvent,
): { route: SharingRoute } | { error: ReturnType<typeof reply> } {
  if (event.rawQueryString || event.isBase64Encoded) {
    return { error: reply(400, { error: "invalid_request" }) };
  }
  const key = event.routeKey;
  if (key === "GET /api/v1/sharing/links") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return { route: { name: "sharingListLinks", path: "/api/v1/sharing/links", method: "GET" } };
  }
  if (key === "POST /api/v1/sharing/links/revoke") {
    const body = parseJsonBody(event, 128);
    if (!body || Object.keys(body).length !== 1 ||
        typeof body.linkId !== "string" || !/^[0-9a-f]{64}$/.test(body.linkId)) {
      return { error: reply(400, { error: "invalid_request" }) };
    }
    return { route: { name: "sharingRevokeLink", path: "/api/v1/sharing/links/revoke", method: "POST", payload: { linkId: body.linkId } } };
  }
  if (key === "GET /api/v1/sharing/identity") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return {
      route: {
        name: "sharingGetIdentity",
        path: "/api/v1/sharing/identity",
        method: "GET",
      },
    };
  }
  if (key === "GET /api/v1/sharing/shares") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return {
      route: {
        name: "sharingListShares",
        path: "/api/v1/sharing/shares",
        method: "GET",
      },
    };
  }

  if (key === "POST /api/v1/sharing/links") {
    const body = parseJsonBody(event, 100 * 1024);
    if (!body || Object.keys(body).length !== 2 ||
        typeof body.iv !== "string" || !/^[\w-]{16}$/.test(body.iv) ||
        typeof body.ciphertext !== "string" || !/^[\w-]{24,100000}$/.test(body.ciphertext)) {
      return { error: reply(400, { error: "invalid_link" }) };
    }
    return { route: { name: "sharingCreateLink", method: "POST", path: "/api/v1/sharing/links", payload: { iv: body.iv, ciphertext: body.ciphertext } } };
  }
  const maxBytes =
    key === "POST /api/v1/sharing/identity" ||
    key === "POST /api/v1/sharing/shares" ||
    key === "PATCH /api/v1/sharing/shares/item" ||
    key === "PATCH /api/v1/sharing/shares/access"
      ? 160 * 1024
      : 4096;
  const body = parseJsonBody(event, maxBytes);
  if (!body) return { error: reply(400, { error: "invalid_request" }) };

  try {
    if (key === "POST /api/v1/sharing/recipient/lookup") {
      assertAllowedKeys(body, ["email"]);
      if (typeof body.email !== "string") {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "sharingLookupRecipient",
          path: "/api/v1/sharing/recipient/lookup",
          method: "POST",
          payload: { email: normalizeSharingEmail(body.email) },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares/history") {
      assertAllowedKeys(body, ["shareId"]);
      return {
        route: {
          name: "sharingHistory",
          path: "/api/v1/sharing/shares/history",
          method: "POST",
          payload: { shareId: validateShareId(body.shareId) },
        },
      };
    }

    const idem = header(event, "idempotency-key");
    if (!idem || !IDEMPOTENCY_PATTERN.test(idem)) {
      return { error: reply(400, { error: "invalid_request" }) };
    }

    if (key === "POST /api/v1/sharing/identity") {
      assertAllowedKeys(body, ["publicBundle", "encryptedKeyring"]);
      return {
        route: {
          name: "sharingPutIdentity",
          path: "/api/v1/sharing/identity",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            publicBundle: body.publicBundle,
            encryptedKeyring: validateSharingKeyringEnvelope(
              body.encryptedKeyring,
            ),
          },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares") {
      // SEC-1: inviteClaimSecret is strictly rejected (zero-knowledge boundary).
      // Legacy clients may still include itemLabel; it is accepted in the schema
      // and immediately discarded without being persisted or emailed.
      assertAllowedKeys(body, [
        "shareId",
        "recipientSubject",
        "recipientEmail",
        "inviteMode",
        "inviteWrappedKey",
        "itemLabel",
        "itemType",
        "sourceVaultId",
        "sourceItemId",
        "replaceOwnerShareId",
        "permission",
        "expiresAt",
        "shareKeyVersion",
        "itemRevision",
        "encryptedItem",
        "ownerWrappedKey",
        "recipientWrappedKey",
        "recipientKeyVersion",
        "recipientEncryptionThumbprint",
        "ownerSigningPublicKey",
        "signature",
      ]);
      const inviteMode =
        body.inviteMode === "email_invite" ? "email_invite" : "direct";
      const isUuidSubject =
        typeof body.recipientSubject === "string" &&
        /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(
          body.recipientSubject,
        );
      const isPendingSubject =
        typeof body.recipientSubject === "string" &&
        /^pending:[A-Za-z0-9_-]{43}$/.test(body.recipientSubject);
      if (
        (inviteMode === "direct" && !isUuidSubject) ||
        (inviteMode === "email_invite" && !isPendingSubject) ||
        body.shareKeyVersion !== 1 ||
        body.itemRevision !== 1 ||
        typeof body.recipientKeyVersion !== "number" ||
        !Number.isSafeInteger(body.recipientKeyVersion) ||
        body.recipientKeyVersion < 1 ||
        !base64urlBytes(body.recipientEncryptionThumbprint, 32) ||
        !base64urlBytes(body.signature, 64)
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      let normalizedRecipientEmail: string | undefined;
      let validatedInviteWrappedKey: InviteWrappedShareKeyV1 | undefined;
      if (inviteMode === "email_invite") {
        if (typeof body.recipientEmail !== "string") {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        normalizedRecipientEmail = normalizeSharingEmail(body.recipientEmail);
        if (
          body.recipientSubject !==
          pendingSubjectForEmail(normalizedRecipientEmail)
        ) {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        if (body.inviteWrappedKey !== undefined) {
          validatedInviteWrappedKey = validateInviteWrappedShareKey(
            body.inviteWrappedKey,
          );
        }
      } else if (body.recipientEmail !== undefined) {
        if (typeof body.recipientEmail !== "string") {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        normalizedRecipientEmail = normalizeSharingEmail(body.recipientEmail);
      }
      const expiresAt = validateOptionalEpoch(body.expiresAt);
      const itemType = validateOptionalItemType(body.itemType);
      return {
        route: {
          name: "sharingCreateShare",
          path: "/api/v1/sharing/shares",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            recipientSubject: body.recipientSubject as string,
            inviteMode,
            ...(normalizedRecipientEmail
              ? { recipientEmail: normalizedRecipientEmail }
              : {}),
            ...(validatedInviteWrappedKey
              ? { inviteWrappedKey: validatedInviteWrappedKey }
              : {}),
            ...(itemType ? { itemType } : {}),
            ...(body.sourceVaultId !== undefined
              ? { sourceVaultId: validateVaultId(body.sourceVaultId) }
              : {}),
            ...(body.sourceItemId !== undefined
              ? { sourceItemId: validateItemId(body.sourceItemId) }
              : {}),
            ...(body.replaceOwnerShareId !== undefined
              ? (() => {
                  if (inviteMode !== "direct") {
                    throw new Error("replaceOwnerShareId requires direct share");
                  }
                  return {
                    replaceOwnerShareId: validateShareId(
                      body.replaceOwnerShareId,
                    ),
                  };
                })()
              : {}),
            permission: validatePermission(body.permission),
            ...(expiresAt !== undefined ? { expiresAt } : {}),
            shareKeyVersion: 1,
            itemRevision: 1,
            encryptedItem: validateRecordEnvelopeV1(body.encryptedItem),
            ownerWrappedKey: validateWrappedShareKey(body.ownerWrappedKey),
            ...(inviteMode === "direct"
              ? {
                  recipientWrappedKey: validateWrappedShareKey(
                    body.recipientWrappedKey,
                  ),
                }
              : {}),
            recipientKeyVersion: body.recipientKeyVersion,
            recipientEncryptionThumbprint:
              body.recipientEncryptionThumbprint as string,
            ownerSigningPublicKey: normalizeP256PublicKeyJwk(
              body.ownerSigningPublicKey,
            ),
            signature: body.signature as string,
          },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares/respond") {
      assertAllowedKeys(body, [
        "shareId",
        "decision",
        "recipientWrappedKey",
        "recipientKeyVersion",
        "recipientEncryptionThumbprint",
      ]);
      if (body.decision !== "accept" && body.decision !== "decline") {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      const hasClaimWrap = body.recipientWrappedKey !== undefined;
      if (hasClaimWrap) {
        if (
          body.decision !== "accept" ||
          typeof body.recipientKeyVersion !== "number" ||
          !Number.isSafeInteger(body.recipientKeyVersion) ||
          body.recipientKeyVersion < 1 ||
          !base64urlBytes(body.recipientEncryptionThumbprint, 32)
        ) {
          return { error: reply(400, { error: "invalid_request" }) };
        }
      }
      return {
        route: {
          name: "sharingRespond",
          path: "/api/v1/sharing/shares/respond",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            decision: body.decision,
            ...(hasClaimWrap
              ? {
                  recipientWrappedKey: validateWrappedShareKey(
                    body.recipientWrappedKey,
                  ),
                  recipientKeyVersion: body.recipientKeyVersion as number,
                  recipientEncryptionThumbprint:
                    body.recipientEncryptionThumbprint as string,
                }
              : {}),
          },
        },
      };
    }

    if (key === "PATCH /api/v1/sharing/shares/item") {
      assertAllowedKeys(body, [
        "shareId",
        "expectedItemRevision",
        "shareKeyVersion",
        "itemRevision",
        "encryptedItem",
        "authorSubject",
        "signature",
      ]);
      if (
        typeof body.expectedItemRevision !== "number" ||
        !Number.isSafeInteger(body.expectedItemRevision) ||
        body.expectedItemRevision < 1 ||
        typeof body.shareKeyVersion !== "number" ||
        !Number.isSafeInteger(body.shareKeyVersion) ||
        body.shareKeyVersion < 1 ||
        typeof body.itemRevision !== "number" ||
        !Number.isSafeInteger(body.itemRevision) ||
        body.itemRevision !== body.expectedItemRevision + 1 ||
        typeof body.authorSubject !== "string" ||
        !base64urlBytes(body.signature, 64)
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "sharingUpdateItem",
          path: "/api/v1/sharing/shares/item",
          method: "PATCH",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            expectedItemRevision: body.expectedItemRevision,
            shareKeyVersion: body.shareKeyVersion,
            itemRevision: body.itemRevision,
            encryptedItem: validateRecordEnvelopeV1(body.encryptedItem),
            authorSubject: body.authorSubject,
            signature: body.signature,
          },
        },
      };
    }

    if (key === "PATCH /api/v1/sharing/shares/access") {
      // SEC-1: inviteClaimSecret is strictly rejected (zero-knowledge boundary).
      assertAllowedKeys(body, [
        "shareId",
        "expectedShareKeyVersion",
        "recipientSubject",
        "permission",
        "expiresAt",
        "shareKeyVersion",
        "itemRevision",
        "encryptedItem",
        "ownerWrappedKey",
        "recipientWrappedKey",
        "inviteWrappedKey",
        "resendInvite",
        "recipientKeyVersion",
        "recipientEncryptionThumbprint",
        "ownerSigningPublicKey",
        "signature",
      ]);
      const hasRecipientKey = body.recipientWrappedKey !== undefined;
      const hasInviteKey = body.inviteWrappedKey !== undefined;
      if (hasRecipientKey && hasInviteKey) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      if (
        body.resendInvite !== undefined &&
        typeof body.resendInvite !== "boolean"
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      if (
        (body.recipientSubject !== undefined &&
          (typeof body.recipientSubject !== "string" ||
            !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(
              body.recipientSubject,
            ))) ||
        typeof body.expectedShareKeyVersion !== "number" ||
        !Number.isSafeInteger(body.expectedShareKeyVersion) ||
        body.expectedShareKeyVersion < 1 ||
        typeof body.shareKeyVersion !== "number" ||
        body.shareKeyVersion !== body.expectedShareKeyVersion + 1 ||
        typeof body.itemRevision !== "number" ||
        !Number.isSafeInteger(body.itemRevision) ||
        body.itemRevision < 2 ||
        typeof body.recipientKeyVersion !== "number" ||
        !Number.isSafeInteger(body.recipientKeyVersion) ||
        body.recipientKeyVersion < 1 ||
        !base64urlBytes(body.recipientEncryptionThumbprint, 32) ||
        !base64urlBytes(body.signature, 64)
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      const expiresAt = validateOptionalEpoch(body.expiresAt);
      return {
        route: {
          name: "sharingUpdateAccess",
          path: "/api/v1/sharing/shares/access",
          method: "PATCH",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            expectedShareKeyVersion: body.expectedShareKeyVersion,
            ...(body.recipientSubject !== undefined
              ? { recipientSubject: body.recipientSubject as string }
              : {}),
            permission: validatePermission(body.permission),
            ...(expiresAt !== undefined ? { expiresAt } : {}),
            shareKeyVersion: body.shareKeyVersion,
            itemRevision: body.itemRevision,
            encryptedItem: validateRecordEnvelopeV1(body.encryptedItem),
            ownerWrappedKey: validateWrappedShareKey(body.ownerWrappedKey),
            ...(hasRecipientKey
              ? {
                  recipientWrappedKey: validateWrappedShareKey(
                    body.recipientWrappedKey,
                  ),
                }
              : {}),
            ...(hasInviteKey
              ? {
                  inviteWrappedKey: validateInviteWrappedShareKey(
                    body.inviteWrappedKey,
                  ),
                }
              : {}),
            ...(body.resendInvite === true ? { resendInvite: true } : {}),
            recipientKeyVersion: body.recipientKeyVersion,
            recipientEncryptionThumbprint: body.recipientEncryptionThumbprint,
            ownerSigningPublicKey: normalizeP256PublicKeyJwk(
              body.ownerSigningPublicKey,
            ),
            signature: body.signature,
          },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares/revoke") {
      assertAllowedKeys(body, ["shareId", "target"]);
      if (body.target !== undefined && body.target !== "owner") {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "sharingRevoke",
          path: "/api/v1/sharing/shares/revoke",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            ...(body.target === "owner" ? { target: "owner" as const } : {}),
          },
        },
      };
    }
  } catch {
    return { error: reply(400, { error: "invalid_request" }) };
  }
  return { error: reply(404, { error: "not_found" }) };
}

function historyEventPut(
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

async function resolveCognitoUserByUsername(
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

function deserializeShareItem(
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

export async function handleSharingRoute(ctx: {
  db: DynamoDBClient;
  route: SharingRoute;
  subject: string;
  issuer: string;
  vault: { vaultId: string; keyVersion: number; minReaderVersion?: number } | null;
  clientReaderVersion: number;
  now: number;
  accessTable: string;
  baseTx: TransactWriteItem[];
  idemRecordId?: string;
  reqFingerprint: string;
}) {
  const sharingTable = process.env.SHARING_TABLE;
  const userPoolId = process.env.USER_POOL_ID;
  if (!sharingTable || !userPoolId) {
    return reply(404, { error: "sharing_unavailable" });
  }
  if (ctx.clientReaderVersion < 2) {
    return reply(426, {
      error: "client_update_required",
      minReaderVersion: 2,
    });
  }
  if (!ctx.vault) {
    return reply(404, { error: "vault_not_found" });
  }

  const owner = { subject: S(ctx.subject) };
  const nowIso = new Date(ctx.now * 1000).toISOString();

async function listActiveShareLinks(
  db: DynamoDBClient,
  sharingTable: string,
  subject: string,
  now: number,
): Promise<{ linkId: string; expiresAt: number }[]> {
  const candidates = new Map<string, number>();
  let cursor: Record<string, AttributeValue> | undefined;
  let scanned = 0;
  do {
    const page = await db.send(
      new QueryCommand({
        TableName: sharingTable,
        KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
        FilterExpression: "ttlExpiresAt > :now",
        ExpressionAttributeValues: {
          ":pk": S("USER#" + subject),
          ":prefix": S("LINK#"),
          ":now": N(now),
        },
        ConsistentRead: true,
        ExclusiveStartKey: cursor,
        Limit: Math.min(100, MAX_SCANNED_SHARE_LINK_ROWS - scanned),
      }),
    );
    // PERF-12: Count ScannedCount (pre-filter rows read) so expired link tombstones
    // cannot cause unbounded RCU consumption under FilterExpression.
    scanned += page.ScannedCount ?? (page.Items?.length ?? 0);
    for (const row of page.Items ?? []) {
      const pk = row.sk?.S;
      const expiresAt = Number(row.ttlExpiresAt?.N);
      if (pk && /^LINK#[0-9a-f]{64}$/.test(pk) && expiresAt > now) {
        candidates.set(pk, expiresAt);
      }
    }
    cursor = page.LastEvaluatedKey;
  } while (cursor && scanned < MAX_SCANNED_SHARE_LINK_ROWS);

  const pks = [...candidates.keys()];
  const active: { linkId: string; expiresAt: number }[] = [];
  for (let i = 0; i < pks.length; i += 100) {
    let keys: Record<string, AttributeValue>[] = pks
      .slice(i, i + 100)
      .map((pk) => ({ pk: S(pk), sk: S("CONTENT") }));
    for (let attempt = 0; attempt < 4 && keys.length > 0; attempt += 1) {
      if (attempt > 0) {
        await new Promise((resolve) => setTimeout(resolve, 25 * attempt));
      }
      const res = await db.send(
        new BatchGetItemCommand({
          RequestItems: {
            [sharingTable]: {
              Keys: keys,
              ProjectionExpression: "pk",
              ConsistentRead: true,
            },
          },
        }),
      );
      for (const item of res.Responses?.[sharingTable] ?? []) {
        const pk = item.pk?.S;
        const expiresAt = pk ? candidates.get(pk) : undefined;
        if (pk && expiresAt !== undefined) {
          active.push({ linkId: pk.slice(5), expiresAt });
        }
      }
      keys = res.UnprocessedKeys?.[sharingTable]?.Keys ?? [];
    }
    if (keys.length > 0) {
      throw new Error("Unprocessed share link keys after retries");
    }
  }
  return active.sort((a, b) => b.expiresAt - a.expiresAt);
}

  if (ctx.route.name === "sharingCreateLink") {
    const activeLinks = await listActiveShareLinks(
      ctx.db,
      sharingTable,
      ctx.subject,
      ctx.now,
    );
    if (activeLinks.length >= MAX_ACTIVE_SHARE_LINKS) {
      return reply(429, { error: "share_link_limit_reached" });
    }
    const token = randomBytes(32).toString("base64url");
    const digest = createHash("sha256").update(token).digest("hex");
    const ttlExpiresAt = N(ctx.now + 86400);
    // SEC-23: Atomically throttle link creation in the same transaction to prevent
    // concurrent burst creation bypassing the active link cap.
    const linkWindowSec = 900;
    const linkBucket = Math.floor(ctx.now / linkWindowSec);
    try {
      await transactWriteWithConflictRetry(ctx.db, [
        ...ctx.baseTx,
        {
          Update: {
            TableName: ctx.accessTable,
            Key: {
              subject: S(ctx.subject),
              recordId: S(`rate#share-link#${linkBucket}`),
            },
            ConditionExpression:
              "attribute_not_exists(attempts) OR attempts < :limit",
            UpdateExpression:
              "SET attempts = if_not_exists(attempts, :zero) + :one, expiresAt = :exp",
            ExpressionAttributeValues: {
              ":limit": N(20),
              ":zero": N(0),
              ":one": N(1),
              ":exp": N((linkBucket + 2) * linkWindowSec),
            },
          },
        },
        {
          Put: {
            TableName: sharingTable,
            ConditionExpression: "attribute_not_exists(pk)",
            Item: {
              pk: S("LINK#" + digest),
              sk: S("CONTENT"),
              ttlExpiresAt,
              ciphertext: S(ctx.route.payload.ciphertext),
              iv: S(ctx.route.payload.iv),
            },
          },
        },
        {
          Put: {
            TableName: sharingTable,
            Item: {
              pk: S("USER#" + ctx.subject),
              sk: S("LINK#" + digest),
              ttlExpiresAt,
            },
          },
        },
      ]);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        return reply(429, { error: "share_link_limit_reached" });
      }
      throw err;
    }
    return reply(201, { token, linkId: digest, expiresAt: ctx.now + 86400 });
  }

  if (ctx.route.name === "sharingListLinks") {
    await transactWriteWithConflictRetry(ctx.db, ctx.baseTx);
    const links = await listActiveShareLinks(
      ctx.db,
      sharingTable,
      ctx.subject,
      ctx.now,
    );
    return reply(200, { links });
  }

  if (ctx.route.name === "sharingRevokeLink") {
    const linkKey = "LINK#" + ctx.route.payload.linkId;
    const Key = { pk: S("USER#" + ctx.subject), sk: S(linkKey) };
    try {
      await transactWriteWithConflictRetry(ctx.db, [
          ...ctx.baseTx,
          { Delete: { TableName: sharingTable, Key, ConditionExpression: "attribute_exists(sk)" } },
          { Delete: { TableName: sharingTable, Key: { pk: S(linkKey), sk: S("CONTENT") } } },
      ]);
      return reply(200, { revoked: true });
    } catch (error) {
      if (error instanceof TransactionCanceledException &&
          error.CancellationReasons?.[ctx.baseTx.length]?.Code === "ConditionalCheckFailed" &&
          !isBaseAuthCancellation(error, ctx.baseTx.length)) {
        return reply(404, { error: "link_unavailable" });
      }
      throw error;
    }
  }

  if (ctx.route.name === "sharingGetIdentity") {
    await transactWriteWithConflictRetry(ctx.db, ctx.baseTx);
    const { Item } = await ctx.db.send(
      new GetItemCommand({
        TableName: sharingTable,
        Key: { pk: S("USER#" + ctx.subject), sk: S("IDENTITY") },
        ConsistentRead: true,
      }),
    );
    if (!Item || !Item.publicBundle?.S || !Item.encryptedKeyring?.S) {
      return reply(404, { error: "sharing_identity_not_found" });
    }
    return reply(200, {
      publicBundle: JSON.parse(Item.publicBundle.S) as SharingPublicKeyBundleV1,
      encryptedKeyring: JSON.parse(
        Item.encryptedKeyring.S,
      ) as SharingKeyringEnvelopeV1,
    });
  }

  if (ctx.route.name === "sharingPutIdentity") {
    let verifiedBundle: SharingPublicKeyBundleV1;
    try {
      verifiedBundle = await verifySharingPublicKeyBundle(
        ctx.route.payload.publicBundle,
      );
    } catch {
      return reply(400, { error: "invalid_sharing_bundle" });
    }
    if (
      verifiedBundle.subject !== ctx.subject ||
      verifiedBundle.issuer !== ctx.issuer
    ) {
      return reply(403, { error: "forbidden" });
    }
    if (ctx.route.payload.encryptedKeyring.vaultKeyVersion !== ctx.vault.keyVersion) {
      return reply(409, { error: "vault_key_changed" });
    }

    const { Item: existing } = await ctx.db.send(
      new GetItemCommand({
        TableName: sharingTable,
        Key: { pk: S("USER#" + ctx.subject), sk: S("IDENTITY") },
        ConsistentRead: true,
      }),
    );
    const prevKeyVer = existing ? Number(existing.keyVersion?.N ?? 0) : 0;
    // Allow initial enrollment (1), identity rotation (prev + 1), or vault-key rewrap (prev).
    if (
      prevKeyVer === 0
        ? verifiedBundle.keyVersion !== 1
        : verifiedBundle.keyVersion !== prevKeyVer &&
          verifiedBundle.keyVersion !== prevKeyVer + 1
    ) {
      return reply(409, { error: "sharing_key_version_conflict" });
    }

    let bundleToStore: SharingPublicKeyBundleV1 = {
      ...verifiedBundle,
      updatedAt: nowIso,
    };
    if (prevKeyVer > 0 && verifiedBundle.keyVersion === prevKeyVer) {
      if (!existing?.publicBundle?.S) {
        return reply(409, { error: "sharing_key_version_conflict" });
      }
      const existingBundle = JSON.parse(
        existing.publicBundle.S,
      ) as SharingPublicKeyBundleV1;
      if (
        JSON.stringify(existingBundle.encryptionPublicKey) !==
          JSON.stringify(verifiedBundle.encryptionPublicKey) ||
        JSON.stringify(existingBundle.signingPublicKey) !==
          JSON.stringify(verifiedBundle.signingPublicKey)
      ) {
        return reply(409, { error: "sharing_key_version_conflict" });
      }
      bundleToStore = existingBundle;
    }

    const responseBody = {
      publicBundle: bundleToStore,
      encryptedKeyring: ctx.route.payload.encryptedKeyring,
    };

    const tx: TransactWriteItem[] = [
      ...ctx.baseTx,
      {
        Put: {
          TableName: sharingTable,
          Item: {
            pk: S("USER#" + ctx.subject),
            sk: S("IDENTITY"),
            keyVersion: N(verifiedBundle.keyVersion),
            publicBundle: S(JSON.stringify(bundleToStore)),
            encryptedKeyring: S(
              JSON.stringify(ctx.route.payload.encryptedKeyring),
            ),
            updatedAt: S(nowIso),
          },
          ...(prevKeyVer === 0
            ? { ConditionExpression: "attribute_not_exists(sk)" }
            : {
                ConditionExpression: "keyVersion = :prevVer",
                ExpressionAttributeValues: { ":prevVer": N(prevKeyVer) },
              }),
        },
      },
      ...(verifiedBundle.keyVersion > prevKeyVer
        ? [
            {
              Put: {
                TableName: sharingTable,
                Item: {
                  pk: S("USER#" + ctx.subject),
                  sk: S("IDENTITY#v" + verifiedBundle.keyVersion),
                  keyVersion: N(verifiedBundle.keyVersion),
                  publicBundle: S(JSON.stringify(bundleToStore)),
                  createdAt: S(nowIso),
                },
                ConditionExpression: "attribute_not_exists(sk)",
              },
            } satisfies TransactWriteItem,
          ]
        : []),
      {
        Put: {
          TableName: ctx.accessTable,
          Item: {
            ...owner,
            recordId: S(ctx.idemRecordId!),
            fingerprint: S(ctx.reqFingerprint),
            responseStatus: N(200),
            responseBody: S(JSON.stringify(responseBody)),
            expiresAt: N(ctx.now + IDEMPOTENCY_RETENTION_SECONDS),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      },
    ];

    try {
      await transactWriteWithConflictRetry(ctx.db, tx);
      return reply(200, responseBody);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        return reply(409, { error: "sharing_key_version_conflict" });
      }
      throw err;
    }
  }

  if (ctx.route.name === "sharingLookupRecipient") {
    // Enforce per-caller lookup rate limit + consume DPoP proof.
    const bucket = Math.floor(ctx.now / LOOKUP_WINDOW_SECONDS);
    const rateRecordId = `rate#share-lookup#${bucket}`;
    try {
      await transactWriteWithConflictRetry(ctx.db, [
            ...ctx.baseTx,
            {
              Update: {
                TableName: ctx.accessTable,
                Key: { ...owner, recordId: S(rateRecordId) },
                ConditionExpression:
                  "attribute_not_exists(attempts) OR attempts < :limit",
                UpdateExpression:
                  "SET attempts = if_not_exists(attempts, :zero) + :one, expiresAt = :exp",
                ExpressionAttributeValues: {
                  ":limit": N(LOOKUP_MAX_PER_WINDOW),
                  ":zero": N(0),
                  ":one": N(1),
                  ":exp": N((bucket + 2) * LOOKUP_WINDOW_SECONDS),
                },
              },
            },
      ]);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        return reply(429, { error: "rate_limited" });
      }
      throw err;
    }

    const resolved = await resolveCognitoUserByUsername(
      userPoolId,
      ctx.route.payload.email,
    );
    if (!resolved || resolved.subject === ctx.subject) {
      return reply(404, { error: "recipient_sharing_unavailable" });
    }

    const { Item: targetIdentity } = await ctx.db.send(
      new GetItemCommand({
        TableName: sharingTable,
        Key: { pk: S("USER#" + resolved.subject), sk: S("IDENTITY") },
        ConsistentRead: true,
        ProjectionExpression: "publicBundle",
      }),
    );
    if (!targetIdentity?.publicBundle?.S) {
      return reply(404, { error: "recipient_sharing_unavailable" });
    }
    return reply(200, {
      email: resolved.email,
      publicBundle: JSON.parse(
        targetIdentity.publicBundle.S,
      ) as SharingPublicKeyBundleV1,
    });
  }

  if (ctx.route.name === "sharingListShares") {
    await transactWriteWithConflictRetry(ctx.db, ctx.baseTx);
    const callerEmail = await resolveCachedParticipantEmail(
      userPoolId,
      ctx.subject,
    );
    const [directIncomingIds, emailInviteIds, outgoingIds] = await Promise.all([
      queryShareEdgeIds(ctx.db, sharingTable, ctx.subject, "INCOMING#"),
      callerEmail
        ? queryEmailInviteShareIds(ctx.db, sharingTable, callerEmail)
        : Promise.resolve([]),
      queryShareEdgeIds(ctx.db, sharingTable, ctx.subject, "OUTGOING#"),
    ]);
    const incomingIds = [...new Set([...directIncomingIds, ...emailInviteIds])];
    const allIds = [...new Set([...incomingIds, ...outgoingIds])];
    const shareMap = await batchGetShareMetadata(ctx.db, sharingTable, allIds);

    // Discover co-participants (other recipients sharing the same sourceItemId
    // from the same owner) so accepted recipients—especially Full access co-owners—
    // can see everyone who currently has access to the item.
    const coOwnerLookupSubjects = new Set<string>();
    const activeIncomingGroups = new Set<string>();
    for (const id of incomingIds) {
      const s = shareMap.get(id);
      if (
        s &&
        s.status === "accepted" &&
        s.sourceItemId &&
        (s.expiresAt === undefined || s.expiresAt > ctx.now)
      ) {
        activeIncomingGroups.add(`${s.ownerSubject}#${s.sourceItemId}`);
        coOwnerLookupSubjects.add(s.ownerSubject);
      }
    }
    const siblingShareIds = new Set<string>();
    const ownerSubjectsList = [...coOwnerLookupSubjects].slice(0, 20);
    if (ownerSubjectsList.length > 0) {
      const ownerOutgoingLists = await Promise.all(
        ownerSubjectsList.map((ownerSub) =>
          queryShareEdgeIds(ctx.db, sharingTable, ownerSub, "OUTGOING#").catch(
            () => [],
          ),
        ),
      );
      for (const list of ownerOutgoingLists) {
        for (const sid of list) {
          if (!shareMap.has(sid)) siblingShareIds.add(sid);
        }
      }
    }
    // PERF-4: Fetch lightweight projected sibling summaries (omitting up to 160 KB
    // encryptedItem payloads) and keep them isolated from caller's own shareMap so
    // unrelated shares never trigger Cognito AdminGetUser lookups.
    const siblingSummaries = new Map<string, ShareSiblingSummary>();
    if (siblingShareIds.size > 0) {
      const extraMap = await batchGetShareSiblingSummaries(
        ctx.db,
        sharingTable,
        [...siblingShareIds],
      );
      for (const [sid, summary] of extraMap) {
        siblingSummaries.set(sid, summary);
      }
    }

    const groupSiblings = new Map<string, ShareSiblingSummary[]>();
    if (activeIncomingGroups.size > 0) {
      const considerSibling = (s: ShareSiblingSummary) => {
        if (!s.sourceItemId) return;
        const gKey = `${s.ownerSubject}#${s.sourceItemId}`;
        if (!activeIncomingGroups.has(gKey)) return;
        const expired = s.expiresAt !== undefined && s.expiresAt <= ctx.now;
        if (expired || (s.status !== "accepted" && s.status !== "pending")) {
          return;
        }
        const bucket = groupSiblings.get(gKey) ?? [];
        bucket.push(s);
        groupSiblings.set(gKey, bucket);
      };
      for (const s of shareMap.values()) {
        considerSibling(s);
      }
      for (const s of siblingSummaries.values()) {
        considerSibling(s);
      }
    }

    const participantSubjects = new Set<string>();
    for (const share of shareMap.values()) {
      participantSubjects.add(share.ownerSubject);
      if (!share.recipientSubject.startsWith("pending:")) {
        participantSubjects.add(share.recipientSubject);
      }
    }
    for (const bucket of groupSiblings.values()) {
      for (const sib of bucket) {
        if (!sib.recipientEmail && !sib.recipientSubject.startsWith("pending:")) {
          participantSubjects.add(sib.recipientSubject);
        }
      }
    }
    participantSubjects.delete(ctx.subject);

    const emailBySubject = new Map<string, string>();
    const participants = [...participantSubjects];
    for (let i = 0; i < participants.length; i += COGNITO_LOOKUP_CONCURRENCY) {
      const chunk = participants.slice(i, i + COGNITO_LOOKUP_CONCURRENCY);
      await Promise.all(
        chunk.map(async (sub) => {
          const email = await resolveCachedParticipantEmail(userPoolId, sub);
          if (email) emailBySubject.set(sub, email);
        }),
      );
    }

    const incomingRank = (status: string, expired: boolean) =>
      status === "accepted" && !expired
        ? 0
        : status === "pending" && !expired
          ? 1
          : 2;

    const incomingRaw = incomingIds
      .map((id) => shareMap.get(id))
      .filter((s): s is NonNullable<typeof s> => Boolean(s))
      .map((share) => {
        const expired =
          share.expiresAt !== undefined && share.expiresAt <= ctx.now;
        const inactive =
          share.status === "revoked" ||
          share.status === "declined" ||
          expired;
        return {
          rank: incomingRank(share.status, expired),
          item: {
            shareId: share.shareId,
            ownerSubject: share.ownerSubject,
            ownerEmail:
              emailBySubject.get(share.ownerSubject) ?? "PassLuma user",
            recipientSubject: share.recipientSubject,
            ...(share.recipientEmail
              ? { recipientEmail: share.recipientEmail }
              : {}),
            ...(share.inviteMode ? { inviteMode: share.inviteMode } : {}),
            ...(share.itemLabel ? { itemLabel: share.itemLabel } : {}),
            ...(share.itemType ? { itemType: share.itemType } : {}),
            ...(!inactive && share.sourceItemId
              ? (() => {
                  const siblings = (
                    groupSiblings.get(
                      `${share.ownerSubject}#${share.sourceItemId}`,
                    ) ?? []
                  )
                    .filter((sib) => sib.shareId !== share.shareId)
                    .map((sib) => ({
                      shareId: sib.shareId,
                      subject: sib.recipientSubject,
                      email:
                        sib.recipientEmail ??
                        emailBySubject.get(sib.recipientSubject) ??
                        "PassLuma user",
                      permission: sib.permission,
                      status: sib.status,
                    }));
                  return siblings.length > 0
                    ? { coParticipants: siblings }
                    : {};
                })()
              : {}),
            status: share.status,
            expired,
            permission: share.permission,
            ...(share.expiresAt !== undefined
              ? { expiresAt: share.expiresAt }
              : {}),
            shareKeyVersion: share.shareKeyVersion,
            itemRevision: share.itemRevision,
            ...(!inactive && (share.recipientWrappedKey || share.inviteWrappedKey)
              ? {
                  encryptedItem: share.encryptedItem,
                  ...(share.recipientWrappedKey
                    ? { recipientWrappedKey: share.recipientWrappedKey }
                    : {}),
                  ...(share.inviteWrappedKey
                    ? { inviteWrappedKey: share.inviteWrappedKey }
                    : {}),
                }
              : {}),
            ...(share.manifestRecipientSubject
              ? { manifestRecipientSubject: share.manifestRecipientSubject }
              : {}),
            ...(share.manifestRecipientEncryptionThumbprint
              ? {
                  manifestRecipientEncryptionThumbprint:
                    share.manifestRecipientEncryptionThumbprint,
                }
              : {}),
            recipientKeyVersion: share.recipientKeyVersion,
            recipientEncryptionThumbprint: share.recipientEncryptionThumbprint,
            ownerSigningPublicKey: share.ownerSigningPublicKey,
            ...(share.recipientSigningPublicKey
              ? { recipientSigningPublicKey: share.recipientSigningPublicKey }
              : {}),
            authorSubject: share.authorSubject,
            signature: share.signature,
            createdAt: share.createdAt,
            updatedAt: share.updatedAt,
            ...(share.respondedAt ? { respondedAt: share.respondedAt } : {}),
            ...(share.revokedAt ? { revokedAt: share.revokedAt } : {}),
          },
        };
      })
      .sort((a, b) => a.rank - b.rank);

    const outgoing = outgoingIds
      .map((id) => shareMap.get(id))
      .filter((s): s is NonNullable<typeof s> => Boolean(s))
      .map((share) => ({
        ...share,
        recipientEmail:
          share.recipientEmail ??
          emailBySubject.get(share.recipientSubject) ??
          "PassLuma user",
        expired: share.expiresAt !== undefined && share.expiresAt <= ctx.now,
      }));

    // Keep synchronous Lambda response safely below the 6 MB payload ceiling so
    // large pending invites can never cause a permanent 502 on GET /sharing/shares.
    let usedBytes = Buffer.byteLength(JSON.stringify(outgoing), "utf8") + 64;
    const incoming: Array<(typeof incomingRaw)[number]["item"]> = [];
    for (const { item } of incomingRaw) {
      let candidate = item;
      let size = Buffer.byteLength(JSON.stringify(candidate), "utf8") + 2;
      if (
        usedBytes + size > MAX_SHARES_RESPONSE_BYTES &&
        candidate.status === "pending" &&
        "encryptedItem" in candidate
      ) {
        const { encryptedItem: _omitted, ...trimmed } = candidate;
        void _omitted;
        candidate = trimmed;
        size = Buffer.byteLength(JSON.stringify(candidate), "utf8") + 2;
      }
      if (usedBytes + size > MAX_SHARES_RESPONSE_BYTES) break;
      usedBytes += size;
      incoming.push(candidate);
    }

    return reply(200, { incoming, outgoing });
  }

  if (ctx.route.name === "sharingCreateShare") {
    const { payload } = ctx.route;
    const isEmailInvite = payload.inviteMode === "email_invite";
    if (payload.recipientSubject === ctx.subject) {
      return reply(400, { error: "cannot_share_with_self" });
    }
    if (payload.expiresAt !== undefined && payload.expiresAt <= ctx.now) {
      return reply(400, { error: "share_already_expired" });
    }

    const senderEmail = await resolveCachedParticipantEmail(
      userPoolId,
      ctx.subject,
    );
    if (
      isEmailInvite &&
      payload.recipientEmail &&
      senderEmail &&
      payload.recipientEmail === senderEmail
    ) {
      return reply(400, { error: "cannot_share_with_self" });
    }

    // Verify sender's own active sharing identity matches ownerSigningPublicKey,
    // and (for direct shares) recipient has an active sharing identity.
    const [ownerIdRes, recipientIdRes] = await Promise.all([
      ctx.db.send(
        new GetItemCommand({
          TableName: sharingTable,
          Key: { pk: S("USER#" + ctx.subject), sk: S("IDENTITY") },
          ConsistentRead: true,
          ProjectionExpression: "publicBundle",
        }),
      ),
      isEmailInvite
        ? Promise.resolve({ Item: undefined })
        : ctx.db.send(
            new GetItemCommand({
              TableName: sharingTable,
              Key: { pk: S("USER#" + payload.recipientSubject), sk: S("IDENTITY") },
              ConsistentRead: true,
              ProjectionExpression: "publicBundle",
            }),
          ),
    ]);

    if (!ownerIdRes.Item?.publicBundle?.S) {
      return reply(400, { error: "sender_sharing_identity_missing" });
    }
    if (!isEmailInvite && !recipientIdRes.Item?.publicBundle?.S) {
      return reply(404, { error: "recipient_sharing_unavailable" });
    }
    const ownerBundle = JSON.parse(
      ownerIdRes.Item.publicBundle.S,
    ) as SharingPublicKeyBundleV1;
    if (
      JSON.stringify(ownerBundle.signingPublicKey) !==
      JSON.stringify(payload.ownerSigningPublicKey)
    ) {
      return reply(400, { error: "sender_signing_key_mismatch" });
    }

    const candidatePkg: EncryptedSharePackageV1 = {
      shareId: payload.shareId,
      ownerSubject: ctx.subject,
      recipientSubject: payload.recipientSubject,
      status: "pending",
      permission: payload.permission,
      ...(payload.expiresAt !== undefined
        ? { expiresAt: payload.expiresAt }
        : {}),
      shareKeyVersion: 1,
      itemRevision: 1,
      encryptedItem: payload.encryptedItem,
      ownerWrappedKey: payload.ownerWrappedKey,
      ...(payload.recipientWrappedKey
        ? { recipientWrappedKey: payload.recipientWrappedKey }
        : {}),
      ...(payload.inviteWrappedKey
        ? { inviteWrappedKey: payload.inviteWrappedKey }
        : {}),
      recipientKeyVersion: payload.recipientKeyVersion,
      recipientEncryptionThumbprint: payload.recipientEncryptionThumbprint,
      ownerSigningPublicKey: payload.ownerSigningPublicKey,
      authorSubject: ctx.subject,
      signature: payload.signature,
    };

    try {
      await verifySharePackageSignature(candidatePkg);
    } catch {
      return reply(400, { error: "invalid_share_signature" });
    }

    // Cap pending incoming shares per recipient so a hostile user cannot flood
    // another account's incoming edge list or push real shares past the listing cap.
    const recipientIncomingIds = isEmailInvite
      ? await queryEmailInviteShareIds(
          ctx.db,
          sharingTable,
          payload.recipientEmail!,
        )
      : await queryShareEdgeIds(
          ctx.db,
          sharingTable,
          payload.recipientSubject,
          "INCOMING#",
        );
    if (recipientIncomingIds.length >= MAX_LISTED_SHARE_EDGES) {
      return reply(429, { error: "recipient_pending_limit_reached" });
    }
    if (recipientIncomingIds.length >= MAX_PENDING_INCOMING_SHARES) {
      const existingIncoming = await batchGetShareMetadata(
        ctx.db,
        sharingTable,
        recipientIncomingIds,
      );
      let pendingCount = 0;
      for (const share of existingIncoming.values()) {
        if (
          share.status === "pending" &&
          (share.expiresAt === undefined || share.expiresAt > ctx.now)
        ) {
          pendingCount++;
        }
      }
      if (pendingCount >= MAX_PENDING_INCOMING_SHARES) {
        return reply(429, { error: "recipient_pending_limit_reached" });
      }
    }

    let replacedOwnerShare:
      | ReturnType<typeof deserializeShareItem>
      | undefined;
    if (payload.replaceOwnerShareId) {
      const { Item: origItem } = await ctx.db.send(
        new GetItemCommand({
          TableName: sharingTable,
          Key: { pk: S("SHARE#" + payload.replaceOwnerShareId), sk: S("META") },
          ConsistentRead: true,
        }),
      );
      if (!origItem) {
        return reply(404, { error: "share_not_found" });
      }
      const orig = deserializeShareItem(origItem);
      const origExpired =
        orig.expiresAt !== undefined && orig.expiresAt <= ctx.now;
      if (
        orig.recipientSubject !== ctx.subject ||
        orig.ownerSubject !== payload.recipientSubject ||
        orig.status !== "accepted" ||
        orig.permission !== "full" ||
        origExpired
      ) {
        return reply(403, { error: "forbidden" });
      }
      replacedOwnerShare = orig;
    }

    const createBucket = Math.floor(ctx.now / CREATE_SHARE_WINDOW_SECONDS);
    const createRateRecordId = `rate#share-create#${createBucket}`;

    // SEC-7: In direct mode, never trust client-supplied recipientEmail; always
    // resolve the verified email strictly from Cognito for payload.recipientSubject.
    const resolvedRecipientEmail = isEmailInvite
      ? payload.recipientEmail!
      : ((await resolveCachedParticipantEmail(
          userPoolId,
          payload.recipientSubject,
        )) ?? undefined);

    const initialShareStatus: ShareStatus = replacedOwnerShare
      ? "accepted"
      : "pending";

    const responseBody = {
      shareId: payload.shareId,
      status: initialShareStatus,
      createdAt: nowIso,
      inviteMode: isEmailInvite ? "email_invite" : "direct",
    };

    const incomingEdgePut: TransactWriteItem = isEmailInvite
      ? {
          Put: {
            TableName: sharingTable,
            Item: {
              pk: S("EMAIL_INVITE#" + emailHashHex(payload.recipientEmail!)),
              sk: S("SHARE#" + payload.shareId),
              shareId: S(payload.shareId),
              createdAt: S(nowIso),
            },
            ConditionExpression: "attribute_not_exists(sk)",
          },
        }
      : {
          Put: {
            TableName: sharingTable,
            Item: {
              pk: S("USER#" + payload.recipientSubject),
              sk: S("INCOMING#" + payload.shareId),
              shareId: S(payload.shareId),
              createdAt: S(nowIso),
            },
            ConditionExpression: "attribute_not_exists(sk)",
          },
        };

    const tx: TransactWriteItem[] = [
      ...ctx.baseTx,
      {
        Update: {
          TableName: ctx.accessTable,
          Key: { ...owner, recordId: S(createRateRecordId) },
          ConditionExpression:
            "attribute_not_exists(attempts) OR attempts < :limit",
          UpdateExpression:
            "SET attempts = if_not_exists(attempts, :zero) + :one, expiresAt = :exp",
          ExpressionAttributeValues: {
            ":limit": N(CREATE_SHARE_MAX_PER_WINDOW),
            ":zero": N(0),
            ":one": N(1),
            ":exp": N((createBucket + 2) * CREATE_SHARE_WINDOW_SECONDS),
          },
        },
      },
      {
        Put: {
          TableName: sharingTable,
          Item: {
            pk: S("SHARE#" + payload.shareId),
            sk: S("META"),
            shareId: S(payload.shareId),
            ownerSubject: S(ctx.subject),
            recipientSubject: S(payload.recipientSubject),
            ...(resolvedRecipientEmail
              ? { recipientEmail: S(resolvedRecipientEmail) }
              : {}),
            ...(isEmailInvite ? { inviteMode: S("email_invite") } : {}),
            ...(payload.itemType ? { itemType: S(payload.itemType) } : {}),
            ...(payload.sourceVaultId
              ? { sourceVaultId: S(payload.sourceVaultId) }
              : {}),
            ...(payload.sourceItemId
              ? { sourceItemId: S(payload.sourceItemId) }
              : {}),
            status: S(initialShareStatus),
            ...(replacedOwnerShare ? { respondedAt: S(nowIso) } : {}),
            permission: S(payload.permission),
            ...(payload.expiresAt !== undefined
              ? { expiresAt: N(payload.expiresAt) }
              : {}),
            shareKeyVersion: N(1),
            itemRevision: N(1),
            encryptedItem: S(JSON.stringify(payload.encryptedItem)),
            ownerWrappedKey: S(JSON.stringify(payload.ownerWrappedKey)),
            ...(payload.recipientWrappedKey
              ? {
                  recipientWrappedKey: S(
                    JSON.stringify(payload.recipientWrappedKey),
                  ),
                }
              : {}),
            ...(payload.inviteWrappedKey
              ? {
                  inviteWrappedKey: S(JSON.stringify(payload.inviteWrappedKey)),
                }
              : {}),
            ...(isEmailInvite
              ? {
                  manifestRecipientSubject: S(payload.recipientSubject),
                  manifestRecipientEncryptionThumbprint: S(
                    payload.recipientEncryptionThumbprint,
                  ),
                }
              : {}),
            recipientKeyVersion: N(payload.recipientKeyVersion),
            recipientEncryptionThumbprint: S(
              payload.recipientEncryptionThumbprint,
            ),
            ownerSigningPublicKey: S(
              JSON.stringify(payload.ownerSigningPublicKey),
            ),
            ...(replacedOwnerShare
              ? {
                  recipientSigningPublicKey: S(
                    JSON.stringify(replacedOwnerShare.ownerSigningPublicKey),
                  ),
                }
              : {}),
            authorSubject: S(ctx.subject),
            signature: S(payload.signature),
            createdAt: S(nowIso),
            updatedAt: S(nowIso),
          },
          ConditionExpression: "attribute_not_exists(sk)",
        },
      },
      {
        Put: {
          TableName: sharingTable,
          Item: {
            pk: S("USER#" + ctx.subject),
            sk: S("OUTGOING#" + payload.shareId),
            shareId: S(payload.shareId),
            createdAt: S(nowIso),
          },
          ConditionExpression: "attribute_not_exists(sk)",
        },
      },
      incomingEdgePut,
      historyEventPut(sharingTable, payload.shareId, nowIso, "invited", ctx.subject, {
        permission: payload.permission,
        ...(payload.expiresAt !== undefined
          ? { expiresAt: payload.expiresAt }
          : {}),
        shareKeyVersion: 1,
        itemRevision: 1,
      }),
      ...(replacedOwnerShare
        ? [
            {
              Update: {
                TableName: sharingTable,
                Key: {
                  pk: S("SHARE#" + replacedOwnerShare.shareId),
                  sk: S("META"),
                },
                ConditionExpression:
                  "attribute_exists(sk) AND #status = :accepted AND #perm = :full",
                UpdateExpression:
                  "SET #status = :revoked, ownerRevoked = :true, revokedAt = :nowIso, updatedAt = :nowIso REMOVE ownerWrappedKey, recipientWrappedKey, inviteWrappedKey",
                ExpressionAttributeNames: {
                  "#status": "status",
                  "#perm": "permission",
                },
                ExpressionAttributeValues: {
                  ":accepted": S("accepted"),
                  ":full": S("full"),
                  ":revoked": S("revoked"),
                  ":true": { BOOL: true },
                  ":nowIso": S(nowIso),
                },
              },
            } satisfies TransactWriteItem,
            historyEventPut(
              sharingTable,
              replacedOwnerShare.shareId,
              nowIso,
              "revoked",
              ctx.subject,
            ),
            {
              Update: {
                TableName: sharingTable,
                Key: {
                  pk: S("USER#" + replacedOwnerShare.ownerSubject),
                  sk: S("OUTGOING#" + replacedOwnerShare.shareId),
                },
                UpdateExpression: "SET ttlExpiresAt = :edgeTtl",
                ExpressionAttributeValues: {
                  ":edgeTtl": N(ctx.now + REVOKED_EDGE_TTL_SECONDS),
                },
              },
            } satisfies TransactWriteItem,
            {
              Update: {
                TableName: sharingTable,
                Key: {
                  pk: S("USER#" + ctx.subject),
                  sk: S("INCOMING#" + replacedOwnerShare.shareId),
                },
                UpdateExpression: "SET ttlExpiresAt = :edgeTtl",
                ExpressionAttributeValues: {
                  ":edgeTtl": N(ctx.now + REVOKED_EDGE_TTL_SECONDS),
                },
              },
            } satisfies TransactWriteItem,
          ]
        : []),
      {
        Put: {
          TableName: ctx.accessTable,
          Item: {
            ...owner,
            recordId: S(ctx.idemRecordId!),
            fingerprint: S(ctx.reqFingerprint),
            responseStatus: N(201),
            responseBody: S(JSON.stringify(responseBody)),
            expiresAt: N(ctx.now + IDEMPOTENCY_RETENTION_SECONDS),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      },
    ];

    try {
      await transactWriteWithConflictRetry(ctx.db, tx);
      // Automatically send PassLuma invitation email from passluma.com (best-effort, zero-knowledge, rate-limited)
      const inviteEmailPromise =
        !replacedOwnerShare && senderEmail && resolvedRecipientEmail
          ? (async () => {
              const allowed = await tryConsumeShareEmailRateLimits(
                ctx.db,
                ctx.accessTable,
                {
                  senderSubject: ctx.subject,
                  shareId: payload.shareId,
                  recipientEmail: resolvedRecipientEmail,
                  now: ctx.now,
                  isResend: false,
                },
              );
              if (!allowed) return;
              await sendShareInviteEmail({
                senderEmail,
                recipientEmail: resolvedRecipientEmail,
                shareId: payload.shareId,
                ...(payload.itemType ? { itemType: payload.itemType } : {}),
              });
            })()
          : Promise.resolve();
      const nudgeTargetSub = isEmailInvite
        ? (
            await resolveCognitoUserByUsername(
              userPoolId,
              payload.recipientEmail!,
            ).catch(() => null)
          )?.subject
        : payload.recipientSubject;
      await Promise.allSettled([
        inviteEmailPromise,
        notifyShareParticipants(ctx.db, [ctx.subject, nudgeTargetSub]),
      ]);
      return reply(201, responseBody);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        if (
          err.CancellationReasons?.[ctx.baseTx.length]?.Code ===
          "ConditionalCheckFailed"
        ) {
          return reply(429, { error: "rate_limited" });
        }
        return reply(409, { error: "share_already_exists" });
      }
      throw err;
    }
  }

  if (ctx.route.name === "sharingRespond") {
    const {
      shareId,
      decision,
      recipientWrappedKey,
      recipientKeyVersion,
      recipientEncryptionThumbprint,
    } = ctx.route.payload;
    const [shareRes, recipientIdentityRes] = await Promise.all([
      ctx.db.send(
        new GetItemCommand({
          TableName: sharingTable,
          Key: { pk: S("SHARE#" + shareId), sk: S("META") },
          ConsistentRead: true,
        }),
      ),
      decision === "accept"
        ? ctx.db.send(
            new GetItemCommand({
              TableName: sharingTable,
              Key: { pk: S("USER#" + ctx.subject), sk: S("IDENTITY") },
              ConsistentRead: true,
              ProjectionExpression: "publicBundle",
            }),
          )
        : Promise.resolve({ Item: undefined }),
    ]);

    if (!shareRes.Item) {
      return reply(404, { error: "share_not_found" });
    }
    const share = deserializeShareItem(shareRes.Item);
    const isPendingEmailInvite = share.recipientSubject.startsWith("pending:");
    const isCompletingAcceptedEmailInviteClaim =
      decision === "accept" &&
      !isPendingEmailInvite &&
      share.recipientSubject === ctx.subject &&
      share.status === "accepted" &&
      !share.recipientWrappedKey &&
      Boolean(share.inviteWrappedKey) &&
      Boolean(recipientWrappedKey);
    let matchedPendingEmail: string | undefined;
    if (isPendingEmailInvite) {
      const callerEmail = await resolveCachedParticipantEmail(
        userPoolId,
        ctx.subject,
      );
      if (
        !callerEmail ||
        pendingSubjectForEmail(callerEmail) !== share.recipientSubject
      ) {
        return reply(403, { error: "forbidden" });
      }
      matchedPendingEmail = callerEmail;
    } else if (share.recipientSubject !== ctx.subject) {
      return reply(403, { error: "forbidden" });
    }
    if (share.status !== "pending" && !isCompletingAcceptedEmailInviteClaim) {
      return reply(409, { error: "share_not_pending" });
    }
    if (share.expiresAt !== undefined && share.expiresAt <= ctx.now) {
      return reply(410, { error: "share_expired" });
    }

    let recipientSigningJwk: P256PublicKeyJwk | undefined;
    if (decision === "accept") {
      if (!recipientIdentityRes.Item?.publicBundle?.S) {
        return reply(400, { error: "recipient_sharing_identity_missing" });
      }
      const bundle = JSON.parse(
        recipientIdentityRes.Item.publicBundle.S,
      ) as SharingPublicKeyBundleV1;
      recipientSigningJwk = bundle.signingPublicKey;
    }

    const nextStatus: ShareStatus =
      decision === "accept" ? "accepted" : "declined";
    const awaitingSenderKey =
      decision === "accept" && isPendingEmailInvite && !recipientWrappedKey;
    const responseBody = {
      shareId,
      status: nextStatus,
      respondedAt: share.respondedAt ?? nowIso,
      ...(awaitingSenderKey ? { awaitingSenderKey: true } : {}),
    };

    const updateExpression = isCompletingAcceptedEmailInviteClaim
      ? "SET recipientWrappedKey = :rwk, recipientKeyVersion = :rkv, recipientEncryptionThumbprint = :rthumb, updatedAt = :nowIso, recipientSigningPublicKey = :sigKey REMOVE inviteWrappedKey"
      : decision === "accept"
        ? isPendingEmailInvite
          ? recipientWrappedKey
            ? "SET #status = :nextStatus, recipientSubject = :callerSub, recipientWrappedKey = :rwk, recipientKeyVersion = :rkv, recipientEncryptionThumbprint = :rthumb, respondedAt = :nowIso, updatedAt = :nowIso, recipientSigningPublicKey = :sigKey REMOVE inviteWrappedKey"
            : "SET #status = :nextStatus, recipientSubject = :callerSub, respondedAt = :nowIso, updatedAt = :nowIso, recipientSigningPublicKey = :sigKey"
          : "SET #status = :nextStatus, respondedAt = :nowIso, updatedAt = :nowIso, recipientSigningPublicKey = :sigKey"
        : isPendingEmailInvite
          ? "SET #status = :nextStatus, recipientSubject = :callerSub, respondedAt = :nowIso, updatedAt = :nowIso REMOVE recipientWrappedKey, inviteWrappedKey"
          : "SET #status = :nextStatus, respondedAt = :nowIso, updatedAt = :nowIso REMOVE recipientWrappedKey";

    const tx: TransactWriteItem[] = [
      ...ctx.baseTx,
      {
        Update: {
          TableName: sharingTable,
          Key: { pk: S("SHARE#" + shareId), sk: S("META") },
          ConditionExpression: isCompletingAcceptedEmailInviteClaim
            ? "recipientSubject = :expectedRecip AND #status = :accepted AND attribute_not_exists(recipientWrappedKey) AND (attribute_not_exists(expiresAt) OR expiresAt > :now)"
            : "recipientSubject = :expectedRecip AND #status = :pending AND (attribute_not_exists(expiresAt) OR expiresAt > :now)",
          UpdateExpression: updateExpression,
          ExpressionAttributeNames: { "#status": "status" },
          ExpressionAttributeValues: {
            ":expectedRecip": S(share.recipientSubject),
            ...(isCompletingAcceptedEmailInviteClaim
              ? { ":accepted": S("accepted") }
              : {
                  ":pending": S("pending"),
                  ":nextStatus": S(nextStatus),
                }),
            ":now": N(ctx.now),
            ":nowIso": S(nowIso),
            ...(isPendingEmailInvite ? { ":callerSub": S(ctx.subject) } : {}),
            ...((isPendingEmailInvite || isCompletingAcceptedEmailInviteClaim) &&
            decision === "accept" &&
            recipientWrappedKey
              ? {
                  ":rwk": S(JSON.stringify(recipientWrappedKey)),
                  ":rkv": N(recipientKeyVersion!),
                  ":rthumb": S(recipientEncryptionThumbprint!),
                }
              : {}),
            ...(recipientSigningJwk
              ? { ":sigKey": S(JSON.stringify(recipientSigningJwk)) }
              : {}),
          },
        },
      },
      historyEventPut(
        sharingTable,
        shareId,
        nowIso,
        decision === "accept" ? "accepted" : "declined",
        ctx.subject,
      ),
      ...(isPendingEmailInvite && matchedPendingEmail
        ? [
            {
              Delete: {
                TableName: sharingTable,
                Key: {
                  pk: S("EMAIL_INVITE#" + emailHashHex(matchedPendingEmail)),
                  sk: S("SHARE#" + shareId),
                },
              },
            } satisfies TransactWriteItem,
            ...(decision === "accept"
              ? [
                  {
                    Put: {
                      TableName: sharingTable,
                      Item: {
                        pk: S("USER#" + ctx.subject),
                        sk: S("INCOMING#" + shareId),
                        shareId: S(shareId),
                        createdAt: S(share.createdAt),
                      },
                    },
                  } satisfies TransactWriteItem,
                ]
              : []),
          ]
        : decision === "decline"
          ? [
              {
                Delete: {
                  TableName: sharingTable,
                  Key: {
                    pk: S("USER#" + ctx.subject),
                    sk: S("INCOMING#" + shareId),
                  },
                },
              } satisfies TransactWriteItem,
            ]
          : []),
      {
        Put: {
          TableName: ctx.accessTable,
          Item: {
            ...owner,
            recordId: S(ctx.idemRecordId!),
            fingerprint: S(ctx.reqFingerprint),
            responseStatus: N(200),
            responseBody: S(JSON.stringify(responseBody)),
            expiresAt: N(ctx.now + IDEMPOTENCY_RETENTION_SECONDS),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      },
    ];

    try {
      await transactWriteWithConflictRetry(ctx.db, tx);
      await notifyShareParticipants(ctx.db, [share.ownerSubject, ctx.subject]);
      return reply(200, responseBody);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        return reply(409, { error: "share_state_conflict" });
      }
      throw err;
    }
  }

  if (ctx.route.name === "sharingUpdateItem") {
    const { payload } = ctx.route;
    if (payload.authorSubject !== ctx.subject) {
      return reply(403, { error: "forbidden" });
    }
    const { Item } = await ctx.db.send(
      new GetItemCommand({
        TableName: sharingTable,
        Key: { pk: S("SHARE#" + payload.shareId), sk: S("META") },
        ConsistentRead: true,
      }),
    );
    if (!Item) {
      return reply(404, { error: "share_not_found" });
    }
    const share = deserializeShareItem(Item);
    const isOwner = ctx.subject === share.ownerSubject;
    const isRecipient = ctx.subject === share.recipientSubject;
    if (!isOwner && !isRecipient) {
      return reply(403, { error: "forbidden" });
    }
    if (share.status === "revoked" || share.status === "declined") {
      return reply(403, { error: "share_revoked" });
    }
    if (share.expiresAt !== undefined && share.expiresAt <= ctx.now) {
      return reply(410, { error: "share_expired" });
    }
    if (isRecipient) {
      if (share.status !== "accepted") {
        return reply(403, { error: "share_not_accepted" });
      }
      if (!sharePermissionAllowsEdit(share.permission)) {
        return reply(403, { error: "share_read_only" });
      }
    }
    if (
      share.itemRevision !== payload.expectedItemRevision ||
      share.shareKeyVersion !== payload.shareKeyVersion
    ) {
      return reply(409, { error: "share_revision_conflict" });
    }

    const candidate: EncryptedSharePackageV1 = {
      ...share,
      itemRevision: payload.itemRevision,
      encryptedItem: payload.encryptedItem,
      authorSubject: ctx.subject,
      signature: payload.signature,
    };
    try {
      await verifySharePackageSignature(candidate);
    } catch {
      return reply(400, { error: "invalid_share_signature" });
    }

    const responseBody = {
      shareId: payload.shareId,
      itemRevision: payload.itemRevision,
      updatedAt: nowIso,
    };

    const tx: TransactWriteItem[] = [
      ...ctx.baseTx,
      {
        Update: {
          TableName: sharingTable,
          Key: { pk: S("SHARE#" + payload.shareId), sk: S("META") },
          ConditionExpression:
            "itemRevision = :expectedRev AND shareKeyVersion = :kv AND (attribute_not_exists(expiresAt) OR expiresAt > :now) AND " +
            (isOwner
              ? "(#status = :pending OR #status = :accepted)"
              : "(#status = :accepted AND (#perm = :edit OR #perm = :full))"),
          UpdateExpression:
            "SET itemRevision = :nextRev, encryptedItem = :enc, authorSubject = :author, signature = :sig, updatedAt = :nowIso",
          ExpressionAttributeNames: {
            "#status": "status",
            ...(isRecipient ? { "#perm": "permission" } : {}),
          },
          ExpressionAttributeValues: {
            ":expectedRev": N(payload.expectedItemRevision),
            ":kv": N(payload.shareKeyVersion),
            ":now": N(ctx.now),
            ":accepted": S("accepted"),
            ...(isOwner
              ? { ":pending": S("pending") }
              : { ":edit": S("edit"), ":full": S("full") }),
            ":nextRev": N(payload.itemRevision),
            ":enc": S(JSON.stringify(payload.encryptedItem)),
            ":author": S(ctx.subject),
            ":sig": S(payload.signature),
            ":nowIso": S(nowIso),
          },
        },
      },
      historyEventPut(
        sharingTable,
        payload.shareId,
        nowIso,
        "item_updated",
        ctx.subject,
        {
          shareKeyVersion: payload.shareKeyVersion,
          itemRevision: payload.itemRevision,
        },
      ),
      {
        Put: {
          TableName: ctx.accessTable,
          Item: {
            ...owner,
            recordId: S(ctx.idemRecordId!),
            fingerprint: S(ctx.reqFingerprint),
            responseStatus: N(200),
            responseBody: S(JSON.stringify(responseBody)),
            expiresAt: N(ctx.now + IDEMPOTENCY_RETENTION_SECONDS),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      },
    ];

    try {
      await transactWriteWithConflictRetry(ctx.db, tx);
      await notifyShareParticipants(ctx.db, [
        share.ownerSubject,
        share.recipientSubject,
      ]);
      return reply(200, responseBody);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        return reply(409, { error: "share_revision_conflict" });
      }
      throw err;
    }
  }

  if (ctx.route.name === "sharingUpdateAccess") {
    const { payload } = ctx.route;
    const [{ Item }, { Item: ownerIdentity }] = await Promise.all([
      ctx.db.send(
        new GetItemCommand({
          TableName: sharingTable,
          Key: { pk: S("SHARE#" + payload.shareId), sk: S("META") },
          ConsistentRead: true,
        }),
      ),
      ctx.db.send(
        new GetItemCommand({
          TableName: sharingTable,
          Key: { pk: S("USER#" + ctx.subject), sk: S("IDENTITY") },
          ConsistentRead: true,
          ProjectionExpression: "publicBundle",
        }),
      ),
    ]);
    if (!Item) return reply(404, { error: "share_not_found" });
    const share = deserializeShareItem(Item);
    if (share.ownerSubject !== ctx.subject) {
      return reply(403, { error: "forbidden" });
    }
    if (!ownerIdentity?.publicBundle?.S) {
      return reply(400, { error: "sender_sharing_identity_missing" });
    }
    const ownerBundle = JSON.parse(
      ownerIdentity.publicBundle.S,
    ) as SharingPublicKeyBundleV1;
    if (
      JSON.stringify(ownerBundle.signingPublicKey) !==
      JSON.stringify(payload.ownerSigningPublicKey)
    ) {
      return reply(400, { error: "sender_signing_key_mismatch" });
    }
    if (share.status === "revoked" || share.status === "declined") {
      return reply(409, { error: "share_inactive" });
    }
    const expectedItemRevision = payload.itemRevision - 1;
    if (
      share.shareKeyVersion !== payload.expectedShareKeyVersion ||
      share.itemRevision !== expectedItemRevision
    ) {
      return reply(409, { error: "share_revision_conflict" });
    }
    if (payload.expiresAt !== undefined && payload.expiresAt <= ctx.now) {
      return reply(400, { error: "share_already_expired" });
    }

    const upgradingPendingInvite =
      share.recipientSubject.startsWith("pending:") &&
      Boolean(payload.recipientSubject) &&
      Boolean(payload.recipientWrappedKey);
    const rotatingPendingInviteInPlace =
      share.recipientSubject.startsWith("pending:") &&
      !upgradingPendingInvite &&
      !payload.recipientSubject &&
      !payload.recipientWrappedKey;
    const deliveringAcceptedInviteKey =
      !share.recipientSubject.startsWith("pending:") &&
      !share.recipientWrappedKey &&
      Boolean(payload.recipientWrappedKey);
    if (
      share.recipientSubject.startsWith("pending:") &&
      !rotatingPendingInviteInPlace &&
      !upgradingPendingInvite
    ) {
      return reply(400, { error: "invalid_request" });
    }
    if (
      !share.recipientSubject.startsWith("pending:") &&
      !payload.recipientWrappedKey
    ) {
      return reply(400, { error: "invalid_request" });
    }
    if (
      !share.recipientSubject.startsWith("pending:") &&
      payload.recipientSubject !== undefined &&
      payload.recipientSubject !== share.recipientSubject
    ) {
      return reply(403, { error: "recipient_email_mismatch" });
    }
    const nextRecipientSubject = upgradingPendingInvite
      ? payload.recipientSubject!
      : share.recipientSubject;
    if (upgradingPendingInvite && share.recipientEmail) {
      const upgradedEmail = await resolveCachedParticipantEmail(
        userPoolId,
        nextRecipientSubject,
      );
      if (!upgradedEmail || upgradedEmail !== share.recipientEmail) {
        return reply(403, { error: "recipient_email_mismatch" });
      }
    }

    const candidate: EncryptedSharePackageV1 = {
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      recipientSubject: nextRecipientSubject,
      status: share.status,
      permission: payload.permission,
      ...(payload.expiresAt !== undefined
        ? { expiresAt: payload.expiresAt }
        : {}),
      shareKeyVersion: payload.shareKeyVersion,
      itemRevision: payload.itemRevision,
      encryptedItem: payload.encryptedItem,
      ownerWrappedKey: payload.ownerWrappedKey,
      ...(payload.recipientWrappedKey
        ? { recipientWrappedKey: payload.recipientWrappedKey }
        : {}),
      ...(rotatingPendingInviteInPlace
        ? {
            ...(payload.inviteWrappedKey
              ? { inviteWrappedKey: payload.inviteWrappedKey }
              : {}),
            manifestRecipientSubject: share.recipientSubject,
            manifestRecipientEncryptionThumbprint:
              payload.recipientEncryptionThumbprint,
          }
        : {}),
      recipientKeyVersion: payload.recipientKeyVersion,
      recipientEncryptionThumbprint: payload.recipientEncryptionThumbprint,
      ownerSigningPublicKey: payload.ownerSigningPublicKey,
      ...(share.recipientSigningPublicKey
        ? { recipientSigningPublicKey: share.recipientSigningPublicKey }
        : {}),
      authorSubject: ctx.subject,
      signature: payload.signature,
    };
    try {
      await verifySharePackageSignature(candidate);
    } catch {
      return reply(400, { error: "invalid_share_signature" });
    }

    const eventType: ShareHistoryEventType =
      payload.permission !== share.permission ||
      payload.expiresAt !== share.expiresAt
        ? "permission_updated"
        : "key_rotated";

    const responseBody = {
      shareId: payload.shareId,
      permission: payload.permission,
      ...(payload.expiresAt !== undefined
        ? { expiresAt: payload.expiresAt }
        : {}),
      shareKeyVersion: payload.shareKeyVersion,
      itemRevision: payload.itemRevision,
      updatedAt: nowIso,
    };

    const removeAttrs = [
      ...(payload.expiresAt === undefined ? ["expiresAt"] : []),
      ...(rotatingPendingInviteInPlace && !payload.inviteWrappedKey
        ? ["inviteWrappedKey"]
        : []),
      ...(upgradingPendingInvite || deliveringAcceptedInviteKey
        ? [
            "inviteWrappedKey",
            "inviteMode",
            "manifestRecipientSubject",
            "manifestRecipientEncryptionThumbprint",
          ]
        : []),
    ];

    const keyUpdateClause = rotatingPendingInviteInPlace
      ? payload.inviteWrappedKey
        ? "inviteWrappedKey = :iwk, manifestRecipientEncryptionThumbprint = :rthumb"
        : "manifestRecipientEncryptionThumbprint = :rthumb"
      : "recipientWrappedKey = :rwk";

    const tx: TransactWriteItem[] = [
      ...ctx.baseTx,
      {
        Update: {
          TableName: sharingTable,
          Key: { pk: S("SHARE#" + payload.shareId), sk: S("META") },
          ConditionExpression:
            "ownerSubject = :owner AND shareKeyVersion = :expectedKv AND itemRevision = :expectedItemRev AND (#status = :pending OR #status = :accepted)",
          UpdateExpression:
            "SET #perm = :perm, recipientSubject = :recipSub, shareKeyVersion = :nextKv, itemRevision = :nextRev, encryptedItem = :enc, ownerWrappedKey = :owk, " +
            keyUpdateClause +
            ", recipientKeyVersion = :rkv, recipientEncryptionThumbprint = :rthumb, ownerSigningPublicKey = :ospk, authorSubject = :owner, signature = :sig, updatedAt = :nowIso" +
            (payload.expiresAt !== undefined ? ", expiresAt = :exp" : "") +
            (removeAttrs.length > 0 ? " REMOVE " + removeAttrs.join(", ") : ""),
          ExpressionAttributeNames: {
            "#status": "status",
            "#perm": "permission",
          },
          ExpressionAttributeValues: {
            ":owner": S(ctx.subject),
            ":recipSub": S(nextRecipientSubject),
            ":expectedKv": N(payload.expectedShareKeyVersion),
            ":expectedItemRev": N(expectedItemRevision),
            ":pending": S("pending"),
            ":accepted": S("accepted"),
            ":perm": S(payload.permission),
            ":nextKv": N(payload.shareKeyVersion),
            ":nextRev": N(payload.itemRevision),
            ":enc": S(JSON.stringify(payload.encryptedItem)),
            ":owk": S(JSON.stringify(payload.ownerWrappedKey)),
            ...(rotatingPendingInviteInPlace
              ? payload.inviteWrappedKey
                ? { ":iwk": S(JSON.stringify(payload.inviteWrappedKey)) }
                : {}
              : { ":rwk": S(JSON.stringify(payload.recipientWrappedKey!)) }),
            ":rkv": N(payload.recipientKeyVersion),
            ":rthumb": S(payload.recipientEncryptionThumbprint),
            ":ospk": S(JSON.stringify(payload.ownerSigningPublicKey)),
            ":sig": S(payload.signature),
            ":nowIso": S(nowIso),
            ...(payload.expiresAt !== undefined
              ? { ":exp": N(payload.expiresAt) }
              : {}),
          },
        },
      },
      ...(upgradingPendingInvite && share.recipientEmail
        ? [
            {
              Delete: {
                TableName: sharingTable,
                Key: {
                  pk: S("EMAIL_INVITE#" + emailHashHex(share.recipientEmail)),
                  sk: S("SHARE#" + payload.shareId),
                },
              },
            } satisfies TransactWriteItem,
            {
              Put: {
                TableName: sharingTable,
                Item: {
                  pk: S("USER#" + nextRecipientSubject),
                  sk: S("INCOMING#" + payload.shareId),
                  shareId: S(payload.shareId),
                  createdAt: S(share.createdAt),
                },
              },
            } satisfies TransactWriteItem,
          ]
        : []),
      historyEventPut(
        sharingTable,
        payload.shareId,
        nowIso,
        eventType,
        ctx.subject,
        {
          permission: payload.permission,
          ...(payload.expiresAt !== undefined
            ? { expiresAt: payload.expiresAt }
            : {}),
          shareKeyVersion: payload.shareKeyVersion,
          itemRevision: payload.itemRevision,
        },
      ),
      {
        Put: {
          TableName: ctx.accessTable,
          Item: {
            ...owner,
            recordId: S(ctx.idemRecordId!),
            fingerprint: S(ctx.reqFingerprint),
            responseStatus: N(200),
            responseBody: S(JSON.stringify(responseBody)),
            expiresAt: N(ctx.now + IDEMPOTENCY_RETENTION_SECONDS),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      },
    ];

    const isPureResend =
      payload.resendInvite === true &&
      payload.permission === share.permission &&
      payload.expiresAt === share.expiresAt &&
      !upgradingPendingInvite &&
      !deliveringAcceptedInviteKey;

    let resendTargetEmail: string | undefined;
    let resendSenderEmail: string | undefined;
    let resendEmailAllowed = false;
    if (payload.resendInvite) {
      resendSenderEmail =
        (await resolveCachedParticipantEmail(userPoolId, ctx.subject)) ??
        undefined;
      // SEC-7: For non-pending shares, resolve recipient email strictly from Cognito.
      resendTargetEmail = nextRecipientSubject.startsWith("pending:")
        ? share.recipientEmail
        : ((await resolveCachedParticipantEmail(
            userPoolId,
            nextRecipientSubject,
          )) ?? undefined);
      if (resendSenderEmail && resendTargetEmail) {
        resendEmailAllowed = await tryConsumeShareEmailRateLimits(
          ctx.db,
          ctx.accessTable,
          {
            senderSubject: ctx.subject,
            shareId: share.shareId,
            recipientEmail: resendTargetEmail,
            now: ctx.now,
            isResend: true,
          },
        );
        if (!resendEmailAllowed && isPureResend) {
          return reply(429, { error: "rate_limited" });
        }
      }
    }

    try {
      await transactWriteWithConflictRetry(ctx.db, tx);
      // PERF-5: Run resend email and Sync Hub participant nudges in parallel.
      const resendEmailPromise =
        payload.resendInvite &&
        resendEmailAllowed &&
        resendSenderEmail &&
        resendTargetEmail
          ? sendShareInviteEmail({
              senderEmail: resendSenderEmail,
              recipientEmail: resendTargetEmail,
              shareId: share.shareId,
              ...(share.itemType ? { itemType: share.itemType } : {}),
            })
          : Promise.resolve();
      await Promise.allSettled([
        resendEmailPromise,
        notifyShareParticipants(ctx.db, [
          share.ownerSubject,
          nextRecipientSubject,
        ]),
      ]);
      return reply(200, responseBody);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        return reply(409, { error: "share_revision_conflict" });
      }
      throw err;
    }
  }

  if (ctx.route.name === "sharingRevoke") {
    const { shareId, target } = ctx.route.payload;
    const { Item } = await ctx.db.send(
      new GetItemCommand({
        TableName: sharingTable,
        Key: { pk: S("SHARE#" + shareId), sk: S("META") },
        ConsistentRead: true,
      }),
    );
    if (!Item) return reply(404, { error: "share_not_found" });
    const share = deserializeShareItem(Item);
    const revokingOwner = target === "owner";
    const expired =
      share.expiresAt !== undefined && share.expiresAt <= ctx.now;

    let coOwnerShareId: string | undefined;
    if (revokingOwner) {
      if (
        share.recipientSubject !== ctx.subject ||
        share.status !== "accepted" ||
        share.permission !== "full" ||
        expired
      ) {
        return reply(403, { error: "forbidden" });
      }
    } else if (
      share.ownerSubject !== ctx.subject &&
      share.recipientSubject !== ctx.subject
    ) {
      // Allow a co-owner who holds an active accepted Full access share on the
      // same (ownerSubject, sourceItemId) to revoke another recipient's share.
      if (share.sourceItemId) {
        const callerIncomingIds = await queryShareEdgeIds(
          ctx.db,
          sharingTable,
          ctx.subject,
          "INCOMING#",
        );
        if (callerIncomingIds.length > 0) {
          const callerShares = await batchGetShareMetadata(
            ctx.db,
            sharingTable,
            callerIncomingIds,
          );
          for (const candidate of callerShares.values()) {
            const candidateExpired =
              candidate.expiresAt !== undefined &&
              candidate.expiresAt <= ctx.now;
            if (
              candidate.ownerSubject === share.ownerSubject &&
              candidate.sourceItemId === share.sourceItemId &&
              candidate.status === "accepted" &&
              candidate.permission === "full" &&
              !candidateExpired
            ) {
              coOwnerShareId = candidate.shareId;
              break;
            }
          }
        }
      }
      if (!coOwnerShareId) {
        return reply(403, { error: "forbidden" });
      }
    }

    const responseBody = {
      shareId,
      status: "revoked",
      ...(revokingOwner ? { ownerRevoked: true } : {}),
      revokedAt: share.revokedAt ?? nowIso,
    };

    if (share.status === "revoked") {
      await transactWriteWithConflictRetry(ctx.db, ctx.baseTx);
      return reply(200, responseBody);
    }

    const isPendingEmailInvite = share.recipientSubject.startsWith("pending:");
    const tx: TransactWriteItem[] = [
      ...ctx.baseTx,
      // SEC-23: Atomically verify co-owner's Full access share is still active in the same transaction.
      ...(coOwnerShareId
        ? [
            {
              ConditionCheck: {
                TableName: sharingTable,
                Key: { pk: S("SHARE#" + coOwnerShareId), sk: S("META") },
                ConditionExpression:
                  "ownerSubject = :coOwnerOrig AND recipientSubject = :coOwnerCaller AND #status = :coAccepted AND #perm = :coFull AND (attribute_not_exists(expiresAt) OR expiresAt > :coNow)",
                ExpressionAttributeNames: {
                  "#status": "status",
                  "#perm": "permission",
                },
                ExpressionAttributeValues: {
                  ":coOwnerOrig": S(share.ownerSubject),
                  ":coOwnerCaller": S(ctx.subject),
                  ":coAccepted": S("accepted"),
                  ":coFull": S("full"),
                  ":coNow": N(ctx.now),
                },
              },
            } satisfies TransactWriteItem,
          ]
        : []),
      {
        Update: {
          TableName: sharingTable,
          Key: { pk: S("SHARE#" + shareId), sk: S("META") },
          ConditionExpression: revokingOwner
            ? "attribute_exists(sk) AND #status = :accepted AND #perm = :full"
            : "attribute_exists(sk) AND #status <> :revoked",
          UpdateExpression: revokingOwner
            ? "SET #status = :revoked, ownerRevoked = :true, revokedAt = :nowIso, updatedAt = :nowIso REMOVE ownerWrappedKey, recipientWrappedKey, inviteWrappedKey"
            : "SET #status = :revoked, revokedAt = :nowIso, updatedAt = :nowIso REMOVE recipientWrappedKey, inviteWrappedKey",
          ExpressionAttributeNames: {
            "#status": "status",
            ...(revokingOwner ? { "#perm": "permission" } : {}),
          },
          ExpressionAttributeValues: {
            ":revoked": S("revoked"),
            ":nowIso": S(nowIso),
            ...(revokingOwner
              ? {
                  ":accepted": S("accepted"),
                  ":full": S("full"),
                  ":true": { BOOL: true },
                }
              : {}),
          },
        },
      },
      historyEventPut(sharingTable, shareId, nowIso, "revoked", ctx.subject),
      ...(revokingOwner
        ? [
            {
              Update: {
                TableName: sharingTable,
                Key: {
                  pk: S("USER#" + share.ownerSubject),
                  sk: S("OUTGOING#" + shareId),
                },
                UpdateExpression: "SET ttlExpiresAt = :edgeTtl",
                ExpressionAttributeValues: {
                  ":edgeTtl": N(ctx.now + REVOKED_EDGE_TTL_SECONDS),
                },
              },
            } satisfies TransactWriteItem,
            {
              Update: {
                TableName: sharingTable,
                Key: {
                  pk: S("USER#" + share.recipientSubject),
                  sk: S("INCOMING#" + shareId),
                },
                UpdateExpression: "SET ttlExpiresAt = :edgeTtl",
                ExpressionAttributeValues: {
                  ":edgeTtl": N(ctx.now + REVOKED_EDGE_TTL_SECONDS),
                },
              },
            } satisfies TransactWriteItem,
          ]
        : isPendingEmailInvite && share.recipientEmail
          ? [
              {
                Delete: {
                  TableName: sharingTable,
                  Key: {
                    pk: S("EMAIL_INVITE#" + emailHashHex(share.recipientEmail)),
                    sk: S("SHARE#" + shareId),
                  },
                },
              } satisfies TransactWriteItem,
            ]
          : share.status !== "declined"
            ? [
                {
                  Update: {
                    TableName: sharingTable,
                    Key: {
                      pk: S("USER#" + share.recipientSubject),
                      sk: S("INCOMING#" + shareId),
                    },
                    UpdateExpression: "SET ttlExpiresAt = :edgeTtl",
                    ExpressionAttributeValues: {
                      ":edgeTtl": N(ctx.now + REVOKED_EDGE_TTL_SECONDS),
                    },
                  },
                } satisfies TransactWriteItem,
              ]
            : []),
      {
        Put: {
          TableName: ctx.accessTable,
          Item: {
            ...owner,
            recordId: S(ctx.idemRecordId!),
            fingerprint: S(ctx.reqFingerprint),
            responseStatus: N(200),
            responseBody: S(JSON.stringify(responseBody)),
            expiresAt: N(ctx.now + IDEMPOTENCY_RETENTION_SECONDS),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      },
    ];

    try {
      await transactWriteWithConflictRetry(ctx.db, tx);
      await notifyShareParticipants(ctx.db, [
        share.ownerSubject,
        share.recipientSubject,
        ctx.subject,
      ]);
      return reply(200, responseBody);
    } catch (err) {
      if (
        err instanceof TransactionCanceledException &&
        isBusinessConditionFailure(err, ctx.baseTx.length)
      ) {
        return reply(409, { error: "share_inactive" });
      }
      throw err;
    }
  }

  // sharingHistory
  const { shareId } = ctx.route.payload;
  const [metaRes, eventsRes] = await Promise.all([
    ctx.db.send(
      new GetItemCommand({
        TableName: sharingTable,
        Key: { pk: S("SHARE#" + shareId), sk: S("META") },
        ConsistentRead: true,
        ProjectionExpression: "ownerSubject, recipientSubject",
      }),
    ),
    ctx.db.send(
      new QueryCommand({
        TableName: sharingTable,
        KeyConditionExpression: "pk = :pk AND begins_with(sk, :prefix)",
        ExpressionAttributeValues: {
          ":pk": S("SHARE#" + shareId),
          ":prefix": S("EVENT#"),
        },
        ConsistentRead: true,
        ScanIndexForward: false,
        Limit: 100,
      }),
    ),
  ]);

  if (!metaRes.Item) return reply(404, { error: "share_not_found" });
  const ownerSub = metaRes.Item.ownerSubject?.S ?? "";
  const recipSub = metaRes.Item.recipientSubject?.S ?? "";
  if (ctx.subject !== ownerSub && ctx.subject !== recipSub) {
    return reply(403, { error: "forbidden" });
  }

  await transactWriteWithConflictRetry(ctx.db, ctx.baseTx);

  const events = (eventsRes.Items ?? []).map((row) => ({
    eventId: row.eventId?.S ?? "",
    eventType: (row.eventType?.S ?? "invited") as ShareHistoryEventType,
    actorRole: row.actorSubject?.S === ownerSub ? "owner" : "recipient",
    occurredAt: row.occurredAt?.S ?? "",
    ...(row.permission?.S
      ? { permission: row.permission.S as SharePermission }
      : {}),
    ...(row.expiresAt?.N ? { expiresAt: Number(row.expiresAt.N) } : {}),
    ...(row.shareKeyVersion?.N
      ? { shareKeyVersion: Number(row.shareKeyVersion.N) }
      : {}),
    ...(row.itemRevision?.N
      ? { itemRevision: Number(row.itemRevision.N) }
      : {}),
  }));

  return reply(200, { shareId, events });
}

export async function purgeSubjectSharingRecords(
  db: DynamoDBClient,
  sharingTable: string,
  subject: string,
  abortSignal?: AbortSignal,
): Promise<void> {
  const options = abortSignal ? { abortSignal } : undefined;
  const nowSec = Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();
  const orphanTtl = nowSec + SHARE_ORPHAN_TTL_SECONDS;
  let cursor: Record<string, AttributeValue> | undefined;
  do {
    const page = await db.send(
      new QueryCommand({
        TableName: sharingTable,
        KeyConditionExpression: "pk = :pk",
        ExpressionAttributeValues: { ":pk": S("USER#" + subject) },
        ConsistentRead: true,
        ExclusiveStartKey: cursor,
        Limit: 25,
      }),
      options,
    );
    for (const row of page.Items ?? []) {
      const sk = row.sk?.S ?? "";
      if (sk.startsWith("LINK#")) {
        await db.send(new DeleteItemCommand({ TableName: sharingTable, Key: { pk: S(sk), sk: S("CONTENT") } }), options);
      }
      const shareId = row.shareId?.S;
      if (shareId && (sk.startsWith("OUTGOING#") || sk.startsWith("INCOMING#"))) {
        const updated = await db
          .send(
            new UpdateItemCommand({
              TableName: sharingTable,
              Key: { pk: S("SHARE#" + shareId), sk: S("META") },
              ConditionExpression: "attribute_exists(sk)",
              UpdateExpression:
                "SET #status = :revoked, revokedAt = if_not_exists(revokedAt, :now), updatedAt = :now, ttlExpiresAt = if_not_exists(ttlExpiresAt, :ttl) REMOVE recipientWrappedKey, ownerWrappedKey, inviteWrappedKey",
              ExpressionAttributeNames: { "#status": "status" },
              ExpressionAttributeValues: {
                ":revoked": S("revoked"),
                ":now": S(nowIso),
                ":ttl": N(orphanTtl),
              },
              ReturnValues: "ALL_NEW",
            }),
            options,
          )
          .catch((error: unknown) => {
            if (error instanceof ConditionalCheckFailedException) return null;
            throw error;
          });
        const attrs = updated?.Attributes;
        // SEC-23: Delete orphaned EMAIL_INVITE# edges when owner deletes their account.
        if (
          attrs?.ownerSubject?.S === subject &&
          attrs.recipientSubject?.S?.startsWith("pending:") &&
          attrs.recipientEmail?.S
        ) {
          await db
            .send(
              new DeleteItemCommand({
                TableName: sharingTable,
                Key: {
                  pk: S("EMAIL_INVITE#" + emailHashHex(attrs.recipientEmail.S)),
                  sk: S("SHARE#" + shareId),
                },
              }),
              options,
            )
            .catch(() => undefined);
        }
        const otherSubject =
          attrs?.ownerSubject?.S === subject
            ? attrs?.recipientSubject?.S
            : attrs?.ownerSubject?.S;
        if (attrs && otherSubject) {
          const otherEdgeSk =
            (attrs.ownerSubject?.S === subject ? "INCOMING#" : "OUTGOING#") +
            shareId;
          const otherEdge =
            otherSubject === subject
              ? { Items: [] }
              : await db.send(
                  new QueryCommand({
                    TableName: sharingTable,
                    KeyConditionExpression: "pk = :pk AND sk = :sk",
                    ExpressionAttributeValues: {
                      ":pk": S("USER#" + otherSubject),
                      ":sk": S(otherEdgeSk),
                    },
                    ConsistentRead: true,
                    Limit: 1,
                  }),
                  options,
                );
          const deletePartitionNow = (otherEdge.Items?.length ?? 0) === 0;
          let shareCursor: Record<string, AttributeValue> | undefined;
          do {
            const shareRows = await db.send(
              new QueryCommand({
                TableName: sharingTable,
                KeyConditionExpression: "pk = :pk",
                ExpressionAttributeValues: { ":pk": S("SHARE#" + shareId) },
                ConsistentRead: true,
                ExclusiveStartKey: shareCursor,
                Limit: 25,
              }),
              options,
            );
            for (const shareRow of shareRows.Items ?? []) {
              const rowSk = shareRow.sk?.S;
              if (!rowSk) continue;
              if (deletePartitionNow) {
                await db.send(
                  new DeleteItemCommand({
                    TableName: sharingTable,
                    Key: { pk: S("SHARE#" + shareId), sk: S(rowSk) },
                  }),
                  options,
                );
              } else if (rowSk.startsWith("EVENT#")) {
                await db.send(
                  new UpdateItemCommand({
                    TableName: sharingTable,
                    Key: { pk: S("SHARE#" + shareId), sk: S(rowSk) },
                    UpdateExpression:
                      "SET ttlExpiresAt = if_not_exists(ttlExpiresAt, :ttl)",
                    ExpressionAttributeValues: { ":ttl": N(orphanTtl) },
                  }),
                  options,
                );
              }
            }
            shareCursor = shareRows.LastEvaluatedKey;
          } while (shareCursor);
        }
      }
      await db.send(
        new DeleteItemCommand({
          TableName: sharingTable,
          Key: { pk: S("USER#" + subject), sk: S(sk) },
        }),
        options,
      );
    }
    cursor = page.LastEvaluatedKey;
  } while (cursor);
}
