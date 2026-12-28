import {
  CopyObjectCommand,
  DeleteObjectCommand,
  DeleteObjectsCommand,
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { getSignedUrl } from "@aws-sdk/s3-request-presigner";
import {
  GetItemCommand,
  QueryCommand,
  TransactWriteItemsCommand,
  TransactionCanceledException,
  type AttributeValue,
  type DynamoDBClient,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import {
  ATTACHMENT_ENVELOPE_OVERHEAD_BYTES,
  DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES,
  MAX_ATTACHMENT_CIPHERTEXT_BYTES,
  MAX_ATTACHMENT_PLAINTEXT_BYTES,
  validateAttachmentId,
  validateItemId,
  validateVaultId,
} from "@passluma/crypto";
import { base64urlBytes } from "./device-proof.js";
import {
  N,
  S,
  assertAllowedKeys,
  header,
  isBaseAuthCancellation,
  parseJsonBody,
  reply,
  transactWriteWithConflictRetry,
  type GatewayEvent,
} from "./gateway.js";

const s3 = new S3Client({});

const UPLOAD_URL_TTL_SECONDS = 120;
const DOWNLOAD_URL_TTL_SECONDS = 60;
const PENDING_RESERVATION_TTL_SECONDS = 15 * 60;
const READY_RESERVATION_TTL_SECONDS = 7 * 86400;
const CLEANUP_GRACE_SECONDS = 60;
const CLEANUP_QUEUE = "attachment-cleanup";
const IDEMPOTENCY_RETENTION_SECONDS = 30 * 86400;
const IDEMPOTENCY_PATTERN = /^[\w-]{16,128}$/;

export type AttachmentRoute =
  | {
      name: "attachmentsQuota";
      path: "/api/v1/attachments/quota";
      method: "GET";
    }
  | {
      name: "attachmentsUploadUrl";
      path: "/api/v1/attachments/upload-url";
      method: "POST";
      idempotencyKey: string;
      payload: {
        vaultId: string;
        attachmentId: string;
        itemId: string;
        ciphertextBytes: number;
        ciphertextSha256: string;
      };
    }
  | {
      name: "attachmentsComplete";
      path: "/api/v1/attachments/complete";
      method: "POST";
      idempotencyKey: string;
      payload: {
        vaultId: string;
        attachmentId: string;
      };
    }
  | {
      name: "attachmentsDownloadUrl";
      path: "/api/v1/attachments/download-url";
      method: "POST";
      payload: {
        vaultId: string;
        attachmentId: string;
      };
    }
  | {
      name: "attachmentsDelete";
      path: "/api/v1/attachments/delete";
      method: "POST";
      idempotencyKey: string;
      payload: {
        vaultId: string;
        attachmentId: string;
      };
    };

export function isAttachmentRoute(routeKey: string | undefined): boolean {
  return (
    routeKey === "GET /api/v1/attachments/quota" ||
    routeKey === "POST /api/v1/attachments/upload-url" ||
    routeKey === "POST /api/v1/attachments/complete" ||
    routeKey === "POST /api/v1/attachments/download-url" ||
    routeKey === "POST /api/v1/attachments/delete"
  );
}

export function parseAttachmentRoute(
  event: GatewayEvent,
): { route: AttachmentRoute } | { error: ReturnType<typeof reply> } {
  if (event.rawQueryString || event.isBase64Encoded) {
    return { error: reply(400, { error: "invalid_request" }) };
  }
  const key = event.routeKey;
  if (key === "GET /api/v1/attachments/quota") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return {
      route: {
        name: "attachmentsQuota",
        path: "/api/v1/attachments/quota",
        method: "GET",
      },
    };
  }

  const body = parseJsonBody(event, 2048);
  if (!body) return { error: reply(400, { error: "invalid_request" }) };

  try {
    if (key === "POST /api/v1/attachments/download-url") {
      assertAllowedKeys(body, ["vaultId", "attachmentId"]);
      return {
        route: {
          name: "attachmentsDownloadUrl",
          path: "/api/v1/attachments/download-url",
          method: "POST",
          payload: {
            vaultId: validateVaultId(body.vaultId),
            attachmentId: validateAttachmentId(body.attachmentId),
          },
        },
      };
    }

    const idem = header(event, "idempotency-key");
    if (!idem || !IDEMPOTENCY_PATTERN.test(idem)) {
      return { error: reply(400, { error: "invalid_request" }) };
    }

    if (key === "POST /api/v1/attachments/upload-url") {
      assertAllowedKeys(body, [
        "vaultId",
        "attachmentId",
        "itemId",
        "ciphertextBytes",
        "ciphertextSha256",
      ]);
      if (
        typeof body.ciphertextBytes !== "number" ||
        !Number.isSafeInteger(body.ciphertextBytes) ||
        body.ciphertextBytes <= ATTACHMENT_ENVELOPE_OVERHEAD_BYTES ||
        body.ciphertextBytes > MAX_ATTACHMENT_CIPHERTEXT_BYTES ||
        !base64urlBytes(body.ciphertextSha256, 32)
      ) {
        return { error: reply(400, { error: "invalid_attachment_size" }) };
      }
      return {
        route: {
          name: "attachmentsUploadUrl",
          path: "/api/v1/attachments/upload-url",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            vaultId: validateVaultId(body.vaultId),
            attachmentId: validateAttachmentId(body.attachmentId),
            itemId: validateItemId(body.itemId),
            ciphertextBytes: body.ciphertextBytes,
            ciphertextSha256: body.ciphertextSha256,
          },
        },
      };
    }

    if (key === "POST /api/v1/attachments/complete") {
      assertAllowedKeys(body, ["vaultId", "attachmentId"]);
      return {
        route: {
          name: "attachmentsComplete",
          path: "/api/v1/attachments/complete",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            vaultId: validateVaultId(body.vaultId),
            attachmentId: validateAttachmentId(body.attachmentId),
          },
        },
      };
    }

    if (key === "POST /api/v1/attachments/delete") {
      assertAllowedKeys(body, ["vaultId", "attachmentId"]);
      return {
        route: {
          name: "attachmentsDelete",
          path: "/api/v1/attachments/delete",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            vaultId: validateVaultId(body.vaultId),
            attachmentId: validateAttachmentId(body.attachmentId),
          },
        },
      };
    }
  } catch {
    return { error: reply(400, { error: "invalid_request" }) };
  }
  return { error: reply(404, { error: "not_found" }) };
}

export function attachmentPartitionKey(
  subject: string,
  vaultId: string,
): string {
  return `${subject}#${vaultId}#attachments`;
}

function attachmentObjectKey(
  subject: string,
  vaultId: string,
  attachmentId: string,
): string {
  return `attachments/${subject}/${vaultId}/${attachmentId}.bin`;
}

function configuredQuotaBytes(): number {
  const raw = Number(process.env.ATTACHMENT_QUOTA_BYTES);
  if (Number.isSafeInteger(raw) && raw >= 1024 * 1024) {
    return raw;
  }
  return DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES;
}

export async function handleAttachmentRoute(ctx: {
  db: DynamoDBClient;
  route: AttachmentRoute;
  subject: string;
  vaultItem: Record<string, AttributeValue>;
  vault: { vaultId: string; keyVersion: number; minReaderVersion?: number };
  clientReaderVersion: number;
  now: number;
  vaultsTable: string;
  syncTable: string;
  accessTable: string;
  baseTx: TransactWriteItem[];
  idemRecordId?: string;
  reqFingerprint: string;
}) {
  const bucket = process.env.ATTACHMENTS_BUCKET;
  if (!bucket || !ctx.syncTable) {
    return reply(404, { error: "attachments_unavailable" });
  }
  if (ctx.clientReaderVersion < 2) {
    return reply(426, {
      error: "client_update_required",
      minReaderVersion: 2,
    });
  }

  const quotaBytes = configuredQuotaBytes();
  const usedBytes = Math.max(
    0,
    Number(ctx.vaultItem.attachmentBytesUsed?.N ?? 0),
  );
  const attachmentCount = Math.max(
    0,
    Number(ctx.vaultItem.attachmentCount?.N ?? 0),
  );

  if (ctx.route.name === "attachmentsQuota") {
    return await write([], {
      usedBytes,
      quotaBytes,
      maxFileBytes: MAX_ATTACHMENT_PLAINTEXT_BYTES,
      attachmentCount,
    });
  }

  const { payload } = ctx.route;
  if (payload.vaultId !== ctx.vault.vaultId) {
    return reply(409, { error: "vault_mismatch" });
  }

  const key = attachmentKey(
    ctx.subject,
    ctx.vault.vaultId,
    payload.attachmentId,
  );
  const s3Key = attachmentObjectKey(
    ctx.subject,
    payload.vaultId,
    payload.attachmentId,
  );
  const stagingKey = stagingObjectKey(s3Key);
  const owner = { subject: S(ctx.subject) };

  async function write(writes: TransactWriteItem[], responseBody: object) {
    await transactWriteWithConflictRetry(ctx.db, [
          ...ctx.baseTx,
          ...writes,
          ...(ctx.idemRecordId
            ? [
                {
                  Put: {
                    TableName: ctx.accessTable,
                    Item: {
                      ...owner,
                      recordId: S(ctx.idemRecordId),
                      fingerprint: S(ctx.reqFingerprint),
                      responseStatus: N(200),
                      responseBody: S(JSON.stringify(responseBody)),
                      expiresAt: N(ctx.now + IDEMPOTENCY_RETENTION_SECONDS),
                    },
                    ConditionExpression: "attribute_not_exists(recordId)",
                  },
                },
              ]
            : []),
    ]);
    return reply(200, responseBody);
  }

  function quotaExceeded() {
    return reply(413, {
      error: "attachment_quota_exceeded",
      usedBytes,
      quotaBytes,
    });
  }

  if (ctx.route.name === "attachmentsUploadUrl") {
    const { attachmentId, ciphertextBytes, ciphertextSha256, itemId } =
      ctx.route.payload;
    if (usedBytes + ciphertextBytes > quotaBytes) return quotaExceeded();
    const checksumBase64 = Buffer.from(ciphertextSha256, "base64url").toString(
      "base64",
    );
    const uploadUrl = await getSignedUrl(
      s3,
      new PutObjectCommand({
        Bucket: bucket,
        Key: stagingKey,
        ContentType: "application/octet-stream",
        ContentLength: ciphertextBytes,
        ChecksumSHA256: checksumBase64,
        IfNoneMatch: "*",
      }),
      {
        expiresIn: UPLOAD_URL_TTL_SECONDS,
        signableHeaders: new Set(["content-length", "if-none-match"]),
        unhoistableHeaders: new Set(["x-amz-checksum-sha256"]),
      },
    );
    try {
      return await write(
        [
          {
            Update: {
              TableName: ctx.vaultsTable,
              Key: owner,
              ConditionExpression:
                "vaultId = :vault AND (attribute_not_exists(attachmentBytesUsed) OR attachmentBytesUsed <= :maxPrior)",
              UpdateExpression:
                "ADD attachmentBytesUsed :size, attachmentCount :one",
              ExpressionAttributeValues: {
                ":vault": S(payload.vaultId),
                ":maxPrior": N(quotaBytes - ciphertextBytes),
                ":size": N(ciphertextBytes),
                ":one": N(1),
              },
            },
          },
          {
            Put: {
              TableName: ctx.syncTable,
              Item: {
                ...key,
                ...owner,
                vaultId: S(payload.vaultId),
                attachmentId: S(attachmentId),
                itemId: S(itemId),
                status: S("pending"),
                charged: { BOOL: true },
                ciphertextBytes: N(ciphertextBytes),
                ciphertextSha256: S(ciphertextSha256),
                cleanupQueue: S(CLEANUP_QUEUE),
                cleanupAt: N(ctx.now + PENDING_RESERVATION_TTL_SECONDS),
              },
              ConditionExpression: "attribute_not_exists(entryKey)",
            },
          },
        ],
        {
          attachmentId,
          uploadUrl,
          expiresIn: UPLOAD_URL_TTL_SECONDS,
          checksumSha256Base64: checksumBase64,
          usedBytes: usedBytes + ciphertextBytes,
          quotaBytes,
        },
      );
    } catch (error) {
      if (
        error instanceof TransactionCanceledException &&
        !isBaseAuthCancellation(error, ctx.baseTx.length)
      ) {
        if (
          error.CancellationReasons?.[ctx.baseTx.length]?.Code ===
          "ConditionalCheckFailed"
        )
          return quotaExceeded();
        if (
          error.CancellationReasons?.[ctx.baseTx.length + 1]?.Code ===
          "ConditionalCheckFailed"
        ) {
          return reply(409, { error: "attachment_already_exists" });
        }
      }
      throw error;
    }
  }

  const existing = await readAttachment(ctx.db, ctx.syncTable, key);
  const status = existing?.status?.S;
  if (ctx.route.name === "attachmentsComplete") {
    if (
      status === "committed" ||
      (status === "ready" && Number(existing?.cleanupAt?.N) > ctx.now)
    ) {
      return await write([], {
        attachmentId: payload.attachmentId,
        status,
        usedBytes,
        quotaBytes,
      });
    }
    if (
      !existing ||
      status !== "pending" ||
      !(Number(existing.cleanupAt?.N) > ctx.now)
    ) {
      return reply(409, { error: "attachment_upload_expired" });
    }
    const expectedBytes = Number(existing.ciphertextBytes?.N);
    const expectedChecksum = Buffer.from(
      existing.ciphertextSha256?.S ?? "",
      "base64url",
    ).toString("base64");
    try {
      const head = await s3.send(
        new HeadObjectCommand({
          Bucket: bucket,
          Key: stagingKey,
          ChecksumMode: "ENABLED",
        }),
      );
      if (
        head.ContentLength !== expectedBytes ||
        head.ChecksumSHA256 !== expectedChecksum ||
        !head.ETag
      ) {
        return reply(400, { error: "attachment_checksum_mismatch" });
      }
      try {
        await s3.send(
          new CopyObjectCommand({
            Bucket: bucket,
            Key: s3Key,
            CopySource: bucket + "/" + stagingKey,
            CopySourceIfMatch: head.ETag,
            IfNoneMatch: "*",
            ChecksumAlgorithm: "SHA256",
          }),
        );
      } catch (error) {
        // A previous copy may have succeeded before its response was lost.
        if (
          (error as { $metadata?: { httpStatusCode?: number } }).$metadata
            ?.httpStatusCode !== 412
        )
          throw error;
        const copied = await s3.send(
          new HeadObjectCommand({
            Bucket: bucket,
            Key: s3Key,
            ChecksumMode: "ENABLED",
          }),
        );
        if (
          copied.ContentLength !== expectedBytes ||
          copied.ChecksumSHA256 !== expectedChecksum
        )
          throw error;
      }
    } catch {
      return reply(503, { error: "attachment_upload_incomplete" });
    }
    return await write(
      [
        {
          Update: {
            TableName: ctx.syncTable,
            Key: key,
            ConditionExpression: "#status = :pending AND cleanupAt > :now",
            UpdateExpression: "SET #status = :ready, cleanupAt = :deadline",
            ExpressionAttributeNames: { "#status": "status" },
            ExpressionAttributeValues: {
              ":pending": S("pending"),
              ":ready": S("ready"),
              ":now": N(ctx.now),
              ":deadline": N(ctx.now + READY_RESERVATION_TTL_SECONDS),
            },
          },
        },
      ],
      {
        attachmentId: payload.attachmentId,
        status: "ready",
        usedBytes,
        quotaBytes,
      },
    );
  }

  if (ctx.route.name === "attachmentsDownloadUrl") {
    if (!existing || status !== "committed")
      return reply(404, { error: "attachment_not_found" });
    const downloadUrl = await getSignedUrl(
      s3,
      new GetObjectCommand({
        Bucket: bucket,
        Key: s3Key,
        ResponseContentDisposition: "attachment",
        ResponseContentType: "application/octet-stream",
      }),
      { expiresIn: DOWNLOAD_URL_TTL_SECONDS },
    );
    return await write(
      [
        {
          ConditionCheck: {
            TableName: ctx.syncTable,
            Key: key,
            ConditionExpression: "#status = :committed",
            ExpressionAttributeNames: { "#status": "status" },
            ExpressionAttributeValues: { ":committed": S("committed") },
          },
        },
      ],
      {
        attachmentId: payload.attachmentId,
        downloadUrl,
        expiresIn: DOWNLOAD_URL_TTL_SECONDS,
        ciphertextBytes: Number(existing.ciphertextBytes?.N ?? 0),
        ciphertextSha256: existing.ciphertextSha256?.S ?? "",
      },
    );
  }

  // Published files can only be removed with the encrypted item change.
  if (status === "committed") {
    return reply(409, { error: "attachment_delete_requires_sync" });
  }
  const deletion = markAttachmentDeleting(
    ctx.syncTable,
    ctx.subject,
    payload.vaultId,
    key,
    existing,
    ctx.now,
  );
  return await write(deletion ? [deletion] : [], {
    attachmentId: payload.attachmentId,
    deleted: true,
    usedBytes,
    quotaBytes,
  });
}

function attachmentKey(subject: string, vaultId: string, attachmentId: string) {
  return {
    vaultKey: S(attachmentPartitionKey(subject, vaultId)),
    entryKey: S("att#" + attachmentId),
  };
}

function stagingObjectKey(key: string) {
  return key.replace(/^attachments\//, "attachments-staging/");
}

async function readAttachment(
  db: DynamoDBClient,
  table: string,
  key: Record<string, AttributeValue>,
) {
  const { Item } = await db.send(
    new GetItemCommand({ TableName: table, Key: key, ConsistentRead: true }),
  );
  return Item;
}

function markAttachmentDeleting(
  table: string,
  subject: string,
  vaultId: string,
  key: Record<string, AttributeValue>,
  row: Record<string, AttributeValue> | undefined,
  now: number,
): TransactWriteItem | undefined {
  const status = row?.status?.S;
  if (status !== "pending" && status !== "ready" && status !== "committed")
    return;
  return {
    Update: {
      TableName: table,
      Key: key,
      ConditionExpression: "#status = :previous",
      UpdateExpression:
        "SET #status = :deleting, cleanupQueue = :queue, cleanupAt = :due, subject = :subject, vaultId = :vault, charged = :charged REMOVE expiresAt",
      ExpressionAttributeNames: { "#status": "status" },
      ExpressionAttributeValues: {
        ":previous": S(status),
        ":deleting": S("deleting"),
        ":queue": S(CLEANUP_QUEUE),
        ":due": N(now + CLEANUP_GRACE_SECONDS),
        ":subject": S(subject),
        ":vault": S(vaultId),
        ":charged": { BOOL: row?.charged?.BOOL ?? status === "committed" },
      },
    },
  };
}

export class AttachmentUploadExpired extends Error {}

export async function attachmentSyncWrites(
  db: DynamoDBClient,
  table: string,
  subject: string,
  vaultId: string,
  itemId: string,
  now: number,
  attached: readonly string[],
  removed: readonly string[],
): Promise<TransactWriteItem[]> {
  const writes = await Promise.all(
    [...attached, ...removed].map(async (id) => {
      const key = attachmentKey(subject, vaultId, id);
      const row = await readAttachment(db, table, key);
      if (attached.includes(id)) {
        if (
          row?.status?.S === "committed" &&
          (!row.itemId?.S || row.itemId.S === itemId)
        )
          return;
        if (
          row?.status?.S !== "ready" ||
          row.itemId?.S !== itemId ||
          !(Number(row.cleanupAt?.N) > now)
        ) {
          throw new AttachmentUploadExpired();
        }
        return {
          Update: {
            TableName: table,
            Key: key,
            ConditionExpression:
              "#status = :ready AND itemId = :item AND cleanupAt > :now",
            UpdateExpression:
              "SET #status = :committed REMOVE cleanupQueue, cleanupAt",
            ExpressionAttributeNames: { "#status": "status" },
            ExpressionAttributeValues: {
              ":ready": S("ready"),
              ":item": S(itemId),
              ":now": N(now),
              ":committed": S("committed"),
            },
          },
        } satisfies TransactWriteItem;
      }
      if (row?.itemId?.S && row.itemId.S !== itemId) return;
      return markAttachmentDeleting(table, subject, vaultId, key, row, now);
    }),
  );
  return writes.filter((write): write is TransactWriteItem => !!write);
}

export async function sweepAttachments(
  db: DynamoDBClient,
  table: string,
  vaultsTable: string,
  bucket: string,
  now: number,
) {
  // PERF-16: Raise per-sweep batch ceiling to 100 (processed in 25-wide waves)
  // so attachment cleanup scales beyond 12.5/min under high churn.
  const { Items } = await db.send(
    new QueryCommand({
      TableName: table,
      IndexName: "attachment-cleanup",
      KeyConditionExpression: "cleanupQueue = :queue AND cleanupAt <= :now",
      ExpressionAttributeValues: { ":queue": S(CLEANUP_QUEUE), ":now": N(now) },
      Limit: 100,
    }),
  );
  const allEntries = Items ?? [];
  const outcomes: PromiseSettledResult<void>[] = [];
  for (let i = 0; i < allEntries.length; i += 25) {
    const chunk = allEntries.slice(i, i + 25);
    const wave = await Promise.allSettled(
      chunk.map(async (entry) => {
      const key = { vaultKey: entry.vaultKey!, entryKey: entry.entryKey! };
      const row = await readAttachment(db, table, key);
      if (
        !row ||
        row.cleanupQueue?.S !== CLEANUP_QUEUE ||
        !(Number(row.cleanupAt?.N) <= now)
      )
        return;
      const subject = row.subject?.S;
      const vaultId = row.vaultId?.S;
      const id = row.attachmentId?.S ?? key.entryKey.S?.slice(4);
      if (!subject || !vaultId || !id)
        throw new Error("Invalid attachment cleanup row.");
      const s3Key = attachmentObjectKey(subject, vaultId, id);
      if (row.status?.S !== "deleting") {
        const deletion = markAttachmentDeleting(
          table,
          subject,
          vaultId,
          key,
          row,
          now,
        );
        if (deletion)
          await db.send(
            new TransactWriteItemsCommand({ TransactItems: [deletion] }),
          );
        return;
      }
      await Promise.all(
        [s3Key, stagingObjectKey(s3Key)].map((Key) =>
          s3.send(new DeleteObjectCommand({ Bucket: bucket, Key })),
        ),
      );
      const owner = { subject: S(subject) };
      const { Item: vault } = await db.send(
        new GetItemCommand({
          TableName: vaultsTable,
          Key: owner,
          ConsistentRead: true,
        }),
      );
      const writes: TransactWriteItem[] = [];
      if (row.charged?.BOOL && vault?.vaultId?.S === vaultId) {
        const size = Number(row.ciphertextBytes?.N);
        if (!Number.isSafeInteger(size) || size <= 0)
          throw new Error("Invalid attachment cleanup size.");
        // Previously inconsistent legacy counters can be smaller than a retained file.
        const used = Number(vault.attachmentBytesUsed?.N ?? 0);
        const count = Number(vault.attachmentCount?.N ?? 0);
        const enough = used >= size && count >= 1;
        writes.push({
          Update: {
            TableName: vaultsTable,
            Key: owner,
            ConditionExpression: enough
              ? "vaultId = :vault AND attachmentBytesUsed >= :size AND attachmentCount >= :one"
              : "vaultId = :vault AND (attribute_not_exists(attachmentBytesUsed) OR attachmentBytesUsed = :used) AND (attribute_not_exists(attachmentCount) OR attachmentCount = :count)",
            UpdateExpression: enough
              ? "ADD attachmentBytesUsed :delta, attachmentCount :decrement"
              : "SET attachmentBytesUsed = :nextUsed, attachmentCount = :nextCount",
            ExpressionAttributeValues: enough
              ? {
                  ":vault": S(vaultId),
                  ":size": N(size),
                  ":one": N(1),
                  ":delta": N(-size),
                  ":decrement": N(-1),
                }
              : {
                  ":vault": S(vaultId),
                  ":used": N(used),
                  ":count": N(count),
                  ":nextUsed": N(Math.max(0, used - size)),
                  ":nextCount": N(Math.max(0, count - 1)),
                },
          },
        });
      }
      writes.push({
        Update: {
          TableName: table,
          Key: key,
          ConditionExpression: "#status = :deleting",
          UpdateExpression:
            "SET #status = :deleted, expiresAt = :expires REMOVE cleanupQueue, cleanupAt",
          ExpressionAttributeNames: { "#status": "status" },
          ExpressionAttributeValues: {
            ":deleting": S("deleting"),
            ":deleted": S("deleted"),
            ":expires": N(now + IDEMPOTENCY_RETENTION_SECONDS),
          },
        },
      });
      await db.send(new TransactWriteItemsCommand({ TransactItems: writes }));
      }),
    );
    outcomes.push(...wave);
  }
  const failed = outcomes.filter((outcome) => outcome.status === "rejected");
  if (failed.length)
    throw new Error(
      `Attachment cleanup failed for ${failed.length} records; scheduled retry pending.`,
    );
}

export async function purgeSubjectAttachmentsFromS3(
  bucket: string,
  subject: string,
  abortSignal?: AbortSignal,
): Promise<void> {
  const options = abortSignal ? { abortSignal } : undefined;
  for (const prefix of [
    `attachments/${subject}/`,
    `attachments-staging/${subject}/`,
  ]) {
    let continuationToken: string | undefined;
    do {
      const listed = await s3.send(
        new ListObjectsV2Command({
          Bucket: bucket,
          Prefix: prefix,
          ContinuationToken: continuationToken,
        }),
        options,
      );
      // PERF-12: Use S3 DeleteObjects (up to 1,000 keys per API call) instead of
      // firing up to 1,000 concurrent single-key DeleteObject requests.
      const keys = (listed.Contents ?? [])
        .map((entry) => entry.Key)
        .filter((key): key is string => Boolean(key));
      if (keys.length > 0) {
        const res = await s3.send(
          new DeleteObjectsCommand({
            Bucket: bucket,
            Delete: {
              Objects: keys.map((Key) => ({ Key })),
              Quiet: true,
            },
          }),
          options,
        );
        if (res?.Errors && res.Errors.length > 0) {
          throw new Error(
            `S3 DeleteObjects failed for ${res.Errors.length} attachment object(s).`,
          );
        }
      }
      continuationToken = listed.IsTruncated
        ? listed.NextContinuationToken
        : undefined;
    } while (continuationToken);
  }
}
