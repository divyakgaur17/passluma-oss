import {
  createHash,
  createHmac,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import {
  BatchGetItemCommand,
  GetItemCommand,
  QueryCommand,
  TransactionCanceledException,
  type AttributeValue,
  type DynamoDBClient,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import {
  MAX_ITEM_ATTACHMENTS,
  validateAttachmentId,
  validateItemId,
  validateRecordEnvelopeV1,
  validateVaultId,
  type RecordEnvelopeV1,
} from "@passluma/crypto";
import { AttachmentUploadExpired, attachmentSyncWrites } from "./attachments.js";
import {
  N,
  S,
  logUnavailableError,
  parseJsonBody,
  reply,
  transactWriteWithConflictRetry,
  type GatewayEvent,
} from "./gateway.js";
import {
  mintSyncHubCredentials,
  publishSyncHubNudge,
} from "./sync-hub-client.js";

export const syncRetentionSeconds = 30 * 86400;
const retention = syncRetentionSeconds;
const snapshotLifetime = 15 * 60;
const maxBatchMutations = 20;
const maxBatchRequestBytes = 2 * 1024 * 1024;
const maxSingleRequestBytes = 90 * 1024;
const legacyPageSize = 10;
const largePageSize = 100;

type Mutation = {
  vaultId: string;
  keyVersion: number;
  mutationId: string;
  submittedAt: number;
  itemId: string;
  expectedRevision: number;
  removedAttachmentIds?: string[];
} & (
    | {
      kind: "upsert";
      clientRevision: number;
      envelope: RecordEnvelopeV1;
      requiredReaderVersion?: number;
      attachmentIds?: string[];
      stagedAttachmentIds?: string[];
    }
    | { kind: "delete" }
  );

export type SyncRoute =
  | {
    name: "syncPull";
    path: "/api/v1/sync/pull";
    method: "GET";
    cursor?: string;
    pageSize: number;
  }
  | {
    name: "syncPush";
    path: "/api/v1/sync/push";
    method: "POST";
    mutation: Mutation;
  }
  | {
    name: "syncPushBatch";
    path: "/api/v1/sync/push";
    method: "POST";
    mutations: Mutation[];
  };

export function isSyncRoute(key: string | undefined) {
  return key === "GET /api/v1/sync/pull" || key === "POST /api/v1/sync/push";
}

function integer(value: unknown, min: number): value is number {
  return (
    typeof value === "number" && Number.isSafeInteger(value) && value >= min
  );
}

function parseMutation(raw: unknown): Mutation | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const body = raw as Record<string, unknown>;
  const keys = [
    "vaultId",
    "keyVersion",
    "mutationId",
    "submittedAt",
    "itemId",
    "expectedRevision",
    "kind",
    "removedAttachmentIds",
  ];
  if (
    (body.kind !== "upsert" && body.kind !== "delete") ||
    typeof body.mutationId !== "string" ||
    !/^[\w-]{16,128}$/.test(body.mutationId) ||
    !integer(body.submittedAt, 1) ||
    !integer(body.keyVersion, 1) ||
    !integer(body.expectedRevision, 0)
  ) {
    return null;
  }
  if (body.kind === "upsert") {
    keys.push("clientRevision", "envelope", "requiredReaderVersion", "attachmentIds", "stagedAttachmentIds");
  }
  if (Object.keys(body).some((key) => !keys.includes(key))) return null;
  if (
    body.kind === "upsert" &&
    body.requiredReaderVersion !== undefined &&
    (!integer(body.requiredReaderVersion, 1) ||
      body.requiredReaderVersion > 2)
  ) {
    return null;
  }
  try {
    function attachmentIds(value: unknown, limit: number): string[] | undefined {
      if (value === undefined) return;
      if (!Array.isArray(value) || value.length > limit || new Set(value).size !== value.length) {
        throw new Error("Invalid attachment list.");
      }
      return value.map(validateAttachmentId);
    }
    const removed = attachmentIds(body.removedAttachmentIds, 70);
    const attached = attachmentIds(body.attachmentIds, MAX_ITEM_ATTACHMENTS);
    const staged = attachmentIds(body.stagedAttachmentIds, MAX_ITEM_ATTACHMENTS);
    if (body.kind === "delete" && body.expectedRevision === 0 && !removed?.length) return null;
    if (removed?.some((id) => attached?.includes(id))) return null;
    if (staged?.some((id) => !attached?.includes(id))) return null;
    const base = {
      vaultId: validateVaultId(body.vaultId),
      keyVersion: body.keyVersion,
      mutationId: body.mutationId,
      submittedAt: body.submittedAt,
      itemId: validateItemId(body.itemId),
      expectedRevision: body.expectedRevision,
      ...(removed?.length ? { removedAttachmentIds: removed } : {}),
    };
    return body.kind === "upsert"
      ? {
        ...base,
        kind: "upsert",
        clientRevision: positiveRevision(body.clientRevision),
        envelope: validateRecordEnvelopeV1(body.envelope),
        ...(attached ? { attachmentIds: attached } : {}),
        ...(staged?.length ? { stagedAttachmentIds: staged } : {}),
        ...(body.requiredReaderVersion !== undefined
          ? { requiredReaderVersion: body.requiredReaderVersion as number }
          : {}),
      }
      : { ...base, kind: "delete" };
  } catch {
    return null;
  }
}

export function parseSyncRoute(event: GatewayEvent): SyncRoute | null {
  if (event.isBase64Encoded) return null;
  if (event.routeKey === "GET /api/v1/sync/pull") {
    if (event.body) return null;
    const query = event.rawQueryString ?? "";
    const match =
      /^(?:cursor=([\w-]{1,384}\.[\w-]{43})(?:&(limit=100))?|(limit=100))$/.exec(
        query,
      );
    if (query && !match) return null;
    return {
      name: "syncPull",
      path: "/api/v1/sync/pull",
      method: "GET",
      ...(match?.[1] ? { cursor: match[1] } : {}),
      pageSize: match?.[2] || match?.[3] ? largePageSize : legacyPageSize,
    };
  }

  const body = parseJsonBody(event, maxBatchRequestBytes);
  if (!body) return null;
  if (Object.hasOwn(body, "mutations")) {
    const keys = Object.keys(body);
    if (
      keys.length !== 1 ||
      !Array.isArray(body.mutations) ||
      body.mutations.length === 0 ||
      body.mutations.length > maxBatchMutations
    ) {
      return null;
    }
    const mutations: Mutation[] = [];
    const seenItems = new Set<string>();
    const seenMutations = new Set<string>();
    for (const raw of body.mutations) {
      const parsed = parseMutation(raw);
      if (
        !parsed ||
        seenItems.has(parsed.itemId) ||
        seenMutations.has(parsed.mutationId)
      ) {
        return null;
      }
      seenItems.add(parsed.itemId);
      seenMutations.add(parsed.mutationId);
      mutations.push(parsed);
    }
    return {
      name: "syncPushBatch",
      path: "/api/v1/sync/push",
      method: "POST",
      mutations,
    };
  }

  if (Buffer.byteLength(event.body ?? "", "utf8") > maxSingleRequestBytes) {
    return null;
  }
  const mutation = parseMutation(body);
  if (!mutation) return null;
  return {
    name: "syncPush",
    path: "/api/v1/sync/push",
    method: "POST",
    mutation,
  };
}

function positiveRevision(value: unknown) {
  if (!integer(value, 1)) throw new Error("Invalid revision");
  return value;
}

type Item = Record<string, AttributeValue>;

type Checkpoint = { seq: number; stamp: string };

export function syncPartitionKey(
  subject: string,
  vaultId: string,
  keyVersion: number,
): string {
  return keyVersion === 1
    ? subject + "#" + vaultId
    : subject + "#" + vaultId + "#v" + keyVersion;
}

type Cursor = Checkpoint &
  (
    | { mode: "snapshot"; expiresAt: number; after: string; keyVersion?: number }
    | { mode: "changes"; expiresAt: number; keyVersion?: number }
  );

type ReaderGateContext = {
  vaultsTable: string;
  owner: { subject: AttributeValue };
  clientReaderVersion: number;
  currentMinReaderVersion: number;
  vaultCheckIndex: number;
};

type SyncContext = {
  db: DynamoDBClient;
  table: string;
  signingKey: Buffer;
  subject: string;
  vault: { vaultId: string; keyVersion: number; minReaderVersion?: number };
  now: number;
  authorization: TransactWriteItem[];
  proofWrite?: TransactWriteItem;
  readerGate?: ReaderGateContext;
};

type CursorOwner = Pick<SyncContext, "signingKey" | "subject" | "vault">;

function signCursor(ctx: CursorOwner, encoded: string) {
  return createHmac("sha256", ctx.signingKey)
    .update(
      JSON.stringify([
        "sync-cursor-v1",
        ctx.subject,
        ctx.vault.vaultId,
        encoded,
      ]),
    )
    .digest();
}

function encodeCursor(ctx: SyncContext, cursor: Cursor) {
  const encoded = Buffer.from(JSON.stringify(cursor)).toString("base64url");
  return encoded + "." + signCursor(ctx, encoded).toString("base64url");
}

function decodeCursor(ctx: CursorOwner, token: string): Cursor | null {
  const [encoded, signature] = token.split(".");
  if (!encoded || !signature) return null;
  const bytes = Buffer.from(signature, "base64url");
  if (
    bytes.length !== 32 ||
    bytes.toString("base64url") !== signature ||
    !timingSafeEqual(bytes, signCursor(ctx, encoded))
  )
    return null;
  const value = JSON.parse(
    Buffer.from(encoded, "base64url").toString("utf8"),
  ) as Cursor;
  return (value.mode === "changes" || value.mode === "snapshot") &&
    integer(value.seq, 0) &&
    typeof value.stamp === "string" &&
    integer(value.expiresAt, 1) &&
    (value.keyVersion === undefined || integer(value.keyVersion, 1))
    ? value
    : null;
}

function partition(ctx: SyncContext) {
  return syncPartitionKey(ctx.subject, ctx.vault.vaultId, ctx.vault.keyVersion);
}

function key(ctx: SyncContext, entry: string) {
  return { vaultKey: S(partition(ctx)), entryKey: S(entry) };
}

function changeKey(seq: number) {
  return "change#" + String(seq).padStart(16, "0");
}

async function get(ctx: SyncContext, entry: string) {
  const { Item } = await ctx.db.send(
    new GetItemCommand({
      TableName: ctx.table,
      Key: key(ctx, entry),
      ConsistentRead: true,
    }),
  );
  return Item;
}

function sequence(item: Item | undefined) {
  if (!item) return 0;
  return positiveRevision(Number(item.sequence?.N));
}

function checkpoint(item: Item | undefined): Checkpoint {
  if (!item) return { seq: 0, stamp: "genesis" };
  const stamp = item.stamp?.S;
  if (!stamp) throw new Error("Missing sync checkpoint stamp");
  return { seq: sequence(item), stamp };
}

function headCondition(head: Checkpoint) {
  return head.seq === 0
    ? { ConditionExpression: "attribute_not_exists(entryKey)" }
    : {
      ConditionExpression: "#seq = :head AND #stamp = :stamp",
      ExpressionAttributeNames: { "#seq": "sequence", "#stamp": "stamp" },
      ExpressionAttributeValues: {
        ":head": N(head.seq),
        ":stamp": S(head.stamp),
      },
    };
}

export function rotationSourceCondition(
  ctx: CursorOwner & { now: number; table: string },
  token: string,
): TransactWriteItem | undefined {
  const cursor = decodeCursor(ctx, token);
  if (!cursor || cursor.mode !== "changes" ||
      cursor.expiresAt <= ctx.now ||
      (cursor.keyVersion ?? 1) !== ctx.vault.keyVersion) return;
  return {
    ConditionCheck: {
      TableName: ctx.table,
      Key: {
        vaultKey: S(syncPartitionKey(ctx.subject, ctx.vault.vaultId, ctx.vault.keyVersion)),
        entryKey: S("head"),
      },
      ...headCondition(cursor),
    },
  };
}

function serialize(item: Item, snapshotStartedAt?: number) {
  const common = {
    itemId: validateItemId(item.itemId?.S),
    revision: positiveRevision(Number(item.revision?.N)),
    sequence: positiveRevision(Number(item.sequence?.N)),
  };
  if (item.deletedAt?.N) {
    const deletedAt = positiveRevision(Number(item.deletedAt.N));
    if (
      snapshotStartedAt !== undefined &&
      deletedAt + retention <= snapshotStartedAt
    )
      return { ...common, kind: "fence" };
    return {
      ...common,
      kind: "delete",
      deletedAt,
    };
  }
  return {
    ...common,
    kind: "upsert",
    keyVersion: positiveRevision(Number(item.keyVersion?.N)),
    clientRevision: positiveRevision(Number(item.clientRevision?.N)),
    envelope: validateRecordEnvelopeV1(JSON.parse(item.envelope?.S ?? "null")),
  };
}

function authItemsFor(
  ctx: SyncContext,
  includeProof: boolean,
  activateReaderVersion?: number,
): TransactWriteItem[] {
  const auth = [...ctx.authorization];
  if (
    activateReaderVersion !== undefined &&
    ctx.readerGate &&
    activateReaderVersion > ctx.readerGate.currentMinReaderVersion &&
    ctx.readerGate.vaultCheckIndex >= 0 &&
    ctx.readerGate.vaultCheckIndex < auth.length
  ) {
    auth[ctx.readerGate.vaultCheckIndex] = {
      Update: {
        TableName: ctx.readerGate.vaultsTable,
        Key: ctx.readerGate.owner,
        ReturnValuesOnConditionCheckFailure: "ALL_OLD",
        ConditionExpression:
          "vaultId = :vault AND keyVersion = :version AND (attribute_not_exists(minReaderVersion) OR minReaderVersion <= :readerVer)",
        UpdateExpression: "SET minReaderVersion = :nextMinReader",
        ExpressionAttributeValues: {
          ":vault": S(ctx.vault.vaultId),
          ":version": N(ctx.vault.keyVersion),
          ":readerVer": N(ctx.readerGate.clientReaderVersion),
          ":nextMinReader": N(activateReaderVersion),
        },
      },
    };
  }
  return [...auth, ...(includeProof && ctx.proofWrite ? [ctx.proofWrite] : [])];
}

async function transact(
  ctx: SyncContext,
  writes: TransactWriteItem[] = [],
  includeProof = true,
  activateReaderVersion?: number,
) {
  await transactWriteWithConflictRetry(ctx.db, [
    ...authItemsFor(ctx, includeProof, activateReaderVersion),
    ...writes,
  ]);
  if (
    activateReaderVersion !== undefined &&
    ctx.readerGate &&
    activateReaderVersion > ctx.readerGate.currentMinReaderVersion
  ) {
    ctx.readerGate.currentMinReaderVersion = activateReaderVersion;
  }
}

type PushOutcome = {
  status: number;
  body: Record<string, unknown>;
  proofConsumed: boolean;
  nextHead?: Checkpoint;
};

async function applyPushMutation(
  ctx: SyncContext,
  mutation: Mutation,
  includeProof: boolean,
  prefetched?: {
    prior: Item | undefined;
    head: Checkpoint;
    item: Item | undefined;
  },
): Promise<PushOutcome> {
  if (
    mutation.vaultId !== ctx.vault.vaultId ||
    mutation.keyVersion !== ctx.vault.keyVersion
  ) {
    return {
      status: 409,
      body: { error: "vault_key_changed" },
      proofConsumed: false,
    };
  }
  const expiresAt = mutation.submittedAt + retention;
  if (mutation.submittedAt > ctx.now + 60) {
    return {
      status: 400,
      body: { error: "invalid_request" },
      proofConsumed: false,
    };
  }
  if (expiresAt <= ctx.now) {
    return {
      status: 410,
      body: { error: "mutation_expired" },
      proofConsumed: false,
    };
  }

  const itemKey = "item#" + mutation.itemId;
  const idemKey = "mutation#" + mutation.mutationId;
  const fingerprint = createHash("sha256")
    .update(JSON.stringify(mutation))
    .digest("base64url");
  const { prior, head, item } = prefetched
    ? prefetched
    : await Promise.all([
        get(ctx, idemKey),
        get(ctx, "head"),
        get(ctx, itemKey),
      ]).then(([fetchedPrior, state, fetchedItem]) => ({
        prior: fetchedPrior,
        head: checkpoint(state),
        item: fetchedItem,
      }));
  if (prior) {
    await transact(ctx, [], includeProof);
    if (prior.fingerprint?.S !== fingerprint) {
      return {
        status: 409,
        body: { error: "idempotency_conflict" },
        proofConsumed: includeProof,
      };
    }
    return {
      status: 200,
      body: {
        itemId: mutation.itemId,
        revision: positiveRevision(Number(prior.revision?.N)),
        sequence: sequence(prior),
      },
      proofConsumed: includeProof,
    };
  }

  const revision = item ? positiveRevision(Number(item.revision?.N)) : 0;
  if (
    revision !== mutation.expectedRevision ||
    (mutation.kind === "delete" && item?.deletedAt?.N)
  ) {
    await transact(ctx, [], includeProof);
    return {
      status: 409,
      body: {
        error: "item_revision_conflict",
        currentRevision: revision,
      },
      proofConsumed: includeProof,
    };
  }

  const next = head.seq + 1;
  const stampId = randomUUID();
  const stamp = S(stampId);
  if (!integer(next, 1) || !integer(revision + 1, 1))
    throw new Error("Sync counter exhausted");
  const result = {
    itemId: mutation.itemId,
    revision: revision + 1,
    sequence: next,
  };
  const previousAttachments = item?.attachmentIds?.SS ?? [];
  const desiredAttachments = mutation.kind === "upsert"
    ? mutation.attachmentIds ?? previousAttachments
    : [];
  const addedAttachments = mutation.kind === "upsert"
    ? [...new Set([
        ...(mutation.stagedAttachmentIds ?? []),
        ...desiredAttachments.filter((id) => !previousAttachments.includes(id)),
      ])]
    : [];
  const removedAttachments = [...new Set([
    ...(mutation.removedAttachmentIds ?? []),
    ...previousAttachments.filter((id) => !desiredAttachments.includes(id)),
  ])];
  const row = {
    itemId: S(result.itemId),
    revision: N(result.revision),
    sequence: N(next),
    ...(mutation.kind === "delete"
      ? { deletedAt: N(ctx.now) }
      : {
        keyVersion: N(mutation.keyVersion),
        clientRevision: N(mutation.clientRevision),
        envelope: S(JSON.stringify(mutation.envelope)),
        ...(desiredAttachments.length ? { attachmentIds: { SS: desiredAttachments } } : {}),
      }),
  };
  const activateReaderVersion =
    mutation.kind === "upsert" &&
    mutation.requiredReaderVersion !== undefined &&
    ctx.readerGate &&
    mutation.requiredReaderVersion > ctx.readerGate.currentMinReaderVersion
      ? mutation.requiredReaderVersion
      : undefined;
  try {
    const attachmentWrites = removedAttachments.length || addedAttachments.length
      ? await attachmentSyncWrites(
          ctx.db, ctx.table, ctx.subject, ctx.vault.vaultId, mutation.itemId, ctx.now,
          addedAttachments, removedAttachments,
        )
      : [];
    await transact(
      ctx,
      [
        {
          Put: {
            TableName: ctx.table,
            Item: { ...key(ctx, "head"), sequence: N(next), stamp },
            ...headCondition(head),
          },
        },
        {
          Put: {
            TableName: ctx.table,
            Item: { ...key(ctx, itemKey), ...row },
            ConditionExpression:
              revision === 0 ? "attribute_not_exists(entryKey)" : "#rev = :rev",
            ...(revision === 0
              ? {}
              : {
                ExpressionAttributeNames: { "#rev": "revision" },
                ExpressionAttributeValues: { ":rev": N(revision) },
              }),
          },
        },
        {
          Put: {
            TableName: ctx.table,
            Item: {
              ...key(ctx, changeKey(next)),
              ...row,
              stamp,
              expiresAt: N(ctx.now + retention),
            },
            ConditionExpression: "attribute_not_exists(entryKey)",
          },
        },
        {
          Put: {
            TableName: ctx.table,
            Item: {
              ...key(ctx, idemKey),
              revision: N(result.revision),
              sequence: N(result.sequence),
              fingerprint: S(fingerprint),
              expiresAt: N(expiresAt),
            },
            ConditionExpression: "attribute_not_exists(entryKey)",
          },
        },
        ...attachmentWrites,
      ],
      includeProof,
      activateReaderVersion,
    );
  } catch (error) {
    if (error instanceof AttachmentUploadExpired) {
      await transact(ctx, [], includeProof);
      return { status: 409, body: { error: "attachment_upload_expired" }, proofConsumed: includeProof };
    }
    const authLength = authItemsFor(ctx, includeProof).length;
    if (
      error instanceof TransactionCanceledException &&
      !error.CancellationReasons?.slice(0, authLength).some(
        (reason) => reason.Code === "ConditionalCheckFailed",
      )
    ) {
      logUnavailableError("sync_push_retry", error, "POST /api/v1/sync/push");
      return {
        status: 503,
        body: { error: "sync_retry" },
        proofConsumed: false,
      };
    }
    throw error;
  }
  return {
    status: 200,
    body: result,
    proofConsumed: includeProof,
    nextHead: { seq: next, stamp: stampId },
  };
}

export async function pushSync(ctx: SyncContext, mutation: Mutation) {
  const outcome = await applyPushMutation(ctx, mutation, true);
  if (outcome.nextHead) {
    await publishSyncHubNudge(ctx.vault.vaultId, outcome.nextHead.seq);
  }
  return reply(outcome.status, outcome.body);
}

async function batchGetSyncRows(
  ctx: SyncContext,
  entryKeys: string[],
): Promise<Map<string, Item>> {
  const unique = [...new Set(entryKeys)];
  const out = new Map<string, Item>();
  if (unique.length === 0) return out;
  const vaultKey = partition(ctx);
  try {
    for (let i = 0; i < unique.length; i += 100) {
      let keys: Record<string, AttributeValue>[] = unique
        .slice(i, i + 100)
        .map((entryKey) => ({ vaultKey: S(vaultKey), entryKey: S(entryKey) }));
      for (let attempt = 0; attempt < 4 && keys.length > 0; attempt += 1) {
        if (attempt > 0) {
          await new Promise((resolve) => setTimeout(resolve, 25 * attempt));
        }
        const res = await ctx.db.send(
          new BatchGetItemCommand({
            RequestItems: {
              [ctx.table]: { Keys: keys, ConsistentRead: true },
            },
          }),
        );
        if (!res || res.Responses === undefined) {
          throw new Error("batch_get_unsupported");
        }
        for (const item of res.Responses[ctx.table] ?? []) {
          const ek = item.entryKey?.S;
          if (ek) out.set(ek, item);
        }
        keys = res.UnprocessedKeys?.[ctx.table]?.Keys ?? [];
      }
      for (const leftover of keys) {
        const ek = leftover.entryKey?.S;
        if (!ek) continue;
        const item = await get(ctx, ek);
        if (item) out.set(ek, item);
      }
    }
    return out;
  } catch {
    // Graceful fallback when IAM or a test mock only handles GetItemCommand.
    const entries = await Promise.all(
      unique.map(async (ek) => [ek, await get(ctx, ek)] as const),
    );
    out.clear();
    for (const [ek, item] of entries) {
      if (item) out.set(ek, item);
    }
    return out;
  }
}

export async function pushSyncBatch(ctx: SyncContext, mutations: Mutation[]) {
  const eligible = mutations.filter(
    (mutation) =>
      mutation.vaultId === ctx.vault.vaultId &&
      mutation.keyVersion === ctx.vault.keyVersion &&
      mutation.submittedAt <= ctx.now + 60 &&
      mutation.submittedAt + retention > ctx.now,
  );
  let currentHead: Checkpoint | undefined;
  const prefetchedById = new Map<
    string,
    { prior: Item | undefined; item: Item | undefined }
  >();
  if (eligible.length > 0) {
    // PERF-12: Fetch head and all per-item/idempotency rows in a single BatchGetItem.
    const keysToFetch = ["head"];
    for (const mutation of eligible) {
      keysToFetch.push("mutation#" + mutation.mutationId);
      keysToFetch.push("item#" + mutation.itemId);
    }
    const fetched = await batchGetSyncRows(ctx, keysToFetch);
    currentHead = checkpoint(fetched.get("head"));
    for (const mutation of eligible) {
      prefetchedById.set(mutation.mutationId, {
        prior: fetched.get("mutation#" + mutation.mutationId),
        item: fetched.get("item#" + mutation.itemId),
      });
    }
  }

  let proofPending = Boolean(ctx.proofWrite);
  let pushedHead = 0;
  const results: Array<{ status: number; body: Record<string, unknown> }> = [];
  for (let index = 0; index < mutations.length; index++) {
    const mutation = mutations[index]!;
    const prefetched = prefetchedById.get(mutation.mutationId);
    const outcome = await applyPushMutation(
      ctx,
      mutation,
      proofPending,
      prefetched && currentHead ? { ...prefetched, head: currentHead } : undefined,
    );
    if (outcome.proofConsumed) proofPending = false;
    if (outcome.nextHead) {
      currentHead = outcome.nextHead;
      pushedHead = Math.max(pushedHead, outcome.nextHead.seq);
    }
    results.push({ status: outcome.status, body: outcome.body });
    if (outcome.status === 503) {
      for (let rest = index + 1; rest < mutations.length; rest++) {
        results.push({ status: 503, body: { error: "sync_retry" } });
      }
      break;
    }
  }
  if (proofPending) {
    await transact(ctx, [], true);
  }
  if (pushedHead > 0) {
    await publishSyncHubNudge(ctx.vault.vaultId, pushedHead);
  }
  return reply(200, { results });
}

export async function pullSync(
  ctx: SyncContext,
  token: string | undefined,
  pageSize: number,
) {
  const decoded = token ? decodeCursor(ctx, token) : null;
  if (token && !decoded) return reply(400, { error: "invalid_cursor" });
  if (decoded && (decoded.keyVersion ?? 1) !== ctx.vault.keyVersion) {
    await transact(ctx);
    return reply(409, { error: "vault_key_changed" });
  }

  const head = checkpoint(await get(ctx, "head"));
  const cursor: Cursor = decoded ?? {
    mode: "snapshot",
    ...head,
    expiresAt: ctx.now + snapshotLifetime,
    after: "",
    keyVersion: ctx.vault.keyVersion,
  };
  if (cursor.seq > head.seq) {
    await transact(ctx);
    return reply(409, { error: "sync_rollback" });
  }
  if (cursor.expiresAt <= ctx.now) {
    await transact(ctx);
    return reply(410, { error: "cursor_expired" });
  }

  if (cursor.seq === head.seq && cursor.stamp !== head.stamp) {
    await transact(ctx);
    return reply(409, { error: "sync_rollback" });
  }
  if (cursor.seq > 0 && cursor.seq < head.seq) {
    const lastSeen = await get(ctx, changeKey(cursor.seq));
    if (!lastSeen || !(Number(lastSeen.expiresAt?.N) > ctx.now)) {
      await transact(ctx);
      return reply(410, { error: "cursor_expired" });
    }
    if (checkpoint(lastSeen).stamp !== cursor.stamp) {
      await transact(ctx);
      return reply(409, { error: "sync_rollback" });
    }
  }

  const query = {
    TableName: ctx.table,
    ConsistentRead: true,
    ExpressionAttributeNames: { "#pk": "vaultKey", "#sk": "entryKey" },
  };
  if (cursor.mode === "snapshot") {
    if (cursor.seq !== head.seq) {
      await transact(ctx);
      return reply(409, { error: "snapshot_changed" });
    }
    const { Items = [], LastEvaluatedKey } = await ctx.db.send(
      new QueryCommand({
        ...query,
        KeyConditionExpression: "#pk = :owner AND begins_with(#sk, :prefix)",
        ExpressionAttributeValues: {
          ":owner": S(partition(ctx)),
          ":prefix": S("item#"),
        },
        ...(cursor.after
          ? { ExclusiveStartKey: key(ctx, "item#" + cursor.after) }
          : {}),
        Limit: pageSize + 1,
      }),
    );
    const page = Items.slice(0, pageSize);
    const snapshotStartedAt = cursor.expiresAt - snapshotLifetime;
    const changes = page.map((item) => serialize(item, snapshotStartedAt));
    const hasMore = Items.length > pageSize || !!LastEvaluatedKey;
    const after = page.at(-1)?.itemId?.S;
    if (hasMore && !after) throw new Error("Invalid snapshot page");
    // Snapshot pages are usable together only while the same head is current.
    try {
      await transact(ctx, [
        {
          ConditionCheck: {
            TableName: ctx.table,
            Key: key(ctx, "head"),
            ...headCondition(head),
          },
        },
      ]);
    } catch (error) {
      const authLength = authItemsFor(ctx, true).length;
      if (
        error instanceof TransactionCanceledException &&
        error.CancellationReasons?.slice(0, authLength).every(
          (reason) => reason.Code !== "ConditionalCheckFailed",
        ) &&
        error.CancellationReasons[authLength]?.Code ===
        "ConditionalCheckFailed"
      )
        return reply(409, { error: "snapshot_changed" });
      throw error;
    }
    const nextCursor =
      hasMore && after
        ? encodeCursor(ctx, { ...cursor, after })
        : encodeCursor(ctx, {
          mode: "changes",
          ...head,
          expiresAt: ctx.now + retention,
          keyVersion: ctx.vault.keyVersion,
        });
    const syncHub = !hasMore
      ? mintSyncHubCredentials(ctx.vault.vaultId, ctx.now)
      : undefined;
    return reply(200, {
      vaultId: ctx.vault.vaultId,
      keyVersion: ctx.vault.keyVersion,
      mode: cursor.mode,
      head: head.seq,
      changes,
      nextCursor,
      hasMore,
      ...(syncHub ? { syncHub } : {}),
    });
  }

  const { Items = [] } =
    cursor.seq === head.seq
      ? { Items: [] }
      : await ctx.db.send(
        new QueryCommand({
          ...query,
          KeyConditionExpression:
            "#pk = :owner AND #sk BETWEEN :first AND :last",
          ExpressionAttributeValues: {
            ":owner": S(partition(ctx)),
            ":first": S(changeKey(cursor.seq + 1)),
            ":last": S(changeKey(head.seq)),
          },
          Limit: pageSize,
        }),
      );
  await transact(ctx);
  if (
    (Items.length === 0 && cursor.seq < head.seq) ||
    Items.some(
      (item, index) =>
        !(Number(item.expiresAt?.N) > ctx.now) ||
        sequence(item) !== cursor.seq + index + 1,
    )
  )
    return reply(410, { error: "cursor_expired" });

  const last = Items.at(-1);
  const next = last ? checkpoint(last) : head;
  const nextCursor = encodeCursor(ctx, {
    mode: "changes",
    ...next,
    expiresAt: ctx.now + retention,
    keyVersion: ctx.vault.keyVersion,
  });
  const hasMore = next.seq < head.seq;
  const syncHub = !hasMore
    ? mintSyncHubCredentials(ctx.vault.vaultId, ctx.now)
    : undefined;
  return reply(200, {
    vaultId: ctx.vault.vaultId,
    keyVersion: ctx.vault.keyVersion,
    mode: cursor.mode,
    head: head.seq,
    changes: Items.map((item) => serialize(item)),
    nextCursor,
    hasMore,
    ...(syncHub ? { syncHub } : {}),
  });
}
