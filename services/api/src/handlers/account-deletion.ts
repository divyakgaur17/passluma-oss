import { randomUUID } from "node:crypto";
import {
  AdminDeleteUserCommand,
  AdminDisableUserCommand,
  AdminUserGlobalSignOutCommand,
  CognitoIdentityProviderClient,
  UserNotFoundException,
} from "@aws-sdk/client-cognito-identity-provider";
import {
  BatchWriteItemCommand,
  ConditionalCheckFailedException,
  DeleteItemCommand,
  DynamoDBClient,
  GetItemCommand,
  PutItemCommand,
  QueryCommand,
  ScanCommand,
  UpdateItemCommand,
  type AttributeValue,
} from "@aws-sdk/client-dynamodb";
import {
  attachmentPartitionKey,
  purgeSubjectAttachmentsFromS3,
} from "./attachments.js";
import { S } from "./gateway.js";
import { purgeSubjectSharingRecords } from "./sharing.js";
import { syncPartitionKey } from "./sync.js";

const db = new DynamoDBClient({});
const cognito = new CognitoIdentityProviderClient({});
const markerRetentionMs = 35 * 86400 * 1000;
const sweepLeaseKey = { subject: S("#account-removal-sweep") };

async function batchDeletePartitionKeys(
  table: string,
  partitionKey: string,
  partitionValue: string,
  sortKey: string,
  values: readonly string[],
  abortSignal?: AbortSignal,
) {
  const options = abortSignal ? { abortSignal } : undefined;
  for (let i = 0; i < values.length; i += 25) {
    const chunk = values.slice(i, i + 25);
    if (chunk.length === 1) {
      await db.send(
        new DeleteItemCommand({
          TableName: table,
          Key: { [partitionKey]: S(partitionValue), [sortKey]: S(chunk[0]!) },
        }),
        options,
      );
      continue;
    }
    let pending = chunk.map((val) => ({
      DeleteRequest: {
        Key: { [partitionKey]: S(partitionValue), [sortKey]: S(val) },
      },
    }));
    try {
      for (let attempt = 0; attempt < 4 && pending.length > 0; attempt += 1) {
        if (attempt > 0) {
          await new Promise((resolve) => setTimeout(resolve, 25 * attempt));
        }
        const res = await db.send(
          new BatchWriteItemCommand({ RequestItems: { [table]: pending } }),
          options,
        );
        const next = res.UnprocessedItems?.[table];
        pending = Array.isArray(next)
          ? (next.filter((w) => w.DeleteRequest?.Key) as typeof pending)
          : [];
      }
      if (pending.length > 0) {
        await Promise.all(
          pending.map((w) =>
            db.send(
              new DeleteItemCommand({
                TableName: table,
                Key: w.DeleteRequest.Key,
              }),
              options,
            ),
          ),
        );
      }
    } catch (err) {
      const errName = (err as { name?: string } | null)?.name;
      if (errName === "AccessDeniedException") {
        await Promise.all(
          chunk.map((val) =>
            db.send(
              new DeleteItemCommand({
                TableName: table,
                Key: { [partitionKey]: S(partitionValue), [sortKey]: S(val) },
              }),
              options,
            ),
          ),
        );
        continue;
      }
      throw err;
    }
  }
}

async function deletePartition(
  table: string,
  partitionKey: string,
  partitionValue: string,
  sortKey: string,
  matches: (value: string) => boolean = () => true,
  abortSignal?: AbortSignal,
  prefixes?: readonly string[],
) {
  const options = abortSignal ? { abortSignal } : undefined;
  const queryPrefix = async (prefix?: string) => {
    let cursor: Record<string, AttributeValue> | undefined;
    do {
      const page = await db.send(
        new QueryCommand({
          TableName: table,
          KeyConditionExpression:
            prefix !== undefined
              ? "#partition = :owner AND begins_with(#sort, :prefix)"
              : "#partition = :owner",
          ProjectionExpression: "#sort",
          ExpressionAttributeNames: {
            "#partition": partitionKey,
            "#sort": sortKey,
          },
          ExpressionAttributeValues: {
            ":owner": S(partitionValue),
            ...(prefix !== undefined ? { ":prefix": S(prefix) } : {}),
          },
          ConsistentRead: true,
          ExclusiveStartKey: cursor,
          Limit: 100,
        }),
        options,
      );
      const toDelete: string[] = [];
      for (const item of page.Items ?? []) {
        const value = item[sortKey]?.S;
        if (value && matches(value)) {
          toDelete.push(value);
        }
      }
      if (toDelete.length > 0) {
        await batchDeletePartitionKeys(
          table,
          partitionKey,
          partitionValue,
          sortKey,
          toDelete,
          abortSignal,
        );
      }
      cursor = page.LastEvaluatedKey;
    } while (cursor);
  };

  if (prefixes && prefixes.length > 0) {
    await Promise.all(prefixes.map((prefix) => queryPrefix(prefix)));
  } else {
    await queryPrefix();
  }
}

export async function finishAccountShutdown(
  subject: string,
  abortSignal?: AbortSignal,
) {
  const options = abortSignal ? { abortSignal } : undefined;
  const UserPoolId = process.env.USER_POOL_ID;
  if (!UserPoolId) throw new Error("Account deletion requires a user pool");
  try {
    await cognito.send(
      new AdminUserGlobalSignOutCommand({ UserPoolId, Username: subject }),
      options,
    );
    await cognito.send(
      new AdminDisableUserCommand({ UserPoolId, Username: subject }),
      options,
    );
  } catch (error) {
    if (!(error instanceof UserNotFoundException)) throw error;
  }

  // PERF-6: Query only targeted access prefixes instead of scanning thousands of
  // idem# / security-event# records during shutdown's 1s/5s budget.
  await deletePartition(
    process.env.DEVICE_ACCESS_TABLE!,
    "subject",
    subject,
    "recordId",
    (id) =>
      id === "pending" ||
      id.startsWith("session#") ||
      id.startsWith("stepup#") ||
      id.startsWith("stepup-op#"),
    abortSignal,
    ["pending", "session#", "stepup#", "stepup-op#"],
  );
  await db.send(
    new UpdateItemCommand({
      TableName: process.env.PROFILES_TABLE!,
      Key: { subject: S(subject) },
      ConditionExpression: "accountStatus = :deleting",
      UpdateExpression:
        "SET deletionShutdownAt = if_not_exists(deletionShutdownAt, :now)",
      ExpressionAttributeValues: {
        ":deleting": S("deleting"),
        ":now": S(new Date().toISOString()),
      },
    }),
    options,
  );
}

async function removeAccount(
  subject: string,
  deadline: string,
  userPoolId: string,
) {
  const owner = { subject: S(subject) };
  const vaultTable = process.env.VAULTS_TABLE;
  const syncTable = process.env.SYNC_TABLE;
  if (vaultTable) {
    if (syncTable) {
      const { Item: vault } = await db.send(
        new GetItemCommand({
          TableName: vaultTable,
          Key: owner,
          ProjectionExpression: "vaultId, keyVersion",
          ConsistentRead: true,
        }),
      );
      if (vault) {
        if (!vault.vaultId?.S)
          throw new Error("Account vault has no partition identifier");
        const maxKeyVersion = Math.max(1, Number(vault.keyVersion?.N ?? 1));
        // Include keyVersion + 1 so any staged key-rotation partition is also purged.
        for (let kv = 1; kv <= maxKeyVersion + 1; kv++) {
          await deletePartition(
            syncTable,
            "vaultKey",
            syncPartitionKey(subject, vault.vaultId.S, kv),
            "entryKey",
          );
        }
        await deletePartition(
          syncTable,
          "vaultKey",
          attachmentPartitionKey(subject, vault.vaultId.S),
          "entryKey",
        );
      }
    }
    await db.send(new DeleteItemCommand({ TableName: vaultTable, Key: owner }));
  }
  if (process.env.ATTACHMENTS_BUCKET) {
    await purgeSubjectAttachmentsFromS3(
      process.env.ATTACHMENTS_BUCKET,
      subject,
    );
  }
  if (process.env.SHARING_TABLE) {
    await purgeSubjectSharingRecords(db, process.env.SHARING_TABLE, subject);
  }
  await deletePartition(
    process.env.DEVICE_ACCESS_TABLE!,
    "subject",
    subject,
    "recordId",
  );
  await deletePartition(
    process.env.DEVICES_TABLE!,
    "subject",
    subject,
    "deviceId",
  );
  try {
    await cognito.send(
      new AdminDeleteUserCommand({ UserPoolId: userPoolId, Username: subject }),
    );
  } catch (error) {
    if (!(error instanceof UserNotFoundException)) throw error;
  }
  const removedAt = Date.now();
  await db.send(
    new PutItemCommand({
      TableName: process.env.PROFILES_TABLE!,
      Item: {
        ...owner,
        accountStatus: S("removed"),
        removedAt: S(new Date(removedAt).toISOString()),
        removalMarkerExpiresAt: S(
          new Date(removedAt + markerRetentionMs).toISOString(),
        ),
      },
      ConditionExpression:
        "accountStatus = :deleting AND deletionScheduledFor = :deadline",
      ExpressionAttributeValues: {
        ":deleting": S("deleting"),
        ":deadline": S(deadline),
      },
    }),
  );
}

async function processSweepPage(
  items: Record<string, AttributeValue>[],
  TableName: string,
  userPoolId: string,
  now: string,
  nowMs: number,
  counts: {
    shutdowns: number;
    removals: number;
    expiredMarkers: number;
    failures: number;
  },
) {
  for (const profile of items) {
    const subject = profile.subject?.S;
    try {
      if (!subject) throw new Error("Missing account subject");
      if (profile.accountStatus?.S === "removed") {
        await db.send(
          new DeleteItemCommand({
            TableName,
            Key: { subject: S(subject) },
            ConditionExpression:
              "accountStatus = :removed AND removalMarkerExpiresAt <= :now",
            ExpressionAttributeValues: {
              ":removed": S("removed"),
              ":now": S(now),
            },
          }),
        );
        counts.expiredMarkers++;
        continue;
      }
      const deadline = profile.deletionScheduledFor?.S;
      if (!deadline || !Number.isFinite(Date.parse(deadline))) {
        throw new Error("Invalid account removal deadline");
      }
      if (!profile.deletionShutdownAt?.S) {
        await finishAccountShutdown(subject);
        counts.shutdowns++;
      }
      if (Date.parse(deadline) <= nowMs) {
        await removeAccount(subject, deadline, userPoolId);
        counts.removals++;
      }
    } catch {
      counts.failures++;
    }
  }
}

export async function handler(
  _event: unknown,
  context: { getRemainingTimeInMillis(): number },
) {
  const TableName = process.env.PROFILES_TABLE;
  const userPoolId = process.env.USER_POOL_ID;
  if (
    !TableName ||
    !userPoolId ||
    !process.env.DEVICE_ACCESS_TABLE ||
    !process.env.DEVICES_TABLE ||
    (process.env.SYNC_TABLE && !process.env.VAULTS_TABLE)
  ) {
    throw new Error("Account removal configuration is incomplete");
  }
  const holder = S(randomUUID());
  const now = Date.now();
  try {
    await db.send(
      new PutItemCommand({
        TableName,
        Item: {
          ...sweepLeaseKey,
          holder,
          // A timed-out invocation must stop before the lease can be taken over.
          leaseExpiresAt: {
            N: String(now + context.getRemainingTimeInMillis() + 30_000),
          },
        },
        ConditionExpression:
          "attribute_not_exists(subject) OR leaseExpiresAt <= :now",
        ExpressionAttributeValues: { ":now": { N: String(now) } },
      }),
    );
  } catch (error) {
    if (!(error instanceof ConditionalCheckFailedException)) throw error;
    return { skipped: "sweep_in_progress" };
  }

  try {
    return await sweepAccounts(TableName, userPoolId);
  } finally {
    try {
      await db.send(
        new DeleteItemCommand({
          TableName,
          Key: sweepLeaseKey,
          ConditionExpression: "holder = :holder",
          ExpressionAttributeValues: { ":holder": holder },
        }),
      );
    } catch (error) {
      if (!(error instanceof ConditionalCheckFailedException)) {
        console.warn(
          JSON.stringify({ event: "account_removal_lease_release_failed" }),
        );
      }
    }
  }
}

async function sweepAccounts(TableName: string, userPoolId: string) {
  const statusIndex = process.env.PROFILES_STATUS_INDEX;
  const nowMs = Date.now();
  const now = new Date(nowMs).toISOString();
  const counts = { shutdowns: 0, removals: 0, expiredMarkers: 0, failures: 0 };
  const projection =
    "subject, accountStatus, deletionShutdownAt, deletionScheduledFor, removalMarkerExpiresAt";

  if (statusIndex) {
    for (const [status, filter] of [
      [
        "deleting",
        "attribute_not_exists(deletionShutdownAt) OR deletionScheduledFor <= :now",
      ],
      ["removed", "removalMarkerExpiresAt <= :now"],
    ] as const) {
      let cursor: Record<string, AttributeValue> | undefined;
      do {
        const page = await db.send(
          new QueryCommand({
            TableName,
            IndexName: statusIndex,
            KeyConditionExpression: "accountStatus = :status",
            FilterExpression: filter,
            ProjectionExpression: projection,
            ExpressionAttributeValues: { ":status": S(status), ":now": S(now) },
            ExclusiveStartKey: cursor,
          }),
        );
        await processSweepPage(
          page.Items ?? [],
          TableName,
          userPoolId,
          now,
          nowMs,
          counts,
        );
        cursor = page.LastEvaluatedKey;
      } while (cursor);
    }
  } else {
    let cursor: Record<string, AttributeValue> | undefined;
    do {
      const page = await db.send(
        new ScanCommand({
          TableName,
          FilterExpression:
            "(accountStatus = :deleting AND (attribute_not_exists(deletionShutdownAt) OR deletionScheduledFor <= :now)) OR (accountStatus = :removed AND removalMarkerExpiresAt <= :now)",
          ProjectionExpression: projection,
          ExpressionAttributeValues: {
            ":deleting": S("deleting"),
            ":removed": S("removed"),
            ":now": S(now),
          },
          ConsistentRead: true,
          ExclusiveStartKey: cursor,
        }),
      );
      await processSweepPage(
        page.Items ?? [],
        TableName,
        userPoolId,
        now,
        nowMs,
        counts,
      );
      cursor = page.LastEvaluatedKey;
    } while (cursor);
  }
  console.info(JSON.stringify({ event: "account_removal_sweep", ...counts }));
  if (counts.failures)
    throw new Error("Account removal sweep has unfinished operations");
  return counts;
}
