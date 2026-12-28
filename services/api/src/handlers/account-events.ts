import { randomUUID } from "node:crypto";
import {
  GetItemCommand,
  QueryCommand,
  type DynamoDBClient,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import {
  ACCOUNT_EVENT_LIMIT,
  ACCOUNT_EVENT_RETENTION_SECONDS,
  ACCOUNT_EVENT_TYPES,
  type AccountEventType,
  type AccountSecurityEvent,
} from "@passluma/crypto";

const prefix = "security-event#";
const notificationStateRecordId = "notification-state";
const vaultIdPattern = /^[A-Za-z0-9_-]{8,128}$/;
const noncePattern = /^[A-Za-z0-9_-]{16}$/;
const wrappedKeyCiphertextPattern = /^[A-Za-z0-9_-]{40,256}$/;
const receiptsCiphertextPattern = /^[A-Za-z0-9_-]{22,65536}$/;

export type SyncedNotificationState = {
  vaultId: string;
  keyVersion: number;
  wrappedKey: { nonce: string; ciphertext: string };
  receipts: { nonce: string; ciphertext: string };
  updatedAt: number;
};

export function parseNotificationState(
  input: unknown,
): SyncedNotificationState | null {
  if (!input || typeof input !== "object" || Array.isArray(input)) return null;
  const raw = input as Record<string, unknown>;
  const keys = Object.keys(raw);
  if (
    keys.length !== 5 ||
    !keys.every((k) =>
      ["vaultId", "keyVersion", "wrappedKey", "receipts", "updatedAt"].includes(
        k,
      ),
    )
  )
    return null;
  if (typeof raw.vaultId !== "string" || !vaultIdPattern.test(raw.vaultId))
    return null;
  if (
    typeof raw.keyVersion !== "number" ||
    !Number.isSafeInteger(raw.keyVersion) ||
    raw.keyVersion < 1 ||
    raw.keyVersion > 1_000_000
  )
    return null;
  if (
    typeof raw.updatedAt !== "number" ||
    !Number.isSafeInteger(raw.updatedAt) ||
    raw.updatedAt < 0
  )
    return null;
  const checkSealed = (
    value: unknown,
    ciphertextPattern: RegExp,
  ): { nonce: string; ciphertext: string } | null => {
    if (!value || typeof value !== "object" || Array.isArray(value))
      return null;
    const obj = value as Record<string, unknown>;
    const objKeys = Object.keys(obj);
    if (
      objKeys.length !== 2 ||
      typeof obj.nonce !== "string" ||
      typeof obj.ciphertext !== "string" ||
      !noncePattern.test(obj.nonce) ||
      !ciphertextPattern.test(obj.ciphertext)
    )
      return null;
    return { nonce: obj.nonce, ciphertext: obj.ciphertext };
  };
  const wrappedKey = checkSealed(raw.wrappedKey, wrappedKeyCiphertextPattern);
  const receipts = checkSealed(raw.receipts, receiptsCiphertextPattern);
  if (!wrappedKey || !receipts) return null;
  return {
    vaultId: raw.vaultId,
    keyVersion: raw.keyVersion,
    wrappedKey,
    receipts,
    updatedAt: raw.updatedAt,
  };
}

export function notificationStateWrite(
  table: string,
  subject: string,
  state: SyncedNotificationState,
): TransactWriteItem {
  return {
    Put: {
      TableName: table,
      Item: {
        subject: { S: subject },
        recordId: { S: notificationStateRecordId },
        vaultId: { S: state.vaultId },
        keyVersion: { N: String(state.keyVersion) },
        wrappedKeyNonce: { S: state.wrappedKey.nonce },
        wrappedKeyCiphertext: { S: state.wrappedKey.ciphertext },
        receiptsNonce: { S: state.receipts.nonce },
        receiptsCiphertext: { S: state.receipts.ciphertext },
        updatedAt: { N: String(state.updatedAt) },
      },
    },
  };
}

export async function readNotificationState(
  db: DynamoDBClient,
  table: string,
  subject: string,
): Promise<SyncedNotificationState | undefined> {
  const result = await db.send(
    new GetItemCommand({
      TableName: table,
      Key: {
        subject: { S: subject },
        recordId: { S: notificationStateRecordId },
      },
      ConsistentRead: true,
      ProjectionExpression:
        "vaultId, keyVersion, wrappedKeyNonce, wrappedKeyCiphertext, receiptsNonce, receiptsCiphertext, updatedAt",
    }),
  );
  const item = result?.Item;
  if (!item) return undefined;
  return (
    parseNotificationState({
      vaultId: item.vaultId?.S,
      keyVersion: Number(item.keyVersion?.N),
      wrappedKey: {
        nonce: item.wrappedKeyNonce?.S,
        ciphertext: item.wrappedKeyCiphertext?.S,
      },
      receipts: {
        nonce: item.receiptsNonce?.S,
        ciphertext: item.receiptsCiphertext?.S,
      },
      updatedAt: Number(item.updatedAt?.N),
    }) ?? undefined
  );
}

export function accountEventWrite(
  table: string,
  subject: string,
  type: AccountEventType,
  now: number,
): TransactWriteItem {
  return {
    Put: {
      TableName: table,
      Item: {
        subject: { S: subject },
        recordId: {
          S: prefix + new Date(now * 1000).toISOString() + "#" + randomUUID(),
        },
        eventType: { S: type },
        expiresAt: { N: String(now + ACCOUNT_EVENT_RETENTION_SECONDS) },
      },
    },
  };
}

export async function recentAccountEvents(
  db: DynamoDBClient,
  table: string,
  subject: string,
  now: number,
): Promise<AccountSecurityEvent[]> {
  const { Items } = await db.send(
    new QueryCommand({
      TableName: table,
      KeyConditionExpression:
        "subject = :owner AND recordId BETWEEN :start AND :end",
      ExpressionAttributeValues: {
        ":owner": { S: subject },
        ":start": {
          S:
            prefix +
            new Date(
              (now - ACCOUNT_EVENT_RETENTION_SECONDS + 1) * 1000,
            ).toISOString(),
        },
        ":end": { S: prefix + new Date(now * 1000).toISOString() + "#~" },
      },
      ProjectionExpression: "recordId, eventType",
      ConsistentRead: true,
      ScanIndexForward: false,
      Limit: ACCOUNT_EVENT_LIMIT,
    }),
  );
  const events: AccountSecurityEvent[] = [];
  for (const item of Items ?? []) {
    const [, timestamp, id] = (item.recordId?.S ?? "").split("#");
    const type = ACCOUNT_EVENT_TYPES.find(
      (value) => value === item.eventType?.S,
    );
    const occurredAt = Date.parse(timestamp ?? "");
    if (id && type && Number.isFinite(occurredAt))
      events.push({ id, type, occurredAt });
  }
  return events;
}
