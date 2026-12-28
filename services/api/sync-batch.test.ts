import { randomBytes, randomUUID } from "node:crypto";
import {
  DynamoDBClient,
  GetItemCommand,
  TransactWriteItemsCommand,
  TransactionCanceledException,
} from "@aws-sdk/client-dynamodb";
import { afterEach, describe, expect, test, vi } from "vitest";
import { parseSyncRoute, pushSyncBatch } from "./src/handlers/sync.js";

afterEach(() => {
  vi.restoreAllMocks();
});

function sampleMutation(itemId: string, expectedRevision = 0) {
  return {
    kind: "upsert" as const,
    vaultId: "vault_batch_01",
    keyVersion: 1,
    mutationId: randomUUID(),
    submittedAt: 1_795_000_000,
    itemId,
    expectedRevision,
    clientRevision: expectedRevision + 1,
    envelope: {
      version: 1 as const,
      nonce: randomBytes(12).toString("base64url"),
      ciphertext: randomBytes(64).toString("base64url"),
    },
  };
}

describe("batch sync push", () => {
  test("parses valid batch push payloads and rejects duplicate itemIds or mutationIds", () => {
    const a = sampleMutation("item_batch_01");
    const b = sampleMutation("item_batch_02");
    const valid = parseSyncRoute({
      routeKey: "POST /api/v1/sync/push",
      body: JSON.stringify({ mutations: [a, b] }),
    });
    expect(valid?.name).toBe("syncPushBatch");

    const dupItem = parseSyncRoute({
      routeKey: "POST /api/v1/sync/push",
      body: JSON.stringify({
        mutations: [a, { ...a, mutationId: randomUUID() }],
      }),
    });
    expect(dupItem).toBeNull();

    const dupMut = parseSyncRoute({
      routeKey: "POST /api/v1/sync/push",
      body: JSON.stringify({
        mutations: [a, { ...b, mutationId: a.mutationId }],
      }),
    });
    expect(dupMut).toBeNull();
  });

  test("commits multiple mutations while consuming DPoP replay proof once per HTTP request", async () => {
    let headSeq = 0;
    let proofPutCount = 0;
    let authCheckCount = 0;

    const send = vi
      .spyOn(DynamoDBClient.prototype, "send")
      .mockImplementation((async (command: unknown) => {
        if (command instanceof GetItemCommand) {
          const entryKey = command.input.Key?.entryKey?.S;
          if (entryKey === "head" && headSeq > 0) {
            return {
              Item: {
                sequence: { N: String(headSeq) },
                stamp: { S: "stamp-1" },
              },
            };
          }
          if (entryKey === "item#item_conflict") {
            return {
              Item: { revision: { N: "2" }, sequence: { N: "1" } },
            };
          }
          return { Item: undefined };
        }
        if (command instanceof TransactWriteItemsCommand) {
          const items = command.input.TransactItems ?? [];
          authCheckCount += items.filter(
            (entry) => entry.ConditionCheck?.Key?.deviceId?.S === "dev-1",
          ).length;
          const proofs = items.filter(
            (entry) => entry.Put?.Item?.recordId?.S === "proof#dev-1#jti-1",
          );
          proofPutCount += proofs.length;
          if (proofs.length > 0 && proofPutCount > 1) {
            throw new TransactionCanceledException({
              $metadata: {},
              message: "Duplicate proof",
              CancellationReasons: [{ Code: "ConditionalCheckFailed" }],
            });
          }
          if (items.some((entry) => entry.Put?.Item?.entryKey?.S === "head")) {
            headSeq++;
          }
          return {};
        }
        return {};
      }) as never);

    const m1 = sampleMutation("item_ok_1");
    const m2 = sampleMutation("item_conflict", 0);
    const m3 = sampleMutation("item_ok_2");
    const response = await pushSyncBatch(
      {
        db: new DynamoDBClient({}),
        table: "sync-table",
        signingKey: Buffer.alloc(32, 7),
        subject: "sub-1",
        vault: { vaultId: "vault_batch_01", keyVersion: 1 },
        now: 1_795_000_010,
        authorization: [
          {
            ConditionCheck: {
              TableName: "devices",
              Key: { subject: { S: "sub-1" }, deviceId: { S: "dev-1" } },
              ConditionExpression: "deviceStatus = :active",
              ExpressionAttributeValues: { ":active": { S: "active" } },
            },
          },
        ],
        proofWrite: {
          Put: {
            TableName: "access",
            Item: {
              subject: { S: "sub-1" },
              recordId: { S: "proof#dev-1#jti-1" },
              expiresAt: { N: "1795000070" },
            },
            ConditionExpression: "attribute_not_exists(recordId)",
          },
        },
      },
      [m1, m2, m3],
    );

    expect(send).toHaveBeenCalled();
    expect(response.statusCode).toBe(200);
    expect(proofPutCount).toBe(1);
    expect(authCheckCount).toBe(3);
    expect(JSON.parse(response.body)).toEqual({
      results: [
        {
          status: 200,
          body: { itemId: "item_ok_1", revision: 1, sequence: 1 },
        },
        {
          status: 409,
          body: { error: "item_revision_conflict", currentRevision: 2 },
        },
        {
          status: 200,
          body: { itemId: "item_ok_2", revision: 1, sequence: 2 },
        },
      ],
    });
  });
});
