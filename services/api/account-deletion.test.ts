import {
  CognitoIdentityProviderClient,
} from "@aws-sdk/client-cognito-identity-provider";
import {
  ConditionalCheckFailedException,
  DeleteItemCommand,
  DynamoDBClient,
  GetItemCommand,
  PutItemCommand,
  QueryCommand,
  ScanCommand,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import { afterEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/account-deletion.js";
import { purgeSubjectSharingRecords } from "./src/handlers/sharing.js";

const context = { getRemainingTimeInMillis: () => 300_000 };

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test("uses status GSI queries instead of scanning all profiles when PROFILES_STATUS_INDEX is configured", async () => {
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("PROFILES_STATUS_INDEX", "accountStatus-index");
  vi.stubEnv("DEVICES_TABLE", "devices");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
  vi.stubEnv("USER_POOL_ID", "ap-south-1_Synthetic");

  const queriedStatuses: string[] = [];
  const deletedSubjects: string[] = [];
  const scanSpy = vi.fn();

  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation((async (
    command: unknown,
  ) => {
    if (command instanceof ScanCommand) {
      scanSpy();
      return { Items: [] };
    }
    if (command instanceof QueryCommand) {
      const status = command.input.ExpressionAttributeValues?.[":status"]?.S;
      if (status) queriedStatuses.push(status);
      expect(command.input.IndexName).toBe("accountStatus-index");
      if (status === "removed") {
        return {
          Items: [
            {
              subject: { S: "sub-expired-marker" },
              accountStatus: { S: "removed" },
              removalMarkerExpiresAt: { S: "2020-01-01T00:00:00.000Z" },
            },
          ],
        };
      }
      return { Items: [] };
    }
    if (command instanceof DeleteItemCommand) {
      const sub = command.input.Key?.subject?.S;
      if (sub && sub !== "#account-removal-sweep") deletedSubjects.push(sub);
      return {};
    }
    return {};
  }) as never);

  const summary = await handler({}, context);
  expect(scanSpy).not.toHaveBeenCalled();
  expect(queriedStatuses).toEqual(["deleting", "removed"]);
  expect(deletedSubjects).toEqual(["sub-expired-marker"]);
  expect(summary).toEqual({
    shutdowns: 0,
    removals: 0,
    expiredMarkers: 1,
    failures: 0,
  });
});

test("runs one account removal sweep at a time and releases the lease on failure", async () => {
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("PROFILES_STATUS_INDEX", undefined);
  vi.stubEnv("DEVICES_TABLE", "devices");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
  vi.stubEnv("USER_POOL_ID", "ap-south-1_Synthetic");

  const started = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<void>();
  let holder: string | undefined;
  const sweep = vi.fn(async () => {
    started.resolve();
    await finish.promise;
    throw new Error("Synthetic sweep failure");
  });
  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation((async (
    command: unknown,
  ) => {
    if (command instanceof PutItemCommand) {
      expect(command.input.ConditionExpression).toBe(
        "attribute_not_exists(subject) OR leaseExpiresAt <= :now",
      );
      if (holder) throw new ConditionalCheckFailedException({ $metadata: {} });
      holder = command.input.Item?.holder?.S;
      const acquiredAt = Number(
        command.input.ExpressionAttributeValues?.[":now"]?.N,
      );
      expect(Number(command.input.Item?.leaseExpiresAt?.N) - acquiredAt).toBe(
        330_000,
      );
    }
    if (command instanceof ScanCommand) return sweep();
    if (command instanceof DeleteItemCommand) {
      expect(command.input.ConditionExpression).toBe("holder = :holder");
      expect(command.input.ExpressionAttributeValues?.[":holder"]?.S).toBe(
        holder,
      );
      holder = undefined;
    }
    return {};
  }) as never);

  const first = handler({}, context);
  await started.promise;
  await expect(handler({}, context)).resolves.toEqual({
    skipped: "sweep_in_progress",
  });
  expect(sweep).toHaveBeenCalledOnce();
  finish.resolve();
  await expect(first).rejects.toThrow("Synthetic sweep failure");
  expect(holder).toBeUndefined();
});

test("keeps the sharing index available when account-removal revocation must retry", async () => {
  const subject = "sub-being-removed";
  const sharedItem = {
    pk: { S: "USER#" + subject },
    sk: { S: "OUTGOING#share1" },
    shareId: { S: "share1" },
  };
  let transientFailure = true;
  const deleted: string[] = [];
  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
    async (command: unknown) => {
      if (command instanceof QueryCommand)
        return { Items: deleted.length ? [] : [sharedItem] };
      if (command instanceof UpdateItemCommand) {
        if (transientFailure) throw new Error("Synthetic DynamoDB outage");
        expect(command.input.UpdateExpression).toContain(
          "REMOVE recipientWrappedKey, ownerWrappedKey",
        );
      }
      if (command instanceof DeleteItemCommand)
        deleted.push(command.input.Key?.sk?.S ?? "");
      return {};
    },
  );
  const client = new DynamoDBClient({});
  await expect(
    purgeSubjectSharingRecords(client, "sharing", subject),
  ).rejects.toThrow("Synthetic DynamoDB outage");
  expect(deleted).toEqual([]);
  transientFailure = false;
  await purgeSubjectSharingRecords(client, "sharing", subject);
  expect(deleted).toEqual(["OUTGOING#share1"]);
});

test("removeAccount purges staged keyVersion+1 sync partitions and purgeSubjectSharingRecords cleans up share orphans", async () => {
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("PROFILES_STATUS_INDEX", "accountStatus-index");
  vi.stubEnv("DEVICES_TABLE", "devices");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
  vi.stubEnv("VAULTS_TABLE", "vaults");
  vi.stubEnv("SYNC_TABLE", "sync");
  vi.stubEnv("USER_POOL_ID", "ap-south-1_Synthetic");

  const queriedSyncPartitions: string[] = [];
  vi.spyOn(CognitoIdentityProviderClient.prototype, "send").mockResolvedValue({} as never);
  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation((async (
    command: unknown,
  ) => {
    if (command instanceof QueryCommand) {
      const status = command.input.ExpressionAttributeValues?.[":status"]?.S;
      if (status === "deleting") {
        return {
          Items: [
            {
              subject: { S: "sub-del-1" },
              accountStatus: { S: "deleting" },
              deletionScheduledFor: { S: "2020-01-01T00:00:00.000Z" },
              shutdownCompletedAt: { S: "2020-01-01T00:00:00.000Z" },
            },
          ],
        };
      }
      if (command.input.TableName === "sync") {
        const pk = command.input.ExpressionAttributeValues?.[":owner"]?.S;
        if (pk) queriedSyncPartitions.push(pk);
      }
      return { Items: [] };
    }
    if (command instanceof GetItemCommand && command.input.TableName === "vaults") {
      return {
        Item: {
          subject: { S: "sub-del-1" },
          vaultId: { S: "vault_del_1" },
          keyVersion: { N: "2" },
        },
      };
    }
    return {};
  }) as never);

  const summary = await handler({}, context);
  expect(summary.removals).toBe(1);
  expect(queriedSyncPartitions).toEqual(
    expect.arrayContaining([
      "sub-del-1#vault_del_1",
      "sub-del-1#vault_del_1#v2",
      "sub-del-1#vault_del_1#v3",
    ]),
  );

  // Verify purgeSubjectSharingRecords deletes SHARE# META+EVENT rows when counterparty edge is gone.
  const deletedKeys: string[] = [];
  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation((async (
    command: unknown,
  ) => {
    if (command instanceof QueryCommand) {
      const pk = command.input.ExpressionAttributeValues?.[":pk"]?.S;
      if (pk === "USER#alice") {
        return {
          Items: [{ pk: { S: "USER#alice" }, sk: { S: "OUTGOING#s1" }, shareId: { S: "s1" } }],
        };
      }
      if (pk === "USER#bob") return { Items: [] };
      if (pk === "SHARE#s1") {
        return {
          Items: [
            { pk: { S: "SHARE#s1" }, sk: { S: "META" } },
            { pk: { S: "SHARE#s1" }, sk: { S: "EVENT#1" } },
          ],
        };
      }
    }
    if (command instanceof UpdateItemCommand) {
      expect(command.input.UpdateExpression).toContain("ttlExpiresAt");
      return {
        Attributes: {
          ownerSubject: { S: "alice" },
          recipientSubject: { S: "bob" },
        },
      };
    }
    if (command instanceof DeleteItemCommand) {
      deletedKeys.push(`${command.input.Key?.pk?.S}/${command.input.Key?.sk?.S}`);
    }
    return {};
  }) as never);

  await purgeSubjectSharingRecords(new DynamoDBClient({}), "sharing", "alice");
  expect(deletedKeys).toEqual([
    "SHARE#s1/META",
    "SHARE#s1/EVENT#1",
    "USER#alice/OUTGOING#s1",
  ]);
});
