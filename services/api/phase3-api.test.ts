import { createHash, randomUUID } from "node:crypto";
import {
  CognitoIdentityProviderClient,
  UserNotFoundException,
} from "@aws-sdk/client-cognito-identity-provider";
import {
  BatchGetItemCommand,
  ConditionalCheckFailedException,
  DeleteItemCommand,
  DynamoDBClient,
  GetItemCommand,
  QueryCommand,
  TransactWriteItemsCommand,
  TransactionCanceledException,
  UpdateItemCommand,
  type AttributeValue,
} from "@aws-sdk/client-dynamodb";
import {
  CopyObjectCommand,
  DeleteObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  S3Client,
} from "@aws-sdk/client-s3";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  createEncryptedSharePackage,
  createSharingIdentity,
  decryptSharedItemPackage,
  encryptAttachmentBlob,
  encryptRecord,
  importAesGcmKey,
  initializeCloudVaultKeyMaterial,
  randomBytes,
  rotateSharePackageKey,
  sealSharingKeyring,
  updateSharedItemPackage,
  utf8Bytes,
  validateVaultRecordPlaintext,
} from "@passluma/crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { handler as shareLinkHandler } from "./src/handlers/share-link.js";
import { handler as vaultHandler } from "./src/handlers/vault.js";

const aliceSub = "a0000000-0000-4000-8000-000000000001";
const bobSub = "b0000000-0000-4000-8000-000000000002";
const issuer =
  "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Synthetic";
const origin = "https://a123456789.execute-api.ap-south-1.amazonaws.com";
const digest = (v: string) =>
  createHash("sha256").update(v).digest("base64url");

type DeviceActor = {
  subject: string;
  grant: string;
  pair: Awaited<ReturnType<typeof generateKeyPair>>;
  jwk: Awaited<ReturnType<typeof exportJWK>>;
  publicKeyJson: string;
  deviceId: string;
};

async function makeDeviceActor(subject: string): Promise<DeviceActor> {
  const pair = await generateKeyPair("ES256");
  const jwk = await exportJWK(pair.publicKey);
  const normalized = { crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y };
  const publicKeyJson = JSON.stringify(normalized);
  return {
    subject,
    grant: randomUUID(),
    pair,
    jwk,
    publicKeyJson,
    deviceId: digest(publicKeyJson),
  };
}

describe("Phase 3 API handlers: Encrypted Attachments & Sharing Center", () => {
  let aliceActor: DeviceActor;
  let bobActor: DeviceActor;
  let tables: Map<string, Map<string, Record<string, AttributeValue>>>;
  let s3Objects: Map<string, { size: number; checksum: string }>;
  let failS3Delete: boolean;

  function tableKey(
    tableName: string,
    key: Record<string, AttributeValue>,
  ): string {
    if (tableName === "profiles" || tableName === "vaults") {
      return key.subject?.S ?? "";
    }
    if (tableName === "devices") {
      return `${key.subject?.S ?? ""}#${key.deviceId?.S ?? ""}`;
    }
    if (tableName === "access") {
      return `${key.subject?.S ?? ""}#${key.recordId?.S ?? ""}`;
    }
    if (tableName === "sync") {
      return `${key.vaultKey?.S ?? ""}\n${key.entryKey?.S ?? ""}`;
    }
    if (tableName === "sharing") {
      return `${key.pk?.S ?? ""}\n${key.sk?.S ?? ""}`;
    }
    throw new Error(`Unknown table ${tableName}`);
  }

  function applySimpleUpdate(
    existing: Record<string, AttributeValue> | undefined,
    key: Record<string, AttributeValue>,
    expr: string,
    names?: Record<string, string>,
    values?: Record<string, AttributeValue>,
  ): Record<string, AttributeValue> {
    const next: Record<string, AttributeValue> = { ...(existing ?? {}), ...key };
    const resolveName = (token: string) => names?.[token.trim()] ?? token.trim();
    if (expr.startsWith("ADD ")) {
      for (const clause of expr.slice(4).split(",")) {
        const [name, value] = clause.trim().split(/\s+/);
        const key = resolveName(name!);
        next[key] = { N: String(Number(next[key]?.N ?? 0) + Number(values?.[value!]?.N)) };
      }
      return next;
    }
    const removeIdx = expr.indexOf(" REMOVE ");
    const setPart = (
      removeIdx >= 0 ? expr.slice(0, removeIdx) : expr
    ).replace(/^SET\s+/i, "");
    const removePart =
      removeIdx >= 0 ? expr.slice(removeIdx + " REMOVE ".length) : "";

    for (const clause of setPart.split(/,(?![^()]*\))/)) {
      const eq = clause.indexOf("=");
      if (eq < 0) continue;
      const attr = resolveName(clause.slice(0, eq));
      const rhs = clause.slice(eq + 1).trim();
      const plusMatch =
        /^if_not_exists\(([^,]+),\s*(:[A-Za-z0-9_]+)\)\s*\+\s*(:[A-Za-z0-9_]+)$/.exec(
          rhs,
        );
      if (plusMatch) {
        const checkAttr = resolveName(plusMatch[1]!);
        const fallback = Number(values?.[plusMatch[2]!]?.N ?? 0);
        const delta = Number(values?.[plusMatch[3]!]?.N ?? 0);
        const cur = next[checkAttr]?.N !== undefined ? Number(next[checkAttr]!.N) : fallback;
        next[attr] = { N: String(cur + delta) };
      } else if (rhs.startsWith(":")) {
        const val = values?.[rhs];
        if (val) next[attr] = val;
      }
    }
    if (removePart) {
      for (const rawAttr of removePart.split(",")) {
        delete next[resolveName(rawAttr)];
      }
    }
    return next;
  }

  beforeEach(async () => {
    aliceActor = await makeDeviceActor(aliceSub);
    bobActor = await makeDeviceActor(bobSub);
    tables = new Map([
      ["profiles", new Map()],
      ["devices", new Map()],
      ["access", new Map()],
      ["vaults", new Map()],
      ["sync", new Map()],
      ["sharing", new Map()],
    ]);
    s3Objects = new Map();
    failS3Delete = false;

    vi.stubEnv("AWS_REGION", "ap-south-1");
    vi.stubEnv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE");
    vi.stubEnv(
      "AWS_SECRET_ACCESS_KEY",
      "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    );
    vi.stubEnv("POOL_ISSUER", issuer);
    vi.stubEnv("USER_POOL_ID", "ap-south-1_Synthetic");
    vi.stubEnv("APP_CLIENT_ID", "syntheticclient");
    vi.stubEnv("PROFILES_TABLE", "profiles");
    vi.stubEnv("DEVICES_TABLE", "devices");
    vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
    vi.stubEnv("VAULTS_TABLE", "vaults");
    vi.stubEnv("SYNC_TABLE", "sync");
    vi.stubEnv("SHARING_TABLE", "sharing");
    vi.stubEnv("ATTACHMENTS_BUCKET", "passluma-test-attachments");
    vi.stubEnv("ATTACHMENT_QUOTA_BYTES", String(2 * 1024 * 1024)); // 2 MiB test quota
    vi.stubEnv("DEVICE_API_ORIGIN", origin);
    vi.stubEnv("ENABLE_VAULT_SYNC_ALL_ACCOUNTS", "true");
    vi.stubEnv("SYNC_CURSOR_KEY", Buffer.from(randomBytes(32)).toString("base64url"));

    // Seed active profiles, devices, and vaults for Alice and Bob.
    const [aliceInit, bobInit] = await Promise.all([
      initializeCloudVaultKeyMaterial({
        password: "AliceStrongMasterPassword#2026",
        owner: { issuer, subject: aliceSub },
        vaultId: "vault_alice_01",
      }),
      initializeCloudVaultKeyMaterial({
        password: "BobStrongMasterPassword#2026",
        owner: { issuer, subject: bobSub },
        vaultId: "vault_bob_01",
      }),
    ]);

    for (const [actor, vaultId, env] of [
      [aliceActor, "vault_alice_01", aliceInit.keyEnvelope],
      [bobActor, "vault_bob_01", bobInit.keyEnvelope],
    ] as const) {
      tables.get("profiles")!.set(actor.subject, {
        subject: { S: actor.subject },
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
        firstDeviceId: { S: actor.deviceId },
      });
      tables.get("devices")!.set(`${actor.subject}#${actor.deviceId}`, {
        subject: { S: actor.subject },
        deviceId: { S: actor.deviceId },
        publicKey: { S: actor.publicKeyJson },
        deviceStatus: { S: "active" },
      });
      tables.get("vaults")!.set(actor.subject, {
        subject: { S: actor.subject },
        vaultId: { S: vaultId },
        revision: { N: "1" },
        keyVersion: { N: "1" },
        minReaderVersion: { N: "2" },
        keyEnvelope: { S: JSON.stringify(env) },
      });
    }

    vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
      async (command: unknown) => {
        if (command instanceof GetItemCommand) {
          const tbl = tables.get(command.input.TableName!)!;
          const Item = tbl.get(
            tableKey(command.input.TableName!, command.input.Key!),
          );
          return { Item };
        }
        if (command instanceof BatchGetItemCommand) {
          const Responses: Record<string, Record<string, AttributeValue>[]> = {};
          for (const [tableName, req] of Object.entries(
            command.input.RequestItems ?? {},
          )) {
            const tbl = tables.get(tableName)!;
            const found: Record<string, AttributeValue>[] = [];
            for (const key of req.Keys ?? []) {
              const row = tbl.get(tableKey(tableName, key));
              if (row) found.push(row);
            }
            Responses[tableName] = found;
          }
          return { Responses };
        }
        if (command instanceof QueryCommand) {
          const tbl = tables.get(command.input.TableName!)!;
          const vals = command.input.ExpressionAttributeValues ?? {};
          const items: Record<string, AttributeValue>[] = [];
          for (const [, row] of tbl.entries()) {
            if (command.input.TableName === "sharing") {
              if (row.pk?.S !== vals[":pk"]?.S) continue;
              if (
                vals[":prefix"]?.S &&
                !(row.sk?.S ?? "").startsWith(vals[":prefix"]!.S!)
              ) {
                continue;
              }
              items.push(row);
            } else if (command.input.TableName === "sync") {
              if (command.input.IndexName === "attachment-cleanup") {
                if (row.cleanupQueue?.S !== vals[":queue"]?.S || Number(row.cleanupAt?.N) > Number(vals[":now"]?.N)) continue;
              } else if (row.vaultKey?.S !== vals[":owner"]?.S) continue;
              items.push(row);
            }
          }
          items.sort((a, b) =>
            (a.sk?.S ?? a.entryKey?.S ?? "").localeCompare(
              b.sk?.S ?? b.entryKey?.S ?? "",
            ),
          );
          if (command.input.ScanIndexForward === false) items.reverse();
          let startIdx = 0;
          if (command.input.ExclusiveStartKey?.sk?.S) {
            const idx = items.findIndex(
              (r) => r.sk?.S === command.input.ExclusiveStartKey?.sk?.S,
            );
            startIdx = idx >= 0 ? idx + 1 : items.length;
          }
          const limit = command.input.Limit ?? items.length;
          const sliced = items.slice(startIdx, startIdx + limit);
          const hasMore = startIdx + limit < items.length;
          const last = sliced[sliced.length - 1];
          return {
            Items: sliced,
            ...(hasMore && last?.pk && last?.sk
              ? { LastEvaluatedKey: { pk: last.pk, sk: last.sk } }
              : {}),
          };
        }
        if (command instanceof DeleteItemCommand) {
          const tbl = tables.get(command.input.TableName!)!;
          const key = tableKey(command.input.TableName!, command.input.Key!);
          if (command.input.ConditionExpression === "ttlExpiresAt > :now") {
            const row = tbl.get(key);
            if (!row || Number(row.ttlExpiresAt?.N) <= Number(command.input.ExpressionAttributeValues?.[":now"]?.N)) {
              throw new ConditionalCheckFailedException({ $metadata: {}, message: "Unavailable" });
            }
            tbl.delete(key);
            return { Attributes: row };
          }
          tbl.delete(key);
          return {};
        }
        if (command instanceof UpdateItemCommand) {
          const tbl = tables.get(command.input.TableName!)!;
          const k = tableKey(command.input.TableName!, command.input.Key!);
          const cur = tbl.get(k);
          if (
            command.input.ConditionExpression ===
            "attribute_not_exists(#count) OR #count < :limit"
          ) {
            const countAttr = command.input.ExpressionAttributeNames?.["#count"] ?? "count";
            const limit = Number(command.input.ExpressionAttributeValues?.[":limit"]?.N ?? 0);
            if (cur?.[countAttr]?.N !== undefined && Number(cur[countAttr]!.N) >= limit) {
              throw new ConditionalCheckFailedException({ $metadata: {}, message: "Rate limited" });
            }
          }
          const next = applySimpleUpdate(
            cur,
            command.input.Key!,
            command.input.UpdateExpression!,
            command.input.ExpressionAttributeNames,
            command.input.ExpressionAttributeValues,
          );
          tbl.set(k, next);
          return {};
        }
        if (command instanceof TransactWriteItemsCommand) {
          const ops = command.input.TransactItems ?? [];
          const failures = ops.map((op) => {
            if (op.Put?.ConditionExpression === "attribute_not_exists(recordId)" &&
                tables.get(op.Put.TableName!)!.has(tableKey(op.Put.TableName!, op.Put.Item!))) {
              return { Code: "ConditionalCheckFailed" };
            }
            if (op.Delete?.ConditionExpression === "attribute_exists(sk)" &&
                !tables.get(op.Delete.TableName!)!.has(tableKey(op.Delete.TableName!, op.Delete.Key!))) {
              return { Code: "ConditionalCheckFailed" };
            }
            if (op.Update?.UpdateExpression?.startsWith("ADD attachmentBytesUsed :size")) {
              const row = tables.get(op.Update.TableName!)!.get(tableKey(op.Update.TableName!, op.Update.Key!));
              if (Number(row?.attachmentBytesUsed?.N ?? 0) > Number(op.Update.ExpressionAttributeValues?.[":maxPrior"]?.N)) {
                return { Code: "ConditionalCheckFailed" };
              }
            }
            if (
              op.Update?.ConditionExpression ===
              "attribute_not_exists(attempts) OR attempts < :limit"
            ) {
              const row = tables.get(op.Update.TableName!)!.get(tableKey(op.Update.TableName!, op.Update.Key!));
              const limit = Number(op.Update.ExpressionAttributeValues?.[":limit"]?.N ?? 0);
              if (row?.attempts?.N !== undefined && Number(row.attempts.N) >= limit) {
                return { Code: "ConditionalCheckFailed" };
              }
            }
            return { Code: "None" };
          });
          if (failures.some(({ Code }) => Code !== "None")) {
            throw new TransactionCanceledException({ $metadata: {}, CancellationReasons: failures });
          }
          for (const op of ops) {
            if (op.Put) {
              const tbl = tables.get(op.Put.TableName!)!;
              tbl.set(tableKey(op.Put.TableName!, op.Put.Item!), op.Put.Item!);
            } else if (op.Update) {
              const tbl = tables.get(op.Update.TableName!)!;
              const k = tableKey(op.Update.TableName!, op.Update.Key!);
              const cur = tbl.get(k);
              tbl.set(
                k,
                applySimpleUpdate(
                  cur,
                  op.Update.Key!,
                  op.Update.UpdateExpression!,
                  op.Update.ExpressionAttributeNames,
                  op.Update.ExpressionAttributeValues,
                ),
              );
            } else if (op.Delete) {
              const tbl = tables.get(op.Delete.TableName!)!;
              tbl.delete(tableKey(op.Delete.TableName!, op.Delete.Key!));
            }
          }
          return {};
        }
        return {};
      },
    );

    vi.spyOn(S3Client.prototype, "send").mockImplementation(
      async (command: unknown) => {
        if (command instanceof HeadObjectCommand) {
          const object = s3Objects.get(command.input.Key!);
          if (!object) throw new Error("NotFound");
          return { ContentLength: object.size, ChecksumSHA256: object.checksum, ETag: '"test-etag"' };
        }
        if (command instanceof CopyObjectCommand) {
          const source = command.input.CopySource!.slice(command.input.Bucket!.length + 1);
          s3Objects.set(command.input.Key!, s3Objects.get(source)!);
          return {};
        }
        if (command instanceof DeleteObjectCommand) {
          if (failS3Delete) throw new Error("Synthetic S3 outage");
          s3Objects.delete(command.input.Key!);
          return {};
        }
        if (command instanceof ListObjectsV2Command) {
          const prefix = command.input.Prefix ?? "";
          const Contents = [...s3Objects.keys()]
            .filter((k) => k.startsWith(prefix))
            .map((Key) => ({ Key }));
          return { Contents, IsTruncated: false };
        }
        return {};
      },
    );

    vi.spyOn(
      CognitoIdentityProviderClient.prototype,
      "send",
    ).mockImplementation(async (command: unknown) => {
      const username = (command as { input?: { Username?: string } }).input
        ?.Username;
      if (username === "alice@example.test" || username === aliceSub) {
        return {
          Username: aliceSub,
          Enabled: true,
          UserAttributes: [
            { Name: "sub", Value: aliceSub },
            { Name: "email", Value: "alice@example.test" },
            { Name: "email_verified", Value: "true" },
          ],
        };
      }
      if (username === "bob@example.test" || username === bobSub) {
        return {
          Username: bobSub,
          Enabled: true,
          UserAttributes: [
            { Name: "sub", Value: bobSub },
            { Name: "email", Value: "bob@example.test" },
            { Name: "email_verified", Value: "true" },
          ],
        };
      }
      throw new UserNotFoundException({
        $metadata: {},
        message: "User not found",
      });
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  async function callApi(
    actor: DeviceActor,
    method: "GET" | "POST" | "PATCH",
    path: string,
    bodyObj?: object,
    withIdempotency = true,
  ) {
    const now = Math.floor(Date.now() / 1000);
    const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined;
    const token = `token-${actor.subject}`;
    const dpop = await new SignJWT({
      htm: method,
      htu: origin + path,
      ath: digest(token),
      body_hash: digest(body ?? ""),
      iat: now,
      jti: randomUUID(),
    })
      .setProtectedHeader({ typ: "dpop+jwt", jwk: actor.jwk, alg: "ES256" })
      .sign(actor.pair.privateKey);

    const res = await vaultHandler({
      routeKey: `${method} ${path}`,
      ...(body !== undefined ? { body } : {}),
      headers: {
        authorization: `Bearer ${token}`,
        dpop,
        "x-passluma-reader-version": "2",
        ...(withIdempotency && method !== "GET"
          ? { "idempotency-key": `idem_${randomUUID().replaceAll("-", "")}` }
          : {}),
      },
      requestContext: {
        authorizer: {
          jwt: {
            scopes: ["passluma/vault.access"],
            claims: {
              sub: actor.subject,
              username: actor.subject,
              origin_jti: actor.grant,
              token_use: "access",
              iss: issuer,
              client_id: "syntheticclient",
              auth_time: now - 5,
              exp: now + 3600,
            },
          },
        },
      },
    });
    return {
      status: res.statusCode,
      json: res.body ? JSON.parse(res.body) : null,
    };
  }

  it("reserves encrypted file quota and commits and deletes attachments with their synced item", async () => {
    const vaultId = "vault_alice_01";
    const itemId = "item_alice_attachment";
    const path = "/api/v1/attachments";
    const { ref, encryptedBytes } = await encryptAttachmentBlob({
      plaintextBytes: utf8Bytes("Synthetic document"),
      fileName: "document.pdf",
      mimeType: "application/pdf",
    });
    const { attachmentId, ciphertextBytes, ciphertextSha256 } = ref;
    const key = `attachments/${aliceSub}/${vaultId}/${attachmentId}.bin`;
    const stagingKey = key.replace(/^attachments\//, "attachments-staging/");
    const ids = { vaultId, attachmentId };

    const reserve = await callApi(aliceActor, "POST", path + "/upload-url", {
      ...ids, itemId, ciphertextBytes, ciphertextSha256,
    });
    expect(reserve.status).toBe(200);
    const signed = new URL(reserve.json.uploadUrl);
    expect(signed.pathname).toContain(stagingKey);
    expect(signed.searchParams.get("X-Amz-SignedHeaders")?.split(";")).toEqual(
      expect.arrayContaining(["content-length", "if-none-match", "x-amz-checksum-sha256"]),
    );
    expect(reserve.json.usedBytes).toBe(ciphertextBytes);
    expect((await callApi(aliceActor, "GET", path + "/quota")).json.usedBytes).toBe(ciphertextBytes);
    const over = await callApi(aliceActor, "POST", path + "/upload-url", {
      vaultId, itemId, attachmentId: "att_overquota_synthetic_0001",
      ciphertextBytes: 2 * 1024 * 1024, ciphertextSha256,
    });
    expect(over.status).toBe(413);

    const premature = await callApi(aliceActor, "POST", path + "/complete", ids);
    expect(premature.json.error).toBe("attachment_upload_incomplete");
    s3Objects.set(stagingKey, { size: encryptedBytes.byteLength, checksum: "wrong" });
    expect((await callApi(aliceActor, "POST", path + "/complete", ids)).json.error)
      .toBe("attachment_checksum_mismatch");
    s3Objects.set(stagingKey, { size: encryptedBytes.byteLength, checksum: reserve.json.checksumSha256Base64 });
    const complete = await callApi(aliceActor, "POST", path + "/complete", ids);
    expect(complete.json.status).toBe("ready");
    const download = () => callApi(aliceActor, "POST", path + "/download-url", ids);
    expect((await download()).status).toBe(404);

    const vaultKey = await importAesGcmKey(randomBytes(32), false);
    const envelope = await encryptRecord({
      vaultKey, owner: { issuer, subject: aliceSub }, vaultId, itemId,
      keyVersion: 1, clientRevision: 1, encryptionCount: 0,
      plaintext: validateVaultRecordPlaintext({
        schema: 2, type: "SECURE_NOTE", title: "Synthetic note", notes: "Test contents", favorite: false, custom: [],
        createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(), attachments: [ref],
      }),
    });
    const syncBase = { vaultId, itemId, keyVersion: 1, submittedAt: Math.floor(Date.now() / 1000) };
    const upsert = await callApi(aliceActor, "POST", "/api/v1/sync/push", {
      ...syncBase, kind: "upsert", expectedRevision: 0, mutationId: randomUUID(),
      clientRevision: 1, envelope, requiredReaderVersion: 2,
      attachmentIds: [attachmentId], stagedAttachmentIds: [attachmentId],
    }, false);
    expect(upsert.status).toBe(200);
    expect((await download()).json.expiresIn).toBe(60);
    expect((await callApi(bobActor, "POST", path + "/download-url", { ...ids, vaultId: "vault_bob_01" })).status).toBe(404);
    expect((await callApi(aliceActor, "POST", path + "/delete", ids)).json.error)
      .toBe("attachment_delete_requires_sync");
    expect((await download()).status).toBe(200);

    // The item tombstone makes the attachment inaccessible before S3 cleanup can run.
    const del = await callApi(aliceActor, "POST", "/api/v1/sync/push", {
      ...syncBase, kind: "delete", expectedRevision: 1, mutationId: randomUUID(),
    }, false);
    expect(del.status).toBe(200);
    expect((await download()).status).toBe(404);
    expect(s3Objects.has(key)).toBe(true);
    const pendingCleanup = [...tables.get("sync")!.values()].find((entry) => entry.status?.S === "deleting")!;
    pendingCleanup.cleanupAt = { N: "1" };
    failS3Delete = true;
    await expect(vaultHandler({ task: "sweep-attachments" })).rejects.toThrow("scheduled retry pending");
    expect((await callApi(aliceActor, "GET", path + "/quota")).json.usedBytes).toBe(ciphertextBytes);
    failS3Delete = false;
    await vaultHandler({ task: "sweep-attachments" });
    await vaultHandler({ task: "sweep-attachments" });
    expect((await callApi(aliceActor, "GET", path + "/quota")).json.usedBytes).toBe(0);
    expect(s3Objects.size).toBe(0);
  });

  it("expires uncommitted reservations with quota held until physical cleanup", async () => {
    const path = "/api/v1/attachments";
    const sizes = [1300000, 1300000];
    const reservations = await Promise.all(sizes.map((ciphertextBytes, index) =>
      callApi(aliceActor, "POST", path + "/upload-url", {
        itemId: "item_alice_attachment", vaultId: "vault_alice_01",
        attachmentId: "att_pending_synthetic_" + String(index).repeat(16),
        ciphertextBytes, ciphertextSha256: Buffer.from(randomBytes(32)).toString("base64url"),
      }),
    ));
    // Both requests can read the same initial usage. The conditional write admits only one.
    expect(reservations.map((reservation) => reservation.status).sort()).toEqual([200, 413]);
    const row = [...tables.get("sync")!.values()].find((entry) => entry.status?.S === "pending")!;
    row.cleanupAt = { N: "1" };
    await vaultHandler({ task: "sweep-attachments" });
    expect((await callApi(aliceActor, "GET", path + "/quota")).json.usedBytes).toBe(sizes[0]);
    const deleting = [...tables.get("sync")!.values()].find((entry) => entry.status?.S === "deleting")!;
    deleting.cleanupAt = { N: "1" };
    await vaultHandler({ task: "sweep-attachments" });
    expect((await callApi(aliceActor, "GET", path + "/quota")).json.usedBytes).toBe(0);
  });

  it("requires a signed device to create links and allows one unexpired anonymous claim", async () => {
    const envelope = { iv: "a".repeat(16), ciphertext: "b".repeat(80) };
    const routeKey = "POST /api/v1/sharing/links";
    expect((await vaultHandler({routeKey, body: JSON.stringify(envelope)})).statusCode).toBe(401);
    const make = async () => {
      const res = await callApi(aliceActor, "POST", "/api/v1/sharing/links", envelope, false);
      expect(res.status).toBe(201);
      return res.json as { token: string; linkId: string; expiresAt: number };
    };
    const list = (actor: DeviceActor) => callApi(actor, "GET", "/api/v1/sharing/links");
    const revoke = (actor: DeviceActor, linkId: string) =>
      callApi(actor, "POST", "/api/v1/sharing/links/revoke", { linkId }, false);
    const open = (token: string) => vaultHandler({routeKey:"POST /share/open", body:JSON.stringify({token})});
    const created = await make();
    expect((await list(aliceActor)).json.links).toEqual([{ linkId: created.linkId, expiresAt: created.expiresAt }]);
    expect((await list(bobActor)).json.links).toEqual([]);
    expect((await revoke(bobActor, created.linkId)).status).toBe(404);
    const responses = await Promise.all([open(created.token), open(created.token)]);
    expect(responses.map(res => res.statusCode).sort()).toEqual([200,410]);
    expect(JSON.parse(responses.find(res => res.statusCode === 200)!.body)).toEqual(envelope);
    expect((await list(aliceActor)).json.links).toEqual([]);
    const revoked = await make();
    expect((await revoke(aliceActor, revoked.linkId)).status).toBe(200);
    expect((await open(revoked.token)).statusCode).toBe(410);
    const expired = await make();
    for (const row of tables.get("sharing")!.values()) row.ttlExpiresAt = { N: "1" };
    expect((await open(expired.token)).statusCode).toBe(410);

    // Per-IP rate limiting on POST /share/open prevents unauthenticated flooding.
    const ipEvent = (token: string) =>
      vaultHandler({
        routeKey: "POST /share/open",
        body: JSON.stringify({ token }),
        requestContext: { http: { sourceIp: "203.0.113.42" } },
      });
    const fakeToken = "c".repeat(43);
    for (let i = 0; i < 30; i += 1) {
      expect((await ipEvent(fakeToken)).statusCode).toBe(410);
    }
    expect((await ipEvent(fakeToken)).statusCode).toBe(429);

    // SEC-23: Per-user 15-minute creation rate limit (20) prevents create/revoke flooding.
    const clearShareLinkRateLimit = () => {
      for (const [k] of [...tables.get("access")!.entries()]) {
        if (k.includes("#rate#share-link#")) tables.get("access")!.delete(k);
      }
    };
    tables.get("sharing")!.clear();
    clearShareLinkRateLimit();
    for (let i = 0; i < 20; i += 1) {
      await make();
    }
    const rateLimited = await callApi(aliceActor, "POST", "/api/v1/sharing/links", envelope, false);
    expect(rateLimited.status).toBe(429);

    // Per-user active share link cap (50) and BatchGetItem listing across rate windows.
    clearShareLinkRateLimit();
    for (let i = 20; i < 40; i += 1) {
      await make();
    }
    clearShareLinkRateLimit();
    for (let i = 40; i < 50; i += 1) {
      await make();
    }
    expect((await list(aliceActor)).json.links).toHaveLength(50);
    const overflow = await callApi(aliceActor, "POST", "/api/v1/sharing/links", envelope, false);
    expect(overflow.status).toBe(429);
    expect(overflow.json.error).toBe("share_link_limit_reached");
  });

  it("enforces E2EE Sharing Center lifecycle: key lookup, read-only vs edit enforcement, key rotation, history, and revocation", async () => {
    const [aliceVaultKey, bobVaultKey] = await Promise.all([
      importAesGcmKey(randomBytes(32), false),
      importAesGcmKey(randomBytes(32), false),
    ]);
    const [aliceId, bobId] = await Promise.all([
      createSharingIdentity({ owner: { issuer, subject: aliceSub } }),
      createSharingIdentity({ owner: { issuer, subject: bobSub } }),
    ]);

    const [aliceSealed, bobSealed] = await Promise.all([
      sealSharingKeyring({
        keyring: aliceId.keyring,
        vaultKey: aliceVaultKey,
        owner: { issuer, subject: aliceSub },
        vaultId: "vault_alice_01",
        vaultKeyVersion: 1,
      }),
      sealSharingKeyring({
        keyring: bobId.keyring,
        vaultKey: bobVaultKey,
        owner: { issuer, subject: bobSub },
        vaultId: "vault_bob_01",
        vaultKeyVersion: 1,
      }),
    ]);

    expect(
      (
        await callApi(aliceActor, "POST", "/api/v1/sharing/identity", {
          publicBundle: aliceId.publicBundle,
          encryptedKeyring: aliceSealed,
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await callApi(bobActor, "POST", "/api/v1/sharing/identity", {
          publicBundle: bobId.publicBundle,
          encryptedKeyring: bobSealed,
        })
      ).status,
    ).toBe(200);

    // Alice looks up Bob's public key bundle (never receives Bob's encryptedKeyring!)
    const lookup = await callApi(
      aliceActor,
      "POST",
      "/api/v1/sharing/recipient/lookup",
      { email: "Bob@Example.test" },
      false,
    );
    expect(lookup.status).toBe(200);
    expect(lookup.json.email).toBe("bob@example.test");
    expect(lookup.json.encryptedKeyring).toBeUndefined();

    // Create a read-only share from Alice to Bob
    const loginPlain = validateVaultRecordPlaintext({
      schema: 1,
      title: "Team Grafana",
      url: "https://grafana.example.test",
      username: "ops@example.test",
      password: "GrafanaSharedSecret#99",
      notes: "Shared dashboard access",
      favorite: false,
      custom: [],
      updatedAt: "2026-11-30T10:00:00.000Z",
    });
    if (loginPlain.schema !== 1) throw new Error("Expected login");

    const pkg = await createEncryptedSharePackage({
      ownerSubject: aliceSub,
      ownerKeyring: aliceId.keyring,
      recipientBundle: lookup.json.publicBundle,
      itemPlaintext: loginPlain,
      permission: "read",
    });

    const created = await callApi(
      aliceActor,
      "POST",
      "/api/v1/sharing/shares",
      {
        shareId: pkg.shareId,
        recipientSubject: pkg.recipientSubject,
        sourceVaultId: "vault_alice_01",
        sourceItemId: "item_grafana_0001",
        permission: pkg.permission,
        shareKeyVersion: pkg.shareKeyVersion,
        itemRevision: pkg.itemRevision,
        encryptedItem: pkg.encryptedItem,
        ownerWrappedKey: pkg.ownerWrappedKey,
        recipientWrappedKey: pkg.recipientWrappedKey,
        recipientKeyVersion: pkg.recipientKeyVersion,
        recipientEncryptionThumbprint: pkg.recipientEncryptionThumbprint,
        ownerSigningPublicKey: pkg.ownerSigningPublicKey,
        signature: pkg.signature,
      },
    );
    expect(created.status).toBe(201);

    // Bob lists incoming shares (ownerWrappedKey and sourceItemId are withheld!)
    const bobList1 = await callApi(bobActor, "GET", "/api/v1/sharing/shares");
    expect(bobList1.status).toBe(200);
    expect(bobList1.json.incoming).toHaveLength(1);
    const incoming1 = bobList1.json.incoming[0];
    expect(incoming1.ownerEmail).toBe("alice@example.test");
    expect(incoming1.ownerWrappedKey).toBeUndefined();
    expect(incoming1.sourceItemId).toBeUndefined();

    // Bob accepts the invitation
    const accepted = await callApi(
      bobActor,
      "POST",
      "/api/v1/sharing/shares/respond",
      { shareId: pkg.shareId, decision: "accept" },
    );
    expect(accepted.status).toBe(200);
    expect(accepted.json.status).toBe("accepted");

    // Bob decrypts the shared item locally
    const decryptedByBob = await decryptSharedItemPackage({
      share: incoming1,
      viewerSubject: bobSub,
      viewerKeyring: bobId.keyring,
    });
    expect(
      decryptedByBob.schema === 1 && decryptedByBob.password,
    ).toBe("GrafanaSharedSecret#99");

    // Server rejects Bob attempting to PATCH item while permission === "read"
    const illegalPatch = await callApi(
      bobActor,
      "PATCH",
      "/api/v1/sharing/shares/item",
      {
        shareId: pkg.shareId,
        expectedItemRevision: 1,
        shareKeyVersion: 1,
        itemRevision: 2,
        encryptedItem: pkg.encryptedItem,
        authorSubject: bobSub,
        signature: pkg.signature,
      },
    );
    expect(illegalPatch.status).toBe(403);
    expect(illegalPatch.json.error).toBe("share_read_only");

    // Alice upgrades share permission to "edit" via rotateSharePackageKey
    const rotated = await rotateSharePackageKey({
      share: { ...pkg, status: "accepted" },
      ownerKeyring: aliceId.keyring,
      recipientBundle: bobId.publicBundle,
      nextPermission: "edit",
    });
    const accessRes = await callApi(
      aliceActor,
      "PATCH",
      "/api/v1/sharing/shares/access",
      {
        shareId: rotated.shareId,
        expectedShareKeyVersion: 1,
        permission: rotated.permission,
        shareKeyVersion: rotated.shareKeyVersion,
        itemRevision: rotated.itemRevision,
        encryptedItem: rotated.encryptedItem,
        ownerWrappedKey: rotated.ownerWrappedKey,
        recipientWrappedKey: rotated.recipientWrappedKey,
        recipientKeyVersion: rotated.recipientKeyVersion,
        recipientEncryptionThumbprint: rotated.recipientEncryptionThumbprint,
        ownerSigningPublicKey: rotated.ownerSigningPublicKey,
        signature: rotated.signature,
      },
    );
    expect(accessRes.status).toBe(200);

    // Bob fetches updated share, edits password under "edit" permission, and saves!
    const bobList2 = await callApi(bobActor, "GET", "/api/v1/sharing/shares");
    const incoming2 = bobList2.json.incoming[0];
    const bobEdit = await updateSharedItemPackage({
      share: incoming2,
      editorSubject: bobSub,
      editorKeyring: bobId.keyring,
      nextPlaintext: { ...loginPlain, password: "RotatedGrafanaPassword#2027" },
    });
    const bobSave = await callApi(
      bobActor,
      "PATCH",
      "/api/v1/sharing/shares/item",
      {
        shareId: pkg.shareId,
        expectedItemRevision: incoming2.itemRevision,
        shareKeyVersion: incoming2.shareKeyVersion,
        itemRevision: bobEdit.itemRevision,
        encryptedItem: bobEdit.encryptedItem,
        authorSubject: bobEdit.authorSubject,
        signature: bobEdit.signature,
      },
    );
    expect(bobSave.status).toBe(200);

    // Stale itemRevision on access update (built before Bob's edit) is rejected (409) instead of overwriting Bob's edit.
    const staleRotated = await rotateSharePackageKey({
      share: rotated,
      ownerKeyring: aliceId.keyring,
      recipientBundle: bobId.publicBundle,
      nextPermission: "read",
    });
    const staleAccessRes = await callApi(
      aliceActor,
      "PATCH",
      "/api/v1/sharing/shares/access",
      {
        shareId: staleRotated.shareId,
        expectedShareKeyVersion: 2,
        permission: staleRotated.permission,
        shareKeyVersion: staleRotated.shareKeyVersion,
        itemRevision: staleRotated.itemRevision,
        encryptedItem: staleRotated.encryptedItem,
        ownerWrappedKey: staleRotated.ownerWrappedKey,
        recipientWrappedKey: staleRotated.recipientWrappedKey,
        recipientKeyVersion: staleRotated.recipientKeyVersion,
        recipientEncryptionThumbprint: staleRotated.recipientEncryptionThumbprint,
        ownerSigningPublicKey: staleRotated.ownerSigningPublicKey,
        signature: staleRotated.signature,
      },
    );
    expect(staleAccessRes.status).toBe(409);
    expect(staleAccessRes.json.error).toBe("share_revision_conflict");

    // Alice revokes shared access; Bob can no longer retrieve ciphertext or wrapped key!
    const revoked = await callApi(
      aliceActor,
      "POST",
      "/api/v1/sharing/shares/revoke",
      { shareId: pkg.shareId },
    );
    expect(revoked.status).toBe(200);

    const bobListAfterRevoke = await callApi(
      bobActor,
      "GET",
      "/api/v1/sharing/shares",
    );
    expect(bobListAfterRevoke.json.incoming[0].status).toBe("revoked");
    expect(bobListAfterRevoke.json.incoming[0].encryptedItem).toBeUndefined();
    expect(
      bobListAfterRevoke.json.incoming[0].recipientWrappedKey,
    ).toBeUndefined();

    // Sharing history records invited -> accepted -> permission_updated -> item_updated -> revoked
    const history = await callApi(
      aliceActor,
      "POST",
      "/api/v1/sharing/shares/history",
      { shareId: pkg.shareId },
      false,
    );
    expect(history.status).toBe(200);
    const eventTypes = history.json.events.map(
      (e: { eventType: string }) => e.eventType,
    );
    expect(eventTypes).toEqual(
      expect.arrayContaining([
        "invited",
        "accepted",
        "permission_updated",
        "item_updated",
        "revoked",
      ]),
    );
  });

  it("rejects uncommitted attachmentIds without stagedAttachmentIds, rejects DPoP replay on GET routes, and rejects forged ownerSigningPublicKey on share access update", async () => {
    const vaultId = "vault_alice_01";
    const itemId = "item_alice_bypass";
    const vaultKey = await importAesGcmKey(randomBytes(32), false);
    const envelope = await encryptRecord({
      vaultKey,
      owner: { issuer, subject: aliceSub },
      vaultId,
      itemId,
      keyVersion: 1,
      clientRevision: 1,
      encryptionCount: 0,
      plaintext: validateVaultRecordPlaintext({
        schema: 2,
        type: "SECURE_NOTE",
        title: "Bypass Attempt",
        notes: "Test",
        favorite: false,
        custom: [],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      }),
    });

    // Must Fix #3: omitting stagedAttachmentIds cannot bypass attachment readiness check.
    const bypassPush = await callApi(
      aliceActor,
      "POST",
      "/api/v1/sync/push",
      {
        vaultId,
        itemId,
        keyVersion: 1,
        submittedAt: Math.floor(Date.now() / 1000),
        kind: "upsert",
        expectedRevision: 0,
        mutationId: randomUUID(),
        clientRevision: 1,
        envelope,
        requiredReaderVersion: 2,
        attachmentIds: ["att_uncommitted_00000001"],
      },
      false,
    );
    expect(bypassPush.status).toBe(409);
    expect(bypassPush.json.error).toBe("attachment_upload_expired");

    // Must Fix #1: register sharing identities and verify PATCH /api/v1/sharing/shares/access rejects ownerSigningPublicKey mismatch.
    const [aliceId, bobId, rogueId] = await Promise.all([
      createSharingIdentity({ owner: { issuer, subject: aliceSub } }),
      createSharingIdentity({ owner: { issuer, subject: bobSub } }),
      createSharingIdentity({ owner: { issuer, subject: aliceSub } }),
    ]);
    const aliceSealed = await sealSharingKeyring({
      keyring: aliceId.keyring,
      vaultKey,
      owner: { issuer, subject: aliceSub },
      vaultId,
      vaultKeyVersion: 1,
    });
    const bobVaultKey = await importAesGcmKey(randomBytes(32), false);
    const bobSealed = await sealSharingKeyring({
      keyring: bobId.keyring,
      vaultKey: bobVaultKey,
      owner: { issuer, subject: bobSub },
      vaultId: "vault_bob_01",
      vaultKeyVersion: 1,
    });
    await callApi(aliceActor, "POST", "/api/v1/sharing/identity", {
      publicBundle: aliceId.publicBundle,
      encryptedKeyring: aliceSealed,
    });
    await callApi(bobActor, "POST", "/api/v1/sharing/identity", {
      publicBundle: bobId.publicBundle,
      encryptedKeyring: bobSealed,
    });

    // Must Fix #6: GET routes consume DPoP jti and reject replay of the identical signed request.
    for (const path of [
      "/api/v1/vault",
      "/api/v1/attachments/quota",
      "/api/v1/sharing/identity",
      "/api/v1/sharing/shares",
    ]) {
      const now = Math.floor(Date.now() / 1000);
      const token = `token-${aliceActor.subject}`;
      const dpop = await new SignJWT({
        htm: "GET",
        htu: origin + path,
        ath: digest(token),
        body_hash: digest(""),
        iat: now,
        jti: randomUUID(),
      })
        .setProtectedHeader({
          typ: "dpop+jwt",
          jwk: aliceActor.jwk,
          alg: "ES256",
        })
        .sign(aliceActor.pair.privateKey);
      const req = {
        routeKey: `GET ${path}`,
        headers: {
          authorization: `Bearer ${token}`,
          dpop,
          "x-passluma-reader-version": "2",
        },
        requestContext: {
          authorizer: {
            jwt: {
              scopes: ["passluma/vault.access"],
              claims: {
                sub: aliceActor.subject,
                username: aliceActor.subject,
                origin_jti: aliceActor.grant,
                token_use: "access",
                iss: issuer,
                client_id: "syntheticclient",
                auth_time: now - 5,
                exp: now + 3600,
              },
            },
          },
        },
      };
      const first = await vaultHandler(req);
      expect(first.statusCode).toBe(200);
      const replay = await vaultHandler(req);
      expect(replay.statusCode).toBe(403);
    }
    const loginPlain = validateVaultRecordPlaintext({
      schema: 1,
      title: "Portal",
      url: "https://portal.example.test",
      username: "ops@example.test",
      password: "SecretPassword#1",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: "2026-11-30T10:00:00.000Z",
    });
    if (loginPlain.schema !== 1) throw new Error("Expected login");
    const pkg = await createEncryptedSharePackage({
      ownerSubject: aliceSub,
      ownerKeyring: aliceId.keyring,
      recipientBundle: bobId.publicBundle,
      itemPlaintext: loginPlain,
      permission: "read",
    });
    const created = await callApi(aliceActor, "POST", "/api/v1/sharing/shares", {
      shareId: pkg.shareId,
      recipientSubject: pkg.recipientSubject,
      sourceVaultId: vaultId,
      sourceItemId: "item_portal_0001",
      permission: pkg.permission,
      shareKeyVersion: pkg.shareKeyVersion,
      itemRevision: pkg.itemRevision,
      encryptedItem: pkg.encryptedItem,
      ownerWrappedKey: pkg.ownerWrappedKey,
      recipientWrappedKey: pkg.recipientWrappedKey,
      recipientKeyVersion: pkg.recipientKeyVersion,
      recipientEncryptionThumbprint: pkg.recipientEncryptionThumbprint,
      ownerSigningPublicKey: pkg.ownerSigningPublicKey,
      signature: pkg.signature,
    });
    expect(created.status).toBe(201);
    const forgedAccess = await callApi(
      aliceActor,
      "PATCH",
      "/api/v1/sharing/shares/access",
      {
        shareId: pkg.shareId,
        expectedShareKeyVersion: 1,
        permission: "edit",
        shareKeyVersion: 2,
        itemRevision: 2,
        encryptedItem: pkg.encryptedItem,
        ownerWrappedKey: pkg.ownerWrappedKey,
        recipientWrappedKey: pkg.recipientWrappedKey,
        recipientKeyVersion: pkg.recipientKeyVersion,
        recipientEncryptionThumbprint: pkg.recipientEncryptionThumbprint,
        ownerSigningPublicKey: rogueId.publicBundle.signingPublicKey,
        signature: pkg.signature,
      },
    );
    expect(forgedAccess.status).toBe(400);
    expect(forgedAccess.json.error).toBe("sender_signing_key_mismatch");
  });

  it("paginates sharingListShares past 100 edges using BatchGetItem and caches participant emails", async () => {
    const sharingTbl = tables.get("sharing")!;
    const nowIso = "2026-12-01T00:00:00.000Z";
    const dummyEnvelope = JSON.stringify({
      version: 1,
      alg: "AES-256-GCM",
      nonce: "AAAAAAAAAAAAAAAA",
      ciphertext: "BBBBBBBBBBBBBBBBBBBBBBBB",
    });
    const dummyWrapped = JSON.stringify({
      version: 1,
      ephemeralPublicKey: { crv: "P-256", kty: "EC", x: "A".repeat(43), y: "B".repeat(43) },
      nonce: "AAAAAAAAAAAAAAAA",
      ciphertext: "CCCCCCCCCCCCCCCCCCCCCCCC",
    });
    const dummySigKey = JSON.stringify({
      crv: "P-256",
      kty: "EC",
      x: "A".repeat(43),
      y: "B".repeat(43),
    });

    for (let i = 0; i < 105; i++) {
      const shareId = `share_page_${String(i).padStart(4, "0")}`;
      sharingTbl.set(`USER#${aliceSub}\nOUTGOING#${shareId}`, {
        pk: { S: `USER#${aliceSub}` },
        sk: { S: `OUTGOING#${shareId}` },
        shareId: { S: shareId },
      });
      sharingTbl.set(`SHARE#${shareId}\nMETA`, {
        pk: { S: `SHARE#${shareId}` },
        sk: { S: "META" },
        shareId: { S: shareId },
        ownerSubject: { S: aliceSub },
        recipientSubject: { S: bobSub },
        status: { S: "accepted" },
        permission: { S: "read" },
        shareKeyVersion: { N: "1" },
        itemRevision: { N: "1" },
        encryptedItem: { S: dummyEnvelope },
        ownerWrappedKey: { S: dummyWrapped },
        recipientWrappedKey: { S: dummyWrapped },
        recipientKeyVersion: { N: "1" },
        recipientEncryptionThumbprint: { S: "tp" },
        ownerSigningPublicKey: { S: dummySigKey },
        authorSubject: { S: aliceSub },
        signature: { S: "sig" },
        createdAt: { S: nowIso },
        updatedAt: { S: nowIso },
      });
    }

    const res = await callApi(aliceActor, "GET", "/api/v1/sharing/shares");
    expect(res.status).toBe(200);
    expect(res.json.outgoing).toHaveLength(105);
    expect(res.json.outgoing[104].recipientEmail).toBe("bob@example.test");
  });

  it("caps pending incoming shares, rate-limits share creation, and removes INCOMING# edge on decline", async () => {
    const [aliceVaultKey, bobVaultKey] = await Promise.all([
      importAesGcmKey(randomBytes(32), false),
      importAesGcmKey(randomBytes(32), false),
    ]);
    const [aliceId, bobId] = await Promise.all([
      createSharingIdentity({ owner: { issuer, subject: aliceSub } }),
      createSharingIdentity({ owner: { issuer, subject: bobSub } }),
    ]);
    const [aliceSealed, bobSealed] = await Promise.all([
      sealSharingKeyring({
        keyring: aliceId.keyring,
        vaultKey: aliceVaultKey,
        owner: { issuer, subject: aliceSub },
        vaultId: "vault_alice_01",
        vaultKeyVersion: 1,
      }),
      sealSharingKeyring({
        keyring: bobId.keyring,
        vaultKey: bobVaultKey,
        owner: { issuer, subject: bobSub },
        vaultId: "vault_bob_01",
        vaultKeyVersion: 1,
      }),
    ]);
    await callApi(aliceActor, "POST", "/api/v1/sharing/identity", {
      publicBundle: aliceId.publicBundle,
      encryptedKeyring: aliceSealed,
    });
    await callApi(bobActor, "POST", "/api/v1/sharing/identity", {
      publicBundle: bobId.publicBundle,
      encryptedKeyring: bobSealed,
    });

    const note = validateVaultRecordPlaintext({
      schema: 2,
      type: "SECURE_NOTE",
      title: "Spam Test",
      notes: "body",
      favorite: false,
      custom: [],
      createdAt: "2026-12-01T00:00:00.000Z",
      updatedAt: "2026-12-01T00:00:00.000Z",
    });
    if (note.schema !== 2 || note.type === "COLLECTION") throw new Error("Expected note");

    const createOne = async () => {
      const pkg = await createEncryptedSharePackage({
        ownerSubject: aliceSub,
        ownerKeyring: aliceId.keyring,
        recipientBundle: bobId.publicBundle,
        itemPlaintext: note,
        permission: "read",
      });
      return {
        pkg,
        res: await callApi(aliceActor, "POST", "/api/v1/sharing/shares", {
          shareId: pkg.shareId,
          recipientSubject: pkg.recipientSubject,
          permission: pkg.permission,
          shareKeyVersion: pkg.shareKeyVersion,
          itemRevision: pkg.itemRevision,
          encryptedItem: pkg.encryptedItem,
          ownerWrappedKey: pkg.ownerWrappedKey,
          recipientWrappedKey: pkg.recipientWrappedKey,
          recipientKeyVersion: pkg.recipientKeyVersion,
          recipientEncryptionThumbprint: pkg.recipientEncryptionThumbprint,
          ownerSigningPublicKey: pkg.ownerSigningPublicKey,
          signature: pkg.signature,
        }),
      };
    };

    // Declining a share immediately removes the recipient's INCOMING# edge.
    const first = await createOne();
    expect(first.res.status).toBe(201);
    const decline = await callApi(bobActor, "POST", "/api/v1/sharing/shares/respond", {
      shareId: first.pkg.shareId,
      decision: "decline",
    });
    expect(decline.status).toBe(200);
    expect((await callApi(bobActor, "GET", "/api/v1/sharing/shares")).json.incoming).toEqual([]);

    // Per-caller creation rate limit trips at 21st share in the same 15-minute window.
    for (let i = 1; i < 20; i++) {
      expect((await createOne()).res.status).toBe(201);
    }
    const rateLimited = await createOne();
    expect(rateLimited.res.status).toBe(429);
    expect(rateLimited.res.json.error).toBe("rate_limited");
  });

  it("dedicated share-link Lambda enforces SHARE_ALLOWED_HOST and serves only /share routes", async () => {
    vi.stubEnv("SHARE_ALLOWED_HOST", "share.passluma.com");
    const wrongHost = await shareLinkHandler({
      routeKey: "GET /share",
      headers: { host: "api.passluma.com" },
    });
    expect(wrongHost.statusCode).toBe(404);

    const rightHost = await shareLinkHandler({
      routeKey: "GET /share",
      headers: { host: "share.passluma.com" },
    });
    expect(rightHost.statusCode).toBe(200);
    expect(rightHost.headers?.["content-type"]).toContain("text/html");

    const otherRoute = await shareLinkHandler({
      routeKey: "GET /api/v1/vault",
      headers: { host: "share.passluma.com" },
    });
    expect(otherRoute.statusCode).toBe(404);
  });

  it("rejects overwriting sharing public keys at the same keyVersion", async () => {
    const vaultKey = await importAesGcmKey(randomBytes(32), false);
    const id1 = await createSharingIdentity({ owner: { issuer, subject: aliceSub } });
    const id2 = await createSharingIdentity({ owner: { issuer, subject: aliceSub } });
    const sealed1 = await sealSharingKeyring({
      keyring: id1.keyring,
      vaultKey,
      owner: { issuer, subject: aliceSub },
      vaultId: "vault_alice_01",
      vaultKeyVersion: 1,
    });
    const sealed2 = await sealSharingKeyring({
      keyring: id2.keyring,
      vaultKey,
      owner: { issuer, subject: aliceSub },
      vaultId: "vault_alice_01",
      vaultKeyVersion: 1,
    });
    expect(
      (
        await callApi(aliceActor, "POST", "/api/v1/sharing/identity", {
          publicBundle: id1.publicBundle,
          encryptedKeyring: sealed1,
        })
      ).status,
    ).toBe(200);
    // Re-wrapping the same identity at v1 succeeds.
    expect(
      (
        await callApi(aliceActor, "POST", "/api/v1/sharing/identity", {
          publicBundle: id1.publicBundle,
          encryptedKeyring: sealed1,
        })
      ).status,
    ).toBe(200);
    // Replacing keys while keeping keyVersion = 1 must be rejected with 409.
    const conflict = await callApi(aliceActor, "POST", "/api/v1/sharing/identity", {
      publicBundle: id2.publicBundle,
      encryptedKeyring: sealed2,
    });
    expect(conflict.status).toBe(409);
    expect(conflict.json.error).toBe("sharing_key_version_conflict");
  });
});
