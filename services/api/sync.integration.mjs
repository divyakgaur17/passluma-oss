import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import test from "node:test";
import {
  CreateTableCommand,
  DeleteItemCommand,
  DeleteTableCommand,
  DynamoDBClient,
  PutItemCommand,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";

const S = (S) => ({ S });
const N = (n) => ({ N: String(n) });
const digest = (value) =>
  createHash("sha256").update(value).digest("base64url");
const origin = "https://sync.example.test";
const issuer = "https://issuer.example.test";
const vaultId = "vault_sync_test";
const authGrant = randomUUID();
const syncPull = "/api/v1/sync/pull";
const syncPush = "/api/v1/sync/push";

test("sync transactions, signed cursors, and device authorization against DynamoDB Local", async (t) => {
  const endpoint = process.env.PASSLUMA_TEST_DYNAMODB;
  assert.match(endpoint ?? "", /^http:\/\/127\.0\.0\.1:\d+$/);
  const prefix = "p5-" + randomUUID();
  const tables = {
    PROFILES_TABLE: prefix + "-profiles",
    DEVICES_TABLE: prefix + "-devices",
    DEVICE_ACCESS_TABLE: prefix + "-access",
    VAULTS_TABLE: prefix + "-vaults",
    SYNC_TABLE: prefix + "-sync",
  };
  Object.assign(process.env, tables, {
    AWS_ACCESS_KEY_ID: "local",
    AWS_SECRET_ACCESS_KEY: "local",
    AWS_REGION: "ap-south-1",
    AWS_ENDPOINT_URL_DYNAMODB: endpoint,
    DEVICE_API_ORIGIN: origin,
    APP_CLIENT_ID: "sync-client",
    POOL_ISSUER: issuer,
    SYNC_CURSOR_KEY: randomBytes(32).toString("base64url"),
  });
  const db = new DynamoDBClient({ endpoint });
  const { handler } = await import("./dist/handlers/vault.js");
  const schemas = [
    [tables.PROFILES_TABLE, "subject"],
    [tables.DEVICES_TABLE, "subject", "deviceId"],
    [tables.DEVICE_ACCESS_TABLE, "subject", "recordId"],
    [tables.VAULTS_TABLE, "subject"],
    [tables.SYNC_TABLE, "vaultKey", "entryKey"],
  ];
  for (const [TableName, ...names] of schemas) {
    await db.send(
      new CreateTableCommand({
        TableName,
        BillingMode: "PAY_PER_REQUEST",
        KeySchema: names.map((AttributeName, index) => ({
          AttributeName,
          KeyType: index === 0 ? "HASH" : "RANGE",
        })),
        AttributeDefinitions: names.map((AttributeName) => ({
          AttributeName,
          AttributeType: "S",
        })),
      }),
    );
    t.after(() => db.send(new DeleteTableCommand({ TableName })));
  }

  async function addDevice(subject, first = false) {
    const pair = await generateKeyPair("ES256");
    const { crv, kty, x, y } = await exportJWK(pair.publicKey);
    const jwk = { crv, kty, x, y };
    const publicKey = JSON.stringify(jwk);
    const deviceId = digest(publicKey);
    const owner = { subject: S(subject) };
    await db.send(
      new PutItemCommand({
        TableName: tables.DEVICES_TABLE,
        Item: {
          ...owner,
          deviceId: S(deviceId),
          deviceStatus: S("active"),
          publicKey: S(publicKey),
        },
      }),
    );
    if (first) {
      await Promise.all([
        db.send(
          new PutItemCommand({
            TableName: tables.PROFILES_TABLE,
            Item: {
              ...owner,
              firstDeviceId: S(deviceId),
              accountStatus: S("active"),
              authenticatorState: S("disabled"),
            },
          }),
        ),
        db.send(
          new PutItemCommand({
            TableName: tables.VAULTS_TABLE,
            Item: {
              ...owner,
              vaultId: S(vaultId),
              revision: N(1),
              keyVersion: N(1),
              keyEnvelope: S("{}"),
              recoveryEnvelope: S("{}"),
              recoveryPublicKey: S("synthetic"),
            },
          }),
        ),
      ]);
    }
    return { subject, jwk, deviceId, pair };
  }

  async function event(device, { mutation, cursor, proofQuery } = {}) {
    const method = mutation ? "POST" : "GET";
    const path = mutation ? syncPush : syncPull;
    const body = mutation ? JSON.stringify(mutation) : "";
    const rawQueryString = cursor ? "cursor=" + cursor : "";
    const now = Math.floor(Date.now() / 1000);
    const dpop = await new SignJWT({
      htm: method,
      htu: origin + path,
      ath: digest("synthetic-token"),
      body_hash: digest(body),
      ...(method === "GET"
        ? { query_hash: digest(proofQuery ?? rawQueryString) }
        : {}),
      iat: now,
      jti: randomUUID(),
    })
      .setProtectedHeader({ typ: "dpop+jwt", jwk: device.jwk, alg: "ES256" })
      .sign(device.pair.privateKey);
    return {
      routeKey: method + " " + path,
      body,
      rawQueryString,
      headers: { authorization: "Bearer synthetic-token", dpop },
      requestContext: {
        authorizer: {
          jwt: {
            scopes: ["passluma/vault.access"],
            claims: {
              sub: device.subject,
              origin_jti: authGrant,
              token_use: "access",
              iss: issuer,
              client_id: "sync-client",
              auth_time: now - 7200,
              exp: now + 600,
            },
          },
        },
      },
    };
  }

  async function answer(input, expected) {
    const result = await handler(input);
    assert.equal(result.statusCode, expected, result.body);
    return JSON.parse(result.body);
  }

  const subject = randomUUID();
  const [deviceA, outsider] = await Promise.all([
    addDevice(subject, true),
    addDevice(randomUUID(), true),
  ]);
  const deviceB = await addDevice(subject);
  const push = async (mutation, expected = 200, device = deviceA) =>
    answer(await event(device, { mutation }), expected);
  const pull = async (device, cursor, expected = 200) =>
    answer(await event(device, { cursor }), expected);

  const localCursorKey = process.env.SYNC_CURSOR_KEY;
  const originalKmsSend = KMSClient.prototype.send;
  const derived = randomBytes(32);
  let kmsDerivations = 0;
  try {
    delete process.env.SYNC_CURSOR_KEY;
    process.env.SYNC_CURSOR_KMS_KEY =
      "arn:aws:kms:ap-south-1:123456789012:key/pilot";
    KMSClient.prototype.send = async function (command) {
      assert.ok(command instanceof GenerateMacCommand);
      assert.equal(command.input.KeyId, process.env.SYNC_CURSOR_KMS_KEY);
      assert.equal(command.input.MacAlgorithm, "HMAC_SHA_256");
      kmsDerivations++;
      return { Mac: derived };
    };
    await pull(deviceA, undefined, 404);
    process.env.SYNC_PILOT_SUBJECT = subject;
    await pull(outsider, undefined, 404);
    assert.equal(kmsDerivations, 0);
    const pilotPage = await pull(deviceA);
    await pull(deviceB, pilotPage.nextCursor);
    process.env.ENABLE_VAULT_SYNC_ALL_ACCOUNTS = "true";
    await pull(outsider);
    assert.equal(
      (await pull(outsider, pilotPage.nextCursor, 400)).error,
      "invalid_cursor",
    );
    assert.equal(kmsDerivations, 1);
  } finally {
    process.env.SYNC_CURSOR_KEY = localCursorKey;
    delete process.env.SYNC_CURSOR_KMS_KEY;
    delete process.env.SYNC_PILOT_SUBJECT;
    delete process.env.ENABLE_VAULT_SYNC_ALL_ACCOUNTS;
    KMSClient.prototype.send = originalKmsSend;
  }
  const sample = {
    kind: "upsert",
    vaultId,
    keyVersion: 1,
    itemId: "item_sync_00",
    expectedRevision: 0,
    clientRevision: 7,
    submittedAt: Math.floor(Date.now() / 1000),
    envelope: {
      version: 1,
      nonce: randomBytes(12).toString("base64url"),
      ciphertext: randomBytes(64).toString("base64url"),
    },
  };
  const request = (params = {}) => ({
    ...sample,
    mutationId: randomUUID(),
    ...params,
  });

  const disabled = await event(deviceA);
  const cursorKey = process.env.SYNC_CURSOR_KEY;
  delete process.env.SYNC_CURSOR_KEY;
  assert.equal((await handler(disabled)).statusCode, 404);
  process.env.SYNC_CURSOR_KEY = cursorKey;
  await answer({ routeKey: "GET " + syncPull }, 401);
  await answer(await event(deviceA, { proofQuery: "cursor=modified" }), 403);
  const emptyRequest = await event(deviceB);
  const empty = await answer(emptyRequest, 200);
  assert.deepEqual(empty.changes, []);
  assert.equal(empty.head, 0);
  await answer(emptyRequest, 403);
  assert.equal(
    (await pull(outsider, empty.nextCursor, 400)).error,
    "invalid_cursor",
  );

  const initial = request();
  await push({ ...initial, title: "plaintext forbidden" }, 400);
  const accepted = await push(initial);
  assert.deepEqual(accepted, {
    itemId: initial.itemId,
    revision: 1,
    sequence: 1,
  });
  assert.deepEqual(await push(initial, 200, deviceB), accepted);
  assert.equal(
    (await push({ ...initial, clientRevision: 8 }, 409)).error,
    "idempotency_conflict",
  );
  assert.equal((await push(request(), 409)).currentRevision, 1);
  const caughtUp = await pull(deviceB, empty.nextCursor);
  assert.deepEqual(caughtUp.changes, [
    {
      kind: "upsert",
      ...accepted,
      keyVersion: 1,
      clientRevision: 7,
      envelope: initial.envelope,
    },
  ]);
  await answer(
    await event(deviceA, { cursor: caughtUp.nextCursor, proofQuery: "" }),
    403,
  );

  const [writeA, writeB] = await Promise.all(
    [deviceA, deviceB].map(async (device) =>
      handler(
        await event(device, {
          mutation: request({ expectedRevision: 1, clientRevision: 8 }),
        }),
      ),
    ),
  );
  assert.deepEqual(
    [writeA, writeB].filter((result) => result.statusCode === 200).length,
    1,
  );
  assert.ok(
    [409, 503].includes(
      [writeA, writeB].find((result) => result.statusCode !== 200).statusCode,
    ),
  );
  const deleted = await push({
    kind: "delete",
    vaultId,
    keyVersion: 1,
    itemId: initial.itemId,
    expectedRevision: 2,
    submittedAt: initial.submittedAt,
    mutationId: randomUUID(),
  });
  assert.equal(deleted.sequence, 3);
  assert.equal((await push(request(), 409)).currentRevision, 3);
  const tail = await pull(deviceB, caughtUp.nextCursor);
  assert.deepEqual(
    tail.changes.map(({ sequence }) => sequence),
    [2, 3],
  );
  const tombstone = tail.changes[1];
  assert.equal(tombstone.kind, "delete");
  assert.equal(tombstone.envelope, undefined);

  for (let n = 1; n <= 11; n++) {
    await push(
      request({ itemId: "item_snapshot_" + String(n).padStart(2, "0") }),
    );
  }
  const incremental = await pull(deviceB, tail.nextCursor);
  assert.equal(incremental.changes.length, 10);
  assert.equal(incremental.hasMore, true);
  assert.deepEqual(
    (await pull(deviceB, incremental.nextCursor)).changes.map(
      (row) => row.sequence,
    ),
    [14],
  );
  const snapshot = await pull(deviceB);
  assert.equal(snapshot.mode, "snapshot");
  assert.equal(snapshot.changes.length, 10);
  assert.equal(snapshot.hasMore, true);
  assert.deepEqual(
    (await pull(deviceB, snapshot.nextCursor)).changes.map((row) => row.itemId),
    ["item_snapshot_11", initial.itemId],
  );
  await push(request({ itemId: "item_snapshot_12" }));
  assert.equal(
    (await pull(deviceB, snapshot.nextCursor, 409)).error,
    "snapshot_changed",
  );

  const vaultKey = S(subject + "#" + vaultId);
  await db.send(
    new UpdateItemCommand({
      TableName: tables.SYNC_TABLE,
      Key: { vaultKey, entryKey: S("item#" + initial.itemId) },
      UpdateExpression: "SET deletedAt = :old",
      ExpressionAttributeValues: { ":old": N(1) },
    }),
  );
  const freshSnapshot = await pull(deviceB);
  const lastPage = await pull(deviceB, freshSnapshot.nextCursor);
  assert.deepEqual(
    lastPage.changes.map((row) => row.itemId),
    ["item_snapshot_11", "item_snapshot_12", initial.itemId],
  );
  assert.deepEqual(lastPage.changes.at(-1), {
    itemId: initial.itemId,
    kind: "fence",
    revision: 3,
    sequence: 3,
  });
  assert.equal((await push(request(), 409)).currentRevision, 3);

  await db.send(
    new UpdateItemCommand({
      TableName: tables.SYNC_TABLE,
      Key: { vaultKey, entryKey: S("change#0000000000000004") },
      UpdateExpression: "SET expiresAt = :expired",
      ExpressionAttributeValues: { ":expired": N(1) },
    }),
  );
  assert.equal(
    (await pull(deviceB, tail.nextCursor, 410)).error,
    "cursor_expired",
  );
  await db.send(
    new DeleteItemCommand({
      TableName: tables.SYNC_TABLE,
      Key: { vaultKey, entryKey: S("change#0000000000000004") },
    }),
  );
  assert.equal(
    (await pull(deviceB, tail.nextCursor, 410)).error,
    "cursor_expired",
  );
  assert.equal(
    (await push(request({ submittedAt: 1 }), 410)).error,
    "mutation_expired",
  );

  await db.send(
    new UpdateItemCommand({
      TableName: tables.SYNC_TABLE,
      Key: { vaultKey, entryKey: S("change#0000000000000003") },
      UpdateExpression: "SET #stamp = :fork",
      ExpressionAttributeNames: { "#stamp": "stamp" },
      ExpressionAttributeValues: { ":fork": S(randomUUID()) },
    }),
  );
  assert.equal(
    (await pull(deviceB, tail.nextCursor, 409)).error,
    "sync_rollback",
  );

  await db.send(
    new UpdateItemCommand({
      TableName: tables.SYNC_TABLE,
      Key: { vaultKey, entryKey: S("head") },
      UpdateExpression: "SET #seq = :old",
      ExpressionAttributeNames: { "#seq": "sequence" },
      ExpressionAttributeValues: { ":old": N(1) },
    }),
  );
  assert.equal(
    (await pull(deviceB, tail.nextCursor, 409)).error,
    "sync_rollback",
  );

  await db.send(
    new UpdateItemCommand({
      TableName: tables.DEVICES_TABLE,
      Key: { subject: S(subject), deviceId: S(deviceB.deviceId) },
      UpdateExpression: "SET deviceStatus = :revoked",
      ExpressionAttributeValues: { ":revoked": S("revoked") },
    }),
  );
  assert.equal((await push(initial, 403, deviceB)).error, "device_revoked");
  assert.equal((await pull(deviceB, undefined, 403)).error, "device_revoked");
  await db.send(
    new UpdateItemCommand({
      TableName: tables.PROFILES_TABLE,
      Key: { subject: S(subject) },
      UpdateExpression: "SET authenticatorState = :enrolled",
      ExpressionAttributeValues: { ":enrolled": S("enrolled") },
    }),
  );
  assert.equal((await push(initial, 403)).error, "authenticator_required");
});
