// Run against an isolated DynamoDB Local instance (see README).
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { chromium } from "playwright";
import {
  CreateTableCommand,
  DeleteTableCommand,
  DynamoDBClient,
  GetItemCommand,
  PutItemCommand,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";

test("two independent browsers enroll and approve through the device Lambda", async (t) => {
  const endpoint = process.env.PASSLUMA_TEST_DYNAMODB;
  assert.match(endpoint ?? "", /^http:\/\/127\.0\.0\.1:\d+$/);
  const config = JSON.parse(
    await readFile("tests/fixtures/cognito.json", "utf8"),
  );
  const subject = randomUUID();
  const issuer =
    "https://cognito-idp." + config.region + ".amazonaws.com/" + config.poolId;
  const tables = {
    PROFILES_TABLE: "profiles-" + subject,
    DEVICES_TABLE: "devices-" + subject,
    DEVICE_ACCESS_TABLE: "access-" + subject,
  };
  Object.assign(process.env, tables, {
    AWS_ACCESS_KEY_ID: "local",
    AWS_SECRET_ACCESS_KEY: "local",
    AWS_REGION: config.region,
    AWS_ENDPOINT_URL_DYNAMODB: endpoint,
    DEVICE_API_ORIGIN: config.profileEndpoint,
    POOL_ISSUER: issuer,
    APP_CLIENT_ID: config.clientId,
  });
  const db = new DynamoDBClient({
    endpoint,
    region: config.region,
    credentials: { accessKeyId: "local", secretAccessKey: "local" },
  });
  const { handler } = await import("./dist/handlers/device-enrollment.js");
  const owner = { subject: { S: subject } };
  for (const [table, sort] of [
    [tables.PROFILES_TABLE],
    [tables.DEVICES_TABLE, "deviceId"],
    [tables.DEVICE_ACCESS_TABLE, "recordId"],
  ]) {
    const keys = ["subject", ...(sort ? [sort] : [])];
    await db.send(
      new CreateTableCommand({
        TableName: table,
        BillingMode: "PAY_PER_REQUEST",
        AttributeDefinitions: keys.map((AttributeName) => ({
          AttributeName,
          AttributeType: "S",
        })),
        KeySchema: keys.map((AttributeName, i) => ({
          AttributeName,
          KeyType: i ? "RANGE" : "HASH",
        })),
      }),
    );
    t.after(() => db.send(new DeleteTableCommand({ TableName: table })));
  }
  await db.send(
    new PutItemCommand({
      TableName: tables.PROFILES_TABLE,
      Item: {
        ...owner,
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    }),
  );
  const dir = await mkdtemp(join(tmpdir(), "passluma-pairing-"));
  const configFile = join(dir, "auth.json");
  await writeFile(
    configFile,
    JSON.stringify({ ...config, deviceEnrollment: true, deviceSessions: true }),
  );
  execFileSync("pnpm", ["--filter", "@passluma/extension", "build:chrome"], {
    env: {
      ...process.env,
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: dir,
    },
  });
  const extension = join(dir, "chrome-mv3");
  const contexts = [];
  t.after(async () => {
    await Promise.all(contexts.map((c) => c.close()));
    await rm(dir, { recursive: true, force: true });
  });
  let candidateId;
  let firstId;
  let approvalCount = 0;
  async function launch(name) {
    const context = await chromium.launchPersistentContext(join(dir, name), {
      channel: "chromium",
      args: [
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
    contexts.push(context);
    return context;
  }
  async function browser(name, context = undefined) {
    context ??= await launch(name);
    const grant = randomUUID();
    const authTime = Math.floor(Date.now() / 1000);
    const token = randomUUID();
    await context.route(/^https?:/, async (route) => {
      const request = route.request();
      if (!request.url().startsWith(config.profileEndpoint + "/"))
        return route.abort();
      const path = new URL(request.url()).pathname;
      const headers = await request.allHeaders();
      assert.equal(headers.authorization, "Bearer " + token);
      const claims = {
        iss: issuer,
        sub: subject,
        client_id: config.clientId,
        origin_jti: grant,
        token_use: "access",
        auth_time: authTime,
        exp: authTime + 900,
      };
      const event = {
        routeKey: "POST " + path,
        headers,
        body: request.postData(),
        requestContext: {
          authorizer: { jwt: { claims, scopes: ["passluma/devices.enroll"] } },
        },
      };
      if (path.endsWith("/approval/confirm")) {
        // The same account in a different grant cannot use this session.
        for (const [overrides, status] of [
          [{ origin_jti: randomUUID() }, 403],
          [{ sub: randomUUID() }, 409],
          [{ auth_time: authTime - 400 }, 403],
        ]) {
          const jwt = {
            ...event.requestContext.authorizer.jwt,
            claims: { ...claims, ...overrides },
          };
          const denied = await handler({
            ...event,
            requestContext: { authorizer: { jwt } },
          });
          assert.equal(denied.statusCode, status);
        }
        async function setExpiry(recordId, expiresAt) {
          await db.send(
            new UpdateItemCommand({
              TableName: tables.DEVICE_ACCESS_TABLE,
              Key: { ...owner, recordId: { S: recordId } },
              UpdateExpression: "SET expiresAt = :expiry",
              ExpressionAttributeValues: {
                ":expiry": { N: String(expiresAt) },
              },
            }),
          );
        }
        // Exercise logical expiry even while TTL has left the items in place.
        for (const [recordId, status] of [
          ["pending", 409],
          ["session#" + JSON.parse(event.body).session, 403],
        ]) {
          await setExpiry(recordId, authTime - 1);
          assert.equal((await handler(event)).statusCode, status);
          await setExpiry(recordId, authTime + 150);
        }
        for (const factor of ["enrolled", "unknown", "disabled"]) {
          await db.send(
            new UpdateItemCommand({
              TableName: tables.PROFILES_TABLE,
              Key: owner,
              UpdateExpression: "SET authenticatorState = :factor",
              ExpressionAttributeValues: { ":factor": { S: factor } },
            }),
          );
          if (factor !== "disabled")
            assert.equal((await handler(event)).statusCode, 403);
        }
        const [a, b] = await Promise.all([handler(event), handler(event)]);
        const ok = [a, b].filter((r) => r.statusCode === 201);
        assert.equal(ok.length, 1);
        approvalCount++;
        candidateId = JSON.parse(ok[0].body).deviceId;
        return route.fulfill({
          status: 201,
          headers: ok[0].headers,
          body: ok[0].body,
        });
      }
      const result = await handler(event);
      if (path.endsWith("/register") && result.statusCode === 201)
        firstId = JSON.parse(result.body).deviceId;
      if (path.endsWith("/session") && result.statusCode === 201) {
        assert.equal((await handler(event)).statusCode, 403);
        assert.equal(
          (await handler({ ...event, body: "{ }" })).statusCode,
          403,
        );
      }
      await route.fulfill({
        status: result.statusCode,
        headers: result.headers,
        body: result.body,
      });
    });
    const page = await context.newPage();
    page.setDefaultTimeout(8000);
    await page.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/account.html",
    );
    await page.evaluate(
      ({ config, token, subject, grant }) =>
        globalThis.chrome.storage.session.set({
          ["account.session.v1." + config.poolId + "." + config.clientId]: {
            email: "tester@example.test",
            subject,
            sessionId: grant,
            accessToken: token,
            expiresAt: Date.now() + 900000,
            deadline: Date.now() + 86400000,
          },
        }),
      { config, token, subject, grant },
    );
    await page.getByText("Signed in as tester@example.test.").waitFor();
    return page;
  }
  let first = await browser("first");
  const second = await browser("second");
  await first.getByRole("button", { name: "Continue on this browser" }).click();
  await first.getByText("This browser is registered.").first().waitFor();
  const request = second.getByRole("button", {
    name: "Request approval for this browser",
  });
  await request.click();
  const pairingField = second.getByLabel("Pairing code for this browser", {
    exact: false,
  });
  const pairing = await pairingField.inputValue();
  assert.match(pairing, /^[\w-]{22}\.[\w-]{43}$/);
  await request.click();
  const check = second.getByRole("button", {
    name: "Check this browser’s access",
  });
  await check.click();
  await second
    .getByRole("alert")
    .filter({ hasText: "Device access was denied" })
    .waitFor();
  assert.equal(await pairingField.inputValue(), pairing);
  await first.getByLabel("Pairing code from your new browser").fill(pairing);
  await first.getByRole("button", { name: "Approve new browser" }).click();
  await first.getByText("Browser approved.", { exact: false }).first().waitFor();
  assert.equal(approvalCount, 1);
  await check.click();
  await second
    .getByText("This browser has an active device session.")
    .first()
    .waitFor();
  const { Item: latestDevice } = await db.send(
    new GetItemCommand({
      TableName: tables.DEVICES_TABLE,
      Key: { ...owner, deviceId: { S: candidateId } },
      ConsistentRead: true,
    }),
  );
  assert.ok(Number.isFinite(Date.parse(latestDevice.lastSessionAt.S)));
  assert.ok(latestDevice.devicePlatform.S);
  async function vault(page) {
    const tab = await page.context().newPage();
    await tab.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
    );
    return tab;
  }
  const secondaryVault = await vault(second);
  await secondaryVault
    .getByText("This browser is approved.", { exact: false })
    .waitFor();
  assert.equal(
    await secondaryVault.locator('input[type="password"]').count(),
    0,
  );
  let primaryVault = await vault(first);
  const master = "synthetic offline testing passphrase";
  await primaryVault
    .getByLabel("Master password", { exact: true })
    .fill(master);
  await primaryVault.getByLabel("Confirm master password").fill(master);
  await primaryVault.getByRole("checkbox").check();
  await primaryVault.getByRole("button", { name: "Set up vault" }).click();
  await primaryVault.getByText("Vault unlocked.", { exact: false }).waitFor();
  await first.context().close();
  const restarted = await launch("first");
  await restarted.setOffline(true);
  primaryVault = await restarted.newPage();
  await primaryVault.goto(
    "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
  );
  assert.deepEqual(
    await primaryVault.evaluate(() =>
      globalThis.chrome.storage.session.get(null),
    ),
    {},
  );
  await primaryVault
    .getByLabel("Master password", { exact: true })
    .fill(master);
  await primaryVault.getByRole("button", { name: "Unlock vault" }).click();
  await primaryVault.getByText("Vault unlocked.", { exact: false }).waitFor();
  await restarted.setOffline(false);
  first = await browser("first", restarted);
  const revoked = (page) =>
    page
      .getByRole("alert")
      .filter({ hasText: "device access was revoked" })
      .waitFor();
  async function revoke(id) {
    await db.send(
      new UpdateItemCommand({
        TableName: tables.DEVICES_TABLE,
        Key: { ...owner, deviceId: { S: id } },
        UpdateExpression: "SET deviceStatus = :status",
        ExpressionAttributeValues: { ":status": { S: "revoked" } },
      }),
    );
  }
  await revoke(candidateId);
  await check.click();
  await revoked(second);
  await request.click();
  await revoked(second);
  await revoke(firstId);
  await first
    .getByRole("button", { name: "Check this browser’s access" })
    .click();
  await revoked(first);
  await primaryVault
    .getByText(
      "Open your account to check or register this browser before vault setup.",
    )
    .waitFor();
  assert.equal(
    await primaryVault.getByRole("button", { name: "Unlock vault" }).count(),
    0,
  );
});
