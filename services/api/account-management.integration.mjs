// Run against an isolated DynamoDB Local instance (see README).
import assert from "node:assert/strict";
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  randomUUID,
} from "node:crypto";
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
  QueryCommand,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import {
  AdminDeleteUserCommand,
  AdminDisableUserCommand,
  AdminUserGlobalSignOutCommand,
  CognitoIdentityProviderClient,
  UserNotFoundException,
} from "@aws-sdk/client-cognito-identity-provider";
import { DecryptCommand, EncryptCommand, KMSClient } from "@aws-sdk/client-kms";

function decodeBase32(input) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of input) {
    const idx = alphabet.indexOf(ch);
    assert.ok(idx >= 0);
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

test("Phase 2 TOTP step-up, cross-user denial, device revocation, and account deletion", async (t) => {
  const endpoint = process.env.PASSLUMA_TEST_DYNAMODB;
  assert.match(endpoint ?? "", /^http:\/\/127\.0\.0\.1:\d+$/);
  const config = JSON.parse(
    await readFile("tests/fixtures/cognito.json", "utf8"),
  );
  const subjectA = randomUUID();
  const subjectB = randomUUID();
  const issuer =
    "https://cognito-idp." + config.region + ".amazonaws.com/" + config.poolId;
  const tables = {
    PROFILES_TABLE: "profiles-" + subjectA,
    DEVICES_TABLE: "devices-" + subjectA,
    DEVICE_ACCESS_TABLE: "access-" + subjectA,
    VAULTS_TABLE: "vaults-" + subjectA,
    SYNC_TABLE: "sync-" + subjectA,
  };
  Object.assign(process.env, tables, {
    AWS_ACCESS_KEY_ID: "local",
    AWS_SECRET_ACCESS_KEY: "local",
    AWS_REGION: config.region,
    AWS_ENDPOINT_URL_DYNAMODB: endpoint,
    DEVICE_API_ORIGIN: config.profileEndpoint,
    POOL_ISSUER: issuer,
    APP_CLIENT_ID: config.clientId,
    TOTP_KMS_KEY_ID: "arn:aws:kms:ap-south-1:123456789012:key/local-test",
    USER_POOL_ID: config.poolId,
    ACCOUNT_REMOVAL_WORKER_ENABLED: "false",
  });

  // Synthetic test-only KMS AES-256-GCM shim bound to EncryptionContext.
  const kmsMasterKey = randomBytes(32);
  const origKmsSend = KMSClient.prototype.send;
  KMSClient.prototype.send = async function (command) {
    const aad = Buffer.from(
      JSON.stringify(
        Object.entries(command.input.EncryptionContext ?? {}).sort(),
      ),
    );
    if (command instanceof EncryptCommand) {
      const iv = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", kmsMasterKey, iv);
      cipher.setAAD(aad);
      const enc = Buffer.concat([
        cipher.update(command.input.Plaintext),
        cipher.final(),
      ]);
      const tag = cipher.getAuthTag();
      return { CiphertextBlob: Buffer.concat([iv, tag, enc]) };
    }
    if (command instanceof DecryptCommand) {
      const blob = Buffer.from(command.input.CiphertextBlob);
      const iv = blob.subarray(0, 12);
      const tag = blob.subarray(12, 28);
      const enc = blob.subarray(28);
      const decipher = createDecipheriv("aes-256-gcm", kmsMasterKey, iv);
      decipher.setAAD(aad);
      decipher.setAuthTag(tag);
      const plain = Buffer.concat([decipher.update(enc), decipher.final()]);
      return { Plaintext: plain };
    }
    throw new Error("Unexpected KMS command");
  };
  t.after(() => {
    KMSClient.prototype.send = origKmsSend;
  });

  const cognitoCalls = [];
  let failDisable = true;
  let failDelete = true;
  const origCognitoSend = CognitoIdentityProviderClient.prototype.send;
  CognitoIdentityProviderClient.prototype.send = async function (command) {
    if (
      command instanceof AdminUserGlobalSignOutCommand ||
      command instanceof AdminDisableUserCommand ||
      command instanceof AdminDeleteUserCommand
    ) {
      cognitoCalls.push({
        op: command.constructor.name,
        Username: command.input.Username,
        UserPoolId: command.input.UserPoolId,
      });
      if (command instanceof AdminDisableUserCommand && failDisable) {
        failDisable = false;
        throw new Error("Synthetic Cognito disable failure");
      }
      if (command instanceof AdminDeleteUserCommand) {
        if (failDelete) {
          failDelete = false;
          throw new Error("Synthetic timeout after Cognito removal");
        }
        throw new UserNotFoundException({
          message: "Already removed",
          $metadata: {},
        });
      }
      return {};
    }
    throw new Error("Unexpected Cognito command");
  };
  t.after(() => {
    CognitoIdentityProviderClient.prototype.send = origCognitoSend;
  });

  const db = new DynamoDBClient({
    endpoint,
    region: config.region,
    credentials: { accessKeyId: "local", secretAccessKey: "local" },
  });

  const { handler: profileHandler } =
    await import("./dist/handlers/profile.js");
  const { handler: deviceHandler } =
    await import("./dist/handlers/device-enrollment.js");
  const { handler: manageHandler } =
    await import("./dist/handlers/account-management.js");
  const { handler: rawRemovalWorker } =
    await import("./dist/handlers/account-deletion.js");
  const removalWorker = () =>
    rawRemovalWorker({}, { getRemainingTimeInMillis: () => 60_000 });
  const { hotpCode } = await import("./dist/handlers/totp.js");

  for (const [table, partition, sort] of [
    [tables.PROFILES_TABLE, "subject"],
    [tables.DEVICES_TABLE, "subject", "deviceId"],
    [tables.DEVICE_ACCESS_TABLE, "subject", "recordId"],
    [tables.VAULTS_TABLE, "subject"],
    [tables.SYNC_TABLE, "vaultKey", "entryKey"],
  ]) {
    const keys = [partition, ...(sort ? [sort] : [])];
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

  for (const sub of [subjectA, subjectB]) {
    await db.send(
      new PutItemCommand({
        TableName: tables.PROFILES_TABLE,
        Item: {
          subject: { S: sub },
          accountStatus: { S: "active" },
          authenticatorState: { S: "disabled" },
          createdAt: { S: "2026-11-25T00:00:00Z" },
          updatedAt: { S: "2026-11-25T00:00:00Z" },
        },
      }),
    );
  }

  const getAccountItem = async (TableName, sub) =>
    (
      await db.send(
        new GetItemCommand({
          TableName,
          Key: { subject: { S: sub } },
          ConsistentRead: true,
        }),
      )
    ).Item;
  const countsFor = async (TableName, partition, value) =>
    (
      await db.send(
        new QueryCommand({
          TableName,
          KeyConditionExpression: "#partition = :value",
          ExpressionAttributeNames: { "#partition": partition },
          ExpressionAttributeValues: { ":value": { S: value } },
          ConsistentRead: true,
          Select: "COUNT",
        }),
      )
    ).Count;

  const dir = await mkdtemp(join(tmpdir(), "passluma-p2-"));
  const configFile = join(dir, "auth.json");
  await writeFile(
    configFile,
    JSON.stringify({
      ...config,
      deviceEnrollment: true,
      deviceSessions: true,
      accountManagement: true,
    }),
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

  const allScopes = [
    "passluma/profile.read",
    "passluma/devices.enroll",
    "passluma/account.manage",
  ];
  const sessions = new Map();

  async function browser(name, sub, email) {
    const context = await chromium.launchPersistentContext(join(dir, name), {
      channel: "chromium",
      args: [
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
    contexts.push(context);
    const grant = randomUUID();
    const authTime = Math.floor(Date.now() / 1000);
    const token = randomUUID();
    sessions.set(name, { sub, grant, authTime, token });

    await context.route(/^https?:/, async (route) => {
      const request = route.request();
      if (!request.url().startsWith(config.profileEndpoint + "/"))
        return route.abort();
      const path = new URL(request.url()).pathname;
      const method = request.method();
      const headers = await request.allHeaders();
      assert.equal(headers.authorization, "Bearer " + token);
      const claims = {
        iss: issuer,
        sub,
        username: sub,
        client_id: config.clientId,
        origin_jti: grant,
        token_use: "access",
        auth_time: authTime,
        exp: authTime + 900,
      };
      const revokeMatch = path.match(/^\/api\/v1\/devices\/([^/]+)\/revoke$/);
      const routeKey = revokeMatch
        ? "POST /api/v1/devices/{deviceId}/revoke"
        : `${method} ${path}`;
      const event = {
        routeKey,
        ...(revokeMatch
          ? { pathParameters: { deviceId: revokeMatch[1] } }
          : {}),
        headers,
        ...(request.postData() !== null ? { body: request.postData() } : {}),
        requestContext: {
          http: { sourceIp: name === "b2" ? "2001:db8::15" : "203.0.113.25" },
          authorizer: { jwt: { claims, scopes: allScopes } },
        },
      };
      let result;
      if (path === "/api/v1/user/me" && method === "GET") {
        result = await profileHandler(event);
      } else if (
        path.startsWith("/api/v1/devices/register") ||
        path === "/api/v1/devices/session" ||
        path.startsWith("/api/v1/devices/approval/")
      ) {
        result = await deviceHandler(event);
      } else {
        result = await manageHandler(event);
      }
      await route.fulfill({
        status: result.statusCode,
        headers: result.headers,
        body: result.body,
      });
    });

    const page = await context.newPage();
    page.setDefaultTimeout(10000);
    await page.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/account.html",
    );
    await page.evaluate(
      ({ config, token, sub, grant, email }) =>
        globalThis.chrome.storage.session.set({
          ["account.session.v1." + config.poolId + "." + config.clientId]: {
            email,
            subject: sub,
            sessionId: grant,
            accessToken: token,
            expiresAt: Date.now() + 900000,
            deadline: Date.now() + 86400000,
          },
        }),
      { config, token, sub, grant, email },
    );
    await page.getByText(`Signed in as ${email}.`).waitFor();
    return { context, page };
  }

  const { page: b1 } = await browser("b1", subjectA, "alice@example.test");
  const { page: b2 } = await browser("b2", subjectA, "alice@example.test");
  const { page: b3 } = await browser("b3", subjectA, "alice@example.test");
  const { page: bob } = await browser("bob", subjectB, "bob@example.test");

  // 1. Register first device for Alice (b1) and Bob (bob), and pair b2 for Alice.
  await b1.getByRole("button", { name: "Continue on this browser" }).click();
  await b1.getByText("This browser is registered.").first().waitFor();
  await bob.getByRole("button", { name: "Continue on this browser" }).click();
  await bob.getByText("This browser is registered.").first().waitFor();

  await b2
    .getByRole("button", { name: "Request approval for this browser" })
    .click();
  const pairing2 = await b2
    .getByLabel("Pairing code for this browser", { exact: false })
    .inputValue();
  await b1.getByLabel("Pairing code from your new browser").fill(pairing2);
  await b1.getByRole("button", { name: "Approve new browser" }).click();
  await b1.getByText("Browser approved.", { exact: false }).first().waitFor();
  await b2.getByRole("button", { name: "Check this browser’s access" }).click();
  await b2.getByText("This browser has an active device session.").first().waitFor();
  await b1.getByRole("button", { name: "Refresh devices" }).click();
  await b1.getByText("Last IP address 203.0.113.25", { exact: true }).waitFor();
  await b1.getByText("Last IP address 2001:db8::15", { exact: true }).waitFor();

  // Confirm secondary browser vault page stays in transfer-pending state without creating a divergent vault.
  const b2Vault = await b2.context().newPage();
  await b2Vault.goto(
    "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
  );
  await b2Vault
    .getByText("This browser is approved.", { exact: false })
    .waitFor();
  assert.equal(await b2Vault.locator('input[type="password"]').count(), 0);

  async function setUpLocalVault(accountPage, password) {
    const vault = await accountPage.context().newPage();
    await vault.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
    );
    await vault.getByLabel("Master password", { exact: true }).fill(password);
    await vault.getByLabel("Confirm master password").fill(password);
    await vault.getByRole("checkbox").check();
    await vault.getByRole("button", { name: "Set up vault" }).click();
    await vault.getByText("Vault unlocked.", { exact: false }).waitFor();
    return vault;
  }

  async function enrollFactor(page, password, stepOffset) {
    await page.getByRole("button", { name: "Refresh devices" }).click();
    await page.getByRole("button", { name: "Set up 2FA" }).click();
    const passwordDialog = page.getByRole("dialog", {
      name: "Confirm your master password",
    });
    await passwordDialog.getByLabel("Master password").fill(password);
    await passwordDialog.getByRole("button", { name: "Continue" }).click();
    const modeDialog = page.getByRole("dialog", {
      name: "When should PassLuma ask for a code?",
    });
    await modeDialog
      .getByRole("radio", { name: /Every online sign-in/ })
      .check();
    await modeDialog.getByRole("button", { name: "Continue" }).click();
    const scanDialog = page.getByRole("dialog", {
      name: "Add PassLuma to your authenticator",
    });
    const secret = decodeBase32(
      await scanDialog.getByLabel("Manual setup key").inputValue(),
    );
    await scanDialog.getByRole("button", { name: "Continue" }).click();
    if (stepOffset < 0) {
      const remainingMs = 30_000 - (Date.now() % 30_000);
      if (remainingMs < 5_000) {
        await new Promise((resolve) => setTimeout(resolve, remainingMs + 200));
      }
    }
    const baseStep = Math.floor(Date.now() / 1000 / 30);
    await page
      .getByLabel("6-digit authenticator code", { exact: true })
      .fill(hotpCode(secret, baseStep + stepOffset));
    await page.getByRole("button", { name: "Turn on 2FA" }).click();
    const codesDialog = page.getByRole("dialog", {
      name: "Two-factor authentication is on",
    });
    const codeList = codesDialog.getByRole("list", {
      name: "2FA recovery codes",
    });
    await codeList.waitFor();
    const codes = await codeList.getByRole("listitem").allTextContents();
    await codesDialog.getByRole("button", { name: "Done" }).click();
    return { secret, baseStep, codes };
  }

  const alicePassword = "alice offline passphrase 123";
  const b1Vault = await setUpLocalVault(b1, alicePassword);

  // Enroll Alice and verify the recovery hashes are present in the stored security state.
  const {
    secret: secretBytes,
    baseStep,
    codes,
  } = await enrollFactor(b1, alicePassword, -1);
  const profileKey = { subject: { S: subjectA } };
  async function storedSecurity() {
    return (
      await db.send(
        new GetItemCommand({
          TableName: tables.PROFILES_TABLE,
          Key: profileKey,
          ConsistentRead: true,
        }),
      )
    ).Item;
  }
  assert.equal((await storedSecurity()).authenticatorMode.S, "every_sign_in");
  assert.equal(
    (await storedSecurity()).authenticatorRecoveryHashes.SS.length,
    10,
  );

  // 3. Account token alone CANNOT bypass authenticator step-up.
  const freshGrant = randomUUID();
  const nowSec = Math.floor(Date.now() / 1000);
  const bearerOnlyProfile = await profileHandler({
    routeKey: "GET /api/v1/user/me",
    requestContext: {
      authorizer: {
        jwt: {
          scopes: allScopes,
          claims: {
            iss: issuer,
            sub: subjectA,
            client_id: config.clientId,
            origin_jti: freshGrant,
            token_use: "access",
            exp: nowSec + 900,
          },
        },
      },
    },
  });
  assert.equal(bearerOnlyProfile.statusCode, 403);
  assert.equal(
    JSON.parse(bearerOnlyProfile.body).error,
    "authenticator_required",
  );

  // Unverified session on b2 cannot read profile or open device session until TOTP verified.
  await b2.getByRole("button", { name: "Check account status" }).click();
  await b2.getByText("Couldn’t load your profile.", { exact: false }).first().waitFor();
  await b2.getByRole("button", { name: "Check this browser’s access" }).click();
  await b2
    .getByRole("alert")
    .filter({ hasText: "6-digit authenticator code" })
    .waitFor();

  // Verify b2 using a recovery code, then confirm a replay fails in DynamoDB.
  await b2.getByRole("button", { name: "Refresh devices" }).click();
  await b2.getByLabel("Authenticator or 2FA recovery code").fill(codes[0]);
  await b2.getByRole("button", { name: "Verify session" }).click();
  await b2.getByText("Session verified.").first().waitFor();
  assert.equal(
    (await storedSecurity()).authenticatorRecoveryHashes.SS.length,
    9,
  );
  await b2.getByLabel("Authenticator or 2FA recovery code").fill(codes[0]);
  await b2.getByRole("button", { name: "Verify session" }).click();
  await b2
    .getByText(/2FA recovery code is invalid or has already been used/)
    .first()
    .waitFor();
  await b2.getByRole("button", { name: "Check account status" }).click();
  await b2.getByText("Account status: active").waitFor();

  // 4. Third browser approval requires fresh TOTP; fails without code, succeeds with step+1.
  await b3
    .getByRole("button", { name: "Request approval for this browser" })
    .click();
  const pairing3 = await b3
    .getByLabel("Pairing code for this browser", { exact: false })
    .inputValue();
  await b1.getByLabel("Pairing code from your new browser").fill(pairing3);
  await b1.getByRole("button", { name: "Approve new browser" }).click();
  await b1
    .getByRole("alert")
    .filter({ hasText: "authenticator code" })
    .waitFor();

  const approveStep = Math.max(
    baseStep + 1,
    Math.floor(Date.now() / 1000 / 30),
  );
  await b1
    .getByLabel("Authenticator code (if enrolled)")
    .fill(hotpCode(secretBytes, approveStep));
  await b1.getByRole("button", { name: "Approve new browser" }).click();
  await b1.getByText("Browser approved.", { exact: false }).first().waitFor();

  // Replaying the same step code is rejected.
  await b1
    .getByLabel("Authenticator or 2FA recovery code")
    .fill(hotpCode(secretBytes, approveStep));
  await b1.getByRole("button", { name: "Verify session" }).click();
  await b1.getByRole("alert").filter({ hasText: "didn’t match" }).waitFor();

  // 5. Cross-user access denial: Bob cannot see Alice's devices or profile.
  await bob.getByRole("button", { name: "Refresh devices" }).click();
  await bob.getByRole("button", { name: "Set up 2FA" }).waitFor();
  const aliceId = pairing2.split(".")[1];
  assert.equal(
    await bob.locator("li", { hasText: aliceId.slice(0, 8) }).count(),
    0,
  );
  // Reset lastTotpStep on Alice in test DB so remaining single-step operations run without 30s sleep.
  const resetStep = async (step) => {
    await db.send(
      new UpdateItemCommand({
        TableName: tables.PROFILES_TABLE,
        Key: { subject: { S: subjectA } },
        UpdateExpression: "SET lastTotpStep = :s",
        ExpressionAttributeValues: { ":s": { N: String(step - 2) } },
      }),
    );
  };

  // 6. Rate limiting: 5 bad TOTP attempts lock Bob's newly enrolled TOTP (HTTP 429).
  const bobPassword = "bob offline passphrase 123";
  await setUpLocalVault(bob, bobPassword);
  await enrollFactor(bob, bobPassword, 0);
  for (let i = 0; i < 4; i++) {
    await bob.getByLabel("Authenticator or 2FA recovery code").fill("000000");
    await bob.getByRole("button", { name: "Verify session" }).click();
    await bob.getByRole("alert").filter({ hasText: "didn’t match" }).waitFor();
  }
  await bob.getByLabel("Authenticator or 2FA recovery code").fill("000000");
  await bob.getByRole("button", { name: "Verify session" }).click();
  await bob
    .getByRole("alert")
    .filter({ hasText: "Too many incorrect authenticator codes" })
    .waitFor();

  // 7. Revoke b2 from b1 UI with TOTP, then confirm b2 gets device_revoked.
  const revokeStep = Math.floor(Date.now() / 1000 / 30);
  await resetStep(revokeStep);
  await b1.getByRole("button", { name: "Refresh devices" }).click();
  await b1
    .getByLabel("Authenticator code for device revocation or account deletion")
    .fill(hotpCode(secretBytes, revokeStep));
  await b1
    .getByRole("button", {
      name: new RegExp(`^Revoke .* ${aliceId.slice(0, 8)}$`),
    })
    .click();
  await b1.getByRole("button", { name: "Confirm revoke" }).click();
  await b1.getByText("Device revoked.").first().waitFor();
  await b1
    .locator("li", { hasText: aliceId.slice(0, 8) })
    .waitFor({ state: "detached" });

  await b2.getByRole("button", { name: "Check this browser’s access" }).click();
  await b2
    .getByRole("alert")
    .filter({ hasText: "device access was revoked" })
    .waitFor();

  // Disable 2FA and confirm the remaining recovery codes are revoked.
  await b1.getByRole("button", { name: "Turn off 2FA", exact: true }).click();
  const turnOffPassword = b1.getByRole("dialog", {
    name: "Confirm your master password",
  });
  await turnOffPassword.getByLabel("Master password").fill(alicePassword);
  await turnOffPassword.getByRole("button", { name: "Continue" }).click();
  const turnOff = b1.getByRole("dialog", {
    name: "Turn off two-factor authentication?",
  });
  await turnOff.getByLabel("Authenticator or 2FA recovery code").fill(codes[1]);
  await turnOff.getByRole("button", { name: "Turn off 2FA" }).click();
  await b1.getByText("Two-factor authentication is off.").first().waitFor();
  assert.equal((await storedSecurity()).authenticatorRecoveryHashes, undefined);

  await b1
    .getByLabel("I understand this permanently disables my account", {
      exact: false,
    })
    .check();
  await b1.getByRole("button", { name: "Delete account" }).click();
  await b1
    .getByText("Couldn’t complete that account request. Try again.")
    .first()
    .waitFor();
  const pendingRemoval = await getAccountItem(tables.PROFILES_TABLE, subjectA);
  assert.equal(pendingRemoval.accountStatus.S, "deleting");
  assert.equal(pendingRemoval.deletionShutdownAt, undefined);
  assert.equal(
    Date.parse(pendingRemoval.deletionScheduledFor.S) -
      Date.parse(pendingRemoval.deletionRequestedAt.S),
    30 * 86400 * 1000,
  );
  process.env.ACCOUNT_REMOVAL_WORKER_ENABLED = "true";
  const originalDbSend = DynamoDBClient.prototype.send;
  let failedShutdownMarker = false;
  DynamoDBClient.prototype.send = function (command, ...args) {
    if (
      !failedShutdownMarker &&
      command instanceof UpdateItemCommand &&
      command.input.UpdateExpression?.includes("deletionShutdownAt")
    ) {
      failedShutdownMarker = true;
      return Promise.reject(
        new Error("Synthetic failure after Cognito disable"),
      );
    }
    return originalDbSend.call(this, command, ...args);
  };
  t.after(() => {
    DynamoDBClient.prototype.send = originalDbSend;
  });
  await b1.getByRole("button", { name: "Delete account" }).click();
  await b1.getByRole("button", { name: /^Sign in(?: online)?$/ }).waitFor();
  await b1Vault.waitForFunction(async () => {
    const status = await globalThis.chrome.runtime.sendMessage({
      vault: { action: "status" },
    });
    return status?.state === "empty";
  });
  assert.deepEqual(
    cognitoCalls.map((c) => c.op),
    [
      "AdminUserGlobalSignOutCommand",
      "AdminDisableUserCommand",
      "AdminUserGlobalSignOutCommand",
      "AdminDisableUserCommand",
    ],
  );
  assert.equal(cognitoCalls[0].Username, subjectA);
  const acceptedRemoval = await getAccountItem(tables.PROFILES_TABLE, subjectA);
  assert.ok(failedShutdownMarker);
  assert.equal(acceptedRemoval.deletionShutdownAt, undefined);
  assert.deepEqual(
    acceptedRemoval.deletionScheduledFor,
    pendingRemoval.deletionScheduledFor,
  );

  // Confirm deleted account profile read returns 403.
  const deletedProfile = await profileHandler({
    routeKey: "GET /api/v1/user/me",
    requestContext: {
      authorizer: {
        jwt: {
          scopes: allScopes,
          claims: {
            iss: issuer,
            sub: subjectA,
            client_id: config.clientId,
            origin_jti: sessions.get("b1").grant,
            token_use: "access",
            exp: nowSec + 900,
          },
        },
      },
    },
  });
  assert.equal(deletedProfile.statusCode, 403);

  const vaultId = "synthetic-removal-vault";
  for (const sub of [subjectA, subjectB]) {
    await db.send(
      new PutItemCommand({
        TableName: tables.VAULTS_TABLE,
        Item: { subject: { S: sub }, vaultId: { S: vaultId } },
      }),
    );
    for (let index = 0; index < 28; index++) {
      await db.send(
        new PutItemCommand({
          TableName: tables.SYNC_TABLE,
          Item: {
            vaultKey: { S: sub + "#" + vaultId },
            entryKey: { S: String(index) },
          },
        }),
      );
    }
  }

  const subjectC = randomUUID();
  await db.send(
    new PutItemCommand({
      TableName: tables.PROFILES_TABLE,
      Item: {
        subject: { S: subjectC },
        accountStatus: { S: "deleting" },
        deletionScheduledFor: acceptedRemoval.deletionScheduledFor,
      },
    }),
  );
  assert.deepEqual(await removalWorker(), {
    shutdowns: 2,
    removals: 0,
    expiredMarkers: 0,
    failures: 0,
  });
  assert.ok(
    (await getAccountItem(tables.PROFILES_TABLE, subjectA)).deletionShutdownAt
      .S,
  );
  assert.ok(
    (await getAccountItem(tables.PROFILES_TABLE, subjectC)).deletionShutdownAt
      .S,
  );
  assert.ok(await getAccountItem(tables.VAULTS_TABLE, subjectA));
  assert.equal(
    await countsFor(tables.SYNC_TABLE, "vaultKey", subjectA + "#" + vaultId),
    28,
  );

  const expired = { S: new Date(Date.now() - 1000).toISOString() };
  await db.send(
    new UpdateItemCommand({
      TableName: tables.PROFILES_TABLE,
      Key: { subject: { S: subjectA } },
      UpdateExpression: "SET deletionScheduledFor = :expired",
      ExpressionAttributeValues: { ":expired": expired },
    }),
  );
  await assert.rejects(removalWorker(), /unfinished operations/);
  assert.equal(
    (await getAccountItem(tables.PROFILES_TABLE, subjectA)).accountStatus.S,
    "deleting",
  );
  assert.deepEqual(await removalWorker(), {
    shutdowns: 0,
    removals: 1,
    expiredMarkers: 0,
    failures: 0,
  });
  const marker = await getAccountItem(tables.PROFILES_TABLE, subjectA);
  assert.deepEqual(Object.keys(marker).sort(), [
    "accountStatus",
    "removalMarkerExpiresAt",
    "removedAt",
    "subject",
  ]);
  assert.equal(marker.accountStatus.S, "removed");
  assert.equal(
    Date.parse(marker.removalMarkerExpiresAt.S) -
      Date.parse(marker.removedAt.S),
    35 * 86400 * 1000,
  );
  assert.equal(await getAccountItem(tables.VAULTS_TABLE, subjectA), undefined);
  assert.equal(
    await countsFor(tables.SYNC_TABLE, "vaultKey", subjectA + "#" + vaultId),
    0,
  );
  assert.equal(
    await countsFor(tables.DEVICE_ACCESS_TABLE, "subject", subjectA),
    0,
  );
  assert.equal(await countsFor(tables.DEVICES_TABLE, "subject", subjectA), 0);
  assert.equal(
    (await getAccountItem(tables.PROFILES_TABLE, subjectB)).accountStatus.S,
    "active",
  );
  assert.ok(await getAccountItem(tables.VAULTS_TABLE, subjectB));
  assert.equal(
    await countsFor(tables.SYNC_TABLE, "vaultKey", subjectB + "#" + vaultId),
    28,
  );
  assert.deepEqual(
    cognitoCalls
      .filter((call) => call.op === "AdminDeleteUserCommand")
      .map((call) => call.Username),
    [subjectA, subjectA],
  );
  assert.deepEqual(await removalWorker(), {
    shutdowns: 0,
    removals: 0,
    expiredMarkers: 0,
    failures: 0,
  });
  await db.send(
    new UpdateItemCommand({
      TableName: tables.PROFILES_TABLE,
      Key: { subject: { S: subjectA } },
      UpdateExpression: "SET removalMarkerExpiresAt = :expired",
      ExpressionAttributeValues: { ":expired": expired },
    }),
  );
  assert.equal((await removalWorker()).expiredMarkers, 1);
  assert.equal(
    await getAccountItem(tables.PROFILES_TABLE, subjectA),
    undefined,
  );
});
