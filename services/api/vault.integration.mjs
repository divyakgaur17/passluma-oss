// Run against an isolated DynamoDB Local instance (see README).
import assert from "node:assert/strict";
import {
  createCipheriv,
  createDecipheriv,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { chromium } from "playwright";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import {
  CreateTableCommand,
  DeleteTableCommand,
  DynamoDBClient,
  PutItemCommand,
  GetItemCommand,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import { DecryptCommand, EncryptCommand, KMSClient } from "@aws-sdk/client-kms";

async function waitForVaultRevision(page, revision, timeout = 20_000) {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    const status = await page.evaluate(() =>
      globalThis.chrome.runtime.sendMessage({ vault: { action: "status" } }),
    );
    if (
      status?.state === "unlocked" &&
      status.vaultMode === "cloud" &&
      status.revision === revision
    )
      return;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.fail(`cloud vault did not reach revision ${revision}`);
}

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

const secureNotesPilot = process.env.PASSLUMA_TEST_SECURE_NOTES === "1";
const freshBrowserSignIn =
  secureNotesPilot || process.env.PASSLUMA_TEST_FRESH_BROWSER_SIGN_IN === "1";
const phase5 =
  freshBrowserSignIn || process.env.PASSLUMA_TEST_VAULT_SYNC === "1";
const browserExecutable = process.env.PASSLUMA_TEST_BROWSER_EXECUTABLE;
const browserLaunch = browserExecutable
  ? { executablePath: browserExecutable }
  : { channel: "chromium" };

test(
  secureNotesPilot
    ? "Secure Notes lifecycle and encrypted offline sync across two browsers"
    : freshBrowserSignIn
      ? "a fresh account signs in and loads its vault in two browsers"
      : phase5
        ? "Phase 5 direct browser sign-in and encrypted credential sync"
        : "Phase 3 cloud vault and recovery lifecycle",
  async (t) => {
    const endpoint = process.env.PASSLUMA_TEST_DYNAMODB;
    assert.match(endpoint ?? "", /^http:\/\/127\.0\.0\.1:\d+$/);
    const config = JSON.parse(
      await readFile("tests/fixtures/cognito.json", "utf8"),
    );
    const subjectA = randomUUID();
    const issuer =
      "https://cognito-idp." +
      config.region +
      ".amazonaws.com/" +
      config.poolId;
    const tables = {
      PROFILES_TABLE: "p3-profiles-" + subjectA,
      DEVICES_TABLE: "p3-devices-" + subjectA,
      DEVICE_ACCESS_TABLE: "p3-access-" + subjectA,
      VAULTS_TABLE: "p3-vaults-" + subjectA,
      ...(phase5 ? { SYNC_TABLE: "p5-sync-" + subjectA } : {}),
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
      ...(phase5
        ? {
            SYNC_CURSOR_KEY: randomBytes(32).toString("base64url"),
            SYNC_PILOT_SUBJECT:
              freshBrowserSignIn && !secureNotesPilot ? randomUUID() : subjectA,
            ENABLE_BROWSER_SIGN_IN: "true",
            ...(freshBrowserSignIn && !secureNotesPilot
              ? { ENABLE_VAULT_SYNC_ALL_ACCOUNTS: "true" }
              : {}),
          }
        : {}),
    });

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
        return {
          Plaintext: Buffer.concat([decipher.update(enc), decipher.final()]),
        };
      }
      throw new Error("Unexpected KMS command");
    };
    t.after(() => {
      KMSClient.prototype.send = origKmsSend;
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
    const { handler: vaultHandler } = await import("./dist/handlers/vault.js");
    const { hotpCode } = await import("./dist/handlers/totp.js");

    for (const [table, sort] of [
      [tables.PROFILES_TABLE],
      [tables.DEVICES_TABLE, "deviceId"],
      [tables.DEVICE_ACCESS_TABLE, "recordId"],
      [tables.VAULTS_TABLE],
      ...(phase5 ? [[tables.SYNC_TABLE, "entryKey"]] : []),
    ]) {
      const keys = [
        table === tables.SYNC_TABLE ? "vaultKey" : "subject",
        ...(sort ? [sort] : []),
      ];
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
          subject: { S: subjectA },
          accountStatus: { S: "active" },
          authenticatorState: { S: "disabled" },
          createdAt: { S: "2026-11-25T00:00:00Z" },
          updatedAt: { S: "2026-11-25T00:00:00Z" },
        },
      }),
    );

    const dir = await mkdtemp(join(tmpdir(), "passluma-p3-"));
    const configFile = join(dir, "auth.json");
    await writeFile(
      configFile,
      JSON.stringify({
        ...config,
        deviceEnrollment: true,
        deviceSessions: true,
        accountManagement: true,
        vaultApi: true,
        vaultSync: phase5,
        inlineSignIn: phase5,
        browserSignIn: phase5,
        ...(secureNotesPilot ? { secureNotesPilotSubject: subjectA } : {}),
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
      await Promise.all(contexts.map((c) => c.close().catch(() => {})));
      await rm(dir, { recursive: true, force: true });
    });

    const allScopes = [
      "passluma/profile.read",
      "passluma/devices.enroll",
      "passluma/account.manage",
      "passluma/vault.access",
    ];
    const outboundPayloads = [];
    const profileGrants = new Map();
    const offlineSync = new Set();
    let loseFirstPush = phase5 && !freshBrowserSignIn;
    let loseMigrationResponse = phase5 && !freshBrowserSignIn;
    let loseBrowserEnrollmentResponse = phase5 && !freshBrowserSignIn;
    let delayFirstEnrollment = !phase5;
    const initializations = [];
    let afterRotationStage;
    let expireNextPull = false;
    const pushes = [];
    const syncPulls = [];
    const authKey = phase5 ? await generateKeyPair("RS256") : undefined;
    const authJwk = authKey ? await exportJWK(authKey.publicKey) : undefined;
    const emailChallenge = randomUUID();
    let emailVerifications = 0;

    async function attachRoutes(context, name, sub) {
      let creds = profileGrants.get(name);
      if (!creds) {
        creds = { sub, grant: randomUUID(), token: randomUUID() };
        profileGrants.set(name, creds);
      }
      const authTime = Math.floor(Date.now() / 1000);
      await context.route(/^https?:/, async (route) => {
        const request = route.request();
        if (
          name === "b2" &&
          authKey &&
          request.url() === issuer + "/.well-known/jwks.json"
        ) {
          return route.fulfill({
            json: {
              keys: [
                { ...authJwk, kid: "test-auth", alg: "RS256", use: "sig" },
              ],
            },
          });
        }
        if (
          name === "b2" &&
          authKey &&
          new URL(request.url()).origin === new URL(issuer).origin
        ) {
          const operation = request.headers()["x-amz-target"]?.split(".").pop();
          const body = request.postDataJSON();
          if (operation === "InitiateAuth") {
            assert.equal(body.AuthParameters.PREFERRED_CHALLENGE, "EMAIL_OTP");
            assert.equal(body.AuthParameters.USERNAME, "alice@example.test");
            return route.fulfill({
              contentType: "application/x-amz-json-1.1",
              json: { ChallengeName: "EMAIL_OTP", Session: emailChallenge },
            });
          }
          if (operation === "RespondToAuthChallenge") {
            assert.equal(body.Session, emailChallenge);
            assert.equal(body.ChallengeResponses.EMAIL_OTP_CODE, "987654");
            emailVerifications++;
            const idToken = await new SignJWT({
              token_use: "id",
              email: "alice@example.test",
              email_verified: true,
              auth_time: authTime,
            })
              .setProtectedHeader({ alg: "RS256", kid: "test-auth" })
              .setIssuer(issuer)
              .setAudience(config.clientId)
              .setSubject(sub)
              .setIssuedAt()
              .setExpirationTime("15m")
              .sign(authKey.privateKey);
            return route.fulfill({
              contentType: "application/x-amz-json-1.1",
              json: {
                AuthenticationResult: {
                  IdToken: idToken,
                  AccessToken: creds.token,
                  RefreshToken: "synthetic-refresh",
                  ExpiresIn: 900,
                  TokenType: "Bearer",
                },
              },
            });
          }
        }
        if (!request.url().startsWith(config.profileEndpoint + "/")) {
          return route.abort();
        }
        const url = new URL(request.url());
        const path = url.pathname;
        const method = request.method();
        if (
          delayFirstEnrollment &&
          name === "b1" &&
          path === "/api/v1/devices/register/challenge"
        ) {
          delayFirstEnrollment = false;
          return route.fulfill({ status: 403, json: { error: "forbidden" } });
        }
        const headers = await request.allHeaders();
        const postData = request.postData();
        if (postData) outboundPayloads.push(postData);
        assert.equal(headers.authorization, "Bearer " + creds.token);
        const claims = {
          iss: issuer,
          sub,
          username: sub,
          client_id: config.clientId,
          origin_jti: creds.grant,
          token_use: "access",
          auth_time:
            phase5 && path.endsWith("/vault/recovery-envelope")
              ? authTime - 3600
              : authTime,
          exp: authTime + 900,
        };
        const revokeMatch = path.match(/^\/api\/v1\/devices\/([^/]+)\/revoke$/);
        const routeKey = revokeMatch
          ? "POST /api/v1/devices/{deviceId}/revoke"
          : `${method} ${path}`;
        const event = {
          routeKey,
          rawQueryString: url.search.slice(1),
          ...(revokeMatch
            ? { pathParameters: { deviceId: revokeMatch[1] } }
            : {}),
          headers,
          ...(postData !== null ? { body: postData } : {}),
          requestContext: {
            authorizer: { jwt: { claims, scopes: allScopes } },
          },
        };
        let result;
        if (path.startsWith("/api/v1/sync/") && offlineSync.has(name))
          return route.abort();
        if (path === "/api/v1/sync/pull") {
          syncPulls.push({ name, cursor: url.searchParams.get("cursor") });
          if (
            expireNextPull &&
            name === "b2" &&
            url.searchParams.has("cursor")
          ) {
            expireNextPull = false;
            return route.fulfill({
              status: 410,
              json: { error: "cursor_expired" },
            });
          }
        }
        if (path === "/api/v1/user/me" && method === "GET") {
          result = await profileHandler(event);
        } else if (
          path.startsWith("/api/v1/devices/register") ||
          path === "/api/v1/devices/session" ||
          path.startsWith("/api/v1/devices/approval/")
        ) {
          result = await deviceHandler(event);
        } else if (
          path.startsWith("/api/v1/vault") ||
          path.startsWith("/api/v1/sync/")
        ) {
          result = await vaultHandler(event);
        } else {
          result = await manageHandler(event);
        }
        if (
          path === "/api/v1/vault/browser/challenge" &&
          result.statusCode === 200
        ) {
          assert.equal(JSON.parse(result.body).vault.keyEnvelope, undefined);
        }
        if (
          path === "/api/v1/vault/browser/enroll" &&
          result.statusCode === 201 &&
          name === "b2" &&
          loseBrowserEnrollmentResponse
        ) {
          loseBrowserEnrollmentResponse = false;
          return route.abort();
        }
        if (
          path === "/api/v1/vault/rotate-key" &&
          result.statusCode === 200 && postData &&
          JSON.parse(postData).phase === "stage" && afterRotationStage
        ) {
          const callback = afterRotationStage;
          afterRotationStage = undefined;
          await callback();
        }
        if (result.statusCode >= 500) {
          t.diagnostic(
            `API ${routeKey} -> ${result.statusCode} ${result.body}`,
          );
        }
        if (path === "/api/v1/sync/push") {
          pushes.push({ name, body: postData, status: result.statusCode });
          if (result.statusCode === 200 && loseFirstPush) {
            loseFirstPush = false;
            return route.abort();
          }
        }
        if (path === "/api/v1/vault/initialize" && result.statusCode === 201) {
          initializations.push({
            id: headers["idempotency-key"],
            body: JSON.parse(postData),
          });
          if (loseMigrationResponse) {
            loseMigrationResponse = false;
            return route.abort();
          }
        }
        await route.fulfill({
          status: result.statusCode,
          headers: result.headers,
          body: result.body,
        });
      });
      return { ...creds, authTime };
    }

    async function launchProfile(name, sub, email, seedSession = true) {
      const context = await chromium.launchPersistentContext(join(dir, name), {
        ...browserLaunch,
        args: [
          "--disable-extensions-except=" + extension,
          "--load-extension=" + extension,
        ],
      });
      contexts.push(context);
      const creds = await attachRoutes(context, name, sub);
      const page = await context.newPage();
      page.setDefaultTimeout(15000);
      await page.goto(
        "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/account.html",
      );
      if (seedSession) {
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
          { config, token: creds.token, sub, grant: creds.grant, email },
        );
        if (phase5) {
          await page.waitForURL(
            "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
          );
        } else {
          await page.getByText(`Signed in as ${email}.`).waitFor();
        }
      }
      return { context, page };
    }

    const master1 = "phase3-initial-passphrase-2026";
    const master2 = "G7r9vK!2#4mQ";
    const backupPass = "phase3-backup-passphrase-2026";
    const secretValue = freshBrowserSignIn ? "qwerty123" : "Corp!Secret#Vault99";
    async function vaultCommand(page, action, payload = {}) {
      for (let attempt = 0; attempt < 15; attempt++) {
        const res = await page.evaluate(
          (vault) => globalThis.chrome.runtime.sendMessage({ vault }),
          { action, ...payload },
        );
        if (!res?.busy) return res;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      return page.evaluate(
        (vault) => globalThis.chrome.runtime.sendMessage({ vault }),
        { action, ...payload },
      );
    }
    async function waitFor(fn, label) {
      const until = Date.now() + 15_000;
      while (Date.now() < until) {
        if (await fn()) return;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      assert.fail(label);
    }
    function waitForSaved(page, count) {
      return waitFor(
        async () =>
          (await vaultCommand(page, "list-items")).items?.length === count,
        `expected ${count} saved logins`,
      );
    }
    async function openFirstLogin(page) {
      const drawer = page.locator(".vault-login-drawer[open]");
      if (await drawer.count())
        await drawer
          .getByRole("button", { name: "Close", exact: true })
          .click();
      await page.getByRole("button", { name: "Logins", exact: true }).click();
      await page.locator("[data-login-row]").first().click();
    }
    async function revealFirstLogin(page) {
      await openFirstLogin(page);
      await page.getByRole("button", { name: "Reveal password" }).click();
      const password = page.getByLabel("Password", { exact: true });
      assert.equal(await password.getAttribute("type"), "text");
      assert.equal(await password.inputValue(), secretValue);
      await page
        .locator(".vault-login-drawer[open]")
        .getByRole("button", { name: "Close", exact: true })
        .click();
    }
    async function waitForQueue(page, count) {
      let status;
      try {
        await waitFor(async () => {
          status = await vaultCommand(page, "sync-status");
          return status.sync?.pending === count;
        }, `expected ${count} pending mutations`);
      } catch (error) {
        const vault = await vaultCommand(page, "status");
        t.diagnostic(
          JSON.stringify({
            status,
            vaultMode: vault.vaultMode,
            vaultState: vault.state,
            browserVerifier: Boolean(initializations[0]?.body.browserPublicKey),
            pushStatuses: pushes.map((push) => push.status),
          }),
        );
        throw error;
      }
    }
    async function editNotes(page, text) {
      await openFirstLogin(page);
      await page.getByLabel("Note", { exact: true }).fill(text);
      await page.getByRole("button", { name: "Save", exact: true }).click();
      await page.locator(".vault-login-drawer").waitFor({ state: "detached" });
      await waitFor(
        async () =>
          (await vaultCommand(page, "list-items")).items?.some(
            ({ plaintext }) => plaintext.notes === text,
          ),
        "the edited note was not saved",
      );
    }

    if (freshBrowserSignIn) {
      const { context: first } = await launchProfile(
        "b1",
        subjectA,
        "alice@example.test",
      );
      const vault = await first.newPage();
      await vault.goto(
        "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
      );
      await vault
        .getByRole("heading", { name: "Create your master password" })
        .waitFor();
      await vault.getByLabel("Master password", { exact: true }).fill(master1);
      await vault.getByLabel("Confirm master password").fill(master1);
      await vault.getByRole("checkbox").check();
      await vault.getByRole("button", { name: "Set up vault" }).click();
      await waitForVaultRevision(vault, 1);
      assert.ok(initializations[0]?.body.browserPublicKey);

      await vault.getByRole("button", { name: "Add new" }).click();
      await vault.getByLabel("Item name", { exact: true }).fill("Example Corp");
      await vault
        .getByLabel("Website", { exact: true })
        .fill("https://corp.example");
      await vault
        .getByLabel("Username", { exact: true })
        .fill("alice@corp.example");
      await vault.getByLabel("Password", { exact: true }).fill(secretValue);
      await vault.getByRole("button", { name: "Save", exact: true }).click();
      await waitForSaved(vault, 1);
      await waitForQueue(vault, 0);

      const { context: second, page } = await launchProfile(
        "b2",
        subjectA,
        "alice@example.test",
        false,
      );
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await page.getByLabel("Email address").fill("alice@example.test");
      await page.getByRole("button", { name: "Send sign-in code" }).click();
      await page.getByLabel("Confirmation code").fill("987654");
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await page.getByLabel("Master password", { exact: true }).waitFor();
      assert.equal(emailVerifications, 1);
      if (!secureNotesPilot) {
        await page
          .getByLabel("Master password", { exact: true })
          .fill("wrong-master-passphrase");
        await page.getByRole("button", { name: "Unlock vault" }).click();
        await page
          .getByText("Check your master password.", { exact: false })
          .first()
          .waitFor();
      }
      await page.getByLabel("Master password", { exact: true }).fill(master1);
      await page.getByRole("button", { name: "Unlock vault" }).click();
      if (secureNotesPilot) {
        await page
          .getByRole("button", { name: "Secure Notes", exact: true })
          .or(page.getByRole("heading", { name: "Unlock PassLuma" }))
          .waitFor();
        if (
          await page
            .getByRole("heading", { name: "Unlock PassLuma" })
            .isVisible()
        ) {
          await page
            .getByLabel("Master password", { exact: true })
            .fill(master1);
          await page.getByRole("button", { name: "Unlock vault" }).click();
        }
      }
      await waitForVaultRevision(page, 1);
      await waitForSaved(page, 1);
      await revealFirstLogin(page);

      // Weak/reused logins stay out of Notifications; both profiles detect an expiring synced card locally.
      const nowDate = new Date();
      const cardRes = await vaultCommand(vault, "save-vault-item", {
        plaintext: {
          type: "PAYMENT_CARD",
          title: "Expiring Test Card",
          cardholderName: "Alice Example",
          cardNumber: "4111111111111111",
          expirationMonth: nowDate.getUTCMonth() + 1,
          expirationYear: nowDate.getUTCFullYear(),
          cardType: "credit",
          favorite: false,
          custom: [],
          notes: "",
        },
      });
      assert.equal(cardRes.itemChanged, true);
      await waitForQueue(vault, 0);
      await vaultCommand(page, "sync-now");
      const listInbox = async (tab) => (await vaultCommand(tab, "list-vault-items", { backgroundRefresh: true })).inbox;
      const firstInbox = await listInbox(vault);
      assert.equal(firstInbox.entries.some(entry => entry.message === "Weak password"), false);
      const otherInbox = await listInbox(page);
      const firstCardAlert = firstInbox.entries.find(entry => entry.itemId === cardRes.itemId && entry.kind === "card");
      assert.ok(firstCardAlert);
      assert.ok(otherInbox.entries.some(entry => entry.itemId === firstCardAlert.itemId && !entry.read));
      assert.equal((await vaultCommand(page, "change-notification", { scope: firstInbox.scope, change: { operation: "read-all" } })).notificationChanged, undefined);
      assert.equal((await vaultCommand(vault, "change-notification", { scope: firstInbox.scope, change: { operation: "read", id: firstCardAlert.id } })).notificationChanged, true);
      assert.equal((await listInbox(vault)).entries.find(entry => entry.id === firstCardAlert.id).read, true);
      assert.ok((await listInbox(page)).entries.some(entry => entry.itemId === firstCardAlert.itemId && !entry.read));
      assert.equal(
        (
          await vaultCommand(vault, "change-vault-item", {
            itemId: cardRes.itemId,
            editToken: cardRes.editToken,
            operation: "delete",
          })
        ).itemChanged,
        true,
      );
      await waitForQueue(vault, 0);
      await vaultCommand(page, "sync-now");

      if (secureNotesPilot) {
        const title = "Pilot note example";
        const text = "Synthetic note body";
        const privateField = "Secret field example";
        const noteRow = (tab) =>
          tab.getByRole("button", { name: new RegExp(title) });
        const list = async (tab) =>
          (await vaultCommand(tab, "list-notes", { backgroundRefresh: true }))
            .notes;
        const find = async (tab, id) =>
          (await list(tab))?.find((note) => note.itemId === id);
        const change = (tab, note, operation) =>
          vaultCommand(tab, "change-note", {
            itemId: note.itemId,
            editToken: note.editToken,
            operation,
          });
        const pull = (tab) => vaultCommand(tab, "sync-now");

        await vault
          .getByRole("button", { name: "Secure Notes", exact: true })
          .click();
        await vault.getByRole("button", { name: "Add note" }).click();
        await vault.getByLabel("Title", { exact: true }).fill(title);
        await vault.getByLabel("Note", { exact: true }).fill(text);
        await vault.getByRole("checkbox", { name: "Favorite" }).check();
        await vault.getByRole("button", { name: "Add field" }).click();
        await vault.getByLabel("Field 1 label").fill("Private key label");
        await vault.getByLabel("Field 1 value").fill(privateField);
        await vault.getByRole("button", { name: "Save note" }).click();
        await noteRow(vault).waitFor();
        const [note] = await list(vault);
        const id = note.itemId;
        assert.equal(note.plaintext.favorite, true);
        assert.equal(
          (await change(vault, note, "delete")).noteChanged,
          undefined,
        );
        await waitForQueue(vault, 0);
        await pull(page);
        await waitFor(
          async () => Boolean(await find(page, id)),
          "the second browser did not receive the note",
        );
        assert.equal((await vaultCommand(page, "list-items")).items.length, 1);
        await page
          .getByRole("button", { name: "Secure Notes", exact: true })
          .click();
        const query = page.getByRole("searchbox", {
          name: "Search note titles",
        });
        await query.fill(privateField);
        await page
          .getByRole("heading", { name: "No matching notes" })
          .waitFor();
        await query.fill("pilot");
        await noteRow(page).click();
        assert.equal(
          await page
            .getByLabel("Private key label", { exact: true })
            .getAttribute("type"),
          "password",
        );
        await page.getByRole("button", { name: "Reveal", exact: true }).click();
        assert.equal(
          await page
            .getByLabel("Private key label", { exact: true })
            .inputValue(),
          privateField,
        );

        // Save an edit with the second browser offline, then converge after reconnect.
        offlineSync.add("b2");
        await second.setOffline(true);
        await page.getByRole("button", { name: "Edit note" }).click();
        const offlineText = "Offline edit on browser two";
        await page.getByLabel("Note", { exact: true }).fill(offlineText);
        await page.getByRole("button", { name: "Save note" }).click();
        await waitFor(
          async () => (await find(page, id))?.plaintext.notes === offlineText,
          "offline note edit was not saved",
        );
        await waitForQueue(page, 1);
        assert.equal((await find(vault, id)).plaintext.notes, text);
        offlineSync.delete("b2");
        await second.setOffline(false);
        await pull(page);
        await waitForQueue(page, 0);
        await pull(vault);
        await waitFor(
          async () => (await find(vault, id))?.plaintext.notes === offlineText,
          "offline note edit did not sync",
        );

        await noteRow(vault).click();
        await vault.getByRole("button", { name: "Duplicate" }).click();
        await waitFor(
          async () => (await list(vault))?.length === 2,
          "the note was not duplicated",
        );
        const original = await find(vault, id);
        assert.equal(
          (await change(vault, original, "trash")).noteChanged,
          true,
        );
        await waitForQueue(vault, 0);
        await pull(page);
        await waitFor(
          async () => Boolean((await find(page, id))?.plaintext.trashedAt),
          "the note did not reach the other browser’s Trash",
        );
        await page.getByRole("button", { name: "Trash", exact: true }).click();
        await noteRow(page).click();
        await page.getByRole("button", { name: "Restore note" }).click();
        await waitForQueue(page, 0);
        await pull(vault);
        await waitFor(async () => {
          const restored = await find(vault, id);
          return (
            restored &&
            !restored.plaintext.trashedAt &&
            restored.editToken !== original.editToken
          );
        }, "restore did not preserve the note ID");
        assert.equal(
          (await change(vault, original, "trash")).noteChanged,
          undefined,
          "a stale edit token was accepted",
        );

        // A stale local edit can be saved as a fresh copy after permanent deletion.
        const beforeDelete = await find(vault, id);
        const remote = await find(page, id);
        offlineSync.add("b2");
        await second.setOffline(true);
        const offlineEdit = await vaultCommand(page, "save-note", {
          target: { itemId: remote.itemId, editToken: remote.editToken },
          plaintext: { ...remote.plaintext, notes: "Retain this unsent draft" },
        });
        assert.equal(offlineEdit.noteChanged, true);
        assert.equal(
          (await change(vault, beforeDelete, "trash")).noteChanged,
          true,
        );
        await waitForQueue(vault, 0);
        await vault.getByRole("button", { name: "Trash", exact: true }).click();
        await noteRow(vault).click();
        await vault
          .getByRole("button", { name: "Delete permanently…" })
          .click();
        await vault
          .getByRole("button", { name: "Delete permanently", exact: true })
          .click();
        await waitFor(
          async () => !(await find(vault, id)),
          "the note was not removed from Trash",
        );
        await waitForQueue(vault, 0);
        offlineSync.delete("b2");
        await second.setOffline(false);
        await pull(page);
        let conflict;
        await waitFor(async () => {
          conflict = (
            await vaultCommand(page, "sync-status")
          ).sync?.conflicts.find((entry) => entry.itemId === id);
          return Boolean(conflict);
        }, "a stale note edit did not produce a sync conflict");
        assert.equal(conflict.blockKeepLocal, true);
        assert.equal(conflict.copyAfterDeletion, true);
        assert.equal(
          (
            await vaultCommand(page, "resolve-sync", {
              itemId: id,
              mutationId: conflict.mutationId,
              cloudRevision: conflict.cloudRevision,
              choice: "local",
            })
          ).syncScheduled,
          undefined,
        );
        assert.equal(
          (
            await vaultCommand(page, "resolve-sync", {
              itemId: id,
              mutationId: conflict.mutationId,
              cloudRevision: conflict.cloudRevision,
              choice: "both",
            })
          ).syncScheduled,
          true,
        );
        await waitForQueue(page, 0);
        await pull(vault);
        await waitFor(
          async () =>
            (await list(vault))?.some(
              (entry) =>
                entry.itemId !== id &&
                entry.plaintext.notes === "Retain this unsent draft",
            ),
          "the stale edit was not saved under a fresh ID",
        );
        assert.equal(await find(vault, id), undefined);
        assert.ok(
          pushes.every(
            ({ body }) => !body.includes(privateField) && !body.includes(title),
          ),
        );
        const popup = await first.newPage();
        await popup.goto(
          "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/popup.html",
        );
        assert.equal(
          (await vaultCommand(popup, "list-notes")).notes,
          undefined,
        );
        await popup.close();

        const originals = await list(vault);
        const originalIds = new Set(originals.map((entry) => entry.itemId));
        const backup = await vaultCommand(vault, "export-backup", {
          backupPassword: backupPass,
        });
        assert.equal(JSON.parse(backup.serializedBackup).version, 2);
        assert.equal(backup.serializedBackup.includes(privateField), false);
        const imported = await vaultCommand(vault, "import-backup", {
          backupPassword: backupPass,
          serializedBackup: backup.serializedBackup,
        });
        assert.equal(imported.importedCount, originals.length + 1);
        const restored = (await list(vault)).filter(
          (entry) => !originalIds.has(entry.itemId),
        );
        assert.deepEqual(
          restored.map(({ plaintext }) => plaintext.notes).sort(),
          originals.map(({ plaintext }) => plaintext.notes).sort(),
        );
        assert.equal(await find(vault, id), undefined);
        await waitForQueue(vault, 0);
        await pull(page);
        const rotationNoteId = restored[0].itemId;
        await waitFor(async () => Boolean(await find(page, rotationNoteId)), "rotation fixture did not sync");
        const peerNote = await find(page, rotationNoteId);
        assert.equal((await change(page, peerNote, "trash")).noteChanged, true);
        await waitForQueue(page, 0);
        await pull(vault);
        await waitFor(async () => Boolean((await find(vault, rotationNoteId))?.plaintext.trashedAt), "rotation fixture was not trashed");
        const trashedOnPeer = await find(page, rotationNoteId);
        afterRotationStage = async () => {
          assert.equal((await change(page, trashedOnPeer, "delete")).noteChanged, true);
          await waitForQueue(page, 0);
        };
        const rotate = () => vaultCommand(vault, "rotate-key", {
          sessionId: profileGrants.get("b1").grant,
          currentPassword: master1,
        });
        const rejected = await rotate();
        assert.equal(typeof rejected.error, "string", JSON.stringify(rejected));
        assert.match(rejected.error, /vault changed during rotation/i);
        assert.equal(afterRotationStage, undefined, "the staged rotation did not overlap the peer deletion");
        assert.equal((await vaultCommand(vault, "status")).revision, 1);
        await pull(vault);
        await waitFor(async () => !(await find(vault, rotationNoteId)), "the pre-rotation deletion did not sync");
        const unsynced = (await list(page)).find((entry) => entry.itemId !== rotationNoteId);
        assert.ok(unsynced);
        offlineSync.add("b2");
        const offlineDuringRotation = await vaultCommand(page, "save-note", {
          target: { itemId: unsynced.itemId, editToken: unsynced.editToken },
          plaintext: { ...unsynced.plaintext, notes: "Edit queued under the previous key" },
        });
        assert.equal(offlineDuringRotation.noteChanged, true);
        await waitForQueue(page, 1);
        const rotated = await rotate();
        assert.equal(rotated.revision, 2, rotated.error);
        assert.equal(await find(vault, rotationNoteId), undefined);
        assert.ok((await list(vault)).some((entry) => entry.plaintext.notes === "Retain this unsent draft"));

        offlineSync.delete("b2");
        const peerSession = await page.evaluate(async (storageKey) =>
          (await globalThis.chrome.storage.session.get(storageKey))[storageKey]?.sessionId,
          `account.session.v1.${config.poolId}.${config.clientId}`,
        );
        assert.ok(peerSession);
        const retained = await vaultCommand(page, "refresh-vault", { sessionId: peerSession });
        assert.match(retained.error, /unsynced changes/);
        assert.equal((await find(page, unsynced.itemId)).plaintext.notes, "Edit queued under the previous key");
        await waitForQueue(page, 1);
        await vaultCommand(page, "lock");
        assert.equal((await vaultCommand(page, "list-notes")).notes, undefined);
      }
      return;
    }

    // 1. Browser 1 registers first device & initializes cloud vault.
    let { context: b1Ctx } = await launchProfile(
      "b1",
      subjectA,
      "alice@example.test",
    );
    let b1Vault = await b1Ctx.newPage();
    await b1Vault.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
    );
    if (!phase5) {
      await b1Vault
        .getByRole("button", { name: "Continue on this browser" })
        .click();
      await b1Vault
        .getByText("Couldn’t set up this browser yet.", { exact: false })
        .first()
        .waitFor();
      await b1Vault
        .getByRole("button", { name: "Continue on this browser" })
        .click();
    }
    await b1Vault.getByText("Create your master password").waitFor();
    if (phase5) {
      const { createLocalVault, encryptRecord } =
        await import("@passluma/crypto");
      const owner = { issuer, subject: subjectA };
      const { key, envelope } = await createLocalVault(owner, master1);
      const itemId = "item_preexisting_migration";
      const plaintext = {
        schema: 1,
        title: "Example Corp",
        url: "https://corp.example",
        username: "alice@corp.example",
        password: secretValue,
        notes: "Primary SSH jump host",
        updatedAt: new Date().toISOString(),
        favorite: false,
        custom: [],
      };
      const encrypted = await encryptRecord({
        owner,
        itemId,
        plaintext,
        vaultKey: key,
        vaultId: "local_v1_vault",
        clientRevision: 1,
        keyVersion: 1,
        encryptionCount: 0,
      });
      await b1Vault.evaluate(
        ({ envelope, record }) =>
          new Promise((resolve, reject) => {
            const request = globalThis.indexedDB.open("passluma-vault");
            request.onerror = () => reject(request.error);
            request.onsuccess = () => {
              const db = request.result;
              const tx = db.transaction(["envelopes", "records"], "readwrite");
              tx.objectStore("envelopes").put(
                {
                  ...envelope,
                  salt: new Uint8Array(envelope.salt),
                  nonce: new Uint8Array(envelope.nonce),
                  wrappedKey: new Uint8Array(envelope.wrappedKey),
                },
                "local",
              );
              tx.objectStore("records").put(record);
              tx.oncomplete = () => {
                db.close();
                resolve();
              };
              tx.onabort = () => {
                db.close();
                reject(tx.error);
              };
            };
          }),
        {
          envelope: {
            ...envelope,
            salt: [...envelope.salt],
            nonce: [...envelope.nonce],
            wrappedKey: [...envelope.wrappedKey],
          },
          record: {
            ownerKey: issuer + "\n" + subjectA,
            itemId,
            revision: 1,
            keyVersion: 1,
            updatedAt: plaintext.updatedAt,
            ciphertextBytes: encrypted.ciphertext.length,
            envelope: encrypted,
          },
        },
      );
      async function unlockLocalAndStartUpgrade() {
        await b1Vault
          .getByLabel("Master password", { exact: true })
          .fill(master1);
        await b1Vault.getByRole("button", { name: "Unlock vault" }).click();
        await waitForSaved(b1Vault, 1);
        await revealFirstLogin(b1Vault);
        await b1Vault.getByRole("button", { name: "Settings" }).click();
        await b1Vault.getByRole("tab", { name: "Security" }).click();
        await b1Vault
          .getByRole("button", { name: "Enable cloud sync", exact: true })
          .click();
        const upgradeDialog = b1Vault.getByRole("dialog", {
          name: "Upgrade to synced cloud vault",
        });
        await upgradeDialog.locator("#upgrade-password").fill(master1);
        await upgradeDialog
          .getByRole("button", { name: "Enable cloud sync", exact: true })
          .click();
      }
      await b1Vault.reload();
      await unlockLocalAndStartUpgrade();
      await b1Vault
        .getByRole("dialog", { name: "Upgrade to synced cloud vault" })
        .locator('.astryx-toast[data-type="error"]')
        .waitFor();
      assert.equal(initializations.length, 1);
      assert.equal(initializations[0].id, initializations[0].body.vaultId);
      assert.equal(initializations[0].body.recoveryEnvelope, undefined);
      assert.equal(initializations[0].body.recoveryPublicKey, undefined);
      const stored = await b1Vault.evaluate(
        (ownedMigrationKey) =>
          new Promise((resolve, reject) => {
            const request = globalThis.indexedDB.open("passluma-vault");
            request.onerror = () => reject(request.error);
            request.onsuccess = () => {
              const db = request.result;
              const tx = db.transaction("envelopes");
              const envelopes = tx.objectStore("envelopes");
              const local = envelopes.get("local");
              const ownedIntent = envelopes.get(ownedMigrationKey);
              const legacyIntent = envelopes.get("cloud-migration");
              tx.oncomplete = () => {
                const migrationRecord =
                  ownedIntent.result ?? legacyIntent.result;
                db.close();
                resolve({
                  localVersion: local.result?.version,
                  candidateId: migrationRecord?.cloud.vaultId,
                  keyVersion: migrationRecord?.cloud.keyVersion,
                  hasRecoveryEnvelope:
                    migrationRecord?.cloud.recoveryEnvelope !== undefined,
                });
              };
              tx.onabort = () => {
                db.close();
                reject(tx.error);
              };
            };
          }),
        `cloud-migration:${issuer}\n${subjectA}`,
      );
      assert.equal(stored.localVersion, 1);
      assert.equal(stored.candidateId, initializations[0].id);
      assert.equal(stored.keyVersion, 1);
      assert.equal(stored.hasRecoveryEnvelope, false);
      await b1Ctx.close();
      ({ context: b1Ctx } = await launchProfile(
        "b1",
        subjectA,
        "alice@example.test",
      ));
      b1Vault = await b1Ctx.newPage();
      await b1Vault.goto(
        "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
      );
      await unlockLocalAndStartUpgrade();
    } else {
      await b1Vault.getByText("Create your master password").waitFor();
      await b1Vault
        .getByLabel("Master password", { exact: true })
        .fill(master1);
      await b1Vault.getByLabel("Confirm master password").fill(master1);
      await b1Vault.getByRole("checkbox").check();
      await b1Vault.getByRole("button", { name: "Set up vault" }).click();
    }
    await waitForVaultRevision(b1Vault, 1, 20000);
    if (phase5)
      assert.equal(
        (await vaultCommand(b1Vault, "status")).vaultMode,
        "cloud",
        "post-migration vault mode",
      );

    assert.equal(await b1Vault.getByText("Save your recovery key").count(), 0);
    assert.equal(
      await b1Vault.getByRole("region", { name: "Recovery key" }).count(),
      0,
    );
    assert.equal(initializations[0]?.body.recoveryEnvelope, undefined);
    assert.equal(initializations[0]?.body.recoveryPublicKey, undefined);
    if (phase5) {
      await vaultCommand(b1Vault, "lock");
      await b1Vault
        .getByLabel("Master password", { exact: true })
        .fill(master1);
      await b1Vault.getByRole("button", { name: "Unlock vault" }).click();
      await waitForVaultRevision(b1Vault, 1, 20000);
      assert.equal(
        (await vaultCommand(b1Vault, "status")).vaultMode,
        "cloud",
        "post-unlock vault mode",
      );
      assert.equal(
        await b1Vault.getByRole("region", { name: "Recovery key" }).count(),
        0,
      );
    }

    // Add an encrypted credential item and verify reveal works.
    if (phase5) {
      assert.equal(initializations.length, 1);
      await waitFor(
        async () =>
          (await vaultCommand(b1Vault, "list-items")).items?.[0]?.itemId ===
          "item_preexisting_migration",
        "the migrated login was not available",
      );
      await b1Vault
        .getByRole("button", { name: "Logins", exact: true })
        .click();
    } else {
      await b1Vault.getByRole("button", { name: "Add new" }).click();
      await b1Vault
        .getByLabel("Item name", { exact: true })
        .fill("Example Corp");
      await b1Vault
        .getByLabel("Website", { exact: true })
        .fill("https://corp.example");
      await b1Vault
        .getByLabel("Username", { exact: true })
        .fill("alice@corp.example");
      await b1Vault.getByLabel("Password", { exact: true }).fill(secretValue);
      await b1Vault.getByLabel("Note").fill("Primary SSH jump host");
      await b1Vault.getByRole("button", { name: "Save", exact: true }).click();
    }
    await waitForSaved(b1Vault, 1);
    await revealFirstLogin(b1Vault);
    if (phase5) {
      assert.equal(
        (await vaultCommand(b1Vault, "status")).vaultMode,
        "cloud",
        "post-reveal vault mode",
      );
      await waitForQueue(b1Vault, 0);
      assert.equal(pushes.length, 2);
      assert.deepEqual(
        pushes.map(({ status }) => status),
        [200, 200],
      );
      assert.equal(pushes[0].body, pushes[1].body);
    }

    // Export encrypted backup.
    await b1Vault.getByRole("button", { name: "Settings" }).click();
    await b1Vault.getByRole("tab", { name: "Backup & sync" }).click();
    await b1Vault.getByRole("button", { name: "Export backup" }).click();
    const b1ExportDialog = b1Vault.getByRole("dialog", {
      name: "Export encrypted backup",
    });
    await b1ExportDialog.locator("#export-backup-pw").fill(backupPass);
    await b1ExportDialog.locator("#export-confirm-pw").fill(backupPass);
    await b1ExportDialog
      .getByRole("button", { name: "Export encrypted backup" })
      .click();
    const exportedField = b1ExportDialog.locator("textarea[readonly]");
    await exportedField.waitFor();
    const exportedBackup = await exportedField.inputValue();
    assert.ok(!exportedBackup.includes(secretValue));
    await b1ExportDialog.getByRole("button", { name: "Close dialog" }).click();

    // 2. Restart Browser 1 completely OFFLINE and verify password-only unlock + decrypted item.
    await b1Ctx.close();
    b1Ctx = await chromium.launchPersistentContext(join(dir, "b1"), {
      ...browserLaunch,
      args: [
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
    contexts.push(b1Ctx);
    await b1Ctx.setOffline(true);
    let offlineExternalRequests = 0;
    b1Ctx.on("request", (req) => {
      if (req.url().startsWith("https:")) offlineExternalRequests += 1;
    });
    b1Vault = await b1Ctx.newPage();
    await b1Vault.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
    );
    await b1Vault.getByLabel("Master password", { exact: true }).fill(master1);
    await b1Vault.getByRole("button", { name: "Unlock vault" }).click();
    await waitForVaultRevision(b1Vault, 1, 20000);
    await waitForSaved(b1Vault, 1);
    await revealFirstLogin(b1Vault);
    assert.equal(offlineExternalRequests, 0);

    // Restart b1 back online with network interception attached before opening extension pages.
    await b1Ctx.close();
    let b1Acc;
    ({ context: b1Ctx, page: b1Acc } = await launchProfile(
      "b1",
      subjectA,
      "alice@example.test",
    ));
    b1Vault = await b1Ctx.newPage();
    await b1Vault.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
    );
    await b1Vault.getByLabel("Master password", { exact: true }).fill(master1);
    await b1Vault.getByRole("button", { name: "Unlock vault" }).click();
    await waitForVaultRevision(b1Vault, 1, 20000);

    // 3. Sign in on Browser 2 and verify encrypted vault transfer.
    const { context: b2Ctx, page: b2Acc } = await launchProfile(
      "b2",
      subjectA,
      "alice@example.test",
      !phase5,
    );
    if (phase5) {
      const nonOnboardingPageCount = () =>
        b2Ctx
          .pages()
          .filter(
            (page) =>
              !page.url().endsWith("/get-started.html") &&
              !page.url().endsWith("/account.html#register"),
          ).length;
      const tabs = nonOnboardingPageCount();
      await b2Acc.getByRole("button", { name: "Sign in", exact: true }).click();
      await b2Acc.getByLabel("Email address").fill("alice@example.test");
      await b2Acc.getByRole("button", { name: "Send sign-in code" }).click();
      await b2Acc.getByLabel("Confirmation code").fill("987654");
      await b2Acc.getByRole("button", { name: "Sign in", exact: true }).click();
      await b2Acc
        .getByRole("heading", { name: "Unlock PassLuma" })
        .waitFor();
      assert.equal(nonOnboardingPageCount(), tabs);
      assert.equal(emailVerifications, 1);
      assert.equal(
        await b2Acc.getByRole("link", { name: "Pair this browser" }).count(),
        0,
      );
      assert.equal(await b2Acc.getByLabel("Recovery key").count(), 0);
      await b2Acc
        .getByLabel("Master password", { exact: true })
        .fill("wrong-master-passphrase");
      await b2Acc.getByRole("button", { name: "Unlock vault" }).click();
      await b2Acc
        .getByText("Check your master password.", { exact: false })
        .first()
        .waitFor();
      await b2Acc.getByLabel("Master password", { exact: true }).fill(master1);
      await b2Acc.getByRole("button", { name: "Unlock vault" }).click();
      await b2Acc
        .getByRole("heading", { name: "Unlock PassLuma" })
        .waitFor();
      await b2Acc
        .getByRole("checkbox", {
          name: "Keep me unlocked for 14 days",
        })
        .waitFor();
      assert.equal(loseBrowserEnrollmentResponse, false);
    } else {
      await b2Acc.getByRole("link", { name: "Open vault" }).click();
      await b2Acc
        .getByRole("button", { name: "Continue on this browser" })
        .click();
      await b2Acc
        .getByRole("heading", { name: "Approve this browser" })
        .waitFor();
      assert.equal(
        await b2Acc.getByLabel("Master password", { exact: true }).count(),
        0,
      );
      await b2Acc.getByRole("link", { name: "Pair this browser" }).click();
      await b2Acc
        .getByRole("button", { name: "Request approval for this browser" })
        .click();
      const pairing2 = await b2Acc
        .getByLabel("Pairing code for this browser", { exact: false })
        .inputValue();
      await b1Acc
        .getByLabel("Pairing code from your new browser")
        .fill(pairing2);
      await b1Acc.getByRole("button", { name: "Approve new browser" }).click();
      await b1Acc
        .getByText("Browser approved.", { exact: false })
        .first()
        .waitFor();
    }

    const b2Vault = phase5 ? b2Acc : await b2Ctx.newPage();
    if (!phase5)
      await b2Vault.goto(
        "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
      );
    await b2Vault.getByText("Unlock PassLuma").waitFor();
    await b2Vault.getByLabel("Master password", { exact: true }).fill(master1);
    await b2Vault.getByRole("button", { name: "Unlock vault" }).click();
    await waitForVaultRevision(b2Vault, 1, 20000);

    if (phase5) {
      try {
        await waitForSaved(b2Vault, 1);
      } catch (cause) {
        const sync = await b2Vault.evaluate(() =>
          globalThis.chrome.runtime.sendMessage({
            vault: { action: "sync-status" },
          }),
        );
        t.diagnostic(
          JSON.stringify({
            sync,
            pulls: syncPulls.map(({ name, cursor }) => ({
              name,
              incremental: !!cursor,
            })),
          }),
        );
        throw cause;
      }
      await revealFirstLogin(b2Vault);

      offlineSync.add("b2");
      await editNotes(b2Vault, "Offline edit on browser two");
      await waitForQueue(b2Vault, 1);
      await editNotes(b1Vault, "Online edit on browser one");
      await waitForQueue(b1Vault, 0);
      offlineSync.delete("b2");
      expireNextPull = true;
      await b2Vault.getByRole("button", { name: "Settings" }).click();
      await b2Vault.getByRole("tab", { name: "Backup & sync" }).click();
      await b2Vault.getByRole("button", { name: "Sync now" }).click();
      await b2Vault
        .getByRole("heading", { name: "Review credential conflict" })
        .waitFor();
      await b2Vault.getByText("Different fields include notes.").waitFor();
      assert.equal(expireNextPull, false);
      assert.ok(
        syncPulls.filter(({ name, cursor }) => name === "b2" && !cursor)
          .length >= 2,
      );
      await b2Vault.getByRole("button", { name: "Keep both copies" }).click();
      await b2Vault
        .getByRole("heading", { name: "Review credential conflict" })
        .waitFor({ state: "hidden" });
      await waitForQueue(b2Vault, 0);
      await vaultCommand(b1Vault, "sync-now");
      await waitForSaved(b1Vault, 2);
      const { items } = await vaultCommand(b1Vault, "list-items");
      assert.deepEqual(items.map(({ plaintext }) => plaintext.notes).sort(), [
        "Offline edit on browser two",
        "Online edit on browser one",
      ]);
      await openFirstLogin(b1Vault);
      await b1Vault
        .getByRole("button", { name: "Delete login", exact: true })
        .click();
      await b1Vault
        .getByRole("dialog", { name: "Delete login?" })
        .getByRole("button", { name: "Delete login" })
        .click();
      await waitForSaved(b1Vault, 1);
      await waitForQueue(b1Vault, 0);
      await vaultCommand(b2Vault, "sync-now");
      await b2Vault
        .getByRole("button", { name: "Logins", exact: true })
        .click();
      await waitForSaved(b2Vault, 1);

      await b1Acc.reload();
      await b1Acc.getByRole("button", { name: "Settings" }).click();
      await b1Acc.getByRole("tab", { name: "Account & devices" }).click();
      await b1Acc.getByRole("button", { name: "Refresh devices" }).click();
      const other = b1Acc
        .getByRole("listitem")
        .filter({ hasNotText: "This browser" })
        .getByRole("button", { name: /^Revoke / });
      await other.click();
      await b1Acc.getByRole("button", { name: "Confirm revoke" }).click();
      await b1Acc
        .getByText("Device revoked.", { exact: false })
        .first()
        .waitFor();
      await vaultCommand(b2Vault, "sync-now");
      await waitFor(
        async () => (await vaultCommand(b2Vault, "status")).state === "empty",
        "the revoked browser retained its local vault",
      );

      const { Item: vaultItem } = await db.send(
        new GetItemCommand({
          TableName: tables.VAULTS_TABLE,
          Key: { subject: { S: subjectA } },
        }),
      );
      await db.send(
        new UpdateItemCommand({
          TableName: tables.SYNC_TABLE,
          Key: {
            vaultKey: { S: subjectA + "#" + vaultItem.vaultId.S },
            entryKey: { S: "head" },
          },
          UpdateExpression: "SET #seq = :old",
          ExpressionAttributeNames: { "#seq": "sequence" },
          ExpressionAttributeValues: { ":old": { N: "1" } },
        }),
      );
      await vaultCommand(b1Vault, "sync-now");
      await waitFor(
        async () => (await vaultCommand(b1Vault, "sync-status")).sync?.blocked,
        "the browser did not pause on rollback",
      );
      assert.equal((await vaultCommand(b1Vault, "list-items")).items.length, 1);
      for (const { body } of pushes) {
        assert.ok(!body.includes(secretValue));
        assert.ok(!body.includes("edit on browser"));
      }
      return;
    }

    // Verify tampered backup is rejected cleanly without modifying storage, then real backup restores cleanly.
    await b2Vault.getByRole("button", { name: "Settings" }).click();
    await b2Vault.getByRole("tab", { name: "Backup & sync" }).click();
    await b2Vault.getByRole("button", { name: "Import backup" }).click();
    const tamperedBackup = JSON.parse(exportedBackup);
    tamperedBackup.manifest.itemCount = 99;
    const importForm = b2Vault
      .getByRole("dialog", { name: "Import encrypted backup" })
      .locator("form");
    const importPasswordInput = importForm.getByLabel("Backup passphrase");
    const importPayloadInput = importForm.getByLabel("Or paste backup JSON");
    await importPasswordInput.fill(backupPass);
    await importPayloadInput.fill(JSON.stringify(tamperedBackup));
    await importForm
      .getByRole("button", { name: "Import encrypted backup" })
      .click();
    await b2Vault
      .getByRole("dialog", { name: "Import encrypted backup" })
      .locator('.astryx-toast[data-type="error"]')
      .waitFor();
    await b2Vault
      .getByRole("dialog", { name: "Import encrypted backup" })
      .getByRole("button", { name: "Close dialog" })
      .click();
    await b2Vault.getByRole("button", { name: "Logins", exact: true }).click();
    await waitForSaved(b2Vault, 0);

    await b2Vault.getByRole("button", { name: "Settings" }).click();
    await b2Vault.getByRole("tab", { name: "Backup & sync" }).click();
    await b2Vault.getByRole("button", { name: "Import backup" }).click();
    await importPasswordInput.fill(backupPass);
    await importPayloadInput.fill(exportedBackup);
    await importForm
      .getByRole("button", { name: "Import encrypted backup" })
      .click();
    await b2Vault
      .getByText("Imported 1 encrypted credential(s).")
      .first()
      .waitFor();
    await b2Vault.getByRole("button", { name: "Logins", exact: true }).click();
    await waitForSaved(b2Vault, 1);
    await revealFirstLogin(b2Vault);

    // 4. Change the master password and exercise the recovery-key lifecycle on Browser 1.
    await b1Vault.getByRole("button", { name: "Settings" }).click();
    await b1Vault.getByRole("tab", { name: "Security" }).click();
    await b1Vault.getByRole("button", { name: "Change", exact: true }).click();
    const b1PwDialog = b1Vault.getByRole("dialog", {
      name: "Change master password",
    });
    await b1PwDialog.getByLabel("Current master password").first().fill(master1);
    await b1PwDialog.locator("#change-new-pw").fill(master2);
    await b1PwDialog.locator("#change-confirm-pw").fill(master2);
    await b1PwDialog
      .getByRole("button", { name: "Change master password" })
      .click();
    const b1ErrorToast = b1Vault.locator('.astryx-toast[data-type="error"]');
    await Promise.race([
      waitForVaultRevision(b1Vault, 2, 20000),
      b1ErrorToast.waitFor({ timeout: 20000 }).then(async () => {
        throw new Error(
          "Unexpected alert on b1Vault: " + (await b1ErrorToast.textContent()),
        );
      }),
    ]);

    const recoverySwitch = b1Vault.getByRole("switch", {
      name: "Recovery key",
    });
    const recoveryDialog = b1Vault.getByRole("dialog");
    await b1Vault.getByText("Off", { exact: true }).first().waitFor();

    async function createAndConfirmKey(revision, replace = false) {
      if (replace) {
        await b1Vault
          .getByRole("button", { name: "Replace key" })
          .click();
      } else {
        await recoverySwitch.click();
      }
      const screenshots = process.env.PASSLUMA_SCREENSHOT_DIR;
      if (screenshots && !phase5 && revision === 3) {
        await mkdir(screenshots, { recursive: true });
        await recoveryDialog.screenshot({
          path: join(screenshots, "recovery-desktop.png"),
        });
        const viewport = b1Vault.viewportSize();
        await b1Vault.setViewportSize({ width: 390, height: 844 });
        await recoveryDialog.screenshot({
          path: join(screenshots, "recovery-narrow.png"),
        });
        await b1Vault.setViewportSize(viewport);
      }
      await recoveryDialog
        .getByRole("button", { name: "Generate key" })
        .click();
      const key = await recoveryDialog
        .getByLabel("Generated recovery key")
        .textContent();
      assert.match(key, /^[A-Z2-7]{4}(?:-[A-Z2-7]{4}){12}$/);
      if (revision === 3) {
        const pendingDownload = b1Vault.waitForEvent("download");
        await recoveryDialog
          .getByRole("button", { name: "Download key" })
          .click();
        const download = await pendingDownload;
        assert.equal(download.suggestedFilename(), "passluma-recovery-key.txt");
        assert.equal(await readFile(await download.path(), "utf8"), key + "\n");
      }
      await recoveryDialog.getByRole("button", { name: "Continue" }).click();
      await b1Vault.waitForFunction(
        () =>
          globalThis.document.activeElement?.textContent ===
          "Verify your saved copy",
      );
      if (screenshots && !phase5 && revision === 3) {
        await recoveryDialog.screenshot({
          path: join(screenshots, "recovery-confirm-desktop.png"),
        });
        const viewport = b1Vault.viewportSize();
        await b1Vault.setViewportSize({ width: 390, height: 844 });
        await recoveryDialog.screenshot({
          path: join(screenshots, "recovery-confirm-narrow.png"),
        });
        await b1Vault.setViewportSize(viewport);
      }
      const confirmation = recoveryDialog.getByLabel(
        "Recovery key from your saved copy",
      );
      if (revision === 3) {
        await confirmation.fill("wrong");
        await recoveryDialog.getByLabel("Master password").fill(master2);
        await recoveryDialog
          .getByRole("button", { name: "Activate recovery key" })
          .click();
        await recoveryDialog
          .getByText("The key doesn’t match.", { exact: false })
          .first()
          .waitFor();
        assert.equal(
          await recoverySwitch.getAttribute("aria-checked"),
          "false",
        );
      }
      await confirmation.fill(key);
      await recoveryDialog.getByLabel("Master password").fill(master2);
      await recoveryDialog
        .getByRole("button", { name: "Activate recovery key" })
        .click();
      await recoveryDialog
        .getByText("Recovery key confirmed and active.")
        .first()
        .waitFor();
      await recoveryDialog.getByRole("button", { name: "Done" }).click();
      await waitForVaultRevision(b1Vault, revision);
      assert.equal(await recoverySwitch.getAttribute("aria-checked"), "true");
      return key;
    }

    const initialRecoveryKey = await createAndConfirmKey(3);
    const replacementRecoveryKey = await createAndConfirmKey(4, true);
    assert.notEqual(replacementRecoveryKey, initialRecoveryKey);

    await recoverySwitch.click();
    await recoveryDialog.getByLabel("Master password").fill(master2);
    await recoveryDialog
      .getByRole("button", { name: "Turn off recovery key" })
      .click();
    await recoveryDialog
      .getByText("Recovery key turned off.")
      .first()
      .waitFor();
    await recoveryDialog.getByRole("button", { name: "Done" }).click();
    assert.equal(await recoverySwitch.getAttribute("aria-checked"), "false");
    await waitForVaultRevision(b1Vault, 5);
    const rotatedRecoveryKey = await createAndConfirmKey(6);
    assert.notEqual(rotatedRecoveryKey, replacementRecoveryKey);

    // Lock and verify Browser 2 sees updated revision 6 password when online!
    await vaultCommand(b2Vault, "lock");
    await b2Vault.getByRole("button", { name: "Unlock vault" }).waitFor();
    await b2Vault.getByLabel("Master password", { exact: true }).fill(master2);
    await b2Vault.getByRole("button", { name: "Unlock vault" }).click();
    await waitForVaultRevision(b2Vault, 6, 20000);

    // 5. Enroll TOTP on Browser 1 and verify it on a brand-new Browser 3.
    await b1Acc.getByRole("button", { name: "Refresh devices" }).click();
    if (phase5) {
      await b1Acc.getByRole("tab", { name: "Security" }).click();
    }
    await b1Acc.getByRole("button", { name: "Set up 2FA" }).click();
    const passwordDialog = b1Acc.getByRole("dialog", {
      name: "Confirm your master password",
    });
    await passwordDialog.getByLabel("Master password").fill(master2);
    await passwordDialog.getByRole("button", { name: "Continue" }).click();
    const modeDialog = b1Acc.getByRole("dialog", {
      name: "When should PassLuma ask for a code?",
    });
    await modeDialog
      .getByRole("radio", { name: /Every online sign-in/ })
      .check();
    await modeDialog.getByRole("button", { name: "Continue" }).click();
    const scanDialog = b1Acc.getByRole("dialog", {
      name: "Add PassLuma to your authenticator",
    });
    const totpSecret = decodeBase32(
      await scanDialog.getByLabel("Manual setup key").inputValue(),
    );
    await scanDialog.getByRole("button", { name: "Continue" }).click();
    const remainingTotpMs = 30_000 - (Date.now() % 30_000);
    if (remainingTotpMs < 5_000) {
      await new Promise((resolve) => setTimeout(resolve, remainingTotpMs + 200));
    }
    const stepBase = Math.floor(Date.now() / 1000 / 30);
    await b1Acc
      .getByLabel("6-digit authenticator code", { exact: true })
      .fill(hotpCode(totpSecret, stepBase - 1));
    await b1Acc.getByRole("button", { name: "Turn on 2FA" }).click();
    await b1Acc
      .getByRole("dialog", { name: "Two-factor authentication is on" })
      .getByRole("button", { name: "Done" })
      .click();

    const { context: b3Ctx } = await launchProfile(
      "b3",
      subjectA,
      "alice@example.test",
    );
    const b3Vault = await b3Ctx.newPage();
    await b3Vault.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
    );
    if (phase5) {
      await b3Vault
        .getByRole("heading", { name: "Verify your sign-in" })
        .waitFor();
      const b3Step = Math.max(stepBase, Math.floor(Date.now() / 1000 / 30));
      await b3Vault
        .getByLabel("Authenticator code")
        .fill(hotpCode(totpSecret, b3Step));
      await b3Vault.getByRole("button", { name: "Continue" }).click();
      await b3Vault
        .getByRole("heading", { name: "Unlock PassLuma" })
        .waitFor();
      await b3Vault
        .getByLabel("Master password", { exact: true })
        .fill(master1);
      await b3Vault.getByRole("button", { name: "Unlock vault" }).click();
      await b3Vault
        .getByText("Check your master password.", { exact: false })
        .first()
        .waitFor();
      await b3Vault
        .getByLabel("Master password", { exact: true })
        .fill(master2);
      await b3Vault.getByRole("button", { name: "Unlock vault" }).click();
    } else {
      await b3Vault.getByText("Recover access to your vault").waitFor();
      await b3Vault.getByRole("button", { name: "Start recovery" }).click();
      await b3Vault.getByLabel("Recovery key").fill(rotatedRecoveryKey);
      const b3Step = Math.max(stepBase, Math.floor(Date.now() / 1000 / 30));
      await b3Vault
        .getByLabel("Authenticator or recovery code")
        .fill(hotpCode(totpSecret, b3Step));
      await b3Vault
        .getByRole("button", { name: "Recover and enroll this browser" })
        .click();
    }
    await waitForVaultRevision(b3Vault, 6, 20000);

    // Confirm replacement Browser 3 now holds an active device registration & step-up grant!
    const b3Acc = await b3Ctx.newPage();
    await b3Acc.goto(
      "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/account.html",
    );
    if (phase5) {
      await b3Acc.waitForURL(
        "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/vault.html",
      );
      await b3Acc.getByRole("button", { name: "Settings" }).click();
      await b3Acc.getByRole("tab", { name: "Account & devices" }).click();
    }
    await b3Acc.getByRole("button", { name: "Refresh devices" }).click();
    await b3Acc.getByText("This browser", { exact: true }).waitFor();

    // Verify zero plaintext master passwords, recovery secrets, or item secrets crossed the wire!
    for (const body of outboundPayloads) {
      assert.ok(!body.includes(master1));
      assert.ok(!body.includes(master2));
      assert.ok(!body.includes(initialRecoveryKey));
      assert.ok(!body.includes(rotatedRecoveryKey));
      assert.ok(!body.includes(replacementRecoveryKey));
      assert.ok(!body.includes(secretValue));
      assert.ok(!body.includes(backupPass));
    }
  },
);
