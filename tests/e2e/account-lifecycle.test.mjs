import assert from "node:assert/strict";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
} from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const EXTENSION_ID = "mobncpghklgglbgpeomlakfingibaoaj";

function deviceIdFromJwk({ crv, kty, x, y }) {
  return createHash("sha256")
    .update(JSON.stringify({ crv, kty, x, y }))
    .digest("base64url");
}

function jwkFromDpop(headerValue) {
  const headerJson = Buffer.from(
    headerValue.split(".")[0],
    "base64url",
  ).toString("utf8");
  return JSON.parse(headerJson).jwk;
}

function cursorToken(seq) {
  const sig = createHash("sha256").update(`cursor:${seq}`).digest("base64url");
  return `seq_${seq}.${sig}`;
}

async function seedLegacyCachedVault(page, { issuer, subject, vaultId }) {
  await page.evaluate(
    async ({ issuer: iss, subject: sub, vaultId: vId }) => {
      const db = await new Promise((resolveOpen, rejectOpen) => {
        const req = globalThis.indexedDB.open("passluma-vault", 5);
        req.onupgradeneeded = () => {
          const d = req.result;
          if (!d.objectStoreNames.contains("envelopes"))
            d.createObjectStore("envelopes");
          if (!d.objectStoreNames.contains("records"))
            d.createObjectStore("records", { keyPath: ["ownerKey", "itemId"] });
          if (!d.objectStoreNames.contains("syncQueue"))
            d.createObjectStore("syncQueue", {
              keyPath: ["ownerKey", "itemId"],
            });
          if (!d.objectStoreNames.contains("syncState"))
            d.createObjectStore("syncState", {
              keyPath: ["ownerKey", "itemId"],
            });
          if (!d.objectStoreNames.contains("attachments"))
            d.createObjectStore("attachments", {
              keyPath: ["ownerKey", "attachmentId"],
            });
        };
        req.onsuccess = () => resolveOpen(req.result);
        req.onerror = () => rejectOpen(req.error);
      });
      await new Promise((resolveTx, rejectTx) => {
        const tx = db.transaction(["envelopes", "records"], "readwrite");
        tx.objectStore("envelopes").put(
          {
            issuer: iss,
            subject: sub,
            version: 2,
            vaultId: vId,
            revision: 1,
            keyVersion: 1,
            keyEnvelope: {
              version: 1,
              kdf: "argon2id",
              kdfVersion: 19,
              m: 65536,
              t: 3,
              p: 1,
              wrappedKey:
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
              nonce: "AAAAAAAAAAAAAAAA",
              salt: "AAAAAAAAAAAAAAAAAAAAAA",
            },
            recordEncryptionCount: 0,
          },
          "local",
        );
        tx.oncomplete = resolveTx;
        tx.onabort = () => rejectTx(tx.error);
      });
      db.close();
    },
    { issuer, subject, vaultId },
  );
}

test("account, lock, sign-out, switch, TOTP, and revocation lifecycle", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-lifecycle-"));
  t.after(() => rm(out, { recursive: true, force: true }));

  const baseConfig = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  const authConfig = {
    ...baseConfig,
    deviceEnrollment: true,
    deviceSessions: true,
    accountManagement: true,
    vaultApi: true,
    vaultSync: true,
    inlineSignIn: true,
    emailAuthStart: true,
    browserSignIn: true,
  };
  const configFile = join(out, "auth.json");
  await writeFile(configFile, JSON.stringify(authConfig));

  execFileSync("pnpm", ["--filter", "@passluma/extension", "build:chrome"], {
    env: {
      ...process.env,
      npm_config_manage_package_manager_versions: "false",
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });

  const extension = join(out, "chrome-mv3");
  const profileOneDir = join(out, "profile-one");
  const profileTwoDir = join(out, "profile-two");
  const issuer = `https://cognito-idp.${authConfig.region}.amazonaws.com/${authConfig.poolId}`;

  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = publicKey.export({ format: "jwk" });
  const b64u = (val) => Buffer.from(JSON.stringify(val)).toString("base64url");
  function signIdToken({ sub, email }) {
    const now = Math.floor(Date.now() / 1000);
    const header = b64u({ alg: "RS256", kid: "passluma-test-kid" });
    const claims = b64u({
      iss: issuer,
      token_use: "id",
      sub,
      aud: authConfig.clientId,
      iat: now,
      exp: now + 900,
      email,
      email_verified: true,
    });
    const sig = sign(
      "sha256",
      Buffer.from(`${header}.${claims}`),
      privateKey,
    ).toString("base64url");
    return `${header}.${claims}.${sig}`;
  }

  // In-memory multi-account backend state.
  const subjectAlice = "sub-alice-" + randomUUID().slice(0, 8);
  const subjectBob = "sub-bob-" + randomUUID().slice(0, 8);
  const usersByEmail = new Map([
    [
      "alice@example.test",
      {
        sub: subjectAlice,
        email: "alice@example.test",
        requiresTotp: false,
        vault: null,
        devices: new Map(),
        records: [],
        sequence: 0,
        revokedDevices: new Set(),
        verifiedBrowserKeys: new Set(),
      },
    ],
    [
      "bob@example.test",
      {
        sub: subjectBob,
        email: "bob@example.test",
        requiresTotp: false,
        vault: null,
        devices: new Map(),
        records: [],
        sequence: 0,
        revokedDevices: new Set(),
        verifiedBrowserKeys: new Set(),
      },
    ],
  ]);
  const tokens = new Map();
  const pendingChallenges = new Map();
  const browserChallenges = new Map();
  let failSyncFor = null;
  let throttleNextPull = false;
  const seenBrowserChallenges = [];
  let emailRequestReady;

  function userForAuth(headers) {
    const token = headers.authorization?.replace(/^Bearer\s+/, "");
    return tokens.get(token);
  }

  async function installRoutes(context) {
    const pageErrors = [];
    await context.route(/^https?:/, async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const headers = await req.allHeaders();

      if (url.hostname === `cognito-idp.${authConfig.region}.amazonaws.com`) {
        if (url.pathname.endsWith("/.well-known/jwks.json")) {
          return route.fulfill({
            json: {
              keys: [
                { ...jwk, kid: "passluma-test-kid", alg: "RS256", use: "sig" },
              ],
            },
          });
        }
        const op = req.headers()["x-amz-target"]?.split(".").pop();
        const body = req.postDataJSON();
        if (op === "InitiateAuth") {
          const email = body.AuthParameters?.USERNAME;
          const user = usersByEmail.get(email);
          if (!user) {
            return route.fulfill({
              status: 400,
              json: { __type: "UserNotFoundException" },
            });
          }
          const session = "chal-" + randomUUID();
          pendingChallenges.set(session, user.email);
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: { ChallengeName: "EMAIL_OTP", Session: session },
          });
        }
        if (op === "RespondToAuthChallenge") {
          const email = pendingChallenges.get(body.Session);
          const user = usersByEmail.get(email);
          assert.ok(user);
          assert.equal(body.ChallengeResponses.EMAIL_OTP_CODE, "654321");
          pendingChallenges.delete(body.Session);
          const accessToken = "access-" + randomUUID();
          const refreshToken = "refresh-" + randomUUID();
          tokens.set(accessToken, user);
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: {
              AuthenticationResult: {
                IdToken: signIdToken(user),
                AccessToken: accessToken,
                RefreshToken: refreshToken,
                ExpiresIn: 900,
                TokenType: "Bearer",
              },
            },
          });
        }
        if (op === "RevokeToken") {
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: {},
          });
        }
      }

      if (url.origin !== authConfig.profileEndpoint) {
        return route.abort();
      }

      if (url.pathname === "/api/v1/auth/email/start") {
        await emailRequestReady;
        const { email } = req.postDataJSON();
        const user = usersByEmail.get(email);
        assert.ok(user, `unexpected email start for ${email}`);
        const session = "chal-" + randomUUID();
        pendingChallenges.set(session, user.email);
        return route.fulfill({
          json: { mode: "signin", email: user.email, session },
        });
      }

      const user = userForAuth(headers);
      assert.ok(user, `unauthenticated call to ${url.pathname}`);

      if (url.pathname === "/api/v1/devices/register/challenge") {
        const { x, y } = req.postDataJSON();
        const candidateDeviceId = deviceIdFromJwk({
          crv: "P-256",
          kty: "EC",
          x,
          y,
        });
        const hasFirst = [...user.devices.values()].some(
          (d) => d.registration === "first",
        );
        if (hasFirst) {
          return route.fulfill({
            status: 409,
            json: { error: "first_device_exists" },
          });
        }
        const challenge = randomBytes(32).toString("base64url");
        browserChallenges.set(challenge, {
          sub: user.sub,
          candidateDeviceId,
          totpVerified: true,
        });
        return route.fulfill({ json: { challenge } });
      }

      if (url.pathname === "/api/v1/devices/register") {
        const { challenge } = req.postDataJSON();
        const entry = browserChallenges.get(challenge);
        assert.ok(entry && entry.sub === user.sub);
        browserChallenges.delete(challenge);
        user.devices.set(entry.candidateDeviceId, {
          registration: "first",
          totpVerified: true,
        });
        return route.fulfill({ status: 201, json: { deviceStatus: "active" } });
      }

      if (url.pathname === "/api/v1/devices") {
        const currentDeviceId = deviceIdFromJwk(jwkFromDpop(headers.dpop));
        return route.fulfill({
          json: {
            currentDeviceId,
            authenticatorState: user.requiresTotp ? "enrolled" : "disabled",
            authenticatorMode: user.authenticatorMode,
            devices: [...user.devices].map(([deviceId, entry]) => ({
              deviceId,
              status: "active",
              registration: entry.registration,
              registeredAt: new Date().toISOString(),
              ...(entry.registration === "first"
                ? { lastSessionIp: "2001:db8::15" }
                : {}),
            })),
          },
        });
      }

      if (url.pathname === "/api/v1/authenticator/enroll") {
        user.setupStarted = true;
        return route.fulfill({
          json: {
            secret: "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            expiresAt: Math.floor(Date.now() / 1000) + 240,
          },
        });
      }

      if (url.pathname === "/api/v1/authenticator/confirm") {
        const { code, mode, recoveryCodeHashes } = req.postDataJSON();
        assert.ok(user.setupStarted);
        assert.ok(headers["idempotency-key"]);
        assert.equal(mode, "new_browser");
        assert.equal(recoveryCodeHashes.length, 10);
        assert.ok(
          recoveryCodeHashes.every((hash) => /^[A-Za-z0-9_-]{43}$/.test(hash)),
        );
        if (code !== "777888") {
          return route.fulfill({
            status: 403,
            json: { error: "invalid_authenticator_code" },
          });
        }
        user.requiresTotp = true;
        user.authenticatorMode = mode;
        user.recoveryCodeHashes = new Set(recoveryCodeHashes);
        return route.fulfill({ json: { authenticatorState: "enrolled" } });
      }

      if (url.pathname === "/api/v1/authenticator/disable") {
        const { code } = req.postDataJSON();
        assert.equal(code, "888999");
        user.requiresTotp = false;
        delete user.authenticatorMode;
        user.recoveryCodeHashes?.clear();
        return route.fulfill({ json: { authenticatorState: "disabled" } });
      }

      if (url.pathname === "/api/v1/devices/session") {
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        seenBrowserChallenges.push({
          path: url.pathname,
          email: user.email,
          deviceId,
        });
        if (user.revokedDevices.has(deviceId)) {
          return route.fulfill({
            status: 403,
            json: { error: "device_revoked" },
          });
        }
        const reg = user.devices.get(deviceId);
        if (!reg) {
          return route.fulfill({
            status: 403,
            json: { error: "device_authorization_denied" },
          });
        }
        if (
          user.requiresTotp &&
          user.authenticatorMode !== "new_browser" &&
          !reg.totpVerified
        ) {
          return route.fulfill({
            status: 403,
            json: { error: "authenticator_required" },
          });
        }
        return route.fulfill({
          json: {
            session: randomBytes(32).toString("base64url"),
            registration: reg.registration,
            expiresAt: Math.floor(Date.now() / 1000) + 900,
          },
        });
      }

      if (url.pathname === "/api/v1/account/totp/verify") {
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        const { code } = req.postDataJSON();
        if (code !== "777888") {
          return route.fulfill({
            status: 403,
            json: { error: "invalid_authenticator_code" },
          });
        }
        const reg = user.devices.get(deviceId);
        if (reg) reg.totpVerified = true;
        return route.fulfill({ status: 204, body: "" });
      }

      if (url.pathname === "/api/v1/vault") {
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        if (user.revokedDevices.has(deviceId)) {
          return route.fulfill({
            status: 403,
            json: { error: "device_revoked" },
          });
        }
        if (!user.vault) {
          return route.fulfill({
            status: 404,
            json: { error: "vault_not_found" },
          });
        }
        return route.fulfill({ json: user.vault });
      }

      if (url.pathname === "/api/v1/vault/initialize") {
        const body = req.postDataJSON();
        assert.equal(user.vault, null);
        user.vault = {
          vaultId: body.vaultId,
          revision: 1,
          keyVersion: body.keyVersion,
          keyEnvelope: body.keyEnvelope,
          ...(body.browserPublicKey
            ? {
                browserPublicKey: body.browserPublicKey,
                browserSignInEligible: true,
              }
            : {}),
        };
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        if (!user.devices.has(deviceId)) {
          user.devices.set(deviceId, {
            registration: "first",
            totpVerified: true,
          });
        }
        return route.fulfill({ status: 201, json: user.vault });
      }

      if (url.pathname === "/api/v1/vault/browser/challenge") {
        const { x, y, totpCode } = req.postDataJSON();
        const candidateDeviceId = deviceIdFromJwk({
          crv: "P-256",
          kty: "EC",
          x,
          y,
        });
        seenBrowserChallenges.push({
          path: url.pathname,
          email: user.email,
          deviceId: candidateDeviceId,
        });
        if (user.revokedDevices.has(candidateDeviceId)) {
          return route.fulfill({
            status: 403,
            json: { error: "device_revoked" },
          });
        }
        if (!user.vault) {
          return route.fulfill({
            status: 404,
            json: { error: "vault_not_found" },
          });
        }
        if (
          user.requiresTotp &&
          !totpCode &&
          !user.verifiedBrowserKeys.has(candidateDeviceId)
        ) {
          return route.fulfill({
            status: 403,
            json: { error: "authenticator_required" },
          });
        }
        const backupHash =
          typeof totpCode === "string"
            ? createHash("sha256")
                .update(totpCode.replaceAll("-", ""))
                .digest("base64url")
            : undefined;
        const validBackup =
          backupHash && user.recoveryCodeHashes?.has(backupHash);
        if (
          user.requiresTotp &&
          totpCode &&
          totpCode !== "777888" &&
          !validBackup
        ) {
          return route.fulfill({
            status: 403,
            json: { error: "invalid_recovery_code" },
          });
        }
        if (totpCode === "777888" || validBackup) {
          user.verifiedBrowserKeys.add(candidateDeviceId);
        }
        const challenge = randomBytes(32).toString("base64url");
        browserChallenges.set(challenge, {
          sub: user.sub,
          candidateDeviceId,
          totpVerified: true,
        });
        return route.fulfill({
          json: {
            challenge,
            candidateDeviceId,
            vault: {
              vaultId: user.vault.vaultId,
              revision: user.vault.revision,
              keyVersion: user.vault.keyVersion,
              salt: user.vault.keyEnvelope.salt,
              kdf: user.vault.keyEnvelope.kdf,
              kdfVersion: user.vault.keyEnvelope.kdfVersion,
              m: user.vault.keyEnvelope.m,
              t: user.vault.keyEnvelope.t,
              p: user.vault.keyEnvelope.p,
            },
          },
        });
      }

      if (url.pathname === "/api/v1/vault/browser/enroll") {
        const { challenge } = req.postDataJSON();
        const entry = browserChallenges.get(challenge);
        assert.ok(entry && entry.sub === user.sub);
        browserChallenges.delete(challenge);
        user.devices.set(entry.candidateDeviceId, {
          registration: "additional",
          totpVerified: entry.totpVerified,
        });
        return route.fulfill({
          status: 201,
          json: {
            deviceStatus: "active",
            deviceId: entry.candidateDeviceId,
            vault: user.vault,
          },
        });
      }

      if (url.pathname === "/api/v1/sync/push") {
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        if (user.revokedDevices.has(deviceId)) {
          return route.fulfill({
            status: 403,
            json: { error: "device_revoked" },
          });
        }
        if (throttleNextPull && url.searchParams.has("limit")) {
          throttleNextPull = false;
          return route.fulfill({
            status: 429,
            json: { message: "Too Many Requests" },
          });
        }
        if (failSyncFor === user.email) {
          return route.fulfill({
            status: 503,
            json: { error: "sync_unavailable" },
          });
        }
        const mutation = req.postDataJSON();
        const seq = ++user.sequence;
        const existingIdx = user.records.findIndex(
          (r) => r.itemId === mutation.itemId,
        );
        const revision =
          existingIdx >= 0 ? user.records[existingIdx].revision + 1 : 1;
        if (mutation.kind === "upsert") {
          const record = {
            kind: "upsert",
            itemId: mutation.itemId,
            revision,
            sequence: seq,
            keyVersion: mutation.keyVersion,
            clientRevision: mutation.clientRevision,
            envelope: mutation.envelope,
          };
          if (existingIdx >= 0) user.records[existingIdx] = record;
          else user.records.push(record);
        } else {
          user.records = user.records.filter(
            (r) => r.itemId !== mutation.itemId,
          );
        }
        return route.fulfill({
          json: { itemId: mutation.itemId, revision, sequence: seq },
        });
      }

      if (url.pathname === "/api/v1/sync/pull") {
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        if (user.revokedDevices.has(deviceId)) {
          return route.fulfill({
            status: 403,
            json: { error: "device_revoked" },
          });
        }
        if (throttleNextPull && url.searchParams.has("limit")) {
          throttleNextPull = false;
          return route.fulfill({
            status: 429,
            json: { message: "Too Many Requests" },
          });
        }
        if (failSyncFor === user.email) {
          return route.fulfill({
            status: 503,
            json: { error: "sync_unavailable" },
          });
        }
        const cursor = url.searchParams.get("cursor");
        if (!cursor) {
          return route.fulfill({
            json: {
              vaultId: user.vault.vaultId,
              mode: "snapshot",
              head: user.sequence,
              changes: user.records,
              nextCursor: cursorToken(user.sequence),
              hasMore: false,
            },
          });
        }
        const afterSeq = Number(cursor.split(".")[0].replace(/^seq_/, "")) || 0;
        const changes = user.records.filter((r) => r.sequence > afterSeq);
        return route.fulfill({
          json: {
            vaultId: user.vault.vaultId,
            mode: "changes",
            head: user.sequence,
            changes,
            nextCursor: cursorToken(user.sequence),
            hasMore: false,
          },
        });
      }

      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });
    return pageErrors;
  }

  async function launch(profileDir) {
    const context = await chromium.launchPersistentContext(profileDir, {
      channel: "chromium",
      args: [
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
    const pageErrors = await installRoutes(context);
    return { context, pageErrors };
  }

  async function captureAuth(page, name) {
    const directory = process.env.PASSLUMA_SCREENSHOT_DIR;
    if (!directory) return;
    await page.evaluate(() => globalThis.document.fonts.ready.then(() => {}));
    await page.screenshot({ path: join(directory, name + ".png") });
  }

  // 1. Profile 1 signed out WITH stale legacy cached vault on disk -> all entry points show email sign-in.
  let b1 = await launch(profileOneDir);
  t.after(() => b1.context.close().catch(() => {}));
  let b1Vault = await b1.context.newPage();
  b1Vault.on("pageerror", (e) => b1.pageErrors.push(e.message));
  await b1Vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
  await seedLegacyCachedVault(b1Vault, {
    issuer,
    subject: subjectAlice,
    vaultId: "11111111-1111-4111-8111-111111111111",
  });
  await b1Vault.reload();
  await b1Vault.getByRole("heading", { name: "Sign in to PassLuma" }).waitFor();
  assert.equal(
    await b1Vault.getByRole("button", { name: "Unlock vault" }).count(),
    0,
  );
  await captureAuth(b1Vault, "sign-in");
  const b1Popup = await b1.context.newPage();
  b1Popup.on("pageerror", (e) => b1.pageErrors.push(e.message));
  await b1Popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await b1Popup.getByRole("heading", { name: "Sign in to PassLuma" }).waitFor();
  assert.equal(
    await b1Popup.getByRole("button", { name: "Unlock vault" }).count(),
    0,
  );
  const b1Acc = await b1.context.newPage();
  await b1Acc.goto(`chrome-extension://${EXTENSION_ID}/account.html`);
  await b1Acc.getByRole("button", { name: "Sign in", exact: true }).waitFor();
  assert.equal(
    await b1Acc.getByRole("link", { name: "Open local vault" }).count(),
    0,
  );
  await b1Acc.getByRole("button", { name: "Create an account" }).click();
  await b1Acc
    .getByRole("heading", { name: "Start using PassLuma for free" })
    .waitFor();
  await captureAuth(b1Acc, "create-account");
  await b1Acc.close();
  await b1Popup.close();

  // Clear the synthetic legacy cache from scenario 1? No! Leave it on disk and sign in directly as Alice:
  // Fresh sign-in sees vault_not_found on server -> clears old cache -> shows "Create your master password".
  await b1Vault.getByLabel("Email address").fill("alice@example.test");
  let completeEmailRequest;
  emailRequestReady = new Promise((resolveRequest) => {
    completeEmailRequest = resolveRequest;
  });
  try {
    await b1Vault.getByRole("button", { name: "Continue with email" }).click();
    const pending = b1Vault.getByRole("button", { name: "Sending code…" });
    await pending.waitFor();
    assert.equal(await pending.isDisabled(), true);
    assert.equal(await b1Vault.getByLabel("Email address").isDisabled(), true);
    await captureAuth(b1Vault, "sign-in-loading");
  } finally {
    completeEmailRequest();
  }
  const verificationCode = b1Vault.getByLabel("Verification code");
  await verificationCode.waitFor();
  assert.equal(
    await verificationCode.evaluate((field) => field.matches(":user-invalid")),
    false,
  );
  await captureAuth(b1Vault, "verify-email");
  await verificationCode.fill("654321");
  await b1Vault.getByRole("button", { name: "Verify & continue" }).click();
  await b1Vault
    .getByRole("heading", { name: "Create your master password" })
    .waitFor();
  await b1Vault.getByText("alice@example.test").first().waitFor();

  await captureAuth(b1Vault, "create-master-password");
  const alicePass = "alice-cedar-harbor-99-vault";
  await b1Vault.getByLabel("Master password", { exact: true }).fill(alicePass);
  await b1Vault.getByLabel("Confirm master password").fill(alicePass);
  await b1Vault.getByRole("checkbox").check();
  await b1Vault.getByRole("button", { name: "Set up vault" }).click();
  await b1Vault
    .getByText("Vault unlocked.", { exact: false })
    .waitFor({ timeout: 20_000 });

  await b1Vault.getByRole("button", { name: "Add new" }).click();
  await b1Vault.getByLabel("Item name", { exact: true }).fill("Acme Portal");
  await b1Vault
    .getByLabel("Website", { exact: true })
    .fill("https://acme.example.test");
  await b1Vault
    .getByLabel("Username", { exact: true })
    .fill("alice@acme.example.test");
  await b1Vault.getByLabel("Password", { exact: true }).fill("AcmeSecret!42");
  await b1Vault.getByRole("button", { name: "Save", exact: true }).click();
  await b1Vault.getByRole("button", { name: "Logins", exact: true }).click();
  await b1Vault.getByRole("button", { name: /^Acme Portal/ }).waitFor();
  await b1Vault.waitForFunction(async () => {
    const sync = await globalThis.chrome.runtime.sendMessage({
      vault: { action: "sync-status" },
    });
    return sync?.sync?.pending === 0;
  });

  await b1Vault.getByRole("button", { name: "Settings" }).click();
  await b1Vault.getByRole("tab", { name: "Backup & sync" }).click();
  await b1Vault.getByRole("button", { name: "Export to CSV" }).click();
  const csvDialog = b1Vault.getByRole("dialog", { name: "Export to CSV?" });
  const csvDownload = b1Vault.waitForEvent("download");
  await csvDialog.getByRole("button", { name: "Download ZIP" }).click();
  const csv = await csvDownload;
  assert.ok((await readFile(await csv.path(), "utf8")).includes("AcmeSecret!42"));

  // Enroll from Settings and authorize a new browser with a downloaded recovery code.
  const aliceSecurity = usersByEmail.get("alice@example.test");
  await b1Vault.getByRole("tab", { name: "Account & devices" }).click();
  await b1Vault
    .getByText("Last IP address 2001:db8::15", { exact: true })
    .waitFor();
  await b1Vault.getByRole("tab", { name: "Security" }).click();
  await b1Vault.getByRole("button", { name: "Set up 2FA" }).click();
  const setupDialog = b1Vault.getByRole("dialog", {
    name: "Confirm your master password",
  });
  await setupDialog
    .getByLabel("Master password", { exact: true })
    .fill("wrong-password");
  await setupDialog.getByRole("button", { name: "Continue" }).click();
  await setupDialog.locator(".astryx-toast").filter({ hasText: "Master password didn’t match." }).waitFor();
  assert.equal(aliceSecurity.setupStarted, undefined);
  await setupDialog
    .getByLabel("Master password", { exact: true })
    .fill(alicePass);
  await setupDialog.getByRole("button", { name: "Continue" }).click();
  const modeDialog = b1Vault.getByRole("dialog", {
    name: "When should PassLuma ask for a code?",
  });
  await modeDialog.getByRole("radio", { name: /Every online sign-in/ }).check();
  await modeDialog.getByRole("radio", { name: /New browsers only/ }).check();
  await modeDialog.getByRole("button", { name: "Continue" }).click();
  const scanDialog = b1Vault.getByRole("dialog", {
    name: "Add PassLuma to your authenticator",
  });
  await scanDialog
    .getByRole("img", { name: "PassLuma authenticator setup QR code" })
    .waitFor();
  assert.equal(
    await scanDialog.getByLabel("Manual setup key").inputValue(),
    "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
  );
  await scanDialog.getByRole("button", { name: "Continue" }).click();
  const verifyDialog = b1Vault.getByRole("dialog", {
    name: "Verify your authenticator",
  });
  await verifyDialog.getByLabel("6-digit authenticator code").fill("111111");
  await verifyDialog.getByRole("button", { name: "Turn on 2FA" }).click();
  await verifyDialog
    .locator(".astryx-toast")
    .filter({ hasText: /That authenticator code didn’t match/ })
    .waitFor();
  await verifyDialog.getByLabel("6-digit authenticator code").fill("777888");
  await verifyDialog.getByRole("button", { name: "Turn on 2FA" }).click();
  const enabledDialog = b1Vault.getByRole("dialog", {
    name: "Two-factor authentication is on",
  });
  const recoveryList = enabledDialog.getByRole("list", {
    name: "2FA recovery codes",
  });
  await recoveryList.waitFor();
  const codes = await recoveryList.getByRole("listitem").allTextContents();
  assert.equal(codes.length, 10);
  const downloadEvent = b1Vault.waitForEvent("download");
  await enabledDialog
    .getByRole("button", { name: "Download recovery codes" })
    .click();
  const download = await downloadEvent;
  assert.equal(download.suggestedFilename(), "passluma-2fa-recovery-codes.txt");
  assert.ok((await readFile(await download.path(), "utf8")).includes(codes[0]));
  await enabledDialog.getByRole("button", { name: "Done" }).click();

  let b2 = await launch(profileTwoDir);
  t.after(() => b2.context.close().catch(() => {}));
  let b2Popup = await b2.context.newPage();
  b2Popup.on("pageerror", (e) => b2.pageErrors.push(e.message));
  await b2Popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await b2Popup.getByLabel("Email address").fill("alice@example.test");
  await b2Popup.getByRole("button", { name: "Continue with email" }).click();
  await b2Popup.getByLabel("Verification code").fill("654321");
  await b2Popup.getByRole("button", { name: "Verify & continue" }).click();
  await b2Popup.getByLabel("Master password").waitFor();
  let b2Vault = await b2.context.newPage();
  await b2Vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
  b2Vault.on("pageerror", (e) => b2.pageErrors.push(e.message));
  await b2Vault.getByRole("heading", { name: "Verify your sign-in" }).waitFor();
  await b2Vault.getByText("alice@example.test").first().waitFor();
  assert.equal(
    await b2Vault
      .getByRole("button", { name: "Continue on this browser" })
      .count(),
    0,
  );
  await captureAuth(b2Vault, "verify-browser");
  await b2Vault.getByRole("button", { name: "Use a recovery code" }).click();
  await b2Vault.getByLabel("2FA recovery code").fill(codes[0]);
  await b2Vault.getByRole("button", { name: "Continue" }).click();

  await b2Vault
    .getByRole("heading", { name: "Unlock PassLuma" })
    .waitFor()
    .catch(async (err) => {
      const bodyText = await b2Vault.locator("body").innerText();
      throw new Error(
        `${err.message}\n[b2Vault body]:\n${bodyText}\n[requests]: ${JSON.stringify(seenBrowserChallenges)}`,
      );
    });
  await b2Vault.getByText("alice@example.test").first().waitFor();
  throttleNextPull = true;
  await b2Vault.getByLabel("Master password", { exact: true }).fill(alicePass);
  await b2Vault.getByRole("button", { name: "Unlock vault" }).click();
  await b2Vault
    .getByText("Vault unlocked.", { exact: false })
    .waitFor({ timeout: 20_000 });
  // Must open directly to Logins list and show synced item.
  await b2Vault
    .getByRole("button", { name: /^Acme Portal/ })
    .waitFor({ timeout: 15_000 });
  assert.equal(throttleNextPull, false);
  assert.equal(
    await b2Vault.getByRole("button", { name: "Sync now" }).count(),
    0,
  );

  await b1Vault
    .getByRole("button", { name: "Turn off 2FA", exact: true })
    .click();
  await setupDialog
    .getByLabel("Master password", { exact: true })
    .fill(alicePass);
  await setupDialog.getByRole("button", { name: "Continue" }).click();
  const disableDialog = b1Vault.getByRole("dialog", {
    name: "Turn off two-factor authentication?",
  });
  await disableDialog.getByRole("button", { name: "Cancel" }).click();
  assert.equal(aliceSecurity.requiresTotp, true);
  await b1Vault
    .getByRole("button", { name: "Turn off 2FA", exact: true })
    .click();
  await setupDialog
    .getByLabel("Master password", { exact: true })
    .fill(alicePass);
  await setupDialog.getByRole("button", { name: "Continue" }).click();
  await disableDialog
    .getByLabel("Authenticator or 2FA recovery code")
    .fill("888999");
  await disableDialog
    .getByRole("button", { name: "Turn off 2FA", exact: true })
    .click();
  await b1Vault
    .locator(".astryx-toast")
    .filter({ hasText: "Two-factor authentication is off." })
    .waitFor();
  assert.equal(aliceSecurity.requiresTotp, false);

  // 3. Lock keeps signed-in account and displays email; Sign out returns to sign-in.
  await b1Vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "lock" } }),
  );
  await b1Vault
    .getByText("alice@example.test", { exact: true })
    .first()
    .waitFor();
  await b1Vault.getByRole("heading", { name: "Unlock PassLuma" }).waitFor();
  await b1Vault
    .getByRole("button", { name: "Log in with a different account" })
    .waitFor();
  assert.equal(
    await b1Vault
      .getByRole("button", { name: "Sign out", exact: true })
      .count(),
    0,
  );
  const masterField = b1Vault.getByLabel("Master password", { exact: true });
  const unlockButton = b1Vault.getByRole("button", { name: "Unlock vault" });
  const showPassword = b1Vault.getByRole("button", { name: "Show field text" });
  await masterField.press("Tab");
  assert.equal(
    await showPassword.evaluate((element) => element.matches(":focus-visible")),
    true,
  );
  await showPassword.press("Space");
  assert.equal(await masterField.getAttribute("type"), "text");
  await b1Vault.getByRole("button", { name: "Hide field text" }).press("Space");
  assert.equal(await masterField.getAttribute("type"), "password");
  await unlockButton.click();
  assert.equal(
    await masterField.evaluate((field) => field.validity.valueMissing),
    true,
  );
  const recover = b1Vault.getByRole("button", {
    name: "Forgot your password?",
  });
  if (await recover.isVisible()) {
    await recover.click();
    await b1Vault.getByLabel("Recovery key", { exact: true }).waitFor();
    await captureAuth(b1Vault, "unlock-with-recovery-key");
    await b1Vault.getByRole("button", { name: "Use master password" }).click();
  }
  if (process.env.PASSLUMA_SCREENSHOT_DIR) {
    for (const [width, height] of [
      [1440, 900],
      [1920, 1080],
      [390, 844],
    ]) {
      const preview = await b1.context.newPage();
      await preview.setViewportSize({ width, height });
      await preview.goto(b1Vault.url());
      await preview.getByRole("heading", { name: "Unlock PassLuma" }).waitFor();
      await preview
        .getByRole("button", { name: "Log in with a different account" })
        .waitFor();
      assert.equal(await preview.getByRole("banner").count(), 1);
      assert.equal(
        await preview.evaluate(
          () => globalThis.document.documentElement.scrollWidth,
        ),
        width,
      );
      await captureAuth(preview, `unlock-${width}x${height}`);
      await preview.close();
    }
  }
  await unlockButton.hover();
  await masterField.fill("incorrect-master-password");
  await unlockButton.click();
  await b1Vault
    .locator('.astryx-toast[data-type="error"]')
    .filter({ hasText: /master password didn’t match|check your master password/i })
    .waitFor();
  await masterField.and(b1Vault.locator('[aria-invalid="true"]')).waitFor();
  await captureAuth(b1Vault, "unlock-error");
  const lockedPopup = await b1.context.newPage();
  await lockedPopup.setViewportSize({ width: 400, height: 600 });
  await lockedPopup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
  await lockedPopup
    .getByRole("button", { name: "alice@example.test", exact: true })
    .click();
  await lockedPopup.getByRole("button", { name: "Log in", exact: true }).waitFor();
  await lockedPopup
    .getByRole("button", { name: "Use another account" })
    .waitFor();
  await captureAuth(lockedPopup, "switch-account-popup");
  await lockedPopup.close();
  await b1Vault.getByLabel("Master password", { exact: true }).fill(alicePass);
  await b1Vault.getByRole("button", { name: "Unlock vault" }).click();
  await b1Vault.getByRole("button", { name: "Logins", exact: true }).click();
  await b1Vault
    .getByRole("button", { name: /^Acme Portal/ })
    .waitFor({ timeout: 20_000 });

  // 4. Unsynced edit -> Sign out prompt -> Keep encrypted cache -> Switch A -> B -> A.
  failSyncFor = "alice@example.test";
  await b1Vault.getByRole("button", { name: "Add new" }).click();
  await b1Vault.getByLabel("Item name", { exact: true }).fill("Offline Draft");
  await b1Vault
    .getByLabel("Username", { exact: true })
    .fill("draft@acme.example.test");
  await b1Vault.getByLabel("Password", { exact: true }).fill("DraftSecret!99");
  await b1Vault.getByRole("button", { name: "Save", exact: true }).click();
  await b1Vault.getByRole("button", { name: /^Offline Draft/ }).waitFor();
  await b1Vault.waitForFunction(async () => {
    const sync = await globalThis.chrome.runtime.sendMessage({
      vault: { action: "sync-status" },
    });
    return (sync?.sync?.pending ?? 0) > 0;
  });

  await b1Vault.getByRole("button", { name: "Vault account" }).click();
  await b1Vault
    .getByRole("dialog", { name: "Vault account" })
    .getByRole("button", { name: "Log Out" })
    .click();
  const signOutModal = b1Vault.getByRole("dialog", {
    name: "Handle cached vault before signing out",
  });
  await signOutModal.waitFor();
  await signOutModal
    .getByText(
      "You have 1 unsynced edit in this browser for alice@example.test.",
      { exact: false },
    )
    .waitFor();
  await signOutModal
    .getByRole("button", { name: "Keep encrypted cache & sign out" })
    .click();
  await b1Vault.getByRole("heading", { name: "Sign in to PassLuma" }).waitFor();
  assert.deepEqual(
    await b1Vault.evaluate(() => globalThis.chrome.storage.session.get(null)),
    {},
  );

  // Switch to Account B (Bob) in the exact same browser profile: must NEVER show Alice's prompt or items.
  await b1Vault.getByLabel("Email address").fill("bob@example.test");
  await b1Vault.getByRole("button", { name: "Continue with email" }).click();
  await b1Vault.getByLabel("Verification code").fill("654321");
  await b1Vault.getByRole("button", { name: "Verify & continue" }).click();
  await b1Vault
    .getByRole("heading", { name: "Create your master password" })
    .waitFor();
  await b1Vault.getByText("bob@example.test").first().waitFor();
  const bobPass = "bob-mountain-spruce-77-vault";
  await b1Vault.getByLabel("Master password", { exact: true }).fill(bobPass);
  await b1Vault.getByLabel("Confirm master password").fill(bobPass);
  await b1Vault.getByRole("checkbox").check();
  await b1Vault.getByRole("button", { name: "Set up vault" }).click();
  await b1Vault
    .getByText("Vault unlocked.", { exact: false })
    .waitFor({ timeout: 20_000 });
  await b1Vault.getByRole("button", { name: "Add new" }).click();
  await b1Vault.getByLabel("Item name", { exact: true }).fill("Bob Workspace");
  await b1Vault.getByLabel("Username", { exact: true }).fill("bob@work.test");
  await b1Vault.getByLabel("Password", { exact: true }).fill("BobSecret!88");
  await b1Vault.getByRole("button", { name: "Save", exact: true }).click();
  await b1Vault.getByRole("button", { name: "Logins", exact: true }).click();
  await b1Vault.getByRole("button", { name: /^Bob Workspace/ }).waitFor();
  assert.equal(
    await b1Vault.getByRole("button", { name: /^Acme Portal/ }).count(),
    0,
  );
  assert.equal(
    await b1Vault.getByRole("button", { name: /^Offline Draft/ }).count(),
    0,
  );
  await b1Vault.waitForFunction(async () => {
    const sync = await globalThis.chrome.runtime.sendMessage({
      vault: { action: "sync-status" },
    });
    return sync?.sync?.pending === 0;
  });

  // Sign out cleanly as Bob and sign back in as Alice -> Alice's preserved Offline Draft syncs now!
  failSyncFor = null;
  await b1Vault.getByRole("button", { name: "Vault account" }).click();
  await b1Vault
    .getByRole("dialog", { name: "Vault account" })
    .getByRole("button", { name: "Log Out" })
    .click();
  await b1Vault.getByRole("heading", { name: "Sign in to PassLuma" }).waitFor();

  await b1Vault.getByLabel("Email address").fill("alice@example.test");
  await b1Vault.getByRole("button", { name: "Continue with email" }).click();
  await b1Vault.getByLabel("Verification code").fill("654321");
  await b1Vault.getByRole("button", { name: "Verify & continue" }).click();
  await b1Vault.getByRole("heading", { name: "Unlock PassLuma" }).waitFor();
  await b1Vault.getByText("alice@example.test").first().waitFor();
  await b1Vault.getByLabel("Master password", { exact: true }).fill(alicePass);
  await b1Vault.getByRole("button", { name: "Unlock vault" }).click();
  await b1Vault
    .getByText("Vault unlocked.", { exact: false })
    .waitFor({ timeout: 20_000 });
  await b1Vault
    .getByRole("button", { name: /^Acme Portal/ })
    .waitFor({ timeout: 15_000 });
  await b1Vault
    .getByRole("button", { name: /^Offline Draft/ })
    .waitFor({ timeout: 15_000 });
  await b1Vault.waitForFunction(async () => {
    const sync = await globalThis.chrome.runtime.sendMessage({
      vault: { action: "sync-status" },
    });
    return sync?.sync?.pending === 0;
  });
  assert.equal(
    await b1Vault.getByRole("button", { name: /^Bob Workspace/ }).count(),
    0,
  );

  // 5. Revoke Browser 2 AND reset Alice's cloud vault -> Browser 2 clears session/cache on sync,
  //    then fresh sign-in on already-used Browser 2 clears revoked key cleanly and recreates vault without device_revoked loop!
  const alice = usersByEmail.get("alice@example.test");
  const b2DeviceIds = [...alice.devices.keys()].filter((devId) =>
    seenBrowserChallenges.some(
      (entry) =>
        entry.deviceId === devId && entry.email === "alice@example.test",
    ),
  );
  const oldRevokedId = [...alice.devices.entries()].find(
    ([, meta]) => meta.registration === "additional",
  )?.[0];
  assert.ok(oldRevokedId);
  alice.revokedDevices.add(oldRevokedId);
  alice.devices.delete(oldRevokedId);

  // Trigger sync on Browser 2 -> immediate revocation handling drops Browser 2 back to email sign-in.
  await b2Vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "sync-now" } }),
  );
  await b2Vault
    .getByRole("heading", { name: "Sign in to PassLuma" })
    .waitFor({ timeout: 15_000 })
    .catch(async (err) => {
      const bodyText = await b2Vault.locator("body").innerText();
      const status = await b2Vault.evaluate(() =>
        globalThis.chrome.runtime.sendMessage({ vault: { action: "status" } }),
      );
      throw new Error(
        `${err.message}\n[b2Vault status]: ${JSON.stringify(status)}\n[b2Vault body]:\n${bodyText}`,
      );
    });
  assert.equal(
    await b2Vault.getByRole("button", { name: "Unlock vault" }).count(),
    0,
  );

  // Also reset Alice's cloud vault on server while Profile 2 has left-over/old-profile artifacts.
  alice.vault = null;
  alice.records = [];
  alice.sequence = 0;
  alice.requiresTotp = false;

  await b2Vault.getByLabel("Email address").fill("alice@example.test");
  await b2Vault.getByRole("button", { name: "Continue with email" }).click();
  await b2Vault.getByLabel("Verification code").fill("654321");
  await b2Vault.getByRole("button", { name: "Verify & continue" }).click();
  await b2Vault
    .getByRole("heading", { name: "Create your master password" })
    .waitFor({ timeout: 15_000 });
  await b2Vault.getByText("alice@example.test").first().waitFor();
  const aliceResetPass = "alice-reset-redwood-88-vault";
  await b2Vault
    .getByLabel("Master password", { exact: true })
    .fill(aliceResetPass);
  await b2Vault.getByLabel("Confirm master password").fill(aliceResetPass);
  await b2Vault.getByRole("checkbox").check();
  await b2Vault.getByRole("button", { name: "Set up vault" }).click();
  await b2Vault
    .getByText("Vault unlocked.", { exact: false })
    .waitFor({ timeout: 20_000 });
  const newB2Ids = [...alice.devices.keys()];
  assert.ok(newB2Ids.every((devId) => devId !== oldRevokedId));
  assert.ok(b2DeviceIds.length >= 1);

  // Verify "Sync & sign out" pushes pending edits before signing out.
  failSyncFor = "alice@example.test";
  await b2Vault.getByRole("button", { name: "Add new" }).click();
  await b2Vault.getByLabel("Item name", { exact: true }).fill("Sync Before Leave");
  await b2Vault.getByLabel("Username", { exact: true }).fill("sync@alice.test");
  await b2Vault.getByLabel("Password", { exact: true }).fill("SyncBefore!77");
  await b2Vault.getByRole("button", { name: "Save", exact: true }).click();
  await b2Vault.getByRole("button", { name: "Logins", exact: true }).click();
  await b2Vault.getByRole("button", { name: /^Sync Before Leave/ }).waitFor();
  await b2Vault.waitForFunction(async () => {
    const sync = await globalThis.chrome.runtime.sendMessage({
      vault: { action: "sync-status" },
    });
    return (sync?.sync?.pending ?? 0) > 0;
  });
  await b2Vault.getByRole("button", { name: "Vault account" }).click();
  await b2Vault
    .getByRole("dialog", { name: "Vault account" })
    .getByRole("button", { name: "Log Out" })
    .click();
  const syncSignOutDialog = b2Vault.getByRole("dialog", {
    name: "Handle cached vault before signing out",
  });
  const syncAndSignOutBtn = syncSignOutDialog.getByRole("button", {
    name: "Sync & sign out",
  });
  await syncAndSignOutBtn.waitFor();
  failSyncFor = null;
  await syncAndSignOutBtn.click();
  await b2Vault
    .getByRole("heading", { name: "Sign in to PassLuma" })
    .waitFor({ timeout: 15_000 });
  assert.equal(alice.records.length, 1);

  // Verify "Discard unsynced edits & sign out" removes unsynced local changes and returns to sign-in.
  await b2Vault.getByLabel("Email address").fill("alice@example.test");
  await b2Vault.getByRole("button", { name: "Continue with email" }).click();
  await b2Vault.getByLabel("Verification code").fill("654321");
  await b2Vault.getByRole("button", { name: "Verify & continue" }).click();
  await b2Vault.getByRole("heading", { name: "Unlock PassLuma" }).waitFor();
  await b2Vault
    .getByLabel("Master password", { exact: true })
    .fill(aliceResetPass);
  await b2Vault.getByRole("button", { name: "Unlock vault" }).click();
  await b2Vault
    .getByRole("button", { name: /^Sync Before Leave/ })
    .waitFor({ timeout: 20_000 });

  failSyncFor = "alice@example.test";
  await b2Vault.getByRole("button", { name: "Add new" }).click();
  await b2Vault.getByLabel("Item name", { exact: true }).fill("Temp Unsynced Discard");
  await b2Vault
    .getByLabel("Username", { exact: true })
    .fill("discard@alice.test");
  await b2Vault.getByLabel("Password", { exact: true }).fill("Discard!99");
  await b2Vault.getByRole("button", { name: "Save", exact: true }).click();
  await b2Vault
    .getByRole("button", { name: /^Temp Unsynced Discard/ })
    .waitFor();
  await b2Vault.getByRole("button", { name: "Vault account" }).click();
  await b2Vault
    .getByRole("dialog", { name: "Vault account" })
    .getByRole("button", { name: "Log Out" })
    .click();
  const discardDialog = b2Vault.getByRole("dialog", {
    name: "Handle cached vault before signing out",
  });
  await discardDialog
    .getByRole("button", { name: "Discard unsynced edits & sign out" })
    .click();
  await b2Vault
    .getByRole("heading", { name: "Sign in to PassLuma" })
    .waitFor({ timeout: 15_000 });

  failSyncFor = null;
  await b2Vault.getByLabel("Email address").fill("alice@example.test");
  await b2Vault.getByRole("button", { name: "Continue with email" }).click();
  await b2Vault.getByLabel("Verification code").fill("654321");
  await b2Vault.getByRole("button", { name: "Verify & continue" }).click();
  await b2Vault.getByRole("heading", { name: "Unlock PassLuma" }).waitFor();
  await b2Vault
    .getByLabel("Master password", { exact: true })
    .fill(aliceResetPass);
  await b2Vault.getByRole("button", { name: "Unlock vault" }).click();
  await b2Vault
    .getByRole("button", { name: /^Sync Before Leave/ })
    .waitFor({ timeout: 20_000 });
  assert.equal(
    await b2Vault
      .getByRole("button", { name: /^Temp Unsynced Discard/ })
      .count(),
    0,
  );

  assert.deepEqual(b1.pageErrors, []);
  assert.deepEqual(b2.pageErrors, []);
});
