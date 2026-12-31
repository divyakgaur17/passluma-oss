import assert from "node:assert/strict";
import {
  generateKeyPairSync,
  createHash,
  createPublicKey,
  randomBytes,
  sign,
  verify,
} from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

test("unpacked extension registers and confirms with only email and code", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-test-build-"));
  t.after(() => rm(out, { recursive: true, force: true }));
  const configFile = join(out, "auth.json");
  const config = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  await writeFile(
    configFile,
    JSON.stringify({ ...config, deviceEnrollment: true }),
  );
  execFileSync("pnpm", ["--filter", "@passluma/extension", "build:chrome"], {
    env: {
      ...process.env,
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });
  const extension = join(out, "chrome-mv3");
  const manifest = JSON.parse(
    await readFile(join(extension, "manifest.json"), "utf8"),
  );
  const id = createHash("sha256")
    .update(Buffer.from(manifest.key, "base64"))
    .digest("hex")
    .slice(0, 32)
    .replace(/[0-9a-f]/g, (digit) =>
      String.fromCharCode(97 + parseInt(digit, 16)),
    );
  assert.equal(id, "mobncpghklgglbgpeomlakfingibaoaj");
  assert.deepEqual(manifest.permissions, [
    "identity",
    "storage",
    "activeTab",
    "scripting",
    "alarms",
    "contextMenus",
    "offscreen",
    "clipboardWrite",
    "privacy",
  ]);
  assert.deepEqual(manifest.host_permissions.sort(), [
    "https://*/*",
    "https://a123456789.execute-api.ap-south-1.amazonaws.com/*",
    "https://cognito-idp.ap-south-1.amazonaws.com/*",
    "https://passluma-synthetic.auth.ap-south-1.amazoncognito.com/*",
  ]);

  const profile = join(out, "browser-profile");
  const launch = () =>
    chromium.launchPersistentContext(profile, {
      channel: "chromium",
      args: [
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
  let context = await launch();
  t.after(() => context.close());
  const calls = [];
  const pageErrors = [];
  let attempts = 0;
  await context.route(/^https?:/, async (route) => {
    const request = route.request();
    if (
      new URL(request.url()).hostname !== "cognito-idp.ap-south-1.amazonaws.com"
    )
      return route.abort();
    const op = request.headers()["x-amz-target"]?.split(".").pop();
    const input = request.postDataJSON();
    calls.push({ op, input });
    const invalid = op === "ConfirmSignUp" && attempts++ === 0;
    return route.fulfill({
      status: invalid ? 400 : 200,
      contentType: "application/x-amz-json-1.1",
      body: JSON.stringify(
        invalid
          ? { __type: "CodeMismatchException", message: "Synthetic mismatch" }
          : {},
      ),
    });
  });
  const popup = await context.newPage();
  await popup.goto("chrome-extension://" + id + "/popup.html");
  let page;
  {
    const candidates = [];
    const collect = (p) => candidates.push(p);
    context.on("page", collect);
    try {
      await popup.getByRole("link", { name: "Open account" }).click();
      for (let i = 0; i < 100 && !page; i++) {
        for (const candidate of candidates) {
          await candidate.waitForLoadState("domcontentloaded").catch(() => {});
          if (candidate.url().endsWith("/account.html")) {
            page = candidate;
            break;
          }
        }
        if (!page) await new Promise((resolve) => setTimeout(resolve, 100));
      }
    } finally {
      context.off("page", collect);
    }
    assert.ok(page, "expected account.html tab to open from popup");
  }
  page.on("pageerror", (err) => pageErrors.push(err.message));
  await page.getByRole("button", { name: "Create an account" }).click();
  assert.equal(await page.locator("input[type=password]").count(), 0);
  await page.getByLabel("Email address").fill("tester@example.test");
  await page.getByRole("button", { name: "Next" }).click();
  await page.getByLabel("Confirmation code").fill("123456");
  await page.getByRole("button", { name: "Confirm email" }).click();
  await page.getByRole("alert").filter({ hasText: "didn’t match" }).waitFor();
  await page.getByRole("button", { name: "Resend code" }).click();
  await page.getByText("A new code was requested.", { exact: false }).waitFor();
  await page.getByLabel("Confirmation code").fill("654321");
  await page.getByRole("button", { name: "Confirm email" }).click();
  await page
    .locator(".astryx-toast")
    .filter({ hasText: "Email confirmed." })
    .waitFor();
  assert.deepEqual(
    calls.map((x) => x.op),
    ["SignUp", "ConfirmSignUp", "ResendConfirmationCode", "ConfirmSignUp"],
  );
  assert.deepEqual(calls[0].input, {
    ClientId: "syntheticclient",
    Username: "tester@example.test",
    UserAttributes: [{ Name: "email", Value: "tester@example.test" }],
  });
  await t.test(
    "account sessions share across tabs and the local vault unlocks offline after restart",
    async () => {
      const key = "account.session.v1.ap-south-1_Synthetic.syntheticclient";
      // Start at the boundary after the separately tested signed OAuth exchange.
      const active = {
        email: "tester@example.test",
        subject: "synthetic-user",
        sessionId: "synthetic-session",
        accessToken: "synthetic-access",
        refreshToken: "synthetic-refresh",
        expiresAt: Date.now() + 900_000,
        deadline: Date.now() + 86_400_000,
      };
      const signedIn = (p) => p.getByText("Signed in as tester@example.test.");
      await page.evaluate(
        (data) => globalThis.chrome.storage.session.set(data),
        {
          [key]: active,
        },
      );
      await signedIn(page).waitFor();
      await page.close();
      const first = await context.newPage();
      const second = await context.newPage();
      const url = "chrome-extension://" + id + "/account.html";
      await Promise.all([first.goto(url), second.goto(url)]);
      await Promise.all([
        signedIn(first).waitFor(),
        signedIn(second).waitFor(),
      ]);
      await context.route(
        "https://a123456789.execute-api.ap-south-1.amazonaws.com/api/v1/user/me",
        async (route) => {
          assert.equal(route.request().method(), "GET");
          assert.equal(
            route.request().headers().authorization,
            "Bearer synthetic-access",
          );
          await route.fulfill({
            status: 200,
            contentType: "application/json",
            body: '{"accountStatus":"active"}',
          });
        },
      );
      await first.getByRole("button", { name: "Check account status" }).click();
      await first.getByText("Account status: active").waitFor();
      const challenge = randomBytes(32).toString("base64url");
      let candidate;
      const enroll =
        "https://a123456789.execute-api.ap-south-1.amazonaws.com/api/v1/devices/register";
      await context.route(enroll + "/challenge", async (route) => {
        const { x, y } = route.request().postDataJSON();
        assert.equal(
          route.request().headers().authorization,
          "Bearer synthetic-access",
        );
        candidate = createPublicKey({
          key: { kty: "EC", crv: "P-256", x, y },
          format: "jwk",
        });
        await route.fulfill({ json: { challenge } });
      });
      await context.route(enroll, async (route) => {
        const proof = route.request().postDataJSON();
        assert.equal(proof.challenge, challenge);
        assert.equal(
          verify(
            "sha256",
            Buffer.from("PassLuma first device v1\n" + challenge),
            { key: candidate, dsaEncoding: "ieee-p1363" },
            Buffer.from(proof.signature, "base64url"),
          ),
          true,
        );
        await route.fulfill({ status: 201, json: { deviceStatus: "active" } });
      });
      await first
        .getByRole("button", {
          name: "Continue on this browser",
        })
        .click();
      await first
        .locator(".astryx-toast")
        .filter({ hasText: "This browser is registered." })
        .waitFor();
      const vault = await context.newPage();
      await vault.goto("chrome-extension://" + id + "/vault.html");
      const master = "fictional test passphrase 123";
      await vault.getByLabel("Master password", { exact: true }).fill(master);
      await vault.getByLabel("Confirm master password").fill(master);
      await vault.getByRole("checkbox").check();
      await vault.getByRole("button", { name: "Set up vault" }).click();
      await vault
        .getByText("Vault unlocked.", { exact: false })
        .waitFor({ timeout: 20000 });
      let revoked = 0;
      await context.route("**/oauth2/revoke", async (route) => {
        revoked++;
        await route.fulfill({ status: 200, body: "" });
      });
      await first.getByRole("button", { name: "Sign out" }).click();
      const welcome = (p) =>
        p.getByRole("button", { name: /^Sign in(?: online)?$/ }).waitFor();
      await Promise.all([welcome(first), welcome(second)]);
      await vault
        .getByRole("heading", { name: "Sign in to PassLuma" })
        .waitFor();
      assert.equal(
        await vault.getByRole("button", { name: "Unlock vault" }).count(),
        0,
      );
      assert.equal(revoked, 1);
      const localAfterSignOut = await first.evaluate(() =>
        globalThis.chrome.storage.local.get(null),
      );
      delete localAfterSignOut["passluma.browser-password-manager-override"];
      assert.deepEqual(localAfterSignOut, {});
      assert.deepEqual(
        await first.evaluate(() => globalThis.chrome.storage.session.get(null)),
        {},
      );

      // Two open tabs must not refresh the same expired credentials concurrently.
      let attempts = 0;
      await context.route("**/oauth2/token", async (route) => {
        attempts++;
        await route.fulfill({
          status: 400,
          contentType: "application/json",
          body: '{"error":"invalid_grant"}',
        });
      });
      const setSession = (value) =>
        first.evaluate(
          ([k, data]) =>
            navigator.locks.request(k, () =>
              globalThis.chrome.storage.session.set({ [k]: data }),
            ),
          [key, value],
        );
      await setSession({ ...active, expiresAt: Date.now() - 1000 });
      await first.waitForFunction(
        async (k) => !(k in (await globalThis.chrome.storage.session.get(k))),
        key,
      );
      assert.equal(attempts, 1);
      await setSession({ ...active, deadline: Date.now() - 1000 });
      await first.waitForFunction(
        async (k) => !(k in (await globalThis.chrome.storage.session.get(k))),
        key,
      );
      assert.equal(
        attempts,
        1,
        "the absolute deadline requires interactive sign-in",
      );

      await setSession(active);
      await Promise.all([
        signedIn(first).waitFor(),
        signedIn(second).waitFor(),
      ]);
      await context.route("**/oauth2/revoke", (route) => route.abort());
      await first.getByRole("button", { name: "Sign out" }).click();
      await Promise.all([welcome(first), welcome(second)]);
      await first
        .getByRole("alert")
        .filter({ hasText: "could not confirm token revocation" })
        .waitFor();

      // Re-sign in, persist the session within its 30-day deadline, and let the short-lived
      // access token expire before restarting OFFLINE so storage.session stays empty.
      await first.evaluate(
        (data) => globalThis.chrome.storage.session.set(data),
        { [key]: active },
      );
      await signedIn(first).waitFor();
      const reSetupVault = await context.newPage();
      await reSetupVault.goto("chrome-extension://" + id + "/vault.html");
      await reSetupVault
        .getByLabel("Master password", { exact: true })
        .fill(master);
      await reSetupVault.getByLabel("Confirm master password").fill(master);
      await reSetupVault.getByRole("checkbox").check();
      await reSetupVault.getByRole("button", { name: "Set up vault" }).click();
      await reSetupVault
        .getByText("Vault unlocked.", { exact: false })
        .waitFor({ timeout: 20000 });
      await reSetupVault.close();
      const storedHint = await first.evaluate(async () => {
        const db = await new Promise((resolveDb, rejectDb) => {
          const req = globalThis.indexedDB.open("passluma-vault");
          req.onsuccess = () => resolveDb(req.result);
          req.onerror = () => rejectDb(req.error);
        });
        try {
          return await new Promise((resolveTx, rejectTx) => {
            const tx = db.transaction("envelopes", "readonly");
            const req = tx.objectStore("envelopes").get("account-session");
            req.onsuccess = () => resolveTx(req.result);
            req.onerror = () => rejectTx(req.error);
          });
        } finally {
          db.close();
        }
      });
      assert.equal(storedHint?.session, undefined);
      assert.equal(storedHint?.accessToken, undefined);
      assert.equal(storedHint?.refreshToken, undefined);
      assert.equal(storedHint?.idToken, undefined);

      await context.close();
      context = await launch();
      await context.setOffline(true);
      let networkRequests = 0;
      context.on("request", (request) => {
        if (request.url().startsWith("https:")) networkRequests++;
      });
      const reopened = await context.newPage();
      await reopened.goto("chrome-extension://" + id + "/popup.html");
      const offline = await context.newPage();
      await offline.goto("chrome-extension://" + id + "/vault.html");
      assert.deepEqual(
        await offline.evaluate(() =>
          globalThis.chrome.storage.session.get(null),
        ),
        {},
      );
      await offline
        .getByLabel("Master password", { exact: true })
        .fill("wrong local password");
      await offline.getByRole("button", { name: "Unlock vault" }).click();
      await offline
        .getByRole("alert")
        .filter({ hasText: "Check your master password" })
        .waitFor();
      const started = performance.now();
      await offline.getByLabel("Master password", { exact: true }).fill(master);
      await offline.getByRole("button", { name: "Unlock vault" }).click();
      await offline
        .getByText("Vault unlocked.", { exact: false })
        .waitFor({ timeout: 20000 });
      t.diagnostic(
        "Offline master-password unlock in Chromium: " +
          Math.round(performance.now() - started) +
          " ms",
      );
      assert.equal(networkRequests, 0);
      await offline.getByRole("button", { name: "Vault account" }).click();
      await offline
        .getByRole("dialog", { name: "Vault account" })
        .getByRole("button", { name: "Log Out" })
        .click();
      await offline
        .getByRole("heading", { name: "Sign in to PassLuma" })
        .waitFor();
      assert.equal(
        await offline.getByRole("button", { name: "Unlock vault" }).count(),
        0,
      );

      assert.deepEqual(
        await offline.evaluate(() => globalThis.chrome.storage.sync.get(null)),
        {},
      );
    },
  );
  assert.deepEqual(pageErrors, []);
});

test("popup verifies email once and signs back in after sign-out and restart with the master password", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-popup-inline-"));
  t.after(() => rm(out, { recursive: true, force: true }));
  const configFile = join(out, "auth.json");
  const baseConfig = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  const inlineConfig = {
    ...baseConfig,
    deviceEnrollment: true,
    deviceSessions: true,
    vaultApi: true,
    vaultSync: true,
    accountManagement: true,
    browserSignIn: true,
    inlineSignIn: true,
    trustedBrowserClientId: "trustedsynthetic",
  };
  await writeFile(configFile, JSON.stringify(inlineConfig));
  execFileSync("pnpm", ["--filter", "@passluma/extension", "build:chrome"], {
    env: {
      ...process.env,
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });

  const extension = join(out, "chrome-mv3");
  const profile = join(out, "browser-profile");
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    args: [
      "--disable-extensions-except=" + extension,
      "--load-extension=" + extension,
    ],
  });
  t.after(() => context.close());

  const pageErrors = [];
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = publicKey.export({ format: "jwk" });
  const issuer = `https://cognito-idp.${inlineConfig.region}.amazonaws.com/${inlineConfig.poolId}`;
  const b64u = (val) => Buffer.from(JSON.stringify(val)).toString("base64url");
  const subject = "a0000000-0000-4000-8000-000000000011";
  const email = "signin-flow@example.test";
  const password = "cedar-porch-harbor-85";
  const owner = { issuer, subject };
  const {
    browserEnrollmentMaterial,
    initializeCloudVaultKeyMaterial,
    trustedBrowserMessage,
  } = await import("../../packages/crypto/dist/index.js");
  const { vaultId, keyEnvelope, keyVersion } =
    await initializeCloudVaultKeyMaterial({ owner, password });
  const { publicKey: browserPublicKey } = await browserEnrollmentMaterial(
    owner,
    vaultId,
    keyEnvelope,
    password,
  );
  const remoteVault = {
    vaultId,
    keyEnvelope,
    keyVersion,
    revision: 1,
    browserPublicKey,
  };
  const passwordVerifier = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: browserPublicKey },
    format: "jwk",
  });
  const deviceNonce = randomBytes(32).toString("base64url");
  const passwordNonce = randomBytes(32).toString("base64url");
  const trustedClient = inlineConfig.trustedBrowserClientId;
  const signIdToken = (email, audience = inlineConfig.clientId) => {
    const now = Math.floor(Date.now() / 1000);
    const header = b64u({ alg: "RS256", kid: "inline-test" });
    const claims = b64u({
      iss: issuer,
      token_use: "id",
      sub: subject,
      aud: audience,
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
  };

  let browserChallengeError;
  let registeredBrowserKey;
  let registrationRequests = 0;
  let emailRequests = 0;
  let rejectTrustedDevice = false;
  let revocations = 0;
  const mockServices = (browserContext) =>
    browserContext.route(/^https?:/, async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      if (
        url.origin === inlineConfig.profileEndpoint &&
        url.pathname === "/api/v1/vault" &&
        registeredBrowserKey
      )
        return route.fulfill({ json: remoteVault });
      if (
        url.origin === inlineConfig.profileEndpoint &&
        url.pathname === "/api/v1/devices/session"
      )
        return route.fulfill({
          status: 403,
          json: { error: "device_authorization_denied" },
        });
      if (
        url.origin === inlineConfig.profileEndpoint &&
        url.pathname === "/api/v1/devices"
      ) {
        assert.equal(request.method(), "GET");
        return route.fulfill({
          json: {
            authenticatorState: "disabled",
            currentDeviceId: "c".repeat(43),
            devices: [
              {
                deviceId: "c".repeat(43),
                status: "active",
                registration: "first",
                platform: "macOS",
                registeredAt: "2026-11-25T12:00:00Z",
                lastSessionAt: "2026-11-26T12:00:00Z",
              },
              {
                deviceId: "d".repeat(43),
                status: "active",
                registration: "additional",
                platform: "Windows",
                registeredAt: "2026-11-26T12:00:00Z",
              },
            ],
          },
        });
      }
      if (
        url.origin === inlineConfig.profileEndpoint &&
        url.pathname === "/api/v1/vault/browser/challenge"
      ) {
        assert.equal(request.method(), "POST");
        if (browserChallengeError) return route.fulfill(browserChallengeError);
        return route.fulfill({
          json: {
            challenge: "a".repeat(43),
            candidateDeviceId: "b".repeat(43),
          },
        });
      }
      if (
        url.origin === inlineConfig.profileEndpoint &&
        url.pathname.startsWith("/api/v1/devices/register")
      )
        registrationRequests++;
      if (url.hostname === `cognito-idp.${inlineConfig.region}.amazonaws.com`) {
        if (url.pathname.endsWith("/.well-known/jwks.json")) {
          return route.fulfill({
            json: {
              keys: [{ ...jwk, kid: "inline-test", alg: "RS256", use: "sig" }],
            },
          });
        }
        const op = request.headers()["x-amz-target"]?.split(".").pop();
        const body = request.postDataJSON();
        if (op === "InitiateAuth") {
          assert.equal(body.AuthParameters.USERNAME, email);
          if (body.AuthFlow === "CUSTOM_AUTH") {
            assert.equal(body.ClientId, trustedClient);
            return route.fulfill({
              json: {
                ChallengeName: "CUSTOM_CHALLENGE",
                Session: "trusted-device",
                ChallengeParameters: { nonce: deviceNonce },
              },
            });
          }
          emailRequests++;
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: { ChallengeName: "EMAIL_OTP", Session: "chal-inline-1" },
          });
        }
        if (op === "RevokeToken") {
          revocations++;
          return route.fulfill({ json: {} });
        }
        if (op === "RespondToAuthChallenge") {
          if (body.ChallengeName === "CUSTOM_CHALLENGE") {
            const [id, deviceProof, passwordProof] =
              body.ChallengeResponses.ANSWER.split(".");
            const deviceStage = body.Session === "trusted-device";
            const message = trustedBrowserMessage(
              trustedClient,
              subject,
              id,
              deviceStage ? deviceNonce : passwordNonce,
              deviceStage ? "trusted-device-v1" : "trusted-password-v1",
            );
            assert.ok(
              verify(
                "sha256",
                message,
                {
                  key: registeredBrowserKey,
                  dsaEncoding: "ieee-p1363",
                },
                Buffer.from(deviceProof, "base64url"),
              ),
            );
            if (deviceStage) {
              if (rejectTrustedDevice) {
                return route.fulfill({
                  status: 400,
                  json: { __type: "NotAuthorizedException" },
                });
              }
              const { salt, kdf, kdfVersion, m, t, p } = keyEnvelope;
              return route.fulfill({
                json: {
                  ChallengeName: "CUSTOM_CHALLENGE",
                  Session: "trusted-password",
                  ChallengeParameters: {
                    nonce: passwordNonce,
                    kdf: JSON.stringify({
                      vaultId,
                      salt,
                      kdf,
                      kdfVersion,
                      m,
                      t,
                      p,
                    }),
                  },
                },
              });
            }
            if (
              !verify(
                null,
                message,
                passwordVerifier,
                Buffer.from(passwordProof, "base64url"),
              )
            ) {
              return route.fulfill({
                status: 400,
                json: { __type: "NotAuthorizedException" },
              });
            }
            return route.fulfill({
              json: {
                AuthenticationResult: {
                  IdToken: signIdToken(email, trustedClient),
                  AccessToken: "trusted-access",
                  RefreshToken: "trusted-refresh",
                  ExpiresIn: 900,
                  TokenType: "Bearer",
                },
              },
            });
          }
          assert.equal(body.ChallengeResponses.EMAIL_OTP_CODE, "654321");
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: {
              AuthenticationResult: {
                IdToken: signIdToken("signin-flow@example.test"),
                AccessToken: "inline-access-1",
                RefreshToken: "inline-refresh-1",
                ExpiresIn: 900,
                TokenType: "Bearer",
              },
            },
          });
        }
      }
      return route.abort();
    });

  await mockServices(context);
  const id = "mobncpghklgglbgpeomlakfingibaoaj";
  const popup = await context.newPage();
  popup.on("pageerror", (err) => pageErrors.push(err.message));
  await popup.setViewportSize({ width: 380, height: 540 });
  await popup.goto(`chrome-extension://${id}/popup.html`);

  await popup.getByRole("heading", { name: "Sign in to PassLuma" }).waitFor();
  assert.equal(await popup.locator("footer").count(), 0);
  assert.equal(
    await popup.getByRole("button", { name: "Generator", exact: true }).count(),
    0,
  );
  const emailActions = await popup.locator(".popup-auth-actions").boundingBox();
  assert.ok(emailActions.y > 450, "email actions sit at the bottom");
  await popup.getByLabel("Email address").fill("signin-flow@example.test");
  await popup.getByRole("button", { name: "Continue with email" }).click();
  await popup
    .getByRole("heading", { name: "Enter your verification code" })
    .waitFor();

  // Simulating popup closing when switching to inbox tab and reopening cleanly.
  await popup.reload();
  await popup
    .getByRole("heading", { name: "Enter your verification code" })
    .waitFor();
  await popup
    .getByText("signin-flow@example.test", { exact: true })
    .waitFor();
  await popup
    .getByRole("button", { name: "Log in with a different account" })
    .waitFor();

  await popup.getByLabel("Verification code").fill("654321");
  const beforeVerification = context.pages().length;
  await popup.getByRole("button", { name: "Verify & continue" }).click();
  await popup.getByLabel("Master password").waitFor();
  await popup.setViewportSize({ width: 400, height: 600 });
  const passwordActions = await popup
    .locator(".popup-auth-actions")
    .boundingBox();
  assert.ok(passwordActions.y > 450, "password actions sit at the bottom");
  assert.ok(
    passwordActions.y + passwordActions.height <= 580,
    "actions fit in popup",
  );
  await popup.getByRole("button", { name: email, exact: true }).click();
  await popup.getByRole("button", { name: "Use another account" }).waitFor();
  await popup
    .getByRole("link", { name: "Create an account", exact: true })
    .waitFor();
  await popup.keyboard.press("Escape");
  assert.equal(
    await popup.locator("#popup-account-options").isVisible(),
    false,
  );
  if (process.env.PASSLUMA_SCREENSHOT_DIR)
    await popup.screenshot({
      path: join(process.env.PASSLUMA_SCREENSHOT_DIR, "popup-password.png"),
    });
  assert.equal(context.pages().length, beforeVerification);
  assert.equal(
    await popup.getByRole("link", { name: "Open vault", exact: true }).count(),
    0,
  );
  const openedVault = await context.newPage();
  await openedVault.goto(`chrome-extension://${id}/vault.html`);
  await openedVault.waitForURL(`chrome-extension://${id}/vault.html`);
  await openedVault.getByRole("heading", { name: "Unlock PassLuma" }).waitFor();
  await popup.getByRole("button", { name: email, exact: true }).waitFor();
  browserChallengeError = {
    status: 409,
    json: { error: "browser_sign_in_unavailable" },
  };
  await openedVault.reload();
  await openedVault
    .getByText("In a browser that already has access, sign in again", {
      exact: false,
    })
    .waitFor();
  assert.equal(
    await openedVault
      .getByRole("button", { name: "Continue on this browser" })
      .count(),
    0,
  );
  browserChallengeError = { status: 404, json: { error: "vault_not_found" } };
  await openedVault.reload();
  await openedVault
    .getByRole("heading", { name: "Create your master password" })
    .waitFor();
  await openedVault.getByLabel("Confirm master password").waitFor();
  assert.equal(registrationRequests, 0);
  await openedVault.close();

  const account = await context.newPage();
  account.on("pageerror", (err) => pageErrors.push(err.message));
  await account.goto(`chrome-extension://${id}/account.html`);
  await account.waitForURL(`chrome-extension://${id}/vault.html`);
  await account
    .getByRole("heading", { name: "Create your master password" })
    .waitFor();
  assert.equal(
    await account
      .getByRole("heading", { name: "Account", exact: true })
      .count(),
    0,
  );
  // An explicit fresh sign-in must still allow switching accounts.
  await account.goto(`chrome-extension://${id}/account.html#sign-in`);
  await account.getByLabel("Email address").waitFor();
  assert.equal(account.url(), `chrome-extension://${id}/account.html#sign-in`);
  await account.close();

  assert.deepEqual(
    await popup.evaluate(async () => {
      const data = await globalThis.chrome.storage.session.get(
        "passluma.popup.pendingChallenge.v1",
      );
      return data;
    }),
    {},
  );
  const publicJwk = await popup.evaluate(async (owner) => {
    const db = await new Promise((resolve, reject) => {
      const request = globalThis.indexedDB.open("passluma-device-keys", 1);
      request.onerror = () => reject(request.error);
      request.onsuccess = () => resolve(request.result);
    });
    try {
      const pair = await new Promise((resolve, reject) => {
        const request = db
          .transaction("keys")
          .objectStore("keys")
          .get([owner.issuer, owner.subject]);
        request.onerror = () => reject(request.error);
        request.onsuccess = () => resolve(request.result);
      });
      return crypto.subtle.exportKey("jwk", pair.publicKey);
    } finally {
      db.close();
    }
  }, owner);
  registeredBrowserKey = createPublicKey({ key: publicJwk, format: "jwk" });
  await popup.getByLabel("Master password").fill(password);
  await popup.getByRole("button", { name: "Log in", exact: true }).click();
  await popup.getByRole("tab", { name: "Vault" }).waitFor();
  assert.equal(
    (
      await popup.evaluate(() =>
        globalThis.chrome.runtime.sendMessage({ vault: { action: "status" } }),
      )
    ).vaultMode,
    "cloud",
  );
  assert.equal(context.pages().length, beforeVerification);
  const settings = await context.newPage();
  settings.on("pageerror", (err) => pageErrors.push(err.message));
  await settings.goto(`chrome-extension://${id}/account.html`);
  await settings.waitForURL(`chrome-extension://${id}/vault.html`);
  await settings.getByRole("button", { name: "Settings", exact: true }).click();
  await settings.getByRole("tab", { name: "Account & devices" }).click();
  const devices = settings.getByRole("region", { name: "Authorized devices" });
  await devices.getByText("Browser on macOS").waitFor();
  await devices.getByText("This browser", { exact: true }).waitFor();
  await devices.getByText("Last verified session Unavailable").waitFor();
  const revoke = devices.getByRole("button", {
    name: "Revoke Browser on Windows, dddddddd",
  });
  await revoke.click();
  await devices.getByRole("button", { name: "Confirm revoke" }).waitFor();
  await devices.getByRole("button", { name: "Cancel" }).click();
  await revoke.waitFor();
  assert.equal(
    await settings
      .getByRole("button", { name: "Request approval for this browser" })
      .count(),
    0,
  );
  await settings.close();
  await popup.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "lock" } }),
  );
  await popup.getByRole("button", { name: email, exact: true }).click();
  await popup
    .getByRole("button", { name: "Use another account", exact: true })
    .click();
  await popup.getByRole("button", { name: "Log in", exact: true }).waitFor();
  assert.equal(revocations, 1);
  await context.close();
  const restarted = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    args: [
      "--disable-extensions-except=" + extension,
      "--load-extension=" + extension,
    ],
  });
  t.after(() => restarted.close());
  await mockServices(restarted);
  const reopenedVault = await restarted.newPage();
  reopenedVault.on("pageerror", (err) => pageErrors.push(err.message));
  await reopenedVault.goto(`chrome-extension://${id}/account.html`);
  await reopenedVault.waitForURL(`chrome-extension://${id}/vault.html`);
  await reopenedVault.getByText(email, { exact: true }).waitFor();
  await reopenedVault
    .getByRole("heading", { name: "Unlock PassLuma" })
    .waitFor();
  await reopenedVault
    .getByRole("button", { name: "Sign in", exact: true })
    .waitFor();
  assert.equal(emailRequests, 1);
  await reopenedVault
    .getByRole("button", { name: "Log in with a different account" })
    .click();
  await reopenedVault
    .getByRole("option", { name: "--Use other account--" })
    .click();
  await reopenedVault.getByLabel("Email address").fill(email);
  await reopenedVault
    .getByRole("button", { name: "Continue with email" })
    .click();
  await reopenedVault
    .getByLabel("Master password", { exact: true })
    .waitFor({ timeout: 3000 });
  assert.equal(emailRequests, 1);
  await reopenedVault.close();
  const reopenedPopup = await restarted.newPage();
  reopenedPopup.on("pageerror", (err) => pageErrors.push(err.message));
  await reopenedPopup.setViewportSize({ width: 380, height: 540 });
  await reopenedPopup.goto(`chrome-extension://${id}/popup.html`);
  await reopenedPopup
    .getByRole("button", { name: email, exact: true })
    .waitFor();
  await reopenedPopup.getByRole("button", { name: email, exact: true }).click();
  assert.equal(
    await reopenedPopup
      .getByRole("button", { name: "Use email verification" })
      .count(),
    0,
  );
  await reopenedPopup
    .getByRole("button", { name: "Use another account" })
    .click();
  await reopenedPopup.getByLabel("Email address").fill(email);
  await reopenedPopup
    .getByRole("button", { name: "Continue with email" })
    .click();
  await reopenedPopup.getByLabel("Master password").waitFor({ timeout: 3000 });
  assert.equal(emailRequests, 1);
  await reopenedPopup
    .getByLabel("Master password")
    .fill("wrong-master-password");
  await reopenedPopup
    .getByRole("button", { name: "Log in", exact: true })
    .click();
  await reopenedPopup
    .locator(".astryx-toast")
    .filter({ hasText: "Couldn’t sign in." })
    .waitFor();
  assert.equal(emailRequests, 1);
  await reopenedPopup.getByLabel("Master password").fill(password);
  await reopenedPopup
    .getByRole("button", { name: "Log in", exact: true })
    .click();
  await reopenedPopup.getByRole("tab", { name: "Vault" }).waitFor();
  assert.equal(
    (
      await reopenedPopup.evaluate(() =>
        globalThis.chrome.runtime.sendMessage({ vault: { action: "status" } }),
      )
    ).vaultMode,
    "cloud",
  );
  assert.equal(emailRequests, 1);
  const logout = await reopenedPopup.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: { action: "sign-out", mode: "keep-cache" },
    }),
  );
  assert.equal(logout.signedOut, true);
  rejectTrustedDevice = true;
  for (const [index, entry] of ["popup", "vault"].entries()) {
    const page = await restarted.newPage();
    await page.goto(`chrome-extension://${id}/${entry}.html`);
    await page.getByLabel(/Master password/i).fill(password);
    await page
      .getByRole("button", {
        name: entry === "popup" ? "Log in" : "Sign in",
        exact: true,
      })
      .click();
    await page.getByLabel("Verification code", { exact: true }).waitFor();
    assert.equal(emailRequests, 2 + index);
    await page.close();
  }
  await restarted.close();
  assert.deepEqual(pageErrors, []);
});

test("popup login auto-creates unregistered email on backend and redirects to account.html#register confirmation", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-email-start-"));
  t.after(() => rm(out, { recursive: true, force: true }));
  const configFile = join(out, "auth.json");
  const baseConfig = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  const startConfig = {
    ...baseConfig,
    deviceEnrollment: true,
    deviceSessions: true,
    vaultApi: true,
    accountManagement: true,
    inlineSignIn: true,
    emailAuthStart: true,
  };
  await writeFile(configFile, JSON.stringify(startConfig));
  execFileSync("pnpm", ["--filter", "@passluma/extension", "build:chrome"], {
    env: {
      ...process.env,
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });

  const extension = join(out, "chrome-mv3");
  const profile = join(out, "browser-profile");
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    args: [
      "--disable-extensions-except=" + extension,
      "--load-extension=" + extension,
    ],
  });
  t.after(() => context.close());

  const pageErrors = [];
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = publicKey.export({ format: "jwk" });
  const issuer = `https://cognito-idp.${startConfig.region}.amazonaws.com/${startConfig.poolId}`;
  const b64u = (val) => Buffer.from(JSON.stringify(val)).toString("base64url");
  const signIdToken = (email) => {
    const now = Math.floor(Date.now() / 1000);
    const header = b64u({ alg: "RS256", kid: "start-test" });
    const claims = b64u({
      iss: issuer,
      token_use: "id",
      sub: "new-user-sub-1",
      aud: startConfig.clientId,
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
  };

  let startCalls = 0;
  let confirmed = 0;
  let continued = 0;
  await context.route(/^https?:/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin === startConfig.profileEndpoint) {
      if (url.pathname === "/api/v1/auth/email/start") {
        startCalls++;
        const { email } = request.postDataJSON();
        assert.equal(email, "bob@example.com");
        return route.fulfill({
          json: { mode: "register", email, codeSent: true },
        });
      }
      if (url.pathname === "/api/v1/devices/session") {
        return route.fulfill({
          status: 403,
          json: { error: "device_unregistered" },
        });
      }
      if (url.pathname === "/api/v1/devices/register/challenge") {
        return route.fulfill({
          json: { challenge: randomBytes(32).toString("base64url") },
        });
      }
      if (url.pathname === "/api/v1/devices/register") {
        return route.fulfill({ status: 201, json: { deviceStatus: "active" } });
      }
      if (url.pathname === "/api/v1/vault") {
        return route.fulfill({
          status: 404,
          json: { error: "vault_not_found" },
        });
      }
    }
    if (url.hostname === `cognito-idp.${startConfig.region}.amazonaws.com`) {
      if (url.pathname.endsWith("/.well-known/jwks.json")) {
        return route.fulfill({
          json: {
            keys: [{ ...jwk, kid: "start-test", alg: "RS256", use: "sig" }],
          },
        });
      }
      const op = request.headers()["x-amz-target"]?.split(".").pop();
      const body = request.postDataJSON();
      if (op === "ConfirmSignUp") {
        confirmed++;
        assert.equal(body.Username, "bob@example.com");
        assert.equal(body.ConfirmationCode, "112233");
        return route.fulfill({
          contentType: "application/x-amz-json-1.1",
          json: { Session: "confirm-session-1" },
        });
      }
      if (op === "InitiateAuth") {
        continued++;
        assert.equal(body.Session, "confirm-session-1");
        return route.fulfill({
          contentType: "application/x-amz-json-1.1",
          json: {
            AuthenticationResult: {
              IdToken: signIdToken("bob@example.com"),
              AccessToken: "access-new-1",
              RefreshToken: "refresh-new-1",
              ExpiresIn: 900,
              TokenType: "Bearer",
            },
          },
        });
      }
    }
    return route.abort();
  });

  const id = "mobncpghklgglbgpeomlakfingibaoaj";

  // Direct #register hash opens the register form directly.
  const directRegister = await context.newPage();
  directRegister.on("pageerror", (err) => pageErrors.push(err.message));
  await directRegister.goto(`chrome-extension://${id}/account.html#register`);
  await directRegister
    .getByRole("heading", { name: "Start using PassLuma for free" })
    .waitFor();
  await directRegister.close();

  // Entering an unregistered email in popup login redirects straight to #register confirmation.
  const popup = await context.newPage();
  popup.on("pageerror", (err) => pageErrors.push(err.message));
  await popup.goto(`chrome-extension://${id}/popup.html`);
  await popup.getByLabel("Email address").fill("bob@example.com");
  const [registerPage] = await Promise.all([
    context.waitForEvent("page"),
    popup.getByRole("button", { name: "Continue with email" }).click(),
  ]);
  registerPage.on("pageerror", (err) => pageErrors.push(err.message));
  await registerPage.waitForLoadState();
  assert.ok(registerPage.url().endsWith("#register"));
  await registerPage
    .getByRole("heading", { name: "Confirm your email" })
    .waitFor();
  assert.equal(
    await registerPage.getByLabel("Email address").inputValue(),
    "bob@example.com",
  );
  await registerPage
    .locator(".astryx-toast")
    .filter({ hasText: "Check your inbox for a confirmation code." })
    .waitFor();
  await registerPage.getByLabel("Confirmation code").fill("112233");
  await registerPage.getByRole("button", { name: "Confirm email" }).click();
  await registerPage.waitForURL(`chrome-extension://${id}/vault.html`);
  assert.equal(startCalls, 1);
  assert.equal(confirmed, 1);
  assert.equal(continued, 1);
  assert.deepEqual(pageErrors, []);
});

test("popup OTP verification for a new account without a vault opens vault setup instead of Unlock PassLuma", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-popup-new-vault-"));
  t.after(() => rm(out, { recursive: true, force: true }));
  const configFile = join(out, "auth.json");
  const baseConfig = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  const fullConfig = {
    ...baseConfig,
    deviceEnrollment: true,
    deviceSessions: true,
    vaultApi: true,
    vaultSync: true,
    accountManagement: true,
    inlineSignIn: true,
    emailAuthStart: true,
    browserSignIn: true,
    trustedBrowserClientId: "trustedsynthetic",
  };
  await writeFile(configFile, JSON.stringify(fullConfig));
  execFileSync("pnpm", ["--filter", "@passluma/extension", "build:chrome"], {
    env: {
      ...process.env,
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });

  const extension = join(out, "chrome-mv3");
  const profile = join(out, "browser-profile");
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    args: [
      "--disable-extensions-except=" + extension,
      "--load-extension=" + extension,
    ],
  });
  t.after(() => context.close());

  const pageErrors = [];
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = publicKey.export({ format: "jwk" });
  const issuer = `https://cognito-idp.${fullConfig.region}.amazonaws.com/${fullConfig.poolId}`;
  const b64u = (val) => Buffer.from(JSON.stringify(val)).toString("base64url");
  const signIdToken = (email) => {
    const now = Math.floor(Date.now() / 1000);
    const header = b64u({ alg: "RS256", kid: "new-vault-test" });
    const claims = b64u({
      iss: issuer,
      token_use: "id",
      sub: "new-vault-sub-1",
      aud: fullConfig.clientId,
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
  };

  await context.route(/^https?:/, async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    if (url.origin === fullConfig.profileEndpoint) {
      if (url.pathname === "/api/v1/auth/email/start") {
        const { email } = request.postDataJSON();
        return route.fulfill({ json: { email, codeSent: true } });
      }
      if (url.pathname === "/api/v1/auth/email/verify") {
        const { email } = request.postDataJSON();
        return route.fulfill({
          json: {
            email,
            authenticationResult: {
              IdToken: signIdToken(email),
              AccessToken: "new-vault-access",
              RefreshToken: "new-vault-refresh",
              ExpiresIn: 900,
              TokenType: "Bearer",
            },
          },
        });
      }
      if (url.pathname === "/api/v1/devices/session") {
        return route.fulfill({
          status: 403,
          json: { error: "device_authorization_denied" },
        });
      }
      if (url.pathname === "/api/v1/vault/browser/challenge") {
        return route.fulfill({
          status: 404,
          json: { error: "vault_not_found" },
        });
      }
    }
    if (
      url.hostname === `cognito-idp.${fullConfig.region}.amazonaws.com` &&
      url.pathname.endsWith("/.well-known/jwks.json")
    ) {
      return route.fulfill({
        json: {
          keys: [{ ...jwk, kid: "new-vault-test", alg: "RS256", use: "sig" }],
        },
      });
    }
    return route.abort();
  });

  const id = "mobncpghklgglbgpeomlakfingibaoaj";
  const popup = await context.newPage();
  popup.on("pageerror", (err) => pageErrors.push(err.message));
  await popup.goto(`chrome-extension://${id}/popup.html`);
  await popup.getByLabel("Email address").fill("new-vault@example.test");
  await popup.getByRole("button", { name: "Continue with email" }).click();
  await popup.getByLabel("Verification code").fill("123456");

  const [vaultTab] = await Promise.all([
    context.waitForEvent("page"),
    popup.getByRole("button", { name: "Verify & continue" }).click(),
  ]);
  vaultTab.on("pageerror", (err) => pageErrors.push(err.message));
  await vaultTab.waitForURL(`chrome-extension://${id}/vault.html`);
  await vaultTab
    .getByRole("heading", { name: "Create your master password" })
    .waitFor();
  await vaultTab.close();

  await popup
    .getByRole("heading", { name: "Finish setting up your vault" })
    .waitFor();
  assert.equal(
    await popup.getByRole("heading", { name: "Unlock PassLuma" }).count(),
    0,
  );
  await popup.reload();
  await popup
    .getByRole("heading", { name: "Finish setting up your vault" })
    .waitFor();
  await popup.getByRole("link", { name: "Open vault" }).waitFor();
  await popup.getByRole("button", { name: "Use another account" }).waitFor();
  assert.deepEqual(pageErrors, []);
});
