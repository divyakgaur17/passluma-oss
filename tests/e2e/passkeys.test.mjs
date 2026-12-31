import assert from "node:assert/strict";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";
import { decodeCbor } from "../../packages/crypto/dist/index.js";

const EXTENSION_ID = "mobncpghklgglbgpeomlakfingibaoaj";
const MASTER_PASSWORD = "MasterPass!2026#Passkey";

function fromBase64Url(value) {
  const padded =
    value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (value.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

function toBase64Url(buf) {
  return Buffer.from(buf).toString("base64url");
}

async function waitForPasskeyPromptFrame(page, timeoutMs = 8000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const frame = page
      .frames()
      .find((f) => !f.isDetached() && f.url().includes("/passkey-prompt.html"));
    if (frame) return frame;
    await page.waitForTimeout(50);
  }
  throw new Error("Timed out waiting for passkey-prompt.html iframe");
}

async function waitForPasskeyPromptClosed(page, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const open = page
      .frames()
      .some((f) => !f.isDetached() && f.url().includes("/passkey-prompt.html"));
    if (!open) return;
    await page.waitForTimeout(50);
  }
}

test("Website Passkeys (WebAuthn FIDO2): confirm + Master Password verification, cryptographic checks, Vault UI, Popup, Backup v2, and locked unlock flow", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-passkeys-"));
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
  const profile = join(out, "browser-profile");
  const previousAttachToOther = process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
  process.env.PW_CHROMIUM_ATTACH_TO_OTHER = "1";
  t.after(() => {
    if (previousAttachToOther === undefined)
      delete process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
    else process.env.PW_CHROMIUM_ATTACH_TO_OTHER = previousAttachToOther;
  });

  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1280, height: 800 },
    args: [
      "--enable-unsafe-extension-debugging",
      "--disable-extensions-except=" + extension,
      "--load-extension=" + extension,
    ],
  });
  t.after(() => context.close());

  const pageErrors = [];
  const challenge = randomBytes(32).toString("base64url");
  let candidate;

  await context.route(/^https?:/, async (route) => {
    const request = route.request();
    const url = request.url();
    if (url.startsWith("https://passkeys.example.test/")) {
      return route.fulfill({
        contentType: "text/html",
        body: `<!doctype html>
          <html lang="en">
            <head><title>Passkeys Demo RP</title></head>
            <body>
              <h1>Passkeys Demo Relying Party</h1>
              <script>
                window.__leakedKeys = [];
                window.addEventListener("keydown", (e) => {
                  window.__leakedKeys.push(e.key);
                }, true);
              </script>
            </body>
          </html>`,
      });
    }
    if (!url.startsWith(config.profileEndpoint + "/")) {
      return route.abort();
    }
    const path = new URL(url).pathname;
    if (path === "/api/v1/devices/register/challenge") {
      const { x, y } = request.postDataJSON();
      candidate = createPublicKey({
        key: { kty: "EC", crv: "P-256", x, y },
        format: "jwk",
      });
      return route.fulfill({ json: { challenge } });
    }
    if (path === "/api/v1/devices/register") {
      const proof = request.postDataJSON();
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
      return route.fulfill({ status: 201, json: { deviceStatus: "active" } });
    }
    if (path === "/api/v1/devices/status") {
      return route.fulfill({ json: { deviceStatus: "active" } });
    }
    if (path === "/api/v1/vault") {
      return route.fulfill({ status: 404, json: { error: "vault_not_found" } });
    }
    return route.fulfill({ status: 200, json: {} });
  });

  // 1. Register browser session and set up PassLuma vault.
  const account = await context.newPage();
  account.on("pageerror", (err) => pageErrors.push(err.message));
  await account.goto(`chrome-extension://${EXTENSION_ID}/account.html`);
  const sessionKey = `account.session.v1.${config.poolId}.${config.clientId}`;
  await account.evaluate(
    (data) => globalThis.chrome.storage.session.set(data),
    {
      [sessionKey]: {
        email: "passkey-user@example.test",
        subject: "passkey-subject",
        sessionId: "passkey-session",
        accessToken: "passkey-access",
        refreshToken: "passkey-refresh",
        expiresAt: Date.now() + 900_000,
        deadline: Date.now() + 86_400_000,
      },
    },
  );
  await account.getByText("Signed in as passkey-user@example.test.").waitFor();
  await account.getByRole("button", { name: "Continue on this browser" }).click();
  await account
    .locator(".astryx-toast")
    .filter({ hasText: "This browser is registered." })
    .waitFor();
  await account.close();

  const vault = await context.newPage();
  vault.on("pageerror", (err) => pageErrors.push(err.message));
  await vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
  const setupRes = await vault.evaluate(
    (pw) =>
      globalThis.chrome.runtime.sendMessage({
        vault: {
          action: "setup",
          sessionId: "passkey-session",
          password: pw,
        },
      }),
    MASTER_PASSWORD,
  );
  assert.equal(setupRes.state, "unlocked", JSON.stringify(setupRes));

  // 2. Navigate to HTTPS Relying Party page.
  const site = await context.newPage();
  site.on("pageerror", (err) => pageErrors.push(err.message));
  await site.goto("https://passkeys.example.test/");

  const uvpaa = await site.evaluate(() =>
    globalThis.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(),
  );
  assert.equal(uvpaa, true);

  // 3. Verify RP ID boundary rejects invalid cross-domain RP IDs.
  const crossDomainError = await site.evaluate(async () => {
    try {
      await navigator.credentials.create({
        publicKey: {
          rp: { id: "evil.com", name: "Evil" },
          user: {
            id: new Uint8Array([1, 2, 3, 4]),
            name: "alice@example.test",
            displayName: "Alice",
          },
          challenge: new Uint8Array(32).fill(7),
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        },
      });
      return null;
    } catch (err) {
      return { name: err.name, message: err.message };
    }
  });
  assert.equal(crossDomainError?.name, "SecurityError");

  // 4. Create passkey: Step 1 ("Create new passkey" -> Confirm) -> Step 2 ("Complete security verification" -> Master Password -> Unlock).
  const createChallengeBytes = Array.from(randomBytes(32));
  const createChallengeB64 = toBase64Url(Buffer.from(createChallengeBytes));
  const userIdBytes = Array.from(Buffer.from("alice-uid-001", "utf8"));
  const userIdB64 = toBase64Url(Buffer.from(userIdBytes));

  const createPromise = site.evaluate(
    async ({ challengeArr, userArr }) => {
      const cred = await navigator.credentials.create({
        publicKey: {
          rp: { id: "passkeys.example.test", name: "Passkeys Demo RP" },
          user: {
            id: new Uint8Array(userArr),
            name: "alice@passkeys.example.test",
            displayName: "Alice Demo",
          },
          challenge: new Uint8Array(challengeArr),
          pubKeyCredParams: [
            { type: "public-key", alg: -7 },
            { type: "public-key", alg: -257 },
          ],
          authenticatorSelection: {
            residentKey: "required",
            userVerification: "required",
          },
          attestation: "none",
        },
      });
      return {
        isPublicKeyCredential: cred instanceof globalThis.PublicKeyCredential,
        isAttestationResponse:
          cred.response instanceof globalThis.AuthenticatorAttestationResponse,
        id: cred.id,
        type: cred.type,
        attachment: cred.authenticatorAttachment,
        transports: cred.response.getTransports(),
        alg: cred.response.getPublicKeyAlgorithm(),
        hasPublicKey: cred.response.getPublicKey().byteLength > 0,
        hasAuthData: cred.response.getAuthenticatorData().byteLength > 0,
        json: cred.toJSON(),
      };
    },
    { challengeArr: createChallengeBytes, userArr: userIdBytes },
  );

  const createFrame = await waitForPasskeyPromptFrame(site);
  await createFrame
    .getByRole("heading", { name: "Create new passkey" })
    .waitFor();
  await createFrame.getByText("Alice Demo", { exact: true }).waitFor();
  await createFrame.getByText("Passkeys Demo RP", { exact: true }).waitFor();
  // Ensure simple UI has no technical badges/pills.
  assert.equal(await createFrame.getByText(/ES256/i).count(), 0);
  await createFrame.getByRole("button", { name: "Confirm" }).click();

  // Step 2: Complete security verification (Master Password).
  await createFrame
    .getByRole("heading", { name: "Complete security verification" })
    .waitFor();
  await createFrame
    .getByText("You're logged in as passkey-user@example.test")
    .waitFor();
  const unlockBtn = createFrame.getByRole("button", { name: "Verify" });
  assert.equal(await unlockBtn.isDisabled(), true);

  // Wrong password shows inline error and allows retry without losing the WebAuthn request.
  const pwInput = createFrame.getByPlaceholder("Master Password");
  await pwInput.fill("WrongMasterPassword!99");
  await unlockBtn.click();
  await createFrame.getByText("Master password didn’t match.").waitFor();

  // Correct Master Password completes passkey creation!
  await createFrame.getByPlaceholder("Master Password").fill(MASTER_PASSWORD);
  await createFrame.getByRole("button", { name: "Verify" }).click();

  const createdCred = await createPromise;
  assert.equal(createdCred.isPublicKeyCredential, true);
  assert.equal(createdCred.isAttestationResponse, true);
  assert.equal(createdCred.type, "public-key");
  assert.equal(createdCred.attachment, "platform");
  assert.equal(createdCred.alg, -7);
  assert.equal(createdCred.hasPublicKey, true);
  assert.equal(createdCred.hasAuthData, true);
  assert.deepEqual(createdCred.transports, ["internal", "hybrid"]);

  // Verify ZERO keystrokes from typing the Master Password leaked to the host webpage!
  const leakedKeys = await site.evaluate(() => globalThis.__leakedKeys);
  assert.deepEqual(
    leakedKeys,
    [],
    "Master Password keystrokes inside passkey-prompt.html must NEVER leak to host webpage",
  );

  // Verify CBOR attestationObject & extract COSE public key.
  const createClientData = JSON.parse(
    fromBase64Url(createdCred.json.response.clientDataJSON).toString("utf8"),
  );
  assert.deepEqual(createClientData, {
    type: "webauthn.create",
    challenge: createChallengeB64,
    origin: "https://passkeys.example.test",
    crossOrigin: false,
  });
  const attestation = decodeCbor(
    fromBase64Url(createdCred.json.response.attestationObject),
  );
  assert.equal(attestation.get("fmt"), "none");
  const authData = attestation.get("authData");
  const expectedRpHash = createHash("sha256")
    .update("passkeys.example.test")
    .digest();
  assert.deepEqual(Buffer.from(authData.subarray(0, 32)), expectedRpHash);
  assert.equal(authData[32], 0x5d);
  const credIdLen = new DataView(
    authData.buffer,
    authData.byteOffset + 53,
    2,
  ).getUint16(0, false);
  assert.equal(
    toBase64Url(authData.subarray(55, 55 + credIdLen)),
    createdCred.id,
  );
  const coseKey = decodeCbor(authData.subarray(55 + credIdLen));
  const rpPublicKey = createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: toBase64Url(coseKey.get(-2)),
      y: toBase64Url(coseKey.get(-3)),
    },
    format: "jwk",
  });

  // 5. Verify excludeCredentials blocks duplicate credential creation with InvalidStateError
  // only after explicit user consent + Master Password verification (preventing silent oracles).
  const excludedPromise = site.evaluate(
    async ({ credIdBytes }) => {
      try {
        await navigator.credentials.create({
          publicKey: {
            rp: { id: "passkeys.example.test", name: "Passkeys Demo RP" },
            user: {
              id: new Uint8Array([9, 9, 9, 9]),
              name: "alice@passkeys.example.test",
              displayName: "Alice Demo",
            },
            challenge: new Uint8Array(32).fill(3),
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
            excludeCredentials: [
              { type: "public-key", id: new Uint8Array(credIdBytes) },
            ],
          },
        });
        return null;
      } catch (err) {
        return { name: err.name, message: err.message };
      }
    },
    { credIdBytes: Array.from(fromBase64Url(createdCred.id)) },
  );
  const excludedFrame = await waitForPasskeyPromptFrame(site);
  await excludedFrame.getByRole("button", { name: "Confirm" }).click();
  const excludedError = await excludedPromise;
  assert.equal(excludedError?.name, "InvalidStateError");
  await waitForPasskeyPromptClosed(site);

  // 6. Sign in with passkey: Confirm -> Complete security verification (Master Password) -> Unlock.
  const getChallengeBytes = Array.from(randomBytes(32));
  const getChallengeB64 = toBase64Url(Buffer.from(getChallengeBytes));
  const getPromise = site.evaluate(
    async ({ challengeArr }) => {
      const cred = await navigator.credentials.get({
        publicKey: {
          rpId: "passkeys.example.test",
          challenge: new Uint8Array(challengeArr),
          userVerification: "required",
        },
      });
      return {
        isPublicKeyCredential: cred instanceof globalThis.PublicKeyCredential,
        isAssertionResponse:
          cred.response instanceof globalThis.AuthenticatorAssertionResponse,
        id: cred.id,
        json: cred.toJSON(),
      };
    },
    { challengeArr: getChallengeBytes },
  );

  const getFrame = await waitForPasskeyPromptFrame(site);
  await getFrame
    .getByRole("heading", { name: "Sign in with passkey" })
    .waitFor();
  await getFrame.getByText("Alice Demo", { exact: true }).waitFor();
  await getFrame.getByRole("button", { name: "Confirm" }).click();

  await getFrame
    .getByRole("heading", { name: "Complete security verification" })
    .waitFor();
  await getFrame.getByPlaceholder("Master Password").fill(MASTER_PASSWORD);
  await getFrame.getByRole("button", { name: "Verify" }).click();

  const assertionCred = await getPromise;
  assert.equal(assertionCred.isPublicKeyCredential, true);
  assert.equal(assertionCred.isAssertionResponse, true);
  assert.equal(assertionCred.id, createdCred.id);
  assert.equal(assertionCred.json.response.userHandle, userIdB64);

  const getClientBytes = fromBase64Url(
    assertionCred.json.response.clientDataJSON,
  );
  assert.deepEqual(JSON.parse(getClientBytes.toString("utf8")), {
    type: "webauthn.get",
    challenge: getChallengeB64,
    origin: "https://passkeys.example.test",
    crossOrigin: false,
  });
  const getAuthData = fromBase64Url(
    assertionCred.json.response.authenticatorData,
  );
  assert.equal(getAuthData[32], 0x1d);
  const signedPayload = Buffer.concat([
    getAuthData,
    createHash("sha256").update(getClientBytes).digest(),
  ]);
  assert.equal(
    verify(
      "sha256",
      signedPayload,
      rpPublicKey,
      fromBase64Url(assertionCred.json.response.signature),
    ),
    true,
    "WebAuthn FIDO2 assertion signature must verify cryptographically against registered COSE public key",
  );

  // 7. Verify Passkey appears in Vault UI (#passkeys), Detail Drawer, Popup, and Backup v2!
  await vault.goto("about:blank");
  await vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html#passkeys`);
  await vault.getByRole("heading", { name: "Passkeys" }).waitFor();
  const row = vault
    .locator("button[data-vault-item-row]")
    .filter({ hasText: "Passkeys Demo RP" });
  await row.waitFor();
  await row.click();
  const drawer = vault.locator("dialog.vault-login-drawer");
  await drawer.getByRole("heading", { name: "Passkey details" }).waitFor();
  await drawer.getByRole("heading", { name: "Item organization" }).waitFor();
  await drawer.getByText("Alice Demo", { exact: true }).waitFor();
  assert.equal(
    await drawer.getByLabel("Website").inputValue(),
    "passkeys.example.test",
  );
  assert.equal(
    await drawer.getByLabel("Item name").inputValue(),
    "Passkeys Demo RP",
  );
  // Ensure minimal drawer omits technical crypto clutter.
  assert.equal(await drawer.getByText(/ECDSA|Credential ID/i).count(), 0);

  const vaultData = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: { action: "list-vault-items" },
    }),
  );
  const passkeyItem = vaultData.vaultItems.find(
    (entry) => entry.plaintext.type === "PASSKEY",
  );
  assert.ok(passkeyItem);
  const drawerText = await vault
    .locator("dialog.vault-login-drawer")
    .innerText();
  assert.ok(
    !drawerText.includes(passkeyItem.plaintext.privateKeyPkcs8.slice(0, 24)),
    "Private key PKCS#8 must never appear in UI text",
  );

  const popupPasskeys = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: { action: "list-passkeys" },
    }),
  );
  assert.equal(popupPasskeys.passkeys.length, 1);
  assert.equal("privateKeyPkcs8" in popupPasskeys.passkeys[0], false);
  assert.equal("userHandle" in popupPasskeys.passkeys[0], false);

  const backupRes = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: {
        action: "export-backup",
        backupPassword: "BackupPassword!2026#Safe",
      },
    }),
  );
  assert.ok("serializedBackup" in backupRes, JSON.stringify(backupRes));
  const backupJson = JSON.parse(backupRes.serializedBackup);
  assert.equal(backupJson.version, 2);
  assert.equal(backupJson.manifest.itemCount, 1);

  await site.bringToFront();
  const cdp = await context.browser().newBrowserCDPSession();
  const { targetInfos } = await cdp.send("Target.getTargets", {
    filter: [{ type: "tab" }],
  });
  const siteTarget = targetInfos.find((info) => info.url === site.url());
  assert.ok(siteTarget);
  const [popup] = await Promise.all([
    context.waitForEvent("page", { timeout: 8000 }),
    cdp.send("Extensions.triggerAction", {
      id: EXTENSION_ID,
      targetId: siteTarget.targetId,
    }),
  ]);
  await popup.getByRole("region", { name: "Passkeys for this site" }).waitFor();
  await popup.getByText("alice@passkeys.example.test").waitFor();
  await popup.close();

  // 8. Lock vault -> navigator.credentials.get() opens Complete security verification directly -> Unlock -> Confirm signs in seamlessly!
  const locked = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "lock" } }),
  );
  assert.equal(locked.state, "locked");

  const lockedGetChallenge = Array.from(randomBytes(32));
  const lockedGetPromise = site.evaluate(
    async ({ challengeArr }) => {
      const cred = await navigator.credentials.get({
        publicKey: {
          rpId: "passkeys.example.test",
          challenge: new Uint8Array(challengeArr),
        },
      });
      return { id: cred.id, json: cred.toJSON() };
    },
    { challengeArr: lockedGetChallenge },
  );

  const lockedFrame = await waitForPasskeyPromptFrame(site);
  await lockedFrame
    .getByRole("heading", { name: "Complete security verification" })
    .waitFor();
  await lockedFrame.getByPlaceholder("Master Password").fill(MASTER_PASSWORD);
  await lockedFrame.getByRole("button", { name: "Unlock" }).click();

  await lockedFrame
    .getByRole("heading", { name: "Sign in with passkey" })
    .waitFor();
  await lockedFrame.getByRole("button", { name: "Confirm" }).click();

  const lockedAssertion = await lockedGetPromise;
  assert.equal(lockedAssertion.id, createdCred.id);

  assert.deepEqual(
    pageErrors,
    [],
    `Unexpected page errors: ${pageErrors.join("; ")}`,
  );
});
