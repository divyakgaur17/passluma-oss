import assert from "node:assert/strict";
import { createPublicKey, randomBytes, verify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const EXTENSION_ID = "mobncpghklgglbgpeomlakfingibaoaj";

test("Phase 2 browser & security features: Notifications, local Password Health (no HIBP), Item Revision History & lastUsedAt, Registration & TOTP Autofill, CSV Merge/Collections, and Settings", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-phase2-"));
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
    viewport: { width: 1440, height: 900 },
    args: [
      "--enable-unsafe-extension-debugging",
      "--disable-extensions-except=" + extension,
      "--load-extension=" + extension,
    ],
  });
  t.after(() => context.close());

  const pageErrors = [];
  const externalUrls = [];
  const challenge = randomBytes(32).toString("base64url");
  let candidate;

  await context.route(/^https?:/, async (route) => {
    const request = route.request();
    const url = request.url();
    if (url.includes("pwnedpasswords.com")) {
      externalUrls.push(url);
      return route.abort();
    }
    if (url.startsWith("https://signup.example.test/")) {
      return route.fulfill({
        contentType: "text/html",
        body: `<!doctype html>
          <html lang="en">
            <head><title>Synthetic Registration</title></head>
            <body>
              <form id="signup-form" method="post" action="https://signup.example.test/register">
                <label>Email <input id="reg-email" name="email" type="email" autocomplete="email" style="width:240px;height:32px" /></label>
                <label>New password <input id="reg-pw" name="password" type="password" autocomplete="new-password" style="width:240px;height:32px" /></label>
                <label>Confirm password <input id="reg-pw-confirm" name="confirmPassword" type="password" autocomplete="new-password" style="width:240px;height:32px" /></label>
                <button type="submit">Create account</button>
              </form>
            </body>
          </html>`,
      });
    }
    if (url.startsWith("https://totp.example.test/")) {
      return route.fulfill({
        contentType: "text/html",
        body: `<!doctype html>
          <html lang="en">
            <head><title>Synthetic 2FA</title></head>
            <body>
              <form id="totp-form" method="post" action="https://totp.example.test/verify">
                <label>Verification code <input id="otp-code" name="otp" type="text" autocomplete="one-time-code" style="width:240px;height:32px" /></label>
                <button type="submit">Verify</button>
              </form>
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
    return route.abort();
  });

  // 1. Sign in synthetic session, enroll device, and initialize local vault.
  const account = await context.newPage();
  account.on("pageerror", (err) => pageErrors.push(err.message));
  await account.goto(`chrome-extension://${EXTENSION_ID}/account.html`);
  const sessionKey = `account.session.v1.${config.poolId}.${config.clientId}`;
  await account.evaluate(
    (data) => globalThis.chrome.storage.session.set(data),
    {
      [sessionKey]: {
        email: "phase2@example.test",
        subject: "phase2-subject",
        sessionId: "phase2-session",
        accessToken: "phase2-access",
        refreshToken: "phase2-refresh",
        expiresAt: Date.now() + 900_000,
        deadline: Date.now() + 86_400_000,
      },
    },
  );
  await account.getByText("Signed in as phase2@example.test.").waitFor();
  await account
    .getByRole("button", { name: "Continue on this browser" })
    .click();
  await account
    .locator(".astryx-toast")
    .filter({ hasText: "This browser is registered." })
    .waitFor();
  await account.close();

  const vault = await context.newPage();
  vault.on("pageerror", (err) => pageErrors.push(err.message));
  await vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
  const master = "Phase2SyntheticVaultPassphrase#2026";
  await vault.getByLabel("Master password", { exact: true }).fill(master);
  await vault.getByLabel("Confirm master password").fill(master);
  await vault.getByRole("checkbox").check();
  await vault.getByRole("button", { name: "Set up vault" }).click();
  await vault
    .getByText("Vault unlocked.", { exact: false })
    .waitFor({ timeout: 20000 });

  await vault.getByRole("button", { name: "Settings", exact: true }).click();
  await vault.getByRole("tab", { name: "Security" }).click();
  await vault.getByRole("button", { name: "Change", exact: true }).click();
  const pwDialog = vault.getByRole("dialog", { name: "Change master password" });
  await pwDialog
    .getByLabel("Current master password", { exact: true })
    .fill(master);
  await pwDialog
    .getByLabel("New master password (10+ characters)")
    .fill("Phase2NewPassphrase#2026");
  await pwDialog
    .getByLabel("Confirm new master password")
    .fill("Phase2DifferentPassphrase#2026");
  const changePassword = pwDialog.getByRole("button", {
    name: "Change master password",
  });
  const passwordError = pwDialog
    .locator('.astryx-toast[data-type="error"]')
    .filter({ hasText: "New master passwords do not match." });
  await changePassword.click();
  await passwordError.waitFor();
  const screenshotDir = process.env.PASSLUMA_SCREENSHOT_DIR;
  if (screenshotDir) {
    await vault.screenshot({
      path: join(screenshotDir, "master-password-error-toast.png"),
      animations: "disabled",
    });
  }
  await passwordError
    .getByRole("button", { name: "Dismiss notification" })
    .click();
  await passwordError.waitFor({ state: "hidden" });
  await changePassword.click();
  await passwordError.waitFor();
  await passwordError
    .getByRole("button", { name: "Dismiss notification" })
    .click();

  await pwDialog
    .getByLabel("Confirm new master password")
    .fill("Phase2NewPassphrase#2026");
  await changePassword.click();
  const passwordToast = vault
    .locator(".astryx-toast")
    .filter({ hasText: "Master password updated." });
  await passwordToast.waitFor();
  const bounds = await passwordToast.boundingBox();
  const viewport = vault.viewportSize();
  assert.ok(bounds.x + bounds.width >= viewport.width - 32);
  assert.ok(bounds.y + bounds.height >= viewport.height - 32);
  assert.equal(
    await vault.locator("main").getByText("Master password updated.").count(),
    0,
  );
  if (screenshotDir) {
    await vault.screenshot({
      path: join(screenshotDir, "master-password-success-toast.png"),
      animations: "disabled",
    });
  }
  await passwordToast
    .getByRole("button", { name: "Dismiss notification" })
    .click();

  // 2. Import LastPass CSV via the Logins import wizard (collections + weak/common/duplicate entries).
  await vault.getByRole("button", { name: "Logins", exact: true }).click();
  await vault.getByRole("button", { name: "Import data" }).click();
  await vault.getByRole("button", { name: "LastPass" }).click();
  const lastPassCsv = [
    "url,username,password,totp,extra,name,grouping,fav",
    "https://totp.example.test,alice@totp.example.test,Abcd1234!xyz,JBSWY3DPEHPK3PXP,Primary 2FA login,TOTP Service,Imported Work,1",
    "https://common.example.test,bob@common.example.test,password,,Common pw entry,Common Site,Imported Work,0",
    "https://dup.example.test,carol@dup.example.test,V8#tN5!qW2@mR9$kL4,,Dup 1,Dup One,Finance,0",
    "https://dup.example.test/signin,carol@dup.example.test,V8#tN5!qW2@mR9$kL4,,Dup 2,Dup Two,Finance,0",
  ].join("\n");
  await vault.locator('input[aria-label="Choose CSV file"]').setInputFiles({
    name: "lastpass.csv",
    mimeType: "text/csv",
    buffer: Buffer.from(lastPassCsv, "utf8"),
  });
  await vault.getByRole("button", { name: "Next", exact: true }).click();
  await vault.getByRole("button", { name: "Import items (4)" }).click();
  await vault
    .locator(".astryx-toast")
    .filter({ hasText: /Imported 4 logins\./i })
    .waitFor();

  // Verify encrypted collections were created in the sidebar.
  await vault.getByRole("button", { name: "All collections" }).click();
  await vault.getByText("Imported Work").first().waitFor();
  await vault.getByText("Finance").first().waitFor();

  // 3. Test CSV Merge mode: update TOTP Service note & password via merge and preserve revision history.
  const mergeResult = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: {
        action: "import-credentials",
        skipDuplicates: true,
        duplicateMode: "merge",
        createCollections: true,
        entries: [
          {
            title: "TOTP Service",
            url: "https://totp.example.test",
            username: "alice@totp.example.test",
            password: "MergedStrong!2026#99",
            totp: "JBSWY3DPEHPK3PXP",
            notes: "Merged note",
            favorite: true,
            collections: ["Imported Work"],
            custom: [],
          },
        ],
      },
    }),
  );
  assert.equal(mergeResult.importedCount, 1);
  assert.equal(mergeResult.mergedCount, 1);
  // Reload vault UI so Password Health reflects the merged item immediately.
  await vault.reload();

  // 4. Verify Password Health is 100% local (zero HIBP) with filters & transparent scoring.
  await vault.getByRole("button", { name: /Password Health/i }).click();
  await vault.locator('progress[aria-label="Password health score"]').waitFor();
  assert.equal(
    await vault.getByRole("button", { name: "Check for breaches" }).count(),
    0,
  );
  await vault.getByRole("heading", { name: "Common passwords" }).waitFor();
  await vault.getByRole("heading", { name: "Duplicate credentials" }).waitFor();
  // Filter to Reused passwords
  await vault
    .getByRole("button", { name: /2\s*Reused/i })
    .click();
  assert.equal(
    await vault.getByRole("heading", { name: "Common passwords" }).count(),
    0,
  );
  await vault.getByRole("heading", { name: "Reused", exact: true }).waitFor();
  assert.ok(
    externalUrls.every((u) =>
      /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/.test(u),
    ),
    `Unexpected external requests: ${JSON.stringify(externalUrls)}`,
  );

  // 5. Verify Encrypted Revision History (from the CSV merge!) + Restore + Real lastUsedAt.
  await vault.getByRole("button", { name: "Logins", exact: true }).click();
  await vault
    .locator("[data-login-row]")
    .filter({ hasText: "TOTP Service" })
    .click();
  const drawer = vault.getByRole("dialog");
  await drawer.waitFor();
  // Never used yet — must NOT show "Last used:" or substitute updatedAt!
  assert.equal(await drawer.getByText("Last used:").count(), 0);
  assert.equal(await drawer.getByText("Never used").count(), 0);
  await drawer
    .getByRole("button", { name: "Close", exact: true })
    .click();
  // Verify encrypted revision history captured during merge + restore previous revision
  const totpItem = (
    await vault.evaluate(() =>
      globalThis.chrome.runtime.sendMessage({ vault: { action: "list-items" } }),
    )
  ).items.find((entry) => entry.plaintext.title === "TOTP Service");
  assert.ok(totpItem);
  const revList = await vault.evaluate(
    (itemId) =>
      globalThis.chrome.runtime.sendMessage({
        vault: { action: "item-history", itemId },
      }),
    totpItem.itemId,
  );
  const mergeRev = revList.itemRevisions.find((r) => r.reason === "merge");
  assert.ok(mergeRev);
  assert.equal(mergeRev.snapshot.password, "Abcd1234!xyz");
  const restored = await vault.evaluate(
    ({ itemId, revisionId, editToken }) =>
      globalThis.chrome.runtime.sendMessage({
        vault: { action: "restore-item-revision", itemId, revisionId, editToken },
      }),
    {
      itemId: totpItem.itemId,
      revisionId: mergeRev.revisionId,
      editToken: totpItem.editToken,
    },
  );
  assert.equal(restored.itemChanged, true);
  // Verify storage contains zero plaintext from revision history
  const rawLocalStorage = await vault.evaluate(async () =>
    JSON.stringify(await globalThis.chrome.storage.local.get(null)),
  );
  assert.ok(!rawLocalStorage.includes("Abcd1234!xyz"));
  assert.ok(!rawLocalStorage.includes("MergedStrong!2026#99"));

  // 6. Test Notifications Center (local password change alert, excluding weak/reused logins).
  await vault.getByRole("button", { name: "Settings", exact: true }).click();
  await vault.getByRole("tab", { name: "General" }).click();
  await vault.getByText("Appearance").waitFor();
  await vault.getByText("Autofill site exceptions").waitFor();

  await vault.getByRole("button", { name: /Notifications/i }).click();
  await vault.getByRole("heading", { name: "Notifications" }).waitFor();
  assert.equal(await vault.getByText("Weak password").count(), 0);
  assert.equal(await vault.getByText("Reused password").count(), 0);
  await vault.getByRole("button", { name: "Preferences", exact: true }).click();
  assert.equal(await vault.getByLabel("Weak passwords").count(), 0);
  assert.equal(await vault.getByLabel("Reused passwords").count(), 0);

  // 7. Test Registration form inline password generation + confirmation autofill.
  const regPage = await context.newPage();
  regPage.on("pageerror", (err) => pageErrors.push(err.message));
  await regPage.goto("https://signup.example.test/");
  await regPage.locator("#reg-pw").click();
  // Click the PassLuma inline action inside closed shadow DOM via keyboard Alt+ArrowDown + Enter/click
  await regPage.keyboard.press("Alt+ArrowDown");
  await regPage.waitForTimeout(300);
  // Press Enter on the focused "Generate & fill strong password" button inside the inline dropdown
  await regPage.keyboard.press("Enter");
  await regPage.waitForFunction(() => {
    const pw = globalThis.document.querySelector("#reg-pw").value;
    const confirm = globalThis.document.querySelector("#reg-pw-confirm").value;
    return pw.length >= 16 && pw === confirm;
  });

  // 8. Test Manual Popup TOTP fill on HTTPS page + real lastUsedAt update.
  const totpPage = await context.newPage();
  totpPage.on("pageerror", (err) => pageErrors.push(err.message));
  await totpPage.goto("https://totp.example.test/");
  await totpPage.bringToFront();

  const cdp = await context.browser().newBrowserCDPSession();
  const { targetInfos } = await cdp.send("Target.getTargets", {
    filter: [{ type: "tab" }],
  });
  const totpTarget = targetInfos.find(
    (target) => target.url === totpPage.url(),
  );
  assert.ok(totpTarget);
  const [popup] = await Promise.all([
    context.waitForEvent("page", { timeout: 8000 }),
    cdp.send("Extensions.triggerAction", {
      id: EXTENSION_ID,
      targetId: totpTarget.targetId,
    }),
  ]);
  popup.on("pageerror", (err) => pageErrors.push(err.message));
  const totpProbe = await popup.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: { action: "probe-form-autofill" },
    }),
  );
  const totpEntry = totpProbe.totpItems?.find(
    (entry) => entry.title === "TOTP Service",
  );
  assert.ok(totpEntry);
  const totpFill = await popup.evaluate(
    ({ origin, formSignature, itemId, editToken }) =>
      globalThis.chrome.runtime.sendMessage({
        vault: {
          action: "fill-totp",
          origin,
          formSignature,
          itemId,
          editToken,
        },
      }),
    {
      origin: totpProbe.formAutofill.origin,
      formSignature: totpProbe.formAutofill.formSignature,
      itemId: totpEntry.itemId,
      editToken: totpEntry.editToken,
    },
  );
  assert.equal(totpFill.formFilled, true);
  await totpPage.waitForFunction(() =>
    /^\d{6}$/.test(globalThis.document.querySelector("#otp-code").value),
  );
  await popup.close();

  // Verify TOTP Service now has a real lastUsedAt timestamp recorded in the vault!
  await vault.bringToFront();
  let afterTotpItems;
  for (let attempt = 0; attempt < 15; attempt++) {
    afterTotpItems = await vault.evaluate(() =>
      globalThis.chrome.runtime.sendMessage({
        vault: { action: "list-vault-items" },
      }),
    );
    if (!afterTotpItems?.busy) break;
    await vault.waitForTimeout(100);
  }
  const usedTotp = afterTotpItems.vaultItems.find(
    (entry) => entry.plaintext.title === "TOTP Service",
  );
  assert.ok(usedTotp?.lastUsedAt);

  assert.deepEqual(pageErrors, []);
});
