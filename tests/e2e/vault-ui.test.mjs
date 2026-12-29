import assert from "node:assert/strict";
import { createPublicKey, randomBytes, verify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "playwright";

const EXTENSION_ID = "mobncpghklgglbgpeomlakfingibaoaj";
const testNativePermissions =
  process.env.PASSLUMA_TEST_NATIVE_PERMISSIONS === "1";

test(
  "vault management, popup quick access, browser autofill, and login save prompts",
  { timeout: 360_000 },
  async (t) => {
    let stage = "init";
    t.signal.addEventListener("abort", () => {
      console.error("VAULT UI TEST ABORTED AT STAGE:", stage);
    });
  const out = await mkdtemp(join(tmpdir(), "passluma-p4-ui-"));
  t.after(() => rm(out, { recursive: true, force: true }));

  const screenshotDir = process.env.PASSLUMA_SCREENSHOT_DIR;
  if (screenshotDir) {
    await mkdir(screenshotDir, { recursive: true });
  }

  const configFile = join(out, "auth.json");
  const config = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  await writeFile(
    configFile,
    JSON.stringify({ ...config, deviceEnrollment: true }),
  );
  execFileSync("pnpm", ["--filter", "@passluma/extension", "build"], {
    env: {
      ...process.env,
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });
  const extension = join(out, "chrome-mv3");
  const profile = join(out, "browser-profile");
  // Chromium exposes native extension popups as DevTools targets of type "other".
  const previousAttachToOther = process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
  process.env.PW_CHROMIUM_ATTACH_TO_OTHER = "1";
  t.after(() => {
    if (previousAttachToOther === undefined)
      delete process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
    else process.env.PW_CHROMIUM_ATTACH_TO_OTHER = previousAttachToOther;
  });
  const launch = () =>
    chromium.launchPersistentContext(profile, {
      channel: "chromium",
      headless: !testNativePermissions,
      viewport: { width: 1440, height: 900 },
      args: [
        "--enable-unsafe-extension-debugging",
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
  const context = await launch();
  t.after(() => context.close());

  try {
    await context.addInitScript(() => {
      let lastCopied = "";
      Object.defineProperty(navigator, "clipboard", {
        configurable: true,
        value: {
          writeText: async (text) => {
            lastCopied = String(text);
          },
          readText: async () => lastCopied,
        },
      });
    });

    const pageErrors = [];
    const issuer = `https://cognito-idp.${config.region}.amazonaws.com/${config.poolId}`;
    const challenge = randomBytes(32).toString("base64url");
    let candidate;

    await context.route(/^https?:/, async (route) => {
      const request = route.request();
      const url = request.url();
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

    async function capture(page, name) {
      if (screenshotDir)
        await page.screenshot({
          path: join(screenshotDir, name + ".png"),
          animations: "disabled",
        });
    }

    // 1. Seed session & enroll first device via account.html.
    const accountPage = await context.newPage();
    accountPage.on("pageerror", (err) => pageErrors.push(err.message));
    await accountPage.goto(`chrome-extension://${EXTENSION_ID}/account.html`);
    const sessionKey = `account.session.v1.${config.poolId}.${config.clientId}`;
    await accountPage.evaluate(
      ({ sessionKey, issuer }) =>
        globalThis.chrome.storage.session.set({
          [sessionKey]: {
            email: "phase4-tester@example.test",
            subject: "phase4-subject",
            sessionId: "phase4-session",
            accessToken: "synthetic-access",
            refreshToken: "synthetic-refresh",
            expiresAt: Date.now() + 900_000,
            deadline: Date.now() + 86_400_000,
            issuer,
          },
        }),
      { sessionKey, issuer },
    );
    await accountPage
      .getByText("Signed in as phase4-tester@example.test.")
      .waitFor();
    await accountPage
      .getByRole("button", { name: "Continue on this browser" })
      .click();
    await accountPage
      .locator(".astryx-toast")
      .filter({ hasText: "This browser is registered." })
      .waitFor();

    await capture(accountPage, "account");

    // 2. Open full-page vault & complete master password setup.
    const vault = await context.newPage();
    vault.on("pageerror", (err) => pageErrors.push(err.message));
    await vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
    await vault.getByText("Create your master password").waitFor();

    await capture(vault, "vault-setup");

    const master = "G2n!p2zB#9kQ";
    await vault.getByLabel("Master password", { exact: true }).fill("short");
    await vault
      .getByText("Use at least 10 characters (5/10)", { exact: false })
      .waitFor();
    await vault.getByLabel("Master password", { exact: true }).fill(master);
    await vault.getByLabel("Confirm master password").fill(master);
    await vault.getByRole("checkbox").check();
    await vault.getByRole("button", { name: "Set up vault" }).click();
    await vault.getByText("Vault unlocked.", { exact: false }).waitFor({
      timeout: 20000,
    });
    await vault.getByRole("heading", { name: "Logins", exact: true }).waitFor();
    assert.equal(
      await vault
        .getByRole("button", { name: "Get Started", exact: true })
        .count(),
      0,
    );
    assert.equal(await vault.getByText("Save your recovery key").count(), 0);
    await vault
      .getByRole("heading", { name: "Your logins live here" })
      .waitFor();
    await capture(vault, "vault-empty");
    await vault.getByRole("button", { name: "Add new" }).click();

    const loginList = vault.getByRole("region", {
      name: "Credential list",
      includeHidden: true,
    });
    const loginRows = loginList.locator("[data-login-row]");
    const loginPanel = vault.locator(".vault-login-drawer[open]").filter({
      has: vault.getByRole("button", {
        name: "Delete login",
        exact: true,
        includeHidden: true,
      }),
    });
    async function waitForLoginCount(count) {
      await loginRows.nth(count - 1).waitFor();
      await loginRows.nth(count).waitFor({ state: "detached" });
    }

    // 3. Create Item 1 using the inline password generator + favorite toggle.
    const addDrawer = vault.getByRole("dialog", { name: "Add login" });
    await addDrawer.waitFor();
    await vault.waitForFunction(() => {
      const drawer = globalThis.document.querySelector(".vault-login-drawer");
      return (
        Math.abs(drawer.getBoundingClientRect().right - globalThis.innerWidth) <
        1
      );
    });
    assert.equal(
      await addDrawer.getByRole("button", { name: "Save", exact: true }).isDisabled(),
      true,
    );
    await addDrawer.getByLabel("Username", { exact: true }).fill("draft");
    await vault.keyboard.press("Escape");
    const newDiscardDialog = vault.getByRole("dialog", {
      name: "Discard changes?",
    });
    await newDiscardDialog.waitFor();
    await newDiscardDialog
      .getByRole("button", { name: "Discard changes" })
      .click();
    await addDrawer.waitFor({ state: "detached" });
    await vault.getByRole("button", { name: "Add new" }).click();
    await addDrawer.waitFor();
    await addDrawer.getByLabel("Username", { exact: true }).fill("draft");
    await addDrawer.getByRole("button", { name: "Save", exact: true }).click();
    await addDrawer.getByText("Enter a login name or a website.").waitFor();
    assert.equal(
      await addDrawer.locator("input").first().getAttribute("id"),
      "cred-email",
    );
    await vault
      .getByLabel("Website", { exact: true })
      .fill("https://github.com/login");
    await vault
      .getByLabel("Username", { exact: true })
      .fill("alice@example.test");
    await vault.getByRole("button", { name: "Generate password" }).click();
    await addDrawer.getByRole("region", { name: "Password generator" }).waitFor();
    const generatedInForm = await addDrawer
      .getByRole("textbox", { name: "Password", exact: true })
      .inputValue();
    assert.ok(generatedInForm && generatedInForm.length >= 16);
    await vault.getByRole("button", { name: "Close generator" }).click();
    const createFavBtn = addDrawer
      .locator(".vault-detail-footer")
      .getByRole("button", { name: "Mark as favorite" });
    assert.equal((await createFavBtn.textContent())?.trim(), "");
    assert.equal(await createFavBtn.getAttribute("aria-pressed"), "false");
    await createFavBtn.click();
    assert.equal(await createFavBtn.getAttribute("aria-pressed"), "true");
    await addDrawer.getByRole("button", { name: "Save", exact: true }).click();

    await addDrawer.waitFor({ state: "detached" });
    await waitForLoginCount(1);
    await loginRows.first().click();
    await loginPanel.getByRole("heading", { name: "github.com" }).waitFor();
    assert.equal(
      await loginPanel.getByRole("button", { name: "Add a collection" }).count(),
      1,
    );
    assert.equal(
      await loginPanel.getByLabel("Collections (one per line)").count(),
      0,
    );
    const panelFavBtn = loginPanel
      .locator(".vault-detail-footer")
      .getByRole("button", { name: "Mark as favorite" });
    assert.equal((await panelFavBtn.textContent())?.trim(), "");
    assert.equal(await panelFavBtn.getAttribute("aria-pressed"), "true");
    assert.equal(
      await loginPanel.getByRole("button", { name: "Save", exact: true }).count(),
      0,
    );
    await vault.getByRole("button", { name: "Reveal password" }).click();
    assert.equal(
      await vault.getByLabel("Password", { exact: true }).getAttribute("type"),
      "text",
    );
    assert.equal(
      await vault.getByLabel("Password", { exact: true }).inputValue(),
      generatedInForm,
    );
    await vault.getByRole("button", { name: "Hide password" }).click();

    await vault.getByRole("button", { name: "Copy password" }).click();
    const clipboardSecret = await vault.evaluate(() =>
      navigator.clipboard.readText(),
    );
    assert.equal(clipboardSecret, generatedInForm);
    assert.equal(
      await loginPanel.getByRole("button", { name: "Save", exact: true }).count(),
      0,
    );
    await loginPanel
      .getByRole("button", { name: "Close", exact: true })
      .click();

    // 4. Create Item 2 and edit it (confirming irrelevant sections are absent).
    await vault.getByRole("button", { name: "Add new" }).click();
    assert.equal(await addDrawer.getByText("Custom fields").count(), 0);
    assert.equal(await addDrawer.getByText("Encrypted attachments").count(), 0);
    await addDrawer.getByLabel("Item name").fill("Work VPN");
    await vault
      .getByLabel("Website", { exact: true })
      .fill("https://vpn.corp.example");
    await vault.getByLabel("Username", { exact: true }).fill("alice.ops");
    const vpnSecret = "SyntheticVpnPass#2026!";
    await vault.getByLabel("Password", { exact: true }).fill(vpnSecret);
    await addDrawer.getByRole("button", { name: "Save", exact: true }).click();
    await waitForLoginCount(2);

    const rowActions = loginList.getByRole("button", {
      name: "Actions for Work VPN",
    });
    await rowActions.press("Enter");
    const loginMenu = vault.getByRole("dialog", {
      name: "Actions for Work VPN",
    });
    await loginMenu.waitFor();
    await loginMenu.getByRole("button", { name: "Copy username" }).click();
    assert.equal(
      await vault.evaluate(() => navigator.clipboard.readText()),
      "alice.ops",
    );
    await loginMenu.waitFor({ state: "hidden" });

    const workRow = loginList.getByRole("button", {
      name: "Work VPN alice.ops",
      exact: true,
    });
    await workRow.click();
    const notes = loginPanel.getByLabel("Note", { exact: true });
    const saveChanges = loginPanel.getByRole("button", {
      name: "Save",
      exact: true,
    });
    assert.equal(await saveChanges.count(), 0);
    assert.equal(
      await loginPanel.getByRole("button", { name: "Cancel", exact: true }).count(),
      0,
    );
    assert.equal(
      await loginPanel.getByRole("button", { name: "Close", exact: true }).count(),
      1,
    );
    assert.equal(await loginPanel.getByText("Custom fields").count(), 0);
    assert.equal(
      await loginPanel.getByText("Encrypted attachments").count(),
      0,
    );
    await notes.fill("Discarded draft");
    assert.equal(await saveChanges.isDisabled(), false);
    assert.equal(
      await loginPanel.getByRole("button", { name: "Cancel", exact: true }).count(),
      1,
    );
    await notes.fill("");
    assert.equal(await saveChanges.count(), 0);
    assert.equal(
      await loginPanel.getByRole("button", { name: "Close", exact: true }).count(),
      1,
    );
    await notes.fill("Updated EU gateway");
    await vault.keyboard.press("Escape");
    const discardDialog = vault.getByRole("dialog", {
      name: "Discard changes?",
    });
    await discardDialog.getByRole("button", { name: "Keep editing" }).click();
    assert.equal(await notes.inputValue(), "Updated EU gateway");
    await saveChanges.click();
    await loginPanel.waitFor({ state: "detached" });
    await workRow.click();
    assert.equal(await notes.inputValue(), "Updated EU gateway");
    assert.equal(await saveChanges.count(), 0);
    await notes.fill("Discarded a second draft");
    await loginPanel.getByRole("button", { name: "Cancel" }).click();
    await workRow.click();
    assert.equal(await notes.inputValue(), "Updated EU gateway");
    async function updateWorkNotes(nextNotes) {
      const result = await vault.evaluate(async (value) => {
        const send = (request) =>
          globalThis.chrome.runtime.sendMessage({ vault: request });
        const { items } = await send({ action: "list-items" });
        const { itemId, editToken, plaintext } = items.find(
          (item) => item.plaintext.title === "Work VPN",
        );
        const response = await send({
          action: "save-item",
          itemId,
          editToken,
          plaintext: { ...plaintext, notes: value },
        });
        globalThis.dispatchEvent(new Event("focus"));
        return response;
      }, nextNotes);
      assert.equal(result.state, "unlocked");
    }
    await updateWorkNotes("Refreshed record");
    await vault.waitForFunction(
      () =>
        globalThis.document.getElementById("cred-notes")?.value ===
        "Refreshed record",
    );
    assert.equal(await saveChanges.count(), 0);
    await notes.fill("Draft during refresh");
    await updateWorkNotes("Newer saved revision");
    await loginPanel
      .getByText("This login changed while you were editing.", { exact: false })
      .waitFor();
    assert.equal(await notes.inputValue(), "Draft during refresh");
    assert.equal(await saveChanges.isDisabled(), true);
    await loginPanel.getByRole("button", { name: "Cancel" }).click();
    await workRow.click();
    assert.equal(await notes.inputValue(), "Newer saved revision");
    await loginPanel
      .getByRole("button", { name: "Close", exact: true })
      .click();

    const searchDialog = vault.getByRole("dialog", { name: "Search vault" });
    const searchBox = searchDialog.getByRole("searchbox", {
      name: "Search vault items",
    });
    // 5. Global search, Favorites filter, site filter, and ArrowDown navigation.
    await vault.keyboard.press("/");
    await vault.locator("#vault-global-search:focus").waitFor();
    await searchBox.fill("vpn");
    await searchDialog.locator("mark").filter({ hasText: /^VPN$/ }).waitFor();
    await searchBox.press("ArrowDown");
    await searchDialog.locator(".vault-search-result:focus").waitFor();
    await vault.keyboard.press("Enter");
    await searchDialog.waitFor({ state: "detached" });
    await loginPanel.getByRole("heading", { name: "Work VPN" }).waitFor();
    await loginPanel
      .getByRole("button", { name: "Close", exact: true })
      .click();
    await waitForLoginCount(2);

    await vault.getByRole("button", { name: /Favorites/ }).click();
    await waitForLoginCount(1);
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await waitForLoginCount(2);

    assert.equal(await loginPanel.count(), 0);
    assert.equal(await vault.getByLabel("Filter by site").count(), 0);
    assert.equal(await vault.getByLabel("Filter by collection").count(), 0);
    assert.equal(await vault.getByLabel("Sort credentials").count(), 0);

    // Default sort is by Item name (A-Z), toggleable via Item name and Last used column headers.
    const loginSortButton = vault.getByRole("button", { name: /^Item name\b/ });
    const lastUsedSortButton = vault.getByRole("button", {
      name: /^Last used\b/,
    });
    assert.equal(await loginSortButton.getAttribute("aria-pressed"), "true");
    assert.equal(await lastUsedSortButton.getAttribute("aria-pressed"), "false");
    assert.match(
      (await loginRows.nth(0).getAttribute("aria-label")) ?? "",
      /^github\.com/,
    );
    assert.match(
      (await loginRows.nth(1).getAttribute("aria-label")) ?? "",
      /^Work VPN/,
    );

    await loginSortButton.click();
    assert.match(
      (await loginRows.nth(0).getAttribute("aria-label")) ?? "",
      /^Work VPN/,
    );
    assert.match(
      (await loginRows.nth(1).getAttribute("aria-label")) ?? "",
      /^github\.com/,
    );

    await lastUsedSortButton.click();
    assert.equal(await lastUsedSortButton.getAttribute("aria-pressed"), "true");
    assert.equal(await loginSortButton.getAttribute("aria-pressed"), "false");
    await loginSortButton.click();
    assert.match(
      (await loginRows.nth(0).getAttribute("aria-label")) ?? "",
      /^github\.com/,
    );

    // Clicking on the blank dimmed backdrop outside the drawer closes it.
    await loginRows.first().click();
    await loginPanel.waitFor();
    await vault.mouse.click(200, 300);
    await loginPanel.waitFor({ state: "detached" });

    await vault.getByRole("button", { name: "Add new" }).click();
    await addDrawer.waitFor();
    await vault.mouse.click(200, 300);
    await addDrawer.waitFor({ state: "detached" });

    await loginRows.first().focus();
    await vault.keyboard.press("ArrowDown");
    assert.equal(await loginPanel.count(), 0);
    await loginRows.nth(1).press("Enter");
    await loginPanel.waitFor();
    assert.equal(await loginRows.nth(1).getAttribute("aria-current"), "true");
    await loginPanel.getByRole("button", { name: "Close", exact: true }).click();
    await loginPanel.waitFor({ state: "detached" });
    await loginList.locator("[data-login-row]:focus").waitFor();

    // 6. Standalone Password Generator view (toggles + history + passphrase).
    await vault.getByRole("button", { name: "Password generator" }).click();
    const standaloneGenerated = await vault
      .getByLabel("Generated password", { exact: true })
      .textContent();
    assert.ok(
      standaloneGenerated && !/[0Oo1lI|~`'"]/.test(standaloneGenerated),
    );
    const similarSwitch = vault.getByRole("switch", {
      name: /Similar characters/i,
    });
    assert.equal(await similarSwitch.isChecked(), false);
    await similarSwitch.check();
    await similarSwitch.uncheck();

    await capture(vault, "vault-generator");
    const passphraseMode = vault.getByLabel("Passphrase", { exact: true });
    await passphraseMode.check();
    const passphrase = await vault
      .getByLabel("Generated password", { exact: true })
      .textContent();
    assert.match(passphrase, /^[a-z-]+(?: [a-z-]+){5}$/);
    await vault.getByRole("button", { name: "Generator history" }).click();
    await vault
      .getByRole("button", {
        name: "Restore generated password 1",
        exact: true,
      })
      .waitFor();
    await vault.keyboard.press("Escape");
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await vault
      .getByRole("button", { name: "Password Generator", exact: true })
      .click();
    assert.equal(await passphraseMode.isChecked(), true);
    await vault.getByLabel("Password", { exact: true }).check();

    // 7. Settings: Theme switching (Dark / Light), Auto-lock config, Backup export.
    await vault.getByRole("button", { name: "Settings" }).click();
    await vault.getByLabel("Dark", { exact: true }).check();
    assert.equal(
      await vault.evaluate(() =>
        globalThis.document
          .querySelector('meta[name="color-scheme"]')
          ?.getAttribute("content"),
      ),
      "dark",
    );
    await capture(vault, "vault-settings");
    if (screenshotDir) {
      await vault.getByRole("button", { name: "Logins", exact: true }).click();
      await vault.screenshot({
        path: join(screenshotDir, "vault-dark-desktop.png"),
      });
      assert.equal(
        await vault
          .getByRole("complementary")
          .first()
          .getByRole("button", { name: "Lock vault" })
          .count(),
        0,
      );
      await vault.getByRole("button", { name: "Vault account" }).click();
      await vault.getByRole("dialog", { name: "Vault account" }).waitFor();
      await capture(vault, "vault-dark-account-menu");
      await vault.keyboard.press("Escape");
      await vault
        .getByRole("dialog", { name: "Vault account" })
        .waitFor({ state: "hidden" });
      await loginRows.first().click();
      await vault.screenshot({
        path: join(screenshotDir, "vault-dark-detail.png"),
        animations: "disabled",
      });
      await loginPanel
        .getByRole("button", { name: "Cancel", exact: true })
        .click();
      await vault.getByRole("button", { name: "Add new" }).click();
      await addDrawer.waitFor();
      await addDrawer.locator("#cred-email:focus").waitFor();
      await vault.screenshot({
        path: join(screenshotDir, "vault-dark-field-focus.png"),
        animations: "disabled",
      });
      await vault.keyboard.press("Escape");
      await addDrawer.waitFor({ state: "detached" });
      await vault.locator("#vault-add-login:focus").waitFor();
      await vault.getByRole("button", { name: "Settings" }).click();
    }

    await vault.getByLabel("Light", { exact: true }).check();
    assert.equal(
      await vault.evaluate(() =>
        globalThis.document
          .querySelector('meta[name="color-scheme"]')
          ?.getAttribute("content"),
      ),
      "light",
    );
    assert.equal(await vault.getByText("Lock & clipboard", { exact: true }).count(), 0);
    assert.equal(await vault.getByText("Vault & health", { exact: true }).count(), 0);
    await vault.getByRole("switch", { name: /Website passkeys/i }).click();
    await vault.locator(".astryx-toast").filter({ hasText: "Website passkeys paused." }).waitFor();
    await vault.getByRole("switch", { name: /Website passkeys/i }).click();
    await vault.locator(".astryx-toast").filter({ hasText: "Website passkeys enabled." }).waitFor();

    assert.equal(
      await vault
        .getByRole("complementary")
        .first()
        .getByRole("button", { name: "Lock vault" })
        .count(),
      0,
    );
    await vault.getByRole("button", { name: "Vault account" }).click();
    const accountMenu = vault.getByRole("dialog", { name: "Vault account" });
    await accountMenu
      .getByRole("button", { name: "Account Settings" })
      .waitFor();
    await accountMenu.getByRole("button", { name: "Log Out" }).waitFor();
    assert.equal(
      await accountMenu.getByRole("button", { name: "Lock vault" }).count(),
      0,
    );
    await vault.keyboard.press("Escape");
    await accountMenu.waitFor({ state: "hidden" });
    const sidebarSearch = vault.getByRole("button", {
      name: "Search",
      exact: true,
    });
    await sidebarSearch.press("Enter");
    await vault.locator("#vault-global-search:focus").waitFor();
    assert.equal(
      await vault.locator('nav button[aria-current="page"]').textContent(),
      "Settings",
    );
    await searchBox.fill("unmatched.example.test");
    await searchDialog.getByText("No matching vault items").waitFor();
    await vault.keyboard.press("Escape");
    await searchDialog.waitFor({ state: "detached" });
    assert.equal(
      await sidebarSearch.evaluate(
        (button) => button === globalThis.document.activeElement,
      ),
      true,
    );

    await vault.getByRole("tab", { name: "Security" }).click();
    await capture(vault, "vault-security");
    await vault.getByRole("button", { name: "Change", exact: true }).waitFor();

    await vault.getByRole("tab", { name: "Backup & sync" }).click();
    await capture(vault, "vault-backup");
    assert.equal(
      await vault.getByText("Vault & synchronization status").count(),
      0,
    );
    assert.equal(await vault.getByText("Nonce budget used").count(), 0);
    await vault.getByRole("button", { name: "Export backup" }).click();
    const exportDialog = vault.getByRole("dialog", {
      name: "Export encrypted backup",
    });
    await exportDialog
      .getByLabel("Backup passphrase (10+ characters)")
      .fill("Backup8!#9kQ");
    await exportDialog
      .getByLabel("Confirm backup passphrase")
      .fill("Backup8!#9kQ");
    await exportDialog
      .getByRole("button", { name: "Export encrypted backup" })
      .click();
    const backupJson = await exportDialog
      .locator("textarea[readonly]")
      .inputValue();
    assert.ok(backupJson.includes("passluma-encrypted-backup"));
    assert.ok(!backupJson.includes(vpnSecret));
    await exportDialog.getByRole("button", { name: "Close dialog" }).click();
    await exportDialog.waitFor({ state: "detached" });

    await vault.getByRole("button", { name: "Export to CSV" }).click();
    const csvDialog = vault.getByRole("dialog", { name: "Export to CSV?" });
    const downloadEvent = vault.waitForEvent("download");
    await csvDialog.getByRole("button", { name: "Download ZIP" }).click();
    const csvDownload = await downloadEvent;
    assert.equal(
      csvDownload.suggestedFilename(),
      "passluma-credential-export.zip",
    );
    assert.ok(
      (await readFile(await csvDownload.path(), "utf8")).includes(vpnSecret),
    );

    // 8. Delete confirmation modal (<dialog>) + Cancel + Confirm Delete.
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await vault.getByRole("button", { name: "Vault account" }).click();
    await vault
      .getByRole("dialog", { name: "Vault account" })
      .getByRole("button", { name: "Account Settings" })
      .click();
    await vault.getByRole("heading", { name: "Settings" }).waitFor();
    assert.equal(
      await vault.locator('nav button[aria-current="page"]').textContent(),
      "Settings",
    );
    await vault.getByRole("tab", { name: "Account & devices" }).click();
    await capture(vault, "vault-account");
    await vault.getByText("Connected", { exact: true }).waitFor();
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    if (screenshotDir) {
      await vault.screenshot({
        path: join(screenshotDir, "vault-light-desktop.png"),
      });
    }
    const selectAllVisibleLogins = async () => {
      const checkboxes = vault
        .getByRole("region", { name: "Credential list" })
        .getByRole("checkbox");
      const count = await checkboxes.count();
      for (let i = 0; i < count; i += 1) {
        await checkboxes.nth(i).check();
      }
    };
    await selectAllVisibleLogins();
    const selectionToolbar = vault.getByRole("region", {
      name: "Selected logins",
    });
    await selectionToolbar.getByText("2 logins selected").waitFor();
    assert.equal(
      await vault.getByRole("button", { name: "Add new", exact: true }).count(),
      0,
    );
    await capture(vault, "vault-selection");
    await selectionToolbar
      .getByRole("button", { name: "Delete", exact: true })
      .click();
    const bulkDialog = vault.getByRole("dialog", {
      name: "Delete selected logins?",
    });
    await bulkDialog
      .getByText("Remove 2 selected logins from your vault?", { exact: false })
      .waitFor();
    await bulkDialog
      .getByRole("button", { name: "Cancel", exact: true })
      .click();
    await waitForLoginCount(2);
    await selectionToolbar
      .getByRole("button", { name: "Clear selection" })
      .click();
    await selectionToolbar.waitFor({ state: "detached" });
    await vault
      .getByRole("checkbox", { name: "Select Work VPN", exact: true })
      .check();
    await selectionToolbar.getByText("1 login selected").waitFor();
    await selectionToolbar
      .getByRole("button", { name: "Delete", exact: true })
      .click();
    await bulkDialog
      .getByRole("button", { name: "Delete selected logins", exact: true })
      .click();
    await waitForLoginCount(1);
    await selectionToolbar.waitFor({ state: "detached" });

    // 9. Mobile viewport overflow check.
    await vault.setViewportSize({ width: 390, height: 844 });
    const hasHorizontalOverflow = await vault.evaluate(
      () =>
        globalThis.document.documentElement.scrollWidth >
        globalThis.window.innerWidth,
    );
    assert.equal(hasHorizontalOverflow, false);
    if (screenshotDir) {
      await vault.screenshot({
        path: join(screenshotDir, "vault-light-mobile.png"),
      });
    }

    await loginRows.first().click();
    await loginPanel.waitFor();
    assert.equal(Math.round((await loginPanel.boundingBox()).width), 390);
    if (screenshotDir) {
      await vault.screenshot({
        path: join(screenshotDir, "vault-light-mobile-detail.png"),
        animations: "disabled",
      });
    }
    await loginPanel.getByRole("button", { name: "Close", exact: true }).click();
    await loginList.waitFor();
    await vault.getByRole("button", { name: "Add new" }).click();
    await addDrawer.waitFor();
    const drawerWidth = await addDrawer.evaluate(
      (drawer) => drawer.getBoundingClientRect().width,
    );
    assert.equal(Math.round(drawerWidth), 390);
    await addDrawer.getByRole("button", { name: "Cancel" }).click();
    await addDrawer.waitFor({ state: "detached" });
    const mobileSearch = vault.getByRole("button", { name: "Search vault" });
    await mobileSearch.focus();
    await vault.keyboard.press("Enter");
    await vault.locator("#vault-global-search:focus").waitFor();
    assert.ok((await searchDialog.boundingBox()).width < 390);
    await vault.keyboard.press("Escape");
    await searchDialog.waitFor({ state: "detached" });
    await vault.locator('button[aria-label="Search vault"]:focus').waitFor();
    await vault.getByRole("button", { name: "Import data" }).click();
    await vault
      .getByRole("heading", { name: "Import your data into PassLuma" })
      .waitFor();
    await vault.getByRole("button", { name: "Back to Logins" }).click();

    if (process.env.PASSLUMA_TEST_VAULT_CONTROLS_ONLY === "1") {
      await vault.setViewportSize({ width: 1440, height: 900 });
      await vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html#welcome`);
      await vault
        .getByRole("heading", { name: "Logins", exact: true })
        .waitFor();
      const addSyntheticLogin = () =>
        vault.evaluate(async () => {
          const result = await globalThis.chrome.runtime.sendMessage({
            vault: { action: "list-items" },
          });
          const plaintext = {
            ...result.items[0].plaintext,
            title: "Temporary bulk login",
          };
          const saved = await globalThis.chrome.runtime.sendMessage({
            vault: { action: "save-item", plaintext },
          });
          if (saved.error) throw new Error(saved.error);
        });
      await addSyntheticLogin();
      await vault.reload();
      await waitForLoginCount(2);
      await vault.evaluate(() => {
        const original = globalThis.chrome.runtime.sendMessage.bind(
          globalThis.chrome.runtime,
        );
        globalThis.restoreVaultMessages = () => {
          globalThis.chrome.runtime.sendMessage = original;
        };
        let deletes = 0;
        globalThis.chrome.runtime.sendMessage = async (message, ...rest) => {
          if (message?.vault?.action === "delete-item") {
            await new Promise((resolve) => setTimeout(resolve, 500));
            if (++deletes === 2)
              return {
                error: "Synthetic deletion conflict. Refresh and try again.",
              };
          }
          return original(message, ...rest);
        };
      });
      await selectAllVisibleLogins();
      await selectionToolbar
        .getByRole("button", { name: "Delete", exact: true })
        .click();
      await bulkDialog
        .getByRole("button", { name: "Delete selected logins", exact: true })
        .click();
      await bulkDialog
        .getByRole("button", { name: "Deleting…", exact: true })
        .waitFor();
      assert.equal(
        await bulkDialog
          .getByRole("button", { name: "Close dialog", exact: true })
          .isDisabled(),
        true,
      );
      await vault.keyboard.press("Escape");
      assert.equal(await bulkDialog.isVisible(), true);
      await bulkDialog.waitFor({ state: "hidden" });
      await vault
        .getByText("Synthetic deletion conflict. Refresh and try again.", {
          exact: true,
        })
        .waitFor();
      await waitForLoginCount(1);
      await selectionToolbar.getByText("1 login selected").waitFor();
      await vault.evaluate(() => globalThis.restoreVaultMessages());
      await addSyntheticLogin();
      await vault.reload();
      await waitForLoginCount(2);
      await selectAllVisibleLogins();
      await selectionToolbar
        .getByRole("button", { name: "Delete", exact: true })
        .click();
      await bulkDialog
        .getByRole("button", { name: "Delete selected logins", exact: true })
        .click();
      await loginRows.first().waitFor({ state: "detached" });
      await selectionToolbar.waitFor({ state: "detached" });
      await vault
        .getByRole("heading", { name: "Your logins live here" })
        .waitFor();
      const { encryptRecord, importEncryptedBackup, unlockLocalVault } =
        await import("../../packages/crypto/dist/index.js");
      const owner = { issuer, subject: "phase4-subject" };
      const ownerKey = `${owner.issuer}\n${owner.subject}`;
      const currentEnvelope = await vault.evaluate(
        (key) =>
          new Promise((resolve, reject) => {
            const open = globalThis.indexedDB.open("passluma-vault");
            open.onerror = () => reject(open.error);
            open.onsuccess = () => {
              const db = open.result;
              const get = db
                .transaction("envelopes")
                .objectStore("envelopes")
                .get(key);
              get.onsuccess = () => resolve(get.result);
              get.onerror = () => reject(get.error);
              db.close();
            };
          }),
        `vault:${ownerKey}`,
      );
      const plaintext = {
        schema: 2,
        type: "SECURE_NOTE",
        title: "Synthetic compatibility note",
        notes: "This note must stay outside login commands.",
        favorite: true,
        custom: [],
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      const itemId = "item_typed_note01";
      const vaultId = "local_v1_vault";
      const envelope = await encryptRecord({
        vaultKey: await unlockLocalVault(currentEnvelope, master),
        owner,
        vaultId,
        itemId,
        keyVersion: 1,
        clientRevision: 1,
        plaintext,
      });
      const send = (request) =>
        vault.evaluate(
          (message) =>
            globalThis.chrome.runtime.sendMessage({ vault: message }),
          request,
        );
      assert.equal((await send({ action: "lock" })).state, "locked");
      await vault.evaluate(
        (record) =>
          new Promise((resolve, reject) => {
            const open = globalThis.indexedDB.open("passluma-vault");
            open.onerror = () => reject(open.error);
            open.onsuccess = () => {
              const db = open.result;
              const tx = db.transaction("records", "readwrite");
              tx.objectStore("records").add(record);
              tx.oncomplete = () => resolve();
              tx.onabort = () => reject(tx.error);
              db.close();
            };
          }),
        {
          ownerKey,
          itemId,
          revision: 1,
          keyVersion: 1,
          updatedAt: plaintext.updatedAt,
          ciphertextBytes: envelope.ciphertext.length,
          envelope,
        },
      );
      assert.equal((await send({ action: "list-items" })).state, "locked");
      assert.equal(
        (
          await send({
            action: "unlock",
            password: master,
            sessionId: "phase4-session",
          })
        ).state,
        "unlocked",
      );
      assert.equal(
        (
          await send({
            action: "save-item",
            plaintext: {
              title: "Compatibility login",
              url: "https://example.test",
              username: "synthetic",
              password: "synthetic",
              favorite: false,
              custom: [],
              notes: "",
            },
          })
        ).state,
        "unlocked",
      );
      assert.deepEqual(
        (await send({ action: "list-items" })).items.map(
          (item) => item.plaintext.title,
        ),
        ["Compatibility login"],
      );
      assert.match(
        (
          await send({
            action: "delete-item",
            itemId,
            editToken: envelope.nonce,
          })
        ).error,
        /cannot be deleted as a login/,
      );
      const { serializedBackup } = await send({
        action: "export-backup",
        backupPassword: master,
      });
      const mixed = await importEncryptedBackup({
        owner,
        backupPassword: master,
        serializedBackup,
      });
      assert.equal(mixed.manifest.version, 2);
      assert.deepEqual(
        mixed.items.find((item) => item.itemId === itemId)?.plaintext,
        plaintext,
      );
      const restored = await send({
        action: "import-backup",
        backupPassword: master,
        serializedBackup,
      });
      assert.equal(restored.importedCount, 2);

      assert.deepEqual(pageErrors, []);
      return;
    }

    // 10. Popup quick-access: search, copy, generator tab, lock, unlock in popup!
    const popup = await context.newPage();
    popup.on("pageerror", (err) => pageErrors.push(err.message));
    await popup.setViewportSize({ width: 380, height: 540 });
    await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    await popup.getByRole("tab", { name: "Vault" }).waitFor();
    await popup.getByText("github.com", { exact: true }).first().waitFor();
    assert.equal(
      await popup.evaluate(
        () =>
          globalThis.document.documentElement.scrollWidth <=
          globalThis.innerWidth,
      ),
      true,
    );
    const newCredential = await Promise.all([
      context.waitForEvent("page"),
      popup.getByRole("link", { name: "Add a new login" }).click(),
    ]).then(([page]) => page);
    await newCredential.getByRole("heading", { name: "Add login" }).waitFor();
    await newCredential.close();
    await popup
      .getByRole("searchbox", { name: "Search credentials" })
      .fill("GitHub");
    assert.equal(
      await popup.getByRole("button", { name: /favorite/i }).count(),
      0,
    );
    assert.equal(await popup.getByLabel("Favorite").count(), 0);
    const copyOptionsBtn = popup.getByRole("button", {
      name: "Copy options for github.com",
    });
    await copyOptionsBtn.click();
    await popup
      .getByRole("button", {
        name: "Copy options for github.com",
        expanded: true,
      })
      .waitFor();
    const copyPasswordItem = popup.getByRole("button", {
      name: "Copy password",
    });
    const copyUsernameItem = popup.getByRole("button", {
      name: "Copy username",
    });
    await copyPasswordItem.waitFor();
    await copyUsernameItem.waitFor();
    if (screenshotDir) {
      await popup.evaluate(() => {
        globalThis.document.querySelector('meta[name="color-scheme"]').content =
          "dark";
      });
      await capture(popup, "popup-dark");
    }
    await copyUsernameItem.click();
    await popup
      .locator(".astryx-toast")
      .filter({ hasText: "Copied to clipboard" })
      .waitFor();
    assert.equal(
      await popup.evaluate(() => navigator.clipboard.readText()),
      "alice@example.test",
    );
    await copyOptionsBtn.focus();
    await popup.keyboard.press("ArrowDown");
    await copyPasswordItem.waitFor();
    await popup.waitForFunction(
      () => globalThis.document.activeElement?.textContent === "Copy password",
    );
    await popup.keyboard.press("ArrowDown");
    await popup.waitForFunction(
      () => globalThis.document.activeElement?.textContent === "Copy username",
    );
    await popup.keyboard.press("Escape");
    await copyPasswordItem.waitFor({ state: "hidden" });
    await popup.waitForFunction(
      () =>
        globalThis.document.activeElement?.getAttribute("aria-label") ===
        "Copy options for github.com",
    );
    await popup.keyboard.press("ArrowDown");
    await copyPasswordItem.waitFor();
    await popup.waitForFunction(
      () => globalThis.document.activeElement?.textContent === "Copy password",
    );
    await popup.keyboard.press("Tab");
    await copyPasswordItem.waitFor({ state: "hidden" });
    await popup.waitForFunction(
      () =>
        globalThis.document.activeElement?.getAttribute("aria-label") ===
        "Open github.com in vault",
    );
    await copyOptionsBtn.click();
    await copyPasswordItem.click();
    assert.equal(
      await popup.evaluate(() => navigator.clipboard.readText()),
      generatedInForm,
    );

    await popup.getByRole("tab", { name: "Generator" }).click();
    await popup.getByLabel("Generated password", { exact: true }).waitFor();
    await capture(popup, "popup-generator");

    await popup.getByRole("button", { name: "Lock vault" }).click();
    await popup
      .getByRole("heading", { name: "Enter your Master Password" })
      .waitFor();
    await capture(popup, "popup-locked");
    const keepUnlockedBox = popup.getByLabel(
      "Keep me logged in for 14 days",
    );
    await keepUnlockedBox.check();
    await popup.getByRole("button", { name: "Log in", exact: true }).waitFor();
    await popup.getByRole("link", { name: "Open vault" }).waitFor();

    await popup.getByLabel("Master Password", { exact: true }).fill(master);
    await popup.getByRole("button", { name: "Log in", exact: true }).click();
    await popup.getByRole("tab", { name: "Vault" }).waitFor();
    const rememberedStatus = await popup.evaluate(() =>
      globalThis.chrome.runtime.sendMessage({ vault: { action: "status" } }),
    );
    const fourteenDays = 14 * 24 * 60 * 60 * 1000;
    assert.equal(rememberedStatus.remembered, true);
    assert.equal(rememberedStatus.autoLockMinutes, 0);
    assert.ok(
      Math.abs(rememberedStatus.expiresAt - Date.now() - fourteenDays) < 5000,
    );

    // 11. Confirm zero plaintext secrets in chrome.storage.local or chrome.storage.session!
    const localDump = JSON.stringify(
      await vault.evaluate(() => globalThis.chrome.storage.local.get(null)),
    );
    const sessionDump = JSON.stringify(
      await vault.evaluate(() => globalThis.chrome.storage.session.get(null)),
    );
    for (const secret of [master, generatedInForm, vpnSecret]) {
      assert.ok(!localDump.includes(secret));
      assert.ok(!sessionDump.includes(secret));
    }

    // The fixture exercise uses the real toolbar popup and Chrome's activeTab grant.
    const website = "https://github.com";
    const workLogin = "SyntheticWorkPass#2026!";
    const httpOrigin = "http://192.0.2.10:8080";
    const added = await vault.evaluate(
      ({ website, workLogin, httpOrigin }) =>
        globalThis.chrome.runtime.sendMessage({
          vault: {
            action: "save-item",
            plaintext: {
              title: "GitHub Work",
              url: website,
              username: "work@example.test",
              additionalUrls: [httpOrigin + "/login"],
              password: workLogin,
              notes: "",
              favorite: false,
              custom: [],
            },
          },
        }),
      { website, workLogin, httpOrigin },
    );
    assert.equal(added.state, "unlocked");
    await context.route(website + "/**", (route) =>
      route.fulfill({
        contentType: "text/html",
        body: "<title>Synthetic login</title><main></main>",
      }),
    );
    const site = await context.newPage();
    await site.goto(website);
    stage = "toolbar-and-autofill";
    const cdp = await context.browser().newBrowserCDPSession();
    async function openToolbar() {
      let siteTarget;
      for (let attempt = 0; attempt < 20; attempt += 1) {
        const { targetInfos } = await cdp.send("Target.getTargets", {
          filter: [{ type: "tab" }],
        });
        const currentUrl = site.url();
        siteTarget = targetInfos.find((target) => target.url === currentUrl);
        if (siteTarget) break;
        await delay(100);
      }
      assert.ok(siteTarget, `No tab target found matching ${site.url()}`);
      const trigger = cdp.send("Extensions.triggerAction", {
        id: EXTENSION_ID,
        targetId: siteTarget.targetId,
      });
      const [toolbar] = await Promise.all([
        context.waitForEvent("page", { timeout: 8000 }),
        Promise.race([
          trigger,
          delay(8000).then(() => {
            throw new Error("Extensions.triggerAction timed out");
          }),
        ]),
      ]);
      return toolbar;
    }
    const extensionTabProbe = await popup.evaluate(() =>
      globalThis.chrome.runtime.sendMessage({
        vault: { action: "probe-login" },
      }),
    );
    assert.match(extensionTabProbe.error, /browser toolbar/);
    const toolbar = await openToolbar();
    await toolbar.getByRole("tab", { name: "Autofill" }).click();
    await capture(toolbar, "popup-autofill");
    const sendVault = async (page, payload) => {
      for (let attempt = 0; attempt < 10; attempt++) {
        const res = await page.evaluate(
          (vaultPayload) =>
            globalThis.chrome.runtime.sendMessage({ vault: vaultPayload }),
          payload,
        );
        if (!res?.busy) return res;
        await page.waitForTimeout(100);
      }
      throw new Error(`Vault stayed busy for action ${payload.action}`);
    };
    const probeFrom = (page) =>
      sendVault(page, { action: "probe-login", allowFrames: true });
    const itemsFrom = async (page) =>
      (await sendVault(page, { action: "list-items" })).items;
    const fillFrom = async (page, target, title) => {
      const items = await itemsFrom(page);
      const match = items.find((m) => m.plaintext.title === title);
      assert.ok(match, `Expected saved login "${title}"`);
      return sendVault(page, {
        action: "fill-login",
        itemId: match.itemId,
        editToken: match.editToken,
        target,
      });
    };
    const form =
      '<form action="/session"><input name="action" type="email" autocomplete="username">' +
      '<input name="elements" type="password" autocomplete="current-password"><button>Submit</button></form>';
    const passwordField = site.locator('input[type="password"]');
    const retryFill = "Couldn’t fill this login. Check the page again.";

    await site.locator("main").evaluate((element, html) => {
      const frame = globalThis.document.createElement("iframe");
      frame.srcdoc = html;
      element.append(frame);
    }, form);
    assert.equal((await probeFrom(toolbar)).loginTarget, null);
    assert.equal(
      await site
        .frameLocator("iframe")
        .locator('input[type="password"]')
        .inputValue(),
      "",
    );
    await context.route(website + "/embedded-login", (route) =>
      route.fulfill({ contentType: "text/html", body: form }),
    );
    await site.locator("main").evaluate((element) => {
      element.innerHTML = '<iframe src="/embedded-login"></iframe>';
    });
    const embeddedPassword = site
      .frameLocator("iframe")
      .locator('input[type="password"]');
    await embeddedPassword.waitFor();
    const embeddedProbe = await probeFrom(toolbar);
    assert.ok(embeddedProbe.loginTarget);
    assert.equal(
      (await fillFrom(toolbar, embeddedProbe.loginTarget, "GitHub Work"))
        .loginFilled,
      true,
    );
    assert.equal(await embeddedPassword.inputValue(), workLogin);

    await site.locator("main").evaluate((element, html) => {
      element.innerHTML = html;
    }, form);
    const topProbe1 = await probeFrom(toolbar);
    assert.ok(topProbe1.loginTarget);
    assert.equal(await passwordField.inputValue(), "");

    await site.locator("main").evaluate((element, html) => {
      element.innerHTML = html;
    }, form);
    assert.equal(
      (await fillFrom(toolbar, topProbe1.loginTarget, "GitHub Work")).error,
      retryFill,
    );
    assert.equal(await passwordField.inputValue(), "");

    const topProbe2 = await probeFrom(toolbar);
    assert.ok(topProbe2.loginTarget);
    await site.evaluate(() => {
      const start = globalThis.location.href;
      globalThis.history.pushState(null, "", "/app");
      globalThis.history.pushState(null, "", start);
    });
    assert.equal(
      (await fillFrom(toolbar, topProbe2.loginTarget, "GitHub Work")).error,
      retryFill,
    );
    assert.equal(await passwordField.inputValue(), "");

    await site.locator("button").evaluate((button) => {
      button.setAttribute(
        "formaction",
        "https://unrelated.example.test/session",
      );
    });
    assert.equal((await probeFrom(toolbar)).loginTarget, null);
    await site
      .locator("button")
      .evaluate((button) => button.removeAttribute("formaction"));

    await site.locator("form").evaluate((form) => {
      const password = form.querySelector('[type="password"]');
      form.querySelector('[type="email"]').addEventListener("input", () => {
        password.value = "";
      });
      password.addEventListener("input", () => {
        form.dataset.sawPasswordInput = "true";
      });
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        form.dataset.submitted = "true";
      });
    });
    const topProbe3 = await probeFrom(toolbar);
    assert.ok(topProbe3.loginTarget);
    assert.equal(
      (await fillFrom(toolbar, topProbe3.loginTarget, "GitHub Work"))
        .loginFilled,
      true,
    );
    assert.equal(
      await site.locator('input[type="email"]').inputValue(),
      "work@example.test",
    );
    assert.equal(await passwordField.inputValue(), workLogin);
    assert.equal(
      await site.locator("form").getAttribute("data-saw-password-input"),
      "true",
    );
    assert.equal(
      await site.locator("form").getAttribute("data-submitted"),
      null,
    );
    await toolbar.close();

    await context.route(httpOrigin + "/**", (route) =>
      route.fulfill({ contentType: "text/html", body: form }),
    );
    await site.goto(httpOrigin + "/login");
    assert.equal(await site.evaluate(() => globalThis.isSecureContext), false);
    const httpToolbar = await openToolbar();
    assert.equal(
      await httpToolbar.getByRole("button", { name: /favorite/i }).count(),
      0,
    );
    assert.equal(
      await httpToolbar
        .getByRole("region", { name: "Login save prompts" })
        .count(),
      0,
    );
    assert.equal(await httpToolbar.getByText("Add new login").count(), 0);
    // Plaintext non-loopback HTTP pages are blocked from toolbar autofill.
    await httpToolbar.getByRole("tab", { name: "Autofill" }).click();
    assert.equal(
      await httpToolbar
        .getByRole("button", { name: "Fill GitHub Work (work@example.test)" })
        .count(),
      0,
    );
    assert.equal(await passwordField.inputValue(), "");
    await httpToolbar.close();

    for (const url of [
      "https://github.com:8443",
      "http://127.0.0.1:8081",
      "https://192.0.2.10:8080",
    ]) {
      await context.route(url + "/**", (route) =>
        route.fulfill({ contentType: "text/html", body: form }),
      );
      await site.goto(url);
      const otherToolbar = await openToolbar();
      const otherProbe = await probeFrom(otherToolbar);
      if (otherProbe.loginTarget) {
        assert.equal(
          (await fillFrom(otherToolbar, otherProbe.loginTarget, "GitHub Work"))
            .error,
          retryFill,
        );
      }
      assert.equal(await passwordField.inputValue(), "");
      await otherToolbar.close();
    }

    const loginOrigin = testNativePermissions
      ? "https://permission-test.passluma.test"
      : new URL(config.profileEndpoint).origin;
    const loginUrl = loginOrigin + "/phase6-login";
    const loginPermission = loginOrigin + "/*";
    const submittedForm = form.replace(
      'action="/session"',
      'method="post" action="/phase6-login"',
    );
    await context.route(loginUrl, (route) =>
      route.fulfill({
        contentType: "text/html",
        body:
          "<title>PassLuma Permission Test</title><main>" +
          submittedForm +
          "</main>",
      }),
    );
    await site.goto(loginUrl);
    if (testNativePermissions) {
      const timeout = await vault.evaluate(() =>
        globalThis.chrome.runtime.sendMessage({
          vault: { action: "set-auto-lock", autoLockMinutes: 0 },
        }),
      );
      assert.equal(timeout.state, "unlocked");
    }
    const loginTabId = await vault.evaluate(
      async () =>
        (
          await globalThis.chrome.tabs.query({
            active: true,
            lastFocusedWindow: true,
          })
        )[0].id,
    );
    const loginAccess = () =>
      vault.evaluate(
        async ({ loginPermission, loginTabId }) => ({
          granted: await globalThis.chrome.permissions.contains({
            origins: [loginPermission],
          }),
          origins: (
            await globalThis.chrome.permissions.getAll()
          ).origins.sort(),
          badge: await globalThis.chrome.action.getBadgeText({
            tabId: loginTabId,
          }),
          vaultState: (
            await globalThis.chrome.runtime.sendMessage({
              vault: { action: "status" },
            })
          ).state,
        }),
        { loginPermission, loginTabId },
      );
    const initialAccess = await loginAccess();
    assert.equal(initialAccess.granted, true);
    assert.equal(initialAccess.vaultState, "unlocked");

    let promptToolbar = await openToolbar();
    const review = () =>
      promptToolbar.getByRole("region", { name: "Login save prompts" });
    assert.equal(await review().count(), 0);
    const initialSiteLogin = await sendVault(promptToolbar, {
      action: "site-login-status",
    });
    assert.equal(initialSiteLogin.siteLogin?.enabled, true);
    assert.equal(initialSiteLogin.siteLogin?.proposal, undefined);
    await promptToolbar.close();

    const listRecords = () => sendVault(vault, { action: "list-items" });
    const submittedUser = "phase6-submitted@example.test";
    async function submitSyntheticLogin(candidatePassword) {
      await site.locator('input[type="email"]').fill(submittedUser);
      await site.locator('input[type="password"]').fill(candidatePassword);
      const posted = site.waitForResponse(
        (response) =>
          response.url() === loginUrl && response.request().method() === "POST",
      );
      await site.getByRole("button", { name: "Submit" }).click();
      await posted;
      await site.waitForLoadState();
    }

    await site.goto(loginUrl);
    await site.locator("main").evaluate((element, html) => {
      element.innerHTML = html;
    }, submittedForm);
    const firstPassword = "Phase6SyntheticPassword#1";
    await submitSyntheticLogin(firstPassword);
    promptToolbar = await openToolbar();
    await review()
      .getByText("Save new login", { exact: false })
      .waitFor();
    await capture(promptToolbar, "popup-save-prompt");
    assert.equal((await loginAccess()).badge, "");
    assert.equal(
      (await listRecords()).items.some(
        ({ plaintext }) => plaintext.username === submittedUser,
      ),
      false,
    );
    await review().getByRole("button", { name: "Discard" }).click();
    await promptToolbar
      .locator(".astryx-toast")
      .filter({ hasText: "Login discarded." })
      .waitFor();
    await promptToolbar.close();
    assert.equal(
      (await listRecords()).items.some(
        ({ plaintext }) => plaintext.username === submittedUser,
      ),
      false,
    );

    await submitSyntheticLogin(firstPassword);
    promptToolbar = await openToolbar();
    await review().getByRole("button", { name: "Save login" }).click();
    await promptToolbar
      .locator(".astryx-toast")
      .filter({ hasText: "Login saved." })
      .waitFor();
    await promptToolbar.close();
    const entry = (await listRecords()).items.find(
      ({ plaintext }) => plaintext.username === submittedUser,
    );
    assert.equal(entry.plaintext.password, firstPassword);
    assert.equal(entry.plaintext.url, loginOrigin);
    const edited = await vault.evaluate(
      ({ itemId, editToken, plaintext }) =>
        globalThis.chrome.runtime.sendMessage({
          vault: {
            action: "save-item",
            itemId,
            editToken,
            plaintext: {
              ...plaintext,
              notes: "Keep these notes",
              favorite: true,
            },
          },
        }),
      entry,
    );
    assert.equal(edited.state, "unlocked");

    const updatedPassword = "Phase6SyntheticPassword#2";
    await submitSyntheticLogin(updatedPassword);
    promptToolbar = await openToolbar();
    await review().getByRole("button", { name: "Update password" }).click();
    await promptToolbar.locator(".astryx-toast").filter({ hasText: "Password updated." }).waitFor();
    await promptToolbar.close();
    const updated = (await listRecords()).items.find(
      ({ itemId }) => itemId === entry.itemId,
    );
    assert.equal(updated.plaintext.password, updatedPassword);
    assert.equal(updated.plaintext.notes, "Keep these notes");
    assert.equal(updated.plaintext.favorite, true);

    promptToolbar = await openToolbar();
    await promptToolbar.getByRole("button", { name: "Lock vault" }).click();
    await promptToolbar
      .getByRole("button", { name: "Log in", exact: true })
      .waitFor();
    await promptToolbar.close();
    await submitSyntheticLogin("Phase6LockedPassword#3");
    promptToolbar = await openToolbar();
    await promptToolbar
      .getByLabel("Master Password", { exact: true })
      .fill(master);
    await promptToolbar
      .getByRole("button", { name: "Log in", exact: true })
      .click();
    await promptToolbar.getByRole("tab", { name: "Vault" }).waitFor();
    const afterLockedStatus = await sendVault(promptToolbar, {
      action: "site-login-status",
    });
    assert.equal(afterLockedStatus.siteLogin?.enabled, true);
    assert.equal(afterLockedStatus.siteLogin?.proposal, undefined);
    assert.equal(
      await review().getByRole("button", { name: "Update password" }).count(),
      0,
    );
    await promptToolbar.close();

    await submitSyntheticLogin("Phase6DiscardOnDisable#3");
    promptToolbar = await openToolbar();
    await review().getByRole("button", { name: "Update password" }).waitFor();
    await review()
      .getByRole("button", { name: "Turn off save prompts" })
      .click();
    await promptToolbar
      .getByText("Save prompts turned off.")
      .first()
      .waitFor();
    await promptToolbar.close();
    await submitSyntheticLogin("Phase6DisabledPassword#4");
    promptToolbar = await openToolbar();
    assert.equal(await review().count(), 0);
    const disabledStatus = await sendVault(promptToolbar, {
      action: "site-login-status",
    });
    assert.equal(disabledStatus.siteLogin?.enabled, false);
    assert.equal(disabledStatus.siteLogin?.proposal, undefined);
    assert.equal(
      (await listRecords()).items.find(({ itemId }) => itemId === entry.itemId)
        .plaintext.password,
      updatedPassword,
    );
    const reenabled = await sendVault(promptToolbar, {
      action: "enable-site-login",
      origin: loginOrigin,
    });
    assert.equal(reenabled.siteLoginHandled, true);
    await promptToolbar.close();
    await submitSyntheticLogin("Phase6Reenabled#5");
    promptToolbar = await openToolbar();
    await review().getByRole("button", { name: "Update password" }).waitFor();
    await review().getByRole("button", { name: "Discard" }).click();
    await promptToolbar.close();

    // 12. Popup "Suggested for this site" detail view (no Fill button) + CSV import + Password health.
    await site.bringToFront();
    await site.locator("main").evaluate((element, html) => {
      element.innerHTML = html;
    }, submittedForm);
    const quickToolbar = await openToolbar();
    const siteRegion = quickToolbar.getByRole("region", {
      name: "Suggested for this site",
    });
    await siteRegion.waitFor();
    assert.equal(
      await siteRegion.getByRole("button", { name: /^Quick fill / }).count(),
      0,
    );
    await siteRegion
      .getByRole("button", { name: new RegExp(submittedUser) })
      .click();
    const detailRegion = quickToolbar.getByRole("region", {
      name: "Login details",
    });
    await detailRegion.waitFor();
    await detailRegion.getByRole("button", { name: "Show password" }).click();
    await detailRegion.getByText(updatedPassword, { exact: true }).waitFor();
    await quickToolbar.getByRole("button", { name: "Back to logins" }).click();
    await siteRegion.waitFor();
    await quickToolbar.close();

    // Inline suggestions and worker-authorized filling also work on deep sign-in subdomains.
    const favicon = Buffer.from(
      "iVBORw0KGgoAAAANSUhEUgAAABQAAAAUCAIAAAAC64paAAAAGklEQVR4nGPgre0hGzGMah7VPKp5VPPAagYAg6qycJDjk5wAAAAASUVORK5CYII=",
      "base64",
    );
    await context.route(
      "https://signin.sso.github.com/passluma-icon.png",
      (route) => route.fulfill({ contentType: "image/png", body: favicon }),
    );
    await context.route("https://signin.sso.github.com/login", (route) =>
      route.fulfill({
        contentType: "text/html",
        body: [
          "<title>Sign in to GitHub</title>",
          '<link rel="icon" href="/passluma-icon.png">',
          "<main>",
          '<input id="gh-search" type="search" placeholder="Search GitHub" style="width:240px;height:36px;">',
          '<form method="post" action="/session">',
          '<label for="gh-user">Username or email address</label>',
          '<input id="gh-user" name="login" type="text" autocomplete="username" style="width:240px;height:36px;">',
          '<label for="gh-pass">Password</label>',
          '<input id="gh-pass" name="password" type="password" autocomplete="current-password" style="width:240px;height:36px;">',
          '<button type="submit">Sign in</button>',
          "</form>",
          "</main>",
        ].join(""),
      }),
    );
    await context.route("https://www.github.com/", (route) =>
      route.fulfill({
        contentType: "text/html",
        body: "<title>GitHub WWW</title><main></main>",
      }),
    );
    await site.goto("https://www.github.com/");
    const wwwToolbar = await openToolbar();
    assert.equal(
      await wwwToolbar
        .getByRole("region", { name: "Login save prompts" })
        .count(),
      0,
    );
    const wwwSuggested = wwwToolbar.getByRole("region", {
      name: "Suggested for this site",
    });
    await wwwSuggested.getByText("GitHub Work").waitFor();
    assert.equal(
      await wwwSuggested
        .getByRole("button", { name: "Quick fill GitHub Work" })
        .count(),
      0,
    );
    await capture(wwwToolbar, "popup-suggested");
    await wwwSuggested
      .getByRole("button", { name: "Copy options for GitHub Work" })
      .click();
    await wwwToolbar.getByRole("button", { name: "Copy username" }).click();
    await wwwToolbar
      .locator(".astryx-toast")
      .filter({ hasText: "Copied to clipboard" })
      .waitFor();
    await wwwToolbar.close();

    let streamSaved;
    for (let attempt = 0; attempt < 20; attempt += 1) {
      streamSaved = await vault.evaluate(() =>
        globalThis.chrome.runtime.sendMessage({
          vault: {
            action: "save-item",
            plaintext: {
              title: "Crunchyroll",
              url: "https://crunchyroll.com",
              additionalUrls: ["https://cross-action.example/login"],
              username: "streamuser@example.test",
              password: "StreamPass#2026!Vault",
              notes: "",
              favorite: false,
              custom: [],
            },
          },
        }),
      );
      if (!streamSaved?.busy) break;
      await delay(100);
    }
    assert.equal(
      streamSaved?.state,
      "unlocked",
      `save-item failed: ${JSON.stringify(streamSaved)}`,
    );

    // 13. Inline page autofill (single-step, closed shadow DOM, two-step email-first, and cross-origin safety).
    stage = "inline-autofill";
    const devtools = await context.newCDPSession(site);
    async function inlineNode(name, role, description) {
      const deadline = Date.now() + 8000;
      do {
        const tree = await devtools.send("Accessibility.getFullAXTree");
        const found = tree.nodes.find(
          (node) =>
            !node.ignored &&
            node.name?.value === name &&
            node.role?.value === role &&
            (description === undefined ||
              node.description?.value === description),
        );
        if (found) return found;
        await delay(50);
      } while (Date.now() < deadline);
      assert.fail(`Couldn't find ${role} "${name}" in the inline picker`);
    }
    async function inlineElement(node, code) {
      const { object } = await devtools.send("DOM.resolveNode", {
        backendNodeId: node.backendDOMNodeId,
      });
      const result = await devtools.send("Runtime.callFunctionOn", {
        objectId: object.objectId,
        functionDeclaration: code,
        returnByValue: true,
      });
      assert.equal(result.exceptionDetails, undefined);
      return result.result.value;
    }
    async function clickInline(node) {
      const [x, y] = await inlineElement(
        node,
        `function () {
        const rect = this.getBoundingClientRect();
        return [rect.x + rect.width / 2, rect.y + rect.height / 2];
      }`,
      );
      await site.mouse.click(x, y);
    }
    async function setInlineTheme(theme) {
      await vault.evaluate(async (theme) => {
        const key = "passluma.preferences.v1";
        const { [key]: preferences } =
          await globalThis.chrome.storage.local.get(key);
        await globalThis.chrome.storage.local.set({
          [key]: { ...preferences, theme },
        });
      }, theme);
    }
    async function inlineSearch() {
      const deadline = Date.now() + 4000;
      do {
        const frame = site
          .frames()
          .find((entry) =>
            entry
              .url()
              .startsWith(
                `chrome-extension://${EXTENSION_ID}/inline-search.html#`,
              ),
          );
        if (frame) {
          const input = frame.locator("#query:enabled");
          await input.waitFor({ timeout: 2000 });
          return input;
        }
        await delay(50);
      } while (Date.now() < deadline);
      assert.fail(
        "Couldn’t find the extension search frame. Frames: " +
          site
            .frames()
            .map((frame) => frame.url().split("#", 1)[0])
            .join(", ") +
          ". Picker: " +
          (await inlineElement(
            picker,
            "function () { return this.textContent + ' hidden=' + this.hidden + ' frame=' + Boolean(this.querySelector('iframe')); }",
          )),
      );
    }
    async function waitForInlineRows(picker, expected) {
      for (let attempt = 0; attempt < 30; attempt++) {
        const count = await inlineElement(
          picker,
          "function () { return this.querySelectorAll('.pl-card:not([hidden])').length; }",
        );
        if (count === expected) return;
        await delay(25);
      }
      assert.fail("Expected " + expected + " autofill results");
    }
    await setInlineTheme("dark");
    await site.bringToFront();
    await site.goto("https://signin.sso.github.com/login");
    await site.waitForFunction(() =>
      Array.from(globalThis.document.documentElement.children).some(
        (el) => el.tagName === "DIV" && el.shadowRoot === null,
      ),
    );
    assert.equal(
      await site.evaluate(
        (secret) =>
          globalThis.document.documentElement.innerHTML.includes(secret),
        workLogin,
      ),
      false,
    );
    const ghSearch = site.locator("#gh-search");
    const ghUser = site.locator("#gh-user");
    const ghPass = site.locator("#gh-pass");
    await ghSearch.click();
    await delay(200);
    await site.keyboard.press("ArrowDown");
    await site.keyboard.press("Enter");
    assert.equal(await ghSearch.inputValue(), "");
    assert.equal(await ghUser.inputValue(), "");

    await ghUser.click();
    let picker = await inlineNode("PassLuma autofill suggestions", "dialog");
    const appearance = await inlineElement(
      picker,
      `function () {
      const box = this.getBoundingClientRect();
      const list = this.querySelector(".pl-list");
      const card = this.querySelector(".pl-card");
      return {
        left: box.left, top: box.top, width: box.width, height: box.height,
        radius: getComputedStyle(this).borderRadius,
        padding: getComputedStyle(this).padding,
        popup: getComputedStyle(this).backgroundColor,
        card: getComputedStyle(list).backgroundColor,
        border: getComputedStyle(list).borderColor,
        cardHeight: card.getBoundingClientRect().height,
        closed: this.getRootNode().host.shadowRoot === null,
      };
    }`,
    );
    const fieldBounds = await ghUser.boundingBox();
    assert.equal(appearance.left, fieldBounds.x);
    assert.equal(appearance.top, fieldBounds.y + fieldBounds.height + 6);
    assert.equal(appearance.width, fieldBounds.width);
    assert.equal(appearance.radius, "12px");
    assert.equal(appearance.padding, "8px");
    assert.equal(appearance.popup, "rgb(29, 29, 31)");
    assert.equal(appearance.card, "rgb(39, 39, 41)");
    assert.equal(appearance.border, "rgb(58, 58, 61)");
    assert.ok(appearance.cardHeight >= 52 && appearance.cardHeight <= 62);
    assert.equal(appearance.closed, true);
    let drawnFavicons = 0;
    for (let count = 0; count < 20 && drawnFavicons === 0; count++) {
      drawnFavicons = await inlineElement(
        picker,
        "function () { return this.querySelectorAll('.pl-avatar canvas').length; }",
      );
      if (!drawnFavicons) await delay(50);
    }
    assert.equal(drawnFavicons, 2);
    if (screenshotDir) {
      await site.screenshot({
        path: join(screenshotDir, "inline-autofill-dark.png"),
        clip: {
          x: appearance.left - 16,
          y: fieldBounds.y - 10,
          width: appearance.width + 32,
          height: appearance.height + fieldBounds.height + 32,
        },
      });
    }

    const [hoverX, hoverY] = await inlineElement(
      picker,
      `function () {
      const box = this.querySelector(".pl-card").getBoundingClientRect();
      return [box.left + 10, box.top + 10];
    }`,
    );
    await site.mouse.move(hoverX, hoverY);
    const hoverColor = "rgb(44, 44, 46)";
    let hovered = false;
    for (let attempt = 0; attempt < 20 && !hovered; attempt++) {
      hovered =
        (await inlineElement(
          picker,
          "function () { return getComputedStyle(this.querySelector('.pl-card')).backgroundColor; }",
        )) === hoverColor;
      if (!hovered) await delay(25);
    }
    assert.equal(hovered, true);

    await clickInline(
      await inlineNode("More actions", "button", "work@example.test"),
    );
    await inlineNode("View in vault", "button");
    await inlineNode("Edit login", "button");
    await capture(site, "inline-autofill-details");
    assert.equal(await ghUser.inputValue(), "");
    assert.equal(await ghPass.inputValue(), "");
    const fillUsername = await inlineNode("Fill username", "button");
    assert.equal(
      await inlineElement(
        fillUsername,
        "function () { return this === this.getRootNode().activeElement; }",
      ),
      true,
    );
    await clickInline(fillUsername);
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#gh-user")?.value ===
        "work@example.test",
      undefined,
      { timeout: 4000 },
    );
    assert.equal(await ghUser.inputValue(), "work@example.test");
    assert.equal(await ghPass.inputValue(), "");
    await site.reload();
    await ghUser.click();
    picker = await inlineNode("PassLuma autofill suggestions", "dialog");

    await clickInline(await inlineNode("Autofill options", "button"));
    await capture(site, "inline-autofill-options");
    await clickInline(await inlineNode("Autofill something else", "button"));
    const allSearch = await inlineSearch();
    await inlineNode("streamuser@example.test crunchyroll.com", "button");
    await inlineNode(
      "Make sure you trust this site, as this form might be coming from a different domain.",
      "StaticText",
    );
    await capture(site, "inline-autofill-all-items");
    await site.evaluate(() => {
      globalThis.observedSearchKeys = [];
      globalThis.document.addEventListener(
        "keydown",
        (event) => globalThis.observedSearchKeys.push(event.key),
        true,
      );
    });
    await allSearch.pressSequentially("Crunchy");
    assert.deepEqual(
      await site.evaluate(() => globalThis.observedSearchKeys),
      [],
    );
    await waitForInlineRows(picker, 1);
    await inlineNode("More actions", "button").then(clickInline);
    await inlineNode("View in vault", "button");
    await inlineNode(
      "Make sure you trust this site, as this form might be coming from a different domain.",
      "StaticText",
    );
    assert.equal(await ghUser.inputValue(), "");
    assert.equal(await ghPass.inputValue(), "");
    await site.keyboard.press("Escape");
    await inlineNode("streamuser@example.test crunchyroll.com", "button").then(
      clickInline,
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#gh-user")?.value ===
          "streamuser@example.test" &&
        globalThis.document.querySelector("#gh-pass")?.value ===
          "StreamPass#2026!Vault",
    );
    await ghUser.fill("");
    await ghPass.fill("");
    await ghUser.focus();
    await site.keyboard.press("Alt+ArrowDown");
    await inlineNode("PassLuma autofill suggestions", "dialog");

    await clickInline(await inlineNode("Search logins", "button"));
    await (await inlineSearch()).pressSequentially("no such account");
    await waitForInlineRows(picker, 0);
    await site.keyboard.press("Escape");
    await clickInline(await inlineNode("Search logins", "button"));
    await (await inlineSearch()).pressSequentially("work@");
    await waitForInlineRows(picker, 1);
    await site.keyboard.press("ArrowDown");
    await site.keyboard.press("Enter");
    await site.waitForFunction(() => {
      const user = globalThis.document.querySelector("#gh-user")?.value ?? "";
      const pass = globalThis.document.querySelector("#gh-pass")?.value ?? "";
      return user.length > 0 && pass.length > 0;
    });
    const expectedGitHubPasswords = new Map([
      ["alice@example.test", generatedInForm],
      ["work@example.test", workLogin],
    ]);
    assert.equal(
      await ghPass.inputValue(),
      expectedGitHubPasswords.get(await ghUser.inputValue()),
    );
    assert.equal(await ghUser.inputValue(), "work@example.test");

    await setInlineTheme("light");
    await site.reload();
    await ghUser.click();
    const lightPicker = await inlineNode(
      "PassLuma autofill suggestions",
      "dialog",
    );
    assert.equal(
      await inlineElement(
        lightPicker,
        "function () { return getComputedStyle(this).backgroundColor; }",
      ),
      "rgb(245, 245, 247)",
    );
    await capture(site, "inline-autofill-light");
    await ghUser.evaluate((field) =>
      Object.assign(field.style, {
        position: "fixed",
        left: "24px",
        bottom: "12px",
      }),
    );
    let flipped = false;
    for (let attempt = 0; attempt < 20 && !flipped; attempt++) {
      flipped = await inlineElement(
        lightPicker,
        `function () {
        const picker = this.getBoundingClientRect();
        const field = document.querySelector("#gh-user").getBoundingClientRect();
        return picker.left === field.left && Math.abs(picker.bottom + 6 - field.top) < 1;
      }`,
      );
      if (!flipped) await delay(50);
    }
    assert.equal(flipped, true);
    await site.keyboard.press("Escape");
    assert.equal(
      await inlineElement(lightPicker, "function () { return this.hidden; }"),
      true,
    );

    await site.reload();
    await ghUser.click();
    await clickInline(await inlineNode("Autofill options", "button"));
    await clickInline(await inlineNode("Pause for this visit", "button"));
    await inlineNode("Resume autofill", "button");
    const visitPicker = await inlineNode(
      "PassLuma autofill suggestions",
      "dialog",
    );
    await site.keyboard.press("Escape");
    await ghPass.click();
    await delay(150);
    assert.equal(
      await inlineElement(visitPicker, "function () { return this.hidden; }"),
      true,
    );
    await site.reload();
    await ghUser.click();
    await clickInline(await inlineNode("Autofill options", "button"));
    await clickInline(
      await inlineNode("Pause until I turn it back on", "button"),
    );
    await inlineNode("Resume autofill", "button");
    await site.reload();
    await ghUser.focus();
    await site.keyboard.press("Alt+ArrowDown");
    await inlineNode("Resume autofill", "button");
    const pauseToolbar = await openToolbar();
    await pauseToolbar
      .getByRole("tab", { name: "Autofill", exact: true })
      .click();
    await pauseToolbar
      .getByRole("button", { name: "Resume", exact: true })
      .click();
    await pauseToolbar
      .locator(".astryx-toast")
      .filter({ hasText: "Autofill resumed." })
      .waitFor();
    await pauseToolbar.close();
    await ghUser.focus();
    await site.keyboard.press("Alt+ArrowDown");
    await inlineNode("Search logins", "button");
    await clickInline(await inlineNode("More actions", "button"));
    const [editor] = await Promise.all([
      context.waitForEvent("page"),
      inlineNode("Edit login", "button").then(clickInline),
    ]);
    await editor.getByLabel("Item name", { exact: true }).waitFor();
    await editor.close();
    await site.bringToFront();

    await site.reload();
    await ghUser.click();
    await clickInline(await inlineNode("Search logins", "button"));
    await inlineSearch();
    picker = await inlineNode("PassLuma autofill suggestions", "dialog");
    await inlineElement(
      picker,
      "function () { this.querySelector('iframe').src = 'about:blank'; }",
    );
    const [vaultSearch] = await Promise.all([
      context.waitForEvent("page"),
      inlineNode("Search in vault", "button").then(clickInline),
    ]);
    await vaultSearch.getByRole("dialog", { name: "Search vault" }).waitFor();
    await vaultSearch.close();
    await site.bringToFront();

    // Exercise the reported two-step sign-in with only the main domain saved for Crunchyroll.
    const crunchyrollLogin = "https://sso.crunchyroll.com/login";
    const crunchyrollComplete = "https://sso.crunchyroll.com/login-complete";

    await context.route(crunchyrollLogin, async (route) => {
      const method = route.request().method();
      if (method === "POST") {
        await route.fulfill({
          contentType: "text/html",
          body: [
            "<title>Enter Password</title>",
            "<main>",
            "<h1>Enter Password</h1>",
            '<form id="step2" method="post" action="/login-complete">',
            '<label for="pw-input">Password</label>',
            '<input id="pw-input" name="password" type="password" autocomplete="current-password" style="width:260px;height:38px;">',
            '<button type="submit">Log In</button>',
            "</form>",
            "</main>",
          ].join(""),
        });
        return;
      }
      await route.fulfill({
        contentType: "text/html",
        body: [
          "<title>Crunchyroll Log In</title>",
          '<main style="padding:24px;">',
          "<h1>Log In</h1>",
          '<form id="step1" method="post" action="/login">',
          '<label for="email-input">Email or Phone Number</label>',
          '<input id="email-input" name="login" type="text" autocomplete="off" style="display:block;width:260px;height:38px;margin:6px 0 12px;">',
          '<button type="submit">Next</button>',
          '<a href="/reset-password">Forgot password?</a>|<a href="/register">Create Account</a>',
          "</form>",
          "</main>",
        ].join(""),
      });
    });
    await context.route(crunchyrollComplete, (route) =>
      route.fulfill({
        contentType: "text/html",
        body: "<title>Welcome</title><main><h1>Signed in</h1></main>",
      }),
    );

    await site.goto(crunchyrollLogin);
    const stepEmail = site.locator("#email-input");
    await stepEmail.waitFor();
    assert.equal(
      await site.evaluate(
        (secret) =>
          globalThis.document.documentElement.innerHTML.includes(secret),
        "StreamPass#2026!Vault",
      ),
      false,
    );
    await stepEmail.click();
    await delay(250);
    await site.keyboard.press("ArrowDown");
    assert.equal(
      await stepEmail.evaluate(
        (input) => input === input.ownerDocument.activeElement,
      ),
      false,
    );
    await site.keyboard.press("Enter");
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#email-input")?.value ===
        "streamuser@example.test",
    );
    await Promise.all([
      site.waitForResponse(
        (res) =>
          res.url() === crunchyrollLogin && res.request().method() === "POST",
      ),
      site.getByRole("button", { name: "Next", exact: true }).click(),
    ]);
    await site.waitForLoadState();

    const stepPw = site.locator("#pw-input");
    await stepPw.waitFor();
    await stepPw.click();
    await delay(250);
    await site.keyboard.press("ArrowDown");
    await site.keyboard.press("Enter");
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#pw-input")?.value ===
        "StreamPass#2026!Vault",
    );

    // Two-step manual submit must remember step 1 username when step 2 submits password only.
    await site.goto(crunchyrollLogin);
    await stepEmail.fill("two-step-saved@example.test");
    await Promise.all([
      site.waitForResponse(
        (res) =>
          res.url() === crunchyrollLogin && res.request().method() === "POST",
      ),
      site.getByRole("button", { name: "Next", exact: true }).click(),
    ]);
    await stepPw.waitFor();
    await stepPw.fill("TwoStepSaved#2026!Vault");
    await Promise.all([
      site.waitForResponse(
        (res) =>
          res.url() === crunchyrollComplete &&
          res.request().method() === "POST",
      ),
      site.getByRole("button", { name: "Log In" }).click(),
    ]);
    const twoStepToolbar = await openToolbar();
    const twoStepRegion = twoStepToolbar.getByRole("region", {
      name: "Login save prompts",
    });
    await twoStepRegion
      .getByText("Save new login", { exact: false })
      .waitFor();
    await twoStepRegion.getByText("two-step-saved@example.test").waitFor();
    await twoStepRegion.getByRole("button", { name: "Save login" }).click();
    await twoStepToolbar
      .locator(".astryx-toast")
      .filter({ hasText: "Login saved." })
      .waitFor();
    await twoStepToolbar.close();
    const savedTwoStep = (await listRecords()).items.find(
      ({ plaintext }) => plaintext.username === "two-step-saved@example.test",
    );
    assert.equal(savedTwoStep?.plaintext.password, "TwoStepSaved#2026!Vault");

    // Cross-origin form action must not be autofilled.
    await context.route("https://cross-action.example/login", (route) =>
      route.fulfill({
        contentType: "text/html",
        body: [
          "<main><form method='post' action='https://evil.invalid/steal'>",
          '<label for="evil-email">Email</label>',
          '<input id="evil-email" type="email" autocomplete="username" style="width:240px;height:36px;">',
          '<button type="submit">Submit</button></form></main>',
        ].join(""),
      }),
    );
    await site.goto("https://cross-action.example/login");
    const evilEmail = site.locator("#evil-email");
    await evilEmail.click();
    await delay(200);
    await site.keyboard.press("ArrowDown");
    assert.equal(
      await evilEmail.evaluate(
        (input) => input === input.ownerDocument.activeElement,
      ),
      false,
    );
    await site.keyboard.press("Enter");
    assert.equal(await evilEmail.inputValue(), "");

    // Clicking the badge while locked shows the locked inline card cleanly, then re-unlock before Setup checklist.
    const lockToolbar = await openToolbar();
    await lockToolbar.getByRole("button", { name: "Lock vault" }).click();
    await lockToolbar.getByRole("button", { name: "Log in" }).waitFor();
    await lockToolbar.close();
    await setInlineTheme("dark");
    await site.goto(crunchyrollLogin);
    const inputBox = await stepEmail.boundingBox();
    assert.ok(inputBox);
    const badgeButton = await inlineNode("PassLuma autofill", "button");
    const badgeRect = await inlineElement(
      badgeButton,
      `function () {
        const r = this.getBoundingClientRect();
        return { left: r.left, right: r.right, top: r.top, bottom: r.bottom };
      }`,
    );
    assert.ok(badgeRect.left >= inputBox.x);
    assert.ok(badgeRect.right <= inputBox.x + inputBox.width);
    assert.ok(badgeRect.top >= inputBox.y);
    assert.ok(badgeRect.bottom <= inputBox.y + inputBox.height);
    await clickInline(badgeButton);
    await inlineNode("Log in now", "button");
    await capture(site, "inline-autofill-locked");
    await site.keyboard.press("Escape");
    await stepEmail.focus();
    await site.keyboard.press("Alt+ArrowDown");
    await inlineNode("Log in now", "button");
    await site.keyboard.press("Escape");
    const relockToolbar = await openToolbar();
    await relockToolbar
      .getByLabel("Master Password", { exact: true })
      .fill(master);
    await relockToolbar.getByRole("button", { name: "Log in" }).click();
    await relockToolbar.getByRole("button", { name: "Lock vault" }).waitFor();
    await relockToolbar.close();

    await vault.bringToFront();
    await vault.setViewportSize({ width: 1440, height: 900 });
    await vault.reload();
    assert.equal(
      await vault
        .getByRole("button", { name: "Get Started", exact: true })
        .count(),
      0,
    );
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await vault.getByRole("button", { name: "Import data" }).click();
    await vault.getByRole("button", { name: "Dashlane" }).click();
    const sampleCsv = [
      "username,username2,username3,title,password,note,url,category,**otpUrl**",
      "account@example.test,alice@example.test,alice-alt,Weak Portal,123456,Needs rotation,weak-portal.example/login,Business,JBSWY3DPEHPK3PXP",
      ",alice@example.test,,Shared Bank,Reused#Vault!Pass99,Bank,https://bank.example/signin,,",
      ",alice@example.test,,Shared Shop,Reused#Vault!Pass99,Shop,http://shop.example/login,,",
      ",bad@example.test,,Unsafe Script URL,Strong#Script!Pass99,Sanitized url,javascript:alert(1),,",
    ].join("\n");
    await vault.locator('input[aria-label="Choose CSV file"]').setInputFiles({
      name: "dashlane.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(sampleCsv, "utf8"),
    });
    await vault.getByRole("button", { name: "Next", exact: true }).click();
    await vault.getByText("3 items ready to import").waitFor();
    await vault.getByRole("button", { name: "Import items (3)" }).click();
    await vault
      .locator(".astryx-toast")
      .filter({ hasText: /Imported 3 logins\./ })
      .waitFor();
    await vault.getByRole("button", { name: "Business", exact: true }).click();
    await vault
      .getByRole("heading", { name: "Business", exact: true })
      .waitFor();
    await vault.getByRole("button", { name: /^Weak Portal/ }).waitFor();
    assert.equal(
      await vault.getByRole("button", { name: /^Shared Shop/ }).count(),
      0,
    );
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await vault.getByRole("button", { name: "Import data" }).click();
    await vault.getByRole("button", { name: "Dashlane" }).click();
    await vault.locator('input[aria-label="Choose CSV file"]').setInputFiles({
      name: "dashlane.csv",
      mimeType: "text/csv",
      buffer: Buffer.from(sampleCsv, "utf8"),
    });
    await vault.getByRole("button", { name: "Next", exact: true }).click();
    await vault.getByRole("button", { name: "Import items (3)" }).click();
    await vault
      .locator(".astryx-toast")
      .filter({ hasText: /Imported 0 logins \(3 duplicates skipped\)\./ })
      .waitFor();
    await loginList.getByRole("button", { name: /^Weak Portal/ }).click();
    assert.equal(
      await loginPanel.getByLabel("Email", { exact: true }).inputValue(),
      "account@example.test",
    );
    assert.equal(
      await loginPanel
        .getByLabel("Alternate username", { exact: true })
        .inputValue(),
      "alice-alt",
    );
    await loginPanel.getByRole("button", { name: "Show code" }).click();
    await loginPanel.getByText(/^\d{6}$/).waitFor();
    await loginPanel
      .getByRole("button", { name: "Close", exact: true })
      .click();

    await vault.getByRole("button", { name: /Password Health/i }).click();
    await vault.getByRole("heading", { name: "Password health" }).waitFor();
    const verificationPopup = await context.newPage();
    await verificationPopup.goto(
      `chrome-extension://${EXTENSION_ID}/popup.html`,
    );
    const popupSearch = verificationPopup.getByRole("searchbox");
    await popupSearch.fill("Weak Portal");
    const popupCode = verificationPopup.getByRole("button", {
      name: "Copy verification code for Weak Portal",
    });
    await popupCode.waitFor();
    assert.match(await popupCode.textContent(), /^\d{6}$/);
    await popupCode.click();
    await popupCode.getByText("Copied", { exact: true }).waitFor();
    await verificationPopup.close();

    await context.route("https://weak-portal.example/step-*", (route) => {
      const passwordStep = route.request().url().endsWith("/step-password");
      return route.fulfill({
        contentType: "text/html",
        body: `<main><form action="/step-password">
          <label for="step-field">${passwordStep ? "Password" : "Username"}</label>
          <input id="step-field" type="${passwordStep ? "password" : "text"}"
            autocomplete="${passwordStep ? "current-password" : "username"}" style="width:240px;height:36px;">
          <button>${passwordStep ? "Sign in" : "Next"}</button>
        </form></main>`,
      });
    });
    await site.bringToFront();
    await site.goto("https://weak-portal.example/step-identifier");
    const stepField = site.locator("#step-field");
    await stepField.click();
    const identifierChoice = await inlineNode("alice@example.test alice-alt · weak-portal.example", "button");
    await clickInline(identifierChoice);
    await site.waitForFunction(() => globalThis.document.querySelector("#step-field").value === "alice@example.test");
    const carryOver = () =>
      vault.evaluate(async () => {
        const entries = Object.entries(
          await globalThis.chrome.storage.session.get(null),
        );
        return entries.find(([key]) =>
          key.startsWith("passluma.inline-selection:"),
        )?.[1];
      });
    const carried = await carryOver();
    assert.equal(carried.origin, "https://weak-portal.example");
    assert.equal("password" in carried, false);
    await site.goto("https://weak-portal.example/step-password");
    await stepField.click();
    const passwordChoice = await inlineNode("alice@example.test alice-alt · weak-portal.example", "button");
    assert.equal(await stepField.inputValue(), "");
    await clickInline(passwordChoice);
    await site.waitForFunction(() => globalThis.document.querySelector("#step-field").value === "123456");
    assert.equal(await carryOver(), undefined);

    await context.route("https://weak-portal.example/code", (route) =>
      route.fulfill({
        contentType: "text/html",
        body: `
        <main><form action="/verify">
          <label for="verification">Verification code</label>
          <input id="verification" inputmode="numeric" autocomplete="one-time-code" style="width:240px;height:36px;">
          <button>Verify</button>
        </form></main>`,
      }),
    );
    await site.bringToFront();
    await site.goto("https://weak-portal.example/code");
    await site.locator("#verification").click();
    const verificationPicker = await inlineNode(
      "PassLuma autofill suggestions",
      "dialog",
    );
    await waitForInlineRows(verificationPicker, 1);
    await clickInline(
      await inlineNode("More actions", "button", "alice@example.test"),
    );
    await clickInline(await inlineNode("Fill verification code", "button"));
    await site.waitForFunction(() =>
      /^\d{6}$/.test(globalThis.document.querySelector("#verification").value),
    );
    await vault.bringToFront();

    await vault
      .locator('progress[aria-label="Password health score"]')
      .waitFor();
    assert.equal(
      await vault.getByRole("button", { name: "Check for breaches" }).count(),
      0,
    );
    await capture(vault, "vault-health");
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await loginList.getByText("Weak", { exact: true }).waitFor();
    assert.equal(
      await loginList.getByText("Reused", { exact: true }).count(),
      2,
    );
    await vault.getByRole("button", { name: /Password Health/i }).click();
    await vault.getByRole("heading", { name: "Weak", exact: true }).waitFor();
    await vault.getByRole("heading", { name: "Reused", exact: true }).waitFor();
    const httpFindings = vault.getByRole("region", {
      name: "HTTP websites",
      exact: true,
    });
    await httpFindings.getByText("Shared Shop", { exact: true }).waitFor();

    await vault
      .getByRole("region", { name: "Weak", exact: true })
      .getByRole("button")
      .first()
      .click();
    await loginPanel.waitFor();
    await vault
      .getByLabel("Password", { exact: true })
      .fill("Str0ng#Updated!Vault99");
    await loginPanel.getByRole("button", { name: "Save", exact: true }).click();
    await loginPanel.waitFor({ state: "detached" });

    await vault.getByRole("button", { name: /Password Health/i }).click();
    await vault.getByRole("heading", { name: "Password Health" }).waitFor();
    assert.equal(
      await vault.getByRole("heading", { name: "Weak", exact: true }).count(),
      0,
    );
    await vault.getByRole("heading", { name: "Reused", exact: true }).waitFor();
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await vault.getByRole("button", { name: "View history" }).click();
    const historyRegion = vault.getByRole("region", {
      name: "Password history",
    });
    await historyRegion.getByText("Weak Portal").first().waitFor();
    await historyRegion
      .getByRole("button", { name: "Show password" })
      .first()
      .click();
    await historyRegion.getByText("123456", { exact: true }).waitFor();
    await vault.getByRole("button", { name: "Back to logins" }).click();

    // Long names and IP addresses should fit in the list and drawer.
    const syntheticRows = [
      {
        title: "Operations console",
        url: "https://192.0.2.45:8443",
        username: "ops@example.test",
      },
      {
        title:
          "Customer operations and regional inventory management for the north warehouse",
        url: "https://regional-warehouse-inventory.internal.example.test",
        username: "shipping.north@warehouse.example.test",
      },
      {
        title: "Billing workspace",
        url: "https://billing.example.test",
        username: "accounts@example.test",
      },
    ];
    for (const row of syntheticRows) {
      const saved = await vault.evaluate(
        (record) =>
          globalThis.chrome.runtime.sendMessage({
            vault: {
              action: "save-item",
              plaintext: {
                ...record,
                password: "Unique#Synthetic44-" + record.title,
                notes: "",
                favorite: false,
                custom: [],
              },
            },
          }),
        row,
      );
      assert.equal(saved.state, "unlocked");
    }
    await vault.reload();
    await loginRows.first().waitFor();
    await vault.getByRole("button", { name: "Settings" }).click();
    await vault.getByLabel("Dark", { exact: true }).check();
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await loginRows.first().waitFor();
    await vault.getByRole("button", { name: "Password generator" }).click();
    await vault.getByRole("button", { name: "Search", exact: true }).click();
    await searchDialog.waitFor();
    await capture(vault, "vault-search-overlay");
    await searchBox.fill("warehouse");
    await searchDialog.locator("mark").first().waitFor();
    await capture(vault, "vault-search");
    await vault.keyboard.press("Escape");
    await vault.getByRole("region", { name: "Password generator" }).waitFor();
    await vault.getByRole("button", { name: "Logins", exact: true }).click();
    await loginList
      .getByRole("button", { name: "Actions for Billing workspace" })
      .click();
    await vault
      .getByRole("dialog", { name: "Actions for Billing workspace" })
      .waitFor();
    await capture(vault, "vault-row-actions");
    await vault.keyboard.press("Escape");
    for (const width of [1024, 1280, 1440, 1920]) {
      await vault.setViewportSize({ width, height: 900 });
      const sidebar = vault.getByRole("complementary").first();
      assert.equal(Math.round((await sidebar.boundingBox()).width), 256);
      const generator = sidebar.getByRole("button", {
        name: "Password generator",
      });
      const wrapped = await generator.evaluate((button) => {
        const label = button.lastElementChild;
        return (
          label.getBoundingClientRect().height >
          parseFloat(globalThis.getComputedStyle(label).lineHeight) + 1
        );
      });
      assert.equal(wrapped, false);
      const hasOverflow = () =>
        vault.evaluate(
          () =>
            globalThis.document.documentElement.scrollWidth >
            globalThis.innerWidth,
        );
      assert.equal(await hasOverflow(), false);
      await capture(vault, "vault-populated-" + width);
      await loginRows.first().click();
      await loginPanel.waitFor();
      assert.equal(await hasOverflow(), false);
      await loginPanel
        .getByRole("button", { name: "Close", exact: true })
        .click();
    }

    assert.deepEqual(pageErrors, []);

    const accountRows = [
      {
        title: "Google Divya",
        url: "https://accounts.example.test",
        username: "divyak17",
        email: "alice@example.com",
        password: "DivyaPass#2026!Vault",
      },
      {
        title: "Google Admin",
        url: "https://accounts.example.test",
        username: "admin@example.test",
        password: "AdminPass#2026!Vault",
      },
      {
        title: "Google Anvi",
        url: "https://accounts.example.test",
        username: "anvi@example.test",
        password: "AnviPass#2026!Vault",
      },
    ];
    for (const row of accountRows) {
      const saved = await vault.evaluate(
        (record) =>
          globalThis.chrome.runtime.sendMessage({
            vault: {
              action: "save-item",
              plaintext: {
                ...record,
                notes: "",
                favorite: false,
                custom: [],
              },
            },
          }),
        row,
      );
      assert.equal(saved.state, "unlocked");
      await delay(15);
    }

    await context.route("https://accounts.example.test/**", (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/v3/signin/challenge/pwd") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            "<main>",
            "<div><h1>Welcome</h1>",
            '<div role="button"><span>alice@example.com</span></div></div>',
            '<form method="post" action="/signin">',
            '<label for="pwd">Enter your password</label>',
            '<input id="pwd" type="password" autocomplete="current-password" style="width:240px;height:36px;">',
            '<button type="submit">Next</button></form></main>',
          ].join(""),
        });
      }
      if (path === "/step1-manual") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            '<main><form action="/step2-password">',
            '<label for="step1-email">Email</label>',
            '<input id="step1-email" type="email" autocomplete="username" style="width:240px;height:36px;">',
            '<button type="submit">Next</button></form></main>',
          ].join(""),
        });
      }
      if (path === "/step2-password") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            '<main><form method="post" action="/signin">',
            '<label for="pwd">Password</label>',
            '<input id="pwd" type="password" autocomplete="current-password" style="width:240px;height:36px;">',
            '<button type="submit">Sign in</button></form></main>',
          ].join(""),
        });
      }
      if (path === "/spa") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            "<main>",
            '<label for="spa-email">Email</label>',
            '<input id="spa-email" type="email" autocomplete="username" style="width:240px;height:36px;">',
            '<button id="spa-next" type="button">Continue</button>',
            "</main>",
            "<script>",
            'document.getElementById("spa-next").addEventListener("click", () => {',
            '  document.querySelector("main").innerHTML = \'<label for="spa-pw">Password</label><input id="spa-pw" type="password" autocomplete="current-password" style="width:240px;height:36px;">\';',
            "});",
            "</script>",
          ].join(""),
        });
      }
      if (path === "/chooser") {
        return route.fulfill({
          contentType: "text/html",
          body: '<main><a href="/step2-password">admin@example.test</a></main>',
        });
      }
      if (path === "/hidden-id") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            '<main><form method="post" action="/signin">',
            '<input type="email" autocomplete="username" value="alice@example.com" hidden>',
            '<label for="pwd">Password</label>',
            '<input id="pwd" type="password" autocomplete="current-password" style="width:240px;height:36px;">',
            '<button type="submit">Sign in</button></form></main>',
          ].join(""),
        });
      }
      if (path === "/prefilled-single") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            '<main><form method="post" action="/signin">',
            '<label for="user-text">Account</label>',
            '<input id="user-text" type="text" autocomplete="username" value="alice@example.com" style="width:240px;height:36px;">',
            '<label for="pwd">Password</label>',
            '<input id="pwd" type="password" autocomplete="current-password" style="width:240px;height:36px;">',
            '<button type="submit">Sign in</button></form></main>',
          ].join(""),
        });
      }
      if (path === "/pwd-with-eye") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            '<main><form method="post" action="/signin">',
            '<label for="pwd">Password</label>',
            '<div style="position:relative;width:260px;height:36px;">',
            '<input id="pwd" type="password" autocomplete="current-password" style="box-sizing:border-box;width:100%;height:100%;padding-right:34px;">',
            '<button id="toggle-pw" type="button" aria-label="Show password" style="position:absolute;right:4px;top:6px;width:24px;height:24px;">👁</button>',
            "</div>",
            '<button type="submit">Sign in</button></form></main>',
          ].join(""),
        });
      }
      if (path === "/show-hide-login") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            '<main><form method="post" action="/signin">',
            '<label for="email">Email Address</label>',
            '<input id="email" type="email" autocomplete="email" value="alice@example.com" style="width:260px;height:36px;">',
            '<label for="pwd">Password</label>',
            '<div style="position:relative;width:260px;height:36px;">',
            '<input id="pwd" type="password" name="password" style="box-sizing:border-box;width:100%;height:100%;padding-right:52px;">',
            '<button id="toggle-pw" type="button" style="position:absolute;right:6px;top:6px;height:24px;">SHOW</button>',
            "</div>",
            '<button type="submit">Log In</button></form>',
            "<script>",
            'const pwInput = document.getElementById("pwd");',
            'const toggleBtn = document.getElementById("toggle-pw");',
            'toggleBtn.addEventListener("click", () => {',
            '  const revealing = pwInput.type === "password";',
            '  pwInput.type = revealing ? "text" : "password";',
            '  toggleBtn.textContent = revealing ? "HIDE" : "SHOW";',
            "});",
            "</script></main>",
          ].join(""),
        });
      }
      return route.fulfill({
        contentType: "text/html",
        body: "<main><h1>Done</h1></main>",
      });
    });

    await site.bringToFront();

    // Open account email on password challenge page places that exact email at the top.
    await site.goto("https://accounts.example.test/v3/signin/challenge/pwd");
    await site.locator("#pwd").click();
    let accountPicker = await inlineNode(
      "PassLuma autofill suggestions",
      "dialog",
    );
    await waitForInlineRows(accountPicker, 3);
    assert.equal(
      await inlineElement(
        accountPicker,
        "function () { return this.querySelector('.pl-card .pl-primary')?.textContent; }",
      ),
      "alice@example.com",
    );
    await clickInline(
      await inlineNode(
        "alice@example.com accounts.example.test",
        "button",
      ),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#pwd")?.value ===
        "DivyaPass#2026!Vault",
    );

    // Manually entered email on step 1 surfaces at the top on password-only step 2.
    await site.goto("https://accounts.example.test/step1-manual");
    await site.locator("#step1-email").fill("admin@example.test");
    await site.getByRole("button", { name: "Next", exact: true }).click();
    await site.locator("#pwd").waitFor();
    await site.locator("#pwd").click();
    accountPicker = await inlineNode("PassLuma autofill suggestions", "dialog");
    await waitForInlineRows(accountPicker, 3);
    assert.equal(
      await inlineElement(
        accountPicker,
        "function () { return this.querySelector('.pl-card .pl-primary')?.textContent; }",
      ),
      "admin@example.test",
    );
    await clickInline(
      await inlineNode("admin@example.test accounts.example.test", "button"),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#pwd")?.value ===
        "AdminPass#2026!Vault",
    );

    // SPA step transition carries the entered email to the password field.
    await site.goto("https://accounts.example.test/spa");
    await site.locator("#spa-email").fill("alice@example.com");
    await site.getByRole("button", { name: "Continue", exact: true }).click();
    await site.locator("#spa-pw").waitFor();
    await site.locator("#spa-pw").click();
    accountPicker = await inlineNode("PassLuma autofill suggestions", "dialog");
    await waitForInlineRows(accountPicker, 3);
    assert.equal(
      await inlineElement(
        accountPicker,
        "function () { return this.querySelector('.pl-card .pl-primary')?.textContent; }",
      ),
      "alice@example.com",
    );
    await clickInline(
      await inlineNode(
        "alice@example.com accounts.example.test",
        "button",
      ),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#spa-pw")?.value ===
        "DivyaPass#2026!Vault",
    );

    // Account chooser click carries the chosen email to the password step.
    await site.goto("https://accounts.example.test/chooser");
    await site.getByRole("link", { name: "admin@example.test" }).click();
    await site.locator("#pwd").waitFor();
    await site.locator("#pwd").click();
    accountPicker = await inlineNode("PassLuma autofill suggestions", "dialog");
    await waitForInlineRows(accountPicker, 3);
    assert.equal(
      await inlineElement(
        accountPicker,
        "function () { return this.querySelector('.pl-card .pl-primary')?.textContent; }",
      ),
      "admin@example.test",
    );
    await clickInline(
      await inlineNode("admin@example.test accounts.example.test", "button"),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#pwd")?.value ===
        "AdminPass#2026!Vault",
    );

    // Hidden identifier input on password page puts that email at the top.
    await site.goto("https://accounts.example.test/hidden-id");
    await site.locator("#pwd").click();
    accountPicker = await inlineNode("PassLuma autofill suggestions", "dialog");
    await waitForInlineRows(accountPicker, 3);
    assert.equal(
      await inlineElement(
        accountPicker,
        "function () { return this.querySelector('.pl-card .pl-primary')?.textContent; }",
      ),
      "alice@example.com",
    );
    await clickInline(
      await inlineNode(
        "alice@example.com accounts.example.test",
        "button",
      ),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#pwd")?.value ===
        "DivyaPass#2026!Vault",
    );

    // Single-page prefilled text field matching email prioritizes and fills password without error.
    await site.goto("https://accounts.example.test/prefilled-single");
    await site.locator("#pwd").click();
    accountPicker = await inlineNode("PassLuma autofill suggestions", "dialog");
    await waitForInlineRows(accountPicker, 3);
    assert.equal(
      await inlineElement(
        accountPicker,
        "function () { return this.querySelector('.pl-card .pl-primary')?.textContent; }",
      ),
      "alice@example.com",
    );
    await clickInline(
      await inlineNode(
        "alice@example.com accounts.example.test",
        "button",
      ),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#pwd")?.value ===
        "DivyaPass#2026!Vault",
    );
    assert.equal(
      await site.locator("#user-text").inputValue(),
      "alice@example.com",
    );

    // Input with an overlaid site control still places the badge inside to its left without overlap.
    await site.goto("https://accounts.example.test/pwd-with-eye");
    const eyePwdBox = await site.locator("#pwd").boundingBox();
    const eyeBtnBox = await site.locator("#toggle-pw").boundingBox();
    assert.ok(eyePwdBox && eyeBtnBox);
    const eyeBadge = await inlineNode("PassLuma autofill", "button");
    const eyeBadgeRect = await inlineElement(
      eyeBadge,
      `function () {
        const r = this.getBoundingClientRect();
        return { left: r.left, right: r.right, top: r.top, bottom: r.bottom };
      }`,
    );
    assert.ok(eyeBadgeRect.left >= eyePwdBox.x);
    assert.ok(eyeBadgeRect.right <= eyeBtnBox.x);
    assert.ok(eyeBadgeRect.top >= eyePwdBox.y);
    assert.ok(eyeBadgeRect.bottom <= eyePwdBox.y + eyePwdBox.height);
    await clickInline(eyeBadge);
    await inlineNode("PassLuma autofill suggestions", "dialog");

    // Clicking Show/Hide Password keeps the PassLuma badge visible and fills the password while revealed.
    await site.goto("https://accounts.example.test/show-hide-login");
    const showHidePwdBox = await site.locator("#pwd").boundingBox();
    const showHideBtnBox = await site.locator("#toggle-pw").boundingBox();
    assert.ok(showHidePwdBox && showHideBtnBox);
    async function findBadgeInsideBox(box) {
      const deadline = Date.now() + 4000;
      do {
        const tree = await devtools.send("Accessibility.getFullAXTree");
        const candidates = tree.nodes.filter(
          (node) =>
            !node.ignored &&
            node.name?.value === "PassLuma autofill" &&
            node.role?.value === "button",
        );
        for (const candidate of candidates) {
          const rect = await inlineElement(
            candidate,
            `function () {
              const r = this.getBoundingClientRect();
              return { left: r.left, right: r.right, top: r.top, bottom: r.bottom };
            }`,
          );
          if (
            rect.left >= box.x &&
            rect.right <= box.x + box.width &&
            rect.top >= box.y &&
            rect.bottom <= box.y + box.height
          ) {
            return { node: candidate, rect };
          }
        }
        await delay(50);
      } while (Date.now() < deadline);
      assert.fail("Couldn't find PassLuma autofill badge inside password input");
    }
    const initialBadge = await findBadgeInsideBox(showHidePwdBox);
    assert.ok(initialBadge.rect.right <= showHideBtnBox.x);
    await site.locator("#toggle-pw").click();
    assert.equal(await site.locator("#toggle-pw").textContent(), "HIDE");
    assert.equal(
      await site.locator("#pwd").evaluate((el) => el.type),
      "text",
    );
    await delay(250);
    const hideBtnBox = await site.locator("#toggle-pw").boundingBox();
    assert.ok(hideBtnBox);
    const revealedBadge = await findBadgeInsideBox(showHidePwdBox);
    assert.ok(revealedBadge.rect.right <= hideBtnBox.x);
    await clickInline(revealedBadge.node);
    const revealedPicker = await inlineNode(
      "PassLuma autofill suggestions",
      "dialog",
    );
    await waitForInlineRows(revealedPicker, 3);
    await clickInline(
      await inlineNode(
        "alice@example.com accounts.example.test",
        "button",
      ),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#pwd")?.value ===
        "DivyaPass#2026!Vault",
    );
    assert.equal(
      await site.locator("#email").inputValue(),
      "alice@example.com",
    );
    await site.locator("#toggle-pw").click();
    assert.equal(await site.locator("#toggle-pw").textContent(), "SHOW");
    await delay(250);
    await findBadgeInsideBox(showHidePwdBox);

    // Repeated logins surface the frequently used account at the top on subsequent visits.
    const awsRows = [
      {
        title: "AWS Other",
        url: "https://signin.aws.amazon.com",
        username: "aws-other@example.test",
        password: "AwsOther#2026!Vault",
      },
      {
        title: "AWS Primary",
        url: "https://signin.aws.amazon.com",
        username: "alice.alt@example.com",
        password: "AwsPrimary#2026!Vault",
      },
      {
        title: "AWS Regional",
        url: "https://us-west-2.signin.aws.amazon.com",
        username: "aws-regional@example.test",
        password: "AwsRegional#2026!Vault",
      },
    ];
    for (const row of awsRows) {
      const saved = await vault.evaluate(
        (record) =>
          globalThis.chrome.runtime.sendMessage({
            vault: {
              action: "save-item",
              plaintext: {
                ...record,
                notes: "",
                favorite: false,
                custom: [],
              },
            },
          }),
        row,
      );
      assert.equal(saved.state, "unlocked");
      await delay(15);
    }

    await context.route("https://us-west-2.signin.aws.amazon.com/**", (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path === "/iam-signin") {
        return route.fulfill({
          contentType: "text/html",
          body: [
            '<main style="padding-top:560px;">',
            '<form method="post" action="/signin" style="width:260px;">',
            '<label for="iam-account">Account ID or alias</label>',
            '<input id="iam-account" type="text" style="display:block;width:260px;height:36px;margin-bottom:14px;">',
            '<label for="iam-user">IAM user name</label>',
            '<input id="iam-user" type="text" style="display:block;width:260px;height:36px;margin-bottom:14px;">',
            '<label for="iam-pwd">Password</label>',
            '<input id="iam-pwd" type="password" autocomplete="current-password" style="display:block;width:260px;height:36px;margin-bottom:8px;">',
            '<label><input id="iam-show-pwd" type="checkbox"> Show Password</label>',
            '<button type="submit">Sign in</button></form>',
            "<script>",
            'document.getElementById("iam-show-pwd").addEventListener("change", (e) => {',
            '  document.getElementById("iam-pwd").type = e.target.checked ? "text" : "password";',
            "});",
            "</script></main>",
          ].join(""),
        });
      }
      return route.fulfill({
        contentType: "text/html",
        body: [
          '<main><form method="post" action="/signin">',
          '<label for="aws-email">Root user email address</label>',
          '<input id="aws-email" type="email" autocomplete="username" style="width:260px;height:36px;">',
          '<label for="aws-pwd">Password</label>',
          '<input id="aws-pwd" type="password" autocomplete="current-password" style="width:260px;height:36px;">',
          '<button type="submit">Sign in</button></form></main>',
        ].join(""),
      });
    });

    const awsUrl = "https://us-west-2.signin.aws.amazon.com/signin";
    for (let i = 0; i < 2; i++) {
      await site.goto(awsUrl);
      await site.locator("#aws-email").click();
      const awsPicker = await inlineNode(
        "PassLuma autofill suggestions",
        "dialog",
      );
      await waitForInlineRows(awsPicker, 3);
      await clickInline(
        await inlineNode("alice.alt@example.com signin.aws.amazon.com", "button"),
      );
      await site.waitForFunction(
        () =>
          globalThis.document.querySelector("#aws-pwd")?.value ===
          "AwsPrimary#2026!Vault",
      );
    }

    // One single fill of a different account does not displace the frequently used account.
    await site.goto(awsUrl);
    await site.locator("#aws-email").click();
    await waitForInlineRows(
      await inlineNode("PassLuma autofill suggestions", "dialog"),
      3,
    );
    await clickInline(
      await inlineNode(
        "aws-regional@example.test us-west-2.signin.aws.amazon.com",
        "button",
      ),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#aws-pwd")?.value ===
        "AwsRegional#2026!Vault",
    );

    await site.goto(awsUrl);
    await site.locator("#aws-email").click();
    const finalAwsPicker = await inlineNode(
      "PassLuma autofill suggestions",
      "dialog",
    );
    await waitForInlineRows(finalAwsPicker, 3);
    assert.equal(
      await inlineElement(
        finalAwsPicker,
        "function () { return this.querySelector('.pl-card .pl-primary')?.textContent; }",
      ),
      "alice.alt@example.com",
    );

    // Switching to another saved password when the password field is already filled succeeds without error,
    // and the dropdown sits above covered input badges (while badges stay inside their inputs).
    await site.goto("https://us-west-2.signin.aws.amazon.com/iam-signin");
    await site.locator("#iam-pwd").click();
    await waitForInlineRows(
      await inlineNode("PassLuma autofill suggestions", "dialog"),
      3,
    );
    await clickInline(
      await inlineNode("alice.alt@example.com signin.aws.amazon.com", "button"),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#iam-pwd")?.value ===
        "AwsPrimary#2026!Vault",
    );
    await site.locator("#iam-show-pwd").check();
    assert.equal(
      await site.locator("#iam-pwd").evaluate((el) => el.type),
      "text",
    );
    const iamUserBox = await site.locator("#iam-user").boundingBox();
    const iamPwdBox = await site.locator("#iam-pwd").boundingBox();
    assert.ok(iamUserBox && iamPwdBox);
    const iamPwdBadge = await findBadgeInsideBox(iamPwdBox);
    const iamUserBadge = await findBadgeInsideBox(iamUserBox);
    await clickInline(iamPwdBadge.node);
    const iamPicker = await inlineNode(
      "PassLuma autofill suggestions",
      "dialog",
    );
    await waitForInlineRows(iamPicker, 3);
    const stackingCheck = await inlineElement(
      iamPicker,
      `function () {
        const root = this.getRootNode();
        const badges = Array.from(root.querySelectorAll('.pl-badge'));
        const ddRect = this.getBoundingClientRect();
        const covered = badges.find((b) => {
          const r = b.getBoundingClientRect();
          return !b.hidden && r.top >= ddRect.top && r.bottom <= ddRect.bottom;
        });
        if (!covered) return { ok: false, reason: 'no covered badge' };
        const cr = covered.getBoundingClientRect();
        const hit = root.elementFromPoint(cr.left + cr.width / 2, cr.top + cr.height / 2);
        return {
          ok: true,
          badgeZ: Number(getComputedStyle(covered).zIndex),
          dropdownZ: Number(getComputedStyle(this).zIndex),
          domBefore: Boolean(covered.compareDocumentPosition(this) & Node.DOCUMENT_POSITION_FOLLOWING),
          hitInDropdown: this.contains(hit),
          hitIsBadge: hit === covered || covered.contains(hit),
        };
      }`,
    );
    assert.equal(stackingCheck.ok, true);
    assert.ok(stackingCheck.dropdownZ > stackingCheck.badgeZ);
    assert.equal(stackingCheck.domBefore, true);
    assert.equal(stackingCheck.hitInDropdown, true);
    assert.equal(stackingCheck.hitIsBadge, false);
    assert.ok(iamUserBadge.rect.left >= iamUserBox.x);
    assert.ok(iamUserBadge.rect.right <= iamUserBox.x + iamUserBox.width);

    await clickInline(
      await inlineNode(
        "aws-regional@example.test us-west-2.signin.aws.amazon.com",
        "button",
      ),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#iam-pwd")?.value ===
        "AwsRegional#2026!Vault",
    );
    assert.equal(
      await inlineElement(
        iamPicker,
        "function () { return this.hidden; }",
      ),
      true,
    );

    // On a 2-field form, switching from the password field also updates the paired identifier field.
    await site.goto(awsUrl);
    await site.locator("#aws-email").click();
    await waitForInlineRows(
      await inlineNode("PassLuma autofill suggestions", "dialog"),
      3,
    );
    await clickInline(
      await inlineNode("alice.alt@example.com signin.aws.amazon.com", "button"),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#aws-pwd")?.value ===
        "AwsPrimary#2026!Vault",
    );
    const awsPwdBox = await site.locator("#aws-pwd").boundingBox();
    assert.ok(awsPwdBox);
    const awsPwdBadge = await findBadgeInsideBox(awsPwdBox);
    await clickInline(awsPwdBadge.node);
    await waitForInlineRows(
      await inlineNode("PassLuma autofill suggestions", "dialog"),
      3,
    );
    await clickInline(
      await inlineNode("aws-other@example.test signin.aws.amazon.com", "button"),
    );
    await site.waitForFunction(
      () =>
        globalThis.document.querySelector("#aws-email")?.value ===
          "aws-other@example.test" &&
        globalThis.document.querySelector("#aws-pwd")?.value ===
          "AwsOther#2026!Vault",
    );
    await vault.bringToFront();

    const keepUnlocked = "Keep me unlocked for 14 days";
    async function unlockRemembered(page) {
      await page.getByLabel("Master password", { exact: true }).fill(master);
      await page.getByLabel(keepUnlocked).check();
      await page.getByRole("button", { name: "Unlock vault" }).click();
      await page.getByText("Vault unlocked.", { exact: false }).waitFor();
    }
    async function checkStatus(page) {
      return page.evaluate(() =>
        globalThis.chrome.runtime.sendMessage({ vault: { action: "status" } }),
      );
    }
    async function reopenVault() {
      const restarted = await launch();
      t.after(() => restarted.close());
      const page = await restarted.newPage();
      await page.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
      return { restarted, page };
    }
    assert.equal(
      await vault.evaluate(() =>
        globalThis.chrome.runtime
          .sendMessage({ vault: { action: "lock" } })
          .then((status) => status.state),
      ),
      "locked",
    );
    stage = "remembered-unlock-restart";
    await unlockRemembered(vault);
    const deadline = (await checkStatus(vault)).expiresAt;
    await devtools.detach().catch(() => {});
    await cdp.detach().catch(() => {});
    await context.close();

    stage = "first-restart";
    const firstRestart = await reopenVault();
    await firstRestart.page
      .getByText("Vault unlocked.", { exact: false })
      .waitFor();
    assert.equal((await checkStatus(firstRestart.page)).expiresAt, deadline);
    await firstRestart.page
      .getByText("phase4-tester@example.test", { exact: true })
      .waitFor();
    const restoredSessionId = await firstRestart.page.evaluate(async (key) => {
      const data = await globalThis.chrome.storage.session.get(key);
      return data[key]?.sessionId;
    }, sessionKey);
    assert.equal(restoredSessionId, "phase4-session");
    await firstRestart.page
      .getByRole("button", { name: "Logins", exact: true })
      .click();
    await firstRestart.page
      .getByRole("button", {
        name: "GitHub Work work@example.test",
        exact: true,
      })
      .waitFor();
    assert.equal((await checkStatus(firstRestart.page)).expiresAt, deadline);
    assert.equal(
      await firstRestart.page.evaluate(() =>
        globalThis.chrome.runtime
          .sendMessage({ vault: { action: "lock" } })
          .then((status) => status.state),
      ),
      "locked",
    );
    await firstRestart.restarted.close();

    async function restoreSyntheticSession(page) {
      await page.evaluate(
        ({ sessionKey, issuer }) =>
          globalThis.chrome.storage.session.set({
            [sessionKey]: {
              email: "phase4-tester@example.test",
              subject: "phase4-subject",
              sessionId: "phase4-session",
              accessToken: "synthetic-access",
              refreshToken: "synthetic-refresh",
              expiresAt: Date.now() + 900_000,
              deadline: Date.now() + 86_400_000,
              issuer,
            },
          }),
        { sessionKey, issuer },
      );
      await page.reload();
    }

    stage = "second-restart";
    const secondRestart = await reopenVault();
    assert.notEqual((await checkStatus(secondRestart.page)).state, "unlocked");
    await restoreSyntheticSession(secondRestart.page);
    assert.equal((await checkStatus(secondRestart.page)).state, "locked");
    await unlockRemembered(secondRestart.page);
    // Simulate reaching the deadline while the browser is closed.
    await secondRestart.page.evaluate(async () => {
      const db = await new Promise((resolve, reject) => {
        const request = globalThis.indexedDB.open("passluma-vault");
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
      });
      await new Promise((resolve, reject) => {
        const tx = db.transaction("envelopes", "readwrite");
        const store = tx.objectStore("envelopes");
        const request = store.get("remembered-unlock");
        request.onsuccess = () =>
          store.put(
            { ...request.result, expiresAt: Date.now() - 1 },
            "remembered-unlock",
          );
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error);
      });
      db.close();
    });
    await secondRestart.restarted.close();
    stage = "expired-restart";
    const expired = await reopenVault();
    assert.notEqual((await checkStatus(expired.page)).state, "unlocked");
    await restoreSyntheticSession(expired.page);
    assert.equal((await checkStatus(expired.page)).state, "locked");
    await expired.page
      .getByLabel("Master password", { exact: true })
      .fill(master);
    await expired.page.getByRole("button", { name: "Unlock vault" }).click();
    await expired.page.getByText("Vault unlocked.", { exact: false }).waitFor();
    const accountTrigger = expired.page.getByRole("button", {
      name: "Vault account",
    });
    await accountTrigger.getByText("Vault", { exact: true }).waitFor();
    await accountTrigger
      .getByText("phase4-tester@example.test", { exact: true })
      .waitFor();
    // Locking keeps the account signed in and prompts with its email.
    await expired.page.evaluate(() =>
      globalThis.chrome.runtime.sendMessage({ vault: { action: "lock" } }),
    );
    await expired.page
      .getByText("phase4-tester@example.test", { exact: true })
      .first()
      .waitFor();
    await expired.page.goto(`chrome-extension://${EXTENSION_ID}/vault.html#health`);
    await expired.page.getByRole("button", { name: "Unlock vault" }).waitFor();
    await expired.page
      .getByLabel("Master password", { exact: true })
      .fill(master);
    await expired.page.getByRole("button", { name: "Unlock vault" }).click();
    await expired.page
      .getByRole("heading", { name: "Password Health", exact: true })
      .waitFor();

    // Onboarding standalone page opens cleanly and guides toolbar pinning.
    const getStartedPage = await expired.restarted.newPage();
    await getStartedPage.goto(
      `chrome-extension://${EXTENSION_ID}/get-started.html`,
    );
    await getStartedPage
      .getByRole("heading", { name: "Pin PassLuma to your Chrome toolbar" })
      .waitFor();
    await getStartedPage
      .getByLabel("I pinned PassLuma to my toolbar")
      .check();
    await getStartedPage.close();

    stage = "password-change-and-signout";
    // Local master password change + unlock verification + confirmation check.
    const nextMaster = "M4rgaret!#River92";
    await expired.page.getByRole("button", { name: "Settings" }).click();
    await expired.page.getByRole("tab", { name: "Security" }).click();
    await expired.page.getByRole("button", { name: "Change", exact: true }).click();
    const pwDialog = expired.page.getByRole("dialog", {
      name: "Change master password",
    });
    await pwDialog
      .getByLabel("Current master password", { exact: true })
      .fill(master);
    await pwDialog
      .getByLabel("New master password (10+ characters)", { exact: true })
      .fill(nextMaster);
    await pwDialog
      .getByLabel("Confirm new master password", { exact: true })
      .fill(nextMaster);
    await pwDialog
      .getByRole("button", { name: "Change master password" })
      .click();
    const passwordToast = expired.page
      .locator(".astryx-toast")
      .filter({ hasText: "Master password updated." });
    await passwordToast.waitFor();
    const toastBounds = await passwordToast.boundingBox();
    const viewport = expired.page.viewportSize();
    assert.ok(toastBounds.x + toastBounds.width >= viewport.width - 32);
    assert.ok(toastBounds.y + toastBounds.height >= viewport.height - 32);
    assert.equal(
      await expired.page
        .locator("main")
        .getByText("Master password updated.")
        .count(),
      0,
    );
    await passwordToast
      .getByRole("button", { name: "Dismiss notification" })
      .click();
    await passwordToast.waitFor({ state: "hidden" });
    await expired.page.evaluate(() =>
      globalThis.chrome.runtime.sendMessage({ vault: { action: "lock" } }),
    );
    await expired.page
      .getByLabel("Master password", { exact: true })
      .fill(nextMaster);
    await expired.page.getByRole("button", { name: "Unlock vault" }).click();
    await expired.page.getByText("Vault unlocked.", { exact: false }).waitFor();

    // Popup shows explicit 40-item truncation hint when >40 logins exist.
    await expired.page.evaluate(async () => {
      const existing = await globalThis.chrome.runtime.sendMessage({
        vault: { action: "list-items" },
      });
      const needed = Math.max(0, 41 - existing.items.length);
      if (needed > 0) {
        const entries = Array.from({ length: needed }, (_, idx) => ({
          title: `Bulk Entry ${idx + 1}`,
          url: `https://bulk-${idx + 1}.example.test`,
          username: `user${idx + 1}@example.test`,
          password: `StrongBulkPass!#${idx + 100}`,
          notes: "",
          favorite: false,
          custom: [],
        }));
        const res = await globalThis.chrome.runtime.sendMessage({
          vault: { action: "import-credentials", entries },
        });
        if (res.error) throw new Error(res.error);
      }
    });
    const bigPopup = await expired.restarted.newPage();
    await bigPopup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    await bigPopup
      .getByText("Showing first 40 of", { exact: false })
      .waitFor();
    await bigPopup.close();

    // Signing out with local-only credentials prompts explicitly before clearing the session.
    await accountTrigger.click();
    const expiredAccountMenu = expired.page.getByRole("dialog", {
      name: "Vault account",
    });
    await expiredAccountMenu.getByRole("button", { name: "Log Out" }).click();
    const signOutDialog = expired.page.getByRole("dialog", {
      name: "Handle cached vault before signing out",
    });
    await signOutDialog.waitFor();
    await signOutDialog
      .getByRole("button", { name: "Keep encrypted cache & sign out" })
      .click();
    await expired.page
      .getByRole("heading", { name: "Sign in to PassLuma" })
      .waitFor();
    await expired.page
      .locator(".astryx-toast")
      .filter({ hasText: "Signed out." })
      .waitFor();
    assert.equal(
      await expired.page.getByRole("button", { name: "Unlock vault" }).count(),
      0,
    );
    assert.deepEqual(
      await expired.page.evaluate(() =>
        globalThis.chrome.storage.session.get(null),
      ),
      {},
    );
    await expired.restarted.close();
  } catch (err) {
    console.error("VAULT UI TEST ERROR at stage", stage, ":", err);
    throw err;
  }
  },
);
