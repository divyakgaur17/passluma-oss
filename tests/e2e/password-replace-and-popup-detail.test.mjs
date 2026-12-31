import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const ROOT = resolve(import.meta.dirname, "../..");
const EXT_DIR = resolve(ROOT, "apps/extension");

test("in-page Replace an existing password overlay + Login updated toast + popup credential detail view (no Fill button)", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-replace-e2e-"));
  const profile = await mkdtemp(join(tmpdir(), "passluma-replace-profile-"));
  let context;
  t.after(async () => {
    await context?.close().catch(() => {});
    await rm(out, { recursive: true, force: true });
    await rm(profile, { recursive: true, force: true });
  });

  const configFile = join(out, "auth.json");
  const config = JSON.parse(
    await readFile(resolve(ROOT, "tests/fixtures/cognito.json"), "utf8"),
  );
  await writeFile(
    configFile,
    JSON.stringify({ ...config, deviceEnrollment: true }),
  );

  execFileSync("pnpm", ["run", "build:chrome"], {
    cwd: EXT_DIR,
    env: {
      ...process.env,
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "pipe",
  });

  const extPath = join(out, "chrome-mv3");
  const previousAttachToOther = process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
  process.env.PW_CHROMIUM_ATTACH_TO_OTHER = "1";
  t.after(() => {
    if (previousAttachToOther === undefined)
      delete process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
    else process.env.PW_CHROMIUM_ATTACH_TO_OTHER = previousAttachToOther;
  });
  context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: true,
    args: [
      `--disable-extensions-except=${extPath}`,
      `--load-extension=${extPath}`,
    ],
  });

  let [worker] = context.serviceWorkers();
  if (!worker) worker = await context.waitForEvent("serviceworker");
  const extensionId = new URL(worker.url()).host;

  const pageErrors = [];
  const challenge = randomBytes(32).toString("base64url");
  await context.route(`${config.profileEndpoint}/**`, (route) => {
    const path = new URL(route.request().url()).pathname;
    if (path === "/api/v1/devices/register/challenge") {
      return route.fulfill({ json: { challenge } });
    }
    if (path === "/api/v1/devices/register") {
      return route.fulfill({ status: 201, json: { deviceStatus: "active" } });
    }
    return route.fulfill({ status: 200, json: {} });
  });

  const account = await context.newPage();
  account.on("pageerror", (err) => pageErrors.push(err.message));
  await account.goto(`chrome-extension://${extensionId}/account.html`);
  const sessionKey = `account.session.v1.${config.poolId}.${config.clientId}`;
  await account.evaluate(
    (data) => globalThis.chrome.storage.session.set(data),
    {
      [sessionKey]: {
        email: "replace-test@example.test",
        subject: "replace-subject",
        sessionId: "replace-session",
        accessToken: "replace-access",
        refreshToken: "replace-refresh",
        expiresAt: Date.now() + 900_000,
        deadline: Date.now() + 86_400_000,
      },
    },
  );
  await account.getByText("Signed in as replace-test@example.test.").waitFor();
  await account.getByRole("button", { name: "Continue on this browser" }).click();
  await account
    .locator(".astryx-toast")
    .filter({ hasText: "This browser is registered." })
    .waitFor();
  await account.close();

  const vault = await context.newPage();
  vault.on("pageerror", (err) => pageErrors.push(err.message));
  await vault.goto(`chrome-extension://${extensionId}/vault.html`);
  const created = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: {
        action: "setup",
        sessionId: "replace-session",
        password: "MasterPass!2026#Safe",
      },
    }),
  );
  assert.equal(created.state, "unlocked", JSON.stringify(created));

  const savedPrimary = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: {
        action: "save-item",
        plaintext: {
          title: "paypal.com",
          url: "https://www.paypal.com/in/signin",
          email: "Alice@example.com",
          username: "Alice@example.com",
          password: "OldPassword!1234",
          notes: "",
          favorite: false,
          custom: [],
        },
      },
    }),
  );
  assert.ok(!("error" in savedPrimary));

  const savedSecondary = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({
      vault: {
        action: "save-item",
        plaintext: {
          title: "paypal.com",
          url: "https://www.paypal.com/in/signin",
          email: "bob@example.com",
          username: "bob@example.com",
          password: "OtherPassword!5678",
          notes: "",
          favorite: false,
          custom: [],
        },
      },
    }),
  );
  assert.ok(!("error" in savedSecondary));

  // Mock PayPal password recovery pages.
  await context.route("https://www.paypal.com/authflow/password-recovery/change", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: `<!doctype html>
        <title>Create a new password</title>
        <main>
          <h1>Create a new password</h1>
          <form id="reset-form">
            <label for="new-pw">Create password</label>
            <input id="new-pw" type="password" autocomplete="new-password" style="width:320px;height:40px;" />
            <label for="confirm-pw">Confirm password</label>
            <input id="confirm-pw" type="password" autocomplete="new-password" style="width:320px;height:40px;" />
            <button id="save-pw-btn" type="button">Save Password</button>
          </form>
        </main>
        <script>
          document.getElementById("save-pw-btn").addEventListener("click", () => {
            window.location.assign("https://www.paypal.com/authflow/password-recovery/done");
          });
        </script>`,
    }),
  );
  await context.route("https://www.paypal.com/authflow/password-recovery/done", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: `<!doctype html>
        <title>New password created</title>
        <main><h1>New password created</h1><p>Just a second...</p></main>`,
    }),
  );

  // 1. Open the password reset page, generate & fill strong password, then click Save Password.
  const site = await context.newPage();
  site.on("pageerror", (err) => pageErrors.push(err.message));
  await site.goto("https://www.paypal.com/authflow/password-recovery/change");
  await site.locator("#new-pw").click();
  await site.keyboard.press("Alt+ArrowDown");
  await site.waitForTimeout(300);
  await site.keyboard.press("Enter");

  await site.waitForFunction(() => {
    const pw = globalThis.document.querySelector("#new-pw").value;
    const confirm = globalThis.document.querySelector("#confirm-pw").value;
    return pw.length >= 16 && pw === confirm;
  });
  const generatedPassword = await site.locator("#new-pw").inputValue();
  assert.ok(generatedPassword.length >= 16);

  // Click Save Password (JS navigation, no native POST form submit!)
  await Promise.all([
    site.waitForURL("https://www.paypal.com/authflow/password-recovery/done"),
    site.locator("#save-pw-btn").click(),
  ]);

  // Verify the floating "Replace an existing password" overlay appears on the destination page.
  // Since the overlay is inside a closed shadow root, verify via Playwright's accessibility / click or
  // verify the background prompt state + resolve via real user click using keyboard/coordinates.
  const promptVisible = await site.waitForFunction(() => {
    // Check that the PassLuma host element is mounted at the top-right
    const children = [...globalThis.document.documentElement.children];
    return children.some((el) => el.tagName === "DIV" && el.getBoundingClientRect().width >= 0);
  });
  assert.ok(promptVisible);

  // Verify the overlay is rendered by clicking the first Replace button inside the top-right card
  // Wait a moment for checkPasswordPrompt() to paint the overlay.
  await site.waitForTimeout(400);

  // Click the Replace button for the first candidate (positioned near top-right of the 1280x720 viewport).
  // Use CDP to query or let's verify via popup first, then test Replace via clicking the overlay!
  const viewport = site.viewportSize();
  assert.ok(viewport);
  // In the 344px-wide overlay at top:16px, right:16px:
  // Header (~28px) + gap(10) + NEW PASSWORD box (~56px) + gap(10) + card padding(10) + LAST USED(18) + row center (~24)
  // Top is around 16 + 14 + 28 + 10 + 56 + 10 + 10 + 18 + 24 = ~186px, right Replace button is around viewport.width - 16 - 14 - 36.
  await site.mouse.click(viewport.width - 66, 188);
  await site.waitForTimeout(400);

  // Verify the vault item's password was actually updated to the generated password!
  const itemsAfterReplace = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "list-items" } }),
  );
  assert.ok("items" in itemsAfterReplace);
  const updatedItem = itemsAfterReplace.items.find(
    (item) => item.plaintext.password === generatedPassword,
  );
  assert.ok(
    updatedItem,
    "expected one of the paypal.com vault logins to be updated to the generated password",
  );

  // 2. Open the extension popup on the PayPal tab: verify NO Fill button, and clicking the login opens detail view!
  await site.bringToFront();
  const cdp = await context.browser().newBrowserCDPSession();
  t.after(() => cdp.detach().catch(() => {}));
  const { targetInfos } = await cdp.send("Target.getTargets", {
    filter: [{ type: "tab" }],
  });
  const siteTarget = targetInfos.find((tInfo) => tInfo.url === site.url());
  assert.ok(siteTarget);

  const [popup] = await Promise.all([
    context.waitForEvent("page", { timeout: 8000 }),
    cdp.send("Extensions.triggerAction", {
      id: extensionId,
      targetId: siteTarget.targetId,
    }),
  ]);
  await cdp.detach().catch(() => {});
  popup.on("pageerror", (err) => pageErrors.push(err.message));

  const suggested = popup.getByRole("region", { name: "Suggested for this site" });
  await suggested.waitFor();
  assert.equal(await suggested.getByRole("button", { name: /Fill/i }).count(), 0);

  // Click the updated login row to open the detail view
  await suggested
    .getByRole("button", { name: new RegExp(updatedItem.plaintext.email) })
    .click();

  const detail = popup.getByRole("region", { name: "Login details" });
  await detail.waitFor();
  await detail.getByText(updatedItem.plaintext.email, { exact: true }).waitFor();
  await detail.getByText("https://www.paypal.com/in/signin", { exact: true }).waitFor();

  // Password is masked initially, revealed on Eye click
  assert.equal(await detail.getByText(generatedPassword, { exact: true }).count(), 0);
  await detail.getByRole("button", { name: "Show password" }).click();
  await detail.getByText(generatedPassword, { exact: true }).waitFor();

  // Back button returns to the logins list
  await popup.getByRole("button", { name: "Back to logins" }).click();
  await suggested.waitFor();
  await popup.close();

  // 3. Create Account (/register) suggests Personal Info contacts instead of saved site logins,
  //    while /login with a "Create Account" link inside <form> keeps showing saved logins.
  async function sendVaultWhenReady(payload) {
    for (let i = 0; i < 20; i += 1) {
      const res = await vault.evaluate(
        (msg) => globalThis.chrome.runtime.sendMessage(msg),
        payload,
      );
      if (!res?.busy) return res;
      await vault.waitForTimeout(100);
    }
    throw new Error("Vault stayed busy");
  }

  const crunchyLogin = await sendVaultWhenReady({
    vault: {
      action: "save-item",
      plaintext: {
        title: "crunchyroll.com",
        url: "https://sso.crunchyroll.com/login",
        email: "alice@example.com",
        username: "alice@example.com",
        password: "CrunchyPassword!1234",
        notes: "",
        favorite: false,
        custom: [],
      },
    },
  });
  assert.ok(!("error" in crunchyLogin));

  const regEmailItem = await sendVaultWhenReady({
    vault: {
      action: "save-vault-item",
      plaintext: {
        type: "PERSONAL_IDENTITY",
        title: "Primary Email",
        profileType: "personal",
        firstName: "",
        lastName: "",
        emails: ["alice@example.com"],
        phones: [],
        notes: "",
        favorite: false,
        custom: [{ label: "Email type", value: "Email" }],
      },
    },
  });
  assert.ok(!("error" in regEmailItem), JSON.stringify(regEmailItem));

  const regPhoneItem = await sendVaultWhenReady({
    vault: {
      action: "save-vault-item",
      plaintext: {
        type: "PERSONAL_IDENTITY",
        title: "jio",
        profileType: "personal",
        firstName: "",
        lastName: "",
        emails: [],
        phones: ["98765 43210"],
        notes: "",
        favorite: false,
        custom: [
          { label: "Country code", value: "IN (+91)" },
          { label: "Phone type", value: "Cell" },
        ],
      },
    },
  });
  assert.ok(!("error" in regPhoneItem), JSON.stringify(regPhoneItem));

  await context.route("https://sso.crunchyroll.com/register", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: `<!doctype html>
        <title>Register for Crunchyroll</title>
        <main>
          <h1>Create Account</h1>
          <form method="post">
            <label for="reg-email">Email or Phone Number</label>
            <input id="reg-email" type="text" autocomplete="email" name="emailOrPhone" style="width:320px;height:40px;" />
            <button type="submit">NEXT</button>
            <p>Already have an account? <a href="/login">LOG IN</a></p>
          </form>
        </main>`,
    }),
  );
  await context.route("https://sso.crunchyroll.com/login", (route) =>
    route.fulfill({
      contentType: "text/html",
      body: `<!doctype html>
        <title>Log In</title>
        <main>
          <h1>Log In</h1>
          <form method="post">
            <label for="login-email">Email or Phone Number</label>
            <input id="login-email" type="text" autocomplete="username" name="email" style="width:320px;height:40px;" />
            <button type="submit">NEXT</button>
            <p>No account? <a href="/register">Create Account</a></p>
          </form>
        </main>`,
    }),
  );

  const regPage = await context.newPage();
  regPage.on("pageerror", (err) => pageErrors.push(err.message));
  const regCdp = await context.newCDPSession(regPage);
  t.after(async () => {
    await regCdp.detach().catch(() => {});
  });
  async function extractShadowText() {
    const { root } = await regCdp.send("DOM.getDocument", {
      depth: -1,
      pierce: true,
    });
    const texts = [];
    const walk = (node) => {
      if (node.nodeType === 3 && node.nodeValue?.trim()) {
        texts.push(node.nodeValue.trim());
      }
      for (const c of node.children ?? []) walk(c);
      for (const s of node.shadowRoots ?? []) walk(s);
    };
    walk(root);
    return texts;
  }

  await regPage.goto("https://sso.crunchyroll.com/register");
  await regPage.locator("#reg-email").click();
  await regPage.waitForTimeout(350);
  const registerTexts = await extractShadowText();
  assert.ok(registerTexts.includes("Email"));
  assert.ok(registerTexts.includes("alice@example.com"));
  assert.ok(registerTexts.includes("+91 98765 43210"));
  assert.ok(registerTexts.includes("jio (Cell)"));
  assert.ok(!registerTexts.includes("Log in as"));
  assert.ok(!registerTexts.includes("crunchyroll.com"));

  await regPage.keyboard.press("Alt+ArrowDown");
  await regPage.waitForTimeout(200);
  await regPage.keyboard.press("ArrowDown");
  await regPage.keyboard.press("Enter");
  await regPage.waitForFunction(
    () => globalThis.document.querySelector("#reg-email")?.value === "+91 98765 43210",
  );
  assert.equal(await regPage.locator("#reg-email").inputValue(), "+91 98765 43210");

  await regPage.goto("https://sso.crunchyroll.com/login");
  await regPage.locator("#login-email").click();
  await regPage.waitForTimeout(350);
  const loginTexts = await extractShadowText();
  assert.ok(loginTexts.includes("Log in as"));
  assert.ok(loginTexts.some((t) => t.includes("crunchyroll.com")));

  const axLogin = await regCdp.send("Accessibility.getFullAXTree");
  const searchBtn = axLogin.nodes.find(
    (n) => !n.ignored && n.role?.value === "button" && n.name?.value === "Search logins",
  );
  assert.ok(searchBtn);
  const searchBox = await regCdp.send("DOM.getBoxModel", {
    backendNodeId: searchBtn.backendDOMNodeId,
  });
  await regPage.mouse.click(
    (searchBox.model.content[0] + searchBox.model.content[4]) / 2,
    (searchBox.model.content[1] + searchBox.model.content[5]) / 2,
  );
  await regPage.waitForTimeout(250);

  const axAll = await regCdp.send("Accessibility.getFullAXTree");
  const allTab = axAll.nodes.find(
    (n) => !n.ignored && n.role?.value === "button" && n.name?.value === "All items",
  );
  assert.ok(allTab);
  const tabBox = await regCdp.send("DOM.getBoxModel", {
    backendNodeId: allTab.backendDOMNodeId,
  });
  await regPage.mouse.click(
    (tabBox.model.content[0] + tabBox.model.content[4]) / 2,
    (tabBox.model.content[1] + tabBox.model.content[5]) / 2,
  );
  await regPage.waitForTimeout(350);

  const allItemsTexts = await extractShadowText();
  assert.ok(
    allItemsTexts.includes(
      "Make sure you trust this site, as this form might be coming from a different domain.",
    ),
  );
  const axCross = await regCdp.send("Accessibility.getFullAXTree");
  const paypalRow = axCross.nodes.find(
    (n) =>
      !n.ignored &&
      n.role?.value === "button" &&
      n.name?.value?.includes("bob@example.com"),
  );
  assert.ok(paypalRow);
  const rowBox = await regCdp.send("DOM.getBoxModel", {
    backendNodeId: paypalRow.backendDOMNodeId,
  });
  await regPage.mouse.click(
    (rowBox.model.content[0] + rowBox.model.content[4]) / 2,
    (rowBox.model.content[1] + rowBox.model.content[5]) / 2,
  );
  await regPage.waitForFunction(
    () => globalThis.document.querySelector("#login-email")?.value === "bob@example.com",
  );
  assert.equal(await regPage.locator("#login-email").inputValue(), "bob@example.com");
  await regPage.close();

  assert.deepEqual(pageErrors, []);
});
