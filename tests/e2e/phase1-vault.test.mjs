import assert from "node:assert/strict";
import { createPublicKey, randomBytes, verify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const EXTENSION_ID = "mobncpghklgglbgpeomlakfingibaoaj";

test("Phase 1 universal vault: Secure Notes templates, Payments, Personal Info, IDs, Collections, Unified Favorites, Global Search, and explicit checkout/profile autofill", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-phase1-"));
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
  const issuer = `https://cognito-idp.${config.region}.amazonaws.com/${config.poolId}`;
  const challenge = randomBytes(32).toString("base64url");
  let candidate;

  await context.route(/^https?:/, async (route) => {
    const request = route.request();
    const url = request.url();
    if (url.startsWith("https://checkout.example.test/")) {
      return route.fulfill({
        contentType: "text/html",
        body: `<!doctype html>
          <html lang="en">
            <head><title>Synthetic Checkout</title></head>
            <body>
              <form id="checkout-form">
                <label>Cardholder <input id="cc-name" name="cc-name" autocomplete="cc-name" /></label>
                <label>Card number <input id="cc-number" name="cc-number" autocomplete="cc-number" /></label>
                <label>Expiry month <input id="cc-exp-month" name="cc-exp-month" autocomplete="cc-exp-month" /></label>
                <label>Expiry year <input id="cc-exp-year" name="cc-exp-year" autocomplete="cc-exp-year" /></label>
                <label>CVV <input id="cc-csc" name="cc-csc" autocomplete="cc-csc" /></label>
                <label>Full name <input id="name" name="name" autocomplete="name" /></label>
                <label>Email <input id="email" name="email" autocomplete="email" /></label>
                <label>Street <input id="street" name="street" autocomplete="street-address" /></label>
                <label>City <input id="city" name="city" autocomplete="address-level2" /></label>
                <label>Postal code <input id="postal" name="postal" autocomplete="postal-code" /></label>
                <button type="submit">Pay</button>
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
        email: "phase1@example.test",
        subject: "phase1-subject",
        sessionId: "phase1-session",
        accessToken: "phase1-access",
        refreshToken: "phase1-refresh",
        expiresAt: Date.now() + 900_000,
        deadline: Date.now() + 86_400_000,
      },
    },
  );
  await account.getByText("Signed in as phase1@example.test.").waitFor();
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
  const master = "Phase1SyntheticVaultPassphrase#2026";
  await vault.getByLabel("Master password", { exact: true }).fill(master);
  await vault.getByLabel("Confirm master password").fill(master);
  await vault.getByRole("checkbox").check();
  await vault.getByRole("button", { name: "Set up vault" }).click();
  await vault
    .getByText("Vault unlocked.", { exact: false })
    .waitFor({ timeout: 20000 });

  const sidebar = vault.getByRole("complementary").first();
  assert.equal(Math.round((await sidebar.boundingBox()).width), 256);
  for (const label of [
    "Logins",
    "Payments",
    "Secure Notes",
    "Personal Info",
    "IDs",
    "Favorites",
    "Sharing Center",
    "Password Health",
    "Password Generator",
    "All collections",
    "Create collection",
    "Settings",
  ]) {
    await sidebar.getByRole("button", { name: label, exact: true }).waitFor();
  }

  // 2. Add a favorite Login so Unified Favorites and Collections span logins + v2 items.
  await vault.getByRole("button", { name: "Add new", exact: true }).click();
  await vault.getByLabel("Item name", { exact: true }).fill("Airline Portal");
  await vault
    .getByLabel("Website", { exact: true })
    .fill("https://airline.example.test");
  await vault
    .getByLabel("Username", { exact: true })
    .fill("traveler@example.test");
  await vault.getByLabel("Password", { exact: true }).fill("AirlinePass#9876!");
  await vault
    .locator(".vault-detail-footer")
    .getByRole("button", { name: "Mark as favorite" })
    .click();
  await vault.getByRole("button", { name: "Save", exact: true }).click();
  await vault.getByRole("button", { name: /^Airline Portal/ }).waitFor();

  async function assertSimpleList(title) {
    const workspace = vault.getByRole("region", { name: title, exact: true });
    await workspace.waitFor();
    assert.equal(await workspace.getByRole("checkbox", { name: /^Select / }).count(), 0);
    assert.equal(await workspace.getByRole("searchbox").count(), 0);
    assert.equal(await workspace.getByRole("button", { name: "Trash", exact: true }).count(), 0);
  }

  // 3. Secure Notes: clean UI (NO Wi-Fi/SSH/API/Licences/Custom bloat),
  // color picker (9 colors), safe Markdown preview, Protect item (Master Password prompt), confirmed deletion.
  await sidebar.getByRole("button", { name: "Secure Notes", exact: true }).click();
  await vault
    .getByRole("heading", { name: "Secure Notes", exact: true })
    .waitFor();
  for (const unwanted of ["Wi-Fi", "SSH Keys", "API Keys", "Licences", "Custom"]) {
    assert.equal(
      await vault.getByRole("button", { name: unwanted, exact: true }).count(),
      0,
    );
  }
  await vault.getByRole("button", { name: "Add note" }).click();
  const noteDialog = vault.getByRole("dialog", { name: "Add a secure note" });
  await noteDialog.getByLabel("Title").fill("Emergency Runbook");
  await noteDialog
    .getByLabel("Content")
    .fill("# Incident Checklist\n\n- **Rotate** keys\n<img src=x onerror=alert(1)>");
  await noteDialog.getByLabel("Color").selectOption("blue");
  await noteDialog.getByRole("button", { name: "Mark as favorite" }).click();
  await noteDialog.getByRole("button", { name: "Save", exact: true }).click();
  await vault.getByRole("button", { name: /^Emergency Runbook/ }).waitFor();

  // Open note and verify Content textarea is directly editable with no Markdown/Plain text toggle and zero raw HTML execution.
  await vault.getByRole("button", { name: /^Emergency Runbook/ }).click();
  const runbookDialog = vault.getByRole("dialog", { name: "Emergency Runbook" });
  assert.equal(await runbookDialog.getByRole("button", { name: "Markdown", exact: true }).count(), 0);
  assert.equal(await runbookDialog.getByRole("button", { name: "Plain text", exact: true }).count(), 0);
  assert.equal(await runbookDialog.locator("img").count(), 0);
  assert.ok(
    (await runbookDialog.getByLabel("Content", { exact: true }).inputValue()).includes(
      "<img src=x onerror=alert(1)>",
    ),
  );
  assert.equal(await runbookDialog.getByLabel("Color").inputValue(), "blue");

  // Edit note color directly in the drawer -> Save -> reopen via "..." menu and confirm persistence!
  await runbookDialog.getByLabel("Color").selectOption("orange");
  await runbookDialog.getByRole("button", { name: "Save", exact: true }).click();
  await runbookDialog.waitFor({ state: "detached" });

  await vault.getByRole("button", { name: "Actions for Emergency Runbook" }).click();
  await vault.getByRole("button", { name: "Edit note" }).click();
  const reopenedRunbook = vault.getByRole("dialog", { name: "Emergency Runbook" });
  assert.equal(await reopenedRunbook.getByLabel("Color").inputValue(), "orange");
  await reopenedRunbook.getByLabel("Color").selectOption("blue");
  await reopenedRunbook.getByRole("button", { name: "Save", exact: true }).click();
  await reopenedRunbook.waitFor({ state: "detached" });

  await vault.getByRole("button", { name: "Add note" }).click();
  await noteDialog.getByLabel("Title").fill("Disposable test note");
  await noteDialog.getByRole("button", { name: "Save", exact: true }).click();
  const disposableNote = vault.getByRole("button", {
    name: "Disposable test note",
    exact: true,
  });
  await disposableNote.waitFor();
  await vault.getByRole("button", { name: "Actions for Disposable test note" }).click();
  await vault.getByRole("button", { name: "Delete permanently…" }).click();
  const deleteNoteDialog = vault.getByRole("dialog", { name: "Delete note permanently?" });
  await deleteNoteDialog.getByRole("button", { name: "Delete permanently", exact: true }).click();
  await deleteNoteDialog.waitFor({ state: "detached" });
  await disposableNote.waitFor({ state: "detached" });

  // Create a Master Password-protected Secure Note with Green color -> verify prompt, unlock, confirmed deletion.
  const protectedSecret = "ProtectedRecoverySeed#4291";
  await vault.getByRole("button", { name: "Add note" }).click();
  const protectedCreate = vault.getByRole("dialog", { name: "Add a secure note" });
  await protectedCreate.getByLabel("Title").fill("Bank Locker");
  await protectedCreate.getByLabel("Content").fill(protectedSecret);
  await protectedCreate.getByLabel("Color").selectOption("green");
  await protectedCreate.getByLabel("Protect item").click();

  // Confirm "Turn on require Master Password?" modal rejects wrong password & unlocks with correct password!
  const turnOnPrompt = vault.getByRole("dialog", {
    name: "Turn on require Master Password?",
  });
  await turnOnPrompt.getByLabel("Master Password", { exact: true }).fill("WrongPassword!");
  await turnOnPrompt.getByRole("button", { name: "Unlock", exact: true }).click();
  await turnOnPrompt.locator(".astryx-toast").filter({ hasText: /didn’t match/i }).waitFor();
  await turnOnPrompt.getByLabel("Master Password", { exact: true }).fill(master);
  await turnOnPrompt.getByRole("button", { name: "Unlock", exact: true }).click();
  await turnOnPrompt.waitFor({ state: "detached" });
  assert.equal(await protectedCreate.getByLabel("Protect item").isChecked(), true);

  await protectedCreate.getByRole("button", { name: "Save", exact: true }).click();
  await assertSimpleList("Secure Notes");
  const bankLockerRow = vault.getByRole("button", { name: /^Bank Locker/ });
  await bankLockerRow.waitFor();
  await bankLockerRow
    .getByLabel("Protected with Master Password")
    .waitFor();

  // Clicking a protected note must prompt for Master Password BEFORE revealing content!
  await bankLockerRow.click();
  const unlockNotePrompt = vault.getByRole("dialog", {
    name: "Unlock your secure items for 5 minutes",
  });
  assert.equal(await vault.getByText(protectedSecret).count(), 0);
  await unlockNotePrompt.getByLabel("Master Password", { exact: true }).fill(master);
  await unlockNotePrompt.getByRole("button", { name: "Unlock", exact: true }).click();
  await unlockNotePrompt.waitFor({ state: "detached" });

  const bankLockerView = vault.getByRole("dialog", { name: "Bank Locker" });
  assert.equal(
    await bankLockerView.getByLabel("Content", { exact: true }).inputValue(),
    protectedSecret,
  );
  // Closing and reopening within the 5-minute window opens directly without prompting again.
  await bankLockerView.getByRole("button", { name: "Close", exact: true }).click();
  await bankLockerView.waitFor({ state: "detached" });
  await bankLockerRow.click();
  await bankLockerView.waitFor();
  assert.equal(
    await vault.getByRole("dialog", { name: "Unlock your secure items for 5 minutes" }).count(),
    0,
  );
  const openNoteDelete = async () => {
    await bankLockerView.getByRole("button", { name: "Delete note" }).click();
  };
  await openNoteDelete();
  await deleteNoteDialog.getByRole("button", { name: "Cancel" }).click();
  await bankLockerView.waitFor();
  await openNoteDelete();
  await deleteNoteDialog.getByRole("button", { name: "Delete permanently", exact: true }).click();
  await bankLockerView.waitFor({ state: "detached" });
  await bankLockerRow.waitFor({ state: "detached" });

  // 4. Payments: Card, bank account, and UPI open their own drawers.
  await sidebar.getByRole("button", { name: "Payments", exact: true }).click();
  await vault.getByRole("heading", { name: "Payments", exact: true }).waitFor();
  const addPayment = vault.getByRole("button", { name: "Add new" });
  const addPaymentMenu = vault.getByRole("dialog", { name: "Add new" });
  const payDialog = vault.getByRole("dialog", { name: "Add a credit/debit card" });
  await addPayment.click();
  await addPaymentMenu.waitFor();
  assert.deepEqual(await addPaymentMenu.locator(".pl-popover-item").allTextContents(), [
    "Credit/debit card",
    "Bank account",
    "UPI",
  ]);
  assert.equal(await payDialog.isVisible(), false);
  await vault.keyboard.press("Escape");
  await addPaymentMenu.waitFor({ state: "hidden" });

  async function choosePayment(label) {
    await addPayment.click();
    await addPaymentMenu.getByRole("button", { name: label, exact: true }).click();
    await addPaymentMenu.waitFor({ state: "hidden" });
  }
  await choosePayment("Credit/debit card");
  assert.equal(
    await payDialog.evaluate(async (drawer) => {
      await Promise.all(drawer.getAnimations().map((animation) => animation.finished));
      const rect = drawer.getBoundingClientRect();
      return Math.round(rect.right) === globalThis.innerWidth && rect.left > 0;
    }),
    true,
  );
  assert.equal(await payDialog.getByLabel("Card type", { exact: true }).count(), 0);
  assert.equal(await payDialog.getByLabel("Payment type", { exact: true }).count(), 0);
  await payDialog.getByLabel("Cardholder name").focus();
  await vault.keyboard.press("Escape");
  await payDialog.waitFor({ state: "hidden" });
  assert.equal(await addPayment.evaluate((button) => button === globalThis.document.activeElement), true);

  await vault.setViewportSize({ width: 390, height: 740 });
  await choosePayment("Credit/debit card");
  const narrowDrawer = await payDialog.evaluate((drawer) => {
    const body = drawer.querySelector(".vault-drawer-body");
    const before = drawer.querySelector("footer").getBoundingClientRect().bottom;
    body.scrollTop = body.scrollHeight;
    return {
      width: drawer.getBoundingClientRect().width,
      scrolls: body.scrollTop > 0,
      footerStaysVisible: drawer.querySelector("footer").getBoundingClientRect().bottom === before &&
        before <= globalThis.innerHeight,
    };
  });
  assert.deepEqual(narrowDrawer, { width: 390, scrolls: true, footerStaysVisible: true });
  await payDialog.getByRole("button", { name: "Cancel", exact: true }).click();
  await vault.setViewportSize({ width: 1440, height: 900 });
  await choosePayment("Credit/debit card");
  // Strictly verify no CVV or PIN inputs exist in payment creation UI!
  assert.equal(
    await payDialog
      .locator(
        'input[name*="cvv" i], input[name*="pin" i], input[id*="cvv" i], input[id*="pin" i]',
      )
      .count(),
    0,
  );
  await payDialog.getByText(/CVVs and PINs are not stored/i).waitFor();
  await payDialog.getByLabel("Item name").fill("Primary Visa Card");
  await payDialog.getByLabel("Cardholder name").fill("Aarav Sharma");
  await payDialog.getByLabel("Card number", { exact: true }).fill("4111111111111111");
  await payDialog.getByText("Visa", { exact: true }).waitFor();
  await payDialog.getByLabel("Expiration month").selectOption("12");
  await payDialog.getByLabel("Expiration year").fill("2029");
  await payDialog.getByRole("button", { name: "Mark as favorite" }).click();
  await payDialog.getByLabel("Card number", { exact: true }).fill("4111");
  const savePayment = payDialog.getByRole("button", { name: "Save", exact: true });
  await savePayment.click();
  const paymentError = payDialog.locator('[role="alert"]:not(.astryx-toast)');
  await paymentError.getByText(/Enter a valid card number/).waitFor();
  assert.equal(await paymentError.evaluate((alert) => {
    const body = alert.closest(".vault-drawer-body").getBoundingClientRect();
    const rect = alert.getBoundingClientRect();
    return rect.top >= body.top && rect.bottom <= body.bottom;
  }), true);
  await payDialog.getByLabel("Card number", { exact: true }).fill("4111111111111111");
  await payDialog.getByRole("button", { name: "Save", exact: true }).click();
  await vault.getByRole("button", { name: /^Primary Visa Card/ }).waitFor();
  await assertSimpleList("Payments");
  // List row shows masked card number and NEVER raw digits.
  assert.equal(await vault.getByText("4111111111111111").count(), 0);
  await vault.getByText(/•••• 1111/).waitFor();

  // Direct-edit drawer: no Edit or Save button until edited, no Additional details / Billing address.
  await vault.getByRole("button", { name: /^Primary Visa Card/ }).click();
  const cardDetail = vault.getByRole("dialog", { name: "Primary Visa Card" });
  await cardDetail.waitFor();
  assert.equal(await cardDetail.getByRole("button", { name: "Edit", exact: true }).count(), 0);
  assert.equal(await cardDetail.getByRole("button", { name: "Save", exact: true }).count(), 0);
  assert.equal(await cardDetail.getByRole("button", { name: "Close", exact: true }).count(), 1);
  assert.equal(await cardDetail.getByText("Additional details").count(), 0);
  assert.equal(await cardDetail.getByLabel("Billing address").count(), 0);
  await cardDetail.getByLabel("Note").fill("Primary travel card");
  await cardDetail.getByRole("button", { name: "Save", exact: true }).waitFor();
  assert.equal(await cardDetail.getByRole("button", { name: "Cancel", exact: true }).count(), 1);
  assert.equal(await cardDetail.getByRole("button", { name: "Close", exact: true }).count(), 0);
  await cardDetail.getByRole("button", { name: "Save", exact: true }).click();
  await cardDetail.waitFor({ state: "hidden" });

  // Every payment type remains available in Add new.
  await choosePayment("Bank account");
  const bankDialog = vault.getByRole("dialog", { name: "Add a bank account" });
  assert.equal(await bankDialog.getByLabel("Account type", { exact: true }).count(), 0);
  await bankDialog.getByLabel("Account holder name").fill("Aarav Sharma");
  await bankDialog.getByLabel("Bank name").fill("Example Bank");
  await bankDialog.getByLabel("Account number", { exact: true }).fill("123456789012");
  await bankDialog.getByLabel("Title").fill("Example Savings");
  await bankDialog.getByRole("button", { name: "Save", exact: true }).click();
  await bankDialog.waitFor({ state: "hidden" });
  await vault.getByRole("button", { name: /^Example Savings/ }).waitFor();

  await choosePayment("UPI");
  const upiDialog = vault.getByRole("dialog", { name: "Add a UPI account" });
  await upiDialog.getByLabel("Title").fill("Personal UPI");
  await upiDialog.getByLabel("Account name").fill("Aarav Sharma");
  await upiDialog.getByLabel("UPI ID").fill("aarav@okaxis");
  await upiDialog.getByLabel("Bank name").fill("Axis Bank");
  await upiDialog.getByRole("button", { name: "Save", exact: true }).click();
  await vault.getByRole("button", { name: /^Personal UPI/ }).waitFor();

  // 5. Personal Info: 6 subtypes (Name, Email, Phone number, Address, Company, Website).
  await sidebar
    .getByRole("button", { name: "Personal Info", exact: true })
    .click();
  await vault
    .getByRole("heading", { name: "Personal Info", exact: true })
    .waitFor();
  await vault.getByRole("button", { name: "Add new" }).click();
  const piAddMenu = vault.getByRole("dialog", { name: "Add new" });
  await piAddMenu.waitFor();
  assert.deepEqual(await piAddMenu.locator(".pl-popover-item").allTextContents(), [
    "Name",
    "Email",
    "Phone number",
    "Address",
    "Company",
    "Website",
  ]);
  await piAddMenu.getByRole("button", { name: "Name", exact: true }).click();
  const piNameDialog = vault.getByRole("dialog", { name: "Add a name" });
  await piNameDialog.getByLabel("First name").fill("Aarav");
  await piNameDialog.getByLabel("Last name").fill("Sharma");
  await piNameDialog.getByLabel("Item name").fill("Aarav Personal Profile");
  await piNameDialog.getByRole("button", { name: "Save", exact: true }).click();
  await vault
    .getByRole("button", { name: /^Aarav Personal Profile/ })
    .waitFor();

  // Direct-edit Personal Info drawer: no Edit or Save button until edited.
  await vault.getByRole("button", { name: /^Aarav Personal Profile/ }).click();
  const piDetail = vault.getByRole("dialog", { name: "Aarav Personal Profile" });
  await piDetail.waitFor();
  assert.equal(await piDetail.getByRole("button", { name: "Edit", exact: true }).count(), 0);
  assert.equal(await piDetail.getByRole("button", { name: "Save", exact: true }).count(), 0);
  assert.equal(await piDetail.getByRole("button", { name: "Close", exact: true }).count(), 1);
  await piDetail.getByLabel("Middle name").fill("K");
  await piDetail.getByRole("button", { name: "Save", exact: true }).waitFor();
  await piDetail.getByRole("button", { name: "Save", exact: true }).click();
  await piDetail.waitFor({ state: "hidden" });

  // Add an Address item for address autofill.
  await vault.getByRole("button", { name: "Add new" }).click();
  await vault.getByRole("dialog", { name: "Add new" }).getByRole("button", { name: "Address", exact: true }).click();
  const piAddrDialog = vault.getByRole("dialog", { name: "Add an address" });
  await piAddrDialog.getByLabel("Street name").fill("42 MG Road");
  await piAddrDialog.getByLabel("City").fill("Bengaluru");
  await piAddrDialog.getByLabel("ZIP code").fill("560001");
  await piAddrDialog.getByRole("button", { name: "Save", exact: true }).click();
  await vault.getByRole("button", { name: /^42 MG Road/ }).waitFor();

  await assertSimpleList("Personal Info");
  // 6. IDs & Documents: Expiring Passport with default masking.
  await sidebar.getByRole("button", { name: "IDs", exact: true }).click();
  await vault.getByRole("heading", { name: "IDs", exact: true }).waitFor();
  await vault.getByRole("button", { name: "Add ID" }).click();
  await vault.getByRole("dialog", { name: "Add ID" }).getByRole("button", { name: "Passport", exact: true }).click();
  const idDialog = vault.getByRole("dialog");
  await idDialog.getByLabel("Title").fill("India Passport");
  await idDialog.getByLabel("Holder name").fill("Aarav Sharma");
  const passportNum = "Z9876543";
  await idDialog.getByLabel("Passport number", { exact: true }).fill(passportNum);
  const soonDate = new Date(Date.now() + 20 * 24 * 60 * 60 * 1000)
    .toISOString()
    .slice(0, 10);
  await idDialog.getByLabel("Expiration date").fill(soonDate);
  await idDialog.getByRole("button", { name: "Mark as favorite" }).click();
  await idDialog.getByRole("button", { name: "Save", exact: true }).click();
  await vault.getByRole("button", { name: /^India Passport/ }).waitFor();
  // Verify masked by default and expiring soon warning appears!
  assert.equal(await vault.getByText(passportNum).count(), 0);
  await vault.getByText(/Expires in \d+d/i).waitFor();

  await assertSimpleList("IDs");

  // Private alerts stay inside the unlocked vault and retain per-browser choices.
  const notifications = sidebar.getByRole("button", { name: /^Notifications/ });
  await notifications.click();
  const alertRow = vault.getByRole("listitem").filter({ hasText: "India Passport" });
  await alertRow.getByText("Identity document expires soon").waitFor();
  assert.equal(await alertRow.getByText(passportNum).count(), 0);
  await alertRow.getByRole("button", { name: "India Passport" }).click();
  const passport = vault.getByRole("dialog", { name: "Passport", exact: true });
  await passport.waitFor();
  await vault.keyboard.press("Escape");
  await notifications.click();
  await vault.getByRole("button", { name: "Mark all as read" }).click();
  await sidebar.getByRole("button", { name: "Notifications", exact: true }).waitFor();
  await vault.getByRole("button", { name: "Preferences", exact: true }).click();
  const documentPreference = vault.getByLabel("Identity document expiry");
  await documentPreference.uncheck();
  await alertRow.waitFor({ state: "detached" });
  await documentPreference.check();
  await alertRow.waitFor();
  assert.equal(await alertRow.getByRole("button", { name: "Mark as read" }).count(), 0);
  await alertRow.getByRole("button", { name: "Dismiss" }).click();
  await alertRow.waitFor({ state: "detached" });
  await vault.reload();
  await notifications.click();
  await vault.getByRole("region", { name: "Private vault alerts" }).waitFor();
  assert.equal(await alertRow.count(), 0);

  // 7. Collections: create, add multiple types, rename, delete without deleting items.
  await sidebar
    .getByRole("button", { name: "Create collection", exact: true })
    .click();
  const createColDialog = vault.getByRole("dialog", {
    name: "Create collection",
  });
  await createColDialog.getByLabel("Collection name").fill("Travel Vault");
  await createColDialog
    .getByLabel("Description")
    .fill("Passports, cards, and airline logins");
  await createColDialog
    .getByRole("button", { name: "Create collection" })
    .click();
  await sidebar.getByRole("button", { name: "Travel Vault", exact: true }).waitFor();

  // Add multiple item types into the collection!
  await vault.getByRole("button", { name: "Add items" }).click();
  const addItemsDialog = vault.getByRole("dialog", {
    name: "Add items to Travel Vault",
  });
  await addItemsDialog.getByText("Airline Portal").click();
  await addItemsDialog.getByText("Primary Visa Card").click();
  await addItemsDialog.getByText("India Passport").click();
  await addItemsDialog.getByRole("button", { name: /Add 3 items/ }).click();
  await vault.getByRole("button", { name: /^Airline Portal/ }).waitFor();
  await vault.getByRole("button", { name: /^Primary Visa Card/ }).waitFor();
  await vault.getByRole("button", { name: /^India Passport/ }).waitFor();

  assert.equal(await vault.getByRole("searchbox").count(), 0);
  assert.equal(await vault.getByRole("tab", { name: "Payments" }).count(), 0);

  // Rename collection.
  await vault.getByRole("button", { name: "Rename" }).click();
  const renameDialog = vault.getByRole("dialog", { name: "Rename collection" });
  await renameDialog.getByLabel("Collection name").fill("Travel Essentials");
  await renameDialog.getByRole("button", { name: "Save changes" }).click();
  await vault
    .getByRole("heading", { name: "Travel Essentials", exact: true })
    .waitFor();

  // 8. Unified Favorites: shows Login + Secure Note + Payment Card + Passport across types.
  await sidebar.getByRole("button", { name: "Favorites", exact: true }).click();
  await vault
    .getByRole("heading", { name: "Favorites", exact: true })
    .waitFor();
  for (const fav of [
    "Airline Portal",
    "Emergency Runbook",
    "Primary Visa Card",
    "India Passport",
  ]) {
    await vault.getByRole("button", { name: new RegExp("^" + fav) }).waitFor();
  }
  assert.equal(await vault.getByRole("searchbox").count(), 0);
  assert.equal(await vault.getByRole("tab", { name: "IDs" }).count(), 0);

  // 9. Global Search: grouped across types & collections + strict non-sensitive allowlist!
  await vault.keyboard.press("/");
  const searchDialog = vault.getByRole("dialog", { name: "Search vault" });
  const searchBox = searchDialog.getByRole("searchbox", {
    name: "Search vault items",
  });
  await searchBox.fill("Aarav");
  // Matches Primary Visa Card (cardholder), Personal Profile (fullName), India Passport (fullName)!
  await searchDialog.getByText("Primary Visa Card").waitFor();
  await searchDialog.getByText("Aarav Personal Profile").waitFor();
  await searchDialog.getByText("India Passport").waitFor();

  for (const title of ["Airline Portal", "Emergency Runbook", "Personal UPI"]) {
    await searchBox.fill(title);
    await searchDialog.getByRole("button", { name: new RegExp(title) }).waitFor();
  }

  // Collection search hit!
  await searchBox.fill("Travel Essentials");
  await searchDialog.getByText("Travel Essentials").waitFor();

  // Secret allowlist check: protected note body, card number, and passport number MUST NOT match!
  for (const secretQuery of [protectedSecret, "4111111111111111", passportNum, "Bank Locker"]) {
    await searchBox.fill(secretQuery);
    await searchDialog.getByText("No matching vault items").waitFor();
  }
  await vault.keyboard.press("Escape");
  await searchDialog.waitFor({ state: "detached" });

  await sidebar.getByRole("button", { name: "Search", exact: true }).click();
  await searchBox.fill("Emergency Runbook");
  await searchDialog.getByRole("button", { name: /Emergency Runbook/ }).click();
  const searchNote = vault.getByRole("dialog", { name: "Emergency Runbook" });
  await searchNote.waitFor();
  await searchNote.getByRole("button", { name: "Close", exact: true }).click();

  // Delete collection and confirm items are NOT deleted!
  await sidebar
    .getByRole("button", { name: "Travel Essentials", exact: true })
    .click();
  await vault.getByRole("button", { name: "Delete", exact: true }).click();
  const deleteColDialog = vault.getByRole("dialog", {
    name: /Delete .*Travel Essentials/,
  });
  await deleteColDialog
    .getByRole("button", { name: "Delete collection" })
    .click();
  await vault
    .getByRole("heading", { name: "Collections", exact: true })
    .waitFor();
  // Items still exist!
  await sidebar.getByRole("button", { name: "Payments", exact: true }).click();
  await vault.getByRole("button", { name: /^Primary Visa Card/ }).waitFor();

  // Inline "Add a collection" under Item organization on a password (create + chip + save).
  await sidebar.getByRole("button", { name: "Logins", exact: true }).click();
  await vault.getByRole("button", { name: /^Airline Portal/ }).click();
  const airlineDrawer = vault.getByRole("dialog", { name: "Airline Portal" });
  await airlineDrawer.getByRole("button", { name: "Add a collection" }).click();
  const addColInput = airlineDrawer.getByRole("combobox", {
    name: "Add a collection",
  });
  await addColInput.fill("Flights");
  await airlineDrawer.getByRole("option", { name: /Create\s+Flights/ }).click();
  await airlineDrawer.getByRole("button", { name: "Remove Flights" }).waitFor();
  await airlineDrawer.getByRole("button", { name: "Save", exact: true }).click();
  await airlineDrawer.waitFor({ state: "detached" });
  await sidebar.getByRole("button", { name: "Flights", exact: true }).waitFor();

  // 10. Explicit user-approved Payment Card & Personal Info autofill via real toolbar popup!
  const site = await context.newPage();
  site.on("pageerror", (err) => pageErrors.push(err.message));
  await site.goto("https://checkout.example.test/pay");
  const cdp = await context.browser().newBrowserCDPSession();
  async function openToolbar() {
    const { targetInfos } = await cdp.send("Target.getTargets", {
      filter: [{ type: "tab" }],
    });
    const siteTarget = targetInfos.find((target) => target.url === site.url());
    assert.ok(siteTarget);
    const [toolbar] = await Promise.all([
      context.waitForEvent("page", { timeout: 8000 }),
      cdp.send("Extensions.triggerAction", {
        id: EXTENSION_ID,
        targetId: siteTarget.targetId,
      }),
    ]);
    return toolbar;
  }

  async function sendVault(page, vault) {
    for (let attempt = 0; attempt < 15; attempt++) {
      const res = await page.evaluate(
        (payload) => globalThis.chrome.runtime.sendMessage({ vault: payload }),
        vault,
      );
      if (!res?.busy) return res;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    return page.evaluate(
      (payload) => globalThis.chrome.runtime.sendMessage({ vault: payload }),
      vault,
    );
  }

  // Trigger payment card fill explicitly from toolbar popup.
  const toolbar1 = await openToolbar();
  toolbar1.on("pageerror", (err) => pageErrors.push(err.message));
  const popupInbox = await sendVault(toolbar1, { action: "list-vault-items" });
  assert.equal(popupInbox.inbox, undefined);
  const popupNotifChange = await sendVault(toolbar1, {
    action: "change-notification",
    scope: "invalid",
    change: { operation: "read-all" },
  });
  assert.ok(popupNotifChange.error);
  await toolbar1.getByRole("tab", { name: "Autofill" }).click();
  await toolbar1.getByText("PAYMENT CARDS").waitFor();
  await toolbar1.getByText("Primary Visa Card").waitFor();
  // Popup must NEVER receive or display raw card number!
  assert.equal(await toolbar1.getByText("4111111111111111").count(), 0);
  await toolbar1.getByRole("button", { name: "Fill", exact: true }).click();
  await toolbar1
    .locator(".astryx-toast")
    .filter({ hasText: /Payment details filled\. Enter security code manually\./ })
    .waitFor();
  await toolbar1.close();

  assert.equal(await site.locator("#cc-name").inputValue(), "Aarav Sharma");
  assert.equal(
    await site.locator("#cc-number").inputValue(),
    "4111111111111111",
  );
  assert.equal(await site.locator("#cc-exp-month").inputValue(), "12");
  assert.equal(await site.locator("#cc-exp-year").inputValue(), "2029");
  // Strictly confirm CVV was NEVER touched!
  assert.equal(await site.locator("#cc-csc").inputValue(), "");

  // Trigger Personal Info fill explicitly from toolbar popup via probe-form-autofill + fill-personal-info.
  const toolbar2 = await openToolbar();
  toolbar2.on("pageerror", (err) => pageErrors.push(err.message));
  const piProbe1 = await sendVault(toolbar2, { action: "probe-form-autofill" });
  const nameItem = piProbe1.identities.find(
    (entry) => entry.title === "Aarav Personal Profile",
  );
  assert.ok(nameItem);
  const nameFill = await sendVault(toolbar2, {
    action: "fill-personal-info",
    itemId: nameItem.itemId,
    editToken: nameItem.editToken,
    origin: piProbe1.formAutofill.origin,
    formSignature: piProbe1.formAutofill.formSignature,
  });
  assert.equal(nameFill.formFilled, true);

  const piProbe2 = await sendVault(toolbar2, { action: "probe-form-autofill" });
  const addrItem = piProbe2.identities.find(
    (entry) => entry.title === "42 MG Road",
  );
  assert.ok(addrItem);
  const addrFill = await sendVault(toolbar2, {
    action: "fill-personal-info",
    itemId: addrItem.itemId,
    editToken: addrItem.editToken,
    origin: piProbe2.formAutofill.origin,
    formSignature: piProbe2.formAutofill.formSignature,
  });
  assert.equal(addrFill.formFilled, true);
  await toolbar2.close();

  assert.equal(await site.locator("#name").inputValue(), "Aarav K Sharma");
  assert.equal(await site.locator("#street").inputValue(), "42 MG Road");
  assert.equal(await site.locator("#city").inputValue(), "Bengaluru");
  assert.equal(await site.locator("#postal").inputValue(), "560001");
  await site.close();

  // 11. Encrypted Backup v2 round-trip + Zero plaintext secrets in browser storage + Lock clears DOM!
  const { importEncryptedBackup } = await import(
    "../../packages/crypto/dist/index.js"
  );
  const { serializedBackup } = await sendVault(vault, {
    action: "export-backup",
    backupPassword: master,
  });
  const decryptedBackup = await importEncryptedBackup({
    owner: { issuer, subject: "phase1-subject" },
    backupPassword: master,
    serializedBackup,
  });
  assert.equal(decryptedBackup.manifest.version, 2);
  const backedUpTypes = new Set(
    decryptedBackup.items.map((entry) =>
      entry.plaintext.schema === 1 ? "LOGIN" : entry.plaintext.type,
    ),
  );
  for (const expected of [
    "LOGIN",
    "SECURE_NOTE",
    "PAYMENT_CARD",
    "BANK_ACCOUNT",
    "UPI_ACCOUNT",
    "PERSONAL_IDENTITY",
    "GOVERNMENT_ID",
  ]) {
    assert.ok(
      backedUpTypes.has(expected),
      `expected backup to include ${expected}`,
    );
  }

  // Zero plaintext secrets in chrome.storage.local or chrome.storage.session!
  const localDump = JSON.stringify(
    await vault.evaluate(() => globalThis.chrome.storage.local.get(null)),
  );
  const sessionDump = JSON.stringify(
    await vault.evaluate(() => globalThis.chrome.storage.session.get(null)),
  );
  for (const secret of [
    master,
    protectedSecret,
    "4111111111111111",
    passportNum,
    "AirlinePass#9876!",
  ]) {
    assert.ok(!localDump.includes(secret), "secret leaked to storage.local");
    assert.ok(!sessionDump.includes(secret), "secret leaked to storage.session");
  }

  // Lock vault -> verify plaintext titles cleared from view!
  await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "lock" } }),
  );
  await vault.getByRole("heading", { name: "Unlock PassLuma" }).waitFor();
  assert.equal(await vault.getByText("Primary Visa Card").count(), 0);
  assert.equal(await vault.getByText("India Passport").count(), 0);

  const lockedList = await vault.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "list-vault-items" } }),
  );
  assert.equal(lockedList.state, "locked");
  assert.equal(lockedList.inbox, undefined);

  assert.deepEqual(pageErrors, []);
});
