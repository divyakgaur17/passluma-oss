import assert from "node:assert/strict";
import { createPublicKey, randomBytes, verify } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const EXTENSION_ID = "mobncpghklgglbgpeomlakfingibaoaj";

test("Notifications excludes weak and reused login alerts while Password Health keeps them", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-notifications-e2e-"));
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
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium",
    headless: true,
    viewport: { width: 1280, height: 800 },
    args: [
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
    if (!url.startsWith(config.profileEndpoint + "/")) return route.abort();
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
    return route.fulfill({ status: 200, json: {} });
  });

  const account = await context.newPage();
  account.on("pageerror", (err) => pageErrors.push(err.message));
  await account.goto(`chrome-extension://${EXTENSION_ID}/account.html`);
  await account.evaluate(
    (data) => globalThis.chrome.storage.session.set(data),
    {
      [`account.session.v1.${config.poolId}.${config.clientId}`]: {
        email: "notify-test@example.test",
        subject: "notify-subject",
        sessionId: "notify-session",
        accessToken: "notify-access",
        refreshToken: "notify-refresh",
        expiresAt: Date.now() + 900_000,
        deadline: Date.now() + 86_400_000,
      },
    },
  );
  await account.getByText("Signed in as notify-test@example.test.").waitFor();
  await account.getByRole("button", { name: "Continue on this browser" }).click();
  await account
    .locator(".astryx-toast")
    .filter({ hasText: "This browser is registered." })
    .waitFor();
  await account.close();

  const vault = await context.newPage();
  vault.on("pageerror", (err) => pageErrors.push(err.message));
  await vault.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
  const now = new Date();
  const seeded = await vault.evaluate(
    async ({ month, year }) => {
      const setup = await globalThis.chrome.runtime.sendMessage({
        vault: {
          action: "setup",
          sessionId: "notify-session",
          password: "MasterPass!2026#Notify",
        },
      });
      if (setup.state !== "unlocked") return { setup };
      for (const [title, url] of [
        ["Weak Site One", "https://one.example.test"],
        ["Weak Site Two", "https://two.example.test"],
      ]) {
        const res = await globalThis.chrome.runtime.sendMessage({
          vault: {
            action: "save-item",
            plaintext: {
              title,
              url,
              username: "alice@example.test",
              password: "password",
              notes: "",
              favorite: false,
              custom: [],
            },
          },
        });
        if (res.state !== "unlocked") return { res };
      }
      const card = await globalThis.chrome.runtime.sendMessage({
        vault: {
          action: "save-vault-item",
          plaintext: {
            type: "PAYMENT_CARD",
            title: "Expiring Visa",
            cardholderName: "Alice Example",
            cardNumber: "4111111111111111",
            expirationMonth: month,
            expirationYear: year,
            cardType: "credit",
            favorite: false,
            custom: [],
            notes: "",
          },
        },
      });
      return { ok: Boolean(card.itemChanged) };
    },
    { month: now.getUTCMonth() + 1, year: now.getUTCFullYear() },
  );
  assert.deepEqual(seeded, { ok: true });

  await vault.reload();
  const notificationsBtn = vault.getByRole("button", {
    name: /^Notifications/,
  });
  await vault
    .getByRole("button", { name: "Notifications 1", exact: true })
    .waitFor();
  await notificationsBtn.click();
  await vault.getByRole("heading", { name: "Notifications" }).waitFor();
  await vault.getByText("Payment card expires soon").waitFor();
  await vault.getByText("Expiring Visa").waitFor();
  assert.equal(await vault.getByText("Weak password").count(), 0);
  assert.equal(await vault.getByText("Reused password").count(), 0);

  await vault.getByRole("button", { name: "Preferences", exact: true }).click();
  await vault.getByLabel("Payment card expiry").waitFor();
  assert.equal(await vault.getByLabel("Weak passwords").count(), 0);
  assert.equal(await vault.getByLabel("Reused passwords").count(), 0);

  await vault.getByRole("button", { name: /Password Health/i }).click();
  await vault.getByRole("button", { name: /2 Reused/i }).waitFor();
  await vault.getByRole("button", { name: /2 Weak/i }).waitFor();

  assert.deepEqual(pageErrors, []);
});
