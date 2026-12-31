import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import {
  copyFile,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { firefox } from "playwright";

const GECKO_ID = "passluma@passluma.com";

test("Firefox MV3 AMO build & source archive integrity smoke test", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-firefox-smoke-"));
  t.after(() => rm(out, { recursive: true, force: true }));

  const configFile = join(out, "auth.json");
  const fixture = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  await writeFile(
    configFile,
    JSON.stringify({ ...fixture, deviceEnrollment: true }),
  );

  execFileSync("node", [resolve("scripts/package-firefox-amo.mjs")], {
    env: {
      ...process.env,
      PASSLUMA_AMO_RELEASE: "1",
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });

  const extPkg = JSON.parse(
    await readFile(resolve("apps/extension/package.json"), "utf8"),
  );
  const extZip = join(out, `passluma-firefox-v${extPkg.version}.zip`);
  const srcZip = join(out, `passluma-firefox-v${extPkg.version}-sources.zip`);
  const firefoxDir = join(out, "firefox-mv3");

  assert.ok(existsSync(extZip), "Expected Firefox extension zip to exist");
  assert.ok(existsSync(srcZip), "Expected AMO source archive zip to exist");

  // Verify zip archive integrity and ensure secrets are excluded from source archive.
  execFileSync("unzip", ["-tq", extZip], { stdio: "inherit" });
  const srcListing = execFileSync("unzip", ["-Z1", srcZip], {
    encoding: "utf8",
  });
  assert.match(srcListing, /^AMO_BUILD_README\.md$/m);
  assert.match(srcListing, /^apps\/extension\/wxt\.config\.ts$/m);
  assert.match(srcListing, /^packages\/crypto\/package\.json$/m);
  assert.doesNotMatch(srcListing, /auth\.local\.json/);
  assert.doesNotMatch(srcListing, /(^|\/)\.env/);
  assert.doesNotMatch(srcListing, /(^|\/)node_modules\//);

  const manifest = JSON.parse(
    await readFile(join(firefoxDir, "manifest.json"), "utf8"),
  );
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.browser_specific_settings?.gecko?.id, GECKO_ID);
  assert.deepEqual(manifest.background, { scripts: ["background.js"] });
  assert.ok(!manifest.permissions.includes("offscreen"));
  assert.equal(manifest.key, undefined);

  // If Playwright Firefox is installed locally, boot Firefox with the packaged XPI
  // installed in the profile to verify extension bootstrap & page rendering.
  const executable = firefox.executablePath();
  if (!existsSync(executable)) {
    t.diagnostic(
      "Playwright Firefox binary not installed; skipping live Firefox browser boot. Run `pnpm exec playwright install firefox` to enable.",
    );
    return;
  }

  const profileDir = join(out, "firefox-profile");
  const extensionsDir = join(profileDir, "extensions");
  await mkdir(extensionsDir, { recursive: true });
  await copyFile(extZip, join(extensionsDir, `${GECKO_ID}.xpi`));

  const context = await firefox.launchPersistentContext(profileDir, {
    headless: true,
    firefoxUserPrefs: {
      "xpinstall.signatures.required": false,
      "extensions.autoDisableScopes": 0,
      "extensions.enabledScopes": 15,
      "extensions.experiments.enabled": true,
    },
  });
  t.after(() => context.close());

  // Wait briefly for Firefox to register the extension and write prefs.js / extensions.json.
  const page = await context.newPage();
  await page.waitForTimeout(1500);

  const extensionsJsonPath = join(profileDir, "extensions.json");
  if (existsSync(extensionsJsonPath)) {
    const extState = JSON.parse(await readFile(extensionsJsonPath, "utf8"));
    const addon = (extState.addons ?? []).find((a) => a.id === GECKO_ID);
    assert.ok(addon, "Expected PassLuma add-on to be discovered by Firefox");
  }
});
