import assert from "node:assert/strict";
import {
  mkdtemp,
  readFile,
  writeFile,
  rm,
  cp,
  readdir,
  mkdir,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createRequire } from "node:module";
import test from "node:test";
import { chromium } from "playwright";
const require = createRequire(
  new URL("../../services/api/package.json", import.meta.url),
);
const { build } = require("esbuild");

test("recovery introduction, lost-key help, cancellation and messaging failures remain usable", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "passluma-recovery-ui-"));
  let context;
  t.after(async () => {
    await context?.close();
    await rm(dir, { recursive: true, force: true });
  });
  const { key } = JSON.parse(
    await readFile("apps/extension/dev-public-key.json", "utf8"),
  );
  await writeFile(
    join(dir, "manifest.json"),
    JSON.stringify({
      manifest_version: 3,
      name: "PassLuma recovery UI test",
      version: "1.0",
      key,
    }),
  );
  const html = await readFile(
    "apps/extension/.output/chrome-mv3/popup.html",
    "utf8",
  );
  const styles = [...html.matchAll(/href="(\/assets\/[^"]+\.css)"/g)].map(
    (m) => m[1],
  );
  await mkdir(join(dir, "assets"));
  const buildPath = resolve("apps/extension/.output/chrome-mv3");
  for (const asset of await readdir(join(buildPath, "assets"))) {
    if (asset.startsWith("inter-latin-") && asset.endsWith(".woff2")) {
      await cp(join(buildPath, "assets", asset), join(dir, "assets", asset));
    }
  }
  for (const path of styles)
    await cp(
      resolve("apps/extension/.output/chrome-mv3" + path),
      join(dir, path),
    );
  await writeFile(
    join(dir, "test.html"),
    `<!doctype html><html data-theme="dark"><head>${styles.map((path) => `<link rel="stylesheet" href="${path}">`).join("")}</head><body><div id="root"></div><script type="module" src="test.js"></script></body></html>`,
  );
  await build({
    stdin: {
      resolveDir: process.cwd(),
      loader: "tsx",
      contents: `
    import React, { useState } from '${resolve("apps/extension/node_modules/react/index.js")}';
    import { createRoot } from '${resolve("apps/extension/node_modules/react-dom/client.js")}';
    import { ActionToastViewport } from './apps/extension/components/action-toast.tsx';
    import { AuthScreenShell } from './apps/extension/components/auth-screen-shell.tsx';
    import { RecoveryDeviceLossPanel } from './apps/extension/entrypoints/vault/vault-auth-views.tsx';
    import { PopupAuthGate } from './apps/extension/entrypoints/popup/auth-gate.tsx';
    function App() { if(location.hash === '#popup') return <PopupAuthGate theme="dark" stateName="locked" accountEmail="tester@example.test" trustedBrowserEmail={undefined} onUseEmailVerification={()=>{}} inlineSignIn={true} hasVaultApi={true} hasAccounts={true} password="" onPasswordChange={()=>{}} keepUnlocked={true} onToggleKeepUnlocked={()=>{}} busy={false} error="" onUnlock={async()=>{}}/>; const [busy, setBusy] = useState(false); const [error,setError] = useState(''); return <AuthScreenShell hideCard belowCard={<><RecoveryDeviceLossPanel sessionId="synthetic" busy={busy} setBusy={setBusy} onError={setError} onRecovered={()=>{}}/>{error && <p role="alert">{error}</p>}</>}/>; }
    createRoot(document.getElementById('root')).render(<ActionToastViewport><App/></ActionToastViewport>);
  `,
    },
    outfile: join(dir, "test.js"),
    bundle: true,
    format: "esm",
    jsx: "automatic",
    nodePaths: [resolve("apps/extension/node_modules")],
  });
  context = await chromium.launchPersistentContext(join(dir, "profile"), {
    channel: "chromium",
    args: ["--disable-extensions-except=" + dir, "--load-extension=" + dir],
  });
  const page = await context.newPage();
  await page.goto(
    "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/test.html",
  );
  await page
    .getByRole("heading", { name: "Recover access to your vault" })
    .waitFor();
  if (process.env.PASSLUMA_SCREENSHOT_DIR)
    await page.screenshot({
      path: join(process.env.PASSLUMA_SCREENSHOT_DIR, "recovery-intro.png"),
    });
  await page.getByRole("button", { name: "Lost your key?" }).click();
  await page
    .getByText("Without your master password or recovery key", { exact: false })
    .waitFor();
  await page.getByRole("button", { name: "Back to recovery" }).click();
  await page.getByRole("button", { name: "Start recovery" }).click();
  await page.getByLabel("Recovery key", { exact: true }).fill("A".repeat(52));
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await page.getByRole("button", { name: "Start recovery" }).click();
  assert.equal(
    await page.getByLabel("Recovery key", { exact: true }).inputValue(),
    "",
  );
  await page.getByLabel("Recovery key", { exact: true }).fill("A".repeat(52));
  await page
    .getByRole("button", { name: "Recover and enroll this browser" })
    .click();
  await page
    .getByRole("alert")
    .filter({ hasText: "Couldn’t reach PassLuma" })
    .waitFor();
  assert.equal(
    await page.getByRole("button", { name: "Cancel", exact: true }).isEnabled(),
    true,
  );
  await page.goto(
    "chrome-extension://mobncpghklgglbgpeomlakfingibaoaj/test.html#popup",
  );
  await page.reload();
  await page.setViewportSize({ width: 400, height: 600 });
  const popup = page.locator(".popup-auth");
  await popup.waitFor();
  assert.deepEqual(
    await popup.evaluate((el) => ({
      width: el.getBoundingClientRect().width,
      height: el.getBoundingClientRect().height,
    })),
    { width: 400, height: 600 },
  );
  assert.equal(
    await page.getByRole("link", { name: "Forgot password?" }).isVisible(),
    true,
  );
  if (process.env.PASSLUMA_SCREENSHOT_DIR)
    await page.screenshot({
      path: join(process.env.PASSLUMA_SCREENSHOT_DIR, "popup-unlock.png"),
    });
});
