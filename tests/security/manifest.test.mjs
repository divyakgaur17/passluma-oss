import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

test("built extension limits executable code and site access", async () => {
  const output = new URL(
    "../../apps/extension/.output/chrome-mv3/",
    import.meta.url,
  );
  const manifest = JSON.parse(
    await readFile(new URL("manifest.json", output), "utf8"),
  );
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.minimum_chrome_version, "123");
  assert.deepEqual(manifest.optional_host_permissions ?? [], []);
  const allHosts = manifest.host_permissions ?? [];
  assert.ok(allHosts.includes("https://*/*"));
  const hosts = allHosts.filter((host) => host !== "https://*/*");
  if (hosts.length) {
    assert.ok([2, 3, 4].includes(hosts.length));
    if (hosts.length >= 3)
      assert.match(
        hosts[2],
        /^(?:https:\/\/[a-z0-9]{10}\.execute-api\.ap-south-1\.amazonaws\.com|https:\/\/api\.passluma\.com)\/\*$/,
      );
    if (hosts.length === 4)
      assert.match(
        hosts[3],
        /^https:\/\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3\.ap-south-1\.amazonaws\.com\/\*$/,
      );
    assert.match(
      hosts[0],
      /^https:\/\/cognito-idp\.[a-z0-9-]+\.amazonaws\.com\/\*$/,
    );
    assert.match(
      hosts[1],
      /^https:\/\/[a-z0-9-]+\.auth\.[a-z0-9-]+\.amazoncognito\.com\/\*$/,
    );
  }
  assert.deepEqual(manifest.permissions ?? [], [
    ...(hosts.length ? ["identity"] : []),
    "storage",
    "activeTab",
    "scripting",
    "alarms",
    "contextMenus",
    "offscreen",
    "clipboardWrite",
    "privacy",
  ]);
  const connectOrigins = [
    ...hosts.map((host) => new URL(host).origin),
    "https://api.pwnedpasswords.com",
  ];
  const actualCsp = manifest.content_security_policy.extension_pages;
  const baseCsp =
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; img-src 'self' data: blob: https://icons.passluma.com; style-src 'self' 'unsafe-inline'; connect-src " +
    connectOrigins.join(" ");
  const syncHubCsp = `${baseCsp} wss://sync.passluma.com`;
  assert.ok(
    actualCsp === baseCsp || actualCsp === syncHubCsp,
    `Unexpected extension_pages CSP: ${actualCsp}`,
  );
  assert.deepEqual(manifest.optional_permissions ?? [], []);
  assert.deepEqual(manifest.web_accessible_resources, [
    {
      resources: [
        "inline-search.html",
        "passkey-prompt.html",
        "icons/passluma-32.png",
      ],
      matches: ["https://*/*"],
      use_dynamic_url: true,
    },
  ]);
  const contentScripts = [...(manifest.content_scripts ?? [])]
    .map((entry) => ({
      ...entry,
      js: [...(entry.js ?? [])].sort(),
    }))
    .sort((a, b) => (a.js?.[0] ?? "").localeCompare(b.js?.[0] ?? ""));
  assert.deepEqual(contentScripts, [
    {
      matches: ["https://*/*"],
      all_frames: true,
      run_at: "document_idle",
      js: ["content-scripts/autofill.js"],
    },
    {
      matches: ["https://*/*"],
      all_frames: false,
      run_at: "document_start",
      js: [
        "content-scripts/login-submit.js",
        "content-scripts/passkey-bridge.js",
      ],
    },
    {
      matches: ["https://*/*"],
      all_frames: false,
      run_at: "document_start",
      world: "MAIN",
      js: ["content-scripts/passkey-page.js"],
    },
  ]);
  assert.equal(manifest.action.default_popup, "popup.html");
  assert.match(
    await readFile(new URL("account.html", output), "utf8"),
    /PassLuma account/,
  );
});

test("built Firefox MV3 extension enforces strict Gecko manifest and CSP invariants", async () => {
  const output = new URL(
    "../../apps/extension/.output/firefox-mv3/",
    import.meta.url,
  );
  const manifest = JSON.parse(
    await readFile(new URL("manifest.json", output), "utf8"),
  );
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.minimum_chrome_version, undefined);
  assert.equal(manifest.key, undefined);
  assert.deepEqual(manifest.browser_specific_settings, {
    gecko: {
      id: "passluma@passluma.com",
      strict_min_version: "140.0",
      data_collection_permissions: {
        required: ["authenticationInfo"],
      },
    },
    gecko_android: {
      strict_min_version: "142.0",
    },
  });
  assert.deepEqual(manifest.background, { scripts: ["background.js"] });
  assert.deepEqual(manifest.optional_host_permissions ?? [], []);
  const allHosts = manifest.host_permissions ?? [];
  assert.ok(allHosts.includes("https://*/*"));
  const hosts = allHosts.filter((host) => host !== "https://*/*");
  if (hosts.length) {
    assert.ok([2, 3, 4].includes(hosts.length));
  }
  assert.deepEqual(manifest.permissions ?? [], [
    ...(hosts.length ? ["identity"] : []),
    "storage",
    "activeTab",
    "scripting",
    "alarms",
    "contextMenus",
    "clipboardWrite",
    "privacy",
  ]);
  assert.ok(!(manifest.permissions ?? []).includes("offscreen"));
  const connectOrigins = [
    ...hosts.map((host) => new URL(host).origin),
    "https://api.pwnedpasswords.com",
  ];
  const actualCsp = manifest.content_security_policy.extension_pages;
  const baseCsp =
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; img-src 'self' data: blob: https://icons.passluma.com; style-src 'self' 'unsafe-inline'; connect-src " +
    connectOrigins.join(" ");
  const syncHubCsp = `${baseCsp} wss://sync.passluma.com`;
  assert.ok(
    actualCsp === baseCsp || actualCsp === syncHubCsp,
    `Unexpected Firefox extension_pages CSP: ${actualCsp}`,
  );
  assert.deepEqual(manifest.optional_permissions ?? [], []);
  assert.deepEqual(manifest.web_accessible_resources, [
    {
      resources: [
        "inline-search.html",
        "passkey-prompt.html",
        "icons/passluma-32.png",
      ],
      matches: ["https://*/*"],
    },
  ]);
  const contentScripts = [...(manifest.content_scripts ?? [])]
    .map((entry) => ({
      ...entry,
      js: [...(entry.js ?? [])].sort(),
    }))
    .sort((a, b) => (a.js?.[0] ?? "").localeCompare(b.js?.[0] ?? ""));
  assert.deepEqual(contentScripts, [
    {
      matches: ["https://*/*"],
      all_frames: true,
      run_at: "document_idle",
      js: ["content-scripts/autofill.js"],
    },
    {
      matches: ["https://*/*"],
      all_frames: false,
      run_at: "document_start",
      js: [
        "content-scripts/login-submit.js",
        "content-scripts/passkey-bridge.js",
      ],
    },
    {
      matches: ["https://*/*"],
      all_frames: false,
      run_at: "document_start",
      world: "MAIN",
      js: ["content-scripts/passkey-page.js"],
    },
  ]);
  assert.equal(manifest.action.default_popup, "popup.html");
  assert.match(
    await readFile(new URL("account.html", output), "utf8"),
    /PassLuma account/,
  );
});

test("built Safari MV3 extension enforces strict Safari manifest, nativeMessaging, and CSP invariants", async () => {
  const output = new URL(
    "../../apps/extension/.output/safari-mv3/",
    import.meta.url,
  );
  const manifest = JSON.parse(
    await readFile(new URL("manifest.json", output), "utf8"),
  );
  assert.equal(manifest.manifest_version, 3);
  assert.equal(typeof manifest.description, "string");
  assert.ok(
    manifest.description.length > 0 && manifest.description.length <= 112,
    `Safari manifest description must be <= 112 chars for App Store Connect (90849), got ${manifest.description.length}`,
  );
  assert.equal(manifest.minimum_chrome_version, undefined);
  assert.equal(manifest.key, undefined);
  assert.equal(manifest.browser_specific_settings, undefined);
  assert.deepEqual(manifest.background, {
    scripts: ["background.js"],
    persistent: false,
  });
  // Safari's auto-generated non-persistent background page omits <meta charset="utf-8">;
  // verify background.js carries a leading UTF-8 BOM so WebKit never decodes it as Latin-1.
  const backgroundBytes = await readFile(new URL("background.js", output));
  assert.deepEqual(
    [backgroundBytes[0], backgroundBytes[1], backgroundBytes[2]],
    [0xef, 0xbb, 0xbf],
    "Safari background.js must start with a UTF-8 BOM",
  );
  assert.deepEqual(manifest.optional_host_permissions ?? [], []);
  const allHosts = manifest.host_permissions ?? [];
  assert.ok(allHosts.includes("https://*/*"));
  const hosts = allHosts.filter((host) => host !== "https://*/*");
  if (hosts.length) {
    assert.ok([2, 3, 4].includes(hosts.length));
  }
  assert.deepEqual(manifest.permissions ?? [], [
    "storage",
    "activeTab",
    "scripting",
    "alarms",
    "contextMenus",
    "clipboardWrite",
    "nativeMessaging",
  ]);
  assert.ok(!(manifest.permissions ?? []).includes("offscreen"));
  assert.ok(!(manifest.permissions ?? []).includes("privacy"));
  const connectOrigins = [
    ...hosts.map((host) => new URL(host).origin),
    "https://api.pwnedpasswords.com",
  ];
  const actualCsp = manifest.content_security_policy.extension_pages;
  const baseCsp =
    "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; img-src 'self' data: blob: https://icons.passluma.com; style-src 'self' 'unsafe-inline'; connect-src " +
    connectOrigins.join(" ");
  const syncHubCsp = `${baseCsp} wss://sync.passluma.com`;
  assert.ok(
    actualCsp === baseCsp || actualCsp === syncHubCsp,
    `Unexpected Safari extension_pages CSP: ${actualCsp}`,
  );
  assert.deepEqual(manifest.optional_permissions ?? [], []);
  assert.deepEqual(manifest.web_accessible_resources, [
    {
      resources: [
        "inline-search.html",
        "passkey-prompt.html",
        "icons/passluma-32.png",
      ],
      matches: ["https://*/*"],
    },
  ]);
  assert.equal(manifest.action.default_popup, "popup.html");
  assert.match(
    await readFile(new URL("account.html", output), "utf8"),
    /PassLuma account/,
  );
});
