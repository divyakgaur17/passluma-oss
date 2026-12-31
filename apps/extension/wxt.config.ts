import { defineConfig } from "wxt";
import tailwindcss from "@tailwindcss/vite";
import {
  readFileSync,
  writeFileSync,
  existsSync,
  readdirSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { origins, parseAuthConfig } from "./lib/config";
import devManifest from "./dev-public-key.json";

const isStoreRelease =
  process.env.PASSLUMA_CWS_RELEASE === "1" ||
  process.env.PASSLUMA_AMO_RELEASE === "1" ||
  process.env.PASSLUMA_SAFARI_RELEASE === "1";

if (isStoreRelease && !process.env.PASSLUMA_AUTH_CONFIG) {
  throw new Error(
    "PASSLUMA_AUTH_CONFIG is required when PASSLUMA_CWS_RELEASE=1, PASSLUMA_AMO_RELEASE=1, or PASSLUMA_SAFARI_RELEASE=1 to avoid bundling auth.local.json.",
  );
}

const configFile = resolve(
  process.env.PASSLUMA_AUTH_CONFIG ?? "auth.local.json",
);
const config =
  process.env.PASSLUMA_AUTH_CONFIG || existsSync(configFile)
    ? parseAuthConfig(JSON.parse(readFileSync(configFile, "utf8")))
    : null;
const hosts = config ? Object.values(origins(config)) : [];
if (config?.profileEndpoint) hosts.push(config.profileEndpoint);
if (config?.attachmentsEndpoint) hosts.push(config.attachmentsEndpoint);
const hostPermissions = [
  ...new Set(["https://*/*", ...hosts.map((host) => host + "/*")]),
];
const connectOrigins = [
  ...hosts,
  "https://api.pwnedpasswords.com",
  ...(config?.vaultSync ? ["wss://sync.passluma.com"] : []),
];
const policy =
  "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; img-src 'self' data: blob: https://icons.passluma.com; style-src 'self' 'unsafe-inline'; connect-src " +
  (connectOrigins.length ? connectOrigins.join(" ") : "'none'");

const toolbarIcons = {
  16: "icons/passluma-16.png",
  32: "icons/passluma-32.png",
};

export default defineConfig({
  ...(process.env.PASSLUMA_BUILD_DIR && {
    outDir: process.env.PASSLUMA_BUILD_DIR,
  }),
  modules: ["@wxt-dev/module-react"],
  manifestVersion: 3,
  hooks: {
    "build:manifestGenerated"(wxt, manifest) {
      if (wxt.config.browser !== "safari") return;
      // WebKit can deadlock when a service worker reads a CryptoKey from IndexedDB.
      manifest.background = { scripts: ["background.js"], persistent: false };
    },
    "build:done"(wxt) {
      if (wxt.config.browser !== "safari") return;
      // Safari's auto-generated background page omits <meta charset="utf-8">, causing
      // WebKit to decode background.js as Latin-1 and crash with a SyntaxError on UTF-8
      // characters (e.g. zxcvbn keyboard maps). A leading UTF-8 BOM guarantees UTF-8
      // decoding per WHATWG Encoding Standard without changing the manifest shape.
      const bom = Buffer.from([0xef, 0xbb, 0xbf]);
      const targets = [join(wxt.config.outDir, "background.js")];
      const contentScriptsDir = join(wxt.config.outDir, "content-scripts");
      if (existsSync(contentScriptsDir)) {
        for (const entry of readdirSync(contentScriptsDir)) {
          if (entry.endsWith(".js")) {
            targets.push(join(contentScriptsDir, entry));
          }
        }
      }
      for (const file of targets) {
        if (!existsSync(file)) continue;
        const data = readFileSync(file);
        if (
          data.length >= 3 &&
          data[0] === 0xef &&
          data[1] === 0xbb &&
          data[2] === 0xbf
        ) {
          continue;
        }
        writeFileSync(file, Buffer.concat([bom, data]));
      }
    },
  },
  webExt: { disabled: true },
  vite: () => ({
    plugins: [tailwindcss()],
    define: { __PASSLUMA_AUTH__: JSON.stringify(config) },
  }),
  manifest: ({ browser }) => {
    const isFirefox = browser === "firefox";
    const isSafari = browser === "safari";
    const isChromium = !isFirefox && !isSafari;
    const permissions = [
      ...(config && !isSafari ? (["identity"] as const) : []),
      "storage",
      "activeTab",
      "scripting",
      "alarms",
      "contextMenus",
      ...(isChromium ? (["offscreen"] as const) : []),
      "clipboardWrite",
      ...(!isSafari ? (["privacy"] as const) : []),
      ...(isSafari ? (["nativeMessaging"] as const) : []),
    ];
    return {
      name: "PassLuma — Password Manager",
      short_name: "PassLuma",
      description:
        "Zero-knowledge password manager for logins, passkeys, 2FA codes, and encrypted sync.",
      ...(isFirefox
        ? {
            browser_specific_settings: {
              gecko: {
                id: "passluma@passluma.com",
                strict_min_version: "140.0",
                data_collection_permissions: {
                  required: ["authenticationInfo"],
                },
              } as Record<string, unknown>,
              gecko_android: {
                strict_min_version: "142.0",
              },
            },
          }
        : isChromium
          ? {
              minimum_chrome_version: "123",
              ...(!isStoreRelease && { key: devManifest.key }),
            }
          : {}),
      icons: {
        ...toolbarIcons,
        48: "icons/passluma-48.png",
        128: "icons/passluma-128.png",
      },
      action: { default_title: "PassLuma", default_icon: toolbarIcons },
      permissions,
      host_permissions: hostPermissions,
      web_accessible_resources: [
        {
          resources: [
            "inline-search.html",
            "passkey-prompt.html",
            "icons/passluma-32.png",
          ],
          matches: ["https://*/*"],
          ...(isChromium && { use_dynamic_url: true }),
        },
      ],
      content_security_policy: { extension_pages: policy },
    };
  },
});
