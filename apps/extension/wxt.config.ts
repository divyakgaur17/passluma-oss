import { defineConfig } from "wxt";
import tailwindcss from "@tailwindcss/vite";
import { readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { origins, parseAuthConfig } from "./lib/config";
import devManifest from "./dev-public-key.json";

if (
  process.env.PASSLUMA_CWS_RELEASE === "1" &&
  !process.env.PASSLUMA_AUTH_CONFIG
) {
  throw new Error(
    "PASSLUMA_AUTH_CONFIG is required when PASSLUMA_CWS_RELEASE=1 to avoid bundling auth.local.json.",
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
  webExt: { disabled: true },
  vite: () => ({
    plugins: [tailwindcss()],
    define: { __PASSLUMA_AUTH__: JSON.stringify(config) },
  }),
  manifest: {
    name: "PassLuma — Password Manager",
    short_name: "PassLuma",
    minimum_chrome_version: "123",
    ...(process.env.PASSLUMA_CWS_RELEASE !== "1" && { key: devManifest.key }),
    icons: {
      ...toolbarIcons,
      48: "icons/passluma-48.png",
      128: "icons/passluma-128.png",
    },
    action: { default_title: "PassLuma", default_icon: toolbarIcons },
    permissions: [
      ...(config ? (["identity"] as const) : []),
      "storage",
      "activeTab",
      "scripting",
      "alarms",
      "contextMenus",
      "offscreen",
      "clipboardWrite",
      "privacy",
    ],
    host_permissions: hostPermissions,
    web_accessible_resources: [
      {
        resources: [
          "inline-search.html",
          "passkey-prompt.html",
          "icons/passluma-32.png",
        ],
        matches: ["https://*/*"],
        use_dynamic_url: true,
      },
    ],
    content_security_policy: { extension_pages: policy },
  },
});
