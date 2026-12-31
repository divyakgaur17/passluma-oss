#!/usr/bin/env node
/**
 * Packages the PassLuma Firefox MV3 extension for Mozilla Add-ons (AMO):
 *   1. Builds `apps/extension/.output/firefox-mv3` via `wxt build -b firefox`.
 *   2. Archives the built extension as `passluma-firefox-v<version>.zip`
 *      (with `manifest.json` at the ZIP root).
 *   3. Archives reproducible monorepo source code (excluding secrets,
 *      `node_modules`, build outputs, and `.git`) as
 *      `passluma-firefox-v<version>-sources.zip` with `AMO_BUILD_README.md`.
 *
 * For a production AMO release, pass:
 *   PASSLUMA_AMO_RELEASE=1 PASSLUMA_AUTH_CONFIG=/path/to/auth.prod.json pnpm package:firefox
 */

import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");
const extDir = join(repoRoot, "apps", "extension");
const extPkg = JSON.parse(readFileSync(join(extDir, "package.json"), "utf8"));
const version = extPkg.version;

const outRoot = process.env.PASSLUMA_BUILD_DIR
  ? resolve(process.env.PASSLUMA_BUILD_DIR)
  : join(extDir, ".output");
const firefoxBuildDir = join(outRoot, "firefox-mv3");
const extensionZip = join(outRoot, `passluma-firefox-v${version}.zip`);
const sourcesZip = join(outRoot, `passluma-firefox-v${version}-sources.zip`);

const buildEnv = {
  ...process.env,
  npm_config_manage_package_manager_versions: "false",
};

console.log(`Building PassLuma Firefox MV3 v${version}...`);
execFileSync("pnpm", ["--filter", "@passluma/extension", "build:firefox"], {
  cwd: repoRoot,
  env: buildEnv,
  stdio: "inherit",
});

const manifestPath = join(firefoxBuildDir, "manifest.json");
if (!existsSync(manifestPath)) {
  throw new Error(`Expected built manifest at ${manifestPath}`);
}

const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
if (manifest.manifest_version !== 3) {
  throw new Error(`Expected MV3 manifest, got ${manifest.manifest_version}`);
}
if (!manifest.browser_specific_settings?.gecko?.id) {
  throw new Error("Missing browser_specific_settings.gecko.id in manifest");
}
if (manifest.permissions?.includes("offscreen")) {
  throw new Error("Chrome-only offscreen permission must not be in Firefox manifest");
}
if (manifest.key) {
  throw new Error("Chrome dev manifest.key must not be in Firefox manifest");
}

mkdirSync(outRoot, { recursive: true });
rmSync(extensionZip, { force: true });
rmSync(sourcesZip, { force: true });

execFileSync("zip", ["-rq", extensionZip, "."], {
  cwd: firefoxBuildDir,
  stdio: "inherit",
});

const stagingDir = mkdtempSync(join(tmpdir(), "passluma-amo-sources-"));
try {
  const excludedNames = new Set([
    "node_modules",
    ".output",
    ".wxt",
    ".turbo",
    ".next",
    ".git",
    ".DS_Store",
    "dist",
    "auth.local.json",
  ]);

  const copyFiltered = (src, dest) => {
    cpSync(src, dest, {
      recursive: true,
      filter: (sourcePath) => {
        const name = sourcePath.split("/").pop() ?? "";
        if (excludedNames.has(name)) return false;
        if (name.startsWith(".env")) return false;
        return true;
      },
    });
  };

  for (const rootFile of [
    "package.json",
    "pnpm-workspace.yaml",
    "pnpm-lock.yaml",
    ".nvmrc",
    "LICENSE",
    "PRIVACY.md",
    "README.md",
  ]) {
    const full = join(repoRoot, rootFile);
    if (existsSync(full)) {
      cpSync(full, join(stagingDir, rootFile));
    }
  }

  for (const pkgName of ["config", "crypto", "ui", "vault-core"]) {
    const src = join(repoRoot, "packages", pkgName);
    if (existsSync(src)) {
      copyFiltered(src, join(stagingDir, "packages", pkgName));
    }
  }

  copyFiltered(extDir, join(stagingDir, "apps", "extension"));

  const authConfigArg = process.env.PASSLUMA_AUTH_CONFIG
    ? resolve(process.env.PASSLUMA_AUTH_CONFIG)
    : null;
  if (authConfigArg && existsSync(authConfigArg)) {
    cpSync(authConfigArg, join(stagingDir, "auth.amo-prod.json"));
  }

  const buildCmd = authConfigArg
    ? "PASSLUMA_AMO_RELEASE=1 PASSLUMA_AUTH_CONFIG=./auth.amo-prod.json pnpm --filter @passluma/extension build:firefox"
    : "pnpm --filter @passluma/extension build:firefox";

  writeFileSync(
    join(stagingDir, "AMO_BUILD_README.md"),
    `# PassLuma Firefox MV3 — Reproducible Build Instructions (v${version})

## Build Environment
- Operating System: macOS or Linux
- Node.js: 24.x (see \`.nvmrc\`, tested with Node 24.11+ / 26.x)
- Package manager: \`pnpm\` (see \`packageManager\` in \`package.json\`)

## Build Steps

1. Install dependencies from the archive root:
   \`\`\`bash
   pnpm install --frozen-lockfile
   \`\`\`
2. Build workspace packages and the Firefox MV3 extension:
   \`\`\`bash
   pnpm --filter @passluma/crypto --filter @passluma/vault-core --filter @passluma/ui build
   ${buildCmd}
   \`\`\`

3. The compiled extension is emitted to:
   \`apps/extension/.output/firefox-mv3/\`

## Notes for Mozilla Reviewers
- \`browser_specific_settings.gecko.id\`: \`passluma@passluma.com\`
- \`strict_min_version\`: \`140.0\` (desktop), \`142.0\` (Android)
- \`auth.amo-prod.json\` contains only public endpoint URLs and public Cognito client IDs (no private keys or secrets).
- Zero remote code execution: strict CSP \`script-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'\`.
- Cryptography: Argon2id v19 (64 MiB, t=3, p=1) + AES-256-GCM with canonical AAD inside \`packages/crypto\`.
`,
  );

  execFileSync("zip", ["-rq", sourcesZip, "."], {
    cwd: stagingDir,
    stdio: "inherit",
  });
} finally {
  rmSync(stagingDir, { recursive: true, force: true });
}

console.log(`Created Firefox extension archive: ${extensionZip}`);
console.log(`Created AMO source-code archive:   ${sourcesZip}`);
