#!/usr/bin/env node
/**
 * Builds the Safari MV3 Web Extension (`wxt build -b safari`) and syncs the
 * compiled web resources into the Xcode Safari Web Extension target directory:
 *   apps/desktop/apple-extensions/PassLumaSafariExtension/Resources/
 */

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(scriptDir, "..");
const safariBuildDir = join(
  repoRoot,
  "apps",
  "extension",
  ".output",
  "safari-mv3",
);
const targetResourcesDir = join(
  repoRoot,
  "apps",
  "desktop",
  "apple-extensions",
  "PassLumaSafariExtension",
  "Resources",
);

console.log("Building PassLuma Safari MV3 extension...");
execFileSync("pnpm", ["--filter", "@passluma/extension", "build:safari"], {
  cwd: repoRoot,
  env: {
    ...process.env,
    npm_config_manage_package_manager_versions: "false",
  },
  stdio: "inherit",
});

if (!existsSync(join(safariBuildDir, "manifest.json"))) {
  throw new Error(`Expected Safari manifest at ${safariBuildDir}/manifest.json`);
}

rmSync(targetResourcesDir, { recursive: true, force: true });
mkdirSync(targetResourcesDir, { recursive: true });
cpSync(safariBuildDir, targetResourcesDir, { recursive: true });

console.log(`Synced Safari Web Extension resources -> ${targetResourcesDir}`);

const iosExtensionDir = join(
  repoRoot,
  "apps",
  "mobile",
  "ios",
  "PassLumaSafariExtension",
);
if (existsSync(iosExtensionDir)) {
  const iosResourcesDir = join(iosExtensionDir, "Resources");
  rmSync(iosResourcesDir, { recursive: true, force: true });
  mkdirSync(iosResourcesDir, { recursive: true });
  cpSync(safariBuildDir, iosResourcesDir, { recursive: true });
  console.log(`Synced iOS Safari Web Extension resources -> ${iosResourcesDir}`);
}
