const fs = require("node:fs");
const path = require("node:path");
const { withDangerousMod, withXcodeProject } = require("expo/config-plugins");

const IOS_EXTENSION_NAME = "PassLumaSafariExtension";
const IOS_EXTENSION_BUNDLE_ID = "com.passluma.app.safari-extension";

/**
 * Expo Config Plugin for PassLuma's iOS Safari Web Extension:
 * - Copies shared SafariWebExtensionHandler.swift and compiled Safari MV3 web
 *   resources from apps/desktop/apple-extensions/PassLumaSafariExtension/ plus
 *   iOS Info.plist & entitlements from apps/mobile/native-safari/ios/.
 * - Registers the PassLumaSafariExtension app_extension target in Xcode and
 *   copies compiled web resources into the flat iOS .appex bundle root.
 */
module.exports = function withPassLumaSafariExtension(config) {
  config = withDangerousMod(config, [
    "ios",
    async (mod) => {
      const projectRoot = mod.modRequest.projectRoot;
      const sharedSafariDir = path.resolve(
        projectRoot,
        "..",
        "desktop",
        "apple-extensions",
        "PassLumaSafariExtension",
      );
      const iosMetaDir = path.join(projectRoot, "native-safari", "ios");
      const destDir = path.join(
        mod.modRequest.platformProjectRoot,
        IOS_EXTENSION_NAME,
      );
      fs.mkdirSync(destDir, { recursive: true });

      fs.copyFileSync(
        path.join(sharedSafariDir, "SafariWebExtensionHandler.swift"),
        path.join(destDir, "SafariWebExtensionHandler.swift"),
      );
      fs.copyFileSync(
        path.join(iosMetaDir, "PassLumaSafariExtension-Info.plist"),
        path.join(destDir, "PassLumaSafariExtension-Info.plist"),
      );
      fs.copyFileSync(
        path.join(iosMetaDir, "PassLumaSafariExtension.entitlements"),
        path.join(destDir, "PassLumaSafariExtension.entitlements"),
      );

      const srcResources = path.join(sharedSafariDir, "Resources");
      const destResources = path.join(destDir, "Resources");
      if (!fs.existsSync(path.join(srcResources, "manifest.json"))) {
        throw new Error(
          `Missing compiled Safari extension resources at ${srcResources}. Run 'pnpm sync:safari' first.`,
        );
      }
      fs.rmSync(destResources, { recursive: true, force: true });
      fs.cpSync(srcResources, destResources, { recursive: true });
      return mod;
    },
  ]);

  config = withXcodeProject(config, (mod) => {
    const xcodeProject = mod.modResults;
    const existingTarget = xcodeProject.pbxTargetByName(IOS_EXTENSION_NAME);
    if (existingTarget) return mod;

    const target = xcodeProject.addTarget(
      IOS_EXTENSION_NAME,
      "app_extension",
      IOS_EXTENSION_NAME,
      IOS_EXTENSION_BUNDLE_ID,
    );

    const group = xcodeProject.addPbxGroup(
      [
        "SafariWebExtensionHandler.swift",
        "PassLumaSafariExtension-Info.plist",
        "PassLumaSafariExtension.entitlements",
      ],
      IOS_EXTENSION_NAME,
      IOS_EXTENSION_NAME,
    );

    const mainGroupId = xcodeProject.getFirstProject().firstProject.mainGroup;
    xcodeProject.addToPbxGroup(group.uuid, mainGroupId);

    xcodeProject.addBuildPhase(
      ["SafariWebExtensionHandler.swift"],
      "PBXSourcesBuildPhase",
      "Sources",
      target.uuid,
    );
    xcodeProject.addBuildPhase(
      [],
      "PBXFrameworksBuildPhase",
      "Frameworks",
      target.uuid,
    );
    xcodeProject.addFramework("SafariServices.framework", {
      target: target.uuid,
    });
    xcodeProject.addFramework("AuthenticationServices.framework", {
      target: target.uuid,
    });
    xcodeProject.addFramework("LocalAuthentication.framework", {
      target: target.uuid,
    });
    xcodeProject.addFramework("Security.framework", {
      target: target.uuid,
    });

    // Copy compiled Safari MV3 web resources directly into the flat iOS .appex
    // root so manifest.json, background.js, chunks/, assets/, content-scripts/,
    // icons/, and *.html are always up to date with dynamic Vite chunk hashes.
    xcodeProject.addBuildPhase(
      [],
      "PBXShellScriptBuildPhase",
      "Copy Safari Web Extension Resources",
      target.uuid,
      {
        shellPath: "/bin/sh",
        shellScript: [
          "set -e",
          'SRC="${SRCROOT}/PassLumaSafariExtension/Resources"',
          'DST="${TARGET_BUILD_DIR}/${UNLOCALIZED_RESOURCES_FOLDER_PATH}"',
          'if [ ! -f "$SRC/manifest.json" ]; then',
          '  echo "error: Missing Safari web resources at $SRC/manifest.json" >&2',
          "  exit 1",
          "fi",
          'mkdir -p "$DST"',
          'cp -R "$SRC/." "$DST/"',
        ].join("\n"),
      },
    );

    const configs = xcodeProject.pbxXCBuildConfigurationSection();
    const marketingVersion = mod.version || "1.0.6";
    const buildNumber = mod.ios?.buildNumber || "12";
    for (const key of Object.keys(configs)) {
      const entry = configs[key];
      if (
        entry &&
        typeof entry === "object" &&
        entry.buildSettings &&
        entry.buildSettings.PRODUCT_NAME === `"${IOS_EXTENSION_NAME}"`
      ) {
        entry.buildSettings.DEVELOPMENT_TEAM = "82CR736PX9";
        entry.buildSettings.PRODUCT_BUNDLE_IDENTIFIER = IOS_EXTENSION_BUNDLE_ID;
        entry.buildSettings.IPHONEOS_DEPLOYMENT_TARGET = "16.0";
        entry.buildSettings.SWIFT_VERSION = "5.0";
        entry.buildSettings.TARGETED_DEVICE_FAMILY = '"1,2"';
        entry.buildSettings.MARKETING_VERSION = marketingVersion;
        entry.buildSettings.CURRENT_PROJECT_VERSION = buildNumber;
        entry.buildSettings.INFOPLIST_FILE = `${IOS_EXTENSION_NAME}/PassLumaSafariExtension-Info.plist`;
        entry.buildSettings.CODE_SIGN_ENTITLEMENTS = `${IOS_EXTENSION_NAME}/PassLumaSafariExtension.entitlements`;
        entry.buildSettings.SKIP_INSTALL = "YES";
        entry.buildSettings.APPLICATION_EXTENSION_API_ONLY = "YES";
      }
    }

    return mod;
  });

  return config;
};
