const fs = require("node:fs");
const path = require("node:path");
const {
  withAndroidManifest,
  withAppBuildGradle,
  withDangerousMod,
  withEntitlementsPlist,
  withInfoPlist,
  withMainApplication,
  withXcodeProject,
} = require("expo/config-plugins");

const APP_GROUP = "group.com.passluma.app";
const ASSOCIATED_DOMAIN = "webcredentials:passluma.com";
const AUTOFILL_SERVICE_NAME = ".autofill.PassLumaAutofillService";
const AUTOFILL_ACTIVITY_NAME = ".autofill.PassLumaAutofillActivity";
const CREDENTIAL_SERVICE_NAME = ".autofill.PassLumaCredentialProviderService";
const PASSKEY_ACTIVITY_NAME = ".autofill.PassLumaPasskeyActivity";
const IOS_EXTENSION_NAME = "PassLumaAutofill";
const IOS_EXTENSION_BUNDLE_ID = "com.passluma.app.autofill";
const CHROMIUM_BROWSER_PACKAGES = [
  "com.android.chrome",
  "com.chrome.beta",
  "com.chrome.dev",
  "com.brave.browser",
  "com.microsoft.emmx",
  "com.vivaldi.browser",
  "com.opera.browser",
];

/**
 * Expo Config Plugin for PassLuma native Autofill & backup hardening (Continuous Native Generation):
 * - iOS: App Group + Associated Domains entitlements, copies CredentialProviderViewController.swift /
 *   Info.plist / entitlements into ios/PassLumaAutofill, and registers the app_extension target in Xcode.
 * - Android: android:allowBackup="false" (INV-03), copies PassLumaAutofillService.kt into the
 *   generated android/ package tree, and declares the AutofillService in AndroidManifest.xml.
 */
module.exports = function withPassLumaAutofill(config) {
  config = withInfoPlist(config, (mod) => {
    mod.modResults.PassLumaTeamId = "$(DEVELOPMENT_TEAM)";
    const activities = new Set(mod.modResults.NSUserActivityTypes ?? []);
    activities.add("ASCredentialExchangeActivity");
    mod.modResults.NSUserActivityTypes = [...activities];
    return mod;
  });

  config = withEntitlementsPlist(config, (mod) => {
    const groups = new Set(
      mod.modResults["com.apple.security.application-groups"] ?? [],
    );
    groups.add(APP_GROUP);
    mod.modResults["com.apple.security.application-groups"] = [...groups];

    const domains = new Set(
      mod.modResults["com.apple.developer.associated-domains"] ?? [],
    );
    domains.add(ASSOCIATED_DOMAIN);
    mod.modResults["com.apple.developer.associated-domains"] = [...domains];

    const keychainGroups = new Set(
      mod.modResults["keychain-access-groups"] ?? [],
    );
    keychainGroups.add(`$(AppIdentifierPrefix)${APP_GROUP}`);
    mod.modResults["keychain-access-groups"] = [...keychainGroups];
    mod.modResults[
      "com.apple.developer.authentication-services.autofill-credential-provider"
    ] = true;
    return mod;
  });

  config = withAndroidManifest(config, (mod) => {
    const app = mod.modResults.manifest.application?.[0];
    if (!app) return mod;

    // INV-03: Never allow Android Auto Backup to exfiltrate vault DB or device hints
    // and enforce HTTPS-only network transport at the OS manifest level.
    app.$ = app.$ ?? {};
    app.$["android:allowBackup"] = "false";
    app.$["android:usesCleartextTraffic"] = "false";

    app.service = app.service ?? [];
    let service = app.service.find(
      (s) => s.$?.["android:name"] === AUTOFILL_SERVICE_NAME,
    );
    if (!service) {
      service = {
        $: {
          "android:name": AUTOFILL_SERVICE_NAME,
          "android:label": "PassLuma Autofill",
          "android:permission": "android.permission.BIND_AUTOFILL_SERVICE",
          "android:exported": "true",
        },
        "intent-filter": [
          {
            action: [
              {
                $: {
                  "android:name": "android.service.autofill.AutofillService",
                },
              },
            ],
          },
        ],
      };
      app.service.push(service);
    }
    service["meta-data"] = service["meta-data"] ?? [];
    const hasMeta = service["meta-data"].some(
      (m) => m.$?.["android:name"] === "android.autofill",
    );
    if (!hasMeta) {
      service["meta-data"].push({
        $: {
          "android:name": "android.autofill",
          "android:resource": "@xml/autofill_service_config",
        },
      });
    }

    // Android 14+ Credential Manager Passkey Provider Service
    let credService = app.service.find(
      (s) => s.$?.["android:name"] === CREDENTIAL_SERVICE_NAME,
    );
    if (!credService) {
      credService = {
        $: {
          "android:name": CREDENTIAL_SERVICE_NAME,
          "android:label": "PassLuma Passkeys",
          "android:permission": "android.permission.BIND_CREDENTIAL_PROVIDER_SERVICE",
          "android:exported": "true",
        },
        "intent-filter": [
          {
            action: [
              {
                $: {
                  "android:name": "android.service.credentials.CredentialProviderService",
                },
              },
            ],
          },
        ],
        "meta-data": [
          {
            $: {
              "android:name": "android.credentials.provider",
              "android:resource": "@xml/passluma_credential_provider",
            },
          },
        ],
      };
      app.service.push(credService);
    }

    // Standard-launchMode overlay activity for zero-redirect BiometricPrompt & Search PassLuma bottom sheet
    app.activity = app.activity ?? [];
    let proxyActivity = app.activity.find(
      (a) => a.$?.["android:name"] === AUTOFILL_ACTIVITY_NAME,
    );
    if (!proxyActivity) {
      proxyActivity = { $: {} };
      app.activity.push(proxyActivity);
    }
    proxyActivity.$ = {
      ...proxyActivity.$,
      "android:name": AUTOFILL_ACTIVITY_NAME,
      "android:exported": "false",
      "android:launchMode": "standard",
      "android:excludeFromRecents": "true",
      "android:windowSoftInputMode": "adjustResize",
      "android:theme": "@style/Theme.PassLumaAutofillOverlay",
    };

    let passkeyActivity = app.activity.find(
      (a) => a.$?.["android:name"] === PASSKEY_ACTIVITY_NAME,
    );
    if (!passkeyActivity) {
      passkeyActivity = { $: {} };
      app.activity.push(passkeyActivity);
    }
    passkeyActivity.$ = {
      ...passkeyActivity.$,
      "android:name": PASSKEY_ACTIVITY_NAME,
      "android:exported": "false",
      "android:launchMode": "standard",
      "android:excludeFromRecents": "true",
      "android:theme": "@style/Theme.PassLumaAutofillOverlay",
    };

    // Android 11+ package visibility for querying Chromium 3P autofill state & settings
    mod.modResults.manifest.queries = mod.modResults.manifest.queries ?? [{}];
    const queries = mod.modResults.manifest.queries[0];
    queries.package = queries.package ?? [];
    for (const pkg of CHROMIUM_BROWSER_PACKAGES) {
      if (!queries.package.some((p) => p.$?.["android:name"] === pkg)) {
        queries.package.push({ $: { "android:name": pkg } });
      }
    }
    queries.intent = queries.intent ?? [];
    const hasPrefQuery = queries.intent.some((i) =>
      i.action?.some(
        (a) =>
          a.$?.["android:name"] === "android.intent.action.APPLICATION_PREFERENCES",
      ),
    );
    if (!hasPrefQuery) {
      queries.intent.push({
        action: [
          { $: { "android:name": "android.intent.action.APPLICATION_PREFERENCES" } },
        ],
        category: [
          { $: { "android:name": "android.intent.category.APP_BROWSER" } },
          { $: { "android:name": "android.intent.category.PREFERENCE" } },
        ],
      });
    }
    return mod;
  });

  // Add androidx.autofill (Inline Suggestions) & androidx.biometric (native BiometricPrompt overlay)
  config = withAppBuildGradle(config, (mod) => {
    for (const dep of [
      'implementation("androidx.autofill:autofill:1.1.0")',
      'implementation("androidx.biometric:biometric:1.1.0")',
      'implementation("androidx.credentials:credentials:1.5.0")',
      'implementation("com.google.android.play:integrity:1.4.0")',
    ]) {
      const artifact = dep.split('"')[1].split(":").slice(0, 2).join(":");
      if (!mod.modResults.contents.includes(artifact)) {
        mod.modResults.contents = mod.modResults.contents.replace(
          /dependencies\s*\{/,
          `dependencies {\n    ${dep}`,
        );
      }
    }
    return mod;
  });

  // Register PassLumaAutofillPackage in MainApplication.kt
  config = withMainApplication(config, (mod) => {
    const reg = "add(com.passluma.app.autofill.PassLumaAutofillPackage())";
    if (!mod.modResults.contents.includes("PassLumaAutofillPackage")) {
      mod.modResults.contents = mod.modResults.contents.replace(
        "PackageList(this).packages.apply {",
        `PackageList(this).packages.apply {\n          ${reg}`,
      );
    }
    return mod;
  });

  // Copy native Kotlin AutofillService & Bridge into generated android/ source tree during prebuild
  config = withDangerousMod(config, [
    "android",
    async (mod) => {
      const srcDir = path.join(
        mod.modRequest.projectRoot,
        "native-autofill",
        "android",
      );
      const destDir = path.join(
        mod.modRequest.platformProjectRoot,
        "app",
        "src",
        "main",
        "java",
        "com",
        "passluma",
        "app",
        "autofill",
      );
      fs.mkdirSync(destDir, { recursive: true });
      for (const file of [
        "PassLumaAutofillService.kt",
        "PassLumaAutofillBridge.kt",
        "PassLumaNativeCrypto.kt",
        "PassLumaPasskeyProvider.kt",
      ]) {
        fs.copyFileSync(path.join(srcDir, file), path.join(destDir, file));
      }

      const valuesDestDir = path.join(
        mod.modRequest.platformProjectRoot,
        "app",
        "src",
        "main",
        "res",
        "values",
      );
      fs.mkdirSync(valuesDestDir, { recursive: true });
      fs.copyFileSync(
        path.join(srcDir, "passluma_autofill_styles.xml"),
        path.join(valuesDestDir, "passluma_autofill_styles.xml"),
      );

      const xmlSrc = path.join(
        mod.modRequest.projectRoot,
        "native-autofill",
        "android",
        "autofill_service_config.xml",
      );
      const xmlDestDir = path.join(
        mod.modRequest.platformProjectRoot,
        "app",
        "src",
        "main",
        "res",
        "xml",
      );
      fs.mkdirSync(xmlDestDir, { recursive: true });
      fs.copyFileSync(
        xmlSrc,
        path.join(xmlDestDir, "autofill_service_config.xml"),
      );
      fs.copyFileSync(
        path.join(srcDir, "passluma_credential_provider.xml"),
        path.join(xmlDestDir, "passluma_credential_provider.xml"),
      );
      return mod;
    },
  ]);

  // Copy native Swift CredentialProvider files into generated ios/ directory during prebuild
  config = withDangerousMod(config, [
    "ios",
    async (mod) => {
      const srcDir = path.join(
        mod.modRequest.projectRoot,
        "native-autofill",
        "ios",
      );
      const destDir = path.join(
        mod.modRequest.platformProjectRoot,
        IOS_EXTENSION_NAME,
      );
      fs.mkdirSync(destDir, { recursive: true });
      for (const file of [
        "CredentialProviderViewController.swift",
        "Info.plist",
        "CredentialProvider.entitlements",
      ]) {
        fs.copyFileSync(path.join(srcDir, file), path.join(destDir, file));
      }
      // Copy native iOS UIPasteboard module (Universal Clipboard + expiration) into main PassLuma target
      const appDir = path.join(mod.modRequest.platformProjectRoot, "PassLuma");
      fs.mkdirSync(appDir, { recursive: true });
      for (const file of [
        "PassLumaClipboardModule.swift",
        "PassLumaClipboardModule.m",
      ]) {
        const src = path.join(srcDir, file);
        if (fs.existsSync(src)) {
          fs.copyFileSync(src, path.join(appDir, file));
        }
      }
      return mod;
    },
  ]);

  // Register the iOS PassLumaAutofill app_extension target & PassLumaClipboardModule in Xcode
  config = withXcodeProject(config, (mod) => {
    const xcodeProject = mod.modResults;
    const appTarget = xcodeProject.getFirstTarget();
    const appGroupKey = xcodeProject.findPBXGroupKey({ name: "PassLuma" });
    if (appTarget && appGroupKey) {
      for (const file of [
        "PassLuma/PassLumaClipboardModule.swift",
        "PassLuma/PassLumaClipboardModule.m",
      ]) {
        if (!xcodeProject.hasFile(file)) {
          xcodeProject.addSourceFile(
            file,
            { target: appTarget.uuid },
            appGroupKey,
          );
        }
      }
    }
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
        "CredentialProviderViewController.swift",
        "Info.plist",
        "CredentialProvider.entitlements",
      ],
      IOS_EXTENSION_NAME,
      IOS_EXTENSION_NAME,
    );

    const mainGroupId = xcodeProject.getFirstProject().firstProject.mainGroup;
    xcodeProject.addToPbxGroup(group.uuid, mainGroupId);

    xcodeProject.addBuildPhase(
      ["CredentialProviderViewController.swift"],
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
    xcodeProject.addFramework("AuthenticationServices.framework", {
      target: target.uuid,
    });
    xcodeProject.addFramework("LocalAuthentication.framework", {
      target: target.uuid,
    });

    const configs = xcodeProject.pbxXCBuildConfigurationSection();
    for (const key of Object.keys(configs)) {
      const entry = configs[key];
      if (
        entry &&
        typeof entry === "object" &&
        entry.buildSettings &&
        entry.buildSettings.PRODUCT_NAME === `"${IOS_EXTENSION_NAME}"`
      ) {
        entry.buildSettings.PRODUCT_BUNDLE_IDENTIFIER = IOS_EXTENSION_BUNDLE_ID;
        entry.buildSettings.IPHONEOS_DEPLOYMENT_TARGET = "16.0";
        entry.buildSettings.SWIFT_VERSION = "5.0";
        entry.buildSettings.INFOPLIST_FILE = `${IOS_EXTENSION_NAME}/Info.plist`;
        entry.buildSettings.CODE_SIGN_ENTITLEMENTS = `${IOS_EXTENSION_NAME}/CredentialProvider.entitlements`;
      }
    }

    return mod;
  });

  return config;
};
