import { browser } from "wxt/browser";

export const BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY =
  "passluma.browser-password-manager-override";

interface ChromePrivacySettingDetails {
  value?: unknown;
  levelOfControl?: string;
}

interface ChromePrivacySetting {
  get(
    details: Record<string, never>,
    callback?: (result: ChromePrivacySettingDetails) => void,
  ): Promise<ChromePrivacySettingDetails> | void;
  set(
    details: { value: boolean; scope?: "regular" },
    callback?: () => void,
  ): Promise<void> | void;
  clear(
    details: { scope?: "regular" },
    callback?: () => void,
  ): Promise<void> | void;
}

function getPasswordSavingSetting(): ChromePrivacySetting | null {
  const chromeGlobal = (
    globalThis as {
      chrome?: {
        privacy?: {
          services?: {
            passwordSavingEnabled?: ChromePrivacySetting;
          };
        };
      };
    }
  ).chrome;
  return chromeGlobal?.privacy?.services?.passwordSavingEnabled ?? null;
}

function readSetting(
  setting: ChromePrivacySetting,
): Promise<ChromePrivacySettingDetails> {
  return new Promise((resolve, reject) => {
    try {
      const maybePromise = setting.get({}, (result) => {
        const lastError = (
          globalThis as { chrome?: { runtime?: { lastError?: { message?: string } } } }
        ).chrome?.runtime?.lastError;
        if (lastError) {
          reject(new Error(lastError.message ?? "privacy.get failed"));
          return;
        }
        resolve(result ?? {});
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, reject);
      }
    } catch (error) {
      reject(error);
    }
  });
}

function setSetting(
  setting: ChromePrivacySetting,
  value: boolean,
): Promise<void> {
  return new Promise((resolve, reject) => {
    try {
      const maybePromise = setting.set({ value, scope: "regular" }, () => {
        const lastError = (
          globalThis as { chrome?: { runtime?: { lastError?: { message?: string } } } }
        ).chrome?.runtime?.lastError;
        if (lastError) {
          reject(new Error(lastError.message ?? "privacy.set failed"));
          return;
        }
        resolve();
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, reject);
      }
    } catch (error) {
      reject(error);
    }
  });
}

function clearSetting(setting: ChromePrivacySetting): Promise<void> {
  return new Promise((resolve, reject) => {
    try {
      const maybePromise = setting.clear({ scope: "regular" }, () => {
        const lastError = (
          globalThis as { chrome?: { runtime?: { lastError?: { message?: string } } } }
        ).chrome?.runtime?.lastError;
        if (lastError) {
          reject(new Error(lastError.message ?? "privacy.clear failed"));
          return;
        }
        resolve();
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(resolve, reject);
      }
    } catch (error) {
      reject(error);
    }
  });
}

export interface BrowserPasswordManagerStatus {
  supported: boolean;
  enabled: boolean;
  controlledByThisExtension: boolean;
  levelOfControl: string;
}

export async function readBrowserPasswordManagerOverride(): Promise<boolean> {
  try {
    const stored = await browser.storage?.local?.get?.(
      BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY,
    );
    const value = stored?.[BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY];
    return typeof value === "boolean" ? value : true;
  } catch {
    return true;
  }
}

export async function getBrowserPasswordManagerStatus(): Promise<BrowserPasswordManagerStatus> {
  const enabled = await readBrowserPasswordManagerOverride();
  const setting = getPasswordSavingSetting();
  if (!setting) {
    return {
      supported: false,
      enabled,
      controlledByThisExtension: false,
      levelOfControl: "not_controllable",
    };
  }
  try {
    const details = await readSetting(setting);
    const levelOfControl =
      typeof details.levelOfControl === "string"
        ? details.levelOfControl
        : "not_controllable";
    return {
      supported: true,
      enabled,
      controlledByThisExtension:
        levelOfControl === "controlled_by_this_extension",
      levelOfControl,
    };
  } catch {
    return {
      supported: true,
      enabled,
      controlledByThisExtension: false,
      levelOfControl: "not_controllable",
    };
  }
}

export async function applyBrowserPasswordManagerOverride(
  disableBrowserPrompt: boolean,
): Promise<BrowserPasswordManagerStatus> {
  try {
    await browser.storage?.local?.set?.({
      [BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY]: disableBrowserPrompt,
    });
  } catch {
    // Best-effort preference persistence.
  }

  const setting = getPasswordSavingSetting();
  if (!setting) {
    return {
      supported: false,
      enabled: disableBrowserPrompt,
      controlledByThisExtension: false,
      levelOfControl: "not_controllable",
    };
  }

  try {
    if (disableBrowserPrompt) {
      const current = await readSetting(setting);
      if (
        current.levelOfControl === "controllable_by_this_extension" ||
        current.levelOfControl === "controlled_by_this_extension"
      ) {
        await setSetting(setting, false);
      }
    } else {
      await clearSetting(setting);
    }
  } catch {
    // Another higher-priority extension or enterprise policy may control it.
  }

  return getBrowserPasswordManagerStatus();
}

export async function syncBrowserPasswordManagerOverride(): Promise<BrowserPasswordManagerStatus> {
  const enabled = await readBrowserPasswordManagerOverride();
  return applyBrowserPasswordManagerOverride(enabled);
}
