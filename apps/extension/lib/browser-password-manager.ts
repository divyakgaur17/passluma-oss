import { browser } from "wxt/browser";

export const BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY =
  "passluma.browser-password-manager-override";

interface PrivacySettingDetails {
  value?: unknown;
  levelOfControl?: string;
}

interface PrivacySetting {
  get(
    details: Record<string, never>,
    callback?: (result: PrivacySettingDetails) => void,
  ): Promise<PrivacySettingDetails> | void;
  set(
    details: { value: boolean },
    callback?: () => void,
  ): Promise<void> | void;
  clear(
    details: Record<string, never>,
    callback?: () => void,
  ): Promise<void> | void;
}

interface ResolvedPrivacySetting {
  setting: PrivacySetting;
  promiseOnly: boolean;
}

function getPasswordSavingSetting(): ResolvedPrivacySetting | null {
  // Firefox exposes Promise-only `browser.privacy` (passing a callback arg or
  // Chrome's `scope` property throws a WebExtension schema TypeError).
  const browserGlobal = (
    globalThis as {
      browser?: {
        privacy?: {
          services?: {
            passwordSavingEnabled?: PrivacySetting;
          };
        };
      };
    }
  ).browser;
  const firefoxSetting = browserGlobal?.privacy?.services?.passwordSavingEnabled;
  if (firefoxSetting) {
    return { setting: firefoxSetting, promiseOnly: true };
  }

  const chromeGlobal = (
    globalThis as {
      chrome?: {
        privacy?: {
          services?: {
            passwordSavingEnabled?: PrivacySetting;
          };
        };
      };
    }
  ).chrome;
  const chromeSetting = chromeGlobal?.privacy?.services?.passwordSavingEnabled;
  if (chromeSetting) {
    return { setting: chromeSetting, promiseOnly: false };
  }

  return null;
}

async function readSetting(
  resolved: ResolvedPrivacySetting,
): Promise<PrivacySettingDetails> {
  if (resolved.promiseOnly) {
    return (await resolved.setting.get({})) ?? {};
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (value: PrivacySettingDetails) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    try {
      const maybePromise = resolved.setting.get({}, (result) => {
        const lastError = (
          globalThis as {
            chrome?: { runtime?: { lastError?: { message?: string } } };
          }
        ).chrome?.runtime?.lastError;
        if (lastError) {
          fail(new Error(lastError.message ?? "privacy.get failed"));
          return;
        }
        finish(result ?? {});
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then((res) => finish(res ?? {}), fail);
      }
    } catch (error) {
      fail(error);
    }
  });
}

async function setSetting(
  resolved: ResolvedPrivacySetting,
  value: boolean,
): Promise<void> {
  // Omit `scope` so both Firefox (which rejects `scope`) and Chromium (which
  // defaults `scope` to `"regular"`) work identically.
  if (resolved.promiseOnly) {
    await resolved.setting.set({ value });
    return;
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    try {
      const maybePromise = resolved.setting.set({ value }, () => {
        const lastError = (
          globalThis as {
            chrome?: { runtime?: { lastError?: { message?: string } } };
          }
        ).chrome?.runtime?.lastError;
        if (lastError) {
          fail(new Error(lastError.message ?? "privacy.set failed"));
          return;
        }
        finish();
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(finish, fail);
      }
    } catch (error) {
      fail(error);
    }
  });
}

async function clearSetting(resolved: ResolvedPrivacySetting): Promise<void> {
  if (resolved.promiseOnly) {
    await resolved.setting.clear({});
    return;
  }
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve();
    };
    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      reject(error);
    };
    try {
      const maybePromise = resolved.setting.clear({}, () => {
        const lastError = (
          globalThis as {
            chrome?: { runtime?: { lastError?: { message?: string } } };
          }
        ).chrome?.runtime?.lastError;
        if (lastError) {
          fail(new Error(lastError.message ?? "privacy.clear failed"));
          return;
        }
        finish();
      });
      if (maybePromise && typeof maybePromise.then === "function") {
        maybePromise.then(finish, fail);
      }
    } catch (error) {
      fail(error);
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
