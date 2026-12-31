import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const storageMap = new Map<string, unknown>();

vi.mock("wxt/browser", () => ({
  browser: {
    storage: {
      local: {
        get: vi.fn(async (key: string) => ({ [key]: storageMap.get(key) })),
        set: vi.fn(async (entries: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(entries)) {
            storageMap.set(k, v);
          }
        }),
      },
    },
  },
}));

import {
  BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY,
  applyBrowserPasswordManagerOverride,
  getBrowserPasswordManagerStatus,
  syncBrowserPasswordManagerOverride,
} from "./browser-password-manager";

describe("browser-password-manager", () => {
  const originalChrome = (globalThis as { chrome?: unknown }).chrome;
  const originalBrowser = (globalThis as { browser?: unknown }).browser;
  let levelOfControl = "controllable_by_this_extension";
  let settingValue: boolean | undefined = true;
  let setCalls: Array<Record<string, unknown>> = [];
  let clearCalls: Array<Record<string, unknown>> = [];

  beforeEach(() => {
    storageMap.clear();
    levelOfControl = "controllable_by_this_extension";
    settingValue = true;
    setCalls = [];
    clearCalls = [];
    delete (globalThis as { browser?: unknown }).browser;

    (globalThis as { chrome?: unknown }).chrome = {
      runtime: {},
      privacy: {
        services: {
          passwordSavingEnabled: {
            get: (_details: Record<string, never>, cb?: (r: unknown) => void) => {
              const res = { value: settingValue, levelOfControl };
              cb?.(res);
            },
            set: (
              details: Record<string, unknown>,
              cb?: () => void,
            ) => {
              setCalls.push(details);
              settingValue = details.value as boolean;
              levelOfControl = "controlled_by_this_extension";
              cb?.();
            },
            clear: (details: Record<string, unknown>, cb?: () => void) => {
              clearCalls.push(details);
              settingValue = true;
              levelOfControl = "controllable_by_this_extension";
              cb?.();
            },
          },
        },
      },
    };
  });

  afterEach(() => {
    (globalThis as { chrome?: unknown }).chrome = originalChrome;
    (globalThis as { browser?: unknown }).browser = originalBrowser;
  });

  it("disables browser password saving by default on sync", async () => {
    const status = await syncBrowserPasswordManagerOverride();
    expect(status.supported).toBe(true);
    expect(status.enabled).toBe(true);
    expect(status.controlledByThisExtension).toBe(true);
    expect(setCalls).toEqual([{ value: false }]);
    expect(storageMap.get(BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY)).toBe(true);
  });

  it("clears the browser override when user turns it off", async () => {
    await syncBrowserPasswordManagerOverride();
    const status = await applyBrowserPasswordManagerOverride(false);
    expect(status.enabled).toBe(false);
    expect(status.controlledByThisExtension).toBe(false);
    expect(clearCalls).toEqual([{}]);
    expect(storageMap.get(BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY)).toBe(false);
  });

  it("uses Firefox Promise-only browser.privacy without scope or callback args", async () => {
    delete (globalThis as { chrome?: unknown }).chrome;
    const ffSetCalls: Array<Record<string, unknown>> = [];
    const ffClearCalls: Array<Record<string, unknown>> = [];
    (globalThis as { browser?: unknown }).browser = {
      privacy: {
        services: {
          passwordSavingEnabled: {
            get: async (...args: unknown[]) => {
              if (args.length !== 1) {
                throw new TypeError("Firefox browser.privacy.get expects 1 argument");
              }
              return { value: settingValue, levelOfControl };
            },
            set: async (...args: unknown[]) => {
              if (args.length !== 1) {
                throw new TypeError("Firefox browser.privacy.set expects 1 argument");
              }
              const details = args[0] as Record<string, unknown>;
              if ("scope" in details) {
                throw new TypeError('Unexpected property "scope"');
              }
              ffSetCalls.push(details);
              settingValue = details.value as boolean;
              levelOfControl = "controlled_by_this_extension";
            },
            clear: async (...args: unknown[]) => {
              if (args.length !== 1) {
                throw new TypeError("Firefox browser.privacy.clear expects 1 argument");
              }
              const details = args[0] as Record<string, unknown>;
              if ("scope" in details) {
                throw new TypeError('Unexpected property "scope"');
              }
              ffClearCalls.push(details);
              settingValue = true;
              levelOfControl = "controllable_by_this_extension";
            },
          },
        },
      },
    };

    const enabled = await syncBrowserPasswordManagerOverride();
    expect(enabled.supported).toBe(true);
    expect(enabled.controlledByThisExtension).toBe(true);
    expect(ffSetCalls).toEqual([{ value: false }]);

    const disabled = await applyBrowserPasswordManagerOverride(false);
    expect(disabled.enabled).toBe(false);
    expect(disabled.controlledByThisExtension).toBe(false);
    expect(ffClearCalls).toEqual([{}]);
  });

  it("does not overwrite when another extension controls the setting", async () => {
    levelOfControl = "controlled_by_other_extensions";
    const status = await syncBrowserPasswordManagerOverride();
    expect(status.controlledByThisExtension).toBe(false);
    expect(status.levelOfControl).toBe("controlled_by_other_extensions");
    expect(setCalls).toEqual([]);
  });

  it("handles missing browser/chrome privacy API gracefully", async () => {
    (globalThis as { chrome?: unknown }).chrome = {};
    const status = await getBrowserPasswordManagerStatus();
    expect(status.supported).toBe(false);
    expect(status.controlledByThisExtension).toBe(false);
  });
});
