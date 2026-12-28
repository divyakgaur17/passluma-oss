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
  let levelOfControl = "controllable_by_this_extension";
  let settingValue: boolean | undefined = true;
  let setCalls: Array<{ value: boolean; scope?: string }> = [];
  let clearCalls: Array<{ scope?: string }> = [];

  beforeEach(() => {
    storageMap.clear();
    levelOfControl = "controllable_by_this_extension";
    settingValue = true;
    setCalls = [];
    clearCalls = [];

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
              details: { value: boolean; scope?: string },
              cb?: () => void,
            ) => {
              setCalls.push(details);
              settingValue = details.value;
              levelOfControl = "controlled_by_this_extension";
              cb?.();
            },
            clear: (details: { scope?: string }, cb?: () => void) => {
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
  });

  it("disables browser password saving by default on sync", async () => {
    const status = await syncBrowserPasswordManagerOverride();
    expect(status.supported).toBe(true);
    expect(status.enabled).toBe(true);
    expect(status.controlledByThisExtension).toBe(true);
    expect(setCalls).toEqual([{ value: false, scope: "regular" }]);
    expect(storageMap.get(BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY)).toBe(true);
  });

  it("clears the browser override when user turns it off", async () => {
    await syncBrowserPasswordManagerOverride();
    const status = await applyBrowserPasswordManagerOverride(false);
    expect(status.enabled).toBe(false);
    expect(status.controlledByThisExtension).toBe(false);
    expect(clearCalls).toEqual([{ scope: "regular" }]);
    expect(storageMap.get(BROWSER_PASSWORD_MANAGER_OVERRIDE_KEY)).toBe(false);
  });

  it("does not overwrite when another extension controls the setting", async () => {
    levelOfControl = "controlled_by_other_extensions";
    const status = await syncBrowserPasswordManagerOverride();
    expect(status.controlledByThisExtension).toBe(false);
    expect(status.levelOfControl).toBe("controlled_by_other_extensions");
    expect(setCalls).toEqual([]);
  });

  it("handles missing chrome.privacy gracefully", async () => {
    (globalThis as { chrome?: unknown }).chrome = {};
    const status = await getBrowserPasswordManagerStatus();
    expect(status.supported).toBe(false);
    expect(status.controlledByThisExtension).toBe(false);
  });
});
