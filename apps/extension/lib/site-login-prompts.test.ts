// @vitest-environment node
import { expect, test, vi } from "vitest";

const tabUpdatedListeners: Array<
  (
    tabId: number,
    change: { url?: string; status?: string },
    tab: { url?: string },
  ) => void
> = [];
const badgeCalls: Array<{ tabId: number; text: string }> = [];

vi.mock("wxt/browser", () => {
  const local = new Map<string, unknown>();
  return {
    browser: {
      storage: {
        local: {
          get: async (key: string) => ({ [key]: local.get(key) }),
          set: async (patch: Record<string, unknown>) => {
            for (const [k, v] of Object.entries(patch)) local.set(k, v);
          },
        },
      },
      action: {
        setBadgeText: async (entry: { tabId: number; text: string }) => {
          badgeCalls.push(entry);
        },
      },
      permissions: {
        request: async () => true,
        contains: async () => true,
        onRemoved: {
          addListener: () => {},
        },
      },
      tabs: {
        onUpdated: {
          addListener: (
            fn: (
              tabId: number,
              change: { url?: string; status?: string },
              tab: { url?: string },
            ) => void,
          ) => {
            tabUpdatedListeners.push(fn);
          },
        },
        onRemoved: { addListener: () => {} },
        query: async () => [],
      },
    },
  };
});

test("promptSite allows valid HTTPS origins with custom ports and maps host permission without port", async () => {
  const { promptSite, createSiteLoginPrompts } =
    await import("./site-login-prompts.js");

  expect(promptSite("https://example.test")).toEqual({
    pattern: "https://example.test/*",
  });
  expect(promptSite("https://portal.example.test:8443")).toEqual({
    pattern: "https://portal.example.test/*",
  });
  expect(promptSite("https://192.0.2.10:9443")).toEqual({
    pattern: "https://192.0.2.10/*",
  });
  expect(promptSite("http://example.test:8080")).toBeNull();
  expect(promptSite("http://example.test")).toBeNull();
  expect(promptSite("chrome://extensions")).toBeNull();
  expect(promptSite("https://example.test/login")).toBeNull();

  const prompts = createSiteLoginPrompts();
  expect(await prompts.enabled("https://portal.example.test:8443")).toBe(true);
  await prompts.disable("https://portal.example.test:8443");
  expect(await prompts.enabled("https://portal.example.test:8443")).toBe(false);
  expect(await prompts.enable("https://portal.example.test:8443")).toBe(true);
  expect(await prompts.enabled("https://portal.example.test:8443")).toBe(true);
});

test("mergeSubmittedCustomFields preserves internal flags, appends new fields, and updates matching labels", async () => {
  const { mergeSubmittedCustomFields } =
    await import("./site-login-prompts.js");

  const initial = [
    { label: "_subdomainOnly", value: "true" },
    { label: "Account ID or alias", value: "111122223333", hidden: false },
  ];

  expect(
    mergeSubmittedCustomFields(initial, [
      { label: "account id or alias", value: "714954281204", hidden: false },
      { label: "Tenant", value: "acme-prod", hidden: false },
      { label: "_ignored", value: "nope", hidden: false },
    ]),
  ).toEqual([
    { label: "_subdomainOnly", value: "true" },
    { label: "Account ID or alias", value: "714954281204", hidden: false },
    { label: "Tenant", value: "acme-prod", hidden: false },
  ]);
});

test("save login proposals and related step usernames survive cross-TLD redirects (mail.zoho.in -> mail.zoho.com)", async () => {
  const { createSiteLoginPrompts } = await import("./site-login-prompts.js");
  badgeCalls.length = 0;
  const prompts = createSiteLoginPrompts();
  const listener = tabUpdatedListeners.at(-1)!;

  prompts.offer(42, "https://mail.zoho.in", {
    username: "divya@zoho.in",
    password: "Generated#Password99",
  });
  // Simulate intermediate redirect hop + final landing on mail.zoho.com
  listener(
    42,
    { url: "https://accounts.zohopublic.com/oauth", status: "loading" },
    { url: "https://accounts.zohopublic.com/oauth" },
  );
  listener(
    42,
    { url: "https://mail.zoho.com/zm/", status: "complete" },
    { url: "https://mail.zoho.com/zm/" },
  );

  const proposal = prompts.get(42);
  expect(proposal?.origin).toBe("https://mail.zoho.in");
  expect(proposal?.username).toBe("divya@zoho.in");
  expect(badgeCalls.some((entry) => entry.text === "SAVE")).toBe(false);

  // Related step username carries across mail.zoho.in -> mail.zoho.com, but clears on unrelated site
  prompts.rememberStepUsername(43, "https://accounts.zoho.in", "divya@zoho.in");
  listener(
    43,
    { url: "https://mail.zoho.com/signin", status: "loading" },
    { url: "https://mail.zoho.com/signin" },
  );
  expect(prompts.takeStepUsername(43, "https://mail.zoho.com")).toBe(
    "divya@zoho.in",
  );

  prompts.rememberStepUsername(44, "https://accounts.zoho.in", "divya@zoho.in");
  listener(
    44,
    { url: "https://unrelated.example/login", status: "loading" },
    { url: "https://unrelated.example/login" },
  );
  expect(prompts.takeStepUsername(44, "https://unrelated.example")).toBeNull();
});
