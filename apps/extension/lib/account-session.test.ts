import { afterEach, beforeEach, expect, test, vi } from "vitest";
import config from "../../../tests/fixtures/cognito.json";

const sessionStore = new Map<string, unknown>();
const storageListeners = new Set<
  (changes: Record<string, unknown>, area: string) => void
>();
const {
  runtimeMessageListeners,
  tabUpdatedListeners,
  tabRemovedListeners,
  mockTabsCreate,
  mockTabsQuery,
  mockTabsRemove,
  mockTabsUpdate,
  mockBrowserIdentity,
} = vi.hoisted(() => ({
  runtimeMessageListeners: new Set<
    (
      message: unknown,
      sender: { tab?: { id?: number }; url?: string },
    ) => unknown
  >(),
  tabUpdatedListeners: new Set<
    (
      tabId: number,
      changeInfo: { url?: string },
      tab?: { url?: string },
    ) => void
  >(),
  tabRemovedListeners: new Set<(tabId: number) => void>(),
  mockTabsCreate: vi.fn(),
  mockTabsQuery: vi.fn(),
  mockTabsRemove: vi.fn(),
  mockTabsUpdate: vi.fn(),
  mockBrowserIdentity: {
    getRedirectURL: ((path: string) =>
      `https://example.invalid/${path}`) as
      | ((path: string) => string)
      | undefined,
    launchWebAuthFlow: vi.fn() as ReturnType<typeof vi.fn> | undefined,
  },
}));
const mockInlineStart = vi.fn();
const mockInlineComplete = vi.fn();
const mockInlineContinueSignup = vi.fn();
const mockInlineRefresh = vi.fn();
const mockInlineRevoke = vi.fn();
let persistedOfflineHint: Record<string, unknown> | undefined;
const deviceKeys = new Map<string, CryptoKeyPair>();
const browserHints = new Map<
  string,
  Array<{ owner: { issuer: string; subject: string }; email: string }>
>();
const ownerKey = (owner: { issuer: string; subject: string }) =>
  `${owner.issuer}\n${owner.subject}`;

vi.mock("./device-key", () => ({
  findDeviceKey: async (owner: { issuer: string; subject: string }) =>
    deviceKeys.get(ownerKey(owner)),
  listBrowserAccounts: async (issuer: string) =>
    (browserHints.get(issuer) ?? []).filter((hint) =>
      deviceKeys.has(ownerKey(hint.owner)),
    ),
  findBrowserAccountByEmail: async (issuer: string, email: string) =>
    (browserHints.get(issuer) ?? []).find(
      (hint) =>
        hint.email.toLowerCase() === email.trim().toLowerCase() &&
        deviceKeys.has(ownerKey(hint.owner)),
    ),
  readBrowserAccount: async (issuer: string) => {
    const hints = (browserHints.get(issuer) ?? []).filter((hint) =>
      deviceKeys.has(ownerKey(hint.owner)),
    );
    return hints[0];
  },
  rememberBrowserAccount: async (
    owner: { issuer: string; subject: string },
    email: string,
  ) => {
    if (deviceKeys.has(ownerKey(owner))) {
      const prev = browserHints.get(owner.issuer) ?? [];
      const filtered = prev.filter(
        (item) =>
          item.owner.subject !== owner.subject &&
          item.email.toLowerCase() !== email.toLowerCase(),
      );
      browserHints.set(owner.issuer, [{ owner, email }, ...filtered]);
    }
  },
}));

vi.mock("./device-enrollment", () => ({
  EnrollmentError: class EnrollmentError extends Error {},
  enrollFirstDevice: async (owner: { issuer: string; subject: string }) => {
    deviceKeys.set(ownerKey(owner), {} as CryptoKeyPair);
  },
}));

vi.mock("./device-access", () => ({
  deviceAccess: () => ({
    check: async () => ({
      handle: "handle-1",
      registration: "first" as const,
      expiresAt: Math.floor(Date.now() / 1000) + 900,
    }),
  }),
  signedDeviceRequest: vi.fn(),
}));

vi.mock("./vault-store", () => ({
  readOfflineAccountHint: async (key: string) =>
    persistedOfflineHint?.key === key ? persistedOfflineHint : undefined,
  writeOfflineAccountHint: async (
    key: string,
    owner: { issuer: string; subject: string },
    hint: { email: string; deadline: number },
  ) => {
    persistedOfflineHint = {
      key,
      ownerKey: `${owner.issuer}\n${owner.subject}`,
      subject: owner.subject,
      email: hint.email,
      deadline: hint.deadline,
    };
  },
  clearOfflineAccountHint: async (key?: string) => {
    if (!key || persistedOfflineHint?.key === key) {
      persistedOfflineHint = undefined;
    }
  },
  writeVaultAccountEmail: async () => {},
  clearVaultAccountEmail: async () => {},
  readRememberedUnlock: async () => [undefined, undefined] as const,
  writeRememberedAccount: async () => {},
}));

vi.mock("wxt/browser", () => ({
  browser: {
    storage: {
      session: {
        get: async (key: string) =>
          sessionStore.has(key) ? { [key]: sessionStore.get(key) } : {},
        set: async (patch: Record<string, unknown>) => {
          for (const [k, v] of Object.entries(patch)) {
            sessionStore.set(k, v);
          }
        },
        remove: async (key: string) => {
          sessionStore.delete(key);
        },
      },
      onChanged: {
        addListener: (
          fn: (changes: Record<string, unknown>, area: string) => void,
        ) => storageListeners.add(fn),
        removeListener: (
          fn: (changes: Record<string, unknown>, area: string) => void,
        ) => storageListeners.delete(fn),
      },
    },
    identity: mockBrowserIdentity,
    runtime: {
      getURL: vi.fn(),
      onMessage: {
        addListener: (
          fn: (
            message: unknown,
            sender: { tab?: { id?: number }; url?: string },
          ) => unknown,
        ) => runtimeMessageListeners.add(fn),
        removeListener: (
          fn: (
            message: unknown,
            sender: { tab?: { id?: number }; url?: string },
          ) => unknown,
        ) => runtimeMessageListeners.delete(fn),
      },
    },
    tabs: {
      create: mockTabsCreate,
      query: mockTabsQuery,
      remove: mockTabsRemove,
      update: mockTabsUpdate,
      onUpdated: {
        addListener: (
          fn: (
            tabId: number,
            changeInfo: { url?: string },
            tab?: { url?: string },
          ) => void,
        ) => tabUpdatedListeners.add(fn),
        removeListener: (
          fn: (
            tabId: number,
            changeInfo: { url?: string },
            tab?: { url?: string },
          ) => void,
        ) => tabUpdatedListeners.delete(fn),
      },
      onRemoved: {
        addListener: (fn: (tabId: number) => void) =>
          tabRemovedListeners.add(fn),
        removeListener: (fn: (tabId: number) => void) =>
          tabRemovedListeners.delete(fn),
      },
    },
  },
}));

vi.mock("./inline-auth", () => ({
  inlineAuth: () => ({
    start: mockInlineStart,
    complete: mockInlineComplete,
    continueSignup: mockInlineContinueSignup,
    refresh: mockInlineRefresh,
    revoke: mockInlineRevoke,
  }),
}));

import { accountSession } from "./account-session";
import { isExistingAccountError } from "./registration";

const inlineConfig = { ...config, inlineSignIn: true };

beforeEach(() => {
  sessionStore.clear();
  persistedOfflineHint = undefined;
  deviceKeys.clear();
  browserHints.clear();
  mockInlineStart.mockReset();
  mockInlineComplete.mockReset();
  mockInlineContinueSignup.mockReset();
  mockInlineRefresh.mockReset();
  mockInlineRevoke.mockReset();
  vi.stubGlobal("navigator", {
    locks: {
      request: async (_name: string, task: () => Promise<unknown>) => task(),
    },
  });
});

afterEach(() => {
  vi.unstubAllGlobals();
});

test("completeInlineSignIn replaces an existing session for re-auth while continueSignup does not", async () => {
  const manager = accountSession(inlineConfig);
  const now = Date.now();
  const initialSession = {
    inline: true as const,
    sessionId: "sess-1",
    subject: "sub-1",
    email: "alice@example.test",
    accessToken: "access-1",
    idToken: "id-1",
    refreshToken: "refresh-1",
    expiresAt: now + 60_000,
    deadline: now + 3_600_000,
  };
  const freshSession = {
    ...initialSession,
    sessionId: "sess-2",
    accessToken: "access-2",
    idToken: "id-2",
    refreshToken: "refresh-2",
  };

  mockInlineComplete.mockResolvedValueOnce(initialSession);
  const first = await manager.completeInlineSignIn(
    { email: "alice@example.test", session: "chal-1" },
    "111111",
  );
  expect(first.sessionId).toBe("sess-1");

  mockInlineContinueSignup.mockResolvedValue(freshSession);
  await expect(
    manager.continueSignup("alice@example.test", "signup-sess"),
  ).rejects.toThrow("Already signed in");

  mockInlineComplete.mockResolvedValueOnce(freshSession);
  mockInlineRevoke.mockResolvedValueOnce(undefined);
  const replaced = await manager.completeInlineSignIn(
    { email: "alice@example.test", session: "chal-2" },
    "222222",
  );
  expect(replaced.sessionId).toBe("sess-2");
  expect(mockInlineRevoke).toHaveBeenCalledWith(initialSession);
  expect((await manager.current())?.sessionId).toBe("sess-2");
});

test("isExistingAccountError detects Cognito UsernameExistsException only", () => {
  const existing = Object.assign(new Error("User already exists"), {
    name: "UsernameExistsException",
  });
  const expired = Object.assign(new Error("Expired"), {
    name: "ExpiredCodeException",
  });
  expect(isExistingAccountError(existing)).toBe(true);
  expect(isExistingAccountError(expired)).toBe(false);
  expect(isExistingAccountError("UsernameExistsException")).toBe(false);
});

test("status reports offlineSession when refresh fails transiently and clears on logout", async () => {
  const manager = accountSession(inlineConfig);
  const now = Date.now();
  const initialSession = {
    inline: true as const,
    sessionId: "sess-offline",
    subject: "sub-offline",
    email: "offline@example.test",
    accessToken: "access-1",
    idToken: "id-1",
    refreshToken: "refresh-1",
    expiresAt: now - 1_000,
    deadline: now + 3_600_000,
  };
  const key = `account.session.v1.${inlineConfig.poolId}.${inlineConfig.clientId}`;
  sessionStore.set(key, initialSession);

  mockInlineRefresh.mockRejectedValueOnce(new Error("Network offline"));
  const offline = await manager.status();
  expect(offline).toEqual({
    session: null,
    savedEmail: "offline@example.test",
    offlineSession: true,
    canRetryConnection: true,
  });

  mockInlineRefresh.mockRejectedValueOnce(
    Object.assign(new Error("Revoked"), { name: "NotAuthorizedException" }),
  );
  const revoked = await manager.status();
  expect(revoked).toEqual({ session: null, offlineSession: false });
  expect(await manager.activeAccount()).toBeNull();
});

test("fresh sign-in flag and clearRevokedSession scope to the active account owner", async () => {
  const manager = accountSession(inlineConfig);
  const now = Date.now();
  const aliceSession = {
    inline: true as const,
    sessionId: "sess-fresh-alice",
    subject: "sub-fresh-alice",
    email: "alice@example.test",
    accessToken: "access-a",
    idToken: "id-a",
    refreshToken: "refresh-a",
    expiresAt: now + 60_000,
    deadline: now + 3_600_000,
  };
  mockInlineComplete.mockResolvedValueOnce(aliceSession);
  await manager.completeInlineSignIn(
    { email: "alice@example.test", session: "chal-a" },
    "111111",
  );
  expect(await manager.hasFreshSignIn("sess-fresh-alice")).toBe(true);
  await manager.consumeFreshSignIn("sess-fresh-alice");
  expect(await manager.hasFreshSignIn("sess-fresh-alice")).toBe(false);

  const issuer = `https://cognito-idp.${inlineConfig.region}.amazonaws.com/${inlineConfig.poolId}`;
  expect(
    await manager.clearRevokedSession({ issuer, subject: "other-sub" }),
  ).toBe(false);
  expect((await manager.activeAccount())?.owner.subject).toBe(
    "sub-fresh-alice",
  );
  expect(
    await manager.clearRevokedSession({ issuer, subject: "sub-fresh-alice" }),
  ).toBe(true);
  expect(await manager.activeAccount()).toBeNull();
});

test("persists only non-secret offline hints and keeps OAuth tokens out of disk state across restarts", async () => {
  const manager = accountSession(inlineConfig);
  const now = Date.now();
  const aliceSession = {
    inline: true as const,
    sessionId: "sess-restart-alice",
    subject: "sub-restart-alice",
    email: "alice@example.test",
    accessToken: "secret-access-token",
    idToken: "secret-id-token",
    refreshToken: "secret-refresh-token",
    expiresAt: now + 60_000,
    deadline: now + 3_600_000,
  };
  mockInlineComplete.mockResolvedValueOnce(aliceSession);
  await manager.completeInlineSignIn(
    { email: "alice@example.test", session: "chal-restart" },
    "111111",
  );

  expect(persistedOfflineHint).toMatchObject({
    subject: "sub-restart-alice",
    email: "alice@example.test",
    deadline: aliceSession.deadline,
  });
  expect(persistedOfflineHint).not.toHaveProperty("accessToken");
  expect(persistedOfflineHint).not.toHaveProperty("refreshToken");
  expect(persistedOfflineHint).not.toHaveProperty("idToken");
  expect(persistedOfflineHint).not.toHaveProperty("session");

  // Simulate Chrome restart wiping chrome.storage.session without 14-day unlock.
  sessionStore.clear();
  expect(await manager.current()).toBeNull();
  expect(mockInlineRefresh).not.toHaveBeenCalled();

  // While online, restarting without tokens must require sign-in rather than allowing offline unlock.
  expect(await manager.status()).toEqual({
    session: null,
    offlineSession: false,
  });
  expect(await manager.activeAccount()).toBeNull();

  // When genuinely offline (no internet), the non-secret hint allows offline master-password unlock.
  vi.stubGlobal("navigator", {
    locks: { request: (_name: string, fn: () => unknown) => fn() },
    onLine: false,
  });
  try {
    expect(await manager.status()).toEqual({
      session: null,
      savedEmail: "alice@example.test",
      offlineSession: true,
    });
    const issuer = `https://cognito-idp.${inlineConfig.region}.amazonaws.com/${inlineConfig.poolId}`;
    expect(await manager.activeAccount()).toEqual({
      owner: { issuer, subject: "sub-restart-alice" },
      email: "alice@example.test",
      session: null,
      offlineSession: true,
    });
  } finally {
    vi.stubGlobal("navigator", {
      locks: { request: (_name: string, fn: () => unknown) => fn() },
      onLine: true,
    });
  }
});

test("persists trusted-browser email hint on device enrollment and session verification without requiring logout", async () => {
  const trustedConfig = {
    ...inlineConfig,
    deviceEnrollment: true,
    deviceSessions: true,
    trustedBrowserClientId: "trustedsynthetic",
  };
  const manager = accountSession(trustedConfig);
  const now = Date.now();
  const issuer = `https://cognito-idp.${trustedConfig.region}.amazonaws.com/${trustedConfig.poolId}`;

  mockInlineComplete.mockResolvedValueOnce({
    inline: true as const,
    sessionId: "sess-enroll",
    subject: "sub-enroll-1",
    email: "alice@example.test",
    accessToken: "access-1",
    idToken: "id-1",
    refreshToken: "refresh-1",
    expiresAt: now + 60_000,
    deadline: now + 3_600_000,
  });
  await manager.completeInlineSignIn(
    { email: "alice@example.test", session: "chal-enroll" },
    "123456",
  );
  // Before enrollment completes, no device key existed so browser hint is absent.
  await manager.enroll("sess-enroll");
  // Simulate Chrome restarting without clicking Sign out first.
  sessionStore.clear();
  expect(await manager.trustedBrowserEmail()).toBe("alice@example.test");

  // Scenario B: active session on an already-enrolled device verifies session via checkDevice.
  browserHints.clear();
  const secondOwner = { issuer, subject: "sub-check-2" };
  deviceKeys.set(ownerKey(secondOwner), {} as CryptoKeyPair);
  mockInlineComplete.mockResolvedValueOnce({
    inline: true as const,
    sessionId: "sess-check",
    subject: "sub-check-2",
    email: "alice2@example.test",
    accessToken: "access-2",
    idToken: "id-2",
    refreshToken: "refresh-2",
    expiresAt: now + 60_000,
    deadline: now + 3_600_000,
  });
  await manager.completeInlineSignIn(
    { email: "alice2@example.test", session: "chal-check" },
    "123456",
  );
  browserHints.clear();
  await manager.checkDevice("sess-check");
  sessionStore.clear();
  expect(await manager.trustedBrowserEmail()).toBe("alice2@example.test");
});

test.each([false, true])("Safari uses tab verification with identity methods exposed: %s", async (hasIdentity) => {
  const { browser } = await import("wxt/browser");
  vi.mocked(browser.runtime.getURL).mockReturnValue("safari-web-extension://test/");
  const savedGetRedirect = mockBrowserIdentity.getRedirectURL;
  const savedLaunch = mockBrowserIdentity.launchWebAuthFlow;
  if (!hasIdentity) {
    mockBrowserIdentity.getRedirectURL = undefined;
    mockBrowserIdentity.launchWebAuthFlow = undefined;
  }
  runtimeMessageListeners.clear();
  tabUpdatedListeners.clear();
  tabRemovedListeners.clear();
  mockTabsCreate.mockReset();
  mockTabsQuery.mockReset();
  mockTabsRemove.mockReset();
  mockTabsUpdate.mockReset();
  mockTabsQuery.mockResolvedValue([{ id: 7 }]);
  mockTabsRemove.mockResolvedValue(undefined);
  mockTabsUpdate.mockResolvedValue(undefined);

  try {
    const safariConfig = {
      ...inlineConfig,
      turnstileVerifyUrl: "https://passluma.com/verify-browser.html",
    };
    const manager = accountSession(safariConfig);

    // 1. Delivers token via content-script runtime message and ignores mismatched state.
    let openedUrl = "";
    mockTabsCreate.mockImplementationOnce(async ({ url }: { url: string }) => {
      openedUrl = url;
      return { id: 42 };
    });
    mockInlineStart.mockResolvedValueOnce({
      mode: "signin" as const,
      challenge: { email: "safari@example.test", session: "chal-safari-1" },
    });

    const pendingMsg = manager.startInlineSignIn("safari@example.test");
    await vi.waitFor(() => expect(mockTabsCreate).toHaveBeenCalledTimes(1));
    const parsed = new URL(openedUrl);
    expect(parsed.origin + parsed.pathname).toBe(
      "https://passluma.com/verify-browser.html",
    );
    expect(parsed.searchParams.get("mode")).toBe("safari-ext");
    const state = parsed.searchParams.get("state");
    expect(state).toMatch(/^[A-Za-z0-9_-]{16,64}$/);

    for (const listener of runtimeMessageListeners) {
      listener(
        {
          passLumaTurnstileResult: {
            state: "wrong-state-ignored",
            token: "bad-token",
          },
        },
        {
          tab: { id: 42 },
          url: "https://passluma.com/verify-browser.html?mode=safari-ext",
        },
      );
      listener(
        {
          passLumaTurnstileResult: {
            state,
            token: "cf-turnstile-token-1",
          },
        },
        {
          tab: { id: 42 },
          url: openedUrl,
        },
      );
    }

    const res1 = await pendingMsg;
    expect(res1.mode).toBe("signin");
    expect(mockInlineStart).toHaveBeenLastCalledWith(
      "safari@example.test",
      "cf-turnstile-token-1",
    );
    expect(mockTabsRemove).toHaveBeenCalledWith(42);
    expect(mockTabsUpdate).toHaveBeenCalledWith(7, { active: true });
    expect(runtimeMessageListeners.size).toBe(0);
    expect(tabUpdatedListeners.size).toBe(0);
    expect(tabRemovedListeners.size).toBe(0);

    // 2. Delivers token via tabs.onUpdated hash fallback.
    let openedUrl2 = "";
    mockTabsCreate.mockImplementationOnce(async ({ url }: { url: string }) => {
      openedUrl2 = url;
      return { id: 43 };
    });
    mockInlineStart.mockResolvedValueOnce({
      mode: "signin" as const,
      challenge: { email: "safari@example.test", session: "chal-safari-2" },
    });
    const pendingTab = manager.startInlineSignIn("safari@example.test");
    await vi.waitFor(() => expect(mockTabsCreate).toHaveBeenCalledTimes(2));
    const state2 = new URL(openedUrl2).searchParams.get("state");
    for (const listener of tabUpdatedListeners) {
      listener(43, {
        url: `https://passluma.com/verify-browser.html#turnstileToken=cf-turnstile-token-2&state=${encodeURIComponent(state2!)}`,
      });
    }
    await pendingTab;
    expect(mockInlineStart).toHaveBeenLastCalledWith(
      "safari@example.test",
      "cf-turnstile-token-2",
    );
    expect(mockTabsRemove).toHaveBeenCalledWith(43);

    // 3. Rejects cleanly with HumanVerificationRequiredException when tab is closed.
    mockTabsCreate.mockResolvedValueOnce({ id: 44 });
    const pendingCancel = manager.startInlineSignIn("safari@example.test");
    await vi.waitFor(() => expect(mockTabsCreate).toHaveBeenCalledTimes(3));
    for (const listener of tabRemovedListeners) {
      listener(44);
    }
    await expect(pendingCancel).rejects.toMatchObject({
      name: "HumanVerificationRequiredException",
    });
    expect(runtimeMessageListeners.size).toBe(0);
  } finally {
    vi.mocked(browser.runtime.getURL).mockReset();
    mockBrowserIdentity.getRedirectURL = savedGetRedirect;
    mockBrowserIdentity.launchWebAuthFlow = savedLaunch;
  }
});

test("Safari stops before consuming the code when signing key access is unavailable", async () => {
  const { browser } = await import("wxt/browser");
  vi.mocked(browser.runtime.getURL).mockReturnValue("safari-web-extension://test/");
  try {
    await expect(
      accountSession(inlineConfig).completeInlineSignIn(
        { email: "safari@example.test", verify: true },
        "12345678",
      ),
    ).rejects.toMatchObject({ name: "SafariIdentityAccessRequiredException" });
    expect(mockInlineComplete).not.toHaveBeenCalled();
  } finally {
    vi.mocked(browser.runtime.getURL).mockReset();
  }
});

test("remembers multiple trusted browser accounts on the same browser without overwriting prior accounts", async () => {
  const trustedConfig = {
    ...inlineConfig,
    deviceEnrollment: true,
    deviceSessions: true,
    trustedBrowserClientId: "trustedsynthetic",
  };
  const manager = accountSession(trustedConfig);
  const now = Date.now();
  const issuer = `https://cognito-idp.${trustedConfig.region}.amazonaws.com/${trustedConfig.poolId}`;

  browserHints.clear();
  deviceKeys.set(ownerKey({ issuer, subject: "sub-multi-1" }), {} as CryptoKeyPair);
  deviceKeys.set(ownerKey({ issuer, subject: "sub-multi-2" }), {} as CryptoKeyPair);

  mockInlineComplete.mockResolvedValueOnce({
    inline: true as const,
    sessionId: "sess-multi-1",
    subject: "sub-multi-1",
    email: "first@example.test",
    accessToken: "a1",
    idToken: "i1",
    refreshToken: "r1",
    expiresAt: now + 60_000,
    deadline: now + 3_600_000,
  });
  await manager.completeInlineSignIn(
    { email: "first@example.test", session: "chal-1" },
    "111111",
  );

  mockInlineComplete.mockResolvedValueOnce({
    inline: true as const,
    sessionId: "sess-multi-2",
    subject: "sub-multi-2",
    email: "second@example.test",
    accessToken: "a2",
    idToken: "i2",
    refreshToken: "r2",
    expiresAt: now + 60_000,
    deadline: now + 3_600_000,
  });
  await manager.completeInlineSignIn(
    { email: "second@example.test", session: "chal-2" },
    "222222",
  );

  sessionStore.clear();
  expect(await manager.trustedBrowserEmails()).toEqual([
    "second@example.test",
    "first@example.test",
  ]);
  expect(await manager.trustedBrowserEmail()).toBe("second@example.test");
});
