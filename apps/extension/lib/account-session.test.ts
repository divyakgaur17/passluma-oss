import { afterEach, beforeEach, expect, test, vi } from "vitest";
import config from "../../../tests/fixtures/cognito.json";

const sessionStore = new Map<string, unknown>();
const storageListeners = new Set<
  (changes: Record<string, unknown>, area: string) => void
>();
const mockInlineStart = vi.fn();
const mockInlineComplete = vi.fn();
const mockInlineContinueSignup = vi.fn();
const mockInlineRefresh = vi.fn();
const mockInlineRevoke = vi.fn();
let persistedOfflineHint: Record<string, unknown> | undefined;
const deviceKeys = new Map<string, CryptoKeyPair>();
const browserHints = new Map<
  string,
  { owner: { issuer: string; subject: string }; email: string }
>();
const ownerKey = (owner: { issuer: string; subject: string }) =>
  `${owner.issuer}\n${owner.subject}`;

vi.mock("./device-key", () => ({
  findDeviceKey: async (owner: { issuer: string; subject: string }) =>
    deviceKeys.get(ownerKey(owner)),
  readBrowserAccount: async (issuer: string) => {
    const hint = browserHints.get(issuer);
    return hint && deviceKeys.has(ownerKey(hint.owner)) ? hint : undefined;
  },
  rememberBrowserAccount: async (
    owner: { issuer: string; subject: string },
    email: string,
  ) => {
    if (deviceKeys.has(ownerKey(owner))) {
      browserHints.set(owner.issuer, { owner, email });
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
    identity: {
      getRedirectURL: (path: string) => `https://example.invalid/${path}`,
      launchWebAuthFlow: vi.fn(),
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
