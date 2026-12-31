import {
  toBase64Url,
  type AuthenticatorMode,
  type SessionKeySealer,
} from "@passluma/crypto";
import type { SyncedNotificationState } from "./account-events-schema";
import { deviceAccess, signedDeviceRequest } from "./device-access";
import { browser } from "wxt/browser";
import { origins, type AuthConfig } from "./config";
import { enrollFirstDevice } from "./device-enrollment";
import { vaultApi } from "./vault-api";
import {
  clearOfflineAccountHint,
  clearVaultAccountEmail,
  readOfflineAccountHint,
  readRememberedUnlock,
  writeOfflineAccountHint,
  writeRememberedAccount,
  writeVaultAccountEmail,
} from "./vault-store";
import {
  isSafariExtensionRuntime,
  safariEnsureOriginPermission,
  safariSupportsNativeNetwork,
} from "./safari-native-bridge";
import { requestVault } from "./vault-messages";
import {
  findBrowserAccountByEmail,
  findDeviceKey,
  listBrowserAccounts,
  readBrowserAccount,
  rememberBrowserAccount,
} from "./device-key";
import {
  BrowserVerificationRequired,
  inlineAuth,
  type EmailChallenge,
} from "./inline-auth";
import { EmailAuthError } from "./registration";
import type { SyncMutation } from "./vault-sync-protocol";
import {
  refreshSession,
  revokeSession,
  signIn,
  type OnlineSession,
} from "./sign-in";

export type AccountView = Pick<
  OnlineSession,
  "sessionId" | "email" | "expiresAt"
>;

export type AccountSessionStatus = {
  session: AccountView | null;
  savedEmail?: string;
  offlineSession: boolean;
  canRetryConnection?: true;
};

export type ActiveAccountInfo = {
  owner: { issuer: string; subject: string };
  email: string;
  session: AccountView | null;
  offlineSession: boolean;
};

const TAB_TURNSTILE_TIMEOUT_MS = 120_000;

async function obtainTabTurnstileToken(
  verifyUrlString: string,
): Promise<string> {
  if (typeof browser.tabs?.create !== "function") {
    throw new EmailAuthError(
      "HumanVerificationRequiredException",
      "Browser security verification is unavailable in this window.",
    );
  }
  const stateBytes = new Uint8Array(18);
  crypto.getRandomValues(stateBytes);
  const expectedState = toBase64Url(stateBytes);
  const verifyUrl = new URL(verifyUrlString);
  verifyUrl.searchParams.set("mode", "safari-ext");
  verifyUrl.searchParams.set("state", expectedState);
  const expectedBase = `${verifyUrl.origin}${verifyUrl.pathname}`;

  let returnTabId: number | undefined;
  try {
    const activeTabs = await browser.tabs.query?.({
      active: true,
      currentWindow: true,
    });
    if (typeof activeTabs?.[0]?.id === "number") {
      returnTabId = activeTabs[0].id;
    }
  } catch {
    // Best effort only.
  }

  return await new Promise<string>((resolve, reject) => {
    let settled = false;
    let verifyTabId: number | undefined;

    const cleanup = () => {
      clearTimeout(timeoutId);
      browser.runtime?.onMessage?.removeListener?.(onMessage);
      browser.tabs?.onUpdated?.removeListener?.(onUpdated);
      browser.tabs?.onRemoved?.removeListener?.(onRemoved);
    };

    const closeAndRefocus = () => {
      if (verifyTabId !== undefined) {
        void browser.tabs?.remove?.(verifyTabId)?.catch?.(() => undefined);
      }
      if (returnTabId !== undefined && returnTabId !== verifyTabId) {
        void browser.tabs
          ?.update?.(returnTabId, { active: true })
          ?.catch?.(() => undefined);
      }
    };

    const finish = (token: string) => {
      if (settled) return;
      settled = true;
      cleanup();
      closeAndRefocus();
      resolve(token);
    };

    const fail = (error: EmailAuthError, shouldCloseTab = false) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (shouldCloseTab) {
        closeAndRefocus();
      } else if (returnTabId !== undefined && returnTabId !== verifyTabId) {
        void browser.tabs
          ?.update?.(returnTabId, { active: true })
          ?.catch?.(() => undefined);
      }
      reject(error);
    };

    const onMessage = (
      message: unknown,
      sender: {
        tab?: { id?: number | undefined } | undefined;
        url?: string | undefined;
      },
    ) => {
      if (!message || typeof message !== "object") return;
      const payload = (
        message as {
          passLumaTurnstileResult?: { state?: unknown; token?: unknown };
        }
      ).passLumaTurnstileResult;
      if (!payload || typeof payload !== "object") return;
      if (
        verifyTabId !== undefined &&
        typeof sender.tab?.id === "number" &&
        sender.tab.id !== verifyTabId
      ) {
        return;
      }
      const senderUrl = sender.url ?? "";
      if (!senderUrl.startsWith(expectedBase)) return;
      if (payload.state !== expectedState) return;
      if (typeof payload.token !== "string" || !payload.token.trim()) return;
      finish(payload.token.trim());
    };

    const onUpdated = (
      tabId: number,
      changeInfo: { url?: string | undefined },
      tab?: { url?: string | undefined },
    ) => {
      if (verifyTabId === undefined || tabId !== verifyTabId) return;
      const rawUrl = changeInfo.url ?? tab?.url;
      if (!rawUrl || !rawUrl.startsWith(expectedBase)) return;
      try {
        const parsed = new URL(rawUrl);
        if (`${parsed.origin}${parsed.pathname}` !== expectedBase) return;
        const hashParams = new URLSearchParams(parsed.hash.replace(/^#/, ""));
        const state = hashParams.get("state");
        const token = hashParams.get("turnstileToken")?.trim();
        if (state === expectedState && token) {
          finish(token);
        }
      } catch {
        // Ignore malformed intermediate URLs.
      }
    };

    const onRemoved = (tabId: number) => {
      if (verifyTabId === undefined || tabId !== verifyTabId) return;
      fail(
        new EmailAuthError(
          "HumanVerificationRequiredException",
          "Verification cancelled.",
        ),
        false,
      );
    };

    const timeoutId = setTimeout(() => {
      fail(
        new EmailAuthError(
          "HumanVerificationRequiredException",
          "Security verification timed out. Please try again.",
        ),
        true,
      );
    }, TAB_TURNSTILE_TIMEOUT_MS);

    browser.runtime?.onMessage?.addListener?.(onMessage);
    browser.tabs?.onUpdated?.addListener?.(onUpdated);
    browser.tabs?.onRemoved?.addListener?.(onRemoved);

    void browser.tabs
      .create({ url: verifyUrl.href, active: true })
      .then((created) => {
        if (typeof created?.id === "number") {
          verifyTabId = created.id;
          if (settled) {
            void browser.tabs?.remove?.(created.id)?.catch?.(() => undefined);
          }
        }
      })
      .catch(() => {
        fail(
          new EmailAuthError(
            "HumanVerificationRequiredException",
            "Could not open browser security verification.",
          ),
          false,
        );
      });
  });
}

export function accountSession(config: AuthConfig) {
  const key = "account.session.v1." + config.poolId + "." + config.clientId;
  const freshKey = "account.fresh.v1." + config.poolId + "." + config.clientId;
  const storage = browser.storage.session;
  const inline = config.inlineSignIn ? inlineAuth(config) : undefined;
  const issuer = origins(config).idp + "/" + config.poolId;
  function notifyAccountChange() {
    void (
      browser.runtime?.sendMessage?.({ vaultAccountChanged: true }) as
      Promise<unknown> | undefined
    )?.catch?.(() => { });
  }
  function accountData(expiresAt: number) {
    return new TextEncoder().encode(JSON.stringify([key, expiresAt]));
  }
  async function remember(session: OnlineSession) {
    const [envelope, unlock] = await readRememberedUnlock();
    if (!unlock || unlock.expiresAt <= Date.now()) return;
    if (
      !envelope ||
      envelope.issuer !== issuer ||
      envelope.subject !== session.subject
    ) {
      if (unlock.account)
        await writeRememberedAccount(unlock.expiresAt, undefined);
      return;
    }
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const data = new TextEncoder().encode(JSON.stringify(session));
    try {
      const ciphertext = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: accountData(unlock.expiresAt) },
        unlock.wrappingKey,
        data,
      );
      await writeRememberedAccount(unlock.expiresAt, { iv, ciphertext });
    } finally {
      data.fill(0);
    }
  }
  async function restoreAccount(): Promise<OnlineSession | undefined> {
    const [envelope, unlock] = await readRememberedUnlock();
    if (
      !envelope ||
      envelope.issuer !== issuer ||
      !unlock?.account ||
      unlock.expiresAt <= Date.now()
    )
      return;
    const raw = new Uint8Array(
      await crypto.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: unlock.account.iv,
          additionalData: accountData(unlock.expiresAt),
        },
        unlock.wrappingKey,
        unlock.account.ciphertext,
      ),
    );
    try {
      const session = JSON.parse(
        new TextDecoder().decode(raw),
      ) as OnlineSession;
      if (
        session.subject !== envelope.subject ||
        session.deadline <= Date.now()
      )
        return;
      return session;
    } finally {
      raw.fill(0);
    }
  }
  let backfilledSessionId: string | undefined;
  async function read() {
    const data = await storage.get(key);
    return (
      (data[key] as OnlineSession | undefined) ??
      (await restoreAccount().catch(() => undefined))
    );
  }
  async function persistNonSecretHint(session: OnlineSession) {
    await writeOfflineAccountHint(
      key,
      { issuer, subject: session.subject },
      { email: session.email, deadline: session.deadline },
    ).catch(() => { });
  }
  async function save(session: OnlineSession, options?: { fresh?: boolean }) {
    const patch: Record<string, unknown> = { [key]: session };
    if (options?.fresh) patch[freshKey] = session.sessionId;
    await storage.set(patch);
    backfilledSessionId = session.sessionId;
    await persistNonSecretHint(session);
    await writeVaultAccountEmail(
      { issuer, subject: session.subject },
      session.email,
    ).catch(() => { });
    await remember(session).catch(() => { });
    await rememberTrustedBrowser(
      { issuer, subject: session.subject },
      session.email,
    );
    notifyAccountChange();
  }
  async function rememberTrustedBrowser(
    owner: { issuer: string; subject: string },
    email: string,
  ) {
    if (!config.trustedBrowserClientId || !email) return;
    await rememberBrowserAccount(owner, email).catch(() => { });
  }
  async function forgetRememberedAccount() {
    const [, unlock] = await readRememberedUnlock().catch(
      () => [undefined, undefined] as const,
    );
    if (unlock?.account)
      await writeRememberedAccount(unlock.expiresAt, undefined);
  }
  function view(session: OnlineSession): AccountView {
    return {
      sessionId: session.sessionId,
      email: session.email,
      expiresAt: session.expiresAt,
    };
  }
  // All account pages share this origin lock, including pages opened during refresh.
  async function currentCredentials() {
    const stored = (await storage.get(key))[key] as OnlineSession | undefined;
    const session = stored ?? (await restoreAccount().catch(() => undefined));
    if (!session) return null;
    const now = Date.now();
    if (
      session.deadline > now &&
      (!session.trustedBrowser ||
        session.trustedBrowser === config.trustedBrowserClientId)
    ) {
      if (session.expiresAt > now) {
        if (!stored) {
          await storage.set({ [key]: session });
        } else if (backfilledSessionId !== session.sessionId) {
          backfilledSessionId = session.sessionId;
          const persisted = await readOfflineAccountHint(key).catch(
            () => undefined,
          );
          if (!persisted) {
            await persistNonSecretHint(session);
            await writeVaultAccountEmail(
              { issuer, subject: session.subject },
              session.email,
            ).catch(() => { });
          }
        }
        return session;
      }
      if (typeof navigator !== "undefined" && navigator.onLine === false) {
        return null;
      }
      try {
        const refreshed = session.inline
          ? await inline?.refresh(session)
          : await refreshSession(config, session);
        if (!refreshed) return null;
        await save(refreshed);
        return refreshed;
      } catch (error) {
        const failure = error as { name?: string; error?: string } | undefined;
        const rejected =
          failure?.name === "NotAuthorizedException" ||
          failure?.name === "UserNotFoundException" ||
          failure?.error === "invalid_grant";
        if (!rejected) return null;
      }
    }
    await forgetRememberedAccount().catch(() => { });
    await clearOfflineAccountHint(key).catch(() => { });
    await storage.remove(key);
    await storage.remove(freshKey);
    backfilledSessionId = undefined;
    return null;
  }
  async function withDeviceAccount<T>(
    sessionId: string,
    action: (
      owner: { issuer: string; subject: string },
      endpoint: string,
      token: string,
      session: OnlineSession,
    ) => Promise<T>,
  ) {
    const { endpoint, token, session } = await navigator.locks.request(
      key,
      async () => {
        const current = await currentCredentials();
        if (
          !config.deviceEnrollment ||
          !config.profileEndpoint ||
          !current?.accessToken ||
          current.sessionId !== sessionId
        )
          throw new Error("A current device enrollment session is required");
        return {
          endpoint: config.profileEndpoint,
          token: current.accessToken,
          session: current,
        };
      },
    );
    return action(
      {
        issuer: origins(config).idp + "/" + config.poolId,
        subject: session.subject,
      },
      endpoint,
      token,
      session,
    );
  }
  function withAccess<T>(
    sessionId: string,
    action: (
      api: ReturnType<typeof deviceAccess>,
      session: OnlineSession,
      owner: { issuer: string; subject: string },
    ) => Promise<T>,
  ) {
    if (!config.deviceSessions) throw new Error("Device sessions unavailable");
    return withDeviceAccount(sessionId, (owner, endpoint, token, session) =>
      action(deviceAccess(owner, endpoint, token), session, owner),
    );
  }
  function withManage<T>(
    sessionId: string,
    action: (
      api: ReturnType<typeof deviceAccess>,
      session: OnlineSession,
      owner: { issuer: string; subject: string },
    ) => Promise<T>,
  ) {
    if (!config.accountManagement)
      throw new Error("Account management unavailable");
    return withAccess(sessionId, action);
  }
  function withVault<T>(
    sessionId: string,
    action: (
      api: ReturnType<typeof vaultApi>,
      owner: { issuer: string; subject: string },
      session: OnlineSession,
    ) => Promise<T>,
    onRevoked?: () => Promise<void>,
  ) {
    if (!config.vaultApi) throw new Error("Cloud vault unavailable");
    return withDeviceAccount(sessionId, (owner, endpoint, token, session) =>
      action(
        vaultApi(owner, endpoint, token, onRevoked, config.shareLinkOrigin),
        owner,
        session,
      ),
    );
  }
  async function openDevice(
    api: ReturnType<typeof deviceAccess>,
    session: OnlineSession,
  ) {
    const deviceSession = await api.check();
    await rememberTrustedBrowser(
      { issuer, subject: session.subject },
      session.email,
    );
    await navigator.locks.request(key, async () => {
      const current = await currentCredentials();
      if (!current || current.sessionId !== session.sessionId) return;
      const updated = { ...current, deviceSession };
      await storage.set({ [key]: updated });
      await remember(updated).catch(() => { });
    });
    return deviceSession;
  }
  async function revokeBestEffort(previous: OnlineSession) {
    try {
      if (previous.inline) {
        await inline?.revoke(previous);
      } else {
        await revokeSession(config, previous);
      }
    } catch {
      // Best-effort revocation when replacing a stale session.
    }
  }
  function saveInlineSession(
    create: () => Promise<OnlineSession> | undefined,
    allowReplace = false,
  ) {
    return navigator.locks.request(key, async () => {
      const previous = await currentCredentials();
      if (previous && !allowReplace) throw new Error("Already signed in");
      const next = await create();
      if (!next) throw new Error("Inline sign-in unavailable");
      await save(next, { fresh: !next.trustedBrowser });
      if (previous && previous.refreshToken !== next.refreshToken) {
        void revokeBestEffort(previous);
      }
      return view(next);
    });
  }

  return {
    rememberCurrent: () =>
      navigator.locks.request(key, async () => {
        // A new vault lease should only copy the current in-memory sign-in.
        const data = await storage.get(key);
        const session = data[key] as OnlineSession | undefined;
        if (session && session.deadline > Date.now()) await remember(session);
      }),
    trustedBrowserEmail: async () =>
      config.trustedBrowserClientId
        ? (await readBrowserAccount(issuer))?.email
        : undefined,
    trustedBrowserEmails: async () =>
      config.trustedBrowserClientId
        ? (await listBrowserAccounts(issuer)).map((entry) => entry.email)
        : [],
    signInWithTrustedBrowser: (email: string, password: string) =>
      saveInlineSession(async () => {
        const hint = config.trustedBrowserClientId
          ? await findBrowserAccountByEmail(issuer, email)
          : undefined;
        if (!inline || !hint)
          throw new Error("Unknown browser account");
        const pair = await findDeviceKey(hint.owner);
        if (!pair) throw new BrowserVerificationRequired();
        return inline.signInWithTrustedBrowser(
          hint.email,
          hint.owner,
          pair,
          password,
        );
      }),
    async startInlineSignIn(email: string) {
      if (!inline) throw new Error("Inline sign-in unavailable");
      let turnstileToken: string | undefined;
      if (config.turnstileVerifyUrl) {
        const hasIdentityWebAuthFlow =
          !isSafariExtensionRuntime() &&
          typeof browser.identity?.getRedirectURL === "function" &&
          typeof browser.identity?.launchWebAuthFlow === "function";
        if (hasIdentityWebAuthFlow) {
          const redirectUri = browser.identity.getRedirectURL("turnstile");
          const verifyUrl = new URL(config.turnstileVerifyUrl);
          verifyUrl.searchParams.set("redirect_uri", redirectUri);
          const callbackUrl = await browser.identity.launchWebAuthFlow({
            url: verifyUrl.href,
            interactive: true,
          });
          if (!callbackUrl)
            throw new EmailAuthError(
              "HumanVerificationRequiredException",
              "Verification cancelled.",
            );
          const callback = new URL(callbackUrl);
          if (callback.origin + callback.pathname !== redirectUri) {
            throw new EmailAuthError(
              "HumanVerificationRequiredException",
              "Unexpected verification callback.",
            );
          }
          const hashParams = new URLSearchParams(
            callback.hash.replace(/^#/, ""),
          );
          turnstileToken =
            hashParams.get("turnstileToken") ??
            callback.searchParams.get("turnstileToken") ??
            undefined;
        } else {
          turnstileToken = await obtainTabTurnstileToken(
            config.turnstileVerifyUrl,
          );
        }
        if (!turnstileToken) {
          throw new EmailAuthError(
            "HumanVerificationRequiredException",
            "Complete the browser security verification and try again.",
          );
        }
      }
      return inline.start(email, turnstileToken);
    },
    async completeInlineSignIn(challenge: EmailChallenge, code: string) {
      // Check access to Cognito signing keys (via Safari host permission or the
      // allowlisted native SafariWebExtensionHandler JWKS bridge) before
      // consuming a one-time email verification code.
      const hasSigningKeyAccess =
        (await safariEnsureOriginPermission(origins(config).idp)) ||
        (await safariSupportsNativeNetwork());
      if (!hasSigningKeyAccess) {
        throw new EmailAuthError(
          "SafariIdentityAccessRequiredException",
          "Allow access to the Cognito signing keys in Safari.",
        );
      }
      return saveInlineSession(() => inline?.complete(challenge, code), true);
    },
    continueSignup: (email: string, confirmation: string) =>
      saveInlineSession(
        () => inline?.continueSignup(email, confirmation),
        false,
      ),
    current: async (): Promise<AccountView | null> =>
      navigator.locks.request(key, async () => {
        const session = await currentCredentials();
        return session ? view(session) : null;
      }),
    status: async (): Promise<AccountSessionStatus> =>
      navigator.locks.request(key, async () => {
        const active = await currentCredentials();
        if (active) {
          return {
            session: view(active),
            savedEmail: active.email,
            offlineSession: false,
          };
        }
        const saved = await read();
        if (saved && saved.deadline > Date.now()) {
          return {
            session: null,
            savedEmail: saved.email,
            offlineSession: true,
            canRetryConnection: true,
          };
        }
        const isOffline =
          typeof navigator !== "undefined" && navigator.onLine === false;
        const hint = isOffline
          ? await readOfflineAccountHint(key).catch(() => undefined)
          : undefined;
        if (hint && hint.deadline > Date.now()) {
          return {
            session: null,
            savedEmail: hint.email,
            offlineSession: true,
          };
        }
        return { session: null, offlineSession: false };
      }),
    login: (options?: { force?: boolean }) =>
      navigator.locks.request(key, async () => {
        const active = await currentCredentials();
        if (active && !options?.force) return view(active);
        const session = await signIn(
          config,
          browser.identity.getRedirectURL("callback"),
          (url) =>
            browser.identity.launchWebAuthFlow({ url, interactive: true }),
        );
        await save(session, { fresh: true });
        if (active && active.refreshToken !== session.refreshToken) {
          void revokeBestEffort(active);
        }
        return view(session);
      }),
    activeAccount: async (): Promise<ActiveAccountInfo | null> =>
      navigator.locks.request(key, async () => {
        const active = await currentCredentials();
        if (active) {
          return {
            owner: { issuer, subject: active.subject },
            email: active.email,
            session: view(active),
            offlineSession: false,
          };
        }
        const saved = await read();
        if (saved && saved.deadline > Date.now() && saved.subject) {
          return {
            owner: { issuer, subject: saved.subject },
            email: saved.email,
            session: null,
            offlineSession: true,
          };
        }
        const isOffline =
          typeof navigator !== "undefined" && navigator.onLine === false;
        const hint = isOffline
          ? await readOfflineAccountHint(key).catch(() => undefined)
          : undefined;
        if (hint && hint.deadline > Date.now() && hint.subject) {
          return {
            owner: { issuer, subject: hint.subject },
            email: hint.email,
            session: null,
            offlineSession: true,
          };
        }
        return null;
      }),
    hasFreshSignIn: async (sessionId: string): Promise<boolean> => {
      const data = await storage.get(freshKey);
      return data[freshKey] === sessionId;
    },
    consumeFreshSignIn: async (sessionId: string): Promise<void> => {
      const data = await storage.get(freshKey);
      if (data[freshKey] === sessionId) await storage.remove(freshKey);
    },
    async profile(sessionId: string) {
      if (config.accountManagement && config.deviceSessions) {
        await withManage(sessionId, (api) => api.listDevices());
        return "active" as const;
      }
      const session = await navigator.locks.request(key, currentCredentials);
      if (
        !config.profileEndpoint ||
        !session?.accessToken ||
        session.sessionId !== sessionId
      )
        throw new Error("A current profile session is required");
      const response = await fetch(config.profileEndpoint + "/api/v1/user/me", {
        headers: { Authorization: "Bearer " + session.accessToken },
        credentials: "omit",
        redirect: "error",
        cache: "no-store",
        signal: AbortSignal.timeout(10000),
      });
      if (!response.ok) throw new Error("Profile unavailable");
      const result = await response.json();
      if (result?.accountStatus !== "active")
        throw new Error("Unknown profile status");
      return "active" as const;
    },
    enroll: (sessionId: string) =>
      withDeviceAccount(sessionId, async (owner, endpoint, token, session) => {
        await enrollFirstDevice(owner, endpoint, token);
        await rememberTrustedBrowser(owner, session.email);
        if (config.deviceSessions)
          await openDevice(deviceAccess(owner, endpoint, token), session);
        return owner;
      }),
    checkDevice: (sessionId: string) =>
      withAccess(
        sessionId,
        async (api, session) => (await openDevice(api, session)).registration,
      ),
    requestApproval: (sessionId: string) =>
      withAccess(sessionId, (api) => api.request()),
    approveDevice: (sessionId: string, pairing: string, totpCode?: string) =>
      withAccess(sessionId, async (api, session) => {
        const cached = session.deviceSession;
        const device =
          cached && cached.expiresAt > Date.now() / 1000 + 5
            ? cached
            : await openDevice(api, session);
        await api.approve(pairing, device.handle, totpCode);
      }),
    listAccountEvents: (sessionId: string, expected: { issuer: string; subject: string }) =>
      withManage(sessionId, (api, _session, owner) => {
        if (owner.issuer !== expected.issuer || owner.subject !== expected.subject)
          throw new Error("Account does not match the unlocked vault.");
        return api.listAccountEvents();
      }),
    saveNotificationState: (
      sessionId: string,
      expected: { issuer: string; subject: string },
      state: SyncedNotificationState,
    ) =>
      withManage(sessionId, (api, _session, owner) => {
        if (owner.issuer !== expected.issuer || owner.subject !== expected.subject)
          throw new Error("Account does not match the unlocked vault.");
        return api.saveNotificationState(state);
      }),
    listDevices: (sessionId: string) =>
      withManage(sessionId, (api) => api.listDevices()),
    revokeDevice: (
      sessionId: string,
      deviceId: string,
      isCurrent: boolean,
      totpCode?: string,
    ) =>
      withManage(sessionId, async (api, _session, owner) => {
        await api.revokeDevice(deviceId, totpCode);
        if (isCurrent) await requestVault({ action: "lock-device", owner });
      }),
    enrollAuthenticator: (sessionId: string) =>
      withManage(sessionId, (api) => api.enrollAuthenticator()),
    confirmAuthenticator: (
      sessionId: string,
      code: string,
      mode: AuthenticatorMode,
      recoveryCodeHashes: string[],
      setupId: string,
    ) =>
      withManage(sessionId, (api) =>
        api.confirmAuthenticator(code, mode, recoveryCodeHashes, setupId),
      ),
    verifyAuthenticator: (sessionId: string, code: string) =>
      withManage(sessionId, (api) => api.verifyAuthenticator(code)),
    disableAuthenticator: (sessionId: string, code: string) =>
      withManage(sessionId, (api) => api.disableAuthenticator(code)),
    deleteAccount: (sessionId: string, totpCode?: string) =>
      withManage(sessionId, async (api) => {
        const result = await api.deleteAccount(totpCode);
        await navigator.locks.request(key, async () => {
          await forgetRememberedAccount();
          await clearOfflineAccountHint(key).catch(() => { });
          await clearVaultAccountEmail().catch(() => { });
          await storage.remove(key);
          await storage.remove(freshKey);
          backfilledSessionId = undefined;
        });
        notifyAccountChange();
        return result;
      }),
    ownerForSession: (sessionId: string) =>
      withDeviceAccount(sessionId, async (owner) => owner),
    getVault: (sessionId: string, onRevoked?: () => Promise<void>) =>
      withVault(sessionId, (api) => api.getVault(), onRevoked),
    prepareVaultBrowser: (sessionId: string, totpCode?: string) =>
      withVault(sessionId, (api) => api.prepareBrowserSignIn(totpCode)),
    enrollVaultBrowser: (
      sessionId: string,
      password: string,
      rememberWrappingKey?: (key: CryptoKey) => void,
      createSessionSealer?: (
        vaultId: string,
        keyVersion: number,
      ) => SessionKeySealer,
    ) =>
      withVault(sessionId, async (api, owner, session) => {
        const result = await api.enrollBrowserWithPassword(
          password,
          rememberWrappingKey,
          createSessionSealer,
        );
        await rememberTrustedBrowser(owner, session.email);
        return { owner, ...result };
      }),
    syncRequest: (
      sessionId: string,
      vaultOwner: { issuer: string; subject: string },
      request:
        | { cursor?: string; largePage?: boolean }
        | { mutation: SyncMutation }
        | { mutations: SyncMutation[] },
      onRevoked: () => Promise<void>,
      abortSignal: AbortSignal,
    ) => {
      if (!config.vaultSync) throw new Error("Vault sync unavailable");
      return withDeviceAccount(sessionId, async (owner, endpoint, token) => {
        if (
          owner.issuer !== vaultOwner.issuer ||
          owner.subject !== vaultOwner.subject
        )
          throw new Error("Sign in to this vault’s account to sync");
        const pair = await findDeviceKey(owner);
        if (!pair) throw new Error("An approved device is required to sync");
        abortSignal.throwIfAborted();
        const readerHeader = { "X-PassLuma-Reader-Version": "2" };
        if ("mutations" in request) {
          return signedDeviceRequest({
            owner,
            endpoint,
            token,
            pair,
            onRevoked,
            abortSignal,
            method: "POST",
            path: "/api/v1/sync/push",
            input: { mutations: request.mutations },
            extraHeaders: readerHeader,
          });
        }
        if ("mutation" in request) {
          return signedDeviceRequest({
            owner,
            endpoint,
            token,
            pair,
            onRevoked,
            abortSignal,
            method: "POST",
            path: "/api/v1/sync/push",
            input: request.mutation,
            extraHeaders: readerHeader,
          });
        }
        const query = new URLSearchParams();
        if (request.cursor) query.set("cursor", request.cursor);
        if (request.largePage) query.set("limit", "100");
        return signedDeviceRequest({
          owner,
          endpoint,
          token,
          pair,
          onRevoked,
          abortSignal,
          method: "GET",
          path: "/api/v1/sync/pull" + (query.size ? "?" + query : ""),
          extraHeaders: readerHeader,
          signQuery: true,
        });
      });
    },
    initializeVault: (
      sessionId: string,
      payload: Parameters<ReturnType<typeof vaultApi>["initializeVault"]>[0],
      idempotencyKey?: string,
      onRevoked?: () => Promise<void>,
    ) =>
      withVault(
        sessionId,
        (api) => api.initializeVault(payload, idempotencyKey),
        onRevoked,
      ),
    updateVaultKeyEnvelope: (
      sessionId: string,
      payload: Parameters<ReturnType<typeof vaultApi>["updateKeyEnvelope"]>[0],
    ) => withVault(sessionId, (api) => api.updateKeyEnvelope(payload)),
    rotateVaultKeyStage: (
      sessionId: string,
      payload: Parameters<ReturnType<typeof vaultApi>["rotateVaultKeyStage"]>[0],
      onRevoked?: () => Promise<void>,
    ) =>
      withVault(
        sessionId,
        (api) => api.rotateVaultKeyStage(payload),
        onRevoked,
      ),
    rotateVaultKeyCommit: (
      sessionId: string,
      payload: Parameters<ReturnType<typeof vaultApi>["rotateVaultKeyCommit"]>[0],
      onRevoked?: () => Promise<void>,
    ) =>
      withVault(
        sessionId,
        (api) => api.rotateVaultKeyCommit(payload),
        onRevoked,
      ),
    rotateVaultRecovery: (
      sessionId: string,
      payload: Parameters<
        ReturnType<typeof vaultApi>["rotateRecoveryEnvelope"]
      >[0],
      onRevoked?: () => Promise<void>,
    ) =>
      withVault(
        sessionId,
        (api) => api.rotateRecoveryEnvelope(payload),
        onRevoked,
      ),
    recoverVaultDevice: (
      sessionId: string,
      recoverySecret: Uint8Array,
      totpCode?: string,
    ) =>
      withVault(sessionId, async (api, owner) => ({
        owner,
        ...(await api.recoverDeviceWithSecret(recoverySecret, totpCode)),
      })),
    withVaultApi: <T>(
      sessionId: string,
      fn: (
        api: ReturnType<typeof vaultApi>,
        owner: { issuer: string; subject: string },
      ) => Promise<T>,
      onRevoked?: () => Promise<void>,
    ) => withVault(sessionId, fn, onRevoked),
    async clearRevokedSession(owner: { issuer: string; subject: string }) {
      const session = await navigator.locks.request(key, async () => {
        const previous = await read();
        if (
          !previous ||
          issuer !== owner.issuer ||
          previous.subject !== owner.subject
        ) {
          return null;
        }
        await forgetRememberedAccount();
        await clearOfflineAccountHint(key).catch(() => { });
        await clearVaultAccountEmail().catch(() => { });
        await storage.remove(key);
        await storage.remove(freshKey);
        backfilledSessionId = undefined;
        return previous;
      });
      if (!session) return false;
      notifyAccountChange();
      void revokeBestEffort(session);
      return true;
    },
    async logout() {
      const session = await navigator.locks.request(key, async () => {
        const previous = await read();
        if (previous) {
          await rememberTrustedBrowser(
            { issuer, subject: previous.subject },
            previous.email,
          );
        }
        await forgetRememberedAccount();
        await clearOfflineAccountHint(key).catch(() => { });
        await clearVaultAccountEmail().catch(() => { });
        await storage.remove(key);
        await storage.remove(freshKey);
        backfilledSessionId = undefined;
        return previous;
      });
      notifyAccountChange();
      if (session) {
        try {
          if (session.inline) {
            if (!inline) return false;
            await inline.revoke(session);
          } else {
            await revokeSession(config, session);
          }
        } catch {
          return false;
        }
      }
      return true;
    },
    subscribe(notify: () => void) {
      const storageListener = (
        changes: Record<string, unknown>,
        area: string,
      ) => {
        if (area === "session" && Object.hasOwn(changes, key)) notify();
      };
      const messageListener = (message: unknown) => {
        if (
          message &&
          typeof message === "object" &&
          (message as { vaultAccountChanged?: unknown }).vaultAccountChanged ===
          true
        ) {
          notify();
        }
      };
      browser.storage.onChanged.addListener(storageListener);
      browser.runtime?.onMessage?.addListener(messageListener);
      return () => {
        browser.storage.onChanged.removeListener(storageListener);
        browser.runtime?.onMessage?.removeListener(messageListener);
      };
    },
  };
}
