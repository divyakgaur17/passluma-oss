import { browser } from "wxt/browser";

export const SAFARI_NATIVE_APP_ID = "com.passluma.app";

export type SafariHostSyncState = {
  available: boolean;
  signedIn: boolean;
  email?: string;
  biometricsAvailable: boolean;
  nativePasskeyProviderEnabled: boolean;
};

export type SafariBiometricUnlockResponse = {
  ok: boolean;
  secret?: string;
  error?: string;
};

export function isSafariExtensionRuntime(): boolean {
  try {
    const rootUrl = browser.runtime?.getURL?.("/");
    return (
      typeof rootUrl === "string" &&
      rootUrl.startsWith("safari-web-extension:")
    );
  } catch {
    return false;
  }
}

async function sendNative<T extends Record<string, unknown>>(
  payload: Record<string, unknown>,
): Promise<T | null> {
  if (!isSafariExtensionRuntime()) return null;
  const sendNativeMessage = (
    browser.runtime as {
      sendNativeMessage?: (
        application: string,
        message: Record<string, unknown>,
      ) => Promise<unknown>;
    }
  ).sendNativeMessage;
  if (typeof sendNativeMessage !== "function") return null;
  try {
    const reply = await sendNativeMessage.call(
      browser.runtime,
      SAFARI_NATIVE_APP_ID,
      payload,
    );
    if (reply && typeof reply === "object") {
      return reply as T;
    }
  } catch {
    // Host native extension handler unreachable or unavailable.
  }
  return null;
}

export async function safariCopyConcealed(
  text: string,
  clearAfterSeconds: number,
): Promise<boolean> {
  const reply = await sendNative<{ ok?: boolean }>({
    action: "clipboard_copy_concealed",
    text,
    clearAfterSeconds: Math.min(600, Math.max(0, Math.round(clearAfterSeconds))),
  });
  return reply?.ok === true;
}

export async function safariClearClipboard(): Promise<boolean> {
  const reply = await sendNative<{ ok?: boolean }>({
    action: "clipboard_clear",
  });
  return reply?.ok === true;
}

export async function safariBiometricUnlock(
  account: string,
  reason = "Unlock PassLuma in Safari",
): Promise<SafariBiometricUnlockResponse> {
  const reply = await sendNative<{
    ok?: boolean;
    secret?: unknown;
    error?: unknown;
  }>({
    action: "biometric_unlock",
    account,
    reason,
  });
  if (!reply) {
    return { ok: false, error: "native_unavailable" };
  }
  if (reply.ok === true && typeof reply.secret === "string" && reply.secret) {
    return { ok: true, secret: reply.secret };
  }
  return {
    ok: false,
    error: typeof reply.error === "string" ? reply.error : "cancelled",
  };
}

let cachedSyncState: { value: SafariHostSyncState; expiresAt: number } | null =
  null;

export function resetSafariHostSyncStateCache(): void {
  cachedSyncState = null;
}

export async function safariGetHostSyncState(
  force = false,
): Promise<SafariHostSyncState> {
  const fallback: SafariHostSyncState = {
    available: false,
    signedIn: false,
    biometricsAvailable: false,
    nativePasskeyProviderEnabled: false,
  };
  if (!isSafariExtensionRuntime()) return fallback;
  if (!force && cachedSyncState && cachedSyncState.expiresAt > Date.now()) {
    return cachedSyncState.value;
  }
  const reply = await sendNative<{
    ok?: boolean;
    signedIn?: unknown;
    email?: unknown;
    biometricsAvailable?: unknown;
    nativePasskeyProviderEnabled?: unknown;
  }>({ action: "get_sync_state" });
  const value: SafariHostSyncState =
    reply?.ok === true
      ? {
          available: true,
          signedIn: reply.signedIn === true,
          ...(typeof reply.email === "string" && reply.email
            ? { email: reply.email }
            : {}),
          biometricsAvailable: reply.biometricsAvailable === true,
          nativePasskeyProviderEnabled:
            reply.nativePasskeyProviderEnabled === true,
        }
      : fallback;
  cachedSyncState = { value, expiresAt: Date.now() + 30_000 };
  return value;
}

export async function safariShouldDeferPasskeysToNative(): Promise<boolean> {
  if (!isSafariExtensionRuntime()) return false;
  const state = await safariGetHostSyncState();
  return state.nativePasskeyProviderEnabled;
}

export async function safariHasAllWebsitesPermission(): Promise<boolean> {
  if (!isSafariExtensionRuntime()) return true;
  try {
    if (typeof browser.permissions?.contains === "function") {
      if (await browser.permissions.contains({ origins: ["https://*/*"] })) {
        return true;
      }
    }
    if (typeof browser.permissions?.getAll === "function") {
      const all = await browser.permissions.getAll();
      const origins = Array.isArray(all?.origins) ? all.origins : [];
      if (
        origins.includes("https://*/*") ||
        origins.includes("*://*/*") ||
        origins.includes("<all_urls>")
      ) {
        return true;
      }
    }
    return typeof browser.permissions?.contains !== "function";
  } catch {
    return false;
  }
}

export async function safariRequestAllWebsitesPermission(): Promise<boolean> {
  if (!isSafariExtensionRuntime()) return true;
  try {
    if (typeof browser.permissions?.request !== "function") return false;
    return await browser.permissions.request({
      origins: ["https://*/*"],
    });
  } catch {
    return false;
  }
}

export async function safariOpenExtensionSettings(): Promise<boolean> {
  const reply = await sendNative<{ ok?: boolean }>({
    action: "open_safari_extension_settings",
  });
  return reply?.ok === true;
}

export type SafariNativeHttpResponse = {
  ok: true;
  status: number;
  contentType: string;
  body: string;
};

let cachedNativeNetworkSupport:
  | { value: boolean; expiresAt: number }
  | null = null;

export function resetSafariNativeNetworkCache(): void {
  cachedNativeNetworkSupport = null;
}

export async function safariSupportsNativeNetwork(): Promise<boolean> {
  if (!isSafariExtensionRuntime()) return false;
  if (
    cachedNativeNetworkSupport &&
    cachedNativeNetworkSupport.expiresAt > Date.now()
  ) {
    return cachedNativeNetworkSupport.value;
  }
  const reply = await sendNative<{ ok?: boolean; nativeNetwork?: unknown }>({
    action: "ping",
  });
  const value = reply?.ok === true && reply.nativeNetwork === true;
  cachedNativeNetworkSupport = { value, expiresAt: Date.now() + 60_000 };
  return value;
}

export async function safariFetchCognitoJwks(
  url: string,
): Promise<SafariNativeHttpResponse | null> {
  const reply = await sendNative<{
    ok?: boolean;
    status?: unknown;
    contentType?: unknown;
    body?: unknown;
  }>({
    action: "fetch_cognito_jwks",
    url,
  });
  if (
    reply?.ok === true &&
    typeof reply.status === "number" &&
    typeof reply.body === "string"
  ) {
    return {
      ok: true,
      status: reply.status,
      contentType:
        typeof reply.contentType === "string" && reply.contentType
          ? reply.contentType
          : "application/json",
      body: reply.body,
    };
  }
  return null;
}

export async function safariFetchEmailAuth(
  url: string,
  body: string,
): Promise<SafariNativeHttpResponse | null> {
  const reply = await sendNative<{
    ok?: boolean;
    status?: unknown;
    contentType?: unknown;
    body?: unknown;
  }>({
    action: "fetch_email_auth",
    url,
    body,
  });
  if (
    reply?.ok === true &&
    typeof reply.status === "number" &&
    typeof reply.body === "string"
  ) {
    return {
      ok: true,
      status: reply.status,
      contentType:
        typeof reply.contentType === "string" && reply.contentType
          ? reply.contentType
          : "application/json",
      body: reply.body,
    };
  }
  return null;
}

export async function safariEnsureOriginPermissions(
  urls: Array<string | undefined>,
  options?: { interactive?: boolean },
): Promise<boolean> {
  if (!isSafariExtensionRuntime()) return true;
  const originSet = new Set<string>();
  for (const raw of urls) {
    if (!raw) continue;
    try {
      originSet.add(`${new URL(raw).origin}/*`);
    } catch {
      return false;
    }
  }
  const origins = [...originSet];
  if (origins.length === 0) return true;

  const interactive = options?.interactive !== false;
  if (!interactive) {
    if (typeof browser.permissions?.contains === "function") {
      try {
        return await browser.permissions.contains({ origins });
      } catch {
        return false;
      }
    }
    return false;
  }

  // Call permissions.request() directly first so Safari's synchronous user-gesture
  // token is never consumed by a preceding await permissions.contains(). If already
  // granted, request() resolves true without prompting; if called outside a user
  // gesture and request() rejects, fall back to permissions.contains().
  if (typeof browser.permissions?.request === "function") {
    try {
      const granted = await browser.permissions.request({ origins });
      if (granted) return true;
    } catch {
      // Fall through to contains() check (e.g. non-gesture auto-submit).
    }
  }
  if (typeof browser.permissions?.contains === "function") {
    try {
      return await browser.permissions.contains({ origins });
    } catch {
      return false;
    }
  }
  return false;
}

export async function safariEnsureOriginPermission(
  url?: string,
  options?: { interactive?: boolean },
): Promise<boolean> {
  if (!isSafariExtensionRuntime() || !url) return true;
  return safariEnsureOriginPermissions([url], options);
}
