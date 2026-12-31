import { beforeEach, describe, expect, it, vi } from "vitest";

const {
  getUrlMock,
  sendNativeMessageMock,
  permsContainsMock,
  permsRequestMock,
  permsGetAllMock,
} = vi.hoisted(() => ({
  getUrlMock: vi.fn(),
  sendNativeMessageMock: vi.fn(),
  permsContainsMock: vi.fn(),
  permsRequestMock: vi.fn(),
  permsGetAllMock: vi.fn(),
}));

vi.mock("wxt/browser", () => ({
  browser: {
    runtime: {
      getURL: getUrlMock,
      sendNativeMessage: sendNativeMessageMock,
    },
    permissions: {
      contains: permsContainsMock,
      request: permsRequestMock,
      getAll: permsGetAllMock,
    },
  },
}));

import {
  SAFARI_NATIVE_APP_ID,
  isSafariExtensionRuntime,
  resetSafariHostSyncStateCache,
  resetSafariNativeNetworkCache,
  safariBiometricUnlock,
  safariClearClipboard,
  safariCopyConcealed,
  safariEnsureOriginPermission,
  safariEnsureOriginPermissions,
  safariFetchCognitoJwks,
  safariFetchEmailAuth,
  safariHasAllWebsitesPermission,
  safariOpenExtensionSettings,
  safariRequestAllWebsitesPermission,
  safariShouldDeferPasskeysToNative,
  safariSupportsNativeNetwork,
} from "./safari-native-bridge";

describe("safari-native-bridge", () => {
  beforeEach(() => {
    resetSafariHostSyncStateCache();
    resetSafariNativeNetworkCache();
    getUrlMock.mockReset();
    sendNativeMessageMock.mockReset();
    permsContainsMock.mockReset();
    permsRequestMock.mockReset();
    permsGetAllMock.mockReset();
  });

  it("returns false/no-op on Chromium and Firefox runtimes", async () => {
    getUrlMock.mockReturnValue("chrome-extension://abc123/");
    expect(isSafariExtensionRuntime()).toBe(false);
    expect(await safariClearClipboard()).toBe(false);
    expect(await safariShouldDeferPasskeysToNative()).toBe(false);
    expect(await safariHasAllWebsitesPermission()).toBe(true);
    expect(sendNativeMessageMock).not.toHaveBeenCalled();
  });

  it("bridges clipboard, biometrics, and native passkey deferral on safari-web-extension:", async () => {
    getUrlMock.mockReturnValue("safari-web-extension://uuid-123/");
    expect(isSafariExtensionRuntime()).toBe(true);

    sendNativeMessageMock.mockResolvedValueOnce({ ok: true });
    expect(await safariCopyConcealed("secret-pw", 30)).toBe(true);
    expect(sendNativeMessageMock).toHaveBeenCalledWith(SAFARI_NATIVE_APP_ID, {
      action: "clipboard_copy_concealed",
      text: "secret-pw",
      clearAfterSeconds: 30,
    });

    sendNativeMessageMock.mockResolvedValueOnce({
      ok: true,
      secret: "raw-key-b64",
    });
    expect(await safariBiometricUnlock("iss#sub")).toEqual({
      ok: true,
      secret: "raw-key-b64",
    });

    sendNativeMessageMock.mockResolvedValueOnce({
      ok: true,
      signedIn: true,
      email: "user@passluma.com",
      biometricsAvailable: true,
      nativePasskeyProviderEnabled: true,
    });
    expect(await safariShouldDeferPasskeysToNative()).toBe(true);

    permsContainsMock.mockResolvedValueOnce(false);
    permsGetAllMock.mockResolvedValueOnce({ origins: [] });
    expect(await safariHasAllWebsitesPermission()).toBe(false);
    permsContainsMock.mockResolvedValueOnce(false);
    permsGetAllMock.mockResolvedValueOnce({ origins: ["*://*/*"] });
    expect(await safariHasAllWebsitesPermission()).toBe(true);
    permsRequestMock.mockResolvedValueOnce(true);
    expect(await safariRequestAllWebsitesPermission()).toBe(true);
    sendNativeMessageMock.mockResolvedValueOnce({ ok: true });
    expect(await safariOpenExtensionSettings()).toBe(true);
    expect(sendNativeMessageMock).toHaveBeenLastCalledWith(
      SAFARI_NATIVE_APP_ID,
      { action: "open_safari_extension_settings" },
    );

    permsRequestMock.mockResolvedValueOnce(true);
    expect(
      await safariEnsureOriginPermission(
        "https://passluma.com/verify-browser.html",
      ),
    ).toBe(true);
    expect(permsRequestMock).toHaveBeenLastCalledWith({
      origins: ["https://passluma.com/*"],
    });

    // When request() rejects outside a user gesture, falls back to contains().
    permsRequestMock.mockRejectedValueOnce(new Error("user gesture required"));
    permsContainsMock.mockResolvedValueOnce(true);
    expect(
      await safariEnsureOriginPermissions([
        "https://passluma.com/verify-browser.html",
        "https://api.passluma.com",
      ]),
    ).toBe(true);
    expect(permsContainsMock).toHaveBeenLastCalledWith({
      origins: ["https://passluma.com/*", "https://api.passluma.com/*"],
    });

    sendNativeMessageMock.mockResolvedValueOnce({
      ok: true,
      nativeNetwork: true,
    });
    expect(await safariSupportsNativeNetwork()).toBe(true);

    sendNativeMessageMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      contentType: "application/json",
      body: '{"keys":[]}',
    });
    expect(
      await safariFetchCognitoJwks(
        "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_pool/.well-known/jwks.json",
      ),
    ).toEqual({
      ok: true,
      status: 200,
      contentType: "application/json",
      body: '{"keys":[]}',
    });

    sendNativeMessageMock.mockResolvedValueOnce({
      ok: true,
      status: 200,
      contentType: "application/json",
      body: '{"codeSent":true}',
    });
    expect(
      await safariFetchEmailAuth(
        "https://api.passluma.com/api/v1/auth/email/start",
        '{"email":"user@passluma.com"}',
      ),
    ).toEqual({
      ok: true,
      status: 200,
      contentType: "application/json",
      body: '{"codeSent":true}',
    });
  });
});
