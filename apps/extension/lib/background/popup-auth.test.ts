import { describe, expect, it, vi } from "vitest";
import { EmailAuthError } from "../registration";
import {
  createPopupAuthDomain,
  type PopupAuthStartResponse,
} from "./popup-auth";
import type { AccountSessionClient } from "./types";

const popupPage = "chrome-extension://ext-id/popup.html";
const accountPage = "chrome-extension://ext-id/account.html";

function mockAccounts(
  startInlineSignIn: (email: string) => Promise<unknown>,
): AccountSessionClient {
  return { startInlineSignIn } as unknown as AccountSessionClient;
}

describe("createPopupAuthDomain", () => {
  it("ignores unrelated messages and blocks non-popup senders", () => {
    const startInlineSignIn = vi.fn();
    const domain = createPopupAuthDomain({
      accounts: mockAccounts(startInlineSignIn),
      popupPage,
      accountPage,
    });

    expect(
      domain.handleMessage(
        { vault: { action: "status" } },
        { id: "ext-id", url: popupPage },
        vi.fn(),
      ),
    ).toBe(false);

    expect(
      domain.handleMessage(
        { popupAuth: { action: "start-inline-sign-in", email: "a@b.test" } },
        { id: "ext-id", url: "https://evil.example/login" },
        vi.fn(),
      ),
    ).toBe("handled");
    expect(startInlineSignIn).not.toHaveBeenCalled();
  });

  it("persists challenge and falls back to account tab when closed popup cannot reopen", async () => {
    const startInlineSignIn = vi.fn(async (email: string) => ({
      mode: "signin" as const,
      challenge: { email, session: "chal-1" },
    }));
    const savePendingChallenge = vi.fn(async () => {});
    const savePendingError = vi.fn(async () => {});
    const openPopup = vi.fn(async () => false);
    const openTab = vi.fn(async () => {});
    const domain = createPopupAuthDomain({
      accounts: mockAccounts(startInlineSignIn),
      popupPage,
      accountPage,
      hasOpenPopup: async () => false,
      openPopup,
      openTab,
      savePendingChallenge,
      savePendingError,
    });

    const respond = vi.fn();
    expect(
      domain.handleMessage(
        {
          popupAuth: {
            action: "start-inline-sign-in",
            email: "user@example.test",
          },
        },
        { id: "ext-id", url: popupPage },
        respond,
      ),
    ).toBe(true);

    await vi.waitFor(() => expect(respond).toHaveBeenCalledTimes(1));
    expect(savePendingError).toHaveBeenCalledWith(null);
    expect(savePendingChallenge).toHaveBeenCalledWith({
      email: "user@example.test",
      session: "chal-1",
    });
    expect(openPopup).toHaveBeenCalledTimes(1);
    expect(openTab).toHaveBeenCalledWith(`${accountPage}?codeSent=1#sign-in`);
    expect(respond).toHaveBeenCalledWith({
      ok: true,
      result: {
        mode: "signin",
        challenge: { email: "user@example.test", session: "chal-1" },
      },
    } satisfies PopupAuthStartResponse);
  });

  it("does not open a fallback tab when reopen succeeds or popup stayed open", async () => {
    const startInlineSignIn = vi.fn(async (email: string) => ({
      mode: "verify" as const,
      email,
    }));
    let popupVisible = false;
    const openPopup = vi.fn(async () => {
      popupVisible = true;
      return true;
    });
    const openTab = vi.fn(async () => {});
    const savePendingChallenge = vi.fn(async () => {});
    const domain = createPopupAuthDomain({
      accounts: mockAccounts(startInlineSignIn),
      popupPage,
      accountPage,
      hasOpenPopup: async () => popupVisible,
      openPopup,
      openTab,
      savePendingChallenge,
      savePendingError: async () => {},
    });

    const respond = vi.fn();
    domain.handleMessage(
      {
        popupAuth: {
          action: "start-inline-sign-in",
          email: "user@example.test",
        },
      },
      { id: "ext-id", url: popupPage },
      respond,
    );

    await vi.waitFor(() => expect(respond).toHaveBeenCalledTimes(1));
    expect(savePendingChallenge).toHaveBeenCalledWith({
      email: "user@example.test",
      verify: true,
    });
    expect(openPopup).toHaveBeenCalledTimes(1);
    expect(openTab).not.toHaveBeenCalled();
  });

  it("opens registration tab from background when email needs sign-up", async () => {
    const startInlineSignIn = vi.fn(async (email: string) => ({
      mode: "register" as const,
      email,
    }));
    const savePendingChallenge = vi.fn(async () => {});
    const openTab = vi.fn(async () => {});
    const domain = createPopupAuthDomain({
      accounts: mockAccounts(startInlineSignIn),
      popupPage,
      accountPage,
      hasOpenPopup: async () => false,
      openPopup: async () => false,
      openTab,
      savePendingChallenge,
      savePendingError: async () => {},
    });

    const respond = vi.fn();
    domain.handleMessage(
      {
        popupAuth: {
          action: "start-inline-sign-in",
          email: "new@example.test",
        },
      },
      { id: "ext-id", url: popupPage },
      respond,
    );

    await vi.waitFor(() => expect(respond).toHaveBeenCalledTimes(1));
    expect(savePendingChallenge).toHaveBeenCalledWith(null);
    expect(openTab).toHaveBeenCalledWith(
      `${accountPage}?email=new%40example.test&codeSent=1#register`,
    );
    expect(respond).toHaveBeenCalledWith({
      ok: true,
      result: { mode: "register", email: "new@example.test", tabOpened: true },
    });
  });

  it("persists error for reopen when startInlineSignIn fails after popup closed", async () => {
    const startInlineSignIn = vi.fn(async () => {
      throw new EmailAuthError("TooManyRequestsException", "Too many attempts.");
    });
    const savePendingError = vi.fn(async () => {});
    const openPopup = vi.fn(async () => false);
    const openTab = vi.fn(async () => {});
    const domain = createPopupAuthDomain({
      accounts: mockAccounts(startInlineSignIn),
      popupPage,
      accountPage,
      hasOpenPopup: async () => false,
      openPopup,
      openTab,
      savePendingChallenge: async () => {},
      savePendingError,
    });

    const respond = vi.fn();
    domain.handleMessage(
      {
        popupAuth: {
          action: "start-inline-sign-in",
          email: "user@example.test",
        },
      },
      { id: "ext-id", url: popupPage },
      respond,
    );

    await vi.waitFor(() => expect(respond).toHaveBeenCalledTimes(1));
    expect(savePendingError).toHaveBeenCalledWith(
      "Too many attempts. Wait a few minutes before trying again.",
    );
    expect(openPopup).toHaveBeenCalledTimes(1);
    expect(openTab).not.toHaveBeenCalled();
    expect(respond).toHaveBeenCalledWith({
      ok: false,
      errorName: "TooManyRequestsException",
      errorMessage: "Too many attempts. Wait a few minutes before trying again.",
    });
  });
});
