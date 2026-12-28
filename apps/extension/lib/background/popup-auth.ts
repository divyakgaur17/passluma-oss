import { browser } from "wxt/browser";
import type { EmailChallenge, EmailStartResult } from "../inline-auth";
import {
  challengeFromStartResult,
  type PopupEmailStartResult,
  writePendingAuthError,
  writePendingChallenge,
} from "../popup-challenge";
import { registrationError } from "../registration";
import type { AccountSessionClient, DomainMessageHandler } from "./types";

export type PopupAuthStartResponse =
  | { ok: true; result: PopupEmailStartResult }
  | { ok: false; errorName?: string; errorMessage: string };

export type PopupAuthDomainDeps = {
  accounts: AccountSessionClient;
  popupPage: string;
  accountPage: string;
  hasOpenPopup?: () => Promise<boolean>;
  openPopup?: () => Promise<boolean>;
  openTab?: (url: string) => Promise<void>;
  savePendingChallenge?: (challenge: EmailChallenge | null) => Promise<void>;
  savePendingError?: (message: string | null) => Promise<void>;
};

async function defaultHasOpenPopup(): Promise<boolean> {
  const getContexts = (
    browser.runtime as {
      getContexts?: (filter: {
        contextTypes?: string[];
      }) => Promise<unknown[]>;
    }
  ).getContexts;
  if (typeof getContexts !== "function") return false;
  try {
    const contexts = await getContexts({ contextTypes: ["POPUP"] });
    return Array.isArray(contexts) && contexts.length > 0;
  } catch {
    return false;
  }
}

async function defaultOpenPopup(): Promise<boolean> {
  const actionApi = browser.action as
    | { openPopup?: () => Promise<void> }
    | undefined;
  if (typeof actionApi?.openPopup !== "function") return false;
  try {
    await actionApi.openPopup();
    return true;
  } catch {
    return false;
  }
}

async function defaultOpenTab(url: string): Promise<void> {
  await browser.tabs?.create?.({ url });
}

export function createPopupAuthDomain(deps: PopupAuthDomainDeps) {
  const hasOpenPopup = deps.hasOpenPopup ?? defaultHasOpenPopup;
  const openPopup = deps.openPopup ?? defaultOpenPopup;
  const openTab = deps.openTab ?? defaultOpenTab;
  const savePendingChallenge =
    deps.savePendingChallenge ?? writePendingChallenge;
  const savePendingError = deps.savePendingError ?? writePendingAuthError;

  async function startInlineSignInFromPopup(
    email: string,
    fromToolbarPopup: boolean,
  ): Promise<PopupAuthStartResponse> {
    if (!deps.accounts) {
      return {
        ok: false,
        errorMessage: "Email sign-in is unavailable.",
      };
    }

    try {
      const started: EmailStartResult =
        await deps.accounts.startInlineSignIn(email);
      await savePendingError(null);

      if (started.mode === "register") {
        await savePendingChallenge(null);
        const url =
          deps.accountPage +
          "?" +
          new URLSearchParams({
            email: started.email,
            codeSent: "1",
          }).toString() +
          "#register";
        await openTab(url);
        return { ok: true, result: { ...started, tabOpened: true } };
      }

      const challenge = challengeFromStartResult(started);
      await savePendingChallenge(challenge);

      // Opening Turnstile in launchWebAuthFlow closes the toolbar popup in Chrome/Brave;
      // reopen the popup if supported, otherwise open account.html#sign-in on the code step.
      if (fromToolbarPopup && !(await hasOpenPopup())) {
        const opened = (await openPopup()) && (await hasOpenPopup());
        if (!opened) {
          await openTab(deps.accountPage + "?codeSent=1#sign-in");
        }
      }

      return { ok: true, result: started };
    } catch (cause) {
      const message = registrationError(cause);
      const errorName = cause instanceof Error ? cause.name : undefined;
      if (fromToolbarPopup && !(await hasOpenPopup())) {
        await savePendingError(message);
        await openPopup();
      }
      return {
        ok: false,
        ...(errorName ? { errorName } : {}),
        errorMessage: message,
      };
    }
  }

  const handleMessage: DomainMessageHandler = (message, sender, respond) => {
    const request = message?.popupAuth as
      | { action?: unknown; email?: unknown }
      | undefined;
    if (!request) return false;
    const page = sender.url?.split(/[?#]/, 1)[0] ?? "";
    if (
      page !== deps.popupPage ||
      request.action !== "start-inline-sign-in" ||
      typeof request.email !== "string" ||
      !request.email.trim()
    ) {
      return "handled";
    }
    void startInlineSignInFromPopup(request.email.trim(), !sender.tab).then(
      respond,
      () =>
        respond({
          ok: false,
          errorMessage:
            "Couldn’t complete the request. Check your connection and try again.",
        }),
    );
    return true;
  };

  return { handleMessage };
}
