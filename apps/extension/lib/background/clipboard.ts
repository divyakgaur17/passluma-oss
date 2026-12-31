import { browser } from "wxt/browser";
import {
  isSafariExtensionRuntime,
  safariClearClipboard,
} from "../safari-native-bridge";
import type { BackgroundSender, DomainMessageHandler } from "./types";

export const CLIPBOARD_CLEAR_ALARM = "passluma-clipboard-clear";
export const CLIPBOARD_CLEAR_PENDING_SESSION_KEY =
  "passluma.clipboardClearPending.v1";

interface ChromeOffscreenApi {
  hasDocument?: () => Promise<boolean>;
  createDocument: (opts: {
    url: string;
    reasons: string[];
    justification: string;
  }) => Promise<void>;
  closeDocument: () => Promise<void>;
}

export type ClipboardDomainDeps = {
  clipboardClearPage: string;
  popupPage: string;
  vaultPage: string;
  accountPage: string;
  isTrustedContentSender: (sender: BackgroundSender) => boolean;
};

function getChromeOffscreen(): ChromeOffscreenApi | undefined {
  return (
    globalThis as typeof globalThis & {
      chrome?: {
        offscreen?: ChromeOffscreenApi;
      };
    }
  ).chrome?.offscreen;
}

export function createClipboardDomain(deps: ClipboardDomainDeps) {
  let clipboardClearTimer: ReturnType<typeof setTimeout> | undefined;
  let clipboardClearPending = false;

  async function clearClipboard(): Promise<void> {
    clipboardClearPending = false;
    if (clipboardClearTimer !== undefined) {
      clearTimeout(clipboardClearTimer);
      clipboardClearTimer = undefined;
    }
    void browser.alarms?.clear?.(CLIPBOARD_CLEAR_ALARM)?.catch?.(() => {});
    void browser.storage?.session
      ?.remove?.(CLIPBOARD_CLEAR_PENDING_SESSION_KEY)
      ?.catch?.(() => {});

    const offscreen = getChromeOffscreen();
    if (offscreen) {
      let created = false;
      try {
        const hasDoc = offscreen.hasDocument
          ? await offscreen.hasDocument()
          : false;
        if (!hasDoc) {
          await offscreen.createDocument({
            url: deps.clipboardClearPage,
            reasons: ["CLIPBOARD"],
            justification:
              "Clear copied PassLuma secret from clipboard after timeout or vault lock.",
          });
          created = true;
        }
        await browser.runtime.sendMessage({
          passLumaOffscreenClearClipboard: true,
        });
      } catch {
        // Offscreen document unavailable in non-Chrome or test runtimes.
      } finally {
        if (created) {
          await offscreen.closeDocument().catch(() => {});
        }
      }
      return;
    }

    // Safari Web Extension: clear via native SafariWebExtensionHandler
    // (NSPasteboard on macOS / UIPasteboard on iOS) before browser fallback.
    if (isSafariExtensionRuntime()) {
      const cleared = await safariClearClipboard();
      if (cleared) return;
    }

    // Firefox MV3 (no chrome.offscreen): clipboardWrite permission allows
    // writing directly from the background script without user activation.
    const clipboardWrite = globalThis.navigator?.clipboard?.writeText;
    if (typeof clipboardWrite === "function") {
      try {
        await clipboardWrite.call(globalThis.navigator.clipboard, "");
      } catch {
        // Best-effort clipboard clear when platform blocks background writes.
      }
    }
  }

  function scheduleClipboardClear(delaySeconds: number): void {
    const clamped = Math.min(600, Math.max(1, Math.round(delaySeconds)));
    clipboardClearPending = true;
    const clearAt = Date.now() + clamped * 1000;
    if (clipboardClearTimer !== undefined) {
      clearTimeout(clipboardClearTimer);
      clipboardClearTimer = undefined;
    }
    // SEC-32: Persist pending clipboard clear in session storage so a lock()
    // after MV3 background suspension still clears copied secrets.
    void browser.storage?.session
      ?.set?.({ [CLIPBOARD_CLEAR_PENDING_SESSION_KEY]: clearAt })
      ?.catch?.(() => {});
    void Promise.resolve(
      browser.alarms?.create?.(CLIPBOARD_CLEAR_ALARM, {
        when: clearAt,
      }),
    ).catch(() => {});
    clipboardClearTimer = setTimeout(() => {
      clipboardClearTimer = undefined;
      void clearClipboard();
    }, clamped * 1000);
  }

  function clearIfPending(): void {
    if (clipboardClearPending) {
      void clearClipboard();
      return;
    }
    // SEC-32: If the MV3 background script restarted after a secret was copied,
    // check session storage so locking still clears the clipboard.
    void browser.storage?.session
      ?.get?.(CLIPBOARD_CLEAR_PENDING_SESSION_KEY)
      ?.then?.((bag) => {
        const pendingUntil = bag?.[CLIPBOARD_CLEAR_PENDING_SESSION_KEY];
        if (typeof pendingUntil === "number" && pendingUntil > 0) {
          return clearClipboard();
        }
      })
      ?.catch?.(() => {});
  }

  function onAlarm(name: string): boolean {
    if (name !== CLIPBOARD_CLEAR_ALARM) return false;
    void clearClipboard();
    return true;
  }

  const handleMessage: DomainMessageHandler = (message, sender, respond) => {
    const req = message?.passLumaScheduleClipboardClear as
      | { delaySeconds?: unknown }
      | undefined;
    if (!req || typeof req !== "object") return false;
    const senderPage = sender?.url?.split(/[?#]/, 1)[0];
    const trustedPage =
      sender?.id === browser.runtime.id &&
      (senderPage === deps.popupPage ||
        senderPage === deps.vaultPage ||
        senderPage === deps.accountPage ||
        deps.isTrustedContentSender(sender));
    if (
      !trustedPage ||
      typeof req.delaySeconds !== "number" ||
      !Number.isFinite(req.delaySeconds) ||
      req.delaySeconds <= 0
    ) {
      respond({ ok: false });
      return "handled";
    }
    scheduleClipboardClear(req.delaySeconds);
    respond({ ok: true });
    return "handled";
  };

  return {
    clearClipboard,
    scheduleClipboardClear,
    clearIfPending,
    onAlarm,
    handleMessage,
  };
}
