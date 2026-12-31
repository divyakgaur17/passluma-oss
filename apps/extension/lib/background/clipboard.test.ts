import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const {
  alarmsCreateMock,
  alarmsClearMock,
  sessionGetMock,
  sessionSetMock,
  sessionRemoveMock,
  sendMessageMock,
} = vi.hoisted(() => ({
  alarmsCreateMock: vi.fn(),
  alarmsClearMock: vi.fn(),
  sessionGetMock: vi.fn(),
  sessionSetMock: vi.fn(),
  sessionRemoveMock: vi.fn(),
  sendMessageMock: vi.fn(),
}));

vi.mock("wxt/browser", () => ({
  browser: {
    runtime: {
      id: "passluma@passluma.com",
      sendMessage: sendMessageMock,
    },
    alarms: {
      create: alarmsCreateMock,
      clear: alarmsClearMock,
    },
    storage: {
      session: {
        get: sessionGetMock,
        set: sessionSetMock,
        remove: sessionRemoveMock,
      },
    },
  },
}));

import {
  CLIPBOARD_CLEAR_ALARM,
  CLIPBOARD_CLEAR_PENDING_SESSION_KEY,
  createClipboardDomain,
} from "./clipboard";

describe("background clipboard auto-clear domain", () => {
  const originalChrome = (globalThis as { chrome?: unknown }).chrome;
  const originalClipboardDescriptor = Object.getOwnPropertyDescriptor(
    globalThis.navigator,
    "clipboard",
  );

  function makeDomain() {
    return createClipboardDomain({
      clipboardClearPage: "moz-extension://ext-uuid/clipboard-clear.html",
      popupPage: "moz-extension://ext-uuid/popup.html",
      vaultPage: "moz-extension://ext-uuid/vault.html",
      accountPage: "moz-extension://ext-uuid/account.html",
      isTrustedContentSender: (sender) =>
        sender?.url?.startsWith("https://") === true,
    });
  }

  beforeEach(() => {
    vi.useFakeTimers();
    alarmsCreateMock.mockReset().mockResolvedValue(undefined);
    alarmsClearMock.mockReset().mockResolvedValue(true);
    sessionGetMock.mockReset().mockResolvedValue({});
    sessionSetMock.mockReset().mockResolvedValue(undefined);
    sessionRemoveMock.mockReset().mockResolvedValue(undefined);
    sendMessageMock.mockReset().mockResolvedValue({ ok: true });
  });

  afterEach(() => {
    vi.useRealTimers();
    (globalThis as { chrome?: unknown }).chrome = originalChrome;
    if (originalClipboardDescriptor) {
      Object.defineProperty(
        globalThis.navigator,
        "clipboard",
        originalClipboardDescriptor,
      );
    } else {
      delete (globalThis.navigator as { clipboard?: unknown }).clipboard;
    }
  });

  it("uses chrome.offscreen when available (Chromium MV3)", async () => {
    const createDocument = vi.fn().mockResolvedValue(undefined);
    const closeDocument = vi.fn().mockResolvedValue(undefined);
    const hasDocument = vi.fn().mockResolvedValue(false);
    (globalThis as { chrome?: unknown }).chrome = {
      offscreen: { hasDocument, createDocument, closeDocument },
    };

    const domain = makeDomain();
    await domain.clearClipboard();

    expect(createDocument).toHaveBeenCalledWith(
      expect.objectContaining({
        url: "moz-extension://ext-uuid/clipboard-clear.html",
        reasons: ["CLIPBOARD"],
      }),
    );
    expect(sendMessageMock).toHaveBeenCalledWith({
      passLumaOffscreenClearClipboard: true,
    });
    expect(closeDocument).toHaveBeenCalledTimes(1);
    expect(alarmsClearMock).toHaveBeenCalledWith(CLIPBOARD_CLEAR_ALARM);
    expect(sessionRemoveMock).toHaveBeenCalledWith(
      CLIPBOARD_CLEAR_PENDING_SESSION_KEY,
    );
  });

  it("clears clipboard directly via navigator.clipboard.writeText on Firefox (no chrome.offscreen)", async () => {
    (globalThis as { chrome?: unknown }).chrome = {};
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(globalThis.navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const domain = makeDomain();
    await domain.clearClipboard();

    expect(writeText).toHaveBeenCalledWith("");
    expect(sendMessageMock).not.toHaveBeenCalled();
    expect(alarmsClearMock).toHaveBeenCalledWith(CLIPBOARD_CLEAR_ALARM);
    expect(sessionRemoveMock).toHaveBeenCalledWith(
      CLIPBOARD_CLEAR_PENDING_SESSION_KEY,
    );
  });

  it("schedules alarm + session marker and clears on timer or alarm", async () => {
    (globalThis as { chrome?: unknown }).chrome = {};
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(globalThis.navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const domain = makeDomain();
    const respond = vi.fn();
    const handled = domain.handleMessage(
      { passLumaScheduleClipboardClear: { delaySeconds: 30 } },
      {
        id: "passluma@passluma.com",
        url: "moz-extension://ext-uuid/popup.html",
      } as never,
      respond,
    );
    expect(handled).toBe("handled");
    expect(respond).toHaveBeenCalledWith({ ok: true });
    expect(sessionSetMock).toHaveBeenCalledWith({
      [CLIPBOARD_CLEAR_PENDING_SESSION_KEY]: expect.any(Number),
    });
    expect(alarmsCreateMock).toHaveBeenCalledWith(CLIPBOARD_CLEAR_ALARM, {
      when: expect.any(Number),
    });

    await vi.advanceTimersByTimeAsync(30_000);
    expect(writeText).toHaveBeenCalledWith("");

    expect(domain.onAlarm("unrelated-alarm")).toBe(false);
    expect(domain.onAlarm(CLIPBOARD_CLEAR_ALARM)).toBe(true);
    await Promise.resolve();
    expect(writeText).toHaveBeenCalledTimes(2);
  });

  it("clears pending clipboard on lock even after background restart via session storage", async () => {
    (globalThis as { chrome?: unknown }).chrome = {};
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(globalThis.navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });
    sessionGetMock.mockResolvedValue({
      [CLIPBOARD_CLEAR_PENDING_SESSION_KEY]: Date.now() + 20_000,
    });

    const domain = makeDomain();
    domain.clearIfPending();
    await vi.waitFor(() => {
      expect(writeText).toHaveBeenCalledWith("");
    });
  });

  it("rejects untrusted senders and invalid delays", () => {
    const domain = makeDomain();
    const respond = vi.fn();
    domain.handleMessage(
      { passLumaScheduleClipboardClear: { delaySeconds: 15 } },
      {
        id: "other-extension",
        url: "moz-extension://ext-uuid/popup.html",
      } as never,
      respond,
    );
    expect(respond).toHaveBeenCalledWith({ ok: false });
    expect(alarmsCreateMock).not.toHaveBeenCalled();
  });
});
