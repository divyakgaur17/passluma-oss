import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  startBackgroundRetry,
  type BackgroundRetryOutcome,
} from "./background-retry";

function createFakeEventTarget() {
  const listeners = new Map<string, Set<() => void>>();
  return {
    addEventListener(type: string, listener: () => void) {
      let set = listeners.get(type);
      if (!set) {
        set = new Set();
        listeners.set(type, set);
      }
      set.add(listener);
    },
    removeEventListener(type: string, listener: () => void) {
      listeners.get(type)?.delete(listener);
    },
    dispatch(type: string) {
      for (const listener of [...(listeners.get(type) ?? [])]) {
        listener();
      }
    },
    listenerCount(type: string) {
      return listeners.get(type)?.size ?? 0;
    },
  };
}

describe("startBackgroundRetry", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("retries transiently failed attempts with backoff and resets on success", async () => {
    const win = createFakeEventTarget();
    const doc = createFakeEventTarget();
    const outcomes: BackgroundRetryOutcome[] = ["retry", "retry", "done", "done"];
    const run = vi.fn(async () => outcomes.shift() ?? "done");

    const stop = startBackgroundRetry({
      run,
      immediate: true,
      initialRetryDelayMs: 2_000,
      maxRetryDelayMs: 10_000,
      successIntervalMs: 60_000,
      isVisible: () => true,
      targetWindow: win,
      targetDocument: doc,
    });

    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(1_999);
    expect(run).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(1);
    expect(run).toHaveBeenCalledTimes(2);

    await vi.advanceTimersByTimeAsync(3_999);
    expect(run).toHaveBeenCalledTimes(2);

    await vi.advanceTimersByTimeAsync(1);
    expect(run).toHaveBeenCalledTimes(3);

    // After success, waits for successIntervalMs.
    await vi.advanceTimersByTimeAsync(59_999);
    expect(run).toHaveBeenCalledTimes(3);

    await vi.advanceTimersByTimeAsync(1);
    expect(run).toHaveBeenCalledTimes(4);

    stop();
    expect(win.listenerCount("online")).toBe(0);
    expect(win.listenerCount("focus")).toBe(0);
    expect(doc.listenerCount("visibilitychange")).toBe(0);
  });

  it("retries immediately when the user returns to the screen or network comes online", async () => {
    const win = createFakeEventTarget();
    const doc = createFakeEventTarget();
    let visible = false;
    const run = vi.fn(async (): Promise<BackgroundRetryOutcome> => "retry");

    const stop = startBackgroundRetry({
      run,
      immediate: false,
      initialRetryDelayMs: 2_000,
      isVisible: () => visible,
      targetWindow: win,
      targetDocument: doc,
    });

    // While hidden, scheduled retry does not run.
    await vi.advanceTimersByTimeAsync(5_000);
    expect(run).toHaveBeenCalledTimes(0);

    // User switches back to the tab -> runs immediately.
    visible = true;
    doc.dispatch("visibilitychange");
    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(1);

    // Focusing the window retries immediately without waiting for backoff.
    win.dispatch("focus");
    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(2);

    // Coming online retries immediately.
    win.dispatch("online");
    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(3);

    stop();
  });

  it("re-runs immediately if a wakeup arrives during an in-flight failure, but skips duplicate work on success", async () => {
    const win = createFakeEventTarget();
    const doc = createFakeEventTarget();
    let resolveFirst!: (value: BackgroundRetryOutcome) => void;
    let resolveSecond!: (value: BackgroundRetryOutcome) => void;
    const run = vi
      .fn<() => Promise<BackgroundRetryOutcome>>()
      .mockImplementationOnce(
        () =>
          new Promise<BackgroundRetryOutcome>((resolve) => {
            resolveFirst = resolve;
          }),
      )
      .mockImplementationOnce(
        () =>
          new Promise<BackgroundRetryOutcome>((resolve) => {
            resolveSecond = resolve;
          }),
      );

    const stop = startBackgroundRetry({
      run,
      immediate: true,
      initialRetryDelayMs: 5_000,
      successIntervalMs: 60_000,
      isVisible: () => true,
      targetWindow: win,
      targetDocument: doc,
    });

    expect(run).toHaveBeenCalledTimes(1);

    // Network comes online while first attempt is still failing.
    win.dispatch("online");
    resolveFirst("retry");
    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(2);

    // Focus fires while second attempt is succeeding -> no redundant third call.
    win.dispatch("focus");
    resolveSecond("done");
    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(2);

    stop();
  });

  it("stops scheduling once run returns stop", async () => {
    const win = createFakeEventTarget();
    const doc = createFakeEventTarget();
    const run = vi
      .fn<() => Promise<BackgroundRetryOutcome>>()
      .mockRejectedValueOnce(new Error("offline"))
      .mockResolvedValueOnce("stop");

    const stop = startBackgroundRetry({
      run,
      immediate: true,
      initialRetryDelayMs: 2_000,
      isVisible: () => true,
      targetWindow: win,
      targetDocument: doc,
    });

    await vi.advanceTimersByTimeAsync(0);
    expect(run).toHaveBeenCalledTimes(1);

    await vi.advanceTimersByTimeAsync(2_000);
    expect(run).toHaveBeenCalledTimes(2);

    await vi.advanceTimersByTimeAsync(60_000);
    expect(run).toHaveBeenCalledTimes(2);

    stop();
  });
});
