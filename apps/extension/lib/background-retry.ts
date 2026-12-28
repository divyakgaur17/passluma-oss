export type BackgroundRetryOutcome = "done" | "retry" | "stop";

type EventSourceLike = {
  addEventListener: (type: string, listener: () => void) => void;
  removeEventListener: (type: string, listener: () => void) => void;
};

export function startBackgroundRetry(options: {
  run: () => Promise<BackgroundRetryOutcome>;
  immediate?: boolean;
  successIntervalMs?: number;
  initialRetryDelayMs?: number;
  maxRetryDelayMs?: number;
  isVisible?: () => boolean;
  targetWindow?: EventSourceLike;
  targetDocument?: EventSourceLike;
}): () => void {
  const {
    run,
    immediate = true,
    successIntervalMs,
    initialRetryDelayMs = 2_000,
    maxRetryDelayMs = 60_000,
    isVisible = () => typeof document === "undefined" || !document.hidden,
    targetWindow = typeof window !== "undefined" ? window : undefined,
    targetDocument = typeof document !== "undefined" ? document : undefined,
  } = options;

  let active = true;
  let running = false;
  let rerunOnRetry = false;
  let retryDelay = initialRetryDelayMs;
  let timer: ReturnType<typeof setTimeout> | undefined;

  function clearTimer() {
    if (timer !== undefined) {
      clearTimeout(timer);
      timer = undefined;
    }
  }

  function schedule(delay: number) {
    if (!active) return;
    clearTimer();
    timer = setTimeout(() => {
      timer = undefined;
      void execute();
    }, delay);
  }

  async function execute() {
    if (!active || !isVisible()) return;
    if (running) {
      rerunOnRetry = true;
      return;
    }
    clearTimer();
    running = true;
    let outcome: BackgroundRetryOutcome;
    try {
      outcome = await run();
    } catch {
      outcome = "retry";
    } finally {
      running = false;
    }
    if (!active || outcome === "stop") {
      clearTimer();
      return;
    }
    const shouldRerun = rerunOnRetry;
    rerunOnRetry = false;
    if (outcome === "done") {
      retryDelay = initialRetryDelayMs;
      if (successIntervalMs !== undefined) {
        schedule(successIntervalMs);
      }
      return;
    }
    if (shouldRerun) {
      retryDelay = initialRetryDelayMs;
      void execute();
      return;
    }
    const delay = retryDelay;
    retryDelay = Math.min(retryDelay * 2, maxRetryDelayMs);
    schedule(delay);
  }

  const onWake = () => {
    if (!active || !isVisible()) return;
    retryDelay = initialRetryDelayMs;
    void execute();
  };

  targetWindow?.addEventListener("online", onWake);
  targetWindow?.addEventListener("focus", onWake);
  targetDocument?.addEventListener("visibilitychange", onWake);

  if (immediate) {
    void execute();
  } else {
    schedule(initialRetryDelayMs);
  }

  return () => {
    active = false;
    clearTimer();
    targetWindow?.removeEventListener("online", onWake);
    targetWindow?.removeEventListener("focus", onWake);
    targetDocument?.removeEventListener("visibilitychange", onWake);
  };
}
