export type TurnstileRequest = {
  id: number;
  verifyBaseUrl: string;
  phase: "verifying" | "sending";
  resolve: (token: string) => void;
  reject: (err: Error) => void;
};

type TurnstileListener = (request: TurnstileRequest | null) => void;

const DEFAULT_TURNSTILE_VERIFY_URL =
  "https://passluma.com/verify-browser.html";

let nextRequestId = 1;
let activeRequest: TurnstileRequest | null = null;
const listeners = new Set<TurnstileListener>();

function emit(): void {
  for (const listener of listeners) {
    listener(activeRequest);
  }
}

export function subscribeTurnstileRequests(
  listener: TurnstileListener,
): () => void {
  listeners.add(listener);
  listener(activeRequest);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * Resolves the pending Turnstile token promise while keeping the clean
 * full-screen spinner overlay visible (`phase: "sending"`) until the caller
 * finishes sending the OTP and transitions to the verification code screen.
 */
export function resolveActiveTurnstileRequest(id: number, token: string): void {
  if (!activeRequest || activeRequest.id !== id) return;
  const current = activeRequest;
  activeRequest = {
    ...current,
    phase: "sending",
  };
  emit();
  current.resolve(token);
}

/**
 * Dismisses the post-verification `"sending"` overlay once the OTP screen
 * has mounted or an error needs to be shown.
 */
export function dismissTurnstileOverlay(): void {
  if (!activeRequest || activeRequest.phase !== "sending") return;
  activeRequest = null;
  emit();
}

export function rejectActiveTurnstileRequest(id: number, message: string): void {
  if (!activeRequest || activeRequest.id !== id) return;
  const current = activeRequest;
  activeRequest = null;
  emit();
  current.reject(new Error(message));
}

/**
 * Presents the full-screen in-app Cloudflare Turnstile verification sheet
 * (mounted by `TurnstileModalHost` in `_layout.tsx`) and resolves with the
 * one-time Turnstile token once verification succeeds.
 */
export function requestInAppTurnstileToken(
  verifyBaseUrl = process.env.EXPO_PUBLIC_PASSLUMA_TURNSTILE_VERIFY_URL?.trim() ||
    DEFAULT_TURNSTILE_VERIFY_URL,
): Promise<string> {
  if (activeRequest) {
    const stale = activeRequest;
    activeRequest = null;
    if (stale.phase === "verifying") {
      stale.reject(
        new Error("Security verification was superseded. Try again."),
      );
    }
  }
  return new Promise<string>((resolve, reject) => {
    activeRequest = {
      id: nextRequestId++,
      verifyBaseUrl,
      phase: "verifying",
      resolve,
      reject,
    };
    emit();
  });
}
