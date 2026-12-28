import { browser } from "wxt/browser";
import type { EmailChallenge, EmailStartResult } from "./inline-auth";

export const PENDING_CHALLENGE_KEY = "passluma.popup.pendingChallenge.v1";
export const PENDING_ERROR_KEY = "passluma.popup.pendingError.v1";
const CHALLENGE_TTL_MS = 14 * 60 * 1000;
const ERROR_TTL_MS = 2 * 60 * 1000;

type StoredChallenge = EmailChallenge & { expiresAt: number };
type StoredAuthError = { message: string; expiresAt: number };

export type PopupEmailStartResult = EmailStartResult & { tabOpened?: boolean };

export function challengeFromStartResult(
  started: EmailStartResult,
): EmailChallenge | null {
  if (started.mode === "register") return null;
  return started.mode === "verify"
    ? {
        email: started.email,
        verify: true,
        ...(started.challengeToken
          ? { challengeToken: started.challengeToken }
          : {}),
      }
    : started.challenge;
}

export async function readPendingChallenge(): Promise<EmailChallenge | null> {
  try {
    const data = await browser.storage.session.get(PENDING_CHALLENGE_KEY);
    const saved = data[PENDING_CHALLENGE_KEY] as StoredChallenge | undefined;
    if (
      !saved?.email ||
      (!saved.session && !saved.verify) ||
      saved.expiresAt <= Date.now()
    ) {
      if (saved) await browser.storage.session.remove(PENDING_CHALLENGE_KEY);
      return null;
    }
    return saved.verify
      ? {
          email: saved.email,
          verify: true,
          ...(saved.challengeToken
            ? { challengeToken: saved.challengeToken }
            : {}),
        }
      : { email: saved.email, session: saved.session! };
  } catch {
    return null;
  }
}

export async function writePendingChallenge(
  challenge: EmailChallenge | null,
): Promise<void> {
  try {
    if (!challenge) {
      await browser.storage.session.remove(PENDING_CHALLENGE_KEY);
    } else {
      await browser.storage.session.set({
        [PENDING_CHALLENGE_KEY]: {
          ...challenge,
          expiresAt: Date.now() + CHALLENGE_TTL_MS,
        } satisfies StoredChallenge,
      });
    }
  } catch {
    // Ignore storage session failure if unavailable.
  }
}

export async function consumePendingAuthError(): Promise<string | null> {
  try {
    const data = await browser.storage.session.get(PENDING_ERROR_KEY);
    const saved = data[PENDING_ERROR_KEY] as StoredAuthError | undefined;
    if (saved) await browser.storage.session.remove(PENDING_ERROR_KEY);
    if (!saved?.message || saved.expiresAt <= Date.now()) return null;
    return saved.message;
  } catch {
    return null;
  }
}

export async function writePendingAuthError(
  message: string | null,
): Promise<void> {
  try {
    if (!message) {
      await browser.storage.session.remove(PENDING_ERROR_KEY);
    } else {
      await browser.storage.session.set({
        [PENDING_ERROR_KEY]: {
          message,
          expiresAt: Date.now() + ERROR_TTL_MS,
        } satisfies StoredAuthError,
      });
    }
  } catch {
    // Ignore storage session failure if unavailable.
  }
}
