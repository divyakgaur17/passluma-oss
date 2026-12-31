import { fromBase64Url } from "@passluma/crypto";
import type { MobileAttestProvider } from "./app-attest";
import { fetchWithTimeout } from "./fetch-timeout";
import type { MobileRuntimeConfig } from "./mobile-config";
import type { StoredOnlineSession } from "./secure-storage";

export type CognitoOtpChallenge =
  | { kind?: "cognito"; email: string; session: string }
  | { kind: "api"; email: string; challengeToken: string };

type CognitoAuthResult = {
  AccessToken?: string;
  RefreshToken?: string;
  ExpiresIn?: number;
};

function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid JWT format");
  const bytes = fromBase64Url(parts[1]);
  return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
}

async function cognitoRpc<T>(
  region: string,
  action: string,
  body: Record<string, unknown>,
  fetchFn: typeof fetch = fetch,
): Promise<T> {
  const res = await fetchWithTimeout(
    fetchFn,
    `https://cognito-idp.${region}.amazonaws.com/`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Target": `AWSCognitoIdentityProviderService.${action}`,
      },
      body: JSON.stringify(body),
      redirect: "error",
    },
    15_000,
  );
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    const rawType = typeof data.__type === "string" ? data.__type : "CognitoError";
    const message =
      typeof data.message === "string" ? data.message : rawType;
    const err = new Error(message);
    err.name = rawType.split("#").pop() ?? "CognitoError";
    throw err;
  }
  return data as T;
}

function toStoredSession(
  email: string,
  result: CognitoAuthResult | undefined,
  existingRefreshToken?: string,
): StoredOnlineSession {
  if (!result?.AccessToken) {
    throw new Error("Cognito did not return an access token");
  }
  const claims = decodeJwtPayload(result.AccessToken);
  const subject = claims.sub;
  if (typeof subject !== "string" || !subject) {
    throw new Error("Access token missing subject");
  }
  const expiresIn =
    typeof result.ExpiresIn === "number" && result.ExpiresIn > 0
      ? result.ExpiresIn
      : 900;
  return {
    email: email.trim().toLowerCase(),
    subject,
    accessToken: result.AccessToken,
    refreshToken: result.RefreshToken ?? existingRefreshToken,
    expiresAt: Date.now() + expiresIn * 1000,
  };
}

function mapEmailAuthError(code: unknown): Error {
  switch (code) {
    case "human_verification_required":
      return new Error("Complete the security verification and try again.");
    case "invalid_code":
      return new Error("That code didn’t match.");
    case "expired_code":
      return new Error("That code expired. Request a new code.");
    case "rate_limited":
      return new Error("Too many attempts. Wait a moment and try again.");
    case "invalid_email":
    case "invalid_request":
      return new Error("Enter a valid email address.");
    case "account_disabled":
      return new Error("This account isn’t active.");
    case "code_delivery_failed":
      return new Error("Couldn’t send a verification code. Try again.");
    default:
      return new Error("Email sign-in is unavailable. Try again.");
  }
}

async function fetchAttestChallenge(
  apiOrigin: string,
  fetchFn: typeof fetch,
): Promise<string | null> {
  const res = await fetchWithTimeout(
    fetchFn,
    `${apiOrigin}/api/v1/auth/email/challenge`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
      redirect: "error",
    },
    15_000,
  );
  if (res.status === 404) return null;
  const data = (await res.json().catch(() => ({}))) as {
    challenge?: unknown;
    error?: unknown;
  };
  if (!res.ok) {
    throw mapEmailAuthError(data.error);
  }
  if (typeof data.challenge !== "string" || !data.challenge.trim()) {
    throw new Error("Email sign-in is unavailable. Try again.");
  }
  return data.challenge.trim();
}

export async function startCognitoEmailOtp(
  config: MobileRuntimeConfig,
  email: string,
  fetchFn: typeof fetch = fetch,
  attestProvider?: MobileAttestProvider | null,
): Promise<CognitoOtpChallenge> {
  const address = email.trim().toLowerCase();
  if (attestProvider) {
    const runTurnstileStart = async (
      verify: (email: string) => Promise<string>,
    ): Promise<CognitoOtpChallenge> => {
      const turnstileToken = await verify(address);
      const res = await fetchWithTimeout(
        fetchFn,
        `${config.apiOrigin}/api/v1/auth/email/start`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            email: address,
            turnstileToken,
            client: "mobile",
          }),
          redirect: "error",
        },
        15_000,
      );
      const data = (await res.json().catch(() => ({}))) as Record<
        string,
        unknown
      >;
      if (!res.ok) {
        throw mapEmailAuthError(data.error);
      }
      if (
        data.codeSent === true &&
        typeof data.email === "string" &&
        data.email.trim() &&
        typeof data.challengeToken === "string" &&
        data.challengeToken.trim()
      ) {
        return {
          kind: "api",
          email: data.email.trim().toLowerCase(),
          challengeToken: data.challengeToken.trim(),
        };
      }
      throw new Error("Email sign-in is unavailable. Try again.");
    };

    if (
      typeof attestProvider !== "function" &&
      attestProvider.mode === "turnstile"
    ) {
      return runTurnstileStart(attestProvider.verify);
    }

    const fnAttestProvider =
      typeof attestProvider === "function"
        ? attestProvider
        : attestProvider.attest;
    const fallbackVerify =
      typeof attestProvider === "function"
        ? undefined
        : attestProvider.fallbackVerify;
    const attemptStart = async (forceReattest: boolean) => {
      const challenge = await fetchAttestChallenge(config.apiOrigin, fetchFn);
      if (!challenge) return null;
      const attested = await fnAttestProvider(challenge, address, forceReattest);
      const payload =
        "kind" in attested
          ? attested.kind === "playIntegrity"
            ? { email: address, playIntegrity: attested.proof }
            : { email: address, appAttest: attested.proof }
          : { email: address, appAttest: attested };
      const isAppleAttest =
        !("kind" in attested) || attested.kind === "appAttest";
      const res = await fetchWithTimeout(
        fetchFn,
        `${config.apiOrigin}/api/v1/auth/email/start`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
          redirect: "error",
        },
        15_000,
      );
      const data = (await res.json().catch(() => ({}))) as Record<
        string,
        unknown
      >;
      return { res, data, isAppleAttest };
    };

    let attempt: Awaited<ReturnType<typeof attemptStart>>;
    try {
      attempt = await attemptStart(false);
    } catch (err) {
      if (fallbackVerify) {
        return runTurnstileStart(fallbackVerify);
      }
      throw err;
    }
    if (attempt) {
      if (
        attempt.isAppleAttest &&
        attempt.res.status === 403 &&
        attempt.data.error === "attestation_required"
      ) {
        attempt = await attemptStart(true);
      }
      if (
        attempt &&
        !attempt.res.ok &&
        attempt.res.status === 403 &&
        attempt.data.error === "human_verification_required" &&
        fallbackVerify
      ) {
        return runTurnstileStart(fallbackVerify);
      }
      if (attempt) {
        const { res, data } = attempt;
        if (!res.ok) {
          throw mapEmailAuthError(data.error);
        }
        if (
          data.codeSent === true &&
          typeof data.email === "string" &&
          data.email.trim() &&
          typeof data.challengeToken === "string" &&
          data.challengeToken.trim()
        ) {
          return {
            kind: "api",
            email: data.email.trim().toLowerCase(),
            challengeToken: data.challengeToken.trim(),
          };
        }
        throw new Error("Email sign-in is unavailable. Try again.");
      }
    }
  }
  const reply = await cognitoRpc<{
    ChallengeName?: string;
    Session?: string;
  }>(
    config.region,
    "InitiateAuth",
    {
      ClientId: config.clientId,
      AuthFlow: "USER_AUTH",
      AuthParameters: {
        USERNAME: address,
        PREFERRED_CHALLENGE: "EMAIL_OTP",
      },
    },
    fetchFn,
  );
  if (reply.ChallengeName !== "EMAIL_OTP" || !reply.Session) {
    throw new Error("Email OTP sign-in is unavailable for this account.");
  }
  return { email: address, session: reply.Session };
}

export async function completeCognitoEmailOtp(
  config: MobileRuntimeConfig,
  challenge: CognitoOtpChallenge,
  code: string,
  fetchFn: typeof fetch = fetch,
): Promise<StoredOnlineSession> {
  if (challenge.kind === "api") {
    const res = await fetchWithTimeout(
      fetchFn,
      `${config.apiOrigin}/api/v1/auth/email/verify`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          email: challenge.email,
          code: code.trim(),
          challengeToken: challenge.challengeToken,
        }),
        redirect: "error",
      },
      15_000,
    );
    const data = (await res.json().catch(() => ({}))) as {
      email?: string;
      authenticationResult?: CognitoAuthResult;
      error?: string;
    };
    if (!res.ok) {
      throw mapEmailAuthError(data.error);
    }
    return toStoredSession(
      data.email ?? challenge.email,
      data.authenticationResult,
    );
  }
  const reply = await cognitoRpc<{
    AuthenticationResult?: CognitoAuthResult;
  }>(
    config.region,
    "RespondToAuthChallenge",
    {
      ClientId: config.clientId,
      ChallengeName: "EMAIL_OTP",
      Session: challenge.session,
      ChallengeResponses: {
        USERNAME: challenge.email,
        EMAIL_OTP_CODE: code.trim(),
      },
    },
    fetchFn,
  );
  return toStoredSession(challenge.email, reply.AuthenticationResult);
}

function tokenClientId(accessToken: string, fallback: string): string {
  try {
    const claims = decodeJwtPayload(accessToken);
    if (typeof claims.client_id === "string" && claims.client_id) {
      return claims.client_id;
    }
  } catch {
    // Fall back to configured client ID if access token cannot be decoded.
  }
  return fallback;
}

export async function refreshCognitoSession(
  config: MobileRuntimeConfig,
  current: StoredOnlineSession,
  fetchFn: typeof fetch = fetch,
): Promise<StoredOnlineSession> {
  if (!current.refreshToken) {
    throw new Error("Session expired. Please sign in again.");
  }
  const reply = await cognitoRpc<{
    AuthenticationResult?: CognitoAuthResult;
  }>(
    config.region,
    "InitiateAuth",
    {
      ClientId: tokenClientId(current.accessToken, config.clientId),
      AuthFlow: "REFRESH_TOKEN_AUTH",
      AuthParameters: {
        REFRESH_TOKEN: current.refreshToken,
      },
    },
    fetchFn,
  );
  return toStoredSession(
    current.email,
    reply.AuthenticationResult,
    current.refreshToken,
  );
}
