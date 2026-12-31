import {
  browserEnrollmentMaterial,
  fromBase64Url,
  sha256Base64Url,
  toBase64Url,
  trustedBrowserMessage,
} from "@passluma/crypto";
import {
  CognitoIdentityProviderClient,
  GetTokensFromRefreshTokenCommand,
  InitiateAuthCommand,
  RespondToAuthChallengeCommand,
  RevokeTokenCommand,
} from "@aws-sdk/client-cognito-identity-provider";
import type { AuthConfig } from "./config";
import { EmailAuthError } from "./registration";
import {
  isSafariExtensionRuntime,
  safariFetchEmailAuth,
} from "./safari-native-bridge";
import { inlineSession, type OnlineSession } from "./sign-in";

export class BrowserVerificationRequired extends Error {}

export type EmailChallenge = {
  email: string;
  session?: string;
  verify?: true;
  challengeToken?: string;
};
export type EmailStartResult =
  | { mode: "verify"; email: string; challengeToken?: string }
  | { mode: "signin"; challenge: EmailChallenge }
  | { mode: "register"; email: string };

function mapEmailAuthError(code: unknown, status?: number) {
  switch (code) {
    case "human_verification_required":
      return new EmailAuthError(
        "HumanVerificationRequiredException",
        "Complete the security verification and try again.",
      );
    case "invalid_code":
      return new EmailAuthError(
        "InvalidCodeException",
        "That code didn’t match.",
      );
    case "expired_code":
      return new EmailAuthError("ExpiredCodeException", "That code expired.");
    case "rate_limited":
      return new EmailAuthError(
        "TooManyRequestsException",
        "Too many attempts.",
      );
    case "invalid_email":
    case "invalid_request":
      return new EmailAuthError(
        "EmailInvalidException",
        "Enter a valid email address.",
      );
    case "account_disabled":
      return new EmailAuthError(
        "AccountDisabledException",
        "This account isn't active.",
      );
    case "code_delivery_failed":
      return new EmailAuthError(
        "CodeDeliveryFailedException",
        "Couldn't send a verification code.",
      );
    case "sign_in_unavailable":
      return new EmailAuthError(
        "SignInUnavailableException",
        "Email sign-in is unavailable.",
      );
    case "unavailable":
      return new EmailAuthError(
        "ServiceUnavailableException",
        "PassLuma sign-in service is temporarily unavailable.",
      );
    default:
      if (typeof status === "number" && status >= 500) {
        return new EmailAuthError(
          "ServiceUnavailableException",
          "PassLuma sign-in service is temporarily unavailable.",
        );
      }
      return new Error("Email sign-in is unavailable");
  }
}

async function postEmailAuth(
  url: string,
  payload: Record<string, unknown>,
): Promise<{
  ok: boolean;
  status: number;
  result: Record<string, unknown> | undefined;
}> {
  const body = JSON.stringify(payload);
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(15000),
    });
    let result: Record<string, unknown> | undefined;
    try {
      result = (await response.json()) as Record<string, unknown>;
    } catch {
      result = undefined;
    }
    return { ok: response.ok, status: response.status, result };
  } catch (error) {
    if (isSafariExtensionRuntime()) {
      const native = await safariFetchEmailAuth(url, body);
      if (native) {
        let result: Record<string, unknown> | undefined;
        try {
          result = JSON.parse(native.body) as Record<string, unknown>;
        } catch {
          result = undefined;
        }
        return {
          ok: native.status >= 200 && native.status < 300,
          status: native.status,
          result,
        };
      }
      throw new EmailAuthError(
        "SafariApiAccessRequiredException",
        "Allow PassLuma on api.passluma.com in Safari Settings, then try again.",
      );
    }
    throw error;
  }
}

export function inlineAuth(config: AuthConfig) {
  const cognito = new CognitoIdentityProviderClient({
    region: config.region,
    maxAttempts: 1,
  });
  const ClientId = config.clientId;
  const trustedClientId = config.trustedBrowserClientId;
  function configForSession(session: OnlineSession): AuthConfig {
    if (!session.trustedBrowser) return config;
    if (session.trustedBrowser !== trustedClientId)
      throw new Error("Trusted-browser sign-in is unavailable");
    return { ...config, clientId: trustedClientId };
  }
  const options = () => ({ abortSignal: AbortSignal.timeout(15000) });
  const initiate = (email: string, session?: string) =>
    cognito.send(
      new InitiateAuthCommand({
        ClientId,
        AuthFlow: "USER_AUTH",
        AuthParameters: { USERNAME: email, PREFERRED_CHALLENGE: "EMAIL_OTP" },
        ...(session ? { Session: session } : {}),
      }),
      options(),
    );

  function verifyEmail(next: OnlineSession, email: string) {
    if (next.email.toLowerCase() !== email.toLowerCase())
      throw new Error("Unexpected account email");
    return next;
  }

  return {
    async start(
      email: string,
      turnstileToken?: string,
    ): Promise<EmailStartResult> {
      const address = email.trim();
      if (config.emailAuthStart && config.profileEndpoint) {
        const { ok, status, result } = await postEmailAuth(
          config.profileEndpoint + "/api/v1/auth/email/start",
          {
            email: address,
            ...(turnstileToken ? { turnstileToken } : {}),
          },
        );
        if (!ok) {
          throw mapEmailAuthError(result?.error, status);
        }
        if (
          result?.mode === "register" &&
          typeof result.email === "string" &&
          result.email.trim()
        ) {
          return { mode: "register", email: result.email.trim() };
        }
        if (
          result?.mode === "signin" &&
          typeof result.email === "string" &&
          result.email.trim() &&
          typeof result.session === "string" &&
          result.session
        ) {
          return {
            mode: "signin",
            challenge: { email: result.email.trim(), session: result.session },
          };
        }
        if (
          result?.codeSent === true &&
          typeof result.email === "string" &&
          result.email.trim()
        ) {
          const challengeToken =
            typeof result.challengeToken === "string" &&
            result.challengeToken.trim()
              ? result.challengeToken.trim()
              : undefined;
          return {
            mode: "verify",
            email: result.email.trim(),
            ...(challengeToken ? { challengeToken } : {}),
          };
        }
        throw new Error("Email sign-in is unavailable");
      }
      const reply = await initiate(address);
      if (reply.ChallengeName !== "EMAIL_OTP" || !reply.Session)
        throw new Error("Email sign-in is unavailable");
      return {
        mode: "signin",
        challenge: { email: address, session: reply.Session },
      };
    },
    async signInWithTrustedBrowser(
      email: string,
      owner: { issuer: string; subject: string },
      pair: CryptoKeyPair,
      password: string,
    ) {
      if (!trustedClientId)
        throw new Error("Trusted-browser sign-in is unavailable");
      const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
      const id = await sha256Base64Url(
        JSON.stringify({ crv: "P-256", kty: "EC", x, y }),
      );
      function challenge(reply: {
        ChallengeName?: string | undefined;
        Session?: string | undefined;
        ChallengeParameters?: Record<string, string> | undefined;
      }) {
        const params = reply.ChallengeParameters;
        const nonce = params?.nonce;
        if (
          reply.ChallengeName !== "CUSTOM_CHALLENGE" ||
          !reply.Session ||
          !nonce
        ) {
          throw new Error("Sign-in unavailable");
        }
        fromBase64Url(nonce, 32);
        return { nonce, session: reply.Session, params };
      }
      const first = challenge(
        await cognito.send(
          new InitiateAuthCommand({
            ClientId: trustedClientId,
            AuthFlow: "CUSTOM_AUTH",
            AuthParameters: { USERNAME: email },
          }),
          options(),
        ),
      );
      const answer = (session: string, value: string) =>
        cognito.send(
          new RespondToAuthChallengeCommand({
            ClientId: trustedClientId,
            ChallengeName: "CUSTOM_CHALLENGE",
            Session: session,
            ChallengeResponses: { USERNAME: email, ANSWER: value },
          }),
          options(),
        );
      const deviceSignature = async (message: Uint8Array<ArrayBuffer>) =>
        toBase64Url(
          new Uint8Array(
            await crypto.subtle.sign(
              { name: "ECDSA", hash: "SHA-256" },
              pair.privateKey,
              message,
            ),
          ),
        );
      const deviceMessage = trustedBrowserMessage(
        trustedClientId,
        owner.subject,
        id,
        first.nonce,
        "trusted-device-v1",
      );
      const deviceResult = await answer(
        first.session,
        id + "." + (await deviceSignature(deviceMessage)),
      ).catch((error: unknown) => {
        if (error instanceof Error && error.name === "NotAuthorizedException")
          throw new BrowserVerificationRequired();
        throw error;
      });
      const second = challenge(deviceResult);
      const params = JSON.parse(second.params?.kdf ?? "");
      const { signingKey } = await browserEnrollmentMaterial(
        owner,
        params.vaultId,
        params,
        password,
      );
      const passwordMessage = trustedBrowserMessage(
        trustedClientId,
        owner.subject,
        id,
        second.nonce,
        "trusted-password-v1",
      );
      const [deviceProof, passwordProof] = await Promise.all([
        deviceSignature(passwordMessage),
        crypto.subtle
          .sign("Ed25519", signingKey, passwordMessage)
          .then((signature) => toBase64Url(new Uint8Array(signature))),
      ]);
      const result = await answer(
        second.session,
        [id, deviceProof, passwordProof].join("."),
      );
      const next = verifyEmail(
        await inlineSession(
          { ...config, clientId: trustedClientId },
          result.AuthenticationResult,
        ),
        email,
      );
      if (next.subject !== owner.subject) throw new Error("Unexpected account");
      return { ...next, trustedBrowser: trustedClientId };
    },

    async complete(challenge: EmailChallenge, code: string) {
      if ((challenge.verify || !challenge.session) && config.profileEndpoint) {
        const { ok, status, result } = await postEmailAuth(
          config.profileEndpoint + "/api/v1/auth/email/verify",
          {
            email: challenge.email.trim(),
            code: code.trim(),
            ...(challenge.challengeToken
              ? { challengeToken: challenge.challengeToken }
              : {}),
          },
        );
        if (!ok) {
          throw mapEmailAuthError(result?.error, status);
        }
        const expectedEmail =
          typeof result?.email === "string" && result.email.trim()
            ? result.email.trim()
            : challenge.email;
        try {
          return verifyEmail(
            await inlineSession(
              config,
              result?.authenticationResult as Parameters<typeof inlineSession>[1],
            ),
            expectedEmail,
          );
        } catch (cause) {
          if (cause instanceof EmailAuthError) throw cause;
          console.error(
            "[PassLuma auth] Session verification failed:",
            cause instanceof Error ? cause.name : typeof cause,
          );
          throw new EmailAuthError(
            "SessionVerificationException",
            "Couldn't verify the sign-in session.",
          );
        }
      }
      if (!challenge.session) {
        throw new Error("Email sign-in is unavailable");
      }
      const reply = await cognito.send(
        new RespondToAuthChallengeCommand({
          ClientId,
          ChallengeName: "EMAIL_OTP",
          Session: challenge.session,
          ChallengeResponses: {
            USERNAME: challenge.email,
            EMAIL_OTP_CODE: code.trim(),
          },
        }),
        options(),
      );
      return verifyEmail(
        await inlineSession(config, reply.AuthenticationResult),
        challenge.email,
      );
    },
    async continueSignup(email: string, session: string) {
      const address = email.trim();
      const reply = await initiate(address, session);
      return verifyEmail(
        await inlineSession(config, reply.AuthenticationResult),
        address,
      );
    },
    async refresh(previous: OnlineSession) {
      const sessionConfig = configForSession(previous);
      const reply = await cognito.send(
        new GetTokensFromRefreshTokenCommand({
          ClientId: sessionConfig.clientId,
          RefreshToken: previous.refreshToken,
        }),
        options(),
      );
      const refreshed = await inlineSession(
        sessionConfig,
        reply.AuthenticationResult,
        previous,
      );
      return previous.trustedBrowser
        ? { ...refreshed, trustedBrowser: previous.trustedBrowser }
        : refreshed;
    },
    async revoke(session: OnlineSession) {
      await cognito.send(
        new RevokeTokenCommand({
          ClientId: configForSession(session).clientId,
          Token: session.refreshToken,
        }),
        options(),
      );
    },
  };
}
