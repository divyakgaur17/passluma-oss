import * as oauth from "oauth4webapi";
import type { AuthenticationResultType } from "@aws-sdk/client-cognito-identity-provider";
import { origins, type AuthConfig } from "./config";
import {
  isSafariExtensionRuntime,
  safariFetchCognitoJwks,
} from "./safari-native-bridge";

const requestOptions = {
  signal: () => AbortSignal.timeout(15000),
  // Cognito JWKS sends Cache-Control: public, max-age=86400 without Vary: Origin;
  // bypassing the HTTP cache avoids reusing a cached response missing CORS headers.
  // On Safari, if per-host Web Extension permissions block Cognito's JWKS host,
  // fall back to the native SafariWebExtensionHandler (strictly allowlisted to
  // Cognito's /.well-known/jwks.json endpoint) so RS256 verification still runs.
  [oauth.customFetch]: async (
    url: string,
    options: oauth.CustomFetchOptions<string, BodyInit | undefined>,
  ) => {
    const isJwks = url.endsWith("/.well-known/jwks.json");
    const { body, ...restOptions } = options;
    const init: RequestInit = {
      ...restOptions,
      ...(body !== undefined ? { body } : {}),
      ...(isJwks ? { credentials: "omit" } : {}),
      cache: "no-store",
    };
    try {
      return await fetch(url, init);
    } catch (error) {
      if (isJwks && isSafariExtensionRuntime()) {
        const native = await safariFetchCognitoJwks(url);
        if (native) {
          return new Response(native.body, {
            status: native.status,
            headers: { "content-type": native.contentType },
          });
        }
      }
      throw error;
    }
  },
};

function endpoints(config: AuthConfig) {
  const { idp, login } = origins(config);
  const issuer = idp + "/" + config.poolId;
  const server = {
    issuer,
    token_endpoint: login + "/oauth2/token",
    jwks_uri: issuer + "/.well-known/jwks.json",
    revocation_endpoint: login + "/oauth2/revoke",
  };
  const client = {
    client_id: config.clientId,
    id_token_signed_response_alg: "RS256",
  };
  return { server, client, login };
}

export async function signIn(
  config: AuthConfig,
  redirectUri: string,
  launch: (url: string) => Promise<string | undefined>,
) {
  const { server, client, login } = endpoints(config);
  const verifier = oauth.generateRandomCodeVerifier();
  const state = oauth.generateRandomState();
  const nonce = oauth.generateRandomNonce();

  const url = new URL("/oauth2/authorize", login);
  const scopes = ["openid", "email"];
  if (config.profileEndpoint) scopes.push("passluma/profile.read");
  if (config.deviceEnrollment) scopes.push("passluma/devices.enroll");
  if (config.accountManagement) scopes.push("passluma/account.manage");
  if (config.vaultApi) scopes.push("passluma/vault.access");
  url.search = new URLSearchParams({
    client_id: client.client_id,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: scopes.join(" "),
    prompt: "login",
    state,
    nonce,
    code_challenge_method: "S256",
    code_challenge: await oauth.calculatePKCECodeChallenge(verifier),
  }).toString();
  const result = await launch(url.href);
  if (!result) throw new Error("Sign-in cancelled");
  const callback = new URL(result);
  if (
    callback.origin + callback.pathname !== redirectUri ||
    callback.hash ||
    callback.username ||
    callback.password
  ) {
    throw new Error("Unexpected sign-in callback");
  }
  const params = oauth.validateAuthResponse(server, client, callback, state);
  const response = await oauth.authorizationCodeGrantRequest(
    server,
    client,
    oauth.None(),
    params,
    redirectUri,
    verifier,
    requestOptions,
  );
  const tokens = await oauth.processAuthorizationCodeResponse(
    server,
    client,
    response,
    { expectedNonce: nonce, requireIdToken: true },
  );
  return verifiedSession(config, server, response, tokens);
}

export type OnlineSession = {
  sessionId: string;
  subject: string;
  email: string;
  nonce?: string;
  inline?: true;
  trustedBrowser?: string;
  authTime?: number;
  refreshToken: string;
  accessToken?: string;
  deviceSession?: {
    handle: string;
    expiresAt: number;
    registration: "first" | "additional";
  };
  expiresAt: number;
  deadline: number;
};

async function verifiedSession(
  config: AuthConfig,
  server: oauth.AuthorizationServer,
  response: Response,
  tokens: oauth.TokenEndpointResponse,
  previous?: OnlineSession,
  inline = false,
): Promise<OnlineSession> {
  await oauth.validateApplicationLevelSignature(
    server,
    response,
    requestOptions,
  );
  const identity = oauth.getValidatedIdTokenClaims(tokens);
  if (
    !identity?.sub ||
    identity.token_use !== "id" ||
    typeof identity.email !== "string" ||
    identity.email_verified !== true ||
    (previous && identity.sub !== previous.subject)
  )
    throw new Error("Verified account required");
  const nonce = previous?.nonce ?? identity.nonce;
  if (
    !inline &&
    (typeof nonce !== "string" ||
      (identity.nonce !== undefined && identity.nonce !== nonce))
  )
    throw new Error("Unexpected session nonce");
  if (
    previous?.authTime !== undefined &&
    identity.auth_time !== undefined &&
    identity.auth_time !== previous.authTime
  )
    throw new Error("Unexpected authentication time");
  const authTime = previous?.authTime ?? identity.auth_time;
  const refreshToken = tokens.refresh_token ?? previous?.refreshToken;
  if (!refreshToken || !tokens.expires_in || tokens.expires_in <= 0)
    throw new Error("Missing session credentials");
  const deadline = previous?.deadline ?? Date.now() + 14 * 24 * 60 * 60 * 1000;
  const expiresAt = Math.min(
    identity.exp * 1000,
    Date.now() + tokens.expires_in * 1000,
    deadline,
  );
  if (expiresAt <= Date.now()) throw new Error("Session expired");
  return {
    ...(nonce ? { nonce } : {}),
    ...(inline ? { inline: true } : {}),
    ...(authTime !== undefined ? { authTime } : {}),
    sessionId: previous?.sessionId ?? crypto.randomUUID(),
    ...(config.profileEndpoint ? { accessToken: tokens.access_token } : {}),
    email: identity.email,
    subject: identity.sub,
    expiresAt,
    refreshToken,
    deadline,
  };
}

export async function inlineSession(
  config: AuthConfig,
  result: AuthenticationResultType | undefined,
  previous?: OnlineSession,
) {
  if (!result?.IdToken || !result.AccessToken || !result.ExpiresIn)
    throw new Error("Incomplete sign-in response");
  const { server, client } = endpoints(config);
  const response = Response.json({
    id_token: result.IdToken,
    access_token: result.AccessToken,
    refresh_token: result.RefreshToken,
    expires_in: result.ExpiresIn,
    token_type: result.TokenType,
  });
  const tokens = await oauth.processRefreshTokenResponse(
    server,
    client,
    response,
  );
  return verifiedSession(config, server, response, tokens, previous, true);
}

export async function refreshSession(
  config: AuthConfig,
  previous: OnlineSession,
) {
  const { client, server } = endpoints(config);
  const response = await oauth.refreshTokenGrantRequest(
    server,
    client,
    oauth.None(),
    previous.refreshToken,
    requestOptions,
  );
  const tokens = await oauth.processRefreshTokenResponse(
    server,
    client,
    response,
  );
  return verifiedSession(config, server, response, tokens, previous);
}

export async function revokeSession(
  config: AuthConfig,
  session: OnlineSession,
) {
  const { client, server } = endpoints(config);
  const response = await oauth.revocationRequest(
    server,
    client,
    oauth.None(),
    session.refreshToken,
    requestOptions,
  );
  await oauth.processRevocationResponse(response);
}
