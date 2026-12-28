import { afterEach, expect, test, vi } from "vitest";
import {
  inlineSession,
  signIn,
  revokeSession,
  refreshSession,
} from "./sign-in";
import { inlineAuth } from "./inline-auth";
import { parseAuthConfig } from "./config";
import { registrationError } from "./registration";
import config from "../../../tests/fixtures/cognito.json";

const callback =
  "https://mobncpghklgglbgpeomlakfingibaoaj.chromiumapp.org/callback";
const issuer = "https://cognito-idp.ap-south-1.amazonaws.com/" + config.poolId;
afterEach(() => vi.unstubAllGlobals());

test.each(["state", "origin", "path", "fragment", "cancel"])(
  "rejects %s before token exchange",
  async (fault) => {
    const fetch = vi.fn();
    vi.stubGlobal("fetch", fetch);
    await expect(
      signIn(config, callback, async (request) => {
        const state = new URL(request).searchParams.get("state")!;
        const result = new URL(callback);
        result.search = new URLSearchParams({
          state: fault === "state" ? "wrong" : state,
          code: "example",
        }).toString();
        if (fault === "origin") result.host = "other.example";
        if (fault === "path") result.pathname = "/different";
        if (fault === "fragment") result.hash = "unexpected";
        return fault === "cancel" ? undefined : result.href;
      }),
    ).rejects.toThrow();
    expect(fetch).not.toHaveBeenCalled();
  },
);

test.each(["valid", "wrong nonce", "wrong signature"])(
  "validates the token exchange: %s",
  async (scenario) => {
    const algorithm = {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    };
    const keys = await crypto.subtle.generateKey(algorithm, true, [
      "sign",
      "verify",
    ]);
    const jwk = await crypto.subtle.exportKey("jwk", keys.publicKey);
    let authorize: URL;
    let revoked = false;
    let changedSubject = false;
    let refreshNonce: string | undefined;
    vi.stubGlobal("fetch", async (url: string, options: RequestInit) => {
      if (String(url).endsWith("/oauth2/revoke")) {
        expect(new URLSearchParams(String(options.body)).get("token")).toBe(
          "synthetic-refresh",
        );
        revoked = true;
        return new Response(null, { status: 200 });
      }
      if (String(url).endsWith("/.well-known/jwks.json")) {
        expect(options.cache).toBe("no-store");
        return Response.json({
          keys: [{ ...jwk, kid: "test", alg: "RS256", use: "sig" }],
        });
      }
      expect(String(url)).toBe(
        "https://passluma-synthetic.auth.ap-south-1.amazoncognito.com/oauth2/token",
      );
      const body = new URLSearchParams(String(options.body));
      const refreshing = body.get("grant_type") === "refresh_token";
      if (refreshing) {
        expect(body.get("refresh_token")).toBe("synthetic-refresh");
      } else {
        const challenge = await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(body.get("code_verifier")!),
        );
        expect(Buffer.from(challenge).toString("base64url")).toBe(
          authorize.searchParams.get("code_challenge"),
        );
        expect(body.get("redirect_uri")).toBe(callback);
      }
      const now = Math.floor(Date.now() / 1000);
      const encode = (value: unknown) =>
        Buffer.from(JSON.stringify(value)).toString("base64url");
      const payload =
        encode({ alg: "RS256", kid: "test" }) +
        "." +
        encode({
          iss: issuer,
          token_use: "id",
          sub: changedSubject ? "different-subject" : "synthetic",
          aud: config.clientId,
          iat: now,
          exp: now + 900,
          nonce: refreshing
            ? refreshNonce
            : scenario === "wrong nonce"
              ? "wrong"
              : authorize.searchParams.get("nonce"),
          email: "test@example.test",
          email_verified: true,
        });
      const sig = new Uint8Array(
        await crypto.subtle.sign(
          algorithm,
          keys.privateKey,
          new TextEncoder().encode(payload),
        ),
      );
      if (scenario === "wrong signature") sig[0] = sig[0]! ^ 1;
      return Response.json({
        access_token: "synthetic-access",
        ...(refreshing ? {} : { refresh_token: "synthetic-refresh" }),
        expires_in: 900,
        token_type: "Bearer",
        id_token: payload + "." + Buffer.from(sig).toString("base64url"),
      });
    });
    const session = signIn(config, callback, async (url) => {
      authorize = new URL(url);
      expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
      expect(authorize.searchParams.get("scope")).toBe(
        "openid email passluma/profile.read",
      );
      return (
        callback +
        "?code=synthetic&state=" +
        authorize.searchParams.get("state")
      );
    });
    if (scenario !== "valid") {
      await expect(session).rejects.toThrow();
      return;
    }
    const signedIn = await session;
    expect(signedIn.email).toBe("test@example.test");
    const rawSdkResult = await fetch(
      "https://passluma-synthetic.auth.ap-south-1.amazoncognito.com/oauth2/token",
      {
        body: new URLSearchParams({
          grant_type: "refresh_token",
          refresh_token: "synthetic-refresh",
        }),
      },
    ).then((response) => response.json());
    const sdkResult = {
      IdToken: rawSdkResult.id_token as string,
      AccessToken: "synthetic-access",
      ExpiresIn: 900,
      RefreshToken: "synthetic-refresh",
      TokenType: "Bearer",
    };
    const direct = await inlineSession(config, sdkResult);
    expect(direct).toMatchObject({ inline: true, email: "test@example.test" });
    await expect(
      inlineSession(config, sdkResult, { ...direct, subject: "other" }),
    ).rejects.toThrow();
    const refreshed = await refreshSession(config, signedIn);
    expect(refreshed.refreshToken).toBe(signedIn.refreshToken);
    expect(refreshed.deadline).toBe(signedIn.deadline);
    refreshNonce = "different-nonce";
    await expect(refreshSession(config, signedIn)).rejects.toThrow(
      "Unexpected session nonce",
    );
    refreshNonce = undefined;
    changedSubject = true;
    await expect(refreshSession(config, signedIn)).rejects.toThrow(
      "Verified account required",
    );
    await revokeSession(config, refreshed);
    expect(revoked).toBe(true);
  },
);

test("configuration accepts api.passluma.com and rejects untrusted hosts and mismatched regions", () => {
  expect(
    parseAuthConfig({ ...config, profileEndpoint: "https://api.passluma.com" }),
  ).toMatchObject({ profileEndpoint: "https://api.passluma.com" });
  for (const profileEndpoint of [
    "https://untrusted.example",
    "https://evilapi.passluma.com",
    "https://api.passluma.com/other",
    "https://api.passluma.com@other.example",
    config.profileEndpoint + "/other",
    config.profileEndpoint + "@other.example",
    config.profileEndpoint.replace("ap-south-1", "us-west-2"),
  ]) {
    expect(() => parseAuthConfig({ ...config, profileEndpoint })).toThrow();
  }
  expect(() =>
    parseAuthConfig({ ...config, domainPrefix: "other.example/" }),
  ).toThrow();
  expect(() => parseAuthConfig({ ...config, region: "us-west-2" })).toThrow();
  expect(() =>
    parseAuthConfig({ ...config, accountManagement: true }),
  ).toThrow();
  expect(() => parseAuthConfig({ ...config, vaultSync: true })).toThrow();
  expect(() =>
    parseAuthConfig({
      ...config,
      deviceEnrollment: true,
      deviceSessions: true,
      vaultApi: true,
    }),
  ).toThrow();
  expect(
    parseAuthConfig({
      ...config,
      deviceEnrollment: true,
      deviceSessions: true,
      accountManagement: true,
      vaultApi: true,
      vaultSync: true,
    }),
  ).toMatchObject({ accountManagement: true, vaultApi: true, vaultSync: true });
  expect(() =>
    parseAuthConfig({
      ...config,
      deviceEnrollment: true,
      deviceSessions: true,
      accountManagement: true,
      vaultApi: true,
      emailAuthStart: true,
    }),
  ).toThrow("Backend email auth start requires inline sign-in");
  expect(
    parseAuthConfig({
      ...config,
      deviceEnrollment: true,
      deviceSessions: true,
      accountManagement: true,
      vaultApi: true,
      inlineSignIn: true,
      emailAuthStart: true,
      turnstileVerifyUrl: "https://verify.passluma.example/check",
    }),
  ).toMatchObject({
    inlineSignIn: true,
    emailAuthStart: true,
    turnstileVerifyUrl: "https://verify.passluma.example/check",
  });
  expect(() =>
    parseAuthConfig({
      ...config,
      turnstileVerifyUrl: "http://insecure.example/check",
    }),
  ).toThrow("Turnstile verification URL must be a clean HTTPS URL");
});

test("inlineAuth.start uses unified backend flow and verifies OTP codes without mode leaks", async () => {
  const auth = inlineAuth({
    ...config,
    deviceEnrollment: true,
    deviceSessions: true,
    accountManagement: true,
    vaultApi: true,
    inlineSignIn: true,
    emailAuthStart: true,
  });
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({ email: "user@example.test", codeSent: true }),
    )
    .mockResolvedValueOnce(
      Response.json({ error: "human_verification_required" }, { status: 403 }),
    )
    .mockResolvedValueOnce(
      Response.json({ error: "invalid_code" }, { status: 400 }),
    );
  vi.stubGlobal("fetch", fetchMock);

  expect(await auth.start("  user@example.test  ", "cf-token-123")).toEqual({
    mode: "verify",
    email: "user@example.test",
  });
  expect(fetchMock).toHaveBeenCalledWith(
    config.profileEndpoint + "/api/v1/auth/email/start",
    expect.objectContaining({
      method: "POST",
      body: JSON.stringify({
        email: "user@example.test",
        turnstileToken: "cf-token-123",
      }),
    }),
  );
  await expect(auth.start("bot@example.test")).rejects.toSatisfy((cause) =>
    registrationError(cause).includes(
      "Complete the browser security verification",
    ),
  );
  await expect(
    auth.complete({ email: "user@example.test", verify: true }, "000000"),
  ).rejects.toSatisfy((cause) =>
    registrationError(cause).includes("That code didn’t match"),
  );
});

test("inlineAuth.start keeps compatibility with legacy backend email auth mocks", async () => {
  const auth = inlineAuth({
    ...config,
    deviceEnrollment: true,
    deviceSessions: true,
    accountManagement: true,
    vaultApi: true,
    inlineSignIn: true,
    emailAuthStart: true,
  });
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(
      Response.json({
        mode: "register",
        email: "new@example.test",
        codeSent: true,
      }),
    )
    .mockResolvedValueOnce(
      Response.json({
        mode: "signin",
        email: "existing@example.test",
        session: "sess-abc",
      }),
    )
    .mockResolvedValueOnce(
      Response.json({ error: "code_delivery_failed" }, { status: 502 }),
    );
  vi.stubGlobal("fetch", fetchMock);

  expect(await auth.start("  new@example.test  ")).toEqual({
    mode: "register",
    email: "new@example.test",
  });
  expect(await auth.start("existing@example.test")).toEqual({
    mode: "signin",
    challenge: { email: "existing@example.test", session: "sess-abc" },
  });
  expect(fetchMock).toHaveBeenCalledWith(
    config.profileEndpoint + "/api/v1/auth/email/start",
    expect.objectContaining({ method: "POST" }),
  );
  await expect(auth.start("blocked@example.test")).rejects.toSatisfy((cause) =>
    registrationError(cause).includes("Couldn’t send a verification code"),
  );
});
