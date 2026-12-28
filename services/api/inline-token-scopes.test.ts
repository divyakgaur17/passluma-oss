import { afterEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/inline-token-scopes";

afterEach(() => vi.unstubAllEnvs());

const nativeScope = "aws.cognito.signin.user.admin";
const event = () => ({
  version: "2",
  triggerSource: "TokenGeneration_Authentication",
  callerContext: { clientId: "synthetic" },
  request: {
    scopes: [nativeScope],
    userAttributes: { email: "account@example.test", email_verified: "true" },
  },
  response: {},
});

test("adds only PassLuma scopes to verified native sign-in and refresh", () => {
  vi.stubEnv("INLINE_CLIENT_ID", "synthetic");
  for (const triggerSource of [
    "TokenGeneration_Authentication",
    "TokenGeneration_RefreshTokens",
  ]) {
    expect(handler({ ...event(), triggerSource }).response).toEqual({
      claimsAndScopeOverrideDetails: {
        accessTokenGeneration: {
          scopesToAdd: [
            "passluma/profile.read",
            "passluma/devices.enroll",
            "passluma/account.manage",
            "passluma/vault.access",
          ],
          scopesToSuppress: [nativeScope],
        },
      },
    });
  }
});

test("leaves hosted, narrowed refresh, other clients, and unverified email requests alone", () => {
  vi.stubEnv("INLINE_CLIENT_ID", "synthetic");
  const initial = event();
  for (const request of [
    { ...initial, triggerSource: "TokenGeneration_HostedAuth" },
    {
      ...initial,
      triggerSource: "TokenGeneration_RefreshTokens",
      request: {
        ...initial.request,
        scopes: ["openid", "passluma/profile.read"],
      },
    },
    { ...initial, callerContext: { clientId: "other" } },
    {
      ...initial,
      request: {
        ...initial.request,
        userAttributes: {
          email: "account@example.test",
          email_verified: "false",
        },
      },
    },
  ]) {
    expect(handler(request).response).toEqual({});
  }
});

test("grants PassLuma scopes to configured MOBILE_CLIENT_ID and ignores when unset", () => {
  vi.stubEnv("INLINE_CLIENT_ID", "synthetic");
  const mobileRequest = { ...event(), callerContext: { clientId: "mobile123" } };
  expect(handler(mobileRequest).response).toEqual({});

  vi.stubEnv("MOBILE_CLIENT_ID", "mobile123");
  expect(
    handler(mobileRequest).response.claimsAndScopeOverrideDetails
      ?.accessTokenGeneration.scopesToAdd,
  ).toContain("passluma/vault.access");
});
