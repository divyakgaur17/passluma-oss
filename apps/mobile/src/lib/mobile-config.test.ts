import { describe, expect, it } from "vitest";
import { loadMobileRuntimeConfig } from "./mobile-config";

describe("mobile-config", () => {
  it("returns null when required env vars are absent (offline/local preview mode)", () => {
    expect(loadMobileRuntimeConfig({})).toBeNull();
  });

  it("loads and normalizes valid HTTPS runtime config", () => {
    expect(
      loadMobileRuntimeConfig({
        EXPO_PUBLIC_PASSLUMA_REGION: "ap-south-1",
        EXPO_PUBLIC_PASSLUMA_POOL_ID: "ap-south-1_TestPool",
        EXPO_PUBLIC_PASSLUMA_CLIENT_ID: "abc123mobile",
        EXPO_PUBLIC_PASSLUMA_API_ORIGIN: "https://api.passluma.example/",
      }),
    ).toEqual({
      region: "ap-south-1",
      poolId: "ap-south-1_TestPool",
      clientId: "abc123mobile",
      apiOrigin: "https://api.passluma.example",
      issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_TestPool",
    });
  });

  it("rejects non-HTTPS apiOrigin or mismatched pool region", () => {
    expect(() =>
      loadMobileRuntimeConfig({
        EXPO_PUBLIC_PASSLUMA_REGION: "ap-south-1",
        EXPO_PUBLIC_PASSLUMA_POOL_ID: "us-east-1_Wrong",
        EXPO_PUBLIC_PASSLUMA_CLIENT_ID: "abc123mobile",
        EXPO_PUBLIC_PASSLUMA_API_ORIGIN: "https://api.passluma.example",
      }),
    ).toThrow(/region/i);

    expect(() =>
      loadMobileRuntimeConfig({
        EXPO_PUBLIC_PASSLUMA_REGION: "ap-south-1",
        EXPO_PUBLIC_PASSLUMA_POOL_ID: "ap-south-1_TestPool",
        EXPO_PUBLIC_PASSLUMA_CLIENT_ID: "abc123mobile",
        EXPO_PUBLIC_PASSLUMA_API_ORIGIN: "http://api.passluma.example",
      }),
    ).toThrow(/HTTPS/i);
  });
});
