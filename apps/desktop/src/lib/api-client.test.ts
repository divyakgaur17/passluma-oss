import { describe, expect, test } from "vitest";
import { toBase64Url, utf8Bytes } from "@passluma/crypto";
import {
  isCurrentShare,
  DesktopApiClient,
  verifyEmailOtpSignIn,
} from "./api-client";
import { loadDesktopConfig } from "./desktop-config";
import { getOrCreateDesktopDPoPKeyPair } from "./dpop";
import { createInMemoryNativeAdapter } from "./native-bridge";

function makeFakeJwt(payload: Record<string, unknown>): string {
  const header = toBase64Url(utf8Bytes(JSON.stringify({ alg: "RS256" })));
  const body = toBase64Url(utf8Bytes(JSON.stringify(payload)));
  return `${header}.${body}.sig`;
}

describe("Desktop API client", () => {
  test("parses Cognito PascalCase authenticationResult from /api/v1/auth/email/verify", async () => {
    const config = loadDesktopConfig({
      VITE_PASSLUMA_API_ORIGIN: "https://api.passluma.com",
      VITE_PASSLUMA_REGION: "ap-south-1",
      VITE_PASSLUMA_POOL_ID: "ap-south-1_test",
      VITE_PASSLUMA_CLIENT_ID: "client-1",
    });
    const accessToken = makeFakeJwt({
      sub: "user-sub-123",
      client_id: "client-1",
    });
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          email: "Alice@example.com",
          authenticationResult: {
            AccessToken: accessToken,
            RefreshToken: "refresh-token-1",
            ExpiresIn: 900,
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );

    const session = await verifyEmailOtpSignIn(
      config,
      { email: "alice@example.com", challengeToken: "tok-1" },
      "123456",
      mockFetch,
    );

    expect(session.email).toBe("alice@example.com");
    expect(session.subject).toBe("user-sub-123");
    expect(session.accessToken).toBe(accessToken);
    expect(session.refreshToken).toBe("refresh-token-1");
    expect(session.expiresAt).toBeGreaterThan(Date.now());
  });

  test("pullSyncPage orders cursor before limit=100 to match backend strict query regex", async () => {
    const native = createInMemoryNativeAdapter();
    const keyPair = await getOrCreateDesktopDPoPKeyPair(native);
    const seenUrls: string[] = [];
    const cursor = `snap1.${"a".repeat(43)}`;
    const mockFetch: typeof fetch = async (input) => {
      seenUrls.push(String(input));
      return new Response(
        JSON.stringify({
          vaultId: "vault-1",
          keyVersion: 1,
          mode: "snapshot",
          head: 10,
          changes: [],
          nextCursor: cursor,
          hasMore: false,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    };

    const client = new DesktopApiClient(
      "https://api.passluma.com",
      async () => "access-tok",
      async () => keyPair,
      mockFetch,
    );

    await client.pullSyncPage(undefined);
    await client.pullSyncPage(cursor);

    expect(seenUrls[0]).toBe(
      "https://api.passluma.com/api/v1/sync/pull?limit=100",
    );
    expect(seenUrls[1]).toBe(
      `https://api.passluma.com/api/v1/sync/pull?cursor=${cursor}&limit=100`,
    );
  });
});

test("sharing badge excludes revoked, declined and expired shares", () => {
  const states = ["accepted", "pending", "declined", "revoked"] as const;
  expect(
    states.filter((status) => isCurrentShare({ status, expired: false })),
  ).toEqual(["accepted", "pending"]);
  expect(isCurrentShare({ status: "accepted", expired: true })).toBe(false);
});
