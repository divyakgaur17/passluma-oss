import { toBase64Url, utf8Bytes } from "@passluma/crypto";
import { describe, expect, it, vi } from "vitest";
import {
  completeCognitoEmailOtp,
  refreshCognitoSession,
  startCognitoEmailOtp,
} from "./cognito-auth";

const CONFIG = {
  region: "ap-south-1",
  poolId: "ap-south-1_TestPool",
  clientId: "1rih2grv4k37mr9s0gdltq8m0n",
  apiOrigin: "https://api.passluma.example",
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_TestPool",
};

function fakeJwt(sub: string, clientId?: string): string {
  const h = toBase64Url(utf8Bytes(JSON.stringify({ alg: "RS256" })));
  const p = toBase64Url(
    utf8Bytes(JSON.stringify({ sub, ...(clientId ? { client_id: clientId } : {}) })),
  );
  return `${h}.${p}.sig`;
}

describe("mobile cognito-auth (live RPC)", () => {
  it("starts EMAIL_OTP challenge, completes it, and refreshes session", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ ChallengeName: "EMAIL_OTP", Session: "sess-1" }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            AuthenticationResult: {
              AccessToken: fakeJwt("sub-123"),
              RefreshToken: "ref-1",
              ExpiresIn: 900,
            },
          }),
          { status: 200 },
        ),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            AuthenticationResult: {
              AccessToken: fakeJwt("sub-123"),
              ExpiresIn: 900,
            },
          }),
          { status: 200 },
        ),
      );

    const challenge = await startCognitoEmailOtp(
      CONFIG,
      "User@Example.test",
      fetchMock as unknown as typeof fetch,
    );
    expect(challenge).toEqual({ email: "user@example.test", session: "sess-1" });

    const session = await completeCognitoEmailOtp(
      CONFIG,
      challenge,
      "123456",
      fetchMock as unknown as typeof fetch,
    );
    expect(session.subject).toBe("sub-123");
    expect(session.refreshToken).toBe("ref-1");

    const refreshed = await refreshCognitoSession(
      CONFIG,
      session,
      fetchMock as unknown as typeof fetch,
    );
    expect(refreshed.refreshToken).toBe("ref-1");
  });

  it("uses /challenge + /start + /verify with App Attest and auto re-attests on attestation_required", async () => {
    const fetchMock = vi
      .fn()
      // 1st challenge
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ challenge: "chal-1" }), { status: 200 }),
      )
      // 1st start -> server asks for fresh attestation
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: "attestation_required" }), {
          status: 403,
        }),
      )
      // 2nd challenge
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ challenge: "chal-2" }), { status: 200 }),
      )
      // 2nd start -> succeeds
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            email: "user@example.test",
            codeSent: true,
            challengeToken: "chal-tok-123",
          }),
          { status: 200 },
        ),
      )
      // verify
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            email: "user@example.test",
            authenticationResult: {
              AccessToken: fakeJwt("sub-456", "mobile-client-id"),
              RefreshToken: "ref-api-1",
              ExpiresIn: 900,
            },
          }),
          { status: 200 },
        ),
      )
      // refresh
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            AuthenticationResult: {
              AccessToken: fakeJwt("sub-456", "mobile-client-id"),
              ExpiresIn: 900,
            },
          }),
          { status: 200 },
        ),
      );

    const attestProvider = vi.fn(
      async (challenge: string, _email: string, forceReattest: boolean) => ({
        keyId: "key-id-b64",
        challenge,
        ...(forceReattest
          ? { attestation: "attest-cbor-b64" }
          : { assertion: "assert-cbor-b64" }),
      }),
    );

    const challenge = await startCognitoEmailOtp(
      CONFIG,
      "User@Example.test",
      fetchMock as unknown as typeof fetch,
      attestProvider,
    );
    expect(challenge).toEqual({
      kind: "api",
      email: "user@example.test",
      challengeToken: "chal-tok-123",
    });
    expect(attestProvider).toHaveBeenNthCalledWith(
      1,
      "chal-1",
      "user@example.test",
      false,
    );
    expect(attestProvider).toHaveBeenNthCalledWith(
      2,
      "chal-2",
      "user@example.test",
      true,
    );

    const session = await completeCognitoEmailOtp(
      CONFIG,
      challenge,
      "654321",
      fetchMock as unknown as typeof fetch,
    );
    expect(session.subject).toBe("sub-456");
    expect(session.refreshToken).toBe("ref-api-1");

    await refreshCognitoSession(
      CONFIG,
      session,
      fetchMock as unknown as typeof fetch,
    );
    const refreshBody = JSON.parse(
      String((fetchMock.mock.calls[5]?.[1] as RequestInit).body),
    ) as { ClientId: string };
    expect(refreshBody.ClientId).toBe("mobile-client-id");
  });

  it("uses /challenge + /start with Android Play Integrity proof", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ challenge: "pi-chal-1" }), {
          status: 200,
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            email: "android@example.test",
            codeSent: true,
            challengeToken: "pi-tok-999",
          }),
          { status: 200 },
        ),
      );

    const attestProvider = vi.fn(async (challenge: string) => ({
      kind: "playIntegrity" as const,
      proof: { challenge, token: "play-integrity-jwt-token" },
    }));

    const result = await startCognitoEmailOtp(
      CONFIG,
      "Android@Example.test",
      fetchMock as unknown as typeof fetch,
      attestProvider,
    );
    expect(result).toEqual({
      kind: "api",
      email: "android@example.test",
      challengeToken: "pi-tok-999",
    });
    const startBody = JSON.parse(
      String((fetchMock.mock.calls[1]?.[1] as RequestInit).body),
    ) as { email: string; playIntegrity: { challenge: string; token: string } };
    expect(startBody).toEqual({
      email: "android@example.test",
      playIntegrity: {
        challenge: "pi-chal-1",
        token: "play-integrity-jwt-token",
      },
    });
  });

  it("uses /start directly with mobile Turnstile token without calling /challenge", async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          email: "android@example.test",
          codeSent: true,
          challengeToken: "cf-chal-tok-777",
        }),
        { status: 200 },
      ),
    );

    const turnstileProvider = {
      mode: "turnstile" as const,
      verify: vi.fn(async () => "cf-turnstile-token-xyz"),
    };

    const result = await startCognitoEmailOtp(
      CONFIG,
      "Android@Example.test",
      fetchMock as unknown as typeof fetch,
      turnstileProvider,
    );
    expect(result).toEqual({
      kind: "api",
      email: "android@example.test",
      challengeToken: "cf-chal-tok-777",
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    expect(url).toBe("https://api.passluma.example/api/v1/auth/email/start");
    expect(JSON.parse(String(init.body))).toEqual({
      email: "android@example.test",
      turnstileToken: "cf-turnstile-token-xyz",
      client: "mobile",
    });
  });
});
