import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

const { requestVaultMock } = vi.hoisted(() => ({ requestVaultMock: vi.fn() }));

vi.mock("./vault-messages", () => ({
  requestVault: requestVaultMock,
}));

import { signedDeviceRequest } from "./device-access";

const owner = {
  issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Test",
  subject: "11111111-1111-4111-8111-111111111111",
};

describe("signedDeviceRequest DPoP signing and revocation handling", () => {
  beforeEach(() => {
    requestVaultMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  test("attaches Bearer + DPoP with body_hash and query_hash", async () => {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    let capturedHeaders: Headers | undefined;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (_url: unknown, init?: RequestInit) => {
        capturedHeaders = new Headers(init?.headers);
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }),
    );

    const res = await signedDeviceRequest({
      owner,
      endpoint: "https://api.example.test",
      token: "access-token-123",
      pair,
      method: "POST",
      path: "/api/v1/test?foo=bar",
      input: { hello: "world" },
      signQuery: true,
    });

    expect(res).toEqual({ ok: true, status: 200, result: { ok: true } });
    expect(capturedHeaders?.get("authorization")).toBe(
      "Bearer access-token-123",
    );
    const dpop = capturedHeaders?.get("dpop");
    expect(dpop).toBeTruthy();
    const payload = JSON.parse(
      Buffer.from(dpop!.split(".")[1]!, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    expect(typeof payload.body_hash).toBe("string");
    expect(typeof payload.query_hash).toBe("string");
  });

  test("invokes onRevoked callback or lock-device message when server returns device_revoked", async () => {
    const pair = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    );
    vi.stubGlobal(
      "fetch",
      vi.fn(
        async () =>
          new Response(JSON.stringify({ error: "device_revoked" }), {
            status: 403,
            headers: { "content-type": "application/json" },
          }),
      ),
    );

    const onRevoked = vi.fn(async () => {});
    await expect(
      signedDeviceRequest({
        owner,
        endpoint: "https://api.example.test",
        token: "access-token-123",
        pair,
        method: "GET",
        path: "/api/v1/devices",
        onRevoked,
      }),
    ).rejects.toMatchObject({ code: "device_revoked" });
    expect(onRevoked).toHaveBeenCalledTimes(1);

    requestVaultMock.mockResolvedValueOnce({ state: "locked" });
    await expect(
      signedDeviceRequest({
        owner,
        endpoint: "https://api.example.test",
        token: "access-token-123",
        pair,
        method: "GET",
        path: "/api/v1/devices",
      }),
    ).rejects.toMatchObject({ code: "device_revoked" });
    expect(requestVaultMock).toHaveBeenCalledWith({
      action: "lock-device",
      owner,
    });
  });
});
