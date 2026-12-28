import {
  fromBase64Url,
  sha256Base64Url,
  unwrapRawVaultKeyWithPassword,
  utf8Bytes,
} from "@passluma/crypto";
import { describe, expect, it, vi } from "vitest";
import {
  buildInitializeVaultPayload,
  createMobileApiClient,
  isVaultAlreadyInitializedError,
  isVaultNotFoundError,
  MobileApiError,
} from "./api-client";
import {
  createDPoPProof,
  exportDPoPPrivateJwk,
  generateDeviceDPoPKeyPair,
  importDPoPKeyPair,
} from "./dpop";

describe("mobile DPoP signer & API client", () => {
  it("produces RFC 9449 ES256 DPoP proofs with valid signature and bound hashes", async () => {
    const generated = await generateDeviceDPoPKeyPair();
    const privateJwk = await exportDPoPPrivateJwk(generated.privateKey!);
    const reimported = await importDPoPKeyPair(privateJwk);

    const origin = "https://api.passluma.example";
    const path = "/api/v1/sync/pull";
    const rawQuery = "limit=100";
    const accessToken = "eyJhbGciOiJSUzI1NiJ9.payload.sig";

    const proof = await createDPoPProof({
      keyPair: reimported,
      method: "GET",
      origin,
      path,
      accessToken,
      rawQuery,
    });

    const parts = proof.split(".");
    expect(parts).toHaveLength(3);
    const header = JSON.parse(
      new TextDecoder().decode(fromBase64Url(parts[0])),
    ) as Record<string, unknown>;
    const payload = JSON.parse(
      new TextDecoder().decode(fromBase64Url(parts[1])),
    ) as Record<string, unknown>;

    expect(header.typ).toBe("dpop+jwt");
    expect(header.alg).toBe("ES256");
    expect(header.jwk).toEqual(reimported.publicJwk);
    expect(payload.htm).toBe("GET");
    expect(payload.htu).toBe(origin + path);
    expect(payload.ath).toBe(await sha256Base64Url(utf8Bytes(accessToken)));
    expect(payload.body_hash).toBe(await sha256Base64Url(utf8Bytes("")));
    expect(payload.query_hash).toBe(await sha256Base64Url(utf8Bytes(rawQuery)));

    const verifyKey = await crypto.subtle.importKey(
      "jwk",
      reimported.publicJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"],
    );
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      verifyKey,
      fromBase64Url(parts[2]),
      utf8Bytes(`${parts[0]}.${parts[1]}`),
    );
    expect(ok).toBe(true);

    // Hardware-bridge signer path (`signRaw`, F-03): delegates ES256 signing without exposing privateKey
    const hwProof = await createDPoPProof({
      keyPair: {
        publicJwk: reimported.publicJwk,
        signRaw: async (data) =>
          new Uint8Array(
            await crypto.subtle.sign(
              { name: "ECDSA", hash: "SHA-256" },
              reimported.privateKey!,
              new Uint8Array(data),
            ),
          ),
      },
      method: "POST",
      origin,
      path: "/api/v1/devices/session",
      accessToken,
      body: "{}",
    });
    const hwParts = hwProof.split(".");
    expect(hwParts).toHaveLength(3);
    const hwOk = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      verifyKey,
      fromBase64Url(hwParts[2]),
      utf8Bytes(`${hwParts[0]}.${hwParts[1]}`),
    );
    expect(hwOk).toBe(true);
  });

  it("triggers onDeviceRevoked immediately on HTTP 403 device_revoked (INV-04)", async () => {
    const keyPair = await generateDeviceDPoPKeyPair();
    const onDeviceRevoked = vi.fn().mockResolvedValue(undefined);
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: "device_revoked" }), {
        status: 403,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const client = createMobileApiClient({
      apiOrigin: "https://api.passluma.example",
      getAccessToken: async () => "token-123",
      getDeviceKeyPair: async () => keyPair,
      onDeviceRevoked,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    await expect(client.getVault()).rejects.toThrow(MobileApiError);
    expect(onDeviceRevoked).toHaveBeenCalledTimes(1);
  });

  it("follows paginated GET /sync/pull pages until hasMore is false", async () => {
    const keyPair = await generateDeviceDPoPKeyPair();
    const sig = "a".repeat(43);
    const page1 = {
      vaultId: "vault_12345678",
      keyVersion: 1,
      mode: "snapshot",
      head: 2,
      changes: [
        { kind: "fence", itemId: "item_12345678", revision: 1, sequence: 1 },
      ],
      nextCursor: `cursor1.${sig}`,
      hasMore: true,
    };
    const page2 = {
      vaultId: "vault_12345678",
      keyVersion: 1,
      mode: "snapshot",
      head: 2,
      changes: [
        {
          kind: "delete",
          itemId: "item_87654321",
          revision: 2,
          sequence: 2,
          deletedAt: 1765000000,
        },
      ],
      nextCursor: `cursor2.${sig}`,
      hasMore: false,
    };

    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify(page1), { status: 200 }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify(page2), { status: 200 }),
      );

    const client = createMobileApiClient({
      apiOrigin: "https://api.passluma.example",
      getAccessToken: async () => "token-123",
      getDeviceKeyPair: async () => keyPair,
      onDeviceRevoked: async () => undefined,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    const result = await client.pullAllPages();
    expect(result.pages).toHaveLength(2);
    expect(result.finalCursor).toBe(`cursor2.${sig}`);
    expect(result.head).toBe(2);
  });

  it("handles 204 No Content and Idempotency-Key for Phase 4 revokeDevice", async () => {
    const keyPair = await generateDeviceDPoPKeyPair();
    const fetchMock = vi.fn().mockResolvedValue(new Response(null, { status: 204 }));
    const client = createMobileApiClient({
      apiOrigin: "https://api.passluma.example",
      getAccessToken: async () => "token-123",
      getDeviceKeyPair: async () => keyPair,
      onDeviceRevoked: async () => undefined,
      fetchImpl: fetchMock as unknown as typeof fetch,
    });

    await expect(client.revokeDevice("dev_1", "idem_001", "123456")).resolves.toBeNull();
    const [, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    const headers = init.headers as Record<string, string>;
    expect(headers["Idempotency-Key"]).toBe("idem_001");
    expect(headers.DPoP).toBeTruthy();
  });

  it("builds a valid new-vault initialize payload and classifies 404/409 vault errors", async () => {
    const owner = {
      issuer: "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_test",
      subject: "user-sub-123",
    };

    await expect(
      buildInitializeVaultPayload({ owner, password: "short" }),
    ).rejects.toThrow(/at least 10 characters/i);

    const password = "correct-horse-battery-staple";
    const { rawKey, payload } = await buildInitializeVaultPayload({
      owner,
      password,
    });
    try {
      expect(payload.keyVersion).toBe(1);
      expect(fromBase64Url(payload.vaultId)).toHaveLength(16);
      expect(payload.browserPublicKey).toBeTruthy();
      const unwrapped = await unwrapRawVaultKeyWithPassword(
        payload.keyEnvelope,
        owner,
        payload.vaultId,
        1,
        password,
      );
      expect(unwrapped).toEqual(rawKey);
      unwrapped.fill(0);

      const keyPair = await generateDeviceDPoPKeyPair();
      const fetchMock = vi.fn().mockResolvedValue(
        new Response(
          JSON.stringify({
            vaultId: payload.vaultId,
            revision: 1,
            keyVersion: 1,
            keyEnvelope: payload.keyEnvelope,
          }),
          { status: 201, headers: { "Content-Type": "application/json" } },
        ),
      );
      const client = createMobileApiClient({
        apiOrigin: "https://api.passluma.example",
        getAccessToken: async () => "token-123",
        getDeviceKeyPair: async () => keyPair,
        onDeviceRevoked: async () => undefined,
        fetchImpl: fetchMock as unknown as typeof fetch,
      });

      const created = await client.initializeVault(payload, "idem_init_1");
      expect(created.vaultId).toBe(payload.vaultId);
      const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
      expect(url).toBe("https://api.passluma.example/api/v1/vault/initialize");
      expect(init.method).toBe("POST");
      expect((init.headers as Record<string, string>)["Idempotency-Key"]).toBe(
        "idem_init_1",
      );
    } finally {
      rawKey.fill(0);
    }

    expect(isVaultNotFoundError(new MobileApiError(404, "vault_not_found"))).toBe(
      true,
    );
    expect(isVaultNotFoundError(new MobileApiError(404, "other"))).toBe(false);
    expect(
      isVaultAlreadyInitializedError(
        new MobileApiError(409, "vault_already_initialized"),
      ),
    ).toBe(true);
  });
});
