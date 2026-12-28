import { afterEach, describe, expect, it, vi } from "vitest";
import {
  mintSyncHubCredentials,
  publishSyncHubNudge,
  publishSyncHubRevoke,
} from "./src/handlers/sync-hub-client.js";
import { verifySyncHubToken } from "../sync-hub/src/auth.js";

describe("sync-hub cross-runtime HMAC compatibility", () => {
  const origUrl = process.env.SYNC_HUB_URL;
  const origSecret = process.env.SYNC_HUB_SECRET;

  afterEach(() => {
    if (origUrl === undefined) delete process.env.SYNC_HUB_URL;
    else process.env.SYNC_HUB_URL = origUrl;
    if (origSecret === undefined) delete process.env.SYNC_HUB_SECRET;
    else process.env.SYNC_HUB_SECRET = origSecret;
  });

  it("mints tokens in Node API that verify cleanly in Cloudflare Worker WebCrypto", async () => {
    process.env.SYNC_HUB_URL = "https://sync.passluma.com";
    process.env.SYNC_HUB_SECRET = "shared-secret-at-least-32-bytes-long-abc123";
    const now = 1_800_000_000;
    const creds = mintSyncHubCredentials("vault_1234567890", now);
    expect(creds).toBeDefined();
    expect(creds!.wsUrl).toBe("wss://sync.passluma.com/ws");
    expect(creds!.expiresAt).toBe(now + 7200);

    const claims = await verifySyncHubToken(
      process.env.SYNC_HUB_SECRET,
      creds!.token,
      now + 10,
    );
    expect(claims).toEqual({
      v: 1,
      vid: "vault_1234567890",
      exp: now + 7200,
    });
  });

  it("returns undefined when SYNC_HUB_URL or SYNC_HUB_SECRET is unset", () => {
    delete process.env.SYNC_HUB_URL;
    delete process.env.SYNC_HUB_SECRET;
    expect(mintSyncHubCredentials("vault_1234567890", 1_800_000_000)).toBeUndefined();
  });

  it("publishes best-effort revoke nudges for valid vault IDs and ignores invalid ones", async () => {
    process.env.SYNC_HUB_URL = "https://sync.passluma.com";
    process.env.SYNC_HUB_SECRET = "shared-secret-at-least-32-bytes-long-abc123";
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValue(new Response(JSON.stringify({ ok: true }), { status: 200 }));
    try {
      await publishSyncHubNudge("bad", 5);
      await publishSyncHubRevoke("bad");
      expect(fetchSpy).not.toHaveBeenCalled();

      await publishSyncHubNudge("vault_1234567890", 7);
      await publishSyncHubRevoke("vault_1234567890");
      expect(fetchSpy).toHaveBeenCalledTimes(2);
      const [nudgeUrl, nudgeInit] = fetchSpy.mock.calls[0]!;
      expect(nudgeUrl).toBe("https://sync.passluma.com/nudge");
      expect(nudgeInit?.redirect).toBe("error");
      expect(JSON.parse(String(nudgeInit?.body))).toEqual({
        vaultId: "vault_1234567890",
        head: 7,
      });

      const [url, init] = fetchSpy.mock.calls[1]!;
      expect(url).toBe("https://sync.passluma.com/nudge");
      expect(init?.method).toBe("POST");
      expect(init?.redirect).toBe("error");
      expect(JSON.parse(String(init?.body))).toEqual({
        vaultId: "vault_1234567890",
        kind: "revoke",
      });
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
