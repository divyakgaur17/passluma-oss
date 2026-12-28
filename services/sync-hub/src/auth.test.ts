import { describe, expect, it } from "vitest";
import {
  signSyncHubToken,
  timingSafeBearerMatch,
  verifySyncHubToken,
} from "./auth.js";

describe("sync-hub HMAC room tokens", () => {
  const secret = "test-sync-hub-secret-32-bytes-minimum-123456";
  const now = 1_800_000_000;

  it("verifies a valid vault-scoped token and rejects tampered or expired tokens", async () => {
    const token = await signSyncHubToken(secret, "vault_abc123456789", now + 600);
    const claims = await verifySyncHubToken(secret, token, now);
    expect(claims).toEqual({
      v: 1,
      vid: "vault_abc123456789",
      exp: now + 600,
    });

    // Expired
    expect(await verifySyncHubToken(secret, token, now + 600)).toBeNull();
    // Wrong secret
    expect(await verifySyncHubToken("wrong-secret", token, now)).toBeNull();
    // Tampered payload
    const [payload, sig] = token.split(".");
    expect(
      await verifySyncHubToken(secret, `${payload}a.${sig}`, now),
    ).toBeNull();
  });

  it("matches publisher bearer tokens in constant time", async () => {
    expect(await timingSafeBearerMatch(`Bearer ${secret}`, secret)).toBe(true);
    expect(await timingSafeBearerMatch(`Bearer wrong`, secret)).toBe(false);
    expect(await timingSafeBearerMatch(secret, secret)).toBe(false);
    expect(await timingSafeBearerMatch(null, secret)).toBe(false);
  });
});
