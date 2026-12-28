import { beforeEach, describe, expect, it } from "vitest";
import { analyzePasswordHealth } from "./password-health.js";
import {
  checkPasswordBreach,
  checkVaultPasswordBreaches,
  clearPwnedPrefixCache,
  parsePwnedRangeResponse,
  sha1HexUpper,
  type BreachFetchLike,
} from "./password-breach.js";
import type { SearchableVaultRecord } from "./credential-search.js";

function makeLogin(
  itemId: string,
  password: string,
  title = itemId,
): SearchableVaultRecord {
  return {
    itemId,
    revision: 1,
    plaintext: {
      schema: 1,
      title,
      url: "https://example.com",
      username: "user@example.com",
      password,
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: "2026-12-22T00:00:00.000Z",
    },
  };
}

describe("password breach checks (HIBP k-anonymity)", () => {
  beforeEach(() => {
    clearPwnedPrefixCache();
  });

  it("computes standard uppercase SHA-1 digests locally", async () => {
    // Known SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
    expect(await sha1HexUpper("password")).toBe(
      "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8",
    );
  });

  it("parses HIBP range lines and ignores Add-Padding zero-count entries", () => {
    const parsed = parsePwnedRangeResponse(
      [
        "1E4C9B93F3F0682250B6CF8331B7EE68FD8:10433818",
        "00000000000000000000000000000000000:0",
        "not-a-valid-line",
        "1e4c9b93f3f0682250b6cf8331b7ee68fd9:42",
      ].join("\r\n"),
    );
    expect(parsed.size).toBe(2);
    expect(parsed.get("1E4C9B93F3F0682250B6CF8331B7EE68FD8")).toBe(10433818);
    expect(parsed.get("1E4C9B93F3F0682250B6CF8331B7EE68FD9")).toBe(42);
    expect(parsed.has("00000000000000000000000000000000000")).toBe(false);
  });

  it("sends only 5-char SHA-1 prefix with Add-Padding header and caches prefix", async () => {
    const calls: Array<{ url: string; headers: HeadersInit | undefined }> = [];
    const fetchImpl: BreachFetchLike = async (url, init) => {
      calls.push({ url, headers: init?.headers });
      return {
        ok: true,
        status: 200,
        text: async () =>
          "1E4C9B93F3F0682250B6CF8331B7EE68FD8:98765\r\n" +
          "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n",
      };
    };

    const first = await checkPasswordBreach("password", { fetchImpl });
    expect(first).toEqual({
      compromised: true,
      breachCount: 98765,
      checked: true,
    });
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://api.pwnedpasswords.com/range/5BAA6");
    expect(calls[0]?.headers).toEqual({ "Add-Padding": "true" });

    // Second check hits the in-memory prefix cache without another network call.
    const second = await checkPasswordBreach("password", { fetchImpl });
    expect(second).toEqual(first);
    expect(calls).toHaveLength(1);
  });

  it("fails open cleanly when offline or API returns an error", async () => {
    const fetchImpl: BreachFetchLike = async () => {
      throw new Error("offline");
    };
    const result = await checkPasswordBreach("password", {
      fetchImpl,
      useDefaultCache: false,
    });
    expect(result).toEqual({
      compromised: false,
      breachCount: 0,
      checked: false,
    });
  });

  it("deduplicates passwords and prefixes across a vault scan", async () => {
    const requestedPrefixes: string[] = [];
    const safeHash = await sha1HexUpper("V!9x#kL2$mP7@qR4&zW8*nB5");
    const compromisedHash = await sha1HexUpper("Password123");

    const fetchImpl: BreachFetchLike = async (url) => {
      const prefix = url.slice(-5);
      requestedPrefixes.push(prefix);
      if (prefix === compromisedHash.slice(0, 5)) {
        return {
          ok: true,
          status: 200,
          text: async () => `${compromisedHash.slice(5)}:145204\n`,
        };
      }
      if (prefix === safeHash.slice(0, 5)) {
        return {
          ok: true,
          status: 200,
          text: async () => "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n",
        };
      }
      return { ok: true, status: 200, text: async () => "" };
    };

    const items = [
      makeLogin("a", "Password123"),
      makeLogin("b", "Password123"),
      makeLogin("c", "V!9x#kL2$mP7@qR4&zW8*nB5"),
      makeLogin("empty", ""),
    ];

    const breachReport = await checkVaultPasswordBreaches(items, {
      fetchImpl,
      useDefaultCache: false,
    });
    expect(requestedPrefixes).toHaveLength(2);
    expect(breachReport.checkedCount).toBe(3);
    expect(breachReport.failedPrefixes).toBe(0);
    expect(breachReport.compromisedByItemId).toEqual({
      a: 145204,
      b: 145204,
    });

    const health = analyzePasswordHealth(items, {
      compromisedBreachCounts: breachReport.compromisedByItemId,
    });
    expect(health.compromisedItemIds).toEqual(["a", "b"]);
    expect(health.compromisedBreachCounts).toEqual({ a: 145204, b: 145204 });
    expect(health.itemReasons.a).toContain("compromised");
    expect(health.itemReasons.c).toBeUndefined();
    expect(health.strongCount).toBe(1);
    // Items a & b score 0 (compromised), empty scores 0, c scores 100 -> 25/100
    expect(health.score).toBe(25);
  });
});
