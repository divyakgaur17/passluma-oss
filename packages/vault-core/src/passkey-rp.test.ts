import { describe, expect, it } from "vitest";
import {
  generatePasskeyCredential,
  randomBytes,
  toBase64Url,
  utf8Bytes,
} from "@passluma/crypto";
import {
  buildUniversalSearchIndex,
  isValidRpIdForOrigin,
  matchPasskeysForRequest,
  normalizeRpId,
  resolveEffectiveRpId,
  searchUniversalVault,
  vaultItemCategory,
  vaultItemSubtitle,
  vaultItemTypeLabel,
} from "./index.js";

describe("WebAuthn RP ID validation & Passkey matching", () => {
  it("validates exact hosts and registrable domain suffixes while blocking public suffixes, cross-domains, and IPs", () => {
    expect(isValidRpIdForOrigin("github.com", "https://github.com")).toBe(true);
    expect(isValidRpIdForOrigin("github.com", "https://login.github.com")).toBe(
      true,
    );
    expect(
      isValidRpIdForOrigin("auth.github.com", "https://app.auth.github.com"),
    ).toBe(true);
    expect(
      isValidRpIdForOrigin("foo.github.io", "https://sub.foo.github.io"),
    ).toBe(true);
    expect(
      isValidRpIdForOrigin("example.test", "https://passkeys.example.test"),
    ).toBe(true);
    expect(isValidRpIdForOrigin("localhost", "http://localhost:3000")).toBe(
      true,
    );

    // Public & private suffixes MUST be rejected
    expect(isValidRpIdForOrigin("com", "https://github.com")).toBe(false);
    expect(isValidRpIdForOrigin("co.uk", "https://bbc.co.uk")).toBe(false);
    expect(isValidRpIdForOrigin("github.io", "https://foo.github.io")).toBe(
      false,
    );
    expect(isValidRpIdForOrigin("test", "https://example.test")).toBe(false);

    // Cross-domain / sibling / superdomain attacks MUST be rejected
    expect(isValidRpIdForOrigin("evil.com", "https://github.com")).toBe(false);
    expect(isValidRpIdForOrigin("notgithub.com", "https://github.com")).toBe(
      false,
    );
    expect(
      isValidRpIdForOrigin("sub.github.com", "https://github.com"),
    ).toBe(false);
    expect(
      isValidRpIdForOrigin("bar.github.io", "https://foo.github.io"),
    ).toBe(false);

    // IP addresses & non-HTTPS origins MUST be rejected
    expect(isValidRpIdForOrigin("127.0.0.1", "https://127.0.0.1")).toBe(false);
    expect(isValidRpIdForOrigin("github.com", "http://github.com")).toBe(false);
    expect(normalizeRpId("https://github.com")).toBeNull();
    expect(normalizeRpId("github.com:443")).toBeNull();
  });

  it("resolves effective RP ID defaulting to origin hostname", () => {
    expect(resolveEffectiveRpId(undefined, "https://login.github.com")).toBe(
      "login.github.com",
    );
    expect(resolveEffectiveRpId("github.com", "https://login.github.com")).toBe(
      "github.com",
    );
    expect(resolveEffectiveRpId("com", "https://login.github.com")).toBeNull();
  });

  it("matches passkeys strictly by rpId, allowCredentials, and origin while excluding trashed items and private keys from search", async () => {
    const p1 = await generatePasskeyCredential({
      rpId: "example.com",
      rpName: "Example",
      origin: "https://example.com",
      challenge: toBase64Url(randomBytes(32)),
      userHandle: toBase64Url(utf8Bytes("u1")),
      userName: "alice@example.com",
      userDisplayName: "Alice",
      algorithm: -7,
    });
    const p2 = await generatePasskeyCredential({
      rpId: "app.example.com",
      rpName: "Example App",
      origin: "https://app.example.com",
      challenge: toBase64Url(randomBytes(32)),
      userHandle: toBase64Url(utf8Bytes("u2")),
      userName: "bob@example.com",
      userDisplayName: "Bob",
      algorithm: -7,
    });
    const trashed = {
      ...p1.record,
      credentialId: toBase64Url(randomBytes(32)),
      trashedAt: new Date().toISOString(),
    };

    const items = [
      { itemId: "pk_1", revision: 1, plaintext: p1.record },
      { itemId: "pk_2", revision: 1, plaintext: p2.record },
      { itemId: "pk_3", revision: 1, plaintext: trashed },
    ];

    // Exact rpId match for navigator.credentials.get
    expect(matchPasskeysForRequest(items, "example.com").map((i) => i.itemId)).toEqual([
      "pk_1",
    ]);
    expect(
      matchPasskeysForRequest(items, "example.com", [p2.record.credentialId]),
    ).toEqual([]);
    expect(
      matchPasskeysForRequest(items, "example.com", [p1.record.credentialId]).map(
        (i) => i.itemId,
      ),
    ).toEqual(["pk_1"]);

    // Category, label, subtitle, and Universal Search
    expect(vaultItemCategory("PASSKEY")).toBe("passkeys");
    expect(vaultItemTypeLabel("PASSKEY")).toBe("Passkey");
    expect(vaultItemSubtitle(p1.record)).toBe("alice@example.com · example.com");

    const index = buildUniversalSearchIndex(items);
    const byUser = searchUniversalVault(index, "alice");
    expect(byUser).toHaveLength(1);
    expect(byUser[0]?.key).toBe("passkeys");
    expect(byUser[0]?.results[0]?.itemId).toBe("pk_1");

    // Private key PKCS#8 MUST NEVER be searchable!
    const secretFragment = p1.record.privateKeyPkcs8.slice(12, 32);
    expect(searchUniversalVault(index, secretFragment)).toEqual([]);
  });
});
