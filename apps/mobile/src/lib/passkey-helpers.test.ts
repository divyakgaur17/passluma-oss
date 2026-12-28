import { describe, expect, it } from "vitest";
import {
  listPasskeySummaries,
  matchPasskeysForRpId,
} from "./passkey-helpers";
import type { MobileVaultEntry } from "./vault-helpers";

const ISO = "2026-12-17T00:00:00.000Z";

const ENTRIES: MobileVaultEntry[] = [
  {
    id: "pk_12345678",
    revision: 1,
    createdAt: 1,
    updatedAt: 1,
    item: {
      schema: 2,
      type: "PASSKEY",
      title: "GitHub Passkey",
      rpId: "github.com",
      rpName: "GitHub",
      userName: "alex",
      userDisplayName: "Alex",
      userHandle: "dXNlcg",
      credentialId: "Y3JlZDE",
      publicKeySpki: "cHViMQ",
      privateKeyPkcs8: "SECRET_PRIVATE_KEY_PKCS8",
      algorithm: -7,
      signCount: 1,
      backupEligible: true,
      backupState: true,
      discoverable: true,
      transports: ["internal"],
      notes: "",
      favorite: false,
      custom: [],
      createdAt: ISO,
      updatedAt: ISO,
    },
  },
  {
    id: "login_12345678",
    revision: 1,
    createdAt: 1,
    updatedAt: 1,
    item: {
      schema: 1,
      title: "GitHub Password",
      username: "alex",
      password: "pw",
      url: "https://github.com",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: ISO,
    },
  },
];

describe("mobile passkey-helpers (Phase 5)", () => {
  it("lists only passkey records and never leaks privateKeyPkcs8", () => {
    const summaries = listPasskeySummaries(ENTRIES);
    expect(summaries).toHaveLength(1);
    expect(summaries[0].itemId).toBe("pk_12345678");
    expect(JSON.stringify(summaries)).not.toContain("SECRET_PRIVATE_KEY_PKCS8");
  });

  it("matches valid RP IDs and rejects URLs or empty strings", () => {
    const summaries = listPasskeySummaries(ENTRIES);
    expect(matchPasskeysForRpId(summaries, "github.com")).toHaveLength(1);
    expect(matchPasskeysForRpId(summaries, "gist.github.com")).toHaveLength(1);
    expect(matchPasskeysForRpId(summaries, "https://github.com")).toEqual([]);
    expect(matchPasskeysForRpId(summaries, "evilgithub.com")).toEqual([]);
  });
});
