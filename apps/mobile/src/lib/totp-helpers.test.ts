import { describe, expect, it } from "vitest";
import {
  findBestMatchingLogin,
  findCompatible2faLogins,
  parseOtpauthMeta,
} from "./totp-helpers";
import type { MobileVaultEntry } from "./vault-helpers";

const NOW = 1_765_000_000_000;
const ISO = new Date(NOW).toISOString();

const LOGINS: MobileVaultEntry[] = [
  {
    id: "gh-1",
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
    item: {
      schema: 1,
      title: "GitHub",
      url: "https://github.com/login",
      email: "alex@example.com",
      username: "alexdev",
      password: "Password!123",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: ISO,
    },
  },
  {
    id: "gh-2",
    revision: 1,
    createdAt: NOW,
    updatedAt: NOW,
    item: {
      schema: 1,
      title: "Google",
      url: "https://accounts.google.com",
      email: "alex@example.com",
      username: "alex@example.com",
      password: "Password!123",
      totp: "JBSWY3DPEHPK3PXP",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: ISO,
    },
  },
];

describe("totp-helpers", () => {
  it("parses otpauth URI issuer and account and validates Base32 secrets", () => {
    const uri = parseOtpauthMeta(
      "otpauth://totp/GitHub:alex%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    );
    expect(uri.valid).toBe(true);
    expect(uri.issuer).toBe("GitHub");
    expect(uri.account).toBe("alex@example.com");

    const raw = parseOtpauthMeta("JBSWY3DPEHPK3PXP");
    expect(raw.valid).toBe(true);
    expect(raw.issuer).toBe("");

    expect(parseOtpauthMeta("not-a-secret!").valid).toBe(false);
  });

  it("matches compatible 2FA logins without existing TOTP", () => {
    const compatible = findCompatible2faLogins(LOGINS);
    expect(compatible.map((c) => c.entry.id)).toEqual(["gh-1"]);
    expect(compatible[0].setupUrl).toContain("github.com");
  });

  it("auto-matches scanned otpauth URI to the right saved login", () => {
    const meta = parseOtpauthMeta(
      "otpauth://totp/GitHub:alex%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    );
    expect(findBestMatchingLogin(LOGINS, meta)?.id).toBe("gh-1");
  });
});
