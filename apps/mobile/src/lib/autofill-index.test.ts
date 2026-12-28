import { describe, expect, it } from "vitest";
import {
  buildAutofillIndex,
  buildIosAutofillCatalog,
  matchAutofillCandidates,
} from "./autofill-index";
import type { MobileVaultEntry } from "./vault-helpers";

const ISO = "2026-12-17T00:00:00.000Z";

const ENTRIES: MobileVaultEntry[] = [
  {
    id: "login-1",
    revision: 1,
    createdAt: 1,
    updatedAt: 1,
    item: {
      schema: 1,
      title: "Crunchyroll",
      username: "alex@example.test",
      password: "SuperSecretPassword!99",
      url: "https://crunchyroll.com",
      totp: "JBSWY3DPEHPK3PXP",
      notes: "private note",
      favorite: false,
      custom: [],
      updatedAt: ISO,
    },
  },
  {
    id: "login-subonly",
    revision: 1,
    createdAt: 1,
    updatedAt: 1,
    item: {
      schema: 1,
      title: "Admin Portal",
      username: "ops@example.test",
      password: "AnotherSecretPassword!88",
      url: "https://admin.corp.example",
      notes: "",
      favorite: false,
      custom: [{ label: "_subdomainOnly", value: "true" }],
      updatedAt: ISO,
    },
  },
  {
    id: "login-trashed",
    revision: 1,
    createdAt: 1,
    updatedAt: 1,
    item: {
      schema: 1,
      title: "Old Login",
      username: "old@example.test",
      password: "OldPassword!77",
      url: "https://crunchyroll.com",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: ISO,
      trashedAt: ISO,
    },
  },
  {
    id: "note-1",
    revision: 1,
    createdAt: 1,
    updatedAt: 1,
    item: {
      schema: 2,
      type: "SECURE_NOTE",
      title: "Bank Locker",
      notes: "1234",
      favorite: false,
      custom: [],
      createdAt: ISO,
      updatedAt: ISO,
    },
  },
];

describe("mobile autofill-index (INV-08)", () => {
  it("strips passwords, TOTP secrets, notes, trashed items, and non-login records", () => {
    const index = buildAutofillIndex(ENTRIES);
    expect(index.map((e) => e.itemId)).toEqual(["login-1", "login-subonly"]);
    const serialized = JSON.stringify(index);
    expect(serialized).not.toContain("SuperSecretPassword!99");
    expect(serialized).not.toContain("JBSWY3DPEHPK3PXP");
    expect(serialized).not.toContain("private note");
  });

  it("refuses insecure http:// and malformed origins", () => {
    const index = buildAutofillIndex(ENTRIES);
    expect(matchAutofillCandidates(index, "http://crunchyroll.com")).toEqual([]);
    expect(matchAutofillCandidates(index, "javascript:alert(1)")).toEqual([]);
    expect(matchAutofillCandidates(index, "")).toEqual([]);
  });

  it("matches exact HTTPS hosts and subdomains unless subdomainOnly is set", () => {
    const index = buildAutofillIndex(ENTRIES);
    expect(
      matchAutofillCandidates(index, "https://www.crunchyroll.com/login").map(
        (m) => m.itemId,
      ),
    ).toEqual(["login-1"]);

    expect(
      matchAutofillCandidates(index, "https://sub.admin.corp.example").map(
        (m) => m.itemId,
      ),
    ).toEqual([]);
    expect(
      matchAutofillCandidates(index, "https://admin.corp.example").map(
        (m) => m.itemId,
      ),
    ).toEqual(["login-subonly"]);
  });

  it("blocks wildcard subdomain matching on public/private suffixes like github.io (F-12)", () => {
    const suffixIndex = [
      {
        itemId: "gh-pages",
        title: "GitHub Pages",
        username: "u",
        hosts: ["github.io", "co.uk"],
        hasTotp: false,
        subdomainOnly: false,
      },
    ];
    expect(
      matchAutofillCandidates(suffixIndex, "https://attacker.github.io"),
    ).toEqual([]);
    expect(
      matchAutofillCandidates(suffixIndex, "https://evil.co.uk"),
    ).toEqual([]);
  });

  it("builds non-secret iOS catalog across categories without leaking passwords, TOTP, or card/ID numbers", () => {
    const extended: MobileVaultEntry[] = [
      ...ENTRIES,
      {
        id: "card-1",
        revision: 1,
        createdAt: 1,
        updatedAt: 1,
        item: {
          schema: 2,
          type: "PAYMENT_CARD",
          title: "HDFC Visa",
          cardholderName: "Alex Rivera",
          cardNumber: "4111222233334444",
          expirationMonth: 8,
          expirationYear: 2029,
          cardType: "credit",
          notes: "secret card note",
          favorite: false,
          custom: [],
          createdAt: ISO,
          updatedAt: ISO,
        },
      },
      {
        id: "passkey-1",
        revision: 1,
        createdAt: 1,
        updatedAt: 1,
        item: {
          schema: 2,
          type: "PASSKEY",
          title: "GitHub Passkey",
          rpId: "github.com",
          rpName: "GitHub",
          userName: "alex@example.test",
          userDisplayName: "Alex Rivera",
          userHandle: "dXNlci1oYW5kbGU",
          credentialId: "Y3JlZC1pZA",
          algorithm: -7,
          privateKeyPkcs8: "SUPER_SECRET_PKCS8_PRIVATE_KEY",
          publicKeySpki: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE",
          signCount: 0,
          backupEligible: true,
          backupState: true,
          discoverable: true,
          aaguid: "a8f5c7e2-4b91-4d3a-9c6e-1f2a3b4c5d6e",
          notes: "passkey note",
          favorite: false,
          custom: [],
          createdAt: ISO,
          updatedAt: ISO,
        },
      },
    ];
    const catalog = buildIosAutofillCatalog(extended, { showRichIcons: true });
    expect(catalog.map((c) => `${c.category}:${c.itemId}`)).toEqual([
      "logins:login-1",
      "logins:login-subonly",
      "payments:card-1",
      "passkeys:passkey-1",
    ]);
    const serialized = JSON.stringify(catalog);
    expect(serialized).not.toContain("SuperSecretPassword!99");
    expect(serialized).not.toContain("JBSWY3DPEHPK3PXP");
    expect(serialized).not.toContain("4111222233334444");
    expect(serialized).not.toContain("secret card note");
    expect(serialized).not.toContain("SUPER_SECRET_PKCS8_PRIVATE_KEY");
    expect(serialized).not.toContain("passkey note");
    expect(catalog[0]?.iconUrl).toBe(
      "https://icons.passluma.com/v1/icon?domain=crunchyroll.com",
    );
    expect(catalog[3]?.rpId).toBe("github.com");
    expect(catalog[3]?.credentialId).toBe("Y3JlZC1pZA");
  });

  it("includes registrable root domain and alternate identifiers in iOS catalog unless subdomainOnly", () => {
    const snapEntries: MobileVaultEntry[] = [
      {
        id: "snap-1",
        revision: 1,
        createdAt: 1,
        updatedAt: 1,
        item: {
          schema: 1,
          title: "Snapchat",
          email: "divya@example.test",
          username: "divya_snap",
          alternateUsername: "divya_alt",
          password: "SnapPassword!99",
          url: "https://accounts.snapchat.com/accounts/login",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: ISO,
        },
      },
      {
        id: "gh-pages-1",
        revision: 1,
        createdAt: 1,
        updatedAt: 1,
        item: {
          schema: 1,
          title: "GitHub Pages App",
          username: "user@example.test",
          password: "PagesPassword!99",
          url: "https://myteam.github.io/login",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: ISO,
        },
      },
    ];
    const catalog = buildIosAutofillCatalog(snapEntries);
    expect(catalog[0]?.hosts).toEqual(["accounts.snapchat.com", "snapchat.com"]);
    expect(catalog[0]?.fields.map((f) => `${f.label}:${f.value}`)).toContain(
      "Username:divya_snap",
    );
    expect(catalog[0]?.fields.map((f) => `${f.label}:${f.value}`)).toContain(
      "Alternate username:divya_alt",
    );
    // Public suffix (github.io) must NOT be added as a root host.
    expect(catalog[1]?.hosts).toEqual(["myteam.github.io"]);
  });
});
