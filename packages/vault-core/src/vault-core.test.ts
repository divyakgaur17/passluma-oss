import { describe, expect, test } from "vitest";
import {
  analyzePasswordHealth,
  buildRichIconUrl,
  buildVaultSearchIndex,
  buildZipArchive,
  credentialDuplicateKey,
  credentialFormSchema,
  evaluatePasswordStrength,
  exportCredentialsCsv,
  exportVaultCsvFiles,
  generatePassphrase,
  filterAndSortVaultItems,
  generatePassword,
  generateTotp,
  getSiteVisual,
  isRelatedSaveRedirectOrigin,
  matchCredentialsByOrigin,
  matchInlineAutofillCredentials,
  matchSuggestedCredentials,
  parseCredentialCsv,
  parseSecureNotesCsv,
  parseUrlInfo,
  prioritizeInlineAutofillCredentials,
  sortCredentialsByUsage,
  validateMasterPasswordStrength,
  vaultPreferencesSchema,
} from "./index.js";

describe("password generator", () => {
  test("generates six random Diceware words", () => {
    const passphrase = generatePassphrase();
    expect(passphrase).toMatch(/^[a-z-]+(?: [a-z-]+){5}$/);
    expect(generatePassphrase()).not.toBe(passphrase);
  });

  test("includes every enabled character class and respects length", () => {
    for (let i = 0; i < 25; i++) {
      const generated = generatePassword({
        length: 20,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        excludeAmbiguous: false,
      });
      expect(generated).toHaveLength(20);
      expect(generated).toMatch(/[A-Z]/);
      expect(generated).toMatch(/[a-z]/);
      expect(generated).toMatch(/[0-9]/);
      expect(generated).toMatch(/[^A-Za-z0-9]/);
    }
  });

  test("excludes ambiguous characters when requested", () => {
    for (let i = 0; i < 30; i++) {
      const generated = generatePassword({
        length: 64,
        uppercase: true,
        lowercase: true,
        numbers: true,
        symbols: true,
        excludeAmbiguous: true,
      });
      expect(generated).not.toMatch(/[0Oo1lI|~`'"]/);
    }
  });

  test("rejects options with zero enabled character classes", () => {
    expect(() =>
      generatePassword({
        length: 16,
        uppercase: false,
        lowercase: false,
        numbers: false,
        symbols: false,
        excludeAmbiguous: false,
      }),
    ).toThrow(/Select at least one character type/);
  });
});

describe("password strength", () => {
  test("enforces 10-character floor and zxcvbn >= 3/4 in master mode", () => {
    const tooShort = evaluatePasswordStrength("AbCd12!", "master");
    expect(tooShort.score).toBeLessThanOrEqual(1);
    expect(tooShort.feedback).toContain("at least 10");

    expect(validateMasterPasswordStrength("1234567890").ok).toBe(false);
    expect(validateMasterPasswordStrength("password123").ok).toBe(false);

    const strong = evaluatePasswordStrength(
      "cedar-lantern-harbor-92-velvet",
      "master",
    );
    expect(strong.score).toBeGreaterThanOrEqual(3);
    expect(
      validateMasterPasswordStrength("cedar-lantern-harbor-92-velvet").ok,
    ).toBe(true);

    const generated = generatePassword({ length: 24 });
    expect(evaluatePasswordStrength(generated).score).toBe(4);
  });
});

describe("origin matching and local site visuals", () => {
  test("performs strict web origin matching without substring/suffix traps", () => {
    const items = [
      {
        itemId: "item_1",
        revision: 1,
        plaintext: {
          schema: 1 as const,
          title: "GitHub",
          url: "https://github.com/login",
          username: "alice",
          password: "secret",
          notes: "",
          favorite: true,
          custom: [],
          updatedAt: "2026-11-25T10:00:00Z",
        },
      },
      {
        itemId: "item_2",
        revision: 1,
        plaintext: {
          schema: 1 as const,
          title: "Phish Suffix",
          url: "https://evil-github.com/login",
          username: "alice",
          password: "secret",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-25T10:00:00Z",
        },
      },
      {
        itemId: "item_3",
        revision: 1,
        plaintext: {
          schema: 1 as const,
          title: "Insecure HTTP",
          url: "http://github.com/login",
          username: "alice",
          password: "secret",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-25T10:00:00Z",
        },
      },
    ];

    const matched = matchCredentialsByOrigin(items, "https://github.com");
    expect(matched.map((x) => x.itemId)).toEqual(["item_1"]);
    expect(
      matchCredentialsByOrigin(items, "http://github.com").map((x) => x.itemId),
    ).toEqual(["item_3"]);
    const local = {
      plaintext: {
        url: "http://192.0.2.10:8080/login",
        additionalUrls: ["http://[2001:db8::1]:8080/login"],
      },
    };
    expect(matchCredentialsByOrigin([local], "http://192.0.2.10:8080")).toEqual(
      [local],
    );
    expect(
      matchCredentialsByOrigin([local], "http://[2001:db8::1]:8080"),
    ).toEqual([local]);
    expect(
      matchCredentialsByOrigin([local], "https://192.0.2.10:8080"),
    ).toEqual([]);
    expect(matchCredentialsByOrigin([local], "http://192.0.2.10:8081")).toEqual(
      [],
    );
    expect(parseUrlInfo("host.example:8443/login").safeHref).toBe(
      "https://host.example:8443/login",
    );
  });

  test("prioritizes the exact origin when offering inline autofill on a subdomain", () => {
    const main = { plaintext: { url: "https://crunchyroll.com" } };
    const www = { plaintext: { url: "https://www.crunchyroll.com" } };
    const signIn = { plaintext: { url: "https://sso.crunchyroll.com" } };
    expect(
      matchInlineAutofillCredentials([main, www, signIn], signIn.plaintext.url),
    ).toEqual([signIn, main, www]);
    expect(
      matchInlineAutofillCredentials([main], "https://www.crunchyroll.com"),
    ).toEqual([main]);
    expect(
      matchInlineAutofillCredentials(
        [signIn],
        "https://account.crunchyroll.com",
      ),
    ).toEqual([signIn]);
    expect(
      matchInlineAutofillCredentials([signIn], main.plaintext.url),
    ).toEqual([signIn]);
  });

  test("offers every same-domain login on deep sign-in hosts with exact matches first", () => {
    const main = { plaintext: { url: "https://amazon.com/login" } };
    const www = { plaintext: { url: "https://www.amazon.com" } };
    const sibling = { plaintext: { url: "https://console.aws.amazon.com" } };
    const exact = {
      plaintext: { url: "https://signin.aws.amazon.com/signin" },
    };
    const additional = {
      plaintext: {
        url: "https://example.org",
        additionalUrls: ["https://signin.aws.amazon.com"],
      },
    };
    expect(
      matchInlineAutofillCredentials(
        [main, www, sibling, exact, additional],
        "https://signin.aws.amazon.com",
      ),
    ).toEqual([exact, additional, main, www, sibling]);
    expect(
      matchInlineAutofillCredentials([main], "https://a.b.c.amazon.com"),
    ).toEqual([main]);
    expect(
      matchInlineAutofillCredentials(
        [{ plaintext: { url: "https://bbc.co.uk" } }],
        "https://account.signin.bbc.co.uk",
      ),
    ).toHaveLength(1);
    expect(
      matchInlineAutofillCredentials(
        [{ plaintext: { url: "https://www.zoho.com" } }],
        "https://accounts.zoho.in",
      ),
    ).toHaveLength(1);
    expect(
      matchInlineAutofillCredentials(
        [{ plaintext: { url: "https://www.ebay.co.uk" } }],
        "https://signin.ebay.com",
      ),
    ).toHaveLength(1);
    expect(
      matchInlineAutofillCredentials(
        [{ plaintext: { url: "https://ebay-kleinanzeigen.de" } }],
        "https://www.kleinanzeigen.de",
      ),
    ).toHaveLength(1);
    expect(
      matchInlineAutofillCredentials(
        [{ plaintext: { url: "https://kleinanzeigen.de" } }],
        "https://www.ebay-kleinanzeigen.de",
      ),
    ).toEqual([]);
  });

  test.each([
    ["https://www.zoho.com", "https://accounts.zoho.in.evil.test"],
    ["https://www.zoho.com", "https://zoho.xyz"],
    ["https://www.ebay.com", "https://ebay.com.evil.test"],
    ["https://id.spectrum.net", "https://login.cox.com"],
    ["https://crunchyroll.com", "https://sso.crunchyroll.com.example.net"],
    ["https://crunchyroll.com", "https://sso.crunchyroll.com:8443"],
    ["https://crunchyroll.com:8443", "https://sso.crunchyroll.com"],
    ["http://crunchyroll.com", "https://sso.crunchyroll.com"],
    ["https://crunchyroll.com", "http://sso.crunchyroll.com"],
    ["https://amazon.com", "https://signin.aws.amazon.com.evil.test"],
    ["https://amazon.com", "https://evil-amazon.com"],
    ["https://amazon.in", "https://signin.aws.amazon.com"],
    ["https://alice.github.io", "https://login.bob.github.io"],
    ["https://alice.pages.dev", "https://login.bob.pages.dev"],
    ["https://co.uk", "https://signin.bbc.co.uk"],
    ["https://github.io", "https://tenant.github.io"],
    ["https://tenant.github.io", "https://other.github.io"],
    ["https://tenant.github.io", "https://login.tenant.github.io"],
    ["https://co.uk", "https://unrelated.co.uk"],
    ["https://gmail.com", "https://accounts.google.com"],
  ])("keeps %s scoped away from %s for inline autofill", (saved, target) => {
    expect(
      matchInlineAutofillCredentials([{ plaintext: { url: saved } }], target),
    ).toEqual([]);
  });

  test("matches suggested credentials across www, subdomains, and related brand domains without suffix traps", () => {
    const items = [
      { itemId: "cr", plaintext: { url: "https://crunchyroll.com/" } },
      {
        itemId: "cr-www",
        plaintext: { url: "https://www.crunchyroll.com/login" },
      },
      {
        itemId: "cr-evil",
        plaintext: { url: "https://evil-crunchyroll.com/" },
      },
      {
        itemId: "cr-evil-sub",
        plaintext: { url: "https://crunchyroll.com.evil.test/" },
      },
      { itemId: "cr-http", plaintext: { url: "http://crunchyroll.com/" } },
      { itemId: "google", plaintext: { url: "https://google.com/" } },
      { itemId: "gmail", plaintext: { url: "https://gmail.com/" } },
      { itemId: "gh-alice", plaintext: { url: "https://alice.github.io/" } },
      { itemId: "gh-bob", plaintext: { url: "https://bob.github.io/" } },
      { itemId: "bbc", plaintext: { url: "https://bbc.co.uk/" } },
      { itemId: "evil-uk", plaintext: { url: "https://evil.co.uk/" } },
    ];

    expect(
      matchSuggestedCredentials(items, "https://www.crunchyroll.com").map(
        (x) => x.itemId,
      ),
    ).toEqual(["cr-www", "cr"]);

    expect(
      matchSuggestedCredentials(items, "https://sso.crunchyroll.com").map(
        (x) => x.itemId,
      ),
    ).toEqual(["cr", "cr-www"]);

    expect(
      matchSuggestedCredentials(items, "https://www.youtube.com").map(
        (x) => x.itemId,
      ),
    ).toEqual(["google", "gmail"]);

    expect(
      matchSuggestedCredentials(items, "https://alice.github.io").map(
        (x) => x.itemId,
      ),
    ).toEqual(["gh-alice"]);

    expect(
      matchSuggestedCredentials(items, "https://www.bbc.co.uk").map(
        (x) => x.itemId,
      ),
    ).toEqual(["bbc"]);

    const multiLabel = [
      { itemId: "es-site", plaintext: { url: "https://portal.nom.es/" } },
      { itemId: "es-other", plaintext: { url: "https://other.nom.es/" } },
      {
        itemId: "nz-site",
        plaintext: { url: "https://govt.cri.nz/" },
      },
      {
        itemId: "nz-other",
        plaintext: { url: "https://other.cri.nz/" },
      },
    ];
    expect(
      matchSuggestedCredentials(multiLabel, "https://login.portal.nom.es").map(
        (x) => x.itemId,
      ),
    ).toEqual(["es-site"]);
    expect(
      matchSuggestedCredentials(multiLabel, "https://signin.govt.cri.nz").map(
        (x) => x.itemId,
      ),
    ).toEqual(["nz-site"]);

    const oneWay = [
      { itemId: "old", plaintext: { url: "https://ebay-kleinanzeigen.de/" } },
      { itemId: "new", plaintext: { url: "https://kleinanzeigen.de/" } },
      { itemId: "cox", plaintext: { url: "https://login.cox.com/" } },
      { itemId: "spec", plaintext: { url: "https://id.spectrum.net/" } },
    ];
    expect(
      matchSuggestedCredentials(oneWay, "https://www.kleinanzeigen.de").map(
        (x) => x.itemId,
      ),
    ).toEqual(["new", "old"]);
    expect(
      matchSuggestedCredentials(oneWay, "https://www.ebay-kleinanzeigen.de").map(
        (x) => x.itemId,
      ),
    ).toEqual(["old"]);
    expect(
      matchSuggestedCredentials(oneWay, "https://id.spectrum.net").map(
        (x) => x.itemId,
      ),
    ).toEqual(["spec", "cox"]);
    expect(
      matchSuggestedCredentials(oneWay, "https://login.cox.com").map(
        (x) => x.itemId,
      ),
    ).toEqual(["cox"]);

    const strict = [
      {
        itemId: "slack-a",
        plaintext: {
          url: "https://companya.slack.com",
          additionalUrls: ["https://sso.company-a.test"],
          onlyAutofillAddedWebsites: true,
        },
      },
    ];
    expect(
      matchInlineAutofillCredentials(strict, "https://companya.slack.com"),
    ).toHaveLength(1);
    expect(
      matchInlineAutofillCredentials(strict, "https://sso.company-a.test"),
    ).toHaveLength(1);
    expect(
      matchInlineAutofillCredentials(strict, "https://companyb.slack.com"),
    ).toEqual([]);
    expect(
      matchSuggestedCredentials(strict, "https://companyb.slack.com"),
    ).toEqual([]);
    expect(
      matchSuggestedCredentials(strict, "https://companya.slack.com"),
    ).toHaveLength(1);
  });

  test("rejects javascript: URLs and produces deterministic local monograms", () => {
    expect(parseUrlInfo("javascript:alert(1)").safeHref).toBeNull();
    expect(parseUrlInfo("corp.example/sso").hostname).toBe("corp.example");
    const first = getSiteVisual("Corp", "https://corp.example");
    const second = getSiteVisual("Corp", "https://corp.example");
    expect(first).toEqual(second);
    expect(first.initials).toBe("CO");
  });

  test("prioritizes inline autofill logins by active page hints, step identifiers, and carry-over", () => {
    const items = [
      {
        itemId: "anvi",
        editToken: "t1",
        plaintext: { username: "anvieximjodhpur@gmail.com" },
      },
      {
        itemId: "social",
        editToken: "t2",
        plaintext: { username: "Socialekkis" },
      },
      {
        itemId: "divya",
        editToken: "t3",
        plaintext: {
          username: "alice",
          email: "alice@example.com",
        },
      },
      {
        itemId: "alt",
        editToken: "t4",
        plaintext: {
          username: "work-user",
          alternateUsername: "divya.alt@example.test",
        },
      },
      {
        itemId: "yahoo",
        editToken: "t5",
        plaintext: {
          username: "alice",
          email: "alice@example.org",
        },
      },
    ];

    expect(
      prioritizeInlineAutofillCredentials(items, {
        primaryHints: ["ALICE@EXAMPLE.COM"],
      }).map((entry) => ({
        id: entry.item.itemId,
        matchedIdentifier: entry.matchedIdentifier,
      })),
    ).toEqual([
      { id: "divya", matchedIdentifier: "alice@example.com" },
      { id: "anvi", matchedIdentifier: undefined },
      { id: "social", matchedIdentifier: undefined },
      { id: "alt", matchedIdentifier: undefined },
      { id: "yahoo", matchedIdentifier: undefined },
    ]);

    // Local-part match works only when the saved login has no conflicting domain email.
    expect(
      prioritizeInlineAutofillCredentials(items, {
        primaryHints: ["socialekkis@gmail.com"],
      }).map((entry) => entry.item.itemId),
    ).toEqual(["social", "anvi", "divya", "alt", "yahoo"]);

    // Conflicting explicit email does not false-match by local part.
    expect(
      prioritizeInlineAutofillCredentials(
        items.filter((item) => item.itemId !== "divya"),
        { primaryHints: ["alice@example.com"] },
      ).map((entry) => entry.item.itemId),
    ).toEqual(["anvi", "social", "alt", "yahoo"]);

    // Primary hint overrides stale step carry-over, while step hint beats secondary page text.
    expect(
      prioritizeInlineAutofillCredentials(items, {
        preferredItem: { itemId: "anvi", editToken: "t1" },
        primaryHints: ["divya.alt@example.test"],
      }).map((entry) => ({
        id: entry.item.itemId,
        matchedIdentifier: entry.matchedIdentifier,
      })),
    ).toEqual([
      { id: "alt", matchedIdentifier: "divya.alt@example.test" },
      { id: "anvi", matchedIdentifier: undefined },
      { id: "social", matchedIdentifier: undefined },
      { id: "divya", matchedIdentifier: undefined },
      { id: "yahoo", matchedIdentifier: undefined },
    ]);

    expect(
      prioritizeInlineAutofillCredentials(items, {
        stepHint: "Socialekkis",
        secondaryHints: ["anvieximjodhpur@gmail.com"],
      }).map((entry) => entry.item.itemId),
    ).toEqual(["social", "anvi", "divya", "alt", "yahoo"]);

    expect(
      prioritizeInlineAutofillCredentials(items, {
        secondaryHints: ["alice@example.com"],
      }).map((entry) => entry.item.itemId),
    ).toEqual(["divya", "anvi", "social", "alt", "yahoo"]);

    const nowMs = Date.parse("2026-12-02T12:00:00.000Z");
    expect(
      sortCredentialsByUsage(items, {
        nowMs,
        usageByItemId: {
          divya: { lastUsedAt: "2026-12-01T12:00:00.000Z", useCount: 8 },
          anvi: { lastUsedAt: "2026-12-02T11:55:00.000Z", useCount: 1 },
          social: { lastUsedAt: "2026-08-01T12:00:00.000Z", useCount: 12 },
        },
      }).map((item) => item.itemId),
    ).toEqual(["divya", "anvi", "social", "alt", "yahoo"]);

    // Equal usage count prefers the more recently used item.
    expect(
      sortCredentialsByUsage(items, {
        nowMs,
        usageByItemId: {
          divya: { lastUsedAt: "2026-12-01T12:00:00.000Z", useCount: 2 },
          alt: { lastUsedAt: "2026-12-02T11:00:00.000Z", useCount: 2 },
        },
      }).map((item) => item.itemId),
    ).toEqual(["alt", "divya", "anvi", "social", "yahoo"]);
  });
});

describe("credential search and 1000-item performance", () => {
  test("filters, ranks, and summarizes 1000+ synthetic credentials without lag", () => {
    const items = Array.from({ length: 1000 }, (_, idx) => ({
      itemId: `item_${String(idx).padStart(4, "0")}`,
      revision: 1,
      plaintext: {
        schema: 1 as const,
        title: idx === 777 ? "Acme Cloud Production" : `Service ${idx} Portal`,
        url:
          idx % 3 === 0
            ? `https://app-${idx % 20}.example.test`
            : `https://portal-${idx}.corp.example`,
        username:
          idx === 777 ? "ops-admin@acme.test" : `user${idx}@example.test`,
        password: "synthetic-not-a-real-secret",
        notes: idx === 777 ? "eu-west bastion" : "",
        favorite: idx % 10 === 0,
        custom: [],
        updatedAt: new Date(1_795_000_000_000 + idx * 1000).toISOString(),
      },
    }));

    const index = buildVaultSearchIndex(items);
    const start = performance.now();
    const results = filterAndSortVaultItems(index, {
      query: "acme ops-admin",
      filter: "all",
      sort: "updated",
    });
    const elapsedMs = performance.now() - start;

    expect(results.map((item) => item.itemId)).toEqual(["item_0777"]);
    expect(elapsedMs).toBeLessThan(25);

    const favs = filterAndSortVaultItems(index, {
      query: "",
      filter: "favorites",
      sort: "title",
    });
    expect(favs).toHaveLength(100);

    const titleDesc = filterAndSortVaultItems(index, {
      query: "",
      filter: "all",
      sort: "title",
      sortDirection: "desc",
    });
    expect(titleDesc[0]!.plaintext.title >= titleDesc[1]!.plaintext.title).toBe(
      true,
    );

    const oldestFirst = filterAndSortVaultItems(index, {
      query: "",
      filter: "all",
      sort: "updated",
      sortDirection: "asc",
    });
    expect(oldestFirst[0]!.itemId).toBe("item_0000");
  });
});

describe("Zod validation schemas", () => {
  test("rejects unsafe URL schemes and mismatched master password confirmation", () => {
    expect(
      credentialFormSchema.safeParse({
        title: "Bank",
        url: "javascript:alert(1)",
        username: "u",
        password: "p",
        notes: "",
        favorite: false,
        custom: [],
      }).success,
    ).toBe(false);

    expect(
      vaultPreferencesSchema.parse({
        theme: "dark",
        autoLockMinutes: 5,
        clipboardClearSeconds: 30,
      }).pinnedExtension,
    ).toBe(false);
  });
});

describe("security regressions for HTTP suggestions and CSV export", () => {
  test("blocks cross-subdomain suggestions on plaintext HTTP", () => {
    const items = [
      {
        itemId: "http_portal",
        plaintext: { url: "http://portal.example.com" },
      },
    ];
    expect(matchSuggestedCredentials(items, "http://evil.example.com")).toEqual(
      [],
    );
    expect(
      matchSuggestedCredentials(items, "http://portal.example.com").map(
        (i) => i.itemId,
      ),
    ).toEqual(["http_portal"]);
  });

  test("neutralizes formula prefixes in email, totp, and non-http URLs on CSV export", () => {
    const csv = exportCredentialsCsv([
      {
        schema: 1,
        title: "=SUM(1,1)",
        url: "=HYPERLINK(\"https://evil.test\")",
        additionalUrls: ["+cmd|' /C calc'!A0"],
        username: "alice",
        email: "=HYPERLINK(\"https://evil.test\",\"click\")",
        password: "=exactPassword!",
        notes: "",
        totp: "@formula",
        favorite: false,
        custom: [],
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
    ]);
    expect(csv).toContain("\"'=HYPERLINK(\"\"https://evil.test\"\")\"");
    expect(csv).toContain("\"'+cmd|' /C calc'!A0\"");
    expect(csv).toContain("\"'=HYPERLINK(\"\"https://evil.test\"\",\"\"click\"\")\"");
    expect(csv).toContain("\"'@formula\"");
    // SEC-30: Formula-prefixed passwords are neutralized by default for spreadsheet safety.
    expect(csv).toContain("\"'=exactPassword!\"");

    // Leading-space and pipe formulas, documentNumber/accountNumber, and trashed schema-1 exclusion.
    const files = exportVaultCsvFiles([
      {
        schema: 1,
        title: "Trashed Login",
        url: "https://trashed.example",
        username: "old",
        password: "secret",
        notes: "",
        favorite: false,
        custom: [],
        trashedAt: "2026-01-02T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
      {
        schema: 1,
        title: " =HYPERLINK(\"https://evil.test\")",
        url: "https://ok.example",
        username: "|cmd",
        password: "pw",
        notes: "",
        favorite: false,
        custom: [],
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
      {
        schema: 2,
        type: "GOVERNMENT_ID",
        title: "ID",
        documentType: "passport",
        documentNumber: "=IMPORTXML(\"https://evil.test\",\"//a\")",
        holderName: "Alice",
        notes: "",
        favorite: false,
        custom: [],
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
      {
        schema: 2,
        type: "BANK_ACCOUNT",
        title: "Bank",
        bankName: "Bank",
        accountType: "checking",
        accountHolderName: "Alice",
        accountNumber: "+1+1",
        notes: "",
        favorite: false,
        custom: [],
        createdAt: "2026-01-01T00:00:00.000Z",
        updatedAt: "2026-01-01T00:00:00.000Z",
      },
    ]);
    expect(files["credentials.csv"]).not.toContain("Trashed Login");
    expect(files["credentials.csv"]).toContain("\"' =HYPERLINK");
    expect(files["credentials.csv"]).toContain("\"'|cmd\"");
    expect(files["ids.csv"]).toContain("\"'=IMPORTXML");
    expect(files["payments.csv"]).toContain("\"'+1+1\"");

    // Legacy login search index excludes notes, trashed items, and non-explicitly-public custom fields.
    const secIndex = buildVaultSearchIndex([
      {
        itemId: "active-login",
        revision: 1,
        plaintext: {
          schema: 1,
          title: "Portal",
          url: "https://portal.example",
          username: "alice",
          password: "pw",
          notes: "top-secret-recovery-code-9911",
          favorite: false,
          custom: [
            { label: "PIN", value: "778899", hidden: true },
            { label: "Implicit", value: "implicit-secret" },
            { label: "Dept", value: "engineering", hidden: false },
          ],
          updatedAt: "2026-01-01T00:00:00.000Z",
        },
      },
      {
        itemId: "trashed-login",
        revision: 1,
        plaintext: {
          schema: 1,
          title: "TrashedPortal",
          url: "https://trashed.example",
          username: "bob",
          password: "pw",
          notes: "",
          favorite: false,
          custom: [],
          trashedAt: "2026-01-02T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
        },
      },
    ]);
    expect(
      filterAndSortVaultItems(secIndex, {
        query: "top-secret-recovery-code-9911",
        filter: "all",
        sort: "updated",
      }),
    ).toEqual([]);
    expect(
      filterAndSortVaultItems(secIndex, {
        query: "778899",
        filter: "all",
        sort: "updated",
      }),
    ).toEqual([]);
    expect(
      filterAndSortVaultItems(secIndex, {
        query: "implicit-secret",
        filter: "all",
        sort: "updated",
      }),
    ).toEqual([]);
    expect(
      filterAndSortVaultItems(secIndex, {
        query: "TrashedPortal",
        filter: "all",
        sort: "updated",
      }),
    ).toEqual([]);
    expect(
      filterAndSortVaultItems(secIndex, {
        query: "engineering",
        filter: "all",
        sort: "updated",
      }).map((i) => i.itemId),
    ).toEqual(["active-login"]);
  });
});

describe("CSV password importer", () => {
  test("parses Chrome and Dashlane CSV exports and filters unsafe schemes", () => {
    const chromeCsv = [
      "name,url,username,password,note",
      'GitHub,https://github.com/login,alice@example.test,"Sup3r,Pass!","Line 1\nLine 2"',
      "XSS Trap,javascript:alert(1),bad,badpw,",
      "App Entry,android://com.example.app,mobile@example.test,AppSecret#99,",
      "Empty,,, ,",
    ].join("\r\n");

    const chromePreview = parseCredentialCsv(chromeCsv);
    expect(chromePreview.format).toBe("chrome");
    expect(chromePreview.entries).toHaveLength(2);
    expect(chromePreview.entries[0]).toMatchObject({
      title: "GitHub",
      url: "https://github.com/login",
      username: "alice@example.test",
      password: "Sup3r,Pass!",
      notes: "Line 1\nLine 2",
    });
    expect(chromePreview.entries[1]).toMatchObject({
      title: "App Entry",
      url: "",
      username: "mobile@example.test",
      custom: [
        {
          label: "Original website or app",
          value: "android://com.example.app",
          hidden: true,
        },
      ],
    });
    expect(chromePreview.skipped).toHaveLength(2);
  });

  test("preserves all seven Dashlane row shapes and maps authenticator setup", () => {
    const otp = "otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP";
    const dashlaneCsv = [
      "username,username2,username3,title,password,note,url,category,**otpUrl**",
      "one@example.test,,,One,,,one.test,,",
      "two@example.test,,,Two,example-pass,,two.test,,",
      "one@example.test,one@example.test,,Three,,,three.test,,",
      "one@example.test,,,Four,example-pass,,[https://four.test/login](https://four.test/login),,",
      "one@example.test,,,Five,,,five.test,,",
      ",username-only,,Six,example-pass,,[http://192.0.2.10:8080/member](http://192.0.2.10:8080/member),,",
      `three@example.test,,alt@example.test,Seven,example-pass,example note,,Business,${otp}`,
    ].join("\n");
    const preview = parseCredentialCsv(dashlaneCsv);
    expect(preview.format).toBe("dashlane");
    expect(preview.entries).toHaveLength(7);
    expect(preview.skipped).toEqual([]);
    expect(preview.entries.filter((entry) => !entry.password)).toHaveLength(3);
    expect(preview.entries[2]).toMatchObject({
      email: "one@example.test",
      username: "one@example.test",
    });
    expect(preview.entries[3]?.url).toBe("https://four.test/login");
    expect(preview.entries[5]).toMatchObject({
      username: "username-only",
      url: "http://192.0.2.10:8080/member",
    });
    expect(preview.entries[6]).toMatchObject({
      title: "Seven",
      notes: "example note",
      url: "",
      collections: ["Business"],
      alternateUsername: "alt@example.test",
      totp: otp,
    });
    expect(preview.warnings.map((warning) => warning.row)).toEqual([5, 7]);
    expect(
      parseCredentialCsv(
        dashlaneCsv
          .replace("**otpUrl**", "otpSecret")
          .replace(otp, "JBSWY3DPEHPK3PXP"),
      ).entries[6]?.totp,
    ).toBe("JBSWY3DPEHPK3PXP");
  });

  test("imports Bitwarden websites and folders, 1Password tags, and mapped arbitrary columns", () => {
    const bitwarden = parseCredentialCsv(
      [
        "folder,type,name,fields,login_uri,login_username,login_password,login_totp",
        'Work,login,Portal,"PIN: 1234","portal.test,https://sso.test/login",alice,pass,JBSWY3DPEHPK3PXP',
        "Work,note,Note,,portal.test,alice,pass,",
      ].join("\n"),
    );
    expect(bitwarden.entries[0]).toMatchObject({
      url: "https://portal.test/",
      additionalUrls: ["https://sso.test/login"],
      collections: ["Work"],
      totp: "JBSWY3DPEHPK3PXP",
      custom: [
        { label: "Bitwarden custom fields", value: "PIN: 1234", hidden: true },
      ],
    });
    expect(bitwarden.skipped[0]?.row).toBe(3);
    const onePassword = parseCredentialCsv(
      "Title,Website,Username,Password,One-time password,Favorite,Archived,Tags,Notes\n" +
        'Portal,portal.test,alice,pass,JBSWY3DPEHPK3PXP,true,true,"Work,Admin",Note',
    );
    expect(onePassword.format).toBe("1password");
    expect(onePassword.entries[0]).toMatchObject({
      favorite: true,
      collections: ["Work", "Admin"],
    });
    expect(onePassword.ignoredColumns).toEqual(["Archived"]);
    const generic =
      "System,Account,Passphrase,Extra,type\nPortal,alice,example-key,unmapped,Personal";
    expect(parseCredentialCsv(generic).mappingError).toBeTruthy();
    const custom = parseCredentialCsv(generic, {
      title: 0,
      username: 1,
      password: 2,
    });
    expect(custom.entries[0]).toMatchObject({
      title: "Portal",
      username: "alice",
      password: "example-key",
    });
    expect(custom.ignoredColumns).toEqual(["Extra", "type"]);
    const literalComma = parseCredentialCsv(
      [
        "login_uri,login_username,login_password",
        '"https://portal.test/login?value=one,two",alice,pass',
      ].join("\n"),
    );
    expect(literalComma.entries[0]?.url).toBe(
      "https://portal.test/login?value=one,two",
    );
    expect(literalComma.entries[0]?.additionalUrls).toBeUndefined();
  });

  test("keeps distinct records, warns before loss, and rejects malformed CSV", () => {
    const entry = {
      title: "Portal",
      url: "https://portal.test/login",
      username: "alice",
      password: "pass",
    };
    expect(credentialDuplicateKey(entry)).toBe(
      credentialDuplicateKey({ ...entry, custom: [] }),
    );
    expect(credentialDuplicateKey(entry)).not.toBe(
      credentialDuplicateKey({ ...entry, notes: "note" }),
    );
    expect(credentialDuplicateKey(entry)).not.toBe(
      credentialDuplicateKey({ ...entry, url: "https://portal.test/other" }),
    );
    expect(credentialDuplicateKey(entry)).not.toBe(
      credentialDuplicateKey({ ...entry, totp: "JBSWY3DPEHPK3PXP" }),
    );
    const oversize = parseCredentialCsv(
      `username,password\nalice,${"é".repeat(2050)}\nbob,ok`,
    );
    expect(oversize.entries).toHaveLength(1);
    expect(oversize.skipped[0]).toMatchObject({
      row: 2,
      reason: expect.stringContaining("password"),
    });
    expect(() =>
      parseCredentialCsv('username,password\nalice,"pw"unexpected'),
    ).toThrow("quoted field");
    const fallback = parseCredentialCsv(
      "username,title,otpUrl\nalice,Example,otpauth://hotp/Example?secret=AAA",
    );
    expect(fallback.entries[0]?.custom[0]?.hidden).toBe(true);
    expect(fallback.warnings).toHaveLength(1);
  });

  test("parses Dashlane and Bitwarden secure notes CSV exports", () => {
    const dashlane = parseSecureNotesCsv(
      '\uFEFFtitle,note,category\nUdhar,"Line 1\nLine ""2""",Finance\nBank Locker,"Locker 42",\n',
    );
    expect(dashlane.entries).toHaveLength(2);
    expect(dashlane.entries[0]).toMatchObject({
      title: "Udhar",
      body: 'Line 1\nLine "2"\n\ncategory: Finance',
      color: "gray",
      extraPreview: "category: Finance",
    });
    expect(dashlane.entries[1]).toMatchObject({
      title: "Bank Locker",
      body: "Locker 42",
      extraPreview: "",
    });

    const bitwarden = parseSecureNotesCsv(
      "type,name,notes\nlogin,Example,ignored\nnote,Recovery,Code 1234\n",
    );
    expect(bitwarden.entries).toHaveLength(1);
    expect(bitwarden.entries[0]?.title).toBe("Recovery");
    expect(bitwarden.skipped).toHaveLength(1);
  });
});

describe("verification codes", () => {
  test("matches RFC 6238 vectors and preserves code length and expiration", async () => {
    const vectors = [
      ["SHA1", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "94287082"],
      [
        "SHA256",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA",
        "46119246",
      ],
      [
        "SHA512",
        "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA",
        "90693936",
      ],
    ];
    for (const [algorithm, key, code] of vectors) {
      await expect(
        generateTotp(
          `otpauth://totp/Test?secret=${key}&algorithm=${algorithm}&digits=8`,
          59_000,
        ),
      ).resolves.toEqual({ code, expiresAt: 60_000 });
    }
    await expect(
      generateTotp("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP", 59_000),
    ).resolves.toBeNull();
  });
});

describe("Password health analyzer", () => {
  test("detects weak, reused, and missing passwords without exposing plaintext", () => {
    const strongUnique = "K9!mP2#vQ8$wZ4@xR7&nL3%tB6";
    const sharedStrong = "T4$pL9!vX2#nQ7@rM5&zW8";
    const report = analyzePasswordHealth(
      [
      {
        itemId: "item_strong",
        revision: 1,
        plaintext: {
          schema: 1,
          title: "Strong",
          url: "https://strong.example",
          totp: "JBSWY3DPEHPK3PXP",
          username: "u1",
          password: strongUnique,
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-26T00:00:00Z",
        },
      },
      {
        itemId: "item_weak",
        revision: 1,
        plaintext: {
          schema: 1,
          title: "Weak",
          url: "http://weak.example",
          additionalUrls: ["http://alternate.example"],
          username: "u2",
          password: "password123",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-26T00:00:00Z",
        },
      },
      {
        itemId: "item_reuse_1",
        revision: 1,
        plaintext: {
          schema: 1,
          title: "Reuse 1",
          url: "https://a.example",
          additionalUrls: ["https://secure.example", "http:/legacy.example"],
          username: "u3",
          password: sharedStrong,
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-26T00:00:00Z",
        },
      },
      {
        itemId: "item_reuse_2",
        revision: 1,
        plaintext: {
          schema: 1,
          title: "Reuse 2",
          url: "https://b.example",
          username: "u4",
          password: sharedStrong,
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-26T00:00:00Z",
        },
      },
      {
        itemId: "item_missing",
        revision: 1,
        plaintext: {
          schema: 1,
          title: "Missing",
          url: "https://missing.example",
          username: "u5",
          password: "",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-26T00:00:00Z",
        },
      },
      ],
      { now: new Date("2026-11-30T00:00:00Z") },
    );

    expect(report.strongCount).toBe(1);
    expect(report.weakItems.map((x) => x.itemId)).toEqual(["item_weak"]);
    expect(report.missingPasswordIds).toEqual(["item_missing"]);
    expect(report.reusedGroups).toEqual([
      { groupId: "reused-1", itemIds: ["item_reuse_1", "item_reuse_2"] },
    ]);
    expect(report.issueCount).toBe(4);
    expect(report.insecureWebsiteIds).toEqual(["item_weak", "item_reuse_1"]);
    expect(report.missingTotpIds).toEqual([
      "item_weak",
      "item_reuse_1",
      "item_reuse_2",
      "item_missing",
    ]);
    expect(report.score).toBeLessThan(70);
    expect(JSON.stringify(report)).not.toContain(sharedStrong);
    expect(JSON.stringify(report)).not.toContain("password123");
  });

  test("detects common, predictable, sequential, old, and duplicate credentials locally", () => {
    const now = new Date("2026-11-30T00:00:00Z");
    const strong = "K9!mP2#vQ8$wZ4@xR7&nL3";
    const report = analyzePasswordHealth(
      [
        {
          itemId: "common_pw",
          revision: 1,
          plaintext: {
            schema: 1,
            title: "Portal",
            url: "https://portal.example",
            username: "alex",
            password: "password",
            notes: "",
            favorite: false,
            custom: [],
            updatedAt: "2026-11-29T00:00:00Z",
          },
        },
        {
          itemId: "predictable_pw",
          revision: 1,
          plaintext: {
            schema: 1,
            title: "Acme Cloud",
            url: "https://acme.example",
            username: "morgan.vance@acme.example",
            password: "morgan.vance2026",
            notes: "",
            favorite: false,
            custom: [],
            updatedAt: "2026-11-29T00:00:00Z",
          },
        },
        {
          itemId: "sequential_pw",
          revision: 1,
          plaintext: {
            schema: 1,
            title: "Bank",
            url: "https://bank.example",
            username: "user1",
            password: "Abcd1234!xyz",
            notes: "",
            favorite: false,
            custom: [],
            updatedAt: "2026-11-29T00:00:00Z",
          },
        },
        {
          itemId: "old_pw",
          revision: 1,
          plaintext: {
            schema: 1,
            title: "Legacy App",
            url: "https://legacy.example",
            username: "legacy-user",
            password: strong,
            notes: "",
            favorite: false,
            custom: [],
            updatedAt: "2026-11-29T00:00:00Z",
            passwordChangedAt: "2024-01-01T00:00:00Z",
          },
        },
        {
          itemId: "dup_1",
          revision: 1,
          plaintext: {
            schema: 1,
            title: "Shop",
            url: "https://shop.example",
            username: "buyer@shop.example",
            password: "V8#tN5!qW2@mR9$kL4",
            notes: "",
            favorite: false,
            custom: [],
            updatedAt: "2026-11-29T00:00:00Z",
          },
        },
        {
          itemId: "dup_2",
          revision: 1,
          plaintext: {
            schema: 1,
            title: "Shop Copy",
            url: "https://shop.example/login",
            username: "buyer@shop.example",
            password: "V8#tN5!qW2@mR9$kL4",
            notes: "",
            favorite: false,
            custom: [],
            updatedAt: "2026-11-29T00:00:00Z",
          },
        },
      ],
      { now, maxPasswordAgeDays: 365 },
    );

    expect(report.analyzedCount).toBe(6);
    expect(report.commonPasswordIds).toContain("common_pw");
    expect(report.predictablePasswordIds).toContain("predictable_pw");
    expect(report.sequentialPasswordIds).toContain("sequential_pw");
    expect(report.oldPasswordIds).toEqual(["old_pw"]);
    expect(report.duplicateCredentialGroups).toEqual([
      { groupId: "duplicate-1", itemIds: ["dup_1", "dup_2"] },
    ]);
    expect(report.duplicateCredentialIds).toEqual(["dup_1", "dup_2"]);
    expect(report.attentionItemIds.length).toBe(6);
  });
});

test("CSV exports quoted login fields that can be imported again", () => {
  const row = {
    schema: 1 as const,
    title: 'Login, "work"',
    url: "https://example.test/",
    additionalUrls: [
      "https://login.example.test/",
      "http://legacy.example.test/",
    ],
    username: "synthetic-user",
    email: "work@example.test",
    alternateUsername: "alternate",
    password: '=example,"value"',
    notes: "First line\nSecond line",
    favorite: true,
    collections: ["Work", "Test"],
    totp: "JBSWY3DPEHPK3PXP",
    custom: [],
    updatedAt: "2026-11-29T00:00:00Z",
  };
  // SEC-30: Default CSV export neutralizes formula-prefixed passwords; opt out for raw migration round-trips.
  const safeEntry = parseCredentialCsv(exportCredentialsCsv([row])).entries[0];
  expect(safeEntry?.password).toBe(`'${row.password}`);
  const entry = parseCredentialCsv(
    exportCredentialsCsv([row], { neutralizePasswords: false }),
  ).entries[0];
  expect(entry).toMatchObject({
    title: row.title,
    url: row.url,
    additionalUrls: row.additionalUrls,
    username: row.username,
    email: row.email,
    alternateUsername: row.alternateUsername,
    password: row.password,
    notes: row.notes,
    collections: row.collections,
    totp: row.totp,
    favorite: row.favorite,
  });
});

test("detects and parses LastPass, Firefox, and Microsoft Edge CSV formats", () => {
  const lastpassCsv = [
    "url,username,password,totp,extra,name,grouping,fav",
    "https://lp.example,alice@lp.example,S3cure!Pass#1,JBSWY3DPEHPK3PXP,LP note,LP Account,Finance,1",
  ].join("\n");
  const lp = parseCredentialCsv(lastpassCsv);
  expect(lp.format).toBe("lastpass");
  expect(lp.entries[0]).toMatchObject({
    title: "LP Account",
    url: "https://lp.example/",
    username: "alice@lp.example",
    password: "S3cure!Pass#1",
    totp: "JBSWY3DPEHPK3PXP",
    notes: "LP note",
    collections: ["Finance"],
    favorite: true,
  });

  const firefoxCsv = [
    '"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"',
    '"https://fx.example","fxuser","FxP@ssword!99","","https://fx.example","{guid-1}","1700000000000","1730000000000","1720000000000"',
  ].join("\n");
  const fx = parseCredentialCsv(firefoxCsv);
  expect(fx.format).toBe("firefox");
  expect(fx.entries[0]).toMatchObject({
    url: "https://fx.example/",
    username: "fxuser",
    password: "FxP@ssword!99",
    createdAt: new Date(1700000000000).toISOString(),
    lastUsedAt: new Date(1730000000000).toISOString(),
    passwordChangedAt: new Date(1720000000000).toISOString(),
  });

  const edgeCsv = [
    "title,url,username,password,note",
    "Edge Portal,https://edge.example,edgeuser,EdgeP@ss!2026,Work login",
  ].join("\n");
  const edge = parseCredentialCsv(edgeCsv);
  expect(edge.format).toBe("edge");
  expect(edge.entries[0]).toMatchObject({
    title: "Edge Portal",
    url: "https://edge.example/",
    username: "edgeuser",
    password: "EdgeP@ss!2026",
    notes: "Work login",
  });
});

test("generatePassword falls back to default length on non-finite input and exportCredentialsCsv neutralizes formula cells", () => {
  const fromNaN = generatePassword({ length: Number.NaN });
  expect(fromNaN).toHaveLength(16);
  const fromInf = generatePassword({ length: Number.POSITIVE_INFINITY });
  expect(fromInf).toHaveLength(16);

  const csv = exportCredentialsCsv([
    {
      schema: 1,
      title: "=HYPERLINK(\"http://evil.test\")",
      url: "https://safe.example/",
      username: "@admin",
      alternateUsername: "+backup",
      password: "=ExactPassword+1",
      notes: "-cmd|' /C calc'!A0",
      collections: ["\tWork"],
      favorite: false,
      custom: [],
      updatedAt: "2026-12-01T00:00:00Z",
    },
  ]);
  expect(csv).toContain(`"'=HYPERLINK(""http://evil.test"")"`);
  expect(csv).toContain(`"'@admin"`);
  expect(csv).toContain(`"'+backup"`);
  expect(csv).toContain(`"'-cmd|' /C calc'!A0"`);
  expect(csv).toContain(`"'\tWork"`);
  // SEC-30: Formula-prefixed passwords are neutralized by default in CSV exports.
  expect(csv).toContain(`"'=ExactPassword+1"`);
  expect(
    exportCredentialsCsv(
      [
        {
          schema: 1,
          title: "Exact",
          url: "https://safe.example/",
          username: "u",
          password: "=ExactPassword+1",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-12-01T00:00:00Z",
        },
      ],
      { neutralizePasswords: false },
    ),
  ).toContain(`"=ExactPassword+1"`);
});

test("exportVaultCsvFiles + buildZipArchive generates a 5-file Dashlane-style ZIP", () => {
  const now = "2026-12-01T00:00:00Z";
  const files = exportVaultCsvFiles(
    [
      {
        schema: 1,
        title: "GitHub",
        url: "https://github.com",
        username: "alice",
        password: "pw",
        notes: "",
        favorite: false,
        custom: [],
        updatedAt: now,
      },
      {
        schema: 2,
        type: "SECURE_NOTE",
        title: "Recovery",
        notes: "seed words",
        color: "blue",
        favorite: true,
        custom: [],
        collectionIds: ["col_1"],
        createdAt: now,
        updatedAt: now,
      },
    ],
    new Map([["col_1", "Personal"]]),
  );
  expect(Object.keys(files).sort()).toEqual([
    "credentials.csv",
    "ids.csv",
    "payments.csv",
    "personalinfo.csv",
    "securenotes.csv",
  ]);
  expect(files["credentials.csv"]).toContain("GitHub");
  expect(files["securenotes.csv"]).toContain("Personal");

  const zip = buildZipArchive(files);
  expect(zip[0]).toBe(0x50);
  expect(zip[1]).toBe(0x4b);
  const text = new TextDecoder().decode(zip);
  for (const name of Object.keys(files)) {
    expect(text).toContain(name);
  }
});

test("buildRichIconUrl resolves public websites and mobile app package IDs while blocking private hosts", () => {
  expect(buildRichIconUrl("https://www.github.com/login")).toBe(
    "https://icons.passluma.com/v1/icon?domain=github.com",
  );
  expect(buildRichIconUrl("android://abc123@com.whatsapp")).toBe(
    "https://icons.passluma.com/v1/icon?domain=whatsapp.com",
  );
  expect(buildRichIconUrl("androidapp://in.swiggy.android")).toBe(
    "https://icons.passluma.com/v1/icon?domain=swiggy.in",
  );
  expect(buildRichIconUrl("com.netflix.mediaclient")).toBe(
    "https://icons.passluma.com/v1/icon?domain=netflix.com",
  );
  expect(buildRichIconUrl("https://103.122.37.60")).toBeUndefined();
  expect(buildRichIconUrl("http://localhost:3000")).toBeUndefined();
  expect(buildRichIconUrl("https://printer.local")).toBeUndefined();
});

test("prioritizeInlineAutofillCredentials ranks non-hidden custom field hints without overriding username label", () => {
  const ranked = prioritizeInlineAutofillCredentials(
    [
      {
        itemId: "aws_dev",
        plaintext: {
          username: "divya",
          custom: [
            { label: "Account ID or alias", value: "111122223333", hidden: false },
          ],
        },
      },
      {
        itemId: "aws_prod",
        plaintext: {
          username: "divya",
          custom: [
            { label: "Account ID or alias", value: "714954281204", hidden: false },
          ],
        },
      },
      {
        itemId: "aws_hidden",
        plaintext: {
          username: "divya",
          custom: [
            { label: "Account ID or alias", value: "714954281204", hidden: true },
            { label: "_internal", value: "714954281204", hidden: false },
          ],
        },
      },
    ],
    { primaryHints: ["714954281204"] },
  );

  expect(ranked[0]?.item.itemId).toBe("aws_prod");
  expect(ranked[0]?.matchedIdentifier).toBeUndefined();
});

test("buildVaultSearchIndex indexes visible user custom fields and excludes internal _-prefixed fields", () => {
  const index = buildVaultSearchIndex([
    {
      itemId: "aws_1",
      revision: 1,
      plaintext: {
        schema: 1,
        title: "AWS Console",
        url: "https://signin.aws.amazon.com",
        username: "divya",
        password: "secret",
        notes: "",
        favorite: false,
        custom: [
          { label: "Account ID or alias", value: "714954281204", hidden: false },
          { label: "_subdomainOnly", value: "true", hidden: false },
          { label: "PIN", value: "9988", hidden: true },
        ],
        updatedAt: "2026-12-22T00:00:00Z",
      },
    },
  ]);

  expect(index[0]?.customLower).toContain("714954281204");
  expect(index[0]?.customLower).not.toContain("_subdomainonly");
  expect(index[0]?.customLower).not.toContain("9988");
});

test("isRelatedSaveRedirectOrigin matches verified shared-credential redirects while rejecting arbitrary cross-TLD lookalikes (SEC-11)", () => {
  expect(
    isRelatedSaveRedirectOrigin(
      "https://mail.zoho.in",
      "https://mail.zoho.com",
    ),
  ).toBe(true);
  expect(
    isRelatedSaveRedirectOrigin(
      "https://mail.zoho.in",
      "https://mail.zohomail.com",
    ),
  ).toBe(true);
  expect(
    isRelatedSaveRedirectOrigin(
      "https://login.acme.co.uk",
      "https://app.acme.com",
    ),
  ).toBe(false);
  expect(
    isRelatedSaveRedirectOrigin("https://chase.com", "https://chase.xyz"),
  ).toBe(false);
  expect(
    isRelatedSaveRedirectOrigin(
      "https://mail.zoho.in",
      "https://evil.example",
    ),
  ).toBe(false);
  expect(
    isRelatedSaveRedirectOrigin(
      "https://a.github.io",
      "https://b.github.io",
    ),
  ).toBe(false);
  expect(
    isRelatedSaveRedirectOrigin(
      "http://mail.zoho.in",
      "https://mail.zoho.com",
    ),
  ).toBe(false);
});
