import { describe, expect, it } from "vitest";
import {
  buildVaultSections,
  countPasswordReuse,
  entrySubtitle,
  filterVaultEntries,
  formatRelativeTime,
  getPersonalSubtype,
  type MobileVaultEntry,
} from "./vault-helpers";

const NOW = 1_765_000_000_000;
const ISO = new Date(NOW).toISOString();

const SAMPLE_ENTRIES: MobileVaultEntry[] = [
  {
    id: "login-1",
    revision: 1,
    createdAt: NOW - 86_400_000 * 400,
    updatedAt: NOW - 86_400_000 * 10,
    lastUsedAt: NOW - 86_400_000 * 2,
    item: {
      schema: 1,
      title: "crunchyroll.com",
      username: "user@example.test",
      password: "SharedPassword!123",
      url: "https://crunchyroll.com",
      notes: "",
      favorite: true,
      custom: [],
      updatedAt: ISO,
    },
  },
  {
    id: "login-2",
    revision: 1,
    createdAt: NOW - 86_400_000 * 50,
    updatedAt: NOW - 86_400_000 * 5,
    item: {
      schema: 1,
      title: "103.122.37.60",
      username: "admin",
      password: "SharedPassword!123",
      url: "https://103.122.37.60",
      notes: "",
      favorite: false,
      custom: [],
      updatedAt: ISO,
    },
  },
  {
    id: "note-1",
    revision: 1,
    createdAt: NOW - 86_400_000 * 20,
    updatedAt: NOW - 86_400_000 * 20,
    item: {
      schema: 2,
      type: "SECURE_NOTE",
      title: "Bank Locker",
      notes: "Secret locker code",
      color: "red",
      requireMasterPassword: true,
      favorite: false,
      custom: [],
      createdAt: ISO,
      updatedAt: ISO,
    },
  },
  {
    id: "card-1",
    revision: 1,
    createdAt: NOW - 86_400_000 * 10,
    updatedAt: NOW - 86_400_000 * 10,
    item: {
      schema: 2,
      type: "PAYMENT_CARD",
      title: "Visa Platinum",
      cardholderName: "Alex",
      cardNumber: "4111111111111111",
      expirationMonth: 12,
      expirationYear: 2028,
      cardType: "credit",
      notes: "",
      favorite: false,
      custom: [],
      createdAt: ISO,
      updatedAt: ISO,
    },
  },
  {
    id: "upi-1",
    revision: 1,
    createdAt: NOW - 86_400_000 * 10,
    updatedAt: NOW - 86_400_000 * 10,
    item: {
      schema: 2,
      type: "UPI_ACCOUNT",
      title: "Primary UPI",
      accountName: "Alex",
      upiId: "alex@okaxis",
      notes: "",
      favorite: false,
      custom: [],
      createdAt: ISO,
      updatedAt: ISO,
    },
  },
];

describe("mobile vault-helpers", () => {
  it("shows 'Note is locked!' for master-password protected secure notes", () => {
    expect(entrySubtitle(SAMPLE_ENTRIES[2].item)).toBe("Note is locked!");
  });

  it("builds Suggested + # + A-Z sections for All Items", () => {
    const sections = buildVaultSections(SAMPLE_ENTRIES, "all");
    expect(sections[0].title).toBe("Suggested");
    expect(sections[0].entries.map((e) => e.id)).toEqual(["login-1"]);
    expect(sections[1].title).toBe("#");
    expect(sections[1].entries[0].id).toBe("login-2");
    expect(sections.map((s) => s.title)).toContain("C");
  });

  it("groups Payments into CARDS and UPI sections", () => {
    const payments = filterVaultEntries(SAMPLE_ENTRIES, "payments", "");
    const sections = buildVaultSections(payments, "payments");
    expect(sections.map((s) => s.title)).toEqual(["CARDS", "UPI"]);
  });

  it("filters by search query across title, username, and URL", () => {
    const matches = filterVaultEntries(SAMPLE_ENTRIES, "all", "crunchyroll");
    expect(matches.map((e) => e.id)).toEqual(["login-1"]);
  });

  it("counts password reuse excluding the item itself", () => {
    expect(countPasswordReuse(SAMPLE_ENTRIES, "SharedPassword!123")).toBe(1);
    expect(countPasswordReuse(SAMPLE_ENTRIES, "UniquePass!999")).toBe(0);
  });

  it("formats relative timestamps cleanly", () => {
    expect(formatRelativeTime(undefined, NOW)).toBe("Never");
    expect(formatRelativeTime(NOW - 86_400_000 * 2, NOW)).toBe("2 days ago");
    expect(formatRelativeTime(NOW - 86_400_000 * 400, NOW)).toBe("1 year ago");
  });

  it("detects Chrome personal info subtypes and groups Government IDs by catalog label", () => {
    expect(
      getPersonalSubtype({
        schema: 2,
        type: "PERSONAL_IDENTITY",
        profileType: "personal",
        title: "Work email",
        firstName: "",
        lastName: "",
        emails: ["alex@example.com"],
        phones: [],
        notes: "",
        favorite: false,
        custom: [{ label: "_subtype", value: "email", hidden: false }],
        createdAt: ISO,
        updatedAt: ISO,
      }),
    ).toBe("email");

    expect(
      getPersonalSubtype({
        schema: 2,
        type: "PERSONAL_IDENTITY",
        profileType: "personal",
        title: "Portfolio",
        firstName: "",
        lastName: "",
        emails: [],
        phones: [],
        website: "https://example.com",
        notes: "",
        favorite: false,
        custom: [],
        createdAt: ISO,
        updatedAt: ISO,
      }),
    ).toBe("website");

    const idEntries: MobileVaultEntry[] = [
      {
        id: "id-pan",
        revision: 1,
        createdAt: NOW,
        updatedAt: NOW,
        item: {
          schema: 2,
          type: "GOVERNMENT_ID",
          title: "My PAN",
          documentType: "pan_card",
          holderName: "Alex",
          documentNumber: "ABCDE1234F",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: ISO,
          updatedAt: ISO,
        },
      },
      {
        id: "id-custom",
        revision: 1,
        createdAt: NOW,
        updatedAt: NOW,
        item: {
          schema: 2,
          type: "GOVERNMENT_ID",
          title: "Campus Badge",
          documentType: "custom",
          customDocumentLabel: "Student ID",
          holderName: "Alex",
          documentNumber: "STU-99",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: ISO,
          updatedAt: ISO,
        },
      },
    ];
    expect(buildVaultSections(idEntries, "ids").map((s) => s.title)).toEqual([
      "PAN CARD",
      "STUDENT ID",
    ]);
  });

  it("hides Personal Info from All Items unless searched or filtered to Personal Info", () => {
    const personalEntry: MobileVaultEntry = {
      id: "pi-1",
      revision: 1,
      createdAt: NOW,
      updatedAt: NOW,
      item: {
        schema: 2,
        type: "PERSONAL_IDENTITY",
        profileType: "personal",
        title: "Alice Example",
        firstName: "Alice",
        lastName: "Example",
        emails: ["alice@example.com"],
        phones: [],
        notes: "",
        favorite: false,
        custom: [{ label: "_subtype", value: "name", hidden: false }],
        createdAt: ISO,
        updatedAt: ISO,
      },
    };
    const combined = [...SAMPLE_ENTRIES, personalEntry];
    expect(
      filterVaultEntries(combined, "all", "").some((e) => e.id === "pi-1"),
    ).toBe(false);
    expect(
      filterVaultEntries(combined, "all", "alice").map((e) => e.id),
    ).toEqual(["pi-1"]);
    expect(
      filterVaultEntries(combined, "personal", "").map((e) => e.id),
    ).toEqual(["pi-1"]);
  });
});
