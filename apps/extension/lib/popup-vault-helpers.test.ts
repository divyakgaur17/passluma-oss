import { describe, expect, test } from "vitest";
import { SECURE_NOTE_COLORS } from "@passluma/crypto";
import {
  NOTE_COLOR_INNER_BG,
  formatLongDate,
  getPopupRowDisplay,
  groupPopupCategoryItems,
  vaultItemEditHref,
} from "../entrypoints/popup/popup-vault-helpers";
import { filterShareableItems } from "../entrypoints/vault/share-item-picker";
import type { DecryptedUniversalItem } from "./vault-messages";

const baseMeta = {
  revision: 1,
  editToken: "tok",
};

const commonV2 = {
  schema: 2 as const,
  notes: "",
  favorite: false,
  custom: [],
  createdAt: "2026-01-01T00:00:00.000Z",
  updatedAt: "2026-01-01T00:00:00.000Z",
};

describe("popup-vault-helpers", () => {
  test("vaultItemEditHref routes each category to its own vault section", () => {
    const noteItem: DecryptedUniversalItem = {
      ...baseMeta,
      itemId: "note_1",
      plaintext: { ...commonV2, type: "SECURE_NOTE", title: "GOA" },
    };
    const idItem: DecryptedUniversalItem = {
      ...baseMeta,
      itemId: "id_1",
      plaintext: {
        ...commonV2,
        type: "GOVERNMENT_ID",
        title: "Passport",
        documentType: "passport",
        documentNumber: "C0643100",
        holderName: "Divyak Gaur",
      },
    };
    const emailItem: DecryptedUniversalItem = {
      ...baseMeta,
      itemId: "pi_1",
      plaintext: {
        ...commonV2,
        type: "PERSONAL_IDENTITY",
        title: "Email",
        profileType: "personal",
        firstName: "",
        lastName: "",
        emails: ["alice@example.com"],
        phones: [],
        custom: [{ label: "_subtype", value: "email", hidden: false }],
      },
    };
    const cardItem: DecryptedUniversalItem = {
      ...baseMeta,
      itemId: "card_1",
      plaintext: {
        ...commonV2,
        type: "PAYMENT_CARD",
        title: "Debit",
        cardholderName: "Divyak",
        cardNumber: "4111111111115162",
        expirationMonth: 12,
        expirationYear: 2030,
        cardType: "debit",
      },
    };

    expect(vaultItemEditHref(noteItem)).toBe("vault.html#notes=note_1");
    expect(vaultItemEditHref(idItem)).toBe("vault.html#ids=id_1");
    expect(vaultItemEditHref(emailItem)).toBe("vault.html#personal=pi_1");
    expect(vaultItemEditHref(cardItem)).toBe("vault.html#payments=card_1");
  });

  test("groups personal info, IDs, and secure notes by category", () => {
    const personalItems: DecryptedUniversalItem[] = [
      {
        ...baseMeta,
        itemId: "p_phone",
        plaintext: {
          ...commonV2,
          type: "PERSONAL_IDENTITY",
          title: "jio",
          profileType: "personal",
          firstName: "",
          lastName: "",
          emails: [],
          phones: ["+91 70147 63882"],
          custom: [{ label: "_subtype", value: "phone", hidden: false }],
        },
      },
      {
        ...baseMeta,
        itemId: "p_email",
        plaintext: {
          ...commonV2,
          type: "PERSONAL_IDENTITY",
          title: "Email",
          profileType: "personal",
          firstName: "",
          lastName: "",
          emails: ["alice@example.com"],
          phones: [],
          custom: [{ label: "_subtype", value: "email", hidden: false }],
        },
      },
    ];
    const personalGroups = groupPopupCategoryItems("personal", personalItems);
    expect(personalGroups.map((g) => g.label)).toEqual(["EMAILS", "PHONES"]);

    const idItem: DecryptedUniversalItem = {
      ...baseMeta,
      itemId: "id_1",
      plaintext: {
        ...commonV2,
        type: "GOVERNMENT_ID",
        title: "Divyak Gaur",
        documentType: "passport",
        documentNumber: "C0643100",
        holderName: "Divyak Gaur",
      },
    };
    const idGroups = groupPopupCategoryItems("ids", [idItem]);
    expect(idGroups.map((g) => g.label)).toEqual(["PASSPORT"]);
    const idRow = getPopupRowDisplay(idItem);
    expect(idRow.title).toBe("Divyak Gaur");
    expect(idRow.subtitle).toBe("C0643100");
    expect(idRow.quickCopy?.toast).toBe("Passport number copied to clipboard");

    const noteA: DecryptedUniversalItem = {
      ...baseMeta,
      itemId: "n_b",
      plaintext: {
        ...commonV2,
        type: "SECURE_NOTE",
        title: "GOA",
        notes: "Goa\n1180 train ticket",
      },
    };
    const noteB: DecryptedUniversalItem = {
      ...baseMeta,
      itemId: "n_a",
      plaintext: {
        ...commonV2,
        type: "SECURE_NOTE",
        title: "Accounts",
        notes: "secret",
        requireMasterPassword: true,
      },
    };
    const noteGroupsAsc = groupPopupCategoryItems("notes", [noteA, noteB], true);
    expect(noteGroupsAsc[0]?.items.map((i) => i.plaintext.title)).toEqual([
      "Accounts",
      "GOA",
    ]);
    expect(getPopupRowDisplay(noteA).subtitle).toBe("Goa 1180 train ticket");
    expect(getPopupRowDisplay(noteA).quickCopy).toBeNull();
    expect(getPopupRowDisplay(noteB).subtitle).toBe("••••••••");
  });

  test("formatLongDate formats ISO dates in style", () => {
    expect(formatLongDate("2024-09-10")).toBe("September 10 2024");
    expect(formatLongDate("2034-09-09")).toBe("September 09 2034");
  });

  test("NOTE_COLOR_INNER_BG maps every SecureNoteColor consistently", () => {
    expect(NOTE_COLOR_INNER_BG.gray).toBeUndefined();
    for (const color of SECURE_NOTE_COLORS) {
      if (color === "gray") continue;
      expect(NOTE_COLOR_INNER_BG[color]).toMatch(/^#[0-9a-f]{6}$/i);
    }
  });

  test("filterShareableItems filters by tab, search query, and excludes trashed items", () => {
    const items: DecryptedUniversalItem[] = [
      {
        ...baseMeta,
        itemId: "login_1",
        plaintext: {
          schema: 1,
          title: "login.live.com",
          username: "alice@example.com",
          email: "alice@example.com",
          password: "pw",
          url: "https://login.live.com",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
        },
      },
      {
        ...baseMeta,
        itemId: "login_trashed",
        plaintext: {
          schema: 1,
          title: "deleted.com",
          username: "old@example.com",
          password: "pw",
          url: "https://deleted.com",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          trashedAt: "2026-02-01T00:00:00.000Z",
        },
      },
      {
        ...baseMeta,
        itemId: "note_1",
        plaintext: { ...commonV2, type: "SECURE_NOTE", title: "Bank details" },
      },
      {
        ...baseMeta,
        itemId: "id_1",
        plaintext: {
          ...commonV2,
          type: "GOVERNMENT_ID",
          title: "Passport",
          documentType: "passport",
          documentNumber: "1234",
          holderName: "Divyak",
        },
      },
    ];

    expect(filterShareableItems(items, "logins", "").map((i) => i.itemId)).toEqual([
      "login_1",
    ]);
    expect(
      filterShareableItems(items, "logins", "alice@example").map((i) => i.itemId),
    ).toEqual(["login_1"]);
    expect(filterShareableItems(items, "notes", "").map((i) => i.itemId)).toEqual([
      "note_1",
    ]);
    expect(filterShareableItems(items, "notes", "bank").map((i) => i.itemId)).toEqual([
      "note_1",
    ]);
    expect(filterShareableItems(items, "notes", "live")).toEqual([]);
  });
});
