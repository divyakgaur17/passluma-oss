import { describe, expect, test } from "vitest";
import {
  buildUniversalSearchIndex,
  detectCardBrand,
  extractPersonalContactOptions,
  formatCardNumber,
  getCardExpiryStatus,
  getDateExpiryStatus,
  getGovernmentIdConfig,
  GOVERNMENT_ID_CATALOG,
  isValidLuhn,
  maskAccountNumber,
  maskCardNumber,
  maskDocumentNumber,
  NOTE_TEMPLATE_CATALOG,
  searchUniversalVault,
  vaultItemCategory,
  vaultItemSubtitle,
  type SearchableUniversalRecord,
} from "./index.js";

describe("local card brand detection, Luhn, masking, and expiry helpers", () => {
  test("detects major international and Indian card brands locally", () => {
    expect(detectCardBrand("4111 1111 1111 1111")).toBe("Visa");
    expect(detectCardBrand("5500005555555559")).toBe("Mastercard");
    expect(detectCardBrand("2223000048400011")).toBe("Mastercard");
    expect(detectCardBrand("378282246310005")).toBe("American Express");
    expect(detectCardBrand("6521501234567890")).toBe("RuPay");
    expect(detectCardBrand("6071151234567890")).toBe("RuPay");
    expect(detectCardBrand("6011000990139424")).toBe("Discover");
    expect(detectCardBrand("3530111333300000")).toBe("JCB");
    expect(detectCardBrand("6221260000000000")).toBe("UnionPay");
    expect(detectCardBrand("30569309025904")).toBe("Diners Club");
    expect(detectCardBrand("5018000000000000")).toBe("Maestro");
    expect(detectCardBrand("")).toBe("Card");
  });

  test("validates Luhn checksum and formats/masks card, account, and ID numbers", () => {
    expect(isValidLuhn("4111111111111111")).toBe(true);
    expect(isValidLuhn("4111111111111112")).toBe(false);
    expect(formatCardNumber("4111111111111111")).toBe("4111 1111 1111 1111");
    expect(formatCardNumber("378282246310005")).toBe("3782 822463 10005");
    expect(maskCardNumber("4111111111111111")).toBe("•••• •••• •••• 1111");
    expect(maskCardNumber("378282246310005")).toBe("•••• •••••• •0005");
    expect(maskAccountNumber("001234567890")).toBe("••••••••7890");
    expect(maskDocumentNumber("1234 5678 9012", "aadhaar")).toBe(
      "•••• •••• 9012",
    );
    expect(maskDocumentNumber("123-45-6789", "ssn")).toBe("•••-••-6789");
    expect(maskDocumentNumber("ABCDE1234F", "pan_card")).toBe("••••••234F");
  });

  test("calculates card and document expiry status accurately", () => {
    const now = new Date("2026-11-30T00:00:00.000Z");
    expect(getCardExpiryStatus(10, 2026, now).status).toBe("expired");
    expect(getCardExpiryStatus(12, 2026, now).status).toBe("expiring_soon");
    expect(getCardExpiryStatus(6, 2028, now).status).toBe("valid");

    expect(getDateExpiryStatus("2026-11-01", 90, now).status).toBe("expired");
    expect(getDateExpiryStatus("2027-01-15", 90, now).status).toBe(
      "expiring_soon",
    );
    expect(getDateExpiryStatus("2028-06-01", 90, now).status).toBe("valid");
    expect(getDateExpiryStatus(undefined, 90, now).status).toBe("none");
  });

  test("exposes all 9 Secure Note templates and 10 Government ID document types", () => {
    expect(NOTE_TEMPLATE_CATALOG).toHaveLength(9);
    expect(GOVERNMENT_ID_CATALOG).toHaveLength(10);
    expect(getGovernmentIdConfig("aadhaar").defaultCountry).toBe("India");
    expect(getGovernmentIdConfig("pan_card").label).toBe("PAN card");
    expect(vaultItemCategory("WIFI_CREDENTIAL")).toBe("notes");
    expect(vaultItemCategory("UPI_ACCOUNT")).toBe("payments");
    expect(vaultItemCategory("ADDRESS")).toBe("personal");
    expect(vaultItemCategory("GOVERNMENT_ID")).toBe("ids");
  });
});

describe("universal search allowlist and grouping", () => {
  const now = "2026-11-30T00:00:00.000Z";
  const colId = "item_col_travel_01";
  const records: SearchableUniversalRecord[] = [
    {
      itemId: colId,
      revision: 1,
      plaintext: {
        schema: 2,
        type: "COLLECTION",
        title: "Travel Essentials",
        description: "Flights and IDs",
        createdAt: now,
        updatedAt: now,
      },
    },
    {
      itemId: "item_login_01",
      revision: 1,
      plaintext: {
        schema: 1,
        title: "GitHub Enterprise",
        url: "https://github.com/login",
        username: "alice-dev",
        password: "SUPER_SECRET_PASSWORD_999",
        notes: "PRIVATE_NOTE_TEXT_DO_NOT_INDEX",
        favorite: true,
        custom: [
          { label: "Team", value: "Platform", hidden: false },
          { label: "PIN", value: "SECRET_HIDDEN_PIN_777", hidden: true },
          { label: "LegacyUnknown", value: "UNSPECIFIED_FIELD_888" },
        ],
        collectionIds: [colId],
        updatedAt: now,
      },
    },
    {
      itemId: "item_card_01",
      revision: 1,
      plaintext: {
        schema: 2,
        type: "PAYMENT_CARD",
        title: "Sapphire Travel Card",
        cardholderName: "Alice Example",
        cardNumber: "4111111111119876",
        expirationMonth: 12,
        expirationYear: 2029,
        cardType: "credit",
        cardBrand: "Visa",
        notes: "DO_NOT_INDEX_CARD_NOTES",
        favorite: false,
        custom: [],
        collectionIds: [colId],
        createdAt: now,
        updatedAt: now,
      },
    },
    {
      itemId: "item_ssh_01",
      revision: 1,
      plaintext: {
        schema: 2,
        type: "SSH_KEY",
        title: "Bastion Ed25519",
        publicKey: "ssh-ed25519 AAAATest",
        privateKey: "PRIVATE_KEY_MATERIAL_SECRET",
        passphrase: "SSH_PASSPHRASE_SECRET",
        host: "bastion.prod.example",
        username: "deploy",
        notes: "",
        favorite: false,
        custom: [],
        createdAt: now,
        updatedAt: now,
      },
    },
    {
      itemId: "item_gov_01",
      revision: 1,
      plaintext: {
        schema: 2,
        type: "GOVERNMENT_ID",
        title: "Passport Alice",
        documentType: "passport",
        documentNumber: "SECRET_PASSPORT_Z9876543",
        holderName: "Alice Example",
        country: "India",
        notes: "",
        favorite: true,
        custom: [],
        collectionIds: [colId],
        createdAt: now,
        updatedAt: now,
      },
    },
    {
      itemId: "item_trashed_01",
      revision: 1,
      plaintext: {
        schema: 2,
        type: "SECURE_NOTE",
        title: "Trashed Secret Title",
        notes: "",
        favorite: false,
        custom: [],
        createdAt: now,
        updatedAt: now,
        trashedAt: now,
      },
    },
  ];

  test("groups matches across item types and collections while strictly excluding secrets and trashed items", () => {
    const index = buildUniversalSearchIndex(records);

    // Search by collection name matches both the collection and its member items!
    const travelGroups = searchUniversalVault(index, "Travel Essentials");
    expect(travelGroups.map((g) => g.key)).toEqual([
      "logins",
      "payments",
      "ids",
      "collections",
    ]);

    // Explicitly unmasked custom field (hidden === false) IS searchable
    expect(searchUniversalVault(index, "Platform")).toHaveLength(1);

    // Secrets, free-form notes, hidden/unspecified custom fields, and trashed items MUST NOT match
    expect(searchUniversalVault(index, "SUPER_SECRET_PASSWORD_999")).toEqual(
      [],
    );
    expect(
      searchUniversalVault(index, "PRIVATE_NOTE_TEXT_DO_NOT_INDEX"),
    ).toEqual([]);
    expect(searchUniversalVault(index, "SECRET_HIDDEN_PIN_777")).toEqual([]);
    expect(searchUniversalVault(index, "UNSPECIFIED_FIELD_888")).toEqual([]);
    expect(searchUniversalVault(index, "4111111111119876")).toEqual([]);
    expect(searchUniversalVault(index, "PRIVATE_KEY_MATERIAL_SECRET")).toEqual(
      [],
    );
    expect(searchUniversalVault(index, "SSH_PASSPHRASE_SECRET")).toEqual([]);
    expect(searchUniversalVault(index, "SECRET_PASSPORT_Z9876543")).toEqual([]);
    expect(searchUniversalVault(index, "Trashed Secret Title")).toEqual([]);

    // Non-secret subtitles never leak full card or passport numbers
    const cardSub = vaultItemSubtitle(
      records[2]!.plaintext as Extract<
        SearchableUniversalRecord["plaintext"],
        { type: "PAYMENT_CARD" }
      >,
    );
    expect(cardSub).toContain("•••• 9876");
    expect(cardSub).not.toContain("411111111111");
  });

  test("extracts formatted personal emails and phones for registration autofill", () => {
    const nowIso = "2026-12-01T00:00:00.000Z";
    const items = [
      {
        itemId: "id_email_1",
        editToken: "tok_e1",
        plaintext: {
          schema: 2 as const,
          type: "PERSONAL_IDENTITY" as const,
          profileType: "personal" as const,
          title: "Email",
          firstName: "",
          lastName: "",
          emails: ["alice@example.com"],
          phones: [],
          notes: "",
          favorite: false,
          custom: [
            { label: "_subtype", value: "email", hidden: false },
            { label: "Email type", value: "Personal", hidden: false },
          ],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
      {
        itemId: "id_phone_1",
        editToken: "tok_p1",
        plaintext: {
          schema: 2 as const,
          type: "PERSONAL_IDENTITY" as const,
          profileType: "personal" as const,
          title: "jio",
          firstName: "",
          lastName: "",
          emails: [],
          phones: ["98765 43210"],
          notes: "",
          favorite: false,
          custom: [
            { label: "_subtype", value: "phone", hidden: false },
            { label: "Country code", value: "IN (+91)", hidden: false },
            { label: "Phone type", value: "Cell", hidden: false },
          ],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
      {
        itemId: "id_addr_dup",
        editToken: "tok_a1",
        plaintext: {
          schema: 2 as const,
          type: "ADDRESS" as const,
          addressType: "residential" as const,
          title: "Home",
          streetLine1: "123 Main St",
          phone: "+91 98765 43210",
          notes: "",
          favorite: false,
          custom: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
      {
        itemId: "id_trashed",
        editToken: "tok_tr",
        plaintext: {
          schema: 2 as const,
          type: "PERSONAL_IDENTITY" as const,
          profileType: "personal" as const,
          title: "Old",
          firstName: "",
          lastName: "",
          emails: ["trashed@example.test"],
          phones: [],
          notes: "",
          favorite: false,
          trashedAt: nowIso,
          custom: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
    ];

    expect(extractPersonalContactOptions(items, "emailOrPhone")).toEqual([
      {
        itemId: "id_email_1",
        editToken: "tok_e1",
        kind: "email",
        value: "alice@example.com",
        label: "Email",
      },
      {
        itemId: "id_phone_1",
        editToken: "tok_p1",
        kind: "phone",
        value: "+91 98765 43210",
        label: "jio (Cell)",
      },
    ]);
    expect(extractPersonalContactOptions(items, "email")).toHaveLength(1);
    expect(extractPersonalContactOptions(items, "phone")).toHaveLength(1);

    const withNames = [
      {
        itemId: "id_name_1",
        editToken: "tok_n1",
        plaintext: {
          schema: 2 as const,
          type: "PERSONAL_IDENTITY" as const,
          profileType: "personal" as const,
          title: "Alice Example",
          firstName: "Alice",
          lastName: "Example",
          emails: [],
          phones: [],
          notes: "",
          favorite: false,
          custom: [],
          createdAt: nowIso,
          updatedAt: nowIso,
        },
      },
      ...items,
    ];
    expect(extractPersonalContactOptions(withNames, "name")).toEqual([
      {
        itemId: "id_name_1",
        editToken: "tok_n1",
        kind: "name",
        value: "Alice Example",
        label: "Name",
      },
    ]);
    expect(extractPersonalContactOptions(withNames, "firstName")).toEqual([
      {
        itemId: "id_name_1",
        editToken: "tok_n1",
        kind: "name",
        value: "Alice",
        label: "Alice Example",
      },
    ]);
    expect(extractPersonalContactOptions(withNames, "lastName")).toEqual([
      {
        itemId: "id_name_1",
        editToken: "tok_n1",
        kind: "name",
        value: "Example",
        label: "Alice Example",
      },
    ]);
  });
});
