import { describe, expect, test, vi } from "vitest";

const { queryMock, executeScriptMock } = vi.hoisted(() => ({
  queryMock: vi.fn(),
  executeScriptMock: vi.fn(),
}));

vi.mock("wxt/browser", () => ({
  browser: {
    tabs: { query: queryMock },
    scripting: { executeScript: executeScriptMock },
  },
}));

import {
  activeHttpsTab,
  activeWebTab,
  fillLogin,
  fillPaymentCardOnTab,
  isAllowedWebOrigin,
  loginTargetSchema,
  probeFormAutofill,
  probeLoginFrame,
} from "./browser-autofill";

describe("browser-autofill origin and target guards", () => {
  test("allows HTTPS and loopback HTTP origins while rejecting non-loopback HTTP and non-web schemes", () => {
    expect(isAllowedWebOrigin(new URL("https://example.com/login"))).toBe(true);
    expect(isAllowedWebOrigin(new URL("http://localhost:3000/login"))).toBe(
      true,
    );
    expect(isAllowedWebOrigin(new URL("http://127.0.0.1:8080"))).toBe(true);
    expect(isAllowedWebOrigin(new URL("http://[::1]:8080"))).toBe(true);

    expect(isAllowedWebOrigin(new URL("http://example.com/login"))).toBe(false);
    expect(isAllowedWebOrigin(new URL("http://192.0.2.10:8080"))).toBe(false);
    expect(isAllowedWebOrigin(new URL("chrome://settings"))).toBe(false);
    expect(isAllowedWebOrigin(new URL("file:///tmp/login.html"))).toBe(false);
  });

  test("activeWebTab blocks plaintext non-loopback HTTP tabs and activeHttpsTab requires HTTPS", async () => {
    queryMock.mockResolvedValueOnce([
      { id: 1, url: "http://192.0.2.10:8080/login" },
    ]);
    await expect(activeWebTab()).resolves.toBeNull();

    queryMock.mockResolvedValueOnce([
      { id: 2, url: "http://127.0.0.1:8080/login" },
    ]);
    await expect(activeWebTab()).resolves.toEqual({
      id: 2,
      origin: "http://127.0.0.1:8080",
    });

    queryMock.mockResolvedValueOnce([
      { id: 3, url: "http://127.0.0.1:8080/login" },
    ]);
    await expect(activeHttpsTab()).resolves.toBeNull();

    queryMock.mockResolvedValueOnce([
      { id: 4, url: "https://github.com/login" },
    ]);
    await expect(activeHttpsTab()).resolves.toEqual({
      id: 4,
      origin: "https://github.com",
    });
  });

  test("loginTargetSchema rejects malformed tokens and negative tab/frame IDs", () => {
    expect(
      loginTargetSchema.safeParse({
        tabId: 1,
        frameId: 0,
        documentId: "doc-1",
        origin: "https://example.com",
        token: crypto.randomUUID(),
      }).success,
    ).toBe(true);

    expect(
      loginTargetSchema.safeParse({
        tabId: 1,
        frameId: 0,
        origin: "https://example.com",
        token: crypto.randomUUID(),
      }).success,
    ).toBe(true);

    expect(
      loginTargetSchema.safeParse({
        tabId: -1,
        documentId: "doc-1",
        origin: "https://example.com",
        token: "not-a-uuid",
      }).success,
    ).toBe(false);
  });

  test("probeLoginFrame and fillLogin fall back to frameIds when documentId is absent (Firefox < 153)", async () => {
    const token = crypto.randomUUID();
    executeScriptMock
      .mockResolvedValueOnce([{ frameId: 0, result: token }])
      .mockResolvedValueOnce([{ frameId: 0, result: true }]);

    const target = await probeLoginFrame({
      tabId: 42,
      topOrigin: "https://example.com",
      origin: "https://example.com",
      frameId: 0,
    });
    expect(target).toEqual({
      tabId: 42,
      topOrigin: "https://example.com",
      origin: "https://example.com",
      frameId: 0,
      token,
    });

    const ok = await fillLogin(target!, "alice", "s3cr3t");
    expect(ok).toBe(true);
    const fillCall = executeScriptMock.mock.calls.at(-1)?.[0];
    expect(fillCall?.target).toEqual({ tabId: 42, frameIds: [0] });
  });

  test("fillPaymentCardOnTab restricts fill to a single frame origin instead of broadcasting cross-origin", async () => {
    queryMock.mockResolvedValue([
      { id: 9, url: "https://shop.example.com/checkout" },
    ]);
    executeScriptMock
      .mockResolvedValueOnce([
        {
          frameId: 0,
          result: {
            frameOrigin: "https://shop.example.com",
            hasFocus: false,
            hasPaymentForm: true,
            hasIdentityForm: false,
            hasAddressForm: false,
            hasShippingAddress: false,
            hasBillingAddress: false,
            hasContactForm: false,
            hasTotpForm: false,
          },
        },
        {
          frameId: 5,
          result: {
            frameOrigin: "https://js.stripe.com",
            hasFocus: true,
            hasPaymentForm: true,
            hasIdentityForm: false,
            hasAddressForm: false,
            hasShippingAddress: false,
            hasBillingAddress: false,
            hasContactForm: false,
            hasTotpForm: false,
          },
        },
        {
          frameId: 6,
          result: {
            frameOrigin: "https://js.stripe.com",
            hasFocus: false,
            hasPaymentForm: true,
            hasIdentityForm: false,
            hasAddressForm: false,
            hasShippingAddress: false,
            hasBillingAddress: false,
            hasContactForm: false,
            hasTotpForm: false,
          },
        },
        {
          frameId: 7,
          result: {
            frameOrigin: "https://ads.evil.example",
            hasFocus: false,
            hasPaymentForm: true,
            hasIdentityForm: false,
            hasAddressForm: false,
            hasShippingAddress: false,
            hasBillingAddress: false,
            hasContactForm: false,
            hasTotpForm: false,
          },
        },
      ])
      .mockResolvedValueOnce([
        { frameId: 5, result: 1 },
        { frameId: 6, result: 1 },
      ]);

    const probe = await probeFormAutofill();
    expect(probe?.hasPaymentForm).toBe(true);
    const filled = await fillPaymentCardOnTab(
      "https://shop.example.com",
      probe!.formSignature,
      {
        cardholderName: "Alice",
        cardNumber: "4111111111111111",
        expirationMonth: 12,
        expirationYear: 2029,
      },
    );
    expect(filled).toBe(2);
    const fillCall = executeScriptMock.mock.calls.at(-1)?.[0];
    expect(fillCall?.target).toEqual({ tabId: 9, frameIds: [5, 6] });
    expect(fillCall?.args?.[2]?.expectedFrameOrigin).toBe(
      "https://js.stripe.com",
    );
  });
});
