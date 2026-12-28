import { describe, expect, test } from "vitest";
import {
  serializedCreateOptionsSchema,
  serializedGetOptionsSchema,
  webAuthnApproveCreateSchema,
  webAuthnApproveGetSchema,
  webAuthnUnlockForGetSchema,
} from "./passkey-protocol";

describe("passkey-protocol Zod validation for untrusted WebAuthn messages", () => {
  test("validates create options and rejects invalid base64url or oversized arrays", () => {
    const valid = serializedCreateOptionsSchema.safeParse({
      rp: { id: "example.com", name: "Example" },
      user: { id: "YWxpY2U", name: "alice@example.com", displayName: "Alice" },
      challenge: "Y2hhbGxlbmdl",
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    });
    expect(valid.success).toBe(true);

    // Non-base64url challenge
    expect(
      serializedCreateOptionsSchema.safeParse({
        rp: { id: "example.com", name: "Example" },
        user: { id: "YWxpY2U", name: "alice", displayName: "Alice" },
        challenge: "bad+/==",
      }).success,
    ).toBe(false);

    // Oversized excludeCredentials (> 128)
    expect(
      serializedCreateOptionsSchema.safeParse({
        rp: { name: "Example" },
        user: { id: "YWxpY2U", name: "alice", displayName: "Alice" },
        challenge: "Y2hhbGxlbmdl",
        excludeCredentials: Array.from({ length: 129 }, () => ({
          type: "public-key",
          id: "Y3JlZA",
        })),
      }).success,
    ).toBe(false);
  });

  test("validates get options and approval payloads", () => {
    expect(
      serializedGetOptionsSchema.safeParse({
        rpId: "example.com",
        challenge: "Y2hhbGxlbmdl",
        mediation: "conditional",
      }).success,
    ).toBe(true);

    const requestId = crypto.randomUUID();
    expect(
      webAuthnApproveCreateSchema.safeParse({
        requestId,
        masterPassword: "secret-password",
      }).success,
    ).toBe(true);
    expect(
      webAuthnApproveCreateSchema.safeParse({
        requestId: "not-a-uuid",
        masterPassword: "",
      }).success,
    ).toBe(false);

    expect(
      webAuthnApproveGetSchema.safeParse({
        requestId,
        itemId: "item_12345678",
      }).success,
    ).toBe(true);
    expect(
      webAuthnApproveGetSchema.safeParse({
        requestId,
        itemId: "short",
      }).success,
    ).toBe(false);

    expect(
      webAuthnUnlockForGetSchema.safeParse({
        requestId,
        masterPassword: "secret-password",
      }).success,
    ).toBe(true);
  });
});
