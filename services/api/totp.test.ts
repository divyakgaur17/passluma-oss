import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";
import { afterEach, expect, test, vi } from "vitest";
import { checkAndVerifyTotp, recordTotpFailure } from "./src/handlers/stepup";
import {
  decryptTotpSecret,
  encodeBase32,
  encryptTotpSecret,
  generateTotpSecret,
  hotpCode,
  verifyTotp,
} from "./src/handlers/totp";

afterEach(() => vi.restoreAllMocks());

test("computes RFC 4226 / RFC 6238 SHA-1 codes and verifies within +-1 step window", () => {
  // RFC 6238 test secret ("12345678901234567890", 20 bytes)
  const rfcSecret = Buffer.from("12345678901234567890", "ascii");
  expect(encodeBase32(rfcSecret)).toBe("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
  // RFC 6238 Table 1 for t=59s (step 1) SHA1 8-digit ends in 287082 -> 6 digits = 287082
  expect(hotpCode(rfcSecret, 1)).toBe("287082");

  const { raw, base32 } = generateTotpSecret();
  expect(raw.length).toBe(20);
  expect(base32).toMatch(/^[A-Z2-7]{32}$/);

  const now = 1_700_000_010; // step 56666667
  const step = Math.floor(now / 30);
  const currentCode = hotpCode(raw, step);
  const prevCode = hotpCode(raw, step - 1);
  const farCode = hotpCode(raw, step - 3);

  expect(verifyTotp(raw, currentCode, now)).toEqual({ matched: true, step });
  expect(verifyTotp(raw, prevCode, now)).toEqual({
    matched: true,
    step: step - 1,
  });
  expect(verifyTotp(raw, farCode, now)).toEqual({ matched: false, step: -1 });
  expect(verifyTotp(raw, "12345", now)).toEqual({ matched: false, step: -1 });
});

test("binds KMS TOTP encryption and decryption to subject encryption context", async () => {
  const kms = new KMSClient({});
  const send = vi
    .spyOn(kms, "send")
    .mockResolvedValueOnce({
      CiphertextBlob: new Uint8Array([1, 2, 3]),
    } as never)
    .mockResolvedValueOnce({ Plaintext: new Uint8Array(20).fill(9) } as never);

  const secret = new Uint8Array(20).fill(9);
  const cipher = await encryptTotpSecret(kms, "kms-key-id", "sub-1", secret);
  expect(cipher).toEqual(new Uint8Array([1, 2, 3]));
  const decrypted = await decryptTotpSecret(kms, "kms-key-id", "sub-1", cipher);
  expect(decrypted).toEqual(secret);

  expect(send.mock.calls[0]?.[0].input).toMatchObject({
    KeyId: "kms-key-id",
    EncryptionContext: { PassLumaPurpose: "totp-secret", Subject: "sub-1" },
  });
  expect(send.mock.calls[1]?.[0].input).toMatchObject({
    KeyId: "kms-key-id",
    EncryptionContext: { PassLumaPurpose: "totp-secret", Subject: "sub-1" },
  });
});

test("resets totpFailedAttempts to 1 after an expired lockout window instead of re-locking immediately", async () => {
  const db = new DynamoDBClient({});
  const send = vi.spyOn(db, "send").mockResolvedValueOnce({} as never);
  const now = 1_700_001_000;
  const res = await recordTotpFailure(db, "profiles", "sub-1", now, now - 60);
  expect(res.statusCode).toBe(403);
  expect(send).toHaveBeenCalledTimes(1);
  const cmd = send.mock.calls[0]?.[0] as UpdateItemCommand;
  expect(cmd).toBeInstanceOf(UpdateItemCommand);
  expect(cmd.input.ConditionExpression).toBe("totpLockUntil <= :now");
  expect(cmd.input.UpdateExpression).toBe(
    "SET totpFailedAttempts = :one REMOVE totpLockUntil",
  );
});

test("recordTotpFailure locks on the 5th attempt and falls back to increment if cooldown reset races", async () => {
  const db = new DynamoDBClient({});
  const now = 1_700_002_000;
  const send = vi
    .spyOn(db, "send")
    // 5th attempt triggers lock
    .mockResolvedValueOnce({ Attributes: { totpFailedAttempts: { N: "5" } } } as never)
    .mockResolvedValueOnce({} as never)
    // Race on expired lock reset -> ConditionalCheckFailed -> falls back to atomic increment
    .mockRejectedValueOnce(new ConditionalCheckFailedException({ $metadata: {}, message: "race" }))
    .mockResolvedValueOnce({ Attributes: { totpFailedAttempts: { N: "2" } } } as never);

  const locked = await recordTotpFailure(db, "profiles", "sub-1", now, 0);
  expect(locked.statusCode).toBe(429);
  expect(JSON.parse(locked.body)).toMatchObject({
    error: "authenticator_rate_limited",
  });

  const raced = await recordTotpFailure(db, "profiles", "sub-1", now, now - 10);
  expect(raced.statusCode).toBe(403);
  expect(send).toHaveBeenCalledTimes(4);
});

test("checkAndVerifyTotp reserves an attempt slot atomically before invoking KMS", async () => {
  const db = new DynamoDBClient({});
  const kms = new KMSClient({});
  vi.spyOn(db, "send").mockRejectedValueOnce(
    new ConditionalCheckFailedException({
      $metadata: {},
      message: "attempt budget exhausted",
    }),
  );
  const kmsSend = vi.spyOn(kms, "send");

  const result = await checkAndVerifyTotp({
    db,
    kms,
    profilesTable: "profiles",
    keyId: "kms-key-id",
    subject: "sub-1",
    profile: {},
    ciphertextAttr: new Uint8Array([1, 2, 3]),
    code: "123456",
    now: 1_700_003_000,
    enforceReplay: true,
  });

  expect("errorResponse" in result).toBe(true);
  if ("errorResponse" in result) {
    expect(result.errorResponse.statusCode).toBe(429);
    expect(JSON.parse(result.errorResponse.body)).toMatchObject({
      error: "authenticator_rate_limited",
    });
  }
  expect(kmsSend).not.toHaveBeenCalled();
});
