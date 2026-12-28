import { createHash, randomUUID } from "node:crypto";
import { CognitoIdentityProviderClient } from "@aws-sdk/client-cognito-identity-provider";
import {
  DynamoDBClient,
  TransactWriteItemsCommand,
  TransactionCanceledException,
} from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/account-management";
import { deviceAccess } from "./src/handlers/device-access";
import { deviceActivity } from "./src/handlers/device-activity";
import { hotpCode } from "./src/handlers/totp";

const subject = "a0000000-0000-4000-8000-000000000001";
const grant = "b0000000-0000-4000-8000-000000000002";
const issuer =
  "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Synthetic";
const origin = "https://a123456789.execute-api.ap-south-1.amazonaws.com";
const digest = (v: string) =>
  createHash("sha256").update(v).digest("base64url");

let pair: Awaited<ReturnType<typeof generateKeyPair>>;
let jwk: Awaited<ReturnType<typeof exportJWK>>;
let deviceId: string;
let publicKeyJson: string;

beforeEach(async () => {
  pair = await generateKeyPair("ES256");
  jwk = await exportJWK(pair.publicKey);
  const normalized = { crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y };
  publicKeyJson = JSON.stringify(normalized);
  deviceId = digest(publicKeyJson);
  vi.stubEnv("POOL_ISSUER", issuer);
  vi.stubEnv("APP_CLIENT_ID", "syntheticclient");
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("DEVICES_TABLE", "devices");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
  vi.stubEnv("DEVICE_API_ORIGIN", origin);
  vi.stubEnv("TOTP_KMS_KEY_ID", "arn:aws:kms:ap-south-1:123456789012:key/test");
  vi.stubEnv("USER_POOL_ID", "ap-south-1_Synthetic");
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

async function signedEvent(options: {
  routeKey: string;
  path: string;
  method: "GET" | "POST" | "DELETE";
  body?: string;
  pathParameters?: Record<string, string>;
  headers?: Record<string, string>;
  scopes?: string[];
  authTimeOffset?: number;
}) {
  const now = Math.floor(Date.now() / 1000);
  const dpop = await new SignJWT({
    htm: options.method,
    htu: origin + options.path,
    ath: digest("access-token"),
    body_hash: digest(options.body ?? ""),
    iat: now,
    jti: randomUUID(),
  })
    .setProtectedHeader({ typ: "dpop+jwt", jwk, alg: "ES256" })
    .sign(pair.privateKey);
  return {
    routeKey: options.routeKey,
    ...(options.body !== undefined ? { body: options.body } : {}),
    ...(options.pathParameters
      ? { pathParameters: options.pathParameters }
      : {}),
    headers: {
      authorization: "Bearer access-token",
      dpop,
      ...options.headers,
    },
    requestContext: {
      authorizer: {
        jwt: {
          scopes: options.scopes ?? ["passluma/account.manage"],
          claims: {
            sub: subject,
            username: subject,
            origin_jti: grant,
            iss: issuer,
            client_id: "syntheticclient",
            token_use: "access",
            exp: now + 900,
            auth_time: now - (options.authTimeOffset ?? 10),
          },
        },
      },
    },
  };
}

test("rejects missing scope, stale reauth on mutations, and missing idempotency key", async () => {
  expect(
    (
      await handler(
        await signedEvent({
          routeKey: "GET /api/v1/devices",
          path: "/api/v1/devices",
          method: "GET",
          scopes: ["passluma/profile.read"],
        }),
      )
    ).statusCode,
  ).toBe(403);

  expect(
    (
      await handler(
        await signedEvent({
          routeKey: "POST /api/v1/authenticator/enroll",
          path: "/api/v1/authenticator/enroll",
          method: "POST",
          body: "{}",
          authTimeOffset: 400,
        }),
      )
    ).statusCode,
  ).toBe(403);

  expect(
    (
      await handler(
        await signedEvent({
          routeKey: "DELETE /api/v1/user/me",
          path: "/api/v1/user/me",
          method: "DELETE",
          body: "{}",
        }),
      )
    ).statusCode,
  ).toBe(400);
});

test.each([
  { sourceIp: "203.0.113.15", lastSessionIp: "203.0.113.15" },
  { sourceIp: "2001:db8::15", lastSessionIp: "2001:db8::15" },
  { sourceIp: "203.0.113.15, 198.51.100.1", lastSessionIp: undefined },
  { sourceIp: undefined, lastSessionIp: undefined },
])("records a valid gateway source IP only", ({ sourceIp, lastSessionIp }) => {
  const event = {
    headers: { "x-forwarded-for": "198.51.100.1" },
    ...(sourceIp ? { requestContext: { http: { sourceIp } } } : {}),
  };
  expect(deviceActivity(event, 1700000000).lastSessionIp?.S).toBe(
    lastSessionIp,
  );
});

test("lists authorized devices with optional session activity, IP, and platform", async () => {
  const registeredAt = "2026-11-26T10:00:00.000Z";
  const lastSessionAt = "2026-11-27T11:00:00.000Z";
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send")
    .mockResolvedValueOnce({
      Item: { publicKey: { S: publicKeyJson }, deviceStatus: { S: "active" } },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    } as never)
    .mockResolvedValueOnce({} as never)
    .mockResolvedValueOnce({
      Items: [
        {
          deviceId: { S: deviceId },
          deviceStatus: { S: "active" },
          registeredAt: { S: registeredAt },
          lastSessionAt: { S: lastSessionAt },
          lastSessionIp: { S: "2001:db8::15" },
          devicePlatform: { S: "macOS" },
        },
        {
          deviceId: { S: "legacy" },
          deviceStatus: { S: "active" },
          registeredAt: { S: registeredAt },
          approvedBy: { S: deviceId },
        },
      ],
    } as never);
  const response = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/devices",
      path: "/api/v1/devices",
      method: "GET",
    }),
  );
  expect(response.statusCode).toBe(200);
  expect(dbSend.mock.calls[2]?.[0]).toBeInstanceOf(TransactWriteItemsCommand);
  expect(JSON.parse(response.body)).toEqual({
    authenticatorState: "disabled",
    currentDeviceId: deviceId,
    devices: [
      {
        deviceId,
        status: "active",
        registration: "first",
        registeredAt,
        lastSessionAt,
        lastSessionIp: "2001:db8::15",
        platform: "macOS",
      },
      {
        deviceId: "legacy",
        status: "active",
        registration: "additional",
        registeredAt,
      },
    ],
  });
});

test.each([
  { mode: "new_browser", status: 201 },
  { mode: "every_sign_in", status: 403 },
  { mode: undefined, status: 403 },
])(
  "checks online sessions for an authorized browser in $mode mode",
  async ({ mode, status }) => {
    const dbSend = vi
      .spyOn(DynamoDBClient.prototype, "send")
      .mockResolvedValueOnce({
        Item: {
          accountStatus: { S: "active" },
          authenticatorState: { S: "enrolled" },
          authenticatorGeneration: { N: "4" },
          firstDeviceId: { S: deviceId },
          ...(mode ? { authenticatorMode: { S: mode } } : {}),
        },
      } as never)
      .mockResolvedValueOnce({
        Item: {
          publicKey: { S: publicKeyJson },
          deviceStatus: { S: "active" },
        },
      } as never)
      .mockResolvedValue({} as never);
    const response = await deviceAccess(
      await signedEvent({
        routeKey: "POST /api/v1/devices/session",
        path: "/api/v1/devices/session",
        method: "POST",
        body: "{}",
        scopes: ["passluma/devices.enroll"],
      }),
    );
    expect(response.statusCode).toBe(status);
    if (status === 403) {
      expect(JSON.parse(response.body)).toEqual({
        error: "authenticator_required",
      });
    } else {
      expect(dbSend.mock.calls[2]?.[0].input).toMatchObject({
        TransactItems: expect.arrayContaining([
          {
            ConditionCheck: expect.objectContaining({
              TableName: "profiles",
              ExpressionAttributeValues: expect.objectContaining({
                ":gen": { N: "4" },
              }),
            }),
          },
          { ConditionCheck: expect.objectContaining({ TableName: "devices" }) },
        ]),
      });
    }
  },
);

test("confirms setup only for the initiating browser and stores recovery hashes atomically", async () => {
  const raw = new Uint8Array(20).fill(7);
  const step = Math.floor(Date.now() / 1000 / 30);
  const hashes = Array.from({ length: 10 }, (_, i) => digest("test-code-" + i));
  vi.spyOn(KMSClient.prototype, "send").mockResolvedValue({
    Plaintext: raw,
  } as never);
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send");
  const event = () =>
    signedEvent({
      routeKey: "POST /api/v1/authenticator/confirm",
      path: "/api/v1/authenticator/confirm",
      method: "POST",
      body: JSON.stringify({
        code: hotpCode(raw, step),
        mode: "new_browser",
        recoveryCodeHashes: hashes,
      }),
      headers: { "idempotency-key": "setup-test-confirm-12345" },
    });
  const loadSetup = (initiator: string) => {
    dbSend
      .mockResolvedValueOnce({
        Item: {
          publicKey: { S: publicKeyJson },
          deviceStatus: { S: "active" },
        },
      } as never)
      .mockResolvedValueOnce({
        Item: {
          accountStatus: { S: "active" },
          authenticatorState: { S: "disabled" },
          firstDeviceId: { S: deviceId },
          pendingTotpDeviceId: { S: initiator },
          pendingTotpCiphertext: { B: new Uint8Array([1, 2, 3]) },
          pendingTotpExpiry: { N: String(Math.floor(Date.now() / 1000) + 120) },
        },
      } as never)
      .mockResolvedValueOnce({} as never);
  };
  loadSetup("different-browser");
  expect((await handler(await event())).statusCode).toBe(409);
  loadSetup(deviceId);
  dbSend
    .mockResolvedValueOnce({ Attributes: { totpFailedAttempts: { N: "1" } } } as never)
    .mockResolvedValueOnce({} as never);
  const response = await handler(await event());
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toEqual({ authenticatorState: "enrolled" });
  expect(dbSend.mock.lastCall?.[0].input).toMatchObject({
    TransactItems: expect.arrayContaining([
      {
        Update: expect.objectContaining({
          TableName: "profiles",
          ConditionExpression: expect.stringContaining(
            "pendingTotpCiphertext = :cipher",
          ),
          ExpressionAttributeValues: expect.objectContaining({
            ":device": { S: deviceId },
            ":mode": { S: "new_browser" },
            ":hashes": { SS: hashes },
          }),
        }),
      },
      {
        Put: expect.objectContaining({
          TableName: "access",
          Item: expect.objectContaining({
            responseBody: { S: '{"generation":"1"}' },
          }),
        }),
      },
    ]),
  });
});

test("consumes a recovery code with its session grant and rejects reuse", async () => {
  const code = "1111-2222-3333-4444-5555-6666";
  const hash = digest(code.replaceAll("-", ""));
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send");
  const kmsSend = vi.spyOn(KMSClient.prototype, "send");
  const event = () =>
    signedEvent({
      routeKey: "POST /api/v1/authenticator/verify",
      path: "/api/v1/authenticator/verify",
      method: "POST",
      body: JSON.stringify({ code, purpose: "session" }),
    });
  const loadProfile = (hashes: string[]) => {
    dbSend
      .mockResolvedValueOnce({
        Item: {
          publicKey: { S: publicKeyJson },
          deviceStatus: { S: "active" },
        },
      } as never)
      .mockResolvedValueOnce({
        Item: {
          accountStatus: { S: "active" },
          authenticatorState: { S: "enrolled" },
          authenticatorGeneration: { N: "2" },
          firstDeviceId: { S: deviceId },
          totpCiphertext: { B: new Uint8Array([1, 2, 3]) },
          ...(hashes.length
            ? { authenticatorRecoveryHashes: { SS: hashes } }
            : {}),
        },
      } as never);
  };
  loadProfile([hash]);
  dbSend
    .mockResolvedValueOnce({ Attributes: { totpFailedAttempts: { N: "1" } } } as never)
    .mockResolvedValueOnce({} as never);
  expect((await handler(await event())).statusCode).toBe(200);
  expect(dbSend.mock.lastCall?.[0].input).toMatchObject({
    TransactItems: expect.arrayContaining([
      {
        Update: expect.objectContaining({
          ConditionExpression: expect.stringContaining(
            "contains(authenticatorRecoveryHashes, :hash)",
          ),
          UpdateExpression: expect.stringContaining(
            "DELETE authenticatorRecoveryHashes :used",
          ),
          ExpressionAttributeValues: expect.objectContaining({
            ":hash": { S: hash },
            ":used": { SS: [hash] },
          }),
        }),
      },
      {
        Put: expect.objectContaining({
          TableName: "access",
          Item: expect.objectContaining({ recordId: { S: "stepup#" + grant } }),
        }),
      },
    ]),
  });
  loadProfile([]);
  dbSend.mockResolvedValueOnce({
    Attributes: { totpFailedAttempts: { N: "1" } },
  } as never);
  const response = await handler(await event());
  expect(response.statusCode).toBe(403);
  expect(JSON.parse(response.body)).toEqual({ error: "invalid_recovery_code" });
  expect(kmsSend).not.toHaveBeenCalled();
});

test("enrolls TOTP via KMS and enforces step-up + Cognito disable on deletion", async () => {
  const secret = new Uint8Array(20).fill(7);
  const step = Math.floor(Date.now() / 1000 / 30);
  const code = hotpCode(secret, step);
  vi.spyOn(KMSClient.prototype, "send").mockResolvedValue({
    Plaintext: secret,
  } as never);
  const dbSend = vi
    .spyOn(DynamoDBClient.prototype, "send")
    // actor GetItem, profile GetItem, idem GetItem
    .mockResolvedValueOnce({
      Item: { publicKey: { S: publicKeyJson }, deviceStatus: { S: "active" } },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "enrolled" },
        authenticatorGeneration: { N: "1" },
        totpCiphertext: { B: new Uint8Array([1, 2, 3]) },
      },
    } as never)
    .mockResolvedValueOnce({ Item: undefined } as never)
    // reserveTotpAttempt UpdateItem, TransactWriteItems, 4 targeted prefix cleanup Queries, UpdateItem completion marker
    .mockResolvedValueOnce({ Attributes: { totpFailedAttempts: { N: "1" } } } as never)
    .mockResolvedValueOnce({} as never)
    .mockResolvedValueOnce({ Items: [] } as never)
    .mockResolvedValueOnce({ Items: [] } as never)
    .mockResolvedValueOnce({ Items: [] } as never)
    .mockResolvedValueOnce({ Items: [] } as never)
    .mockResolvedValueOnce({} as never);
  const cognitoSend = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockResolvedValue({} as never);

  const response = await handler(
    await signedEvent({
      routeKey: "DELETE /api/v1/user/me",
      path: "/api/v1/user/me",
      method: "DELETE",
      body: JSON.stringify({ totpCode: code }),
      headers: { "idempotency-key": "idem-delete-key-123456" },
    }),
  );

  expect(response.statusCode).toBe(202);
  expect(JSON.parse(response.body)).toMatchObject({
    accountStatus: "deleting",
  });
  expect(dbSend).toHaveBeenCalledTimes(10);
  expect(cognitoSend).toHaveBeenCalledTimes(2);
});

test("enforces idempotency conflicts and allows revoking a device", async () => {
  const dbSend = vi
    .spyOn(DynamoDBClient.prototype, "send")
    .mockResolvedValueOnce({
      Item: { publicKey: { S: publicKeyJson }, deviceStatus: { S: "active" } },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        fingerprint: { S: "different-fingerprint" },
        responseStatus: { N: "204" },
      },
    } as never);

  const conflict = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/devices/{deviceId}/revoke",
      path: `/api/v1/devices/${deviceId}/revoke`,
      method: "POST",
      pathParameters: { deviceId },
      body: "{}",
      headers: { "idempotency-key": "idem-revoke-key-123456" },
    }),
  );
  expect(conflict.statusCode).toBe(409);
  expect(dbSend).toHaveBeenCalledTimes(3);

  vi.stubEnv("TRUSTED_BROWSER_CLIENT_ID", "synthetictrusted");
  const targetDeviceId = digest("target-device-key");
  dbSend
    .mockResolvedValueOnce({
      Item: { publicKey: { S: publicKeyJson }, deviceStatus: { S: "active" } },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    } as never)
    .mockResolvedValueOnce({ Item: undefined } as never)
    .mockResolvedValueOnce({
      Item: { deviceStatus: { S: "active" } },
    } as never)
    .mockResolvedValueOnce({} as never)
    .mockResolvedValueOnce({ Items: [] } as never)
    .mockResolvedValueOnce({ Items: [] } as never)
    .mockResolvedValueOnce({ Items: [] } as never);
  const baseEvent = await signedEvent({
    routeKey: "POST /api/v1/devices/{deviceId}/revoke",
    path: `/api/v1/devices/${targetDeviceId}/revoke`,
    method: "POST",
    pathParameters: { deviceId: targetDeviceId },
    body: "{}",
    headers: { "idempotency-key": "idem-revoke-stale-123456" },
    authTimeOffset: 900,
  });
  baseEvent.requestContext.authorizer.jwt.claims.client_id =
    "synthetictrusted";
  const directRevoke = await handler(baseEvent);
  expect(directRevoke.statusCode).toBe(204);
  expect(dbSend).toHaveBeenCalledTimes(11);
});

test.each([
  { actorCode: "None", expectedStatus: 202 },
  { actorCode: "ConditionalCheckFailed", expectedStatus: 403 },
])(
  "checks device eligibility before returning a concurrent deletion receipt",
  async ({ actorCode, expectedStatus }) => {
    const deletionRequestedAt = "2026-11-26T08:00:00.000Z";
    const deletionScheduledFor = "2026-12-26T08:00:00.000Z";
    vi.spyOn(DynamoDBClient.prototype, "send")
      .mockResolvedValueOnce({
        Item: {
          publicKey: { S: publicKeyJson },
          deviceStatus: { S: "active" },
        },
      } as never)
      .mockResolvedValueOnce({
        Item: {
          accountStatus: { S: "active" },
          authenticatorState: { S: "disabled" },
        },
      } as never)
      .mockResolvedValueOnce({} as never)
      .mockRejectedValueOnce(
        new TransactionCanceledException({
          message: "Concurrent deletion",
          $metadata: {},
          CancellationReasons: [
            { Code: actorCode },
            {
              Code: "ConditionalCheckFailed",
              Item: {
                accountStatus: { S: "deleting" },
                deletionRequestedAt: { S: deletionRequestedAt },
                deletionScheduledFor: { S: deletionScheduledFor },
                deletionShutdownAt: { S: deletionRequestedAt },
              },
            },
          ],
        }),
      );

    const response = await handler(
      await signedEvent({
        routeKey: "DELETE /api/v1/user/me",
        path: "/api/v1/user/me",
        method: "DELETE",
        body: "{}",
        headers: { "idempotency-key": "idem-concurrent-delete" },
      }),
    );
    expect(response.statusCode).toBe(expectedStatus);
    if (expectedStatus === 202) {
      expect(JSON.parse(response.body)).toEqual({
        accountStatus: "deleting",
        deletionRequestedAt,
        deletionScheduledFor,
      });
    }
  },
);

test("lists recent account security events and enforces step-up when enabled", async () => {
  const eventId1 = "11111111-1111-4111-8111-111111111111";
  const eventId2 = "22222222-2222-4222-8222-222222222222";
  const ts1 = "2026-11-30T10:00:00.000Z";
  const ts2 = "2026-11-30T09:00:00.000Z";
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send");

  // Enrolled every_sign_in without step-up -> 403 authenticator_required
  dbSend
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: publicKeyJson },
        deviceStatus: { S: "active" },
      },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "enrolled" },
        authenticatorMode: { S: "every_sign_in" },
        authenticatorGeneration: { N: "2" },
      },
    } as never)
    .mockResolvedValueOnce({} as never);
  const denied = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/account/events",
      path: "/api/v1/account/events",
      method: "GET",
    }),
  );
  expect(denied.statusCode).toBe(403);
  expect(JSON.parse(denied.body)).toEqual({ error: "authenticator_required" });

  // Active device with disabled authenticator -> 200 with valid events only
  dbSend
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: publicKeyJson },
        deviceStatus: { S: "active" },
      },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    } as never)
    .mockResolvedValueOnce({} as never)
    .mockResolvedValueOnce({
      Items: [
        {
          recordId: { S: `security-event#${ts1}#${eventId1}` },
          eventType: { S: "password_changed" },
        },
        {
          recordId: { S: `security-event#${ts2}#${eventId2}` },
          eventType: { S: "recovery_key_changed" },
        },
        {
          recordId: { S: `security-event#invalid#bad` },
          eventType: { S: "unknown_type" },
        },
      ],
    } as never)
    .mockResolvedValueOnce({} as never);

  const ok = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/account/events",
      path: "/api/v1/account/events",
      method: "GET",
    }),
  );
  expect(ok.statusCode).toBe(200);
  expect(
    dbSend.mock.calls.some((call) => call[0] instanceof TransactWriteItemsCommand),
  ).toBe(true);
  expect(JSON.parse(ok.body)).toEqual({
    events: [
      { id: eventId1, type: "password_changed", occurredAt: Date.parse(ts1) },
      {
        id: eventId2,
        type: "recovery_key_changed",
        occurredAt: Date.parse(ts2),
      },
    ],
  });

  // Save encrypted notification state and read it back via GET /api/v1/account/events
  const notificationState = {
    vaultId: "vault_12345678",
    keyVersion: 1,
    wrappedKey: { nonce: "AAAAAAAAAAAAAAAA", ciphertext: "B".repeat(64) },
    receipts: { nonce: "CCCCCCCCCCCCCCCC", ciphertext: "D".repeat(64) },
    updatedAt: 1700000000000,
  };
  const badState = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/account/notifications",
      path: "/api/v1/account/notifications",
      method: "POST",
      body: JSON.stringify({ ...notificationState, extra: true }),
    }),
  );
  expect(badState.statusCode).toBe(400);

  dbSend
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: publicKeyJson },
        deviceStatus: { S: "active" },
      },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    } as never)
    .mockResolvedValueOnce({} as never);
  const saved = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/account/notifications",
      path: "/api/v1/account/notifications",
      method: "POST",
      body: JSON.stringify(notificationState),
    }),
  );
  expect(saved.statusCode).toBe(204);

  dbSend
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: publicKeyJson },
        deviceStatus: { S: "active" },
      },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    } as never)
    .mockResolvedValueOnce({} as never)
    .mockResolvedValueOnce({ Items: [] } as never)
    .mockResolvedValueOnce({
      Item: {
        vaultId: { S: notificationState.vaultId },
        keyVersion: { N: String(notificationState.keyVersion) },
        wrappedKeyNonce: { S: notificationState.wrappedKey.nonce },
        wrappedKeyCiphertext: { S: notificationState.wrappedKey.ciphertext },
        receiptsNonce: { S: notificationState.receipts.nonce },
        receiptsCiphertext: { S: notificationState.receipts.ciphertext },
        updatedAt: { N: String(notificationState.updatedAt) },
      },
    } as never);
  const withState = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/account/events",
      path: "/api/v1/account/events",
      method: "GET",
    }),
  );
  expect(withState.statusCode).toBe(200);
  expect(JSON.parse(withState.body)).toEqual({
    events: [],
    notificationState,
  });
});

test("updates marketing email preferences atomically and rejects invalid payloads", async () => {
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send");
  const bad = await handler(
    await signedEvent({
      routeKey: "PATCH /api/v1/account/email-preferences",
      path: "/api/v1/account/email-preferences",
      method: "PATCH",
      body: JSON.stringify({ marketingEmailsEnabled: "yes" }),
    }),
  );
  expect(bad.statusCode).toBe(400);
  expect(dbSend).not.toHaveBeenCalled();

  dbSend
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: publicKeyJson },
        deviceStatus: { S: "active" },
      },
    } as never)
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
      },
    } as never)
    .mockResolvedValueOnce({} as never);

  const saved = await handler(
    await signedEvent({
      routeKey: "PATCH /api/v1/account/email-preferences",
      path: "/api/v1/account/email-preferences",
      method: "PATCH",
      body: JSON.stringify({ marketingEmailsEnabled: false }),
    }),
  );
  expect(saved.statusCode).toBe(200);
  expect(JSON.parse(saved.body)).toEqual({ marketingEmailsEnabled: false });
});
