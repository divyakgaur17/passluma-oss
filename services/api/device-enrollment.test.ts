import { generateKeyPairSync, sign } from "node:crypto";
import {
  DynamoDBClient,
  TransactWriteItemsCommand,
} from "@aws-sdk/client-dynamodb";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/device-enrollment";

const subject = "a0000000-0000-4000-8000-000000000001";
const session = "a0000000-0000-4000-8000-000000000002";
const issuer =
  "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Synthetic";
const nonce = Buffer.alloc(32, 7).toString("base64url");
const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
const { x, y } = pair.publicKey.export({ format: "jwk" });
const signature = sign(
  "sha256",
  Buffer.from("PassLuma first device v1\n" + nonce),
  {
    key: pair.privateKey,
    dsaEncoding: "ieee-p1363",
  },
).toString("base64url");

function event(overrides = {}, scopes = ["passluma/devices.enroll"]) {
  const now = Math.floor(Date.now() / 1000);
  return {
    routeKey: "POST /api/v1/devices/register",
    body: JSON.stringify({ challenge: nonce, signature }),
    requestContext: {
      authorizer: {
        jwt: {
          scopes,
          claims: {
            sub: subject,
            origin_jti: session,
            iss: issuer,
            client_id: "syntheticclient",
            token_use: "access",
            exp: now + 900,
            auth_time: now - 30,
            ...overrides,
          },
        },
      },
    },
  };
}

function pending() {
  return {
    accountStatus: { S: "active" },
    authenticatorState: { S: "disabled" },
    enrollmentNonce: { S: nonce },
    enrollmentSession: { S: session },
    enrollmentKey: { S: JSON.stringify({ crv: "P-256", kty: "EC", x, y }) },
    enrollmentExpiry: { N: String(Math.floor(Date.now() / 1000) + 60) },
  };
}

beforeEach(() => {
  vi.stubEnv("POOL_ISSUER", issuer);
  vi.stubEnv("APP_CLIENT_ID", "syntheticclient");
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("DEVICES_TABLE", "devices");
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test("requires an unexpired access token, enrollment scope and recent authentication", async () => {
  const send = vi.spyOn(DynamoDBClient.prototype, "send");
  expect((await handler(event({ exp: 0 }))).statusCode).toBe(401);
  expect((await handler(event({}, ["passluma/profile.read"]))).statusCode).toBe(
    403,
  );
  expect((await handler(event({ auth_time: 1 }))).statusCode).toBe(403);
  expect(send).not.toHaveBeenCalled();
});

test("rejects expired, cross-session and wrong-key proofs, and accounts requiring step-up", async () => {
  const send = vi.spyOn(DynamoDBClient.prototype, "send");
  const differentKey = generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  }).publicKey.export({ format: "jwk" });
  for (const [change, code] of [
    [{ enrollmentExpiry: { N: "1" } }, 409],
    [{ enrollmentSession: { S: "other" } }, 409],
    [{ enrollmentKey: { S: JSON.stringify(differentKey) } }, 403],
    [{ authenticatorState: { S: "enrolled" } }, 403],
  ] as const) {
    send.mockResolvedValueOnce({ Item: { ...pending(), ...change } });
    expect((await handler(event())).statusCode).toBe(code);
  }
  expect(send).toHaveBeenCalledTimes(4);
});

test("consumes the proof and creates the device in a single transaction", async () => {
  const send = vi.spyOn(DynamoDBClient.prototype, "send");
  send.mockResolvedValueOnce({ Item: pending() }).mockResolvedValueOnce({});
  expect((await handler(event())).statusCode).toBe(201);
  const command = send.mock.calls[1]?.[0] as TransactWriteItemsCommand;
  const [update, put] = command.input.TransactItems!;
  expect(update?.Update?.ConditionExpression).toContain(
    "attribute_not_exists(firstDeviceId)",
  );
  expect(update?.Update?.ConditionExpression).toContain(
    "enrollmentExpiry > :now",
  );
  expect(update?.Update?.UpdateExpression).toContain("REMOVE enrollmentNonce");
  expect(update?.Update?.Key).toEqual({ subject: { S: subject } });
  expect(put?.Put?.Item?.subject).toEqual({ S: subject });
});
