import { DynamoDBClient, GetItemCommand } from "@aws-sdk/client-dynamodb";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/profile";

const subject = "a0000000-0000-4000-8000-000000000001";
const grant = "c0000000-0000-4000-8000-000000000003";
const issuer =
  "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Synthetic";
const claims = {
  sub: subject,
  iss: issuer,
  client_id: "syntheticclient",
  origin_jti: grant,
  token_use: "access",
  exp: String(Math.floor(Date.now() / 1000) + 900),
};
function event(overrides = {}, scopes = ["passluma/profile.read"]) {
  return {
    routeKey: "GET /api/v1/user/me",
    requestContext: {
      authorizer: { jwt: { claims: { ...claims, ...overrides }, scopes } },
    },
  };
}
const active = {
  accountStatus: { S: "active" },
  authenticatorState: { S: "disabled" },
  createdAt: { S: "2026-11-25" },
  updatedAt: { S: "2026-11-25" },
};
beforeEach(() => {
  vi.stubEnv("POOL_ISSUER", issuer);
  vi.stubEnv("APP_CLIENT_ID", "syntheticclient");
  vi.stubEnv("PROFILES_TABLE", "synthetic-profiles");
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test("reads only the subject from the verified authorizer", async () => {
  const send = vi
    .spyOn(DynamoDBClient.prototype, "send")
    .mockResolvedValue({ Item: active });
  const response = await handler(event());
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toEqual({
    accountStatus: "active",
    createdAt: "2026-11-25",
    updatedAt: "2026-11-25",
  });
  const command = send.mock.calls[0]?.[0] as GetItemCommand;
  expect(command.input).toMatchObject({
    Key: { subject: { S: subject } },
    ConsistentRead: true,
  });
  expect(
    (await handler({ ...event(), rawQueryString: "subject=another-user" }))
      .statusCode,
  ).toBe(400);
  expect(
    (await handler({ ...event(), body: '{"subject":"another-user"}' }))
      .statusCode,
  ).toBe(400);
  expect(send).toHaveBeenCalledTimes(1);
});
test("two accounts only receive the profile at their own partition key", async () => {
  const other = "b0000000-0000-4000-8000-000000000002";
  const subjects = new Map([
    [subject, "2026-11-24"],
    [other, "2026-11-25"],
  ]);
  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
    async (command) => {
      const key = (command as GetItemCommand).input.Key?.subject?.S;
      return {
        Item:
          key && subjects.has(key)
            ? {
                ...active,
                createdAt: { S: subjects.get(key) },
                privateValue: { S: "hidden" },
              }
            : undefined,
      };
    },
  );
  for (const [sub, createdAt] of subjects) {
    const response = await handler(event({ sub }));
    expect(response.statusCode).toBe(200);
    expect(JSON.parse(response.body)).toEqual({
      accountStatus: "active",
      createdAt,
      updatedAt: "2026-11-25",
    });
  }
});

test("rejects invalid authorizer context before storage access", async () => {
  const send = vi.spyOn(DynamoDBClient.prototype, "send");
  for (const invalid of [
    { exp: "0" },
    { exp: "invalid" },
    { token_use: "id" },
    { iss: "other" },
    { client_id: "other" },
    { sub: "" },
  ])
    expect((await handler(event(invalid))).statusCode).toBe(401);
  expect((await handler({ routeKey: "GET /api/v1/user/me" })).statusCode).toBe(
    401,
  );
  expect((await handler(event({}, ["openid"]))).statusCode).toBe(403);
  expect(send).not.toHaveBeenCalled();
});
test("denies missing, inactive and authenticator-protected accounts", async () => {
  const send = vi.spyOn(DynamoDBClient.prototype, "send");
  for (const Item of [
    undefined,
    {},
    { ...active, accountStatus: { S: "deleting" } },
    { ...active, authenticatorState: { S: "enrolled" } },
    { ...active, authenticatorState: {} },
  ]) {
    send.mockResolvedValueOnce({ Item });
    expect((await handler(event())).statusCode).toBe(403);
  }
  send.mockRejectedValueOnce(new Error("storage error"));
  expect((await handler(event())).statusCode).toBe(503);
});

test("enforces matching step-up grant when authenticator is enrolled", async () => {
  vi.stubEnv("DEVICE_ACCESS_TABLE", "synthetic-access");
  const send = vi.spyOn(DynamoDBClient.prototype, "send");
  const enrolled = {
    ...active,
    authenticatorState: { S: "enrolled" },
    authenticatorGeneration: { N: "2" },
  };
  const future = String(Math.floor(Date.now() / 1000) + 300);

  // Account token alone without step-up grant is rejected.
  send
    .mockResolvedValueOnce({ Item: enrolled })
    .mockResolvedValueOnce({ Item: undefined });
  const denied = await handler(event());
  expect(denied.statusCode).toBe(403);
  expect(JSON.parse(denied.body)).toEqual({ error: "authenticator_required" });

  // Stale generation or expired grant is rejected.
  send.mockResolvedValueOnce({ Item: enrolled }).mockResolvedValueOnce({
    Item: { generation: { N: "1" }, expiresAt: { N: future } },
  });
  expect((await handler(event())).statusCode).toBe(403);

  send.mockResolvedValueOnce({ Item: enrolled }).mockResolvedValueOnce({
    Item: { generation: { N: "2" }, expiresAt: { N: "1" } },
  });
  expect((await handler(event())).statusCode).toBe(403);

  // Valid step-up grant succeeds.
  send.mockResolvedValueOnce({ Item: enrolled }).mockResolvedValueOnce({
    Item: { generation: { N: "2" }, expiresAt: { N: future } },
  });
  expect((await handler(event())).statusCode).toBe(200);

  // Enrolled account in new_browser mode does not require a step-up grant on /user/me.
  send.mockResolvedValueOnce({
    Item: { ...enrolled, authenticatorMode: { S: "new_browser" } },
  });
  expect((await handler(event())).statusCode).toBe(200);
});

test("confirmation initializes once and cannot reset an enrolled or deleted account", async () => {
  const { handler: confirm } = await import("./src/handlers/confirm-profile");
  const { ConditionalCheckFailedException } =
    await import("@aws-sdk/client-dynamodb");
  const send = vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({});
  const confirmed = {
    triggerSource: "PostConfirmation_ConfirmSignUp",
    request: { userAttributes: { sub: subject, email_verified: "true" } },
  };
  await expect(confirm(confirmed)).resolves.toEqual(confirmed);
  expect(send.mock.calls[0]?.[0].input).toMatchObject({
    ConditionExpression: "attribute_not_exists(#subject)",
    Item: { subject: { S: subject }, authenticatorState: { S: "disabled" } },
  });
  send.mockRejectedValueOnce(
    new ConditionalCheckFailedException({ $metadata: {}, message: "existing" }),
  );
  await expect(confirm(confirmed)).resolves.toEqual(confirmed);
  await confirm({
    ...confirmed,
    triggerSource: "PostConfirmation_ConfirmForgotPassword",
  });
  await expect(
    confirm({
      ...confirmed,
      request: { userAttributes: { sub: subject, email_verified: "false" } },
    }),
  ).rejects.toThrow();
  expect(send).toHaveBeenCalledTimes(2);
});

test("accepts MOBILE_CLIENT_ID tokens only when MOBILE_CLIENT_ID is configured", async () => {
  vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({ Item: active });
  const denied = await handler(event({ client_id: "mobileclient" }));
  expect(denied.statusCode).toBe(401);

  vi.stubEnv("MOBILE_CLIENT_ID", "mobileclient");
  const allowed = await handler(event({ client_id: "mobileclient" }));
  expect(allowed.statusCode).toBe(200);
});

test("returns stored marketingEmailsEnabled preference when present", async () => {
  vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({
    Item: { ...active, marketingEmailsEnabled: { BOOL: false } },
  });
  const response = await handler(event());
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toMatchObject({
    accountStatus: "active",
    marketingEmailsEnabled: false,
  });
});
