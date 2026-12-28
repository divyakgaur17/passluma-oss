import { createHash } from "node:crypto";
import {
  AdminGetUserCommand,
  CodeDeliveryFailureException,
  CodeMismatchException,
  CognitoIdentityProviderClient,
  ConfirmSignUpCommand,
  InitiateAuthCommand,
  InvalidParameterException,
  ResendConfirmationCodeCommand,
  RespondToAuthChallengeCommand,
  SignUpCommand,
  UserNotFoundException,
  UsernameExistsException,
} from "@aws-sdk/client-cognito-identity-provider";
import {
  ConditionalCheckFailedException,
  DeleteItemCommand,
  DynamoDBClient,
  GetItemCommand,
  PutItemCommand,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/email-auth";

function request(
  body: unknown,
  routeKey = "POST /api/v1/auth/email/start",
  sourceIp = "203.0.113.10",
) {
  return {
    routeKey,
    body: typeof body === "string" ? body : JSON.stringify(body),
    requestContext: { http: { sourceIp } },
  };
}

beforeEach(() => {
  vi.stubEnv("USER_POOL_ID", "ap-south-1_Synthetic");
  vi.stubEnv("APP_CLIENT_ID", "syntheticclient");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "synthetic-access");
  vi.stubEnv("ALLOW_UNVERIFIED_EMAIL_AUTH", "true");
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test("creates an unconfirmed account via SignUp with uniform non-enumerating response", async () => {
  const dbSend = vi
    .spyOn(DynamoDBClient.prototype, "send")
    .mockResolvedValue({} as never);
  const cognitoSend = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockRejectedValueOnce(
      new UserNotFoundException({
        $metadata: {},
        message: "User does not exist.",
      }),
    )
    .mockResolvedValueOnce({ UserConfirmed: false } as never);

  const response = await handler(request({ email: "  NewUser@Example.com  " }));
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toMatchObject({
    email: "newuser@example.com",
    codeSent: true,
    challengeToken: expect.stringMatching(/^[\w-]{43}$/),
  });

  const rateUpdate = dbSend.mock.calls[1]?.[0] as UpdateItemCommand;
  expect(rateUpdate.input.Key?.subject?.S).toMatch(/^rate#email#/);
  const ticketPut = dbSend.mock.calls[2]?.[0] as PutItemCommand;
  expect(ticketPut).toBeInstanceOf(PutItemCommand);
  expect(ticketPut.input.Item?.subject?.S).toMatch(/^auth#send#/);
  expect(ticketPut.input.Item?.recordId?.S).toBe("ticket");
  const pendingPut = dbSend.mock.calls[3]?.[0] as PutItemCommand;
  expect(pendingPut).toBeInstanceOf(PutItemCommand);
  expect(pendingPut.input.Item?.flow?.S).toBe("register");

  expect(cognitoSend.mock.calls[0]?.[0]).toBeInstanceOf(AdminGetUserCommand);
  const signUp = cognitoSend.mock.calls[1]?.[0] as SignUpCommand;
  expect(signUp).toBeInstanceOf(SignUpCommand);
  expect(signUp.input).toEqual({
    ClientId: "syntheticclient",
    Username: "newuser@example.com",
    UserAttributes: [{ Name: "email", Value: "newuser@example.com" }],
  });
});

test("resends confirmation code for UNCONFIRMED users with identical response shape", async () => {
  vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({} as never);
  const cognitoSend = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockResolvedValueOnce({
      Enabled: true,
      UserStatus: "UNCONFIRMED",
      UserAttributes: [{ Name: "email", Value: "pending@example.com" }],
    } as never)
    .mockResolvedValueOnce({} as never);

  const response = await handler(request({ email: "pending@example.com" }));
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toMatchObject({
    email: "pending@example.com",
    codeSent: true,
    challengeToken: expect.stringMatching(/^[\w-]{43}$/),
  });
  expect(cognitoSend.mock.calls[1]?.[0]).toBeInstanceOf(
    ResendConfirmationCodeCommand,
  );
});

test("initiates EMAIL_OTP for CONFIRMED users and keeps Cognito session server-side", async () => {
  const dbSend = vi
    .spyOn(DynamoDBClient.prototype, "send")
    .mockResolvedValue({} as never);
  const cognitoSend = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockResolvedValueOnce({
      Enabled: true,
      UserStatus: "CONFIRMED",
      UserAttributes: [{ Name: "email", Value: "existing@example.com" }],
    } as never)
    .mockResolvedValueOnce({
      ChallengeName: "EMAIL_OTP",
      Session: "cognito-session-123",
    } as never);

  const response = await handler(request({ email: "existing@example.com" }));
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toMatchObject({
    email: "existing@example.com",
    codeSent: true,
    challengeToken: expect.stringMatching(/^[\w-]{43}$/),
  });
  const ticketPut = dbSend.mock.calls[2]?.[0] as PutItemCommand;
  expect(ticketPut.input.Item?.subject?.S).toMatch(/^auth#send#/);
  const pendingPut = dbSend.mock.calls[3]?.[0] as PutItemCommand;
  expect(pendingPut.input.Item?.flow?.S).toBe("signin");
  expect(pendingPut.input.Item?.cognitoSession?.S).toBe("cognito-session-123");
  const init = cognitoSend.mock.calls[1]?.[0] as InitiateAuthCommand;
  expect(init).toBeInstanceOf(InitiateAuthCommand);
  expect(init.input.AuthFlow).toBe("USER_AUTH");
});

test("handles concurrent SignUp race via UsernameExistsException fallback", async () => {
  vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({} as never);
  const cognitoSend = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockRejectedValueOnce(
      new UserNotFoundException({
        $metadata: {},
        message: "User does not exist.",
      }),
    )
    .mockRejectedValueOnce(
      new UsernameExistsException({ $metadata: {}, message: "Exists" }),
    )
    .mockResolvedValueOnce({
      Enabled: true,
      UserStatus: "UNCONFIRMED",
      UserAttributes: [{ Name: "email", Value: "race@example.com" }],
    } as never)
    .mockResolvedValueOnce({} as never);

  const response = await handler(request({ email: "race@example.com" }));
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toMatchObject({
    email: "race@example.com",
    codeSent: true,
    challengeToken: expect.stringMatching(/^[\w-]{43}$/),
  });
  expect(cognitoSend.mock.calls[3]?.[0]).toBeInstanceOf(
    ResendConfirmationCodeCommand,
  );
});

test("blocks OTP sending on disabled accounts while keeping uniform pre-auth response", async () => {
  vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({} as never);
  const cognitoSend = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockResolvedValueOnce({
      Enabled: false,
      UserStatus: "CONFIRMED",
    } as never);

  const response = await handler(request({ email: "deleting@example.com" }));
  expect(response.statusCode).toBe(200);
  expect(JSON.parse(response.body)).toMatchObject({
    email: "deleting@example.com",
    codeSent: true,
    challengeToken: expect.stringMatching(/^[\w-]{43}$/),
  });
  expect(cognitoSend).toHaveBeenCalledTimes(1);
});

test("enforces Turnstile verification when TURNSTILE_SECRET_KEY is configured", async () => {
  vi.stubEnv("TURNSTILE_SECRET_KEY", "turnstile-secret-test");
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send");
  const fetchMock = vi
    .fn()
    .mockResolvedValueOnce(Response.json({ success: false }))
    .mockResolvedValueOnce(Response.json({ success: true }));
  vi.stubGlobal("fetch", fetchMock);

  // Missing token fails fast with 403 and 0 DynamoDB/fetch calls.
  const missing = await handler(request({ email: "bot@example.com" }));
  expect(missing.statusCode).toBe(403);
  expect(JSON.parse(missing.body)).toEqual({
    error: "human_verification_required",
  });
  expect(dbSend).not.toHaveBeenCalled();

  // SEC-9: Per-IP rate limit runs BEFORE outbound Turnstile fetch; when throttled,
  // Turnstile siteverify is never called.
  dbSend.mockRejectedValueOnce(
    new ConditionalCheckFailedException({ $metadata: {}, message: "Limit" }),
  );
  const ipLimited = await handler(
    request({ email: "bot@example.com", turnstileToken: "flood-token" }),
  );
  expect(ipLimited.statusCode).toBe(429);
  expect(fetchMock).not.toHaveBeenCalled();

  dbSend.mockResolvedValue({} as never);
  const failed = await handler(
    request({ email: "bot@example.com", turnstileToken: "bad-token" }),
  );
  expect(failed.statusCode).toBe(403);
  expect(JSON.parse(failed.body)).toEqual({
    error: "human_verification_required",
  });
  // Per-email rate limit must NOT be consumed on failed Turnstile check.
  expect(
    dbSend.mock.calls.some(
      (call) =>
        call[0] instanceof UpdateItemCommand &&
        call[0].input.Key?.subject?.S?.startsWith("rate#email#"),
    ),
  ).toBe(false);
  vi.spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockRejectedValueOnce(
      new UserNotFoundException({ $metadata: {}, message: "None" }),
    )
    .mockResolvedValueOnce({ UserConfirmed: false } as never);
  const ok = await handler(
    request({ email: "human@example.com", turnstileToken: "good-token" }),
  );
  expect(ok.statusCode).toBe(200);
  expect(JSON.parse(ok.body)).toMatchObject({
    email: "human@example.com",
    codeSent: true,
    challengeToken: expect.stringMatching(/^[\w-]{43}$/),
  });
});

test("fails closed when TURNSTILE_SECRET_KEY is unset without opt-in and checks TURNSTILE_EXPECTED_HOSTNAME", async () => {
  vi.stubEnv("ALLOW_UNVERIFIED_EMAIL_AUTH", "");
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send");
  const unconfigured = await handler(request({ email: "user@example.com" }));
  expect(unconfigured.statusCode).toBe(503);
  expect(dbSend).not.toHaveBeenCalled();

  vi.stubEnv("TURNSTILE_SECRET_KEY", "turnstile-secret-test");
  vi.stubEnv("TURNSTILE_EXPECTED_HOSTNAME", "passluma.example");
  dbSend.mockResolvedValue({} as never);
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValueOnce(
      Response.json({ success: true, hostname: "evil.example" }),
    ),
  );
  const wrongHost = await handler(
    request({ email: "user@example.com", turnstileToken: "tok" }),
  );
  expect(wrongHost.statusCode).toBe(403);
  expect(JSON.parse(wrongHost.body)).toEqual({
    error: "human_verification_required",
  });
});

test("enforces DynamoDB rate limiting before calling Cognito", async () => {
  vi.spyOn(DynamoDBClient.prototype, "send")
    .mockResolvedValueOnce({} as never)
    .mockRejectedValueOnce(
      new ConditionalCheckFailedException({ $metadata: {}, message: "Limit" }),
    );
  const cognitoSend = vi.spyOn(CognitoIdentityProviderClient.prototype, "send");

  const response = await handler(request({ email: "spam@example.com" }));
  expect(response.statusCode).toBe(429);
  expect(JSON.parse(response.body)).toEqual({ error: "rate_limited" });
  expect(cognitoSend).not.toHaveBeenCalled();
});

test("maps SES code delivery rejection to 502 code_delivery_failed", async () => {
  vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({} as never);
  vi.spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockRejectedValueOnce(
      new UserNotFoundException({
        $metadata: {},
        message: "User does not exist.",
      }),
    )
    .mockRejectedValueOnce(
      new CodeDeliveryFailureException({
        $metadata: {},
        message: "SES rejected",
      }),
    );

  const first = await handler(request({ email: "unverified@example.com" }));
  expect(first.statusCode).toBe(502);
  expect(JSON.parse(first.body)).toEqual({ error: "code_delivery_failed" });

  vi.spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockRejectedValueOnce(
      new UserNotFoundException({
        $metadata: {},
        message: "User does not exist.",
      }),
    )
    .mockRejectedValueOnce(
      new InvalidParameterException({
        $metadata: {},
        message: "Email address not verified",
      }),
    );

  const second = await handler(request({ email: "unverified@example.com" }));
  expect(second.statusCode).toBe(502);
  expect(JSON.parse(second.body)).toEqual({ error: "code_delivery_failed" });
});

test("verifies register and signin OTP codes server-side via POST /api/v1/auth/email/verify", async () => {
  const future = String(Math.floor(Date.now() / 1000) + 600);
  const challengeToken = "a".repeat(43);
  const challengeHash = createHash("sha256")
    .update(challengeToken)
    .digest("base64url");
  const dbSend = vi
    .spyOn(DynamoDBClient.prototype, "send")
    .mockImplementation((async (cmd: unknown) => {
      if (cmd instanceof GetItemCommand) {
        return {
          Item: {
            flow: { S: "register" },
            canonicalEmail: { S: "new@example.com" },
            challengeHash: { S: challengeHash },
            expiresAt: { N: future },
          },
        };
      }
      return {};
    }) as never);
  const cognitoSend = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockResolvedValueOnce({ Session: "confirm-session-1" } as never)
    .mockResolvedValueOnce({
      AuthenticationResult: {
        IdToken: "id-1",
        AccessToken: "access-1",
        RefreshToken: "refresh-1",
        ExpiresIn: 900,
      },
    } as never);

  // Missing or wrong challengeToken must fail without calling Cognito or consuming per-email rate limit.
  const wrongTok = await handler(
    request(
      { email: "new@example.com", code: "123456", challengeToken: "b".repeat(43) },
      "POST /api/v1/auth/email/verify",
    ),
  );
  expect(wrongTok.statusCode).toBe(400);
  expect(JSON.parse(wrongTok.body)).toEqual({ error: "invalid_code" });
  expect(cognitoSend).not.toHaveBeenCalled();
  expect(
    dbSend.mock.calls.some(
      (call) =>
        call[0] instanceof UpdateItemCommand &&
        call[0].input.Key?.subject?.S?.startsWith("rate#verify-email#"),
    ),
  ).toBe(false);

  const regVerify = await handler(
    request(
      { email: "new@example.com", code: "123456", challengeToken },
      "POST /api/v1/auth/email/verify",
    ),
  );
  expect(regVerify.statusCode).toBe(200);
  expect(JSON.parse(regVerify.body)).toMatchObject({
    email: "new@example.com",
    authenticationResult: { AccessToken: "access-1" },
  });
  expect(cognitoSend.mock.calls[0]?.[0]).toBeInstanceOf(ConfirmSignUpCommand);
  expect(cognitoSend.mock.calls[1]?.[0]).toBeInstanceOf(InitiateAuthCommand);
  expect(
    dbSend.mock.calls.some((call) => call[0] instanceof DeleteItemCommand),
  ).toBe(true);

  dbSend.mockImplementation((async (cmd: unknown) => {
    if (cmd instanceof GetItemCommand) {
      return {
        Item: {
          flow: { S: "signin" },
          canonicalEmail: { S: "user@example.com" },
          cognitoSession: { S: "otp-sess-99" },
          challengeHash: { S: challengeHash },
          expiresAt: { N: future },
        },
      };
    }
    return {};
  }) as never);
  cognitoSend
    .mockReset()
    .mockRejectedValueOnce(
      new CodeMismatchException({ $metadata: {}, message: "Mismatch" }),
    )
    .mockResolvedValueOnce({
      AuthenticationResult: {
        AccessToken: "access-2",
        IdToken: "id-2",
        RefreshToken: "refresh-2",
        ExpiresIn: 900,
      },
    } as never);

  const badCode = await handler(
    request(
      { email: "user@example.com", code: "000000", challengeToken },
      "POST /api/v1/auth/email/verify",
    ),
  );
  expect(badCode.statusCode).toBe(400);
  expect(JSON.parse(badCode.body)).toEqual({ error: "invalid_code" });

  const okSignIn = await handler(
    request(
      { email: "user@example.com", code: "654321", challengeToken },
      "POST /api/v1/auth/email/verify",
    ),
  );
  expect(okSignIn.statusCode).toBe(200);
  expect(cognitoSend.mock.calls[1]?.[0]).toBeInstanceOf(
    RespondToAuthChallengeCommand,
  );

  // Disabled account dummy challenge returns uniform invalid_code without calling Cognito.
  cognitoSend.mockReset();
  dbSend.mockImplementation((async (cmd: unknown) => {
    if (cmd instanceof GetItemCommand) {
      return {
        Item: {
          flow: { S: "disabled" },
          canonicalEmail: { S: "disabled@example.com" },
          challengeHash: { S: challengeHash },
          expiresAt: { N: future },
        },
      };
    }
    return {};
  }) as never);
  const disabledVerify = await handler(
    request(
      { email: "disabled@example.com", code: "123456", challengeToken },
      "POST /api/v1/auth/email/verify",
    ),
  );
  expect(disabledVerify.statusCode).toBe(400);
  expect(JSON.parse(disabledVerify.body)).toEqual({ error: "invalid_code" });
  expect(cognitoSend).not.toHaveBeenCalled();
});

test("rejects client=mobile on unattested Turnstile fallback in production (SEC-2)", async () => {
  vi.stubEnv("MOBILE_APP_CLIENT_ID", "mobileclient123");
  vi.stubEnv("TURNSTILE_SECRET_KEY", "cf-secret");
  vi.stubEnv("TURNSTILE_EXPECTED_HOSTNAME", "passluma.com");
  vi.stubEnv("ALLOW_UNVERIFIED_EMAIL_AUTH", "false");

  const fetchMock = vi.fn().mockResolvedValueOnce(
    Response.json({ success: true, hostname: "passluma.com" }),
  );
  vi.stubGlobal("fetch", fetchMock);
  vi.spyOn(DynamoDBClient.prototype, "send").mockResolvedValue({} as never);
  const cognitoSend = vi.spyOn(CognitoIdentityProviderClient.prototype, "send");

  const response = await handler(
    request({
      email: "android@example.com",
      turnstileToken: "cf-valid-token",
      client: "mobile",
    }),
  );
  expect(response.statusCode).toBe(403);
  expect(JSON.parse(response.body)).toEqual({
    error: "human_verification_required",
  });
  // Rejected before calling Turnstile or Cognito
  expect(fetchMock).not.toHaveBeenCalled();
  expect(cognitoSend).not.toHaveBeenCalled();

  const badClient = await handler(
    request({
      email: "android@example.com",
      turnstileToken: "cf-valid-token",
      client: "invalid",
    }),
  );
  expect(badClient.statusCode).toBe(400);
});
