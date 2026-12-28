import {
  AdminGetUserCommand,
  CognitoIdentityProviderClient,
} from "@aws-sdk/client-cognito-identity-provider";
import {
  ConditionalCheckFailedException,
  DeleteItemCommand,
  DynamoDBClient,
} from "@aws-sdk/client-dynamodb";
import { SESv2Client, SendEmailCommand } from "@aws-sdk/client-sesv2";
import { afterEach, expect, test, vi } from "vitest";
import {
  handler as emailSender,
  verificationMessage,
} from "./src/handlers/auth-email-message";
import { sendBrowserSecurityEmail } from "./src/handlers/security-email";
import { deviceActivity } from "./src/handlers/device-activity";
import { handler as emailAuthHandler } from "./src/handlers/email-auth";
import { clientSourceIp, hasValidOriginProxySecret } from "./src/handlers/gateway";
import { handler as profileHandler } from "./src/handlers/profile";
import { handler as shareLinkHandler } from "./src/handlers/share-link";
import { handler as vaultHandler } from "./src/handlers/vault";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test("verification message renders OTP without treating it as a password reset", () => {
  const result = verificationMessage(
    "CustomEmailSender_Authentication",
    "123456",
  );
  expect(result.html).toContain("123456");
  expect(result.html).toContain("15 minutes");
  expect(result.title).toContain("PassLuma");
  expect(
    verificationMessage("CustomEmailSender_SignUp", "654321").html,
  ).not.toContain("15 minutes");
  expect(
    verificationMessage("CustomEmailSender_AdminCreateUser", "<temp>", "<user>")
      .html,
  ).toContain("&lt;temp&gt;");
});

test("activity accepts gateway IPv4 and IPv6 but ignores forwarded headers", () => {
  for (const sourceIp of ["203.0.113.10", "2001:db8::1"]) {
    expect(
      deviceActivity({ requestContext: { http: { sourceIp } } }, 1)
        .lastSessionIp?.S,
    ).toBe(sourceIp);
  }
  expect(
    deviceActivity({ headers: { "x-forwarded-for": "203.0.113.10" } }, 1)
      .lastSessionIp,
  ).toBeUndefined();
  expect(
    deviceActivity({ requestContext: { http: { sourceIp: "<script>" } } }, 1)
      .lastSessionIp,
  ).toBeUndefined();
});

test("security notice uses verified account destination and server IP; failures are contained", async () => {
  vi.stubEnv("SECURITY_EMAIL_FROM", "no-reply@example.test");
  vi.stubEnv("USER_POOL_ID", "synthetic-pool");
  const lookup = vi
    .spyOn(CognitoIdentityProviderClient.prototype, "send")
    .mockResolvedValue({
      Enabled: true,
      UserAttributes: [
        { Name: "email", Value: "owner@example.test" },
        { Name: "email_verified", Value: "true" },
      ],
    } as never);
  const send = vi
    .spyOn(SESv2Client.prototype, "send")
    .mockResolvedValue({} as never);
  await sendBrowserSecurityEmail(
    {
      requestContext: { http: { sourceIp: "203.0.113.10" } },
      headers: { "user-agent": "Macintosh" },
    },
    "owner-subject",
    true,
  );
  expect(lookup.mock.calls[0]?.[0]).toBeInstanceOf(AdminGetUserCommand);
  const command = send.mock.calls[0]?.[0] as SendEmailCommand;
  expect(command.input.Destination?.ToAddresses).toEqual([
    "owner@example.test",
  ]);
  expect(command.input.Content?.Simple?.Body?.Text?.Data).toContain(
    "203.0.113.10",
  );
  expect(command.input.Content?.Simple?.Body?.Text?.Data).toContain(
    "Account & devices",
  );
  expect(command.input.Content?.Simple?.Body?.Text?.Data).toContain("Account & devices");
  expect(command.input.Content?.Simple?.Subject?.Data).toContain("recovered");
  const message = command.input.Content?.Simple;
  const [logo] = message?.Attachments ?? [];
  expect(logo?.ContentDisposition).toBe("INLINE");
  expect(logo?.ContentType).toBe("image/png");
  expect(message?.Body?.Html?.Data).toContain(`src="cid:${logo?.ContentId}"`);
  expect(message?.Body?.Html?.Data).toContain("PassLuma Support");
  vi.spyOn(console, "error").mockImplementation(() => { });
  send.mockRejectedValueOnce(new Error("offline") as never);
  await expect(
    sendBrowserSecurityEmail({}, "owner-subject", false),
  ).resolves.toBeUndefined();
  lookup.mockResolvedValueOnce({
    UserAttributes: [{ Name: "email", Value: "unverified@example.test" }],
  } as never);
  await sendBrowserSecurityEmail({}, "owner-subject", false);
  expect(send).toHaveBeenCalledTimes(2);
});

test("encrypted Cognito sender rejects corrupt ciphertext and a foreign pool without sending", async () => {
  vi.stubEnv("SECURITY_EMAIL_FROM", "no-reply@example.test");
  vi.stubEnv("USER_POOL_ID", "synthetic-pool");
  vi.stubEnv(
    "AUTH_EMAIL_KMS_KEY",
    "arn:aws:kms:ap-south-1:123456789012:key/synthetic",
  );
  const send = vi
    .spyOn(SESv2Client.prototype, "send")
    .mockResolvedValue({} as never);
  const event = {
    userPoolId: "synthetic-pool",
    triggerSource: "CustomEmailSender_Authentication",
    request: {
      code: "invalid-ciphertext",
      userAttributes: { email: "owner@example.test" },
    },
  };
  await expect(emailSender(event)).rejects.toThrow();
  expect(send).not.toHaveBeenCalled();
  await expect(
    emailSender({ ...event, userPoolId: "another-pool" }),
  ).rejects.toThrow("configuration unavailable");
});

test("encrypted Cognito sender rejects direct Cognito calls missing an email-auth ticket", async () => {
  vi.stubEnv("SECURITY_EMAIL_FROM", "no-reply@example.test");
  vi.stubEnv("USER_POOL_ID", "synthetic-pool");
  vi.stubEnv(
    "AUTH_EMAIL_KMS_KEY",
    "arn:aws:kms:ap-south-1:123456789012:key/synthetic",
  );
  vi.stubEnv("DEVICE_ACCESS_TABLE", "synthetic-access");
  const dbSend = vi
    .spyOn(DynamoDBClient.prototype, "send")
    .mockRejectedValueOnce(
      new ConditionalCheckFailedException({
        $metadata: {},
        message: "Missing ticket",
      }),
    );
  const sesSend = vi
    .spyOn(SESv2Client.prototype, "send")
    .mockResolvedValue({} as never);

  await expect(
    emailSender({
      userPoolId: "synthetic-pool",
      triggerSource: "CustomEmailSender_Authentication",
      request: {
        code: "invalid-ciphertext",
        userAttributes: { email: "Owner@Example.Test" },
      },
    }),
  ).rejects.toThrow("Email verification must start through PassLuma");

  const del = dbSend.mock.calls[0]?.[0] as DeleteItemCommand;
  expect(del).toBeInstanceOf(DeleteItemCommand);
  expect(del.input.TableName).toBe("synthetic-access");
  expect(del.input.Key?.subject?.S).toMatch(/^auth#send#/);
  expect(del.input.Key?.recordId?.S).toBe("ticket");
  expect(sesSend).not.toHaveBeenCalled();
});

test("encrypted Cognito sender rejects unsupported triggers such as ForgotPassword and UpdateUserAttribute", async () => {
  vi.stubEnv("SECURITY_EMAIL_FROM", "no-reply@example.test");
  vi.stubEnv("USER_POOL_ID", "synthetic-pool");
  vi.stubEnv(
    "AUTH_EMAIL_KMS_KEY",
    "arn:aws:kms:ap-south-1:123456789012:key/synthetic",
  );
  vi.stubEnv("DEVICE_ACCESS_TABLE", "synthetic-access");
  const dbSend = vi.spyOn(DynamoDBClient.prototype, "send");
  const sesSend = vi.spyOn(SESv2Client.prototype, "send");

  for (const triggerSource of [
    "CustomEmailSender_ForgotPassword",
    "CustomEmailSender_UpdateUserAttribute",
    "CustomEmailSender_VerifyUserAttribute",
  ]) {
    await expect(
      emailSender({
        userPoolId: "synthetic-pool",
        triggerSource,
        request: {
          code: "invalid-ciphertext",
          userAttributes: { email: "owner@example.test" },
        },
      }),
    ).rejects.toThrow("Unsupported Cognito email trigger");
  }
  expect(dbSend).not.toHaveBeenCalled();
  expect(sesSend).not.toHaveBeenCalled();
});

test("Cloudflare origin secret gates CF-Connecting-IP and rejects direct-to-origin HTTP requests", async () => {
  const cfSpoofed = {
    routeKey: "GET /share",
    headers: { "cf-connecting-ip": "198.51.100.7" },
    requestContext: { http: { sourceIp: "203.0.113.99" } },
  };
  // Without CLOUDFLARE_ORIGIN_SECRET, cf-connecting-ip is ignored and direct requests pass.
  expect(hasValidOriginProxySecret(cfSpoofed)).toBe(true);
  expect(clientSourceIp(cfSpoofed)).toBe("203.0.113.99");
  expect(deviceActivity(cfSpoofed, 1).lastSessionIp?.S).toBe("203.0.113.99");

  vi.stubEnv("CLOUDFLARE_ORIGIN_SECRET", "top-secret-origin-token");
  expect(hasValidOriginProxySecret(cfSpoofed)).toBe(false);
  expect(clientSourceIp(cfSpoofed)).toBe("203.0.113.99");

  const wrongSecret = {
    ...cfSpoofed,
    headers: {
      ...cfSpoofed.headers,
      "x-passluma-origin-secret": "wrong-secret",
    },
  };
  expect(hasValidOriginProxySecret(wrongSecret)).toBe(false);
  expect((await shareLinkHandler(wrongSecret)).statusCode).toBe(403);
  expect((await emailAuthHandler(wrongSecret)).statusCode).toBe(403);
  expect((await profileHandler(wrongSecret)).statusCode).toBe(403);
  expect((await vaultHandler(wrongSecret)).statusCode).toBe(403);

  const verifiedProxy = {
    ...cfSpoofed,
    headers: {
      ...cfSpoofed.headers,
      "X-PassLuma-Origin-Secret": "top-secret-origin-token",
    },
  };
  expect(hasValidOriginProxySecret(verifiedProxy)).toBe(true);
  expect(clientSourceIp(verifiedProxy)).toBe("198.51.100.7");
  expect(deviceActivity(verifiedProxy, 1).lastSessionIp?.S).toBe(
    "198.51.100.7",
  );
  expect((await shareLinkHandler(verifiedProxy)).statusCode).toBe(200);
});
