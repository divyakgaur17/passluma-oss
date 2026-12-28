import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  AdminGetUserCommand,
  CodeDeliveryFailureException,
  CodeMismatchException,
  CognitoIdentityProviderClient,
  ConfirmSignUpCommand,
  ExpiredCodeException,
  InitiateAuthCommand,
  InvalidParameterException,
  LimitExceededException,
  NotAuthorizedException,
  ResendConfirmationCodeCommand,
  RespondToAuthChallengeCommand,
  SignUpCommand,
  TooManyRequestsException,
  UserNotConfirmedException,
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
import {
  clientSourceIp,
  hasValidOriginProxySecret,
  parseJsonBody,
  reply,
  type GatewayEvent,
} from "./gateway.js";
import {
  verifyAppleAssertion,
  verifyAppleAttestation,
  verifyPlayIntegrityToken,
} from "./app-attest.js";

const challengeRoute = "POST /api/v1/auth/email/challenge";
const startRoute = "POST /api/v1/auth/email/start";
const verifyRoute = "POST /api/v1/auth/email/verify";
const windowSeconds = 600;
const maxAttemptsPerEmail = 6;
const maxAttemptsPerIp = 30;
const maxVerifyPerEmail = 10;
const maxVerifyPerIp = 40;
const challengeTtlSeconds = 900;
const attestChallengeTtlSeconds = 120;
const sendTicketTtlSeconds = 60;
const cognito = new CognitoIdentityProviderClient({});
const db = new DynamoDBClient({});

function normalizeEmail(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim().toLowerCase();
  if (
    trimmed.length < 3 ||
    trimmed.length > 254 ||
    !/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(trimmed)
  ) {
    return null;
  }
  const [local, domain] = trimmed.split("@");
  if (
    !local ||
    !domain ||
    local.length > 64 ||
    domain.startsWith(".") ||
    domain.endsWith(".")
  ) {
    return null;
  }
  return trimmed;
}

function hashValue(value: string) {
  return createHash("sha256").update(value).digest("base64url");
}

function hashesMatch(left: string, right: string): boolean {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function pendingAuthKey(emailHash: string) {
  return {
    subject: { S: "auth#email#" + emailHash },
    recordId: { S: "pending" },
  };
}

function attestChallengeKey(challenge: string) {
  return {
    subject: { S: "auth#attest#" + hashValue(challenge) },
    recordId: { S: "challenge" },
  };
}

function appAttestDeviceKey(keyId: string) {
  return {
    subject: { S: "auth#appattest#" + hashValue(keyId) },
    recordId: { S: "key" },
  };
}

async function consumeAttestChallenge(
  accessTable: string,
  challenge: string,
  now: number,
): Promise<boolean> {
  if (!/^[\w-]{32,128}$/.test(challenge)) return false;
  try {
    await db.send(
      new DeleteItemCommand({
        TableName: accessTable,
        Key: attestChallengeKey(challenge),
        ConditionExpression: "expiresAt > :now",
        ExpressionAttributeValues: { ":now": { N: String(now) } },
      }),
    );
    return true;
  } catch (error) {
    if (error instanceof ConditionalCheckFailedException) return false;
    throw error;
  }
}

async function issueSendTicket(
  accessTable: string,
  email: string,
  now: number,
): Promise<void> {
  const normalized = email.trim().toLowerCase();
  await db.send(
    new PutItemCommand({
      TableName: accessTable,
      Item: {
        subject: { S: "auth#send#" + hashValue(normalized) },
        recordId: { S: "ticket" },
        expiresAt: { N: String(now + sendTicketTtlSeconds) },
      },
    }),
  );
}

async function verifyTurnstile(
  secret: string,
  token: unknown,
  sourceIp: string | undefined,
  expectedHostname?: string,
): Promise<boolean> {
  if (typeof token !== "string") return false;
  const trimmed = token.trim();
  if (!trimmed || trimmed.length > 2048) return false;
  try {
    const response = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          secret,
          response: trimmed,
          ...(sourceIp ? { remoteip: sourceIp } : {}),
        }),
        signal: AbortSignal.timeout(4000),
      },
    );
    if (!response.ok) return false;
    const payload = (await response.json()) as {
      success?: unknown;
      hostname?: unknown;
    };
    if (payload?.success !== true) return false;
    if (
      expectedHostname &&
      (typeof payload.hostname !== "string" ||
        payload.hostname.trim().toLowerCase() !== expectedHostname)
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function takeRateLimitSlot(
  tableName: string,
  subject: string,
  bucket: number,
  limit: number,
  expiresAt: number,
): Promise<boolean> {
  try {
    await db.send(
      new UpdateItemCommand({
        TableName: tableName,
        Key: {
          subject: { S: subject },
          recordId: { S: `window#${bucket}` },
        },
        UpdateExpression:
          "SET #count = if_not_exists(#count, :zero) + :one, expiresAt = :expiresAt",
        ConditionExpression: "attribute_not_exists(#count) OR #count < :limit",
        ExpressionAttributeNames: { "#count": "count" },
        ExpressionAttributeValues: {
          ":zero": { N: "0" },
          ":one": { N: "1" },
          ":limit": { N: String(limit) },
          ":expiresAt": { N: String(expiresAt) },
        },
      }),
    );
    return true;
  } catch (error) {
    if (error instanceof ConditionalCheckFailedException) return false;
    throw error;
  }
}

async function enforceIpRateLimit(
  accessTable: string,
  prefix: string,
  sourceIp: string | undefined,
  maxIp: number,
  now: number,
) {
  if (!sourceIp) return null;
  const bucket = Math.floor(now / windowSeconds);
  const expiresAt = (bucket + 1) * windowSeconds + 60;
  const ipAllowed = await takeRateLimitSlot(
    accessTable,
    `${prefix}ip#${hashValue(sourceIp)}`,
    bucket,
    maxIp,
    expiresAt,
  );
  if (!ipAllowed) return reply(429, { error: "rate_limited" });
  return null;
}

async function enforceEmailRateLimit(
  accessTable: string,
  prefix: string,
  emailHash: string,
  maxEmail: number,
  now: number,
) {
  const bucket = Math.floor(now / windowSeconds);
  const expiresAt = (bucket + 1) * windowSeconds + 60;
  const emailAllowed = await takeRateLimitSlot(
    accessTable,
    `${prefix}email#${emailHash}`,
    bucket,
    maxEmail,
    expiresAt,
  );
  if (!emailAllowed) return reply(429, { error: "rate_limited" });
  return null;
}

async function findUser(userPoolId: string, email: string) {
  try {
    return await cognito.send(
      new AdminGetUserCommand({ UserPoolId: userPoolId, Username: email }),
    );
  } catch (error) {
    if (error instanceof UserNotFoundException) return null;
    throw error;
  }
}

function mapCognitoError(error: unknown) {
  if (
    error instanceof LimitExceededException ||
    error instanceof TooManyRequestsException
  ) {
    return reply(429, { error: "rate_limited" });
  }
  if (error instanceof CodeMismatchException) {
    return reply(400, { error: "invalid_code" });
  }
  if (error instanceof ExpiredCodeException) {
    return reply(400, { error: "expired_code" });
  }
  if (
    error instanceof CodeDeliveryFailureException ||
    error instanceof InvalidParameterException
  ) {
    return reply(502, { error: "code_delivery_failed" });
  }
  if (
    error instanceof NotAuthorizedException ||
    error instanceof UserNotConfirmedException
  ) {
    return reply(403, { error: "sign_in_unavailable" });
  }
  return reply(503, { error: "unavailable" });
}

export async function handler(event: GatewayEvent) {
  if (!hasValidOriginProxySecret(event)) {
    return reply(403, { error: "forbidden" });
  }
  if (
    event.routeKey !== challengeRoute &&
    event.routeKey !== startRoute &&
    event.routeKey !== verifyRoute
  ) {
    return reply(404, { error: "not_found" });
  }

  const userPoolId = process.env.USER_POOL_ID;
  const clientId = process.env.APP_CLIENT_ID;
  const mobileClientId = process.env.MOBILE_APP_CLIENT_ID?.trim() || clientId;
  const accessTable = process.env.DEVICE_ACCESS_TABLE;
  if (!userPoolId || !clientId || !accessTable) {
    return reply(503, { error: "unavailable" });
  }

  const now = Math.floor(Date.now() / 1000);
  const sourceIp = clientSourceIp(event);

  if (event.routeKey === challengeRoute) {
    const bucket = Math.floor(now / windowSeconds);
    const rateExpiresAt = (bucket + 1) * windowSeconds + 60;
    try {
      if (sourceIp) {
        const ipAllowed = await takeRateLimitSlot(
          accessTable,
          `rate#challenge-ip#${hashValue(sourceIp)}`,
          bucket,
          maxAttemptsPerIp,
          rateExpiresAt,
        );
        if (!ipAllowed) return reply(429, { error: "rate_limited" });
      }
      const challenge = randomBytes(32).toString("base64url");
      await db.send(
        new PutItemCommand({
          TableName: accessTable,
          Item: {
            ...attestChallengeKey(challenge),
            expiresAt: { N: String(now + attestChallengeTtlSeconds) },
          },
        }),
      );
      return reply(200, { challenge });
    } catch (error) {
      console.error(
        JSON.stringify({
          event: "email_auth_challenge_error",
          errorName: error instanceof Error ? error.name : "unknown",
        }),
      );
      return reply(503, { error: "unavailable" });
    }
  }

  if (event.routeKey === verifyRoute) {
    const body = parseJsonBody(event, 1024);
    if (
      !body ||
      Object.keys(body).some(
        (k) => k !== "email" && k !== "code" && k !== "challengeToken",
      )
    ) {
      return reply(400, { error: "invalid_request" });
    }
    const email = normalizeEmail(body.email);
    const code = typeof body.code === "string" ? body.code.trim() : "";
    const challengeToken =
      typeof body.challengeToken === "string" ? body.challengeToken.trim() : "";
    if (!email) return reply(400, { error: "invalid_email" });
    if (
      !/^[A-Za-z0-9]{4,16}$/.test(code) ||
      !/^[\w-]{32,128}$/.test(challengeToken)
    ) {
      return reply(400, { error: "invalid_code" });
    }
    const emailHash = hashValue(email);
    const bucket = Math.floor(now / windowSeconds);
    const rateExpiresAt = (bucket + 1) * windowSeconds + 60;
    try {
      // Enforce per-IP throttling first; only count against the victim email's
      // budget after verifying the challengeToken issued by /start.
      if (sourceIp) {
        const ipAllowed = await takeRateLimitSlot(
          accessTable,
          `rate#verify-ip#${hashValue(sourceIp)}`,
          bucket,
          maxVerifyPerIp,
          rateExpiresAt,
        );
        if (!ipAllowed) return reply(429, { error: "rate_limited" });
      }
    } catch (error) {
      console.error(
        JSON.stringify({
          event: "email_auth_verify_rate_limit_error",
          errorName: error instanceof Error ? error.name : "unknown",
        }),
      );
      return reply(503, { error: "unavailable" });
    }

    try {
      const stored = await db.send(
        new GetItemCommand({
          TableName: accessTable,
          Key: pendingAuthKey(emailHash),
          ConsistentRead: true,
        }),
      );
      const pending = stored.Item;
      const flow = pending?.flow?.S;
      const canonicalEmail = pending?.canonicalEmail?.S;
      const cognitoSession = pending?.cognitoSession?.S;
      const storedChallengeHash = pending?.challengeHash?.S;
      const verifyClientId = pending?.cognitoClientId?.S || clientId;
      const expiresAt = Number(pending?.expiresAt?.N ?? 0);
      if (
        !pending ||
        !(expiresAt > now) ||
        !canonicalEmail ||
        !storedChallengeHash ||
        !hashesMatch(hashValue(challengeToken), storedChallengeHash) ||
        (flow !== "register" && flow !== "signin" && flow !== "disabled")
      ) {
        return reply(400, { error: "invalid_code" });
      }

      const emailAllowed = await takeRateLimitSlot(
        accessTable,
        `rate#verify-email#${emailHash}`,
        bucket,
        maxVerifyPerEmail,
        rateExpiresAt,
      );
      if (!emailAllowed) return reply(429, { error: "rate_limited" });

      if (flow === "disabled") {
        // Uniform error prevents distinguishing disabled accounts from wrong OTPs.
        return reply(400, { error: "invalid_code" });
      }

      let authenticationResult;
      if (flow === "register") {
        const confirmed = await cognito.send(
          new ConfirmSignUpCommand({
            ClientId: verifyClientId,
            Username: canonicalEmail,
            ConfirmationCode: code,
          }),
        );
        const auth = await cognito.send(
          new InitiateAuthCommand({
            ClientId: verifyClientId,
            AuthFlow: "USER_AUTH",
            AuthParameters: {
              USERNAME: canonicalEmail,
              PREFERRED_CHALLENGE: "EMAIL_OTP",
            },
            ...(confirmed.Session ? { Session: confirmed.Session } : {}),
          }),
        );
        authenticationResult = auth.AuthenticationResult;
      } else {
        if (!cognitoSession) {
          return reply(400, { error: "invalid_code" });
        }
        const verified = await cognito.send(
          new RespondToAuthChallengeCommand({
            ClientId: verifyClientId,
            ChallengeName: "EMAIL_OTP",
            Session: cognitoSession,
            ChallengeResponses: {
              USERNAME: canonicalEmail,
              EMAIL_OTP_CODE: code,
            },
          }),
        );
        authenticationResult = verified.AuthenticationResult;
      }

      if (!authenticationResult) {
        return reply(403, { error: "sign_in_unavailable" });
      }
      await db
        .send(
          new DeleteItemCommand({
            TableName: accessTable,
            Key: pendingAuthKey(emailHash),
          }),
        )
        .catch(() => {});
      return reply(200, {
        email: canonicalEmail,
        authenticationResult,
      });
    } catch (error) {
      console.error(
        JSON.stringify({
          event: "email_auth_verify_error",
          errorName: error instanceof Error ? error.name : "unknown",
        }),
      );
      return mapCognitoError(error);
    }
  }

  const body = parseJsonBody(event, 24576);
  if (
    !body ||
    Object.keys(body).some(
      (key) =>
        key !== "email" &&
        key !== "turnstileToken" &&
        key !== "client" &&
        key !== "appAttest" &&
        key !== "playIntegrity",
    )
  ) {
    return reply(400, { error: "invalid_request" });
  }
  if (body.client !== undefined && body.client !== "mobile") {
    return reply(400, { error: "invalid_request" });
  }
  const email = normalizeEmail(body.email);
  if (!email) {
    return reply(400, { error: "invalid_email" });
  }

  let effectiveClientId = clientId;
  const rawAppAttest = body.appAttest;
  const rawPlayIntegrity = body.playIntegrity;

  const checkIpRateLimit = async () => {
    try {
      return await enforceIpRateLimit(
        accessTable,
        "rate#",
        sourceIp,
        maxAttemptsPerIp,
        now,
      );
    } catch (error) {
      console.error(
        JSON.stringify({
          event: "email_auth_rate_limit_error",
          errorName: error instanceof Error ? error.name : "unknown",
        }),
      );
      return reply(503, { error: "unavailable" });
    }
  };

  if (rawAppAttest && typeof rawAppAttest === "object" && !Array.isArray(rawAppAttest)) {
    const appleAppId = process.env.APPLE_APP_ID?.trim();
    if (!appleAppId) {
      return reply(403, { error: "human_verification_required" });
    }
    const attest = rawAppAttest as Record<string, unknown>;
    const keyId = typeof attest.keyId === "string" ? attest.keyId.trim() : "";
    const challenge =
      typeof attest.challenge === "string" ? attest.challenge.trim() : "";
    const attestation =
      typeof attest.attestation === "string" ? attest.attestation.trim() : "";
    const assertion =
      typeof attest.assertion === "string" ? attest.assertion.trim() : "";
    if (!keyId || !challenge || (!attestation && !assertion)) {
      return reply(403, { error: "human_verification_required" });
    }
    // SEC-9: Enforce per-IP rate limit before challenge consumption / attestation verification.
    const ipThrottled = await checkIpRateLimit();
    if (ipThrottled) return ipThrottled;
    const challengeValid = await consumeAttestChallenge(
      accessTable,
      challenge,
      now,
    );
    if (!challengeValid) {
      return reply(403, { error: "human_verification_required" });
    }
    try {
      if (attestation) {
        const { publicKeyPem } = verifyAppleAttestation({
          keyIdBase64: keyId,
          attestationBase64: attestation,
          challenge,
          appId: appleAppId,
          allowDevelopment: process.env.APPLE_APP_ATTEST_ALLOW_DEV === "true",
        });
        await db.send(
          new PutItemCommand({
            TableName: accessTable,
            Item: {
              ...appAttestDeviceKey(keyId),
              publicKeyPem: { S: publicKeyPem },
              signCount: { N: "0" },
              updatedAt: { N: String(now) },
            },
          }),
        );
      } else {
        const storedKey = await db.send(
          new GetItemCommand({
            TableName: accessTable,
            Key: appAttestDeviceKey(keyId),
            ConsistentRead: true,
          }),
        );
        const publicKeyPem = storedKey.Item?.publicKeyPem?.S;
        const prevCount = Number(storedKey.Item?.signCount?.N ?? -1);
        if (!publicKeyPem || prevCount < 0) {
          return reply(403, { error: "attestation_required" });
        }
        const { signCount } = verifyAppleAssertion({
          assertionBase64: assertion,
          clientDataBytes: Buffer.from(
            JSON.stringify({ challenge, email }),
            "utf8",
          ),
          appId: appleAppId,
          publicKeyPem,
          previousSignCount: prevCount,
        });
        await db.send(
          new UpdateItemCommand({
            TableName: accessTable,
            Key: appAttestDeviceKey(keyId),
            UpdateExpression: "SET signCount = :next, updatedAt = :now",
            ConditionExpression: "signCount < :next",
            ExpressionAttributeValues: {
              ":next": { N: String(signCount) },
              ":now": { N: String(now) },
            },
          }),
        );
      }
      effectiveClientId = mobileClientId!;
    } catch (error) {
      console.error(
        JSON.stringify({
          event: "app_attest_verify_error",
          errorName: error instanceof Error ? error.name : "unknown",
        }),
      );
      return reply(403, { error: "human_verification_required" });
    }
  } else if (
    rawPlayIntegrity &&
    typeof rawPlayIntegrity === "object" &&
    !Array.isArray(rawPlayIntegrity)
  ) {
    const packageName = process.env.ANDROID_PACKAGE_NAME?.trim();
    const serviceAccountJson =
      process.env.PLAY_INTEGRITY_SERVICE_ACCOUNT_JSON?.trim();
    if (!packageName || !serviceAccountJson) {
      return reply(403, { error: "human_verification_required" });
    }
    const pi = rawPlayIntegrity as Record<string, unknown>;
    const challenge =
      typeof pi.challenge === "string" ? pi.challenge.trim() : "";
    const token = typeof pi.token === "string" ? pi.token.trim() : "";
    if (!challenge || !token) {
      return reply(403, { error: "human_verification_required" });
    }
    // SEC-9: Enforce per-IP rate limit before calling external Google Play Integrity API.
    const ipThrottled = await checkIpRateLimit();
    if (ipThrottled) return ipThrottled;
    const challengeValid = await consumeAttestChallenge(
      accessTable,
      challenge,
      now,
    );
    if (!challengeValid) {
      return reply(403, { error: "human_verification_required" });
    }
    const ok = await verifyPlayIntegrityToken({
      integrityToken: token,
      expectedNonce: hashValue(JSON.stringify({ challenge, email })),
      packageName,
      serviceAccountJson,
    });
    if (!ok) {
      return reply(403, { error: "human_verification_required" });
    }
    effectiveClientId = mobileClientId!;
  } else {
    const turnstileSecret = process.env.TURNSTILE_SECRET_KEY?.trim();
    const expectedHostname = process.env.TURNSTILE_EXPECTED_HOSTNAME
      ?.trim()
      .toLowerCase();
    if (body.client === "mobile") {
      // SEC-2: Never mint MOBILE_APP_CLIENT_ID tokens from unattested Turnstile
      // requests in production. Verified Apple App Attest or Google Play Integrity
      // is required for the mobile Cognito client unless explicitly bypassed in dev.
      if (process.env.ALLOW_UNVERIFIED_EMAIL_AUTH !== "true") {
        return reply(403, { error: "human_verification_required" });
      }
      effectiveClientId = mobileClientId!;
    }
    if (!turnstileSecret) {
      if (process.env.ALLOW_UNVERIFIED_EMAIL_AUTH !== "true") {
        return reply(503, { error: "unavailable" });
      }
      const ipThrottled = await checkIpRateLimit();
      if (ipThrottled) return ipThrottled;
    } else {
      const trimmedToken =
        typeof body.turnstileToken === "string"
          ? body.turnstileToken.trim()
          : "";
      if (!trimmedToken || trimmedToken.length > 4096) {
        return reply(403, { error: "human_verification_required" });
      }
      // SEC-9: Enforce per-IP rate limit BEFORE calling Cloudflare Turnstile siteverify.
      const ipThrottled = await checkIpRateLimit();
      if (ipThrottled) return ipThrottled;
      const humanOk = await verifyTurnstile(
        turnstileSecret,
        trimmedToken,
        sourceIp,
        expectedHostname || undefined,
      );
      if (!humanOk) {
        return reply(403, { error: "human_verification_required" });
      }
    }
  }

  const emailHash = hashValue(email);
  try {
    const throttled = await enforceEmailRateLimit(
      accessTable,
      "rate#",
      emailHash,
      maxAttemptsPerEmail,
      now,
    );
    if (throttled) return throttled;
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "email_auth_rate_limit_error",
        errorName: error instanceof Error ? error.name : "unknown",
      }),
    );
    return reply(503, { error: "unavailable" });
  }

  try {
    const challengeToken = randomBytes(32).toString("base64url");
    const challengeHash = hashValue(challengeToken);
    let user = await findUser(userPoolId, email);
    if (!user) {
      try {
        await issueSendTicket(accessTable, email, now);
        await cognito.send(
          new SignUpCommand({
            ClientId: effectiveClientId,
            Username: email,
            UserAttributes: [{ Name: "email", Value: email }],
          }),
        );
        await db.send(
          new PutItemCommand({
            TableName: accessTable,
            Item: {
              ...pendingAuthKey(emailHash),
              flow: { S: "register" },
              canonicalEmail: { S: email },
              cognitoClientId: { S: effectiveClientId },
              challengeHash: { S: challengeHash },
              expiresAt: { N: String(now + challengeTtlSeconds) },
            },
          }),
        );
        return reply(200, { email, codeSent: true, challengeToken });
      } catch (error) {
        if (!(error instanceof UsernameExistsException)) throw error;
        user = await findUser(userPoolId, email);
        if (!user) return reply(503, { error: "unavailable" });
      }
    }

    if (user.Enabled === false) {
      // Uniform pre-auth response and dummy pending challenge prevent account status enumeration.
      await db.send(
        new PutItemCommand({
          TableName: accessTable,
          Item: {
            ...pendingAuthKey(emailHash),
            flow: { S: "disabled" },
            canonicalEmail: { S: email },
            challengeHash: { S: challengeHash },
            expiresAt: { N: String(now + challengeTtlSeconds) },
          },
        }),
      );
      return reply(200, { email, codeSent: true, challengeToken });
    }
    const canonicalEmail =
      user.UserAttributes?.find(
        (attr) => attr.Name === "email",
      )?.Value?.trim() || email;

    if (user.UserStatus === "UNCONFIRMED") {
      await issueSendTicket(accessTable, canonicalEmail, now);
      await cognito.send(
        new ResendConfirmationCodeCommand({
          ClientId: effectiveClientId,
          Username: canonicalEmail,
        }),
      );
      await db.send(
        new PutItemCommand({
          TableName: accessTable,
          Item: {
            ...pendingAuthKey(emailHash),
            flow: { S: "register" },
            canonicalEmail: { S: canonicalEmail },
            cognitoClientId: { S: effectiveClientId },
            challengeHash: { S: challengeHash },
            expiresAt: { N: String(now + challengeTtlSeconds) },
          },
        }),
      );
      return reply(200, { email, codeSent: true, challengeToken });
    }

    if (user.UserStatus !== "CONFIRMED") {
      return reply(400, { error: "sign_in_unavailable" });
    }

    await issueSendTicket(accessTable, canonicalEmail, now);
    const auth = await cognito.send(
      new InitiateAuthCommand({
        ClientId: effectiveClientId,
        AuthFlow: "USER_AUTH",
        AuthParameters: {
          USERNAME: canonicalEmail,
          PREFERRED_CHALLENGE: "EMAIL_OTP",
        },
      }),
    );
    if (auth.ChallengeName !== "EMAIL_OTP" || !auth.Session) {
      return reply(400, { error: "sign_in_unavailable" });
    }
    await db.send(
      new PutItemCommand({
        TableName: accessTable,
        Item: {
          ...pendingAuthKey(emailHash),
          flow: { S: "signin" },
          canonicalEmail: { S: canonicalEmail },
          cognitoClientId: { S: effectiveClientId },
          cognitoSession: { S: auth.Session },
          challengeHash: { S: challengeHash },
          expiresAt: { N: String(now + challengeTtlSeconds) },
        },
      }),
    );
    return reply(200, { email, codeSent: true, challengeToken });
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "email_auth_start_error",
        errorName: error instanceof Error ? error.name : "unknown",
      }),
    );
    return mapCognitoError(error);
  }
}
