import { createHash, generateKeyPairSync, sign } from "node:crypto";
import {
  DynamoDBClient,
  GetItemCommand,
  TransactWriteItemsCommand,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import {
  initializeCloudVaultKeyMaterial,
  trustedBrowserMessage,
} from "@passluma/crypto";
import { afterEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/trusted-browser";
import { accessClaims, recentAuthDeadline } from "./src/handlers/gateway";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

const trustedClient = "synthetictrusted";
const subject = "a0000000-0000-4000-8000-000000000011";
const issuer =
  "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Synthetic";

async function call(
  phase:
    | "DefineAuthChallenge"
    | "CreateAuthChallenge"
    | "VerifyAuthChallengeResponse",
  request: Partial<Parameters<typeof handler>[0]["request"]> = {},
) {
  const { response } = await handler({
    triggerSource: phase + "_Authentication",
    callerContext: { clientId: trustedClient },
    request: {
      userAttributes: { sub: subject, email_verified: "true" },
      ...request,
    },
    response: {},
  });
  return response;
}

test("Cognito sign-in requires an active registered key and current master-password proof", async () => {
  vi.stubEnv("TRUSTED_BROWSER_CLIENT_ID", trustedClient);
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("DEVICES_TABLE", "devices");
  vi.stubEnv("VAULTS_TABLE", "vaults");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
  vi.stubEnv("SYNC_PILOT_SUBJECT", subject);

  const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const { x, y } = pair.publicKey.export({ format: "jwk" });
  const publicKey = JSON.stringify({ crv: "P-256", kty: "EC", x, y });
  const id = createHash("sha256").update(publicKey).digest("base64url");
  const passwordPair = generateKeyPairSync("ed25519");
  const { keyEnvelope, vaultId } = await initializeCloudVaultKeyMaterial({
    owner: { issuer, subject },
    password: "test-password-cedar-93",
  });
  let deviceStatus = "active";
  let factor = "disabled";
  let mode = "new_browser";
  let attempts = 0;
  const usedProofs = new Set();
  const send = vi
    .spyOn(DynamoDBClient.prototype, "send")
    .mockImplementation(async (command) => {
      if (command instanceof GetItemCommand) {
        if (
          command.input.TableName === "devices" &&
          command.input.Key?.deviceId?.S === id
        ) {
          return {
            Item: {
              deviceStatus: { S: deviceStatus },
              publicKey: { S: publicKey },
            },
          };
        }
        if (command.input.TableName === "profiles") {
          return {
            Item: {
              accountStatus: { S: "active" },
              authenticatorState: { S: factor },
              authenticatorMode: { S: mode },
            },
          };
        }
        if (command.input.TableName === "vaults") {
          return {
            Item: {
              vaultId: { S: vaultId },
              keyEnvelope: { S: JSON.stringify(keyEnvelope) },
              browserPublicKey: {
                S: passwordPair.publicKey.export({ format: "jwk" }).x,
              },
            },
          };
        }
        return {};
      }
      if (command instanceof UpdateItemCommand) {
        attempts++;
        return {};
      }
      if (command instanceof TransactWriteItemsCommand) {
        const proof =
          command.input.TransactItems?.at(-1)?.Put?.Item?.recordId?.S;
        if (usedProofs.has(proof))
          throw Object.assign(new Error(), {
            name: "TransactionCanceledException",
          });
        usedProofs.add(proof);
        return {};
      }
      throw new Error("Unexpected command");
    });

  const first = await call("CreateAuthChallenge");
  const firstParameters = first.privateChallengeParameters as Record<
    string,
    string
  >;
  expect(first.publicChallengeParameters).toEqual({
    nonce: firstParameters.nonce,
  });
  const deviceSignature = (message: Uint8Array) =>
    sign("sha256", message, {
      key: pair.privateKey,
      dsaEncoding: "ieee-p1363",
    }).toString("base64url");
  const firstMessage = trustedBrowserMessage(
    trustedClient,
    subject,
    id,
    firstParameters.nonce!,
    "trusted-device-v1",
  );
  const deviceAnswer = {
    privateChallengeParameters: firstParameters,
    challengeAnswer: id + "." + deviceSignature(firstMessage),
  };
  expect(await call("VerifyAuthChallengeResponse", deviceAnswer)).toEqual({
    answerCorrect: true,
  });
  expect(
    send.mock.calls.some(
      ([command]) =>
        command instanceof GetItemCommand &&
        command.input.TableName === "vaults",
    ),
  ).toBe(false);

  const deviceStep = {
    challengeName: "CUSTOM_CHALLENGE",
    challengeMetadata: "trusted-device-v1",
    challengeResult: true,
  };
  const complete = { ...deviceStep, challengeMetadata: "trusted-password-v1" };
  expect(
    await call("DefineAuthChallenge", { session: [deviceStep] }),
  ).toMatchObject({ issueTokens: false });
  const second = await call("CreateAuthChallenge", { session: [deviceStep] });
  const secondParameters = second.privateChallengeParameters as Record<
    string,
    string
  >;
  expect(
    JSON.parse(
      (second.publicChallengeParameters as Record<string, string>).kdf!,
    ),
  ).toMatchObject({ vaultId, salt: keyEnvelope.salt });
  const message = trustedBrowserMessage(
    trustedClient,
    subject,
    id,
    secondParameters.nonce!,
    "trusted-password-v1",
  );
  const answer = (passwordProof: string) => ({
    privateChallengeParameters: secondParameters,
    challengeAnswer: [id, deviceSignature(message), passwordProof].join("."),
  });
  expect(
    await call(
      "VerifyAuthChallengeResponse",
      answer(Buffer.alloc(64).toString("base64url")),
    ),
  ).toEqual({ answerCorrect: false });
  const valid = answer(
    sign(null, message, passwordPair.privateKey).toString("base64url"),
  );
  expect(await call("VerifyAuthChallengeResponse", valid)).toEqual({
    answerCorrect: true,
  });
  expect(
    await call("DefineAuthChallenge", { session: [deviceStep, complete] }),
  ).toMatchObject({ issueTokens: true });
  expect(await call("VerifyAuthChallengeResponse", valid)).toEqual({
    answerCorrect: false,
  });
  expect(attempts).toBe(3);

  deviceStatus = "revoked";
  expect(await call("VerifyAuthChallengeResponse", deviceAnswer)).toEqual({
    answerCorrect: false,
  });
  deviceStatus = "active";
  factor = "enrolled";
  expect(await call("VerifyAuthChallengeResponse", deviceAnswer)).toEqual({
    answerCorrect: true,
  });
  mode = "every_sign_in";
  expect(await call("VerifyAuthChallengeResponse", deviceAnswer)).toEqual({
    answerCorrect: false,
  });
  expect(
    await call("VerifyAuthChallengeResponse", {
      ...deviceAnswer,
      userNotFound: true,
    }),
  ).toEqual({ answerCorrect: false });
});

test("trusted-browser tokens are accepted for scoped routes but never satisfy recent email verification", () => {
  vi.stubEnv("TRUSTED_BROWSER_CLIENT_ID", trustedClient);
  vi.stubEnv("APP_CLIENT_ID", "syntheticemail");
  vi.stubEnv("POOL_ISSUER", issuer);
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    client_id: trustedClient,
    token_use: "access",
    iss: issuer,
    sub: subject,
    exp: now + 900,
    auth_time: now,
  };
  expect(
    accessClaims({ requestContext: { authorizer: { jwt: { claims } } } })
      ?.subject,
  ).toBe(subject);
  expect(recentAuthDeadline(claims, now)).toBeNull();
  expect(
    recentAuthDeadline({ ...claims, client_id: "syntheticemail" }, now),
  ).toBe(now + 300);
});
