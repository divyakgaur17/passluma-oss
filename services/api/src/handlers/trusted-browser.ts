import { createPublicKey, randomBytes, verify } from "node:crypto";
import {
  DynamoDBClient,
  GetItemCommand,
  TransactWriteItemsCommand,
  UpdateItemCommand,
  type AttributeValue,
} from "@aws-sdk/client-dynamodb";
import {
  trustedBrowserMessage,
  validateKeyEnvelopeV1,
  validateVaultId,
} from "@passluma/crypto";
import { base64urlBytes } from "./device-proof.js";
import { N, S } from "./gateway.js";

const db = new DynamoDBClient({});
const deviceStage = "trusted-device-v1";
const passwordStage = "trusted-password-v1";
const active = S("active");

type Event = {
  triggerSource: string;
  callerContext: { clientId: string };
  request: {
    userNotFound?: boolean;
    userAttributes: Record<string, string>;
    session?: {
      challengeName: string;
      challengeMetadata?: string;
      challengeResult: boolean;
    }[];
    privateChallengeParameters?: Record<string, string>;
    challengeAnswer?: string;
  };
  response: Record<string, unknown>;
};

const tables = () => ({
  profiles: process.env.PROFILES_TABLE,
  devices: process.env.DEVICES_TABLE,
  vaults: process.env.VAULTS_TABLE,
  access: process.env.DEVICE_ACCESS_TABLE,
});

async function read(TableName: string, Key: Record<string, AttributeValue>) {
  const { Item } = await db.send(
    new GetItemCommand({ TableName, Key, ConsistentRead: true }),
  );
  return Item;
}

export async function handler(event: Event): Promise<Event> {
  const { request } = event;
  const clientId = event.callerContext.clientId;
  const { profiles, devices, vaults, access } = tables();
  if (
    !clientId ||
    clientId !== process.env.TRUSTED_BROWSER_CLIENT_ID ||
    !profiles ||
    !devices ||
    !vaults ||
    !access
  )
    throw new Error("Sign-in unavailable");

  const subject = request.userAttributes.sub ?? "";
  const owner = { subject: S(subject) };
  const eligibleUser =
    !request.userNotFound &&
    request.userAttributes.email_verified === "true" &&
    (process.env.ENABLE_VAULT_SYNC_ALL_ACCOUNTS === "true" ||
      subject === process.env.SYNC_PILOT_SUBJECT) &&
    /^[a-f\d]{8}(?:-[a-f\d]{4}){3}-[a-f\d]{12}$/i.test(subject);
  const session = request.session ?? [];
  const passed = (index: number, stage: string) =>
    session[index]?.challengeName === "CUSTOM_CHALLENGE" &&
    session[index].challengeMetadata === stage &&
    session[index].challengeResult === true;

  if (event.triggerSource === "DefineAuthChallenge_Authentication") {
    const issueTokens =
      eligibleUser &&
      session.length === 2 &&
      passed(0, deviceStage) &&
      passed(1, passwordStage);
    const challenge =
      session.length === 0 ||
      (eligibleUser && session.length === 1 && passed(0, deviceStage));
    event.response = {
      issueTokens,
      failAuthentication: !challenge && !issueTokens,
      ...(challenge ? { challengeName: "CUSTOM_CHALLENGE" } : {}),
    };
    return event;
  }

  if (event.triggerSource === "CreateAuthChallenge_Authentication") {
    const nonce = randomBytes(32).toString("base64url");
    const stage = session.length === 0 ? deviceStage : passwordStage;
    let parameters = {};
    if (stage === passwordStage) {
      if (!eligibleUser || session.length !== 1 || !passed(0, deviceStage)) {
        throw new Error("Sign-in unavailable");
      }
      const vault = await read(vaults, owner);
      if (!base64urlBytes(vault?.browserPublicKey?.S, 32))
        throw new Error("Sign-in unavailable");
      const { kdf, kdfVersion, m, t, p, salt } = validateKeyEnvelopeV1(
        JSON.parse(vault?.keyEnvelope?.S ?? ""),
      );
      parameters = {
        kdf: JSON.stringify({
          kdf,
          kdfVersion,
          m,
          t,
          p,
          salt,
          vaultId: validateVaultId(vault?.vaultId?.S),
        }),
      };
    }
    event.response = {
      publicChallengeParameters: { nonce, ...parameters },
      privateChallengeParameters: { nonce, stage },
      challengeMetadata: stage,
    };
    return event;
  }

  if (event.triggerSource !== "VerifyAuthChallengeResponse_Authentication") {
    throw new Error("Sign-in unavailable");
  }
  event.response = { answerCorrect: false };
  const { nonce, stage } = request.privateChallengeParameters ?? {};
  if (
    !eligibleUser ||
    !base64urlBytes(nonce, 32) ||
    (stage !== deviceStage && stage !== passwordStage) ||
    !request.challengeAnswer ||
    request.challengeAnswer.length > 256
  )
    return event;

  const [id, deviceProof, passwordProof, extra] =
    request.challengeAnswer.split(".");
  if (
    !base64urlBytes(id, 32) ||
    !base64urlBytes(deviceProof, 64) ||
    extra !== undefined ||
    (stage === passwordStage
      ? !base64urlBytes(passwordProof, 64)
      : passwordProof !== undefined)
  )
    return event;

  const deviceKey = { ...owner, deviceId: S(id) };
  const [device, profile] = await Promise.all([
    read(devices, deviceKey),
    read(profiles, owner),
  ]);
  const publicKey = device?.publicKey?.S;
  const factorAllowed =
    profile?.authenticatorState?.S === "disabled" ||
    (profile?.authenticatorState?.S === "enrolled" &&
      profile.authenticatorMode?.S === "new_browser");
  if (
    device?.deviceStatus?.S !== "active" ||
    !publicKey ||
    profile?.accountStatus?.S !== "active" ||
    !factorAllowed
  )
    return event;

  const message = trustedBrowserMessage(clientId, subject, id, nonce, stage);
  const registered = createPublicKey({
    key: JSON.parse(publicKey),
    format: "jwk",
  });
  if (
    !verify(
      "sha256",
      message,
      { key: registered, dsaEncoding: "ieee-p1363" },
      Buffer.from(deviceProof, "base64url"),
    )
  )
    return event;
  if (stage === deviceStage) {
    event.response.answerCorrect = true;
    return event;
  }

  const now = Math.floor(Date.now() / 1000);
  const bucket = Math.floor(now / 600);
  try {
    await db.send(
      new UpdateItemCommand({
        TableName: access,
        Key: { ...owner, recordId: S(`trusted-browser#${id}#${bucket}`) },
        UpdateExpression:
          "SET attempts = if_not_exists(attempts, :zero) + :one, expiresAt = :ttl",
        ConditionExpression:
          "attribute_not_exists(attempts) OR attempts < :max",
        ExpressionAttributeValues: {
          ":zero": N(0),
          ":one": N(1),
          ":max": N(10),
          ":ttl": N((bucket + 1) * 600 + 60),
        },
      }),
    );
  } catch (error) {
    if ((error as Error).name === "ConditionalCheckFailedException")
      return event;
    throw error;
  }
  const vault = await read(vaults, owner);
  const passwordKey = vault?.browserPublicKey?.S;
  if (!base64urlBytes(passwordKey, 32) || !passwordProof) return event;
  const verifier = createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: passwordKey },
    format: "jwk",
  });
  if (!verify(null, message, verifier, Buffer.from(passwordProof, "base64url")))
    return event;

  try {
    await db.send(
      new TransactWriteItemsCommand({
        TransactItems: [
          {
            ConditionCheck: {
              TableName: profiles,
              Key: owner,
              ConditionExpression:
                "accountStatus = :active AND (authenticatorState = :disabled OR (authenticatorState = :enrolled AND authenticatorMode = :newBrowser))",
              ExpressionAttributeValues: {
                ":active": active,
                ":disabled": S("disabled"),
                ":enrolled": S("enrolled"),
                ":newBrowser": S("new_browser"),
              },
            },
          },
          {
            ConditionCheck: {
              TableName: devices,
              Key: deviceKey,
              ConditionExpression:
                "deviceStatus = :active AND publicKey = :key",
              ExpressionAttributeValues: {
                ":active": active,
                ":key": S(publicKey),
              },
            },
          },
          {
            ConditionCheck: {
              TableName: vaults,
              Key: owner,
              ConditionExpression: "browserPublicKey = :key",
              ExpressionAttributeValues: { ":key": S(passwordKey) },
            },
          },
          {
            Put: {
              TableName: access,
              Item: {
                ...owner,
                recordId: S("trusted-browser-proof#" + nonce),
                expiresAt: N(now + 900),
              },
              ConditionExpression: "attribute_not_exists(recordId)",
            },
          },
        ],
      }),
    );
    event.response.answerCorrect = true;
  } catch (error) {
    if ((error as Error).name !== "TransactionCanceledException") throw error;
  }
  return event;
}
