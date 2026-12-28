import { accountEventWrite } from "./account-events.js";
import { sendBrowserSecurityEmail } from "./security-email.js";
import { deviceAccess } from "./device-access.js";
import { deviceActivity } from "./device-activity.js";
import { base64urlBytes, jwkThumbprint, parseP256Jwk } from "./device-proof.js";
import { createPublicKey, randomBytes, verify } from "node:crypto";
import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  GetItemCommand,
  TransactWriteItemsCommand,
  TransactionCanceledException,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import {
  accessClaims,
  hasValidOriginProxySecret,
  parseJsonBody,
  recentAuthDeadline,
  reply,
  validGrant,
  type GatewayEvent,
} from "./gateway.js";

const dynamo = new DynamoDBClient({});
const challengeRoute = "POST /api/v1/devices/register/challenge";
const registerRoute = "POST /api/v1/devices/register";
const active = "accountStatus = :active AND authenticatorState = :disabled";
const enrollmentOpen = active + " AND attribute_not_exists(firstDeviceId)";
const accountState = {
  ":active": { S: "active" },
  ":disabled": { S: "disabled" },
};
const proofPrefix = "PassLuma first device v1\n";
const challengeLifetime = 120;

function candidate(body: Record<string, unknown>) {
  if (Object.keys(body).length !== 2) return null;
  return parseP256Jwk(body.x, body.y);
}

export async function handler(event: GatewayEvent) {
  if (!hasValidOriginProxySecret(event)) return reply(403, { error: "forbidden" });
  if (event.routeKey !== challengeRoute && event.routeKey !== registerRoute)
    return deviceAccess(event);
  const auth = accessClaims(event);
  if (!auth) return reply(401, { error: "unauthorized" });
  if (!auth.scopes?.includes("passluma/devices.enroll"))
    return reply(403, { error: "forbidden" });

  const now = Math.floor(Date.now() / 1000);
  const session = validGrant(auth.claims);
  const authorizationDeadline = recentAuthDeadline(auth.claims, now);
  if (!authorizationDeadline || !session)
    return reply(403, { error: "recent_sign_in_required" });

  const body = parseJsonBody(event);
  if (!body) return reply(400, { error: "invalid_request" });
  const profiles = process.env.PROFILES_TABLE;
  const devices = process.env.DEVICES_TABLE;
  const owner = { subject: { S: auth.subject } };

  try {
    const { Item } = await dynamo.send(
      new GetItemCommand({
        TableName: profiles,
        Key: owner,
        ConsistentRead: true,
        ProjectionExpression:
          "accountStatus, authenticatorState, firstDeviceId, enrollmentNonce, enrollmentKey, enrollmentSession, enrollmentExpiry",
      }),
    );
    if (
      Item?.accountStatus?.S !== "active" ||
      Item.authenticatorState?.S !== "disabled"
    )
      return reply(403, { error: "forbidden" });

    if (event.routeKey === challengeRoute) {
      const publicKey = candidate(body);
      if (!publicKey) return reply(400, { error: "invalid_public_key" });
      if (Item.firstDeviceId) {
        const id = jwkThumbprint(publicKey.jwk);
        if (Item.firstDeviceId.S === id) {
          const { Item: device } = await dynamo.send(
            new GetItemCommand({
              TableName: devices,
              Key: { ...owner, deviceId: { S: id } },
              ConsistentRead: true,
              ProjectionExpression: "deviceStatus",
            }),
          );
          if (device?.deviceStatus?.S === "active")
            return reply(200, { deviceId: id, deviceStatus: "active" });
        }
        return reply(409, { error: "first_device_already_registered" });
      }
      if (Number(Item.enrollmentExpiry?.N) > now) {
        if (
          Item.enrollmentKey?.S === publicKey.jwk &&
          Item.enrollmentSession?.S === session
        )
          return reply(200, { challenge: Item.enrollmentNonce?.S });
        return reply(409, { error: "enrollment_in_progress" });
      }
      if (Math.floor(Date.now() / 1000) >= authorizationDeadline)
        return reply(403, { error: "recent_sign_in_required" });
      const nonce = randomBytes(32).toString("base64url");
      await dynamo.send(
        new UpdateItemCommand({
          TableName: profiles,
          Key: owner,
          ConditionExpression:
            enrollmentOpen +
            " AND (attribute_not_exists(enrollmentExpiry) OR enrollmentExpiry <= :now)",
          UpdateExpression:
            "SET enrollmentNonce = :nonce, enrollmentKey = :key, enrollmentSession = :session, enrollmentExpiry = :expiry",
          ExpressionAttributeValues: {
            ...accountState,
            ":now": { N: String(now) },
            ":nonce": { S: nonce },
            ":key": { S: publicKey.jwk },
            ":session": { S: session },
            ":expiry": {
              N: String(
                Math.min(authorizationDeadline, now + challengeLifetime),
              ),
            },
          },
        }),
      );
      return reply(200, { challenge: nonce });
    }

    const { challenge, signature } = body;
    if (
      Object.keys(body).length !== 2 ||
      !base64urlBytes(challenge, 32) ||
      !base64urlBytes(signature, 64)
    )
      return reply(400, { error: "invalid_proof" });
    if (
      Item.enrollmentNonce?.S !== challenge ||
      Item.enrollmentSession?.S !== session ||
      !(Number(Item.enrollmentExpiry?.N) > now) ||
      !Item.enrollmentKey?.S
    )
      return reply(409, { error: "challenge_unavailable" });

    const publicKey = createPublicKey({
      key: JSON.parse(Item.enrollmentKey.S),
      format: "jwk",
    });
    if (
      !verify(
        "sha256",
        Buffer.from(proofPrefix + challenge),
        {
          key: publicKey,
          dsaEncoding: "ieee-p1363",
        },
        Buffer.from(signature, "base64url"),
      )
    )
      return reply(403, { error: "invalid_proof" });

    const deviceId = jwkThumbprint(Item.enrollmentKey.S);
    // The initial read and signature check can outlast the authorization window.
    const committing = Math.floor(Date.now() / 1000);
    if (authorizationDeadline <= committing)
      return reply(403, { error: "recent_sign_in_required" });
    await dynamo.send(
      new TransactWriteItemsCommand({
        TransactItems: [
          {
            Update: {
              TableName: profiles,
              Key: owner,
              ConditionExpression:
                enrollmentOpen +
                " AND enrollmentNonce = :nonce AND enrollmentKey = :key AND enrollmentSession = :session AND enrollmentExpiry > :now",
              UpdateExpression:
                "SET firstDeviceId = :device REMOVE enrollmentNonce, enrollmentKey, enrollmentSession, enrollmentExpiry",
              ExpressionAttributeValues: {
                ...accountState,
                ":nonce": { S: challenge },
                ":key": Item.enrollmentKey,
                ":session": { S: session },
                ":now": { N: String(committing) },
                ":device": { S: deviceId },
              },
            },
          },
          {
            Put: {
              TableName: devices,
              Item: {
                ...owner,
                deviceId: { S: deviceId },
                publicKey: Item.enrollmentKey,
                deviceStatus: { S: "active" },
                registeredAt: { S: new Date().toISOString() },
                ...deviceActivity(event, committing),
              },
              ConditionExpression: "attribute_not_exists(deviceId)",
            },
          },
          ...(process.env.DEVICE_ACCESS_TABLE
            ? [
                accountEventWrite(
                  process.env.DEVICE_ACCESS_TABLE,
                  auth.subject,
                  "browser_registered",
                  committing,
                ),
              ]
            : []),
        ],
      }),
    );
    await sendBrowserSecurityEmail(event, auth.subject, false);
    return reply(201, { deviceId, deviceStatus: "active" });
  } catch (error) {
    if (
      error instanceof ConditionalCheckFailedException ||
      (error instanceof TransactionCanceledException &&
        error.CancellationReasons?.some(
          (reason) => reason.Code === "ConditionalCheckFailed",
        ))
    )
      return reply(409, { error: "enrollment_state_changed" });
    return reply(503, { error: "unavailable" });
  }
}
