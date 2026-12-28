import { accountEventWrite } from "./account-events.js";
import { randomBytes } from "node:crypto";
import {
  DynamoDBClient,
  GetItemCommand,
  TransactionCanceledException,
  UpdateItemCommand,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import {
  N,
  S,
  accessClaims,
  hasValidOriginProxySecret,
  logUnavailableError,
  parseJsonBody,
  recentAuthDeadline,
  reply,
  transactWriteWithConflictRetry,
  validGrant,
  type GatewayEvent,
} from "./gateway.js";
import { deviceProof } from "./device-proof.js";
import { deviceActivity } from "./device-activity.js";
import { sendBrowserSecurityEmail } from "./security-email.js";
import {
  activeProfileAuthCondition,
  proofReplayPut,
  stepupGrantCondition,
} from "./stepup.js";

const db = new DynamoDBClient({});
const root = "/api/v1/devices/";
const sessionPath = root + "session";
const requestPath = root + "approval/request";
const approvePath = root + "approval/confirm";
const clock = () => Math.floor(Date.now() / 1000);
const active = S("active");
const QR_PAIRING_TTL_SECONDS = 120;

function sanitizeDeviceLabel(raw: unknown): string | null {
  if (raw === undefined) return null;
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  if (!/^[\x20-\x7E]+$/.test(trimmed)) return null;
  return trimmed;
}

function buildQrPairingUri(params: {
  challengeId: string;
  nonce: string;
  thumbprint: string;
  deviceLabel?: string;
  expiresAt: number;
}): string {
  const qs = new URLSearchParams({
    c: params.challengeId,
    n: params.nonce,
    k: params.thumbprint,
    e: String(params.expiresAt),
  });
  if (params.deviceLabel) {
    qs.set("l", params.deviceLabel);
  }
  return `passluma://pair?${qs.toString()}`;
}

export async function deviceAccess(event: GatewayEvent) {
  if (!hasValidOriginProxySecret(event)) return reply(403, { error: "forbidden" });
  const path = event.routeKey?.slice(5);
  const origin = process.env.DEVICE_API_ORIGIN;
  if (
    !origin ||
    !path ||
    ![sessionPath, requestPath, approvePath].includes(path) ||
    event.routeKey !== "POST " + path
  )
    return reply(404, { error: "not_found" });
  const auth = accessClaims(event);
  if (!auth) return reply(401, { error: "unauthorized" });
  const grant = validGrant(auth.claims);
  if (!auth.scopes?.includes("passluma/devices.enroll") || !grant)
    return reply(403, { error: "forbidden" });
  const start = clock();
  let deadline = Number(auth.claims.exp);
  const body = parseJsonBody(event);
  if (!body) return reply(400, { error: "invalid_request" });

  const isQrMode = body.mode === "qr";
  if (path === requestPath) {
    const allowedRequestKeys = isQrMode ? ["mode", "deviceLabel"] : [];
    if (
      Object.keys(body).some((k) => !allowedRequestKeys.includes(k)) ||
      (body.deviceLabel !== undefined &&
        sanitizeDeviceLabel(body.deviceLabel) === null)
    ) {
      return reply(400, { error: "invalid_request" });
    }
  } else if (path === approvePath) {
    const allowedApproveKeys = isQrMode
      ? [
          "session",
          "pairing",
          "mode",
          "challengeId",
          "nonce",
          "candidatePubKeyThumbprint",
        ]
      : ["session", "pairing"];
    if (
      Object.keys(body).some((k) => !allowedApproveKeys.includes(k)) ||
      typeof body.session !== "string" ||
      !/^[\w-]{43}$/.test(body.session) ||
      typeof body.pairing !== "string" ||
      !/^[\w-]{22}\.[\w-]{43}$/.test(body.pairing)
    ) {
      return reply(400, { error: "invalid_request" });
    }
    if (isQrMode) {
      const [pairNonce, pairThumbprint] = body.pairing.split(".") as [
        string,
        string,
      ];
      if (
        body.challengeId !== undefined &&
        body.challengeId !== pairNonce
      ) {
        return reply(400, { error: "invalid_request" });
      }
      if (body.nonce !== undefined && body.nonce !== pairNonce) {
        return reply(400, { error: "invalid_request" });
      }
      if (
        body.candidatePubKeyThumbprint !== undefined &&
        body.candidatePubKeyThumbprint !== pairThumbprint
      ) {
        return reply(400, { error: "invalid_request" });
      }
    }
  } else if (Object.keys(body).length !== 0) {
    return reply(400, { error: "invalid_request" });
  }

  if (path === requestPath || (path === approvePath && !isQrMode)) {
    const recent = recentAuthDeadline(auth.claims, start);
    if (!recent) return reply(403, { error: "recent_sign_in_required" });
    deadline = recent;
  }

  const proof = await deviceProof(event, path, origin);
  if (!proof) return reply(403, { error: "invalid_device_proof" });
  const owner = { subject: S(auth.subject) };
  const profilesTable = process.env.PROFILES_TABLE;
  const temporary = process.env.DEVICE_ACCESS_TABLE;
  const devices = process.env.DEVICES_TABLE;
  const pendingKey = { ...owner, recordId: S("pending") };
  const id = S(proof.deviceId);
  const key = { ...owner, deviceId: id };
  const eligibleDevice: TransactWriteItem = {
    ConditionCheck: {
      TableName: devices,
      Key: key,
      ReturnValuesOnConditionCheckFailure: "ALL_OLD",
      ConditionExpression: "deviceStatus = :active AND publicKey = :key",
      ExpressionAttributeValues: {
        ":active": active,
        ":key": S(proof.publicKey),
      },
    },
  };
  let profileCheck: TransactWriteItem = {
    ConditionCheck: {
      TableName: profilesTable,
      Key: owner,
      ConditionExpression:
        "accountStatus = :active AND authenticatorState = :disabled AND attribute_exists(firstDeviceId)",
      ExpressionAttributeValues: {
        ":active": active,
        ":disabled": S("disabled"),
      },
    },
  };
  const proofPut = proofReplayPut(temporary, owner, proof);
  try {
    const [{ Item: profile }, { Item: device }] = await Promise.all([
      db.send(
        new GetItemCommand({
          TableName: profilesTable,
          Key: owner,
          ConsistentRead: true,
          ProjectionExpression:
            "accountStatus, authenticatorState, authenticatorGeneration, authenticatorMode, firstDeviceId",
        }),
      ),
      db.send(
        new GetItemCommand({
          TableName: devices,
          Key: key,
          ConsistentRead: true,
          ProjectionExpression: "publicKey, deviceStatus, approvedBy",
        }),
      ),
    ]);
    if (
      device?.publicKey?.S === proof.publicKey &&
      device.deviceStatus?.S === "revoked"
    )
      return reply(403, { error: "device_revoked" });
    const factor = profile?.authenticatorState?.S;
    const generation = Number(profile?.authenticatorGeneration?.N ?? 0);
    const transaction: TransactWriteItem[] = [];

    const attachProfileAndStepup = async (isNewDevice = false) => {
      if (
        profile?.accountStatus?.S !== "active" ||
        !profile.firstDeviceId?.S ||
        (factor !== "disabled" && factor !== "enrolled")
      )
        return reply(403, { error: "forbidden" });
      if (path === requestPath) {
        profileCheck = {
          ConditionCheck: {
            TableName: profilesTable,
            Key: owner,
            ConditionExpression:
              "accountStatus = :active AND (authenticatorState = :disabled OR authenticatorState = :enrolled) AND attribute_exists(firstDeviceId)",
            ExpressionAttributeValues: {
              ":active": active,
              ":disabled": S("disabled"),
              ":enrolled": S("enrolled"),
            },
          },
        };
      } else if (factor === "enrolled") {
        // SEC-2: Never skip TOTP verification for a brand-new unrecognized device,
        // even when authenticatorMode is "new_browser".
        const skipStepup =
          !isNewDevice &&
          Boolean(device) &&
          profile.authenticatorMode?.S === "new_browser";
        profileCheck = activeProfileAuthCondition({
          profilesTable,
          owner,
          factor: "enrolled",
          generation,
          requireNewBrowserMode: skipStepup,
          requireFirstDevice: true,
        });
        if (skipStepup) {
          transaction.push(profileCheck, proofPut);
          return null;
        }
        const stepupKey = { ...owner, recordId: S("stepup#" + grant) };
        const { Item: stepup } = await db.send(
          new GetItemCommand({
            TableName: temporary,
            Key: stepupKey,
            ConsistentRead: true,
          }),
        );
        const now = clock();
        const stepupExp = Number(stepup?.expiresAt?.N);
        if (
          !stepup ||
          stepup.deviceId?.S !== proof.deviceId ||
          Number(stepup.generation?.N) !== generation ||
          !(stepupExp > now)
        )
          return reply(403, { error: "authenticator_required" });
        deadline = Math.min(deadline, stepupExp);
        transaction.push(
          stepupGrantCondition(temporary, stepupKey, proof.deviceId, generation, now),
        );
      }
      transaction.push(profileCheck, proofPut);
      return null;
    };

    let response;
    let enrolledNewDevice = false;
    if (path === sessionPath) {
      // SEC-2: Mobile auto-enrollment is strictly limited to enrolling the FIRST
      // device on a brand-new account (no firstDeviceId yet, authenticatorState = disabled).
      // Additional mobile devices on existing accounts MUST authenticate with Master Password
      // (POST /api/v1/vault/browser/enroll), existing-device approval, or Recovery Key.
      const isMobileFirstDeviceEnroll =
        !device &&
        !profile?.firstDeviceId?.S &&
        Boolean(process.env.MOBILE_CLIENT_ID) &&
        auth.claims.client_id === process.env.MOBILE_CLIENT_ID &&
        recentAuthDeadline(auth.claims, start) !== null;

      if (
        !isMobileFirstDeviceEnroll &&
        (device?.deviceStatus?.S !== "active" ||
          device.publicKey?.S !== proof.publicKey)
      )
        return reply(403, { error: "device_authorization_denied" });

      if (isMobileFirstDeviceEnroll) {
        if (
          profile?.accountStatus?.S !== "active" ||
          profile?.authenticatorState?.S !== "disabled"
        ) {
          return reply(403, { error: "forbidden" });
        }
        transaction.push(
          {
            Update: {
              TableName: profilesTable,
              Key: owner,
              UpdateExpression: "SET firstDeviceId = :id, updatedAt = :now",
              ConditionExpression:
                "accountStatus = :active AND authenticatorState = :disabled AND attribute_not_exists(firstDeviceId)",
              ExpressionAttributeValues: {
                ":id": id,
                ":active": active,
                ":disabled": S("disabled"),
                ":now": S(new Date().toISOString()),
              },
            },
          },
          proofPut,
        );
      } else {
        const denied = await attachProfileAndStepup(false);
        if (denied) return denied;
      }

      const handle = randomBytes(32).toString("base64url");
      const expiresAt = Math.min(clock() + 300, deadline);
      if (isMobileFirstDeviceEnroll) {
        enrolledNewDevice = true;
        transaction.push(
          {
            Put: {
              TableName: devices,
              Item: {
                ...owner,
                deviceId: id,
                publicKey: S(proof.publicKey),
                deviceStatus: active,
                registeredAt: S(new Date().toISOString()),
                approvedBy: S("email-otp"),
              },
              ConditionExpression: "attribute_not_exists(deviceId)",
            },
          },
          accountEventWrite(temporary!, auth.subject, "browser_registered", start),
        );
      } else {
        transaction.push(eligibleDevice);
      }
      transaction.push({
        Put: {
          TableName: temporary,
          Item: {
            ...owner,
            recordId: S("session#" + handle),
            deviceId: id,
            grantId: S(grant),
            expiresAt: N(expiresAt),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      });
      response = reply(201, {
        session: handle,
        expiresAt,
        registration:
          isMobileFirstDeviceEnroll
            ? "first"
            : device?.approvedBy
              ? "additional"
              : "first",
      });
    } else {
      const { Item: pending } = await db.send(
        new GetItemCommand({
          TableName: temporary,
          Key: pendingKey,
          ConsistentRead: true,
        }),
      );
      const now = clock();
      if (path === requestPath) {
        const denied = await attachProfileAndStepup();
        if (denied) return denied;
        transaction.push({
          ConditionCheck: {
            TableName: devices,
            Key: key,
            ConditionExpression: "attribute_not_exists(deviceId)",
          },
        });
        let pairing: string;
        let expiresAt: number;
        const requestedLabel = isQrMode
          ? sanitizeDeviceLabel(body.deviceLabel)
          : null;
        if (pending && Number(pending.expiresAt?.N) > now) {
          if (
            pending.deviceId?.S !== proof.deviceId ||
            pending.grantId?.S !== grant ||
            !pending.pairing?.S
          )
            return reply(409, { error: "approval_in_progress" });
          pairing = pending.pairing.S;
          expiresAt = Number(pending.expiresAt?.N);
          transaction.push({
            ConditionCheck: {
              TableName: temporary,
              Key: pendingKey,
              ConditionExpression:
                "pairing = :pair AND grantId = :grant AND expiresAt > :now",
              ExpressionAttributeValues: {
                ":pair": S(pairing),
                ":grant": S(grant),
                ":now": N(now),
              },
            },
          });
        } else {
          pairing =
            randomBytes(16).toString("base64url") + "." + proof.deviceId;
          const ttlSeconds = isQrMode ? QR_PAIRING_TTL_SECONDS : 300;
          expiresAt = Math.min(now + ttlSeconds, deadline);
          transaction.push({
            Put: {
              TableName: temporary,
              Item: {
                ...pendingKey,
                deviceId: id,
                publicKey: S(proof.publicKey),
                grantId: S(grant),
                pairing: S(pairing),
                expiresAt: N(expiresAt),
                ...(isQrMode ? { pairingMode: S("qr") } : {}),
                ...(requestedLabel ? { deviceLabel: S(requestedLabel) } : {}),
              },
              ConditionExpression:
                "attribute_not_exists(recordId) OR expiresAt <= :now",
              ExpressionAttributeValues: { ":now": N(now) },
            },
          });
        }
        deadline = Math.min(deadline, expiresAt);
        if (isQrMode) {
          const [noncePart] = pairing.split(".") as [string, string];
          const label = requestedLabel ?? pending?.deviceLabel?.S;
          response = reply(200, {
            pairing,
            challengeId: noncePart,
            nonce: noncePart,
            candidateDeviceId: proof.deviceId,
            candidatePubKeyThumbprint: proof.deviceId,
            ...(label ? { deviceLabel: label } : {}),
            expiresAt,
            qrUri: buildQrPairingUri({
              challengeId: noncePart,
              nonce: noncePart,
              thumbprint: proof.deviceId,
              ...(label ? { deviceLabel: label } : {}),
              expiresAt,
            }),
          });
        } else {
          response = reply(200, { pairing, expiresAt });
        }
      } else {
        if (
          !pending?.deviceId?.S ||
          pending.deviceId.S === proof.deviceId ||
          pending.pairing?.S !== body.pairing ||
          !pending.publicKey?.S ||
          !(Number(pending.expiresAt?.N) > now) ||
          (isQrMode && pending.pairingMode?.S !== "qr")
        )
          return reply(409, { error: "approval_unavailable" });
        const denied = await attachProfileAndStepup();
        if (denied) return denied;
        deadline = Math.min(deadline, Number(pending.expiresAt?.N));
        if (factor === "enrolled") {
          const opKey = {
            ...owner,
            recordId: S("stepup-op#" + grant + "#approval"),
          };
          const { Item: stepupOp } = await db.send(
            new GetItemCommand({
              TableName: temporary,
              Key: opKey,
              ConsistentRead: true,
            }),
          );
          const stepupOpExp = Number(stepupOp?.expiresAt?.N);
          if (
            !stepupOp ||
            stepupOp.deviceId?.S !== proof.deviceId ||
            Number(stepupOp.generation?.N) !== generation ||
            stepupOp.target?.S !== String(body.pairing) ||
            !(stepupOpExp > now)
          )
            return reply(403, { error: "authenticator_required" });
          deadline = Math.min(deadline, stepupOpExp);
          transaction.push({
            Delete: {
              TableName: temporary,
              Key: opKey,
              ConditionExpression:
                "deviceId = :id AND generation = :gen AND target = :pair AND expiresAt > :now",
              ExpressionAttributeValues: {
                ":id": id,
                ":gen": N(generation),
                ":pair": S(String(body.pairing)),
                ":now": N(now),
              },
            },
          });
        }
        transaction.push(
          eligibleDevice,
          {
            ConditionCheck: {
              TableName: temporary,
              Key: { ...owner, recordId: S("session#" + body.session) },
              ConditionExpression:
                "deviceId = :id AND grantId = :grant AND expiresAt > :now",
              ExpressionAttributeValues: {
                ":id": id,
                ":grant": S(grant),
                ":now": N(now),
              },
            },
          },
          {
            Delete: {
              TableName: temporary,
              Key: pendingKey,
              ConditionExpression:
                "pairing = :pair AND deviceId = :candidate AND expiresAt > :now" +
                (isQrMode ? " AND pairingMode = :qrMode" : ""),
              ExpressionAttributeValues: {
                ":pair": S(String(body.pairing)),
                ":candidate": pending.deviceId,
                ":now": N(now),
                ...(isQrMode ? { ":qrMode": S("qr") } : {}),
              },
            },
          },
          {
            Put: {
              TableName: devices,
              Item: {
                ...owner,
                deviceId: pending.deviceId,
                publicKey: pending.publicKey,
                deviceStatus: active,
                registeredAt: S(new Date().toISOString()),
                approvedBy: id,
                ...(pending.deviceLabel?.S
                  ? { devicePlatform: pending.deviceLabel }
                  : {}),
              },
              ConditionExpression: "attribute_not_exists(deviceId)",
            },
          },
        );
        transaction.push(accountEventWrite(temporary!, auth.subject, "browser_registered", now));
        enrolledNewDevice = true;
        response = reply(201, {
          deviceStatus: "active",
          deviceId: pending.deviceId.S,
          ...(pending.deviceLabel?.S
            ? { deviceLabel: pending.deviceLabel.S }
            : {}),
        });
      }
    }
    if (clock() >= Math.min(deadline, proof.validUntil))
      return reply(403, { error: "authorization_expired" });
    await transactWriteWithConflictRetry(db, transaction);
    if (enrolledNewDevice) {
      await sendBrowserSecurityEmail(event, auth.subject, false);
    }
    if (path === sessionPath) {
      // Device activity is display metadata and can lag a successful session.
      const activity = deviceActivity(event, start);
      await db
        .send(
          new UpdateItemCommand({
            TableName: devices,
            Key: key,
            ConditionExpression:
              "deviceStatus = :active AND publicKey = :key AND (attribute_not_exists(lastSessionAt) OR lastSessionAt < :time)",
            UpdateExpression:
              "SET lastSessionAt = :time, devicePlatform = :platform" +
              (activity.lastSessionIp
                ? ", lastSessionIp = :ip"
                : " REMOVE lastSessionIp"),
            ExpressionAttributeValues: {
              ":active": active,
              ":key": S(proof.publicKey),
              ":time": activity.lastSessionAt,
              ":platform": activity.devicePlatform,
              ...(activity.lastSessionIp
                ? { ":ip": activity.lastSessionIp }
                : {}),
            },
          }),
        )
        .catch(() => {});
    }
    return response;
  } catch (error) {
    if (error instanceof TransactionCanceledException) {
      // A revocation can commit between the consistent read and this command.
      const deviceIndex = error.CancellationReasons?.findIndex(
        (reason) =>
          reason.Code === "ConditionalCheckFailed" &&
          reason.Item?.publicKey?.S === proof.publicKey &&
          reason.Item.deviceStatus?.S === "revoked",
      );
      if (deviceIndex !== undefined && deviceIndex >= 0)
        return reply(403, { error: "device_revoked" });
      if (
        error.CancellationReasons?.some(
          (reason) => reason.Code === "ConditionalCheckFailed",
        )
      )
        return reply(403, { error: "device_authorization_denied" });
    }
    logUnavailableError("device_access_unavailable", error, path);
    return reply(503, { error: "unavailable" });
  }
}
