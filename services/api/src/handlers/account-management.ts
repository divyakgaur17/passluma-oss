import {
  accountEventWrite,
  notificationStateWrite,
  parseNotificationState,
  readNotificationState,
  recentAccountEvents,
} from "./account-events.js";
import { AUTHENTICATOR_RECOVERY_CODE_COUNT } from "@passluma/crypto";
import { createHash } from "node:crypto";
import {
  BatchWriteItemCommand,
  DeleteItemCommand,
  DynamoDBClient,
  GetItemCommand,
  QueryCommand,
  TransactWriteItemsCommand,
  TransactionCanceledException,
  type AttributeValue,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";
import { finishAccountShutdown } from "./account-deletion.js";
import { deviceProof } from "./device-proof.js";
import {
  N,
  S,
  accessClaims,
  hasValidOriginProxySecret,
  header,
  logUnavailableError,
  parseJsonBody,
  recentAuthDeadline,
  reply,
  transactWriteWithConflictRetry,
  validGrant,
  type GatewayEvent,
} from "./gateway.js";
import {
  activeProfileAuthCondition,
  authenticatorConsumption,
  checkAndVerifyTotp,
  commitAuthenticatorUse,
  eligibleActorCondition,
  proofReplayPut,
  stepupGrantCondition,
  validAuthenticatorSignInCode,
  verifyActiveStepupGrant,
  verifyAuthenticatorSignInCode,
} from "./stepup.js";
import { encryptTotpSecret, generateTotpSecret } from "./totp.js";

const db = new DynamoDBClient({});
const kms = new KMSClient({});
const scope = "passluma/account.manage";
const clock = () => Math.floor(Date.now() / 1000);
const B = (value: Uint8Array): AttributeValue => ({ B: value });
const active = S("active");
const idempotencyRetentionSeconds = 30 * 86400;
const deviceIdPattern = /^[\w-]{43}$/;
const pairingPattern = /^[\w-]{22}\.[\w-]{43}$/;
const totpCodePattern = /^\d{6}$/;
const idempotencyPattern = /^[\w-]{16,128}$/;

type RouteMatch =
  | { name: "accountEvents"; path: "/api/v1/account/events"; method: "GET" }
  | {
      name: "saveNotifications";
      path: "/api/v1/account/notifications";
      method: "POST";
    }
  | {
      name: "saveEmailPreferences";
      path: "/api/v1/account/email-preferences";
      method: "PATCH";
    }
  | { name: "listDevices"; path: "/api/v1/devices"; method: "GET" }
  | {
      name: "revokeDevice";
      path: string;
      method: "POST";
      targetDeviceId: string;
    }
  | {
      name: "enrollTotp";
      path: "/api/v1/authenticator/enroll";
      method: "POST";
    }
  | {
      name: "confirmTotp";
      path: "/api/v1/authenticator/confirm";
      method: "POST";
    }
  | {
      name: "verifyTotp";
      path: "/api/v1/authenticator/verify";
      method: "POST";
    }
  | {
      name: "disableTotp";
      path: "/api/v1/authenticator/disable";
      method: "POST";
    }
  | { name: "deleteAccount"; path: "/api/v1/user/me"; method: "DELETE" };

function matchRoute(event: GatewayEvent): RouteMatch | null {
  switch (event.routeKey) {
    case "GET /api/v1/account/events":
      return { name: "accountEvents", path: "/api/v1/account/events", method: "GET" };
    case "POST /api/v1/account/notifications":
      return {
        name: "saveNotifications",
        path: "/api/v1/account/notifications",
        method: "POST",
      };
    case "PATCH /api/v1/account/email-preferences":
      return {
        name: "saveEmailPreferences",
        path: "/api/v1/account/email-preferences",
        method: "PATCH",
      };
    case "GET /api/v1/devices":
      return { name: "listDevices", path: "/api/v1/devices", method: "GET" };
    case "POST /api/v1/devices/{deviceId}/revoke": {
      const targetDeviceId = event.pathParameters?.deviceId;
      if (!targetDeviceId || !deviceIdPattern.test(targetDeviceId)) return null;
      return {
        name: "revokeDevice",
        path: `/api/v1/devices/${targetDeviceId}/revoke`,
        method: "POST",
        targetDeviceId,
      };
    }
    case "POST /api/v1/authenticator/enroll":
      return {
        name: "enrollTotp",
        path: "/api/v1/authenticator/enroll",
        method: "POST",
      };
    case "POST /api/v1/authenticator/confirm":
      return {
        name: "confirmTotp",
        path: "/api/v1/authenticator/confirm",
        method: "POST",
      };
    case "POST /api/v1/authenticator/verify":
      return {
        name: "verifyTotp",
        path: "/api/v1/authenticator/verify",
        method: "POST",
      };
    case "POST /api/v1/authenticator/disable":
      return {
        name: "disableTotp",
        path: "/api/v1/authenticator/disable",
        method: "POST",
      };
    case "DELETE /api/v1/user/me":
      return {
        name: "deleteAccount",
        path: "/api/v1/user/me",
        method: "DELETE",
      };
    default:
      return null;
  }
}

function parseInput(
  route: RouteMatch,
  event: GatewayEvent,
): { body: Record<string, unknown>; idempotencyKey?: string } | null {
  if (event.rawQueryString || event.isBase64Encoded) return null;
  const idem = header(event, "idempotency-key");
  if (route.name === "revokeDevice" || route.name === "deleteAccount") {
    if (!idem || !idempotencyPattern.test(idem)) return null;
  } else if (idem !== undefined && !idempotencyPattern.test(idem)) {
    return null;
  }

  let body: Record<string, unknown>;
  if (route.method === "GET") {
    if (event.body) return null;
    body = {};
  } else if (route.method === "DELETE") {
    if (!event.body) body = {};
    else {
      const parsed = parseJsonBody(event);
      if (!parsed) return null;
      body = parsed;
    }
  } else {
    const parsed = parseJsonBody(
      event,
      route.name === "saveNotifications"
        ? 70 * 1024
        : route.name === "confirmTotp"
          ? 1024
          : 512,
    );
    if (!parsed) return null;
    body = parsed;
  }

  const keys = Object.keys(body);
  switch (route.name) {
    case "accountEvents":
    case "listDevices":
    case "enrollTotp":
      return keys.length === 0 ? { body } : null;
    case "saveNotifications": {
      const state = parseNotificationState(body);
      return state ? { body: state } : null;
    }
    case "saveEmailPreferences":
      return keys.length === 1 && typeof body.marketingEmailsEnabled === "boolean"
        ? { body: { marketingEmailsEnabled: body.marketingEmailsEnabled } }
        : null;
    case "confirmTotp":
      return typeof body.code === "string" &&
        totpCodePattern.test(body.code) &&
        keys.every(
          (key) =>
            key === "code" || key === "mode" || key === "recoveryCodeHashes",
        ) &&
        (body.mode === undefined ||
          body.mode === "new_browser" ||
          body.mode === "every_sign_in") &&
        (body.recoveryCodeHashes === undefined ||
          (idem &&
            Array.isArray(body.recoveryCodeHashes) &&
            body.recoveryCodeHashes.length ===
              AUTHENTICATOR_RECOVERY_CODE_COUNT &&
            new Set(body.recoveryCodeHashes).size ===
              AUTHENTICATOR_RECOVERY_CODE_COUNT &&
            body.recoveryCodeHashes.every(
              (hash) => typeof hash === "string" && /^[\w-]{43}$/.test(hash),
            )))
        ? { body, ...(idem ? { idempotencyKey: idem } : {}) }
        : null;
    case "disableTotp":
      return keys.length === 1 && validAuthenticatorSignInCode(body.code)
        ? { body, ...(idem ? { idempotencyKey: idem } : {}) }
        : null;
    case "verifyTotp": {
      const purpose = body.purpose ?? "session";
      if (
        typeof body.code !== "string" ||
        (purpose === "session"
          ? !validAuthenticatorSignInCode(body.code)
          : !totpCodePattern.test(body.code)) ||
        (purpose !== "session" && purpose !== "approval")
      )
        return null;
      if (purpose === "session") {
        return keys.every((k) => k === "code" || k === "purpose")
          ? { body }
          : null;
      }
      return keys.every(
        (k) => k === "code" || k === "purpose" || k === "target",
      ) &&
        typeof body.target === "string" &&
        pairingPattern.test(body.target)
        ? { body }
        : null;
    }
    case "revokeDevice":
    case "deleteAccount":
      if (keys.length === 0)
        return { body, ...(idem ? { idempotencyKey: idem } : {}) };
      return keys.length === 1 &&
        typeof body.totpCode === "string" &&
        totpCodePattern.test(body.totpCode)
        ? { body, ...(idem ? { idempotencyKey: idem } : {}) }
        : null;
  }
}

function fingerprint(route: RouteMatch): string {
  return createHash("sha256")
    .update(
      route.name +
        "\n" +
        (route.name === "revokeDevice" ? route.targetDeviceId : ""),
    )
    .digest("base64url");
}

async function attemptAccountShutdown(subject: string) {
  if (process.env.ACCOUNT_REMOVAL_WORKER_ENABLED !== "true") {
    await finishAccountShutdown(subject);
    return;
  }
  try {
    await finishAccountShutdown(subject, AbortSignal.timeout(1000));
  } catch {
    console.info(JSON.stringify({ event: "account_shutdown_deferred" }));
  }
}

async function resumeAccountDeletion(
  subject: string,
  profile: Record<string, AttributeValue>,
) {
  const deletionRequestedAt = profile.deletionRequestedAt?.S;
  const deletionScheduledFor = profile.deletionScheduledFor?.S;
  if (!deletionRequestedAt || !deletionScheduledFor)
    return reply(503, { error: "unavailable" });
  try {
    if (!profile.deletionShutdownAt?.S) await attemptAccountShutdown(subject);
    return reply(202, {
      accountStatus: "deleting",
      deletionRequestedAt,
      deletionScheduledFor,
    });
  } catch (error) {
    logUnavailableError("account_shutdown_unavailable", error);
    return reply(503, { error: "unavailable" });
  }
}

async function batchDeleteAccessRecords(
  table: string,
  subject: string,
  recordIds: readonly string[],
) {
  for (let i = 0; i < recordIds.length; i += 25) {
    const chunk = recordIds.slice(i, i + 25);
    if (chunk.length === 1) {
      await db.send(
        new DeleteItemCommand({
          TableName: table,
          Key: { subject: S(subject), recordId: S(chunk[0]!) },
        }),
      );
      continue;
    }
    let pending = chunk.map((id) => ({
      DeleteRequest: { Key: { subject: S(subject), recordId: S(id) } },
    }));
    try {
      for (let attempt = 0; attempt < 4 && pending.length > 0; attempt += 1) {
        if (attempt > 0) {
          await new Promise((resolve) => setTimeout(resolve, 25 * attempt));
        }
        const res = await db.send(
          new BatchWriteItemCommand({ RequestItems: { [table]: pending } }),
        );
        const next = res.UnprocessedItems?.[table];
        pending = Array.isArray(next)
          ? (next.filter((w) => w.DeleteRequest?.Key) as typeof pending)
          : [];
      }
      if (pending.length > 0) {
        await Promise.all(
          pending.map((w) =>
            db.send(
              new DeleteItemCommand({
                TableName: table,
                Key: w.DeleteRequest.Key,
              }),
            ),
          ),
        );
      }
    } catch (err) {
      const errName = (err as { name?: string } | null)?.name;
      if (errName === "AccessDeniedException") {
        await Promise.all(
          chunk.map((id) =>
            db.send(
              new DeleteItemCommand({
                TableName: table,
                Key: { subject: S(subject), recordId: S(id) },
              }),
            ),
          ),
        );
        continue;
      }
      throw err;
    }
  }
}

async function cleanupAccessRecords(
  table: string,
  subject: string,
  prefixes: readonly string[],
  predicate: (item: Record<string, AttributeValue>) => boolean,
) {
  // PERF-6: Query only targeted recordId prefixes with ProjectionExpression
  // instead of scanning thousands of idem# / security-event# rows.
  const matchedIds = new Set<string>();
  await Promise.all(
    prefixes.map(async (prefix) => {
      let startKey: Record<string, AttributeValue> | undefined;
      do {
        const page = await db.send(
          new QueryCommand({
            TableName: table,
            KeyConditionExpression:
              "subject = :sub AND begins_with(recordId, :prefix)",
            ProjectionExpression: "recordId, deviceId",
            ExpressionAttributeValues: {
              ":sub": S(subject),
              ":prefix": S(prefix),
            },
            ExclusiveStartKey: startKey,
          }),
        );
        for (const item of page.Items ?? []) {
          if (item.recordId?.S && predicate(item)) {
            matchedIds.add(item.recordId.S);
          }
        }
        startKey = page.LastEvaluatedKey;
      } while (startKey);
    }),
  );
  if (matchedIds.size > 0) {
    await batchDeleteAccessRecords(table, subject, [...matchedIds]);
  }
}

export async function handler(event: GatewayEvent) {
  if (!hasValidOriginProxySecret(event)) return reply(403, { error: "forbidden" });
  const route = matchRoute(event);
  const origin = process.env.DEVICE_API_ORIGIN;
  if (!route || !origin) return reply(404, { error: "not_found" });

  const auth = accessClaims(event);
  if (!auth) return reply(401, { error: "unauthorized" });
  const grant = validGrant(auth.claims);
  if (!auth.scopes?.includes(scope) || !grant)
    return reply(403, { error: "forbidden" });

  const input = parseInput(route, event);
  if (!input) return reply(400, { error: "invalid_request" });

  const now = clock();
  const needsRecentAuth =
    route.method !== "GET" &&
    route.name !== "revokeDevice" &&
    route.name !== "saveNotifications" &&
    route.name !== "saveEmailPreferences" &&
    (route.name !== "verifyTotp" || input.body.purpose === "approval");
  let deadline = Number(auth.claims.exp);
  const recent = needsRecentAuth ? recentAuthDeadline(auth.claims, now) : null;
  const mayRetryConfirmation =
    route.name === "confirmTotp" && input.idempotencyKey;
  if (needsRecentAuth && !recent && !mayRetryConfirmation)
    return reply(403, { error: "recent_sign_in_required" });
  if (recent) deadline = recent;

  const proof = await deviceProof(event, route.path, origin, route.method);
  if (!proof) return reply(403, { error: "invalid_device_proof" });

  const profilesTable = process.env.PROFILES_TABLE!;
  const devicesTable = process.env.DEVICES_TABLE!;
  const accessTable = process.env.DEVICE_ACCESS_TABLE!;
  const kmsKeyId = process.env.TOTP_KMS_KEY_ID ?? "";
  const owner = { subject: S(auth.subject) };
  const actorKey = { ...owner, deviceId: S(proof.deviceId) };

  const eligibleActor = eligibleActorCondition(
    devicesTable,
    actorKey,
    proof.publicKey,
  );
  const proofPut = proofReplayPut(accessTable, owner, proof);

  try {
    const idemRecordId = input.idempotencyKey
      ? "idem#" + route.name + "#" + input.idempotencyKey
      : undefined;
    const [{ Item: actor }, { Item: profile }, idemResult] = await Promise.all([
      db.send(
        new GetItemCommand({
          TableName: devicesTable,
          Key: actorKey,
          ConsistentRead: true,
          ProjectionExpression: "publicKey, deviceStatus",
        }),
      ),
      db.send(
        new GetItemCommand({
          TableName: profilesTable,
          Key: owner,
          ConsistentRead: true,
          ProjectionExpression:
            "accountStatus, authenticatorState, authenticatorGeneration, authenticatorMode, authenticatorRecoveryHashes, totpCiphertext, pendingTotpCiphertext, pendingTotpExpiry, pendingTotpDeviceId, lastTotpStep, totpFailedAttempts, totpLockUntil, firstDeviceId, deletionRequestedAt, deletionScheduledFor, deletionShutdownAt",
        }),
      ),
      idemRecordId
        ? db.send(
            new GetItemCommand({
              TableName: accessTable,
              Key: { ...owner, recordId: S(idemRecordId) },
              ConsistentRead: true,
            }),
          )
        : Promise.resolve({ Item: undefined }),
    ]);

    if (
      actor?.publicKey?.S === proof.publicKey &&
      actor.deviceStatus?.S === "revoked"
    )
      return reply(403, { error: "device_revoked" });
    if (
      actor?.deviceStatus?.S !== "active" ||
      actor.publicKey?.S !== proof.publicKey
    )
      return reply(403, { error: "device_authorization_denied" });

    const reqFingerprint =
      route.name === "confirmTotp"
        ? createHash("sha256")
            .update(
              JSON.stringify([
                route.name,
                proof.deviceId,
                input.body.mode,
                input.body.recoveryCodeHashes,
              ]),
            )
            .digest("base64url")
        : fingerprint(route);
    const status = profile?.accountStatus?.S;
    if (route.name === "deleteAccount" && profile && status === "deleting")
      return resumeAccountDeletion(auth.subject, profile);
    if (idemResult.Item && status === "active") {
      if (idemResult.Item.fingerprint?.S !== reqFingerprint)
        return reply(409, { error: "idempotency_conflict" });
      const cachedStatus = Number(idemResult.Item.responseStatus?.N ?? 200);
      const cachedBody = idemResult.Item.responseBody?.S;
      const factor = profile?.authenticatorState?.S;
      const mode =
        profile?.authenticatorMode?.S === "new_browser"
          ? "new_browser"
          : "every_sign_in";
      const generation = Number(profile?.authenticatorGeneration?.N ?? 0);
      let replayStepupCheck: TransactWriteItem[] = [];
      if (
        route.name !== "confirmTotp" &&
        factor === "enrolled" &&
        mode === "every_sign_in"
      ) {
        const stepupKey = await verifyActiveStepupGrant({
          db,
          accessTable,
          subject: auth.subject,
          grant,
          deviceId: proof.deviceId,
          generation,
          now,
        });
        if (!stepupKey) return reply(403, { error: "authenticator_required" });
        replayStepupCheck = [
          stepupGrantCondition(
            accessTable,
            stepupKey,
            proof.deviceId,
            generation,
            now,
          ),
        ];
      }
      if (route.name === "confirmTotp") {
        const cachedGeneration =
          cachedBody && JSON.parse(cachedBody).generation;
        if (
          profile?.authenticatorState?.S !== "enrolled" ||
          cachedGeneration !== profile.authenticatorGeneration?.N
        )
          return reply(409, { error: "authenticator_enrollment_unavailable" });
        await transactWriteWithConflictRetry(db, [eligibleActor, proofPut]);
        return reply(200, { authenticatorState: "enrolled" });
      }
      await transactWriteWithConflictRetry(db, [eligibleActor, ...replayStepupCheck, proofPut]);
      return cachedBody
        ? reply(cachedStatus, JSON.parse(cachedBody) as object)
        : reply(cachedStatus);
    }

    if (needsRecentAuth && !recent)
      return reply(403, { error: "recent_sign_in_required" });

    const factor = profile?.authenticatorState?.S;
    if (
      !profile ||
      status !== "active" ||
      (factor !== "disabled" && factor !== "enrolled")
    )
      return reply(403, { error: "forbidden" });
    const generation = Number(profile.authenticatorGeneration?.N ?? 0);

    const mode =
      profile.authenticatorMode?.S === "new_browser"
        ? "new_browser"
        : "every_sign_in";

    if (
      route.method === "GET" ||
      route.name === "saveNotifications" ||
      route.name === "saveEmailPreferences"
    ) {
      let stepupCheck: TransactWriteItem[] = [];
      if (factor === "enrolled" && mode === "every_sign_in") {
        const stepupKey = await verifyActiveStepupGrant({
          db,
          accessTable,
          subject: auth.subject,
          grant,
          deviceId: proof.deviceId,
          generation,
          now,
        });
        if (!stepupKey) return reply(403, { error: "authenticator_required" });
        stepupCheck = [
          stepupGrantCondition(
            accessTable,
            stepupKey,
            proof.deviceId,
            generation,
            now,
          ),
        ];
      }
      const baseProfileCondition = activeProfileAuthCondition({
        profilesTable,
        owner,
        factor,
        generation,
        requireNewBrowserMode: factor === "enrolled" && mode === "new_browser",
      });
      const profileAction: TransactWriteItem =
        route.name === "saveEmailPreferences"
          ? {
              Update: {
                TableName: baseProfileCondition.ConditionCheck!.TableName,
                Key: baseProfileCondition.ConditionCheck!.Key,
                ConditionExpression:
                  baseProfileCondition.ConditionCheck!.ConditionExpression,
                UpdateExpression:
                  "SET marketingEmailsEnabled = :marketingEmailsEnabled, updatedAt = :updatedAt",
                ExpressionAttributeValues: {
                  ...baseProfileCondition.ConditionCheck!
                    .ExpressionAttributeValues,
                  ":marketingEmailsEnabled": {
                    BOOL: Boolean(input.body.marketingEmailsEnabled),
                  },
                  ":updatedAt": S(new Date(now * 1000).toISOString()),
                },
              },
            }
          : baseProfileCondition;
      const notificationPut =
        route.name === "saveNotifications"
          ? [
              notificationStateWrite(
                accessTable,
                auth.subject,
                parseNotificationState(input.body)!,
              ),
            ]
          : [];
      await transactWriteWithConflictRetry(db, [
            eligibleActor,
            profileAction,
            ...stepupCheck,
            ...notificationPut,
            proofPut,
      ]);
      if (route.name === "saveEmailPreferences") {
        return reply(200, {
          marketingEmailsEnabled: Boolean(input.body.marketingEmailsEnabled),
        });
      }
      if (route.name === "saveNotifications") {
        return reply(204);
      }
      if (route.name === "accountEvents") {
        const [events, notificationState] = await Promise.all([
          recentAccountEvents(db, accessTable, auth.subject, now),
          readNotificationState(db, accessTable, auth.subject),
        ]);
        return reply(200, {
          events,
          ...(notificationState ? { notificationState } : {}),
        });
      }
      const listed = await db.send(
        new QueryCommand({
          TableName: devicesTable,
          KeyConditionExpression: "subject = :sub",
          ExpressionAttributeValues: { ":sub": S(auth.subject) },
          ConsistentRead: true,
          ProjectionExpression:
            "deviceId, deviceStatus, registeredAt, revokedAt, approvedBy, lastSessionAt, lastSessionIp, devicePlatform",
        }),
      );
      const devices = (listed.Items ?? []).map((item) => ({
        deviceId: item.deviceId?.S ?? "",
        status: item.deviceStatus?.S ?? "unknown",
        registration: item.approvedBy?.S ? "additional" : "first",
        registeredAt: item.registeredAt?.S ?? "",
        ...(item.lastSessionAt?.S
          ? { lastSessionAt: item.lastSessionAt.S }
          : {}),
        ...(item.lastSessionIp?.S
          ? { lastSessionIp: item.lastSessionIp.S }
          : {}),
        ...(item.devicePlatform?.S ? { platform: item.devicePlatform.S } : {}),
        ...(item.revokedAt?.S ? { revokedAt: item.revokedAt.S } : {}),
      }));
      return reply(200, {
        authenticatorState: factor,
        ...(factor === "enrolled" ? { authenticatorMode: mode } : {}),
        currentDeviceId: proof.deviceId,
        devices,
      });
    }

    const idemPut = (status: number, payload?: object): TransactWriteItem[] =>
      idemRecordId
        ? [
            {
              Put: {
                TableName: accessTable,
                Item: {
                  ...owner,
                  recordId: S(idemRecordId),
                  fingerprint: S(reqFingerprint),
                  responseStatus: N(status),
                  ...(payload
                    ? { responseBody: S(JSON.stringify(payload)) }
                    : {}),
                  expiresAt: N(now + idempotencyRetentionSeconds),
                },
                ConditionExpression: "attribute_not_exists(recordId)",
              },
            },
          ]
        : [];

    if (route.name === "enrollTotp") {
      if (factor !== "disabled" || !kmsKeyId)
        return reply(409, { error: "authenticator_already_enrolled" });
      const { raw, base32 } = generateTotpSecret();
      let ciphertext: Uint8Array;
      try {
        ciphertext = await encryptTotpSecret(kms, kmsKeyId, auth.subject, raw);
      } finally {
        raw.fill(0);
      }
      const expiresAt = Math.min(deadline, now + 600);
      await db.send(
        new TransactWriteItemsCommand({
          TransactItems: [
            eligibleActor,
            proofPut,
            {
              Update: {
                TableName: profilesTable,
                Key: owner,
                ConditionExpression:
                  "accountStatus = :active AND authenticatorState = :disabled",
                UpdateExpression:
                  "SET pendingTotpCiphertext = :cipher, pendingTotpExpiry = :exp, pendingTotpDeviceId = :device",
                ExpressionAttributeValues: {
                  ":active": active,
                  ":disabled": S("disabled"),
                  ":cipher": B(ciphertext),
                  ":exp": N(expiresAt),
                  ":device": S(proof.deviceId),
                },
              },
            },
          ],
        }),
      );
      return reply(200, { secret: base32, expiresAt });
    }

    if (route.name === "confirmTotp") {
      const recoveryHashes = input.body.recoveryCodeHashes as
        string[] | undefined;
      const pendingCipher = profile.pendingTotpCiphertext;
      if (
        factor !== "disabled" ||
        !kmsKeyId ||
        !pendingCipher?.B ||
        profile.pendingTotpDeviceId?.S !== proof.deviceId ||
        !(Number(profile.pendingTotpExpiry?.N) > now)
      )
        return reply(409, { error: "authenticator_enrollment_unavailable" });

      const checked = await checkAndVerifyTotp({
        db,
        kms,
        profilesTable,
        keyId: kmsKeyId,
        subject: auth.subject,
        profile,
        ciphertextAttr: pendingCipher.B,
        code: input.body.code,
        now,
        enforceReplay: true,
      });
      if ("errorResponse" in checked) return checked.errorResponse;

      const newGeneration = generation + 1;
      await db.send(
        new TransactWriteItemsCommand({
          TransactItems: [
            eligibleActor,
            proofPut,
            {
              Update: {
                TableName: profilesTable,
                Key: owner,
                ConditionExpression:
                  "accountStatus = :active AND authenticatorState = :disabled AND pendingTotpExpiry > :now AND pendingTotpCiphertext = :cipher AND pendingTotpDeviceId = :device AND (attribute_not_exists(authenticatorGeneration) OR authenticatorGeneration = :gen) AND (attribute_not_exists(lastTotpStep) OR lastTotpStep < :step)",
                UpdateExpression:
                  "SET authenticatorState = :enrolled, authenticatorMode = :mode, totpCiphertext = :cipher, lastTotpStep = :step, totpFailedAttempts = :zero, authenticatorGeneration = :nextGen" +
                  (recoveryHashes
                    ? ", authenticatorRecoveryHashes = :hashes"
                    : "") +
                  " REMOVE pendingTotpCiphertext, pendingTotpExpiry, pendingTotpDeviceId, totpLockUntil",
                ExpressionAttributeValues: {
                  ":active": active,
                  ":disabled": S("disabled"),
                  ":enrolled": S("enrolled"),
                  ":cipher": pendingCipher,
                  ":device": S(proof.deviceId),
                  ":mode": S(
                    input.body.mode === "new_browser"
                      ? "new_browser"
                      : "every_sign_in",
                  ),
                  ...(recoveryHashes
                    ? { ":hashes": { SS: recoveryHashes } }
                    : {}),
                  ":now": N(now),
                  ":gen": N(generation),
                  ":step": N(checked.step),
                  ":zero": N(0),
                  ":nextGen": N(newGeneration),
                },
              },
            },
            {
              Put: {
                TableName: accessTable,
                Item: {
                  ...owner,
                  recordId: S("stepup#" + grant),
                  deviceId: S(proof.deviceId),
                  grantId: S(grant),
                  generation: N(newGeneration),
                  expiresAt: N(Math.min(Number(auth.claims.exp), now + 900)),
                },
              },
            },
            ...idemPut(200, { generation: String(newGeneration) }),
            accountEventWrite(accessTable, auth.subject, "authenticator_enabled", now),
          ],
        }),
      );
      return reply(200, { authenticatorState: "enrolled" });
    }

    if (route.name === "verifyTotp") {
      if (factor !== "enrolled" || !kmsKeyId)
        return reply(409, { error: "authenticator_not_enrolled" });
      const checked = await verifyAuthenticatorSignInCode({
        db,
        kms,
        profilesTable,
        keyId: kmsKeyId,
        subject: auth.subject,
        profile,
        ciphertextAttr: profile.totpCiphertext?.B,
        code: input.body.code,
        now,
        enforceReplay: true,
      });
      if ("errorResponse" in checked) return checked.errorResponse;

      const purpose =
        input.body.purpose === "approval" ? "approval" : "session";
      const expiresAt =
        purpose === "approval"
          ? Math.min(deadline, now + 120)
          : Math.min(deadline, now + 900);
      const recordId =
        purpose === "approval"
          ? "stepup-op#" + grant + "#approval"
          : "stepup#" + grant;
      await db.send(
        new TransactWriteItemsCommand({
          TransactItems: [
            eligibleActor,
            proofPut,
            commitAuthenticatorUse(profilesTable, owner, generation, checked),
            {
              Put: {
                TableName: accessTable,
                Item: {
                  ...owner,
                  recordId: S(recordId),
                  deviceId: S(proof.deviceId),
                  grantId: S(grant),
                  generation: N(generation),
                  ...(typeof input.body.target === "string"
                    ? { target: S(input.body.target) }
                    : {}),
                  expiresAt: N(expiresAt),
                },
              },
            },
          ],
        }),
      );
      return reply(200, { verified: true, expiresAt });
    }

    if (route.name === "disableTotp") {
      if (factor !== "enrolled" || !kmsKeyId)
        return reply(409, { error: "authenticator_not_enrolled" });
      const checked = await verifyAuthenticatorSignInCode({
        db,
        kms,
        profilesTable,
        keyId: kmsKeyId,
        subject: auth.subject,
        profile,
        ciphertextAttr: profile.totpCiphertext?.B,
        code: input.body.code,
        now,
        enforceReplay: true,
      });
      if ("errorResponse" in checked) return checked.errorResponse;
      const consumption = authenticatorConsumption(checked);

      const payload = { authenticatorState: "disabled" as const };
      await db.send(
        new TransactWriteItemsCommand({
          TransactItems: [
            eligibleActor,
            proofPut,
            ...idemPut(200, payload),
            accountEventWrite(accessTable, auth.subject, "authenticator_disabled", now),
            {
              Update: {
                TableName: profilesTable,
                Key: owner,
                ConditionExpression: `accountStatus = :active AND authenticatorState = :enrolled AND authenticatorGeneration = :gen AND ${consumption.condition}`,
                UpdateExpression:
                  "SET authenticatorState = :disabled, totpFailedAttempts = :zero, authenticatorGeneration = authenticatorGeneration + :one REMOVE lastTotpStep, authenticatorMode, authenticatorRecoveryHashes, totpCiphertext, pendingTotpCiphertext, pendingTotpExpiry, pendingTotpDeviceId, totpLockUntil",
                ExpressionAttributeValues: {
                  ":active": active,
                  ":enrolled": S("enrolled"),
                  ":disabled": S("disabled"),
                  ":gen": N(generation),
                  ...consumption.values,
                  ":zero": N(0),
                  ":one": N(1),
                },
              },
            },
          ],
        }),
      );
      await cleanupAccessRecords(
        accessTable,
        auth.subject,
        ["stepup#", "stepup-op#"],
        (item) =>
          Boolean(item.recordId?.S?.startsWith("stepup#")) ||
          Boolean(item.recordId?.S?.startsWith("stepup-op#")),
      );
      return reply(200, payload);
    }

    // Revoke device or delete account: require fresh TOTP if enrolled.
    let totpStep: number | undefined;
    if (factor === "enrolled") {
      if (!kmsKeyId) return reply(503, { error: "unavailable" });
      if (typeof input.body.totpCode !== "string")
        return reply(403, { error: "authenticator_required" });
      const checked = await checkAndVerifyTotp({
        db,
        kms,
        profilesTable,
        keyId: kmsKeyId,
        subject: auth.subject,
        profile,
        ciphertextAttr: profile.totpCiphertext?.B,
        code: input.body.totpCode,
        now,
        enforceReplay: true,
      });
      if ("errorResponse" in checked) return checked.errorResponse;
      totpStep = checked.step;
    }

    if (route.name === "revokeDevice") {
      const targetKey = { ...owner, deviceId: S(route.targetDeviceId) };
      const { Item: target } = await db.send(
        new GetItemCommand({
          TableName: devicesTable,
          Key: targetKey,
          ConsistentRead: true,
          ProjectionExpression: "deviceStatus",
        }),
      );
      if (!target) return reply(404, { error: "not_found" });
      if (target.deviceStatus?.S === "revoked")
        return reply(409, { error: "device_already_revoked" });

      const selfTarget = route.targetDeviceId === proof.deviceId;
      const profileStepUpdate: TransactWriteItem =
        totpStep !== undefined
          ? {
              Update: {
                TableName: profilesTable,
                Key: owner,
                ConditionExpression:
                  "accountStatus = :active AND authenticatorState = :enrolled AND authenticatorGeneration = :gen AND (attribute_not_exists(lastTotpStep) OR lastTotpStep < :step)",
                UpdateExpression:
                  "SET lastTotpStep = :step, totpFailedAttempts = :zero REMOVE totpLockUntil",
                ExpressionAttributeValues: {
                  ":active": active,
                  ":enrolled": S("enrolled"),
                  ":gen": N(generation),
                  ":step": N(totpStep),
                  ":zero": N(0),
                },
              },
            }
          : {
              ConditionCheck: {
                TableName: profilesTable,
                Key: owner,
                ConditionExpression:
                  "accountStatus = :active AND authenticatorState = :disabled",
                ExpressionAttributeValues: {
                  ":active": active,
                  ":disabled": S("disabled"),
                },
              },
            };

      const targetUpdate: TransactWriteItem = {
        Update: {
          TableName: devicesTable,
          Key: targetKey,
          ReturnValuesOnConditionCheckFailure: "ALL_OLD",
          ConditionExpression: selfTarget
            ? "deviceStatus = :active AND publicKey = :key"
            : "deviceStatus = :active",
          UpdateExpression:
            "SET deviceStatus = :revoked, revokedAt = :revokedAt, revokedBy = :actor",
          ExpressionAttributeValues: {
            ":active": active,
            ":revoked": S("revoked"),
            ":revokedAt": S(new Date(now * 1000).toISOString()),
            ":actor": S(proof.deviceId),
            ...(selfTarget ? { ":key": S(proof.publicKey) } : {}),
          },
        },
      };

      await db.send(
        new TransactWriteItemsCommand({
          TransactItems: [
            ...(selfTarget ? [] : [eligibleActor]),
            profileStepUpdate,
            targetUpdate,
            proofPut,
            ...idemPut(204),
            accountEventWrite(accessTable, auth.subject, "browser_revoked", now),
          ],
        }),
      );
      await cleanupAccessRecords(
        accessTable,
        auth.subject,
        ["session#", "stepup#", "stepup-op#"],
        (item) =>
          item.deviceId?.S === route.targetDeviceId &&
          (Boolean(item.recordId?.S?.startsWith("session#")) ||
            Boolean(item.recordId?.S?.startsWith("stepup#")) ||
            Boolean(item.recordId?.S?.startsWith("stepup-op#"))),
      );
      return reply(204);
    }

    // DELETE /api/v1/user/me
    const deletionRequestedAt = new Date(now * 1000).toISOString();
    const deletionScheduledFor = new Date(
      (now + 30 * 86400) * 1000,
    ).toISOString();
    const payload = {
      accountStatus: "deleting" as const,
      deletionRequestedAt,
      deletionScheduledFor,
    };
    const profileDeletion: TransactWriteItem = {
      Update: {
        TableName: profilesTable,
        Key: owner,
        ReturnValuesOnConditionCheckFailure: "ALL_OLD",
        ConditionExpression:
          totpStep !== undefined
            ? "accountStatus = :active AND authenticatorState = :enrolled AND authenticatorGeneration = :gen AND (attribute_not_exists(lastTotpStep) OR lastTotpStep < :step)"
            : "accountStatus = :active AND authenticatorState = :disabled",
        UpdateExpression:
          totpStep !== undefined
            ? "SET accountStatus = :deleting, deletionRequestedAt = :reqAt, deletionScheduledFor = :schedAt, lastTotpStep = :step, totpFailedAttempts = :zero REMOVE totpLockUntil"
            : "SET accountStatus = :deleting, deletionRequestedAt = :reqAt, deletionScheduledFor = :schedAt",
        ExpressionAttributeValues: {
          ":active": active,
          ":deleting": S("deleting"),
          ":reqAt": S(deletionRequestedAt),
          ":schedAt": S(deletionScheduledFor),
          ...(totpStep !== undefined
            ? {
                ":enrolled": S("enrolled"),
                ":gen": N(generation),
                ":step": N(totpStep),
                ":zero": N(0),
              }
            : { ":disabled": S("disabled") }),
        },
      },
    };
    await transactWriteWithConflictRetry(db, [
          eligibleActor,
          profileDeletion,
          proofPut,
          ...idemPut(202, payload),
    ]);
    await attemptAccountShutdown(auth.subject);
    return reply(202, payload);
  } catch (error) {
    if (error instanceof TransactionCanceledException) {
      const revoked = error.CancellationReasons?.some(
        (reason) =>
          reason.Code === "ConditionalCheckFailed" &&
          reason.Item?.publicKey?.S === proof.publicKey &&
          reason.Item.deviceStatus?.S === "revoked",
      );
      if (revoked) return reply(403, { error: "device_revoked" });
      if (route.name === "deleteAccount") {
        const [actor, profile] = error.CancellationReasons ?? [];
        if (
          actor?.Code === "None" &&
          profile?.Code === "ConditionalCheckFailed" &&
          profile.Item?.accountStatus?.S === "deleting"
        ) {
          return resumeAccountDeletion(auth.subject, profile.Item);
        }
      }
      if (
        error.CancellationReasons?.some(
          (reason) => reason.Code === "ConditionalCheckFailed",
        )
      )
        return reply(403, { error: "device_authorization_denied" });
    }
    logUnavailableError("account_management_unavailable", error, route.method + " " + route.path);
    return reply(503, { error: "unavailable" });
  }
}
