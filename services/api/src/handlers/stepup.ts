import { createHash } from "node:crypto";
import { normalizeAuthenticatorRecoveryCode } from "@passluma/crypto";
import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  GetItemCommand,
  UpdateItemCommand,
  type AttributeValue,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import type { KMSClient } from "@aws-sdk/client-kms";
import { N, S, reply } from "./gateway.js";
import {
  decryptTotpSecret,
  maxTotpFailures,
  totpLockSeconds,
  verifyTotp,
} from "./totp.js";

export async function recordTotpFailure(
  db: DynamoDBClient,
  profilesTable: string,
  subject: string,
  now: number,
  priorLockUntil = 0,
) {
  if (priorLockUntil > 0 && priorLockUntil <= now) {
    try {
      await db.send(
        new UpdateItemCommand({
          TableName: profilesTable,
          Key: { subject: S(subject) },
          ConditionExpression: "totpLockUntil <= :now",
          UpdateExpression: "SET totpFailedAttempts = :one REMOVE totpLockUntil",
          ExpressionAttributeValues: {
            ":now": N(now),
            ":one": N(1),
          },
        }),
      );
      return reply(403, { error: "invalid_authenticator_code" });
    } catch (error) {
      if (!(error instanceof ConditionalCheckFailedException)) throw error;
    }
  }
  const updated = await db.send(
    new UpdateItemCommand({
      TableName: profilesTable,
      Key: { subject: S(subject) },
      UpdateExpression:
        "SET totpFailedAttempts = if_not_exists(totpFailedAttempts, :zero) + :one",
      ExpressionAttributeValues: {
        ":zero": N(0),
        ":one": N(1),
      },
      ReturnValues: "UPDATED_NEW",
    }),
  );
  const attempts = Number(updated.Attributes?.totpFailedAttempts?.N ?? 0);
  if (attempts >= maxTotpFailures) {
    return finalizeReservedTotpFailure(db, profilesTable, subject, now, attempts);
  }
  return reply(403, { error: "invalid_authenticator_code" });
}

async function finalizeReservedTotpFailure(
  db: DynamoDBClient,
  profilesTable: string,
  subject: string,
  now: number,
  attempts: number,
  invalidError: "invalid_authenticator_code" | "invalid_recovery_code" = "invalid_authenticator_code",
) {
  if (attempts >= maxTotpFailures) {
    const retryAfter = now + totpLockSeconds;
    try {
      await db.send(
        new UpdateItemCommand({
          TableName: profilesTable,
          Key: { subject: S(subject) },
          ConditionExpression: "totpFailedAttempts >= :max",
          UpdateExpression: "SET totpLockUntil = :lock",
          ExpressionAttributeValues: {
            ":max": N(maxTotpFailures),
            ":lock": N(retryAfter),
          },
        }),
      );
    } catch (error) {
      if (!(error instanceof ConditionalCheckFailedException)) throw error;
    }
    return reply(429, { error: "authenticator_rate_limited", retryAfter });
  }
  return reply(403, { error: invalidError });
}

// Atomically reserve an attempt slot before KMS decrypt or code verification so
// parallel bursts cannot bypass the 5-attempt lockout window.
export async function reserveTotpAttempt(
  db: DynamoDBClient,
  profilesTable: string,
  subject: string,
  now: number,
  priorLockUntil = 0,
): Promise<{ attempts: number } | { errorResponse: ReturnType<typeof reply> }> {
  if (priorLockUntil > now) {
    return {
      errorResponse: reply(429, {
        error: "authenticator_rate_limited",
        retryAfter: priorLockUntil,
      }),
    };
  }
  if (priorLockUntil > 0 && priorLockUntil <= now) {
    try {
      await db.send(
        new UpdateItemCommand({
          TableName: profilesTable,
          Key: { subject: S(subject) },
          ConditionExpression: "totpLockUntil <= :now",
          UpdateExpression: "SET totpFailedAttempts = :one REMOVE totpLockUntil",
          ExpressionAttributeValues: {
            ":now": N(now),
            ":one": N(1),
          },
        }),
      );
      return { attempts: 1 };
    } catch (error) {
      if (!(error instanceof ConditionalCheckFailedException)) throw error;
    }
  }
  try {
    const updated = await db.send(
      new UpdateItemCommand({
        TableName: profilesTable,
        Key: { subject: S(subject) },
        ConditionExpression:
          "(attribute_not_exists(totpLockUntil) OR totpLockUntil <= :now) AND (attribute_not_exists(totpFailedAttempts) OR totpFailedAttempts < :max)",
        UpdateExpression:
          "SET totpFailedAttempts = if_not_exists(totpFailedAttempts, :zero) + :one",
        ExpressionAttributeValues: {
          ":now": N(now),
          ":max": N(maxTotpFailures),
          ":zero": N(0),
          ":one": N(1),
        },
        ReturnValues: "UPDATED_NEW",
      }),
    );
    return {
      attempts: Number(updated.Attributes?.totpFailedAttempts?.N ?? 1),
    };
  } catch (error) {
    if (error instanceof ConditionalCheckFailedException) {
      return {
        errorResponse: reply(429, {
          error: "authenticator_rate_limited",
          retryAfter: now + totpLockSeconds,
        }),
      };
    }
    throw error;
  }
}

export async function checkAndVerifyTotp(params: {
  db: DynamoDBClient;
  kms: KMSClient;
  profilesTable: string;
  keyId: string;
  subject: string;
  profile: Record<string, AttributeValue>;
  ciphertextAttr: Uint8Array | undefined;
  code: unknown;
  now: number;
  enforceReplay: boolean;
}): Promise<{ step: number } | { errorResponse: ReturnType<typeof reply> }> {
  const {
    db,
    kms,
    profilesTable,
    keyId,
    subject,
    profile,
    ciphertextAttr,
    code,
    now,
    enforceReplay,
  } = params;
  const lockUntil = Number(profile.totpLockUntil?.N ?? 0);
  if (lockUntil > now) {
    return {
      errorResponse: reply(429, {
        error: "authenticator_rate_limited",
        retryAfter: lockUntil,
      }),
    };
  }
  if (!ciphertextAttr) {
    return { errorResponse: reply(403, { error: "forbidden" }) };
  }
  const reserved = await reserveTotpAttempt(
    db,
    profilesTable,
    subject,
    now,
    lockUntil,
  );
  if ("errorResponse" in reserved) return reserved;
  const secret = await decryptTotpSecret(kms, keyId, subject, ciphertextAttr);
  let verification;
  try {
    verification = verifyTotp(secret, code, now);
  } finally {
    secret.fill(0);
  }
  const lastStep = Number(profile.lastTotpStep?.N ?? -1);
  if (
    !verification.matched ||
    (enforceReplay && verification.step <= lastStep)
  ) {
    return {
      errorResponse: await finalizeReservedTotpFailure(
        db,
        profilesTable,
        subject,
        now,
        reserved.attempts,
        "invalid_authenticator_code",
      ),
    };
  }
  return { step: verification.step };
}

export function validAuthenticatorSignInCode(code: unknown): code is string {
  return (
    typeof code === "string" &&
    (/^[0-9]{6}$/.test(code) ||
      normalizeAuthenticatorRecoveryCode(code) !== null)
  );
}

export async function verifyAuthenticatorSignInCode(
  params: Parameters<typeof checkAndVerifyTotp>[0],
) {
  const recoveryCode =
    typeof params.code === "string"
      ? normalizeAuthenticatorRecoveryCode(params.code)
      : null;
  if (!recoveryCode) return checkAndVerifyTotp(params);
  if (!params.ciphertextAttr)
    return { errorResponse: reply(403, { error: "forbidden" }) };

  const { db, profilesTable, subject, profile, now } = params;
  const lockUntil = Number(profile.totpLockUntil?.N ?? 0);
  const reserved = await reserveTotpAttempt(
    db,
    profilesTable,
    subject,
    now,
    lockUntil,
  );
  if ("errorResponse" in reserved) return reserved;
  const hash = createHash("sha256").update(recoveryCode).digest("base64url");
  if (!profile.authenticatorRecoveryHashes?.SS?.includes(hash)) {
    return {
      errorResponse: await finalizeReservedTotpFailure(
        db,
        profilesTable,
        subject,
        now,
        reserved.attempts,
        "invalid_recovery_code",
      ),
    };
  }
  return { recoveryHash: hash };
}

export function authenticatorConsumption(
  checked: { step: number } | { recoveryHash: string },
): {
  condition: string;
  set: string;
  consume: string;
  values: Record<string, AttributeValue>;
  used?: Record<string, AttributeValue>;
} {
  return "step" in checked
    ? {
        condition:
          "(attribute_not_exists(lastTotpStep) OR lastTotpStep < :step)",
        set: "lastTotpStep = :step, ",
        consume: "",
        values: { ":step": N(checked.step) },
      }
    : {
        condition: "contains(authenticatorRecoveryHashes, :hash)",
        set: "",
        consume: " DELETE authenticatorRecoveryHashes :used",
        values: { ":hash": S(checked.recoveryHash) },
        used: { ":used": { SS: [checked.recoveryHash] } },
      };
}

export function commitAuthenticatorUse(
  profilesTable: string,
  owner: { subject: AttributeValue },
  generation: number,
  checked: { step: number } | { recoveryHash: string },
): TransactWriteItem {
  const consumption = authenticatorConsumption(checked);
  return {
    Update: {
      TableName: profilesTable,
      Key: owner,
      ConditionExpression: `accountStatus = :active AND authenticatorState = :enrolled AND authenticatorGeneration = :gen AND ${consumption.condition}`,
      UpdateExpression: `SET ${consumption.set}totpFailedAttempts = :zero REMOVE totpLockUntil${consumption.consume}`,
      ExpressionAttributeValues: {
        ":active": S("active"),
        ":enrolled": S("enrolled"),
        ":gen": N(generation),
        ":zero": N(0),
        ...consumption.values,
        ...consumption.used,
      },
    },
  };
}

export async function verifyActiveStepupGrant(params: {
  db: DynamoDBClient;
  accessTable: string;
  subject: string;
  grant: string;
  deviceId: string;
  generation: number;
  now: number;
}) {
  const key = {
    subject: S(params.subject),
    recordId: S("stepup#" + params.grant),
  };
  const { Item: stepup } = await params.db.send(
    new GetItemCommand({
      TableName: params.accessTable,
      Key: key,
      ConsistentRead: true,
    }),
  );
  if (
    !stepup ||
    stepup.deviceId?.S !== params.deviceId ||
    Number(stepup.generation?.N) !== params.generation ||
    !(Number(stepup.expiresAt?.N) > params.now)
  ) {
    return null;
  }
  return key;
}

export function eligibleActorCondition(
  devicesTable: string | undefined,
  actorKey: Record<string, AttributeValue>,
  publicKey: string,
): TransactWriteItem {
  return {
    ConditionCheck: {
      TableName: devicesTable,
      Key: actorKey,
      ReturnValuesOnConditionCheckFailure: "ALL_OLD",
      ConditionExpression: "deviceStatus = :active AND publicKey = :key",
      ExpressionAttributeValues: {
        ":active": S("active"),
        ":key": S(publicKey),
      },
    },
  };
}

export function proofReplayPut(
  accessTable: string | undefined,
  owner: { subject: AttributeValue },
  proof: { deviceId: string; proofId: string; validUntil: number },
): TransactWriteItem {
  return {
    Put: {
      TableName: accessTable,
      Item: {
        ...owner,
        recordId: S("proof#" + proof.deviceId + "#" + proof.proofId),
        expiresAt: N(proof.validUntil),
      },
      ConditionExpression: "attribute_not_exists(recordId)",
    },
  };
}

export function stepupGrantCondition(
  accessTable: string | undefined,
  stepupKey: Record<string, AttributeValue>,
  deviceId: string,
  generation: number,
  now: number,
): TransactWriteItem {
  return {
    ConditionCheck: {
      TableName: accessTable,
      Key: stepupKey,
      ConditionExpression:
        "deviceId = :dev AND generation = :gen AND expiresAt > :now",
      ExpressionAttributeValues: {
        ":dev": S(deviceId),
        ":gen": N(generation),
        ":now": N(now),
      },
    },
  };
}

export function activeProfileAuthCondition(params: {
  profilesTable: string | undefined;
  owner: { subject: AttributeValue };
  factor: "disabled" | "enrolled";
  generation: number;
  requireNewBrowserMode?: boolean;
  requireFirstDevice?: boolean;
  matchDisabledGeneration?: boolean;
}): TransactWriteItem {
  const {
    profilesTable,
    owner,
    factor,
    generation,
    requireNewBrowserMode = false,
    requireFirstDevice = false,
    matchDisabledGeneration = false,
  } = params;
  const firstDevice = requireFirstDevice ? " AND attribute_exists(firstDeviceId)" : "";
  if (factor === "enrolled") {
    return {
      ConditionCheck: {
        TableName: profilesTable,
        Key: owner,
        ConditionExpression:
          "accountStatus = :active AND authenticatorState = :enrolled AND authenticatorGeneration = :gen" +
          (requireNewBrowserMode ? " AND authenticatorMode = :newBrowser" : "") +
          firstDevice,
        ExpressionAttributeValues: {
          ":active": S("active"),
          ":enrolled": S("enrolled"),
          ":gen": N(generation),
          ...(requireNewBrowserMode ? { ":newBrowser": S("new_browser") } : {}),
        },
      },
    };
  }
  return {
    ConditionCheck: {
      TableName: profilesTable,
      Key: owner,
      ConditionExpression:
        "accountStatus = :active AND authenticatorState = :disabled" +
        firstDevice +
        (matchDisabledGeneration
          ? generation === 0
            ? " AND (attribute_not_exists(authenticatorGeneration) OR authenticatorGeneration = :gen)"
            : " AND authenticatorGeneration = :gen"
          : ""),
      ExpressionAttributeValues: {
        ":active": S("active"),
        ":disabled": S("disabled"),
        ...(matchDisabledGeneration ? { ":gen": N(generation) } : {}),
      },
    },
  };
}
