import { openShareLink, shareLinkPage } from "./share-link.js";
import { accountEventWrite } from "./account-events.js";
import { sendBrowserSecurityEmail } from "./security-email.js";
import { createHash, createPublicKey, randomBytes, verify } from "node:crypto";
import {
  DynamoDBClient,
  ConditionalCheckFailedException,
  GetItemCommand,
  QueryCommand,
  TransactionCanceledException,
  UpdateItemCommand,
  type AttributeValue,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";
import { GenerateMacCommand, KMSClient } from "@aws-sdk/client-kms";
import {
  browserEnrollmentMessage,
  passwordChangeMessage,
  recoveryChallengeDeviceMessage,
  recoveryEnvelopeChangeMessage,
  recoveryProofMessage,
  validateItemId,
  validateKeyEnvelopeV1,
  validateRecordEnvelopeV1,
  validateRecoveryEnvelopeV1,
  validateVaultId,
  type KeyEnvelopeV1,
  type RecordEnvelopeV1,
  type RecoveryEnvelopeV1,
} from "@passluma/crypto";
import {
  base64urlBytes,
  deviceProof,
  jwkThumbprint,
  parseP256Jwk,
} from "./device-proof.js";
import {
  N,
  S,
  accessClaims,
  assertAllowedKeys,
  hasValidOriginProxySecret,
  header,
  parseJsonBody,
  recentAuthDeadline,
  isTrustedBrowserSession,
  reply,
  logUnavailableError,
  transactWriteWithConflictRetry,
  validGrant,
  type GatewayEvent,
} from "./gateway.js";
import {
  activeProfileAuthCondition,
  commitAuthenticatorUse,
  eligibleActorCondition,
  proofReplayPut,
  stepupGrantCondition,
  validAuthenticatorSignInCode,
  verifyActiveStepupGrant,
  verifyAuthenticatorSignInCode,
} from "./stepup.js";
import { deviceActivity } from "./device-activity.js";
import {
  handleAttachmentRoute,
  isAttachmentRoute,
  parseAttachmentRoute,
  sweepAttachments,
  type AttachmentRoute,
} from "./attachments.js";
import {
  handleSharingRoute,
  isSharingRoute,
  parseSharingRoute,
  type SharingRoute,
} from "./sharing.js";
import {
  isSyncRoute,
  parseSyncRoute,
  pullSync,
  pushSync,
  pushSyncBatch,
  rotationSourceCondition,
  syncPartitionKey,
  syncRetentionSeconds,
  type SyncRoute,
} from "./sync.js";

const db = new DynamoDBClient({});
const kms = new KMSClient({});
const scope = "passluma/vault.access";
const clock = () => Math.floor(Date.now() / 1000);
const active = S("active");
const idempotencyRetentionSeconds = 30 * 86400;
const idempotencyPattern = /^[\w-]{16,128}$/;
let pilotSigningKey: Promise<Buffer> | undefined;

function syncSigningKey(
  kmsKey: string | undefined,
  localKey: string | undefined,
) {
  if (!kmsKey) return Promise.resolve(Buffer.from(localKey!, "base64url"));
  pilotSigningKey ??= kms
    .send(
      new GenerateMacCommand({
        KeyId: kmsKey,
        MacAlgorithm: "HMAC_SHA_256",
        Message: Buffer.from("PassLuma Mumbai development sync cursor key v1"),
      }),
    )
    .then(({ Mac }) => {
      if (Mac?.byteLength !== 32) throw new Error("Invalid sync signing key");
      return Buffer.from(Mac);
    })
    .catch((error: unknown) => {
      pilotSigningKey = undefined;
      throw error;
    });
  return pilotSigningKey;
}

type InitializePayload = {
  vaultId: string;
  keyVersion: 1;
  keyEnvelope: KeyEnvelopeV1;
  recoveryEnvelope?: RecoveryEnvelopeV1;
  recoveryPublicKey?: string;
  browserPublicKey?: string;
  minReaderVersion?: number;
};

type RewrapKeyPayload = {
  expectedRevision: number;
  keyVersion?: number;
  keyEnvelope: KeyEnvelopeV1;
  browserPublicKey?: string;
  passwordProof?: string;
};

type RewrapRecoveryPayload = {
  expectedRevision: number;
  passwordProof?: string;
} & (
  | { disable: true }
  | { recoveryEnvelope: RecoveryEnvelopeV1; recoveryPublicKey: string }
);

type RotateKeyStageItem = {
  itemId: string;
  clientRevision: number;
  envelope: RecordEnvelopeV1;
};

type RotateKeyPayload =
  | {
    phase: "stage";
    expectedRevision: number;
    keyVersion: number;
    rotationId: string;
    sourceCursor?: string;
    items: RotateKeyStageItem[];
  }
  | {
    phase: "commit";
    expectedRevision: number;
    keyVersion: number;
    rotationId: string;
    sourceCursor?: string;
    itemCount: number;
    keyEnvelope: KeyEnvelopeV1;
    recoveryEnvelope?: RecoveryEnvelopeV1;
    recoveryPublicKey?: string;
    disableRecovery?: true;
    browserPublicKey?: string;
    minReaderVersion?: number;
  };

type RecoveryChallengePayload = {
  passwordLogin: boolean;
  candidateKey: { key: ReturnType<typeof createPublicKey>; jwk: string };
  candidateDeviceId: string;
  totpCode?: string;
};

type RecoveryEnrollPayload = {
  passwordLogin: boolean;
  challenge: string;
  deviceSignature: string;
  recoverySignature: string;
};

type RouteMatch =
  | SyncRoute
  | AttachmentRoute
  | SharingRoute
  | { name: "getVault"; path: "/api/v1/vault"; method: "GET" }
  | {
    name: "initialize";
    path: "/api/v1/vault/initialize";
    method: "POST";
    payload: InitializePayload;
    idempotencyKey: string;
  }
  | {
    name: "rewrapKey";
    path: "/api/v1/vault/key-envelope";
    method: "PATCH";
    payload: RewrapKeyPayload;
    idempotencyKey: string;
  }
  | {
    name: "rotateKey";
    path: "/api/v1/vault/rotate-key";
    method: "POST";
    payload: RotateKeyPayload;
    idempotencyKey: string;
  }
  | {
    name: "rewrapRecovery";
    path: "/api/v1/vault/recovery-envelope";
    method: "POST";
    payload: RewrapRecoveryPayload;
    idempotencyKey: string;
  }
  | {
    name: "recoveryChallenge";
    path:
    "/api/v1/vault/recovery/challenge" | "/api/v1/vault/browser/challenge";
    method: "POST";
    payload: RecoveryChallengePayload;
  }
  | {
    name: "recoveryEnroll";
    path: "/api/v1/vault/recovery/enroll" | "/api/v1/vault/browser/enroll";
    method: "POST";
    payload: RecoveryEnrollPayload;
  };

function validateEd25519PublicKey(value: unknown): string {
  if (!base64urlBytes(value, 32)) {
    throw new Error("Invalid recovery public key encoding");
  }
  // Confirms the Ed25519 curve point / JWK structure at API boundary.
  createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: value },
    format: "jwk",
  });
  return value;
}

function parseReaderVersion(event: GatewayEvent): number | null {
  const raw = header(event, "x-passluma-reader-version");
  if (raw === undefined) return 1;
  if (!/^[1-9]\d{0,2}$/.test(raw)) return null;
  const parsed = Number(raw);
  return Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= 100
    ? parsed
    : null;
}

function validateMinReaderVersion(value: unknown): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 1 ||
    value > 2
  ) {
    throw new Error("Invalid minReaderVersion");
  }
  return value;
}

function parseRoute(
  event: GatewayEvent,
  browserSignInEnabled: boolean,
): { route: RouteMatch } | { error: ReturnType<typeof reply> } {
  const key = event.routeKey;
  const passwordLogin =
    key === "POST /api/v1/vault/browser/challenge" ||
    key === "POST /api/v1/vault/browser/enroll";
  if (passwordLogin && !browserSignInEnabled)
    return { error: reply(404, { error: "not_found" }) };
  if (isSyncRoute(key)) {
    const route = parseSyncRoute(event);
    return route
      ? { route }
      : { error: reply(400, { error: "invalid_request" }) };
  }
  if (isAttachmentRoute(key)) {
    return parseAttachmentRoute(event);
  }
  if (isSharingRoute(key)) {
    return parseSharingRoute(event);
  }
  if (
    key !== "GET /api/v1/vault" &&
    key !== "POST /api/v1/vault/initialize" &&
    key !== "PATCH /api/v1/vault/key-envelope" &&
    key !== "POST /api/v1/vault/rotate-key" &&
    key !== "POST /api/v1/vault/recovery-envelope" &&
    key !== "POST /api/v1/vault/recovery/challenge" &&
    key !== "POST /api/v1/vault/recovery/enroll" &&
    !passwordLogin
  ) {
    return { error: reply(404, { error: "not_found" }) };
  }
  if (event.rawQueryString || event.isBase64Encoded) {
    return { error: reply(400, { error: "invalid_request" }) };
  }
  const idem = header(event, "idempotency-key");

  if (key === "GET /api/v1/vault") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return {
      route: { name: "getVault", path: "/api/v1/vault", method: "GET" },
    };
  }

  const body = parseJsonBody(
    event,
    key === "POST /api/v1/vault/rotate-key" ? 2 * 1024 * 1024 : 4096,
  );
  if (!body) return { error: reply(400, { error: "invalid_request" }) };

  if (
    key === "POST /api/v1/vault/recovery/challenge" ||
    key === "POST /api/v1/vault/browser/challenge"
  ) {
    try {
      assertAllowedKeys(body, ["x", "y", "totpCode"]);
      const candidateKey = parseP256Jwk(body.x, body.y);
      if (!candidateKey) {
        return { error: reply(400, { error: "invalid_public_key" }) };
      }
      if (
        body.totpCode !== undefined &&
        !validAuthenticatorSignInCode(body.totpCode)
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "recoveryChallenge",
          path: passwordLogin
            ? "/api/v1/vault/browser/challenge"
            : "/api/v1/vault/recovery/challenge",
          method: "POST",
          payload: {
            passwordLogin,
            candidateKey,
            candidateDeviceId: jwkThumbprint(candidateKey.jwk),
            ...(typeof body.totpCode === "string"
              ? { totpCode: body.totpCode }
              : {}),
          },
        },
      };
    } catch {
      return { error: reply(400, { error: "invalid_request" }) };
    }
  }

  if (
    key === "POST /api/v1/vault/recovery/enroll" ||
    key === "POST /api/v1/vault/browser/enroll"
  ) {
    try {
      assertAllowedKeys(body, [
        "challenge",
        "deviceSignature",
        "recoverySignature",
      ]);
      if (
        !base64urlBytes(body.challenge, 32) ||
        !base64urlBytes(body.deviceSignature, 64) ||
        !base64urlBytes(body.recoverySignature, 64)
      ) {
        return { error: reply(400, { error: "invalid_proof" }) };
      }
      return {
        route: {
          name: "recoveryEnroll",
          path: passwordLogin
            ? "/api/v1/vault/browser/enroll"
            : "/api/v1/vault/recovery/enroll",
          method: "POST",
          payload: {
            passwordLogin,
            challenge: body.challenge,
            deviceSignature: body.deviceSignature,
            recoverySignature: body.recoverySignature,
          },
        },
      };
    } catch {
      return { error: reply(400, { error: "invalid_request" }) };
    }
  }

  if (!idem || !idempotencyPattern.test(idem)) {
    return { error: reply(400, { error: "invalid_request" }) };
  }

  try {
    if (key === "POST /api/v1/vault/initialize") {
      assertAllowedKeys(body, [
        "vaultId",
        "keyVersion",
        "keyEnvelope",
        "recoveryEnvelope",
        "recoveryPublicKey",
        "browserPublicKey",
        "minReaderVersion",
      ]);
      if (body.keyVersion !== undefined && body.keyVersion !== 1) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      const hasRecoveryEnvelope = body.recoveryEnvelope !== undefined;
      const hasRecoveryPublicKey = body.recoveryPublicKey !== undefined;
      if (hasRecoveryEnvelope !== hasRecoveryPublicKey) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "initialize",
          path: "/api/v1/vault/initialize",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            vaultId: validateVaultId(body.vaultId),
            keyVersion: 1,
            keyEnvelope: validateKeyEnvelopeV1(body.keyEnvelope),
            ...(hasRecoveryEnvelope
              ? {
                recoveryEnvelope: validateRecoveryEnvelopeV1(
                  body.recoveryEnvelope,
                ),
                recoveryPublicKey: validateEd25519PublicKey(
                  body.recoveryPublicKey,
                ),
              }
              : {}),
            ...(!browserSignInEnabled || body.browserPublicKey === undefined
              ? {}
              : {
                browserPublicKey: validateEd25519PublicKey(
                  body.browserPublicKey,
                ),
              }),
            ...(body.minReaderVersion === undefined
              ? {}
              : {
                minReaderVersion: validateMinReaderVersion(
                  body.minReaderVersion,
                ),
              }),
          },
        },
      };
    }

    if (key === "PATCH /api/v1/vault/key-envelope") {
      assertAllowedKeys(body, [
        "expectedRevision",
        "keyVersion",
        "keyEnvelope",
        "browserPublicKey",
        "passwordProof",
      ]);
      if (
        !Number.isSafeInteger(body.expectedRevision) ||
        (body.expectedRevision as number) < 1 ||
        (body.keyVersion !== undefined &&
          (!Number.isSafeInteger(body.keyVersion) ||
            (body.keyVersion as number) < 1)) ||
        (body.passwordProof !== undefined &&
          (!browserSignInEnabled ||
            !base64urlBytes(body.passwordProof, 64) ||
            body.keyVersion === undefined ||
            body.browserPublicKey === undefined))
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "rewrapKey",
          path: "/api/v1/vault/key-envelope",
          method: "PATCH",
          idempotencyKey: idem,
          payload: {
            expectedRevision: body.expectedRevision as number,
            ...(body.keyVersion !== undefined
              ? { keyVersion: body.keyVersion as number }
              : {}),
            keyEnvelope: validateKeyEnvelopeV1(body.keyEnvelope),
            ...(typeof body.passwordProof === "string"
              ? { passwordProof: body.passwordProof }
              : {}),
            ...(!browserSignInEnabled || body.browserPublicKey === undefined
              ? {}
              : {
                browserPublicKey: validateEd25519PublicKey(
                  body.browserPublicKey,
                ),
              }),
          },
        },
      };
    }

    if (key === "POST /api/v1/vault/rotate-key") {
      const sourceCursor = body.sourceCursor;
      if (sourceCursor !== undefined &&
          (typeof sourceCursor !== "string" || !/^[\w-]{1,384}\.[\w-]{43}$/.test(sourceCursor))) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      if (body.phase === "stage") {
        assertAllowedKeys(body, [
          "phase",
          "expectedRevision",
          "keyVersion",
          "rotationId",
          "sourceCursor",
          "items",
        ]);
        if (
          !Number.isSafeInteger(body.expectedRevision) ||
          (body.expectedRevision as number) < 1 ||
          !Number.isSafeInteger(body.keyVersion) ||
          (body.keyVersion as number) < 2 ||
          typeof body.rotationId !== "string" ||
          !/^[\w-]{16,64}$/.test(body.rotationId) ||
          !Array.isArray(body.items) ||
          body.items.length < 1 ||
          body.items.length > 20
        ) {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        const seen = new Set<string>();
        const items: RotateKeyStageItem[] = [];
        for (const raw of body.items) {
          if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
            return { error: reply(400, { error: "invalid_request" }) };
          }
          const entry = raw as Record<string, unknown>;
          assertAllowedKeys(entry, ["itemId", "clientRevision", "envelope"]);
          const itemId = validateItemId(entry.itemId);
          if (
            seen.has(itemId) ||
            !Number.isSafeInteger(entry.clientRevision) ||
            (entry.clientRevision as number) < 1
          ) {
            return { error: reply(400, { error: "invalid_request" }) };
          }
          seen.add(itemId);
          items.push({
            itemId,
            clientRevision: entry.clientRevision as number,
            envelope: validateRecordEnvelopeV1(entry.envelope),
          });
        }
        return {
          route: {
            name: "rotateKey",
            path: "/api/v1/vault/rotate-key",
            method: "POST",
            idempotencyKey: idem,
            payload: {
              phase: "stage",
              expectedRevision: body.expectedRevision as number,
              keyVersion: body.keyVersion as number,
              rotationId: body.rotationId,
              ...(sourceCursor ? { sourceCursor } : {}),
              items,
            },
          },
        };
      }
      if (body.phase === "commit") {
        assertAllowedKeys(body, [
          "phase",
          "expectedRevision",
          "keyVersion",
          "rotationId",
          "sourceCursor",
          "itemCount",
          "keyEnvelope",
          "recoveryEnvelope",
          "recoveryPublicKey",
          "disableRecovery",
          "browserPublicKey",
          "minReaderVersion",
        ]);
        if (
          !Number.isSafeInteger(body.expectedRevision) ||
          (body.expectedRevision as number) < 1 ||
          !Number.isSafeInteger(body.keyVersion) ||
          (body.keyVersion as number) < 2 ||
          typeof body.rotationId !== "string" ||
          !/^[\w-]{16,64}$/.test(body.rotationId) ||
          !Number.isSafeInteger(body.itemCount) ||
          (body.itemCount as number) < 0 ||
          (body.itemCount as number) > 10_000
        ) {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        const hasRecoveryEnvelope = body.recoveryEnvelope !== undefined;
        const hasRecoveryPublicKey = body.recoveryPublicKey !== undefined;
        if (
          hasRecoveryEnvelope !== hasRecoveryPublicKey ||
          (body.disableRecovery !== undefined &&
            (body.disableRecovery !== true || hasRecoveryEnvelope))
        ) {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        return {
          route: {
            name: "rotateKey",
            path: "/api/v1/vault/rotate-key",
            method: "POST",
            idempotencyKey: idem,
            payload: {
              phase: "commit",
              expectedRevision: body.expectedRevision as number,
              keyVersion: body.keyVersion as number,
              rotationId: body.rotationId,
              ...(sourceCursor ? { sourceCursor } : {}),
              itemCount: body.itemCount as number,
              keyEnvelope: validateKeyEnvelopeV1(body.keyEnvelope),
              ...(hasRecoveryEnvelope
                ? {
                  recoveryEnvelope: validateRecoveryEnvelopeV1(
                    body.recoveryEnvelope,
                  ),
                  recoveryPublicKey: validateEd25519PublicKey(
                    body.recoveryPublicKey,
                  ),
                }
                : {}),
              ...(body.disableRecovery === true
                ? { disableRecovery: true as const }
                : {}),
              ...(!browserSignInEnabled || body.browserPublicKey === undefined
                ? {}
                : {
                  browserPublicKey: validateEd25519PublicKey(
                    body.browserPublicKey,
                  ),
                }),
              ...(body.minReaderVersion === undefined
                ? {}
                : {
                  minReaderVersion: validateMinReaderVersion(
                    body.minReaderVersion,
                  ),
                }),
            },
          },
        };
      }
      return { error: reply(400, { error: "invalid_request" }) };
    }

    assertAllowedKeys(body, [
      "expectedRevision",
      "disable",
      "recoveryEnvelope",
      "recoveryPublicKey",
      "passwordProof",
    ]);
    if (
      !Number.isSafeInteger(body.expectedRevision) ||
      (body.expectedRevision as number) < 1 ||
      (body.passwordProof !== undefined &&
        (!browserSignInEnabled || !base64urlBytes(body.passwordProof, 64)))
    ) {
      return { error: reply(400, { error: "invalid_request" }) };
    }
    if (
      body.disable !== undefined &&
      (body.disable !== true ||
        body.recoveryEnvelope !== undefined ||
        body.recoveryPublicKey !== undefined)
    )
      return { error: reply(400, { error: "invalid_request" }) };
    return {
      route: {
        name: "rewrapRecovery",
        path: "/api/v1/vault/recovery-envelope",
        method: "POST",
        idempotencyKey: idem,
        payload: {
          expectedRevision: body.expectedRevision as number,
          ...(typeof body.passwordProof === "string"
            ? { passwordProof: body.passwordProof }
            : {}),
          ...(body.disable === true
            ? { disable: true as const }
            : {
              recoveryEnvelope: validateRecoveryEnvelopeV1(
                body.recoveryEnvelope,
              ),
              recoveryPublicKey: validateEd25519PublicKey(
                body.recoveryPublicKey,
              ),
            }),
        },
      },
    };
  } catch {
    return { error: reply(400, { error: "invalid_request" }) };
  }
}

function serializeVaultItem(item: Record<string, AttributeValue>) {
  const keyEnv = item.keyEnvelope?.S;
  const recEnv = item.recoveryEnvelope?.S;
  const vaultId = item.vaultId?.S;
  const recoveryPublicKey = item.recoveryPublicKey?.S;
  const revision = Number(item.revision?.N);
  const keyVersion = Number(item.keyVersion?.N);
  if (
    !vaultId ||
    !keyEnv ||
    Boolean(recEnv) !== Boolean(recoveryPublicKey) ||
    !Number.isSafeInteger(revision) ||
    !Number.isSafeInteger(keyVersion)
  ) {
    return null;
  }
  const minReaderRaw = item.minReaderVersion?.N;
  const minReaderVersion =
    minReaderRaw !== undefined ? Number(minReaderRaw) : undefined;
  if (
    minReaderVersion !== undefined &&
    (!Number.isSafeInteger(minReaderVersion) || minReaderVersion < 1)
  ) {
    return null;
  }
  return {
    vaultId,
    revision,
    keyVersion,
    keyEnvelope: JSON.parse(keyEnv) as KeyEnvelopeV1,
    ...(recEnv && recoveryPublicKey
      ? {
        recoveryEnvelope: JSON.parse(recEnv) as RecoveryEnvelopeV1,
        recoveryPublicKey,
      }
      : {}),
    ...(item.browserPublicKey?.S
      ? { browserPublicKey: item.browserPublicKey.S }
      : {}),
    ...(minReaderVersion !== undefined && minReaderVersion > 1
      ? { minReaderVersion }
      : {}),
  };
}

function fingerprint(name: string, payload: unknown): string {
  return createHash("sha256")
    .update(name + "\n" + JSON.stringify(payload))
    .digest("base64url");
}

function stepupProfileCondition(
  profilesTable: string,
  owner: { subject: AttributeValue },
  factor: "disabled" | "enrolled",
  generation: number,
  matchDisabledGeneration = false,
  requireNewBrowserMode = false,
): TransactWriteItem {
  return activeProfileAuthCondition({
    profilesTable,
    owner,
    factor,
    generation,
    requireNewBrowserMode,
    requireFirstDevice: true,
    matchDisabledGeneration,
  });
}

export async function handler(event: GatewayEvent | { task: "sweep-attachments" }) {
  if ("task" in event) {
    const { SYNC_TABLE, ATTACHMENT_SYNC_TABLE, VAULTS_TABLE, ATTACHMENTS_BUCKET } = process.env;
    const table = ATTACHMENT_SYNC_TABLE ?? SYNC_TABLE;
    if (!table || !VAULTS_TABLE || !ATTACHMENTS_BUCKET) {
      throw new Error("Attachment cleanup configuration is incomplete.");
    }
    await sweepAttachments(db, table, VAULTS_TABLE, ATTACHMENTS_BUCKET, clock());
    return reply(200);
  }
  if (!hasValidOriginProxySecret(event)) {
    return reply(403, { error: "forbidden" });
  }
  if (event.routeKey === "GET /share") return shareLinkPage();
  if (event.routeKey === "POST /share/open") {
    const table = process.env.SHARING_TABLE;
    return table
      ? openShareLink(db, table, event, clock(), process.env.DEVICE_ACCESS_TABLE)
      : reply(404);
  }
  const origin = process.env.DEVICE_API_ORIGIN;
  if (!origin) return reply(404, { error: "not_found" });

  const auth = accessClaims(event);
  if (!auth) return reply(401, { error: "unauthorized" });
  const grant = validGrant(auth.claims);
  if (!auth.scopes?.includes(scope) || !grant) {
    return reply(403, { error: "forbidden" });
  }

  const clientReaderVersion = parseReaderVersion(event);
  if (clientReaderVersion === null) {
    return reply(400, { error: "invalid_request" });
  }
  const syncAccountEnabled =
    process.env.ENABLE_VAULT_SYNC_ALL_ACCOUNTS === "true" ||
    auth.subject === process.env.SYNC_PILOT_SUBJECT;
  const browserSignInEnabled =
    process.env.ENABLE_BROWSER_SIGN_IN === "true" && syncAccountEnabled;
  const parsed = parseRoute(event, browserSignInEnabled);
  if ("error" in parsed) return parsed.error;
  const { route } = parsed;
  const syncing =
    route.name === "syncPull" ||
    route.name === "syncPush" ||
    route.name === "syncPushBatch";
  const hasPasswordProof =
    (route.name === "rewrapKey" || route.name === "rewrapRecovery") &&
    route.payload.passwordProof !== undefined;
  const trustedBrowserEligible =
    route.name === "getVault" ||
    syncing ||
    hasPasswordProof ||
    isAttachmentRoute(event.routeKey) ||
    isSharingRoute(event.routeKey);
  if (isTrustedBrowserSession(auth.claims) && !trustedBrowserEligible) {
    return reply(403, { error: "recent_sign_in_required" });
  }
  const syncTable = process.env.SYNC_TABLE;
  const cursorKey = process.env.SYNC_CURSOR_KEY;
  const cursorKmsKey = process.env.SYNC_CURSOR_KMS_KEY;
  if (
    syncing &&
    (!syncTable ||
      (cursorKmsKey ? !syncAccountEnabled : !base64urlBytes(cursorKey, 32)))
  ) {
    return reply(404, { error: "not_found" });
  }

  const profilesTable = process.env.PROFILES_TABLE!;
  const devicesTable = process.env.DEVICES_TABLE!;
  const accessTable = process.env.DEVICE_ACCESS_TABLE!;
  const vaultsTable = process.env.VAULTS_TABLE!;
  const kmsKeyId = process.env.TOTP_KMS_KEY_ID ?? "";
  const owner = { subject: S(auth.subject) };
  const now = clock();

  const needsRecentAuth =
    ((route.name === "rewrapKey" || route.name === "rewrapRecovery") &&
      !hasPasswordProof) ||
    route.name === "rotateKey" ||
    route.name === "recoveryChallenge" ||
    route.name === "recoveryEnroll";
  let deadline = Number(auth.claims.exp);
  if (needsRecentAuth) {
    const recent = recentAuthDeadline(auth.claims, now);
    if (!recent) return reply(403, { error: "recent_sign_in_required" });
    deadline = recent;
  }

  if (route.name === "recoveryChallenge" || route.name === "recoveryEnroll") {
    return handleTotalLossRecovery({
      event,
      route,
      authSubject: auth.subject,
      grant,
      owner,
      deadline,
      now,
      profilesTable,
      devicesTable,
      accessTable,
      vaultsTable,
      kmsKeyId,
    });
  }

  const proof = await deviceProof(
    event,
    route.path,
    origin,
    route.method,
    route.name === "syncPull" ? (event.rawQueryString ?? "") : undefined,
  );
  if (!proof) return reply(403, { error: "invalid_device_proof" });

  const actorKey = { ...owner, deviceId: S(proof.deviceId) };
  const idemRecordId =
    "idempotencyKey" in route
      ? "idem#vault_" + route.name + "#" + route.idempotencyKey
      : undefined;

  let vaultWriteIndex = -1;
  const rotationFenceIndexes: number[] = [];
  let idemWriteIndex = -1;

  try {
    const [
      { Item: actor },
      { Item: profile },
      { Item: vaultItem },
      idemResult,
    ] = await Promise.all([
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
            "accountStatus, authenticatorState, authenticatorGeneration, authenticatorMode, firstDeviceId",
        }),
      ),
      db.send(
        new GetItemCommand({
          TableName: vaultsTable,
          Key: owner,
          ConsistentRead: true,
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
    ) {
      return reply(403, { error: "device_revoked" });
    }
    if (
      actor?.deviceStatus?.S !== "active" ||
      actor.publicKey?.S !== proof.publicKey
    ) {
      return reply(403, { error: "device_authorization_denied" });
    }

    const status = profile?.accountStatus?.S;
    const reqFingerprint =
      "payload" in route ? fingerprint(route.name, route.payload) : "";
    const factor = profile?.authenticatorState?.S;
    if (
      !profile ||
      status !== "active" ||
      !profile.firstDeviceId?.S ||
      (factor !== "disabled" && factor !== "enrolled")
    ) {
      return reply(403, { error: "forbidden" });
    }
    const generation = Number(profile.authenticatorGeneration?.N ?? 0);

    let stepupKey: {
      subject: AttributeValue;
      recordId: AttributeValue;
    } | null = null;
    if (
      factor === "enrolled" &&
      profile.authenticatorMode?.S !== "new_browser"
    ) {
      stepupKey = await verifyActiveStepupGrant({
        db,
        accessTable,
        subject: auth.subject,
        grant,
        deviceId: proof.deviceId,
        generation,
        now,
      });
      if (!stepupKey) return reply(403, { error: "authenticator_required" });
    }

    const requireNewBrowserMode =
      factor === "enrolled" && profile.authenticatorMode?.S === "new_browser";
    const eligibleActor = eligibleActorCondition(
      devicesTable,
      actorKey,
      proof.publicKey,
    );
    const proofPut = proofReplayPut(accessTable, owner, proof);
    const stepupCheck = stepupKey
      ? [
          stepupGrantCondition(
            accessTable,
            stepupKey,
            proof.deviceId,
            generation,
            now,
          ),
        ]
      : [];

    const tx: TransactWriteItem[] = [
      eligibleActor,
      stepupProfileCondition(
        profilesTable,
        owner,
        factor,
        generation,
        false,
        requireNewBrowserMode,
      ),
      ...stepupCheck,
      proofPut,
    ];

    if (idemResult.Item) {
      if (idemResult.Item.fingerprint?.S !== reqFingerprint) {
        return reply(409, { error: "idempotency_conflict" });
      }
      await transactWriteWithConflictRetry(db, tx);
      const cachedStatus = Number(idemResult.Item.responseStatus?.N ?? 200);
      const cachedBody = idemResult.Item.responseBody?.S;
      return cachedBody
        ? reply(cachedStatus, JSON.parse(cachedBody) as object)
        : reply(cachedStatus);
    }

    const vault = vaultItem ? serializeVaultItem(vaultItem) : null;
    if (route.name === "getVault") {
      if (!vault) return reply(404, { error: "vault_not_found" });
      await transactWriteWithConflictRetry(db, tx);
      return reply(200, {
        ...vault,
        ...(browserSignInEnabled ? { browserSignInEligible: true } : {}),
        ...(browserSignInEnabled && vault.browserPublicKey
          ? { passwordChangeProofSupported: true }
          : {}),
      });
    }

    if (
      route.name === "attachmentsQuota" ||
      route.name === "attachmentsUploadUrl" ||
      route.name === "attachmentsComplete" ||
      route.name === "attachmentsDownloadUrl" ||
      route.name === "attachmentsDelete"
    ) {
      if (cursorKmsKey && !syncAccountEnabled) return reply(404, { error: "attachments_unavailable" });
      if (!vault || !vaultItem) return reply(404, { error: "vault_not_found" });
      return await handleAttachmentRoute({
        db,
        route,
        subject: auth.subject,
        vaultItem,
        vault,
        clientReaderVersion,
        now,
        vaultsTable,
        syncTable: syncTable ?? "",
        accessTable,
        baseTx: tx,
        ...(idemRecordId ? { idemRecordId } : {}),
        reqFingerprint,
      });
    }

    if (
      route.name === "sharingCreateLink" ||
      route.name === "sharingListLinks" ||
      route.name === "sharingRevokeLink" ||
      route.name === "sharingGetIdentity" ||
      route.name === "sharingPutIdentity" ||
      route.name === "sharingLookupRecipient" ||
      route.name === "sharingListShares" ||
      route.name === "sharingCreateShare" ||
      route.name === "sharingRespond" ||
      route.name === "sharingUpdateItem" ||
      route.name === "sharingUpdateAccess" ||
      route.name === "sharingRevoke" ||
      route.name === "sharingHistory"
    ) {
      return await handleSharingRoute({
        db,
        route,
        subject: auth.subject,
        issuer: String(auth.claims.iss),
        vault,
        clientReaderVersion,
        now,
        accessTable,
        baseTx: tx,
        ...(idemRecordId ? { idemRecordId } : {}),
        reqFingerprint,
      });
    }

    if (
      route.name === "syncPull" ||
      route.name === "syncPush" ||
      route.name === "syncPushBatch"
    ) {
      if (!vault) return reply(404, { error: "vault_not_found" });
      const currentMinReaderVersion = vault.minReaderVersion ?? 1;
      if (currentMinReaderVersion > clientReaderVersion) {
        return reply(426, {
          error: "client_update_required",
          minReaderVersion: currentMinReaderVersion,
        });
      }
      if (
        route.name === "syncPush" &&
        route.mutation.kind === "upsert" &&
        (route.mutation.requiredReaderVersion ?? 1) > clientReaderVersion
      ) {
        return reply(400, { error: "invalid_request" });
      }
      if (
        route.name === "syncPushBatch" &&
        route.mutations.some(
          (mutation) =>
            mutation.kind === "upsert" &&
            (mutation.requiredReaderVersion ?? 1) > clientReaderVersion,
        )
      ) {
        return reply(400, { error: "invalid_request" });
      }
      const baseAuthorization: TransactWriteItem[] = [
        eligibleActor,
        stepupProfileCondition(
          profilesTable,
          owner,
          factor,
          generation,
          false,
          requireNewBrowserMode,
        ),
        ...stepupCheck,
        {
          ConditionCheck: {
            TableName: vaultsTable,
            Key: owner,
            ReturnValuesOnConditionCheckFailure: "ALL_OLD",
            ConditionExpression:
              "vaultId = :vault AND keyVersion = :version AND (attribute_not_exists(minReaderVersion) OR minReaderVersion <= :readerVer)",
            ExpressionAttributeValues: {
              ":vault": S(vault.vaultId),
              ":version": N(vault.keyVersion),
              ":readerVer": N(clientReaderVersion),
            },
          },
        },
      ];
      const context = {
        db,
        table: syncTable!,
        signingKey: await syncSigningKey(cursorKmsKey, cursorKey),
        subject: auth.subject,
        vault,
        now,
        authorization: baseAuthorization,
        proofWrite: proofPut,
        readerGate: {
          vaultsTable,
          owner,
          clientReaderVersion,
          currentMinReaderVersion,
          vaultCheckIndex: baseAuthorization.length - 1,
        },
      };
      if (route.name === "syncPull") {
        return await pullSync(context, route.cursor, route.pageSize);
      }
      return route.name === "syncPushBatch"
        ? await pushSyncBatch(context, route.mutations)
        : await pushSync(context, route.mutation);
    }

    const nowIso = new Date(now * 1000).toISOString();

    if (route.name === "initialize") {
      if (vaultItem) {
        return reply(409, { error: "vault_already_initialized" });
      }
      if (
        route.payload.minReaderVersion !== undefined &&
        route.payload.minReaderVersion > clientReaderVersion
      ) {
        return reply(400, { error: "invalid_request" });
      }
      const initialMinReaderVersion =
        route.payload.minReaderVersion !== undefined &&
        route.payload.minReaderVersion > 1
          ? route.payload.minReaderVersion
          : undefined;
      const responsePayload = {
        vaultId: route.payload.vaultId,
        revision: 1,
        keyVersion: 1,
        keyEnvelope: route.payload.keyEnvelope,
        ...(route.payload.recoveryEnvelope && route.payload.recoveryPublicKey
          ? {
            recoveryEnvelope: route.payload.recoveryEnvelope,
            recoveryPublicKey: route.payload.recoveryPublicKey,
          }
          : {}),
        ...(route.payload.browserPublicKey
          ? { browserPublicKey: route.payload.browserPublicKey }
          : {}),
        ...(initialMinReaderVersion !== undefined
          ? { minReaderVersion: initialMinReaderVersion }
          : {}),
      };
      idemWriteIndex = tx.length;
      tx.push({
        Put: {
          TableName: accessTable,
          Item: {
            ...owner,
            recordId: S(idemRecordId!),
            fingerprint: S(reqFingerprint),
            responseStatus: N(201),
            responseBody: S(JSON.stringify(responsePayload)),
            expiresAt: N(now + idempotencyRetentionSeconds),
          },
          ConditionExpression: "attribute_not_exists(recordId)",
        },
      });
      vaultWriteIndex = tx.length;
      tx.push({
        Put: {
          TableName: vaultsTable,
          Item: {
            ...owner,
            vaultId: S(route.payload.vaultId),
            revision: N(1),
            keyVersion: N(1),
            keyEnvelope: S(JSON.stringify(route.payload.keyEnvelope)),
            ...(route.payload.recoveryEnvelope &&
              route.payload.recoveryPublicKey
              ? {
                recoveryEnvelope: S(
                  JSON.stringify(route.payload.recoveryEnvelope),
                ),
                recoveryPublicKey: S(route.payload.recoveryPublicKey),
              }
              : {}),
            ...(route.payload.browserPublicKey
              ? { browserPublicKey: S(route.payload.browserPublicKey) }
              : {}),
            ...(initialMinReaderVersion !== undefined
              ? { minReaderVersion: N(initialMinReaderVersion) }
              : {}),
            createdAt: S(nowIso),
            updatedAt: S(nowIso),
          },
          ConditionExpression: "attribute_not_exists(subject)",
        },
      });
      await transactWriteWithConflictRetry(db, tx);
      return reply(201, responsePayload);
    }

    if (!vault) {
      return reply(404, { error: "vault_not_found" });
    }
    if (route.name === "rotateKey") {
      const currentMinReaderVersion = vault.minReaderVersion ?? 1;
      if (currentMinReaderVersion > clientReaderVersion) {
        return reply(426, {
          error: "client_update_required",
          minReaderVersion: currentMinReaderVersion,
        });
      }
      if (
        route.payload.phase === "commit" &&
        route.payload.minReaderVersion !== undefined &&
        route.payload.minReaderVersion > clientReaderVersion
      ) {
        return reply(400, { error: "invalid_request" });
      }
      if (route.payload.keyVersion <= vault.keyVersion) {
        return reply(409, { error: "vault_key_changed" });
      }
      if (route.payload.keyVersion !== vault.keyVersion + 1) {
        return reply(400, { error: "invalid_request" });
      }
    }
    if (route.payload.expectedRevision !== vault.revision) {
      return reply(409, { error: "vault_revision_conflict" });
    }

    const nextRevision = vault.revision + 1;
    let responsePayload: Record<string, unknown>;
    let vaultUpdate: TransactWriteItem;

    if (route.name === "rotateKey") {
      const targetPartition = syncPartitionKey(
        auth.subject,
        vault.vaultId,
        route.payload.keyVersion,
      );
      if (syncTable) {
        if (!route.payload.sourceCursor) {
          return reply(409, { error: "rotation_sync_required" });
        }
        const source = rotationSourceCondition({
          table: syncTable,
          signingKey: await syncSigningKey(cursorKmsKey, cursorKey),
          subject: auth.subject,
          vault,
          now,
        }, route.payload.sourceCursor);
        if (!source) return reply(409, { error: "rotation_sync_required" });
        rotationFenceIndexes.push(tx.length);
        tx.push(source);
      }
      const rotationSource = createHash("sha256").update(route.payload.sourceCursor ?? "").digest("base64url");
      const stageKey = { vaultKey: S(targetPartition), entryKey: S("rotation-stage") };
      const sourceVaultCondition = {
        TableName: vaultsTable,
        Key: owner,
        ReturnValuesOnConditionCheckFailure: "ALL_OLD" as const,
        ConditionExpression:
          "revision = :expectedRev AND keyVersion = :oldKv AND (attribute_not_exists(minReaderVersion) OR minReaderVersion <= :readerVer)",
        ExpressionAttributeValues: {
          ":expectedRev": N(vault.revision),
          ":oldKv": N(vault.keyVersion),
          ":readerVer": N(clientReaderVersion),
        },
      };
      if (route.payload.phase === "stage") {
        if (!syncTable) {
          return reply(404, { error: "not_found" });
        }
        const stageResponse = { staged: route.payload.items.length };
        idemWriteIndex = tx.length;
        tx.push({
          Put: {
            TableName: accessTable,
            Item: {
              ...owner,
              recordId: S(idemRecordId!),
              fingerprint: S(reqFingerprint),
              responseStatus: N(200),
              responseBody: S(JSON.stringify(stageResponse)),
              expiresAt: N(now + idempotencyRetentionSeconds),
            },
            ConditionExpression: "attribute_not_exists(recordId)",
          },
        });
        vaultWriteIndex = tx.length;
        tx.push(
          { ConditionCheck: sourceVaultCondition },
          { Put: {
            TableName: syncTable,
            Item: {
              ...stageKey,
              rotationId: S(route.payload.rotationId),
              rotationSource: S(rotationSource),
              stamp: S(randomBytes(16).toString("base64url")),
            },
          } },
        );
        const sourcePartition = syncPartitionKey(auth.subject, vault.vaultId, vault.keyVersion);
        const originals = await Promise.all(route.payload.items.map(({ itemId }) =>
          db.send(new GetItemCommand({
            TableName: syncTable,
            Key: { vaultKey: S(sourcePartition), entryKey: S("item#" + itemId) },
            ProjectionExpression: "attachmentIds",
            ConsistentRead: true,
          })),
        ));
        for (const [index, item] of route.payload.items.entries()) {
          const attachmentIds = originals[index]?.Item?.attachmentIds;
          tx.push({
            Put: {
              TableName: syncTable,
              Item: {
                vaultKey: S(targetPartition),
                entryKey: S("item#" + item.itemId),
                itemId: S(item.itemId),
                revision: N(1),
                sequence: N(1),
                keyVersion: N(route.payload.keyVersion),
                clientRevision: N(item.clientRevision),
                envelope: S(JSON.stringify(item.envelope)),
                ...(attachmentIds ? { attachmentIds } : {}),
                rotationId: S(route.payload.rotationId),
              rotationSource: S(rotationSource),
              },
            },
          });
        }
        await transactWriteWithConflictRetry(db, tx);
        return reply(200, stageResponse);
      }

      if (route.payload.itemCount > 0 && !syncTable) {
        return reply(404, { error: "not_found" });
      }
      if (syncTable) {
        const { Item: staged } = await db.send(new GetItemCommand({
          TableName: syncTable, Key: stageKey, ConsistentRead: true,
        }));
        if (route.payload.itemCount > 0 &&
            (staged?.rotationId?.S !== route.payload.rotationId ||
             staged.rotationSource?.S !== rotationSource || !staged.stamp?.S))
          return reply(409, { error: "rotation_incomplete" });
        const stageCondition: TransactWriteItem = { ConditionCheck: {
          TableName: syncTable,
          Key: stageKey,
          ...(staged?.stamp?.S ? {
            ConditionExpression: "stamp = :stageStamp",
            ExpressionAttributeValues: { ":stageStamp": staged.stamp },
          } : { ConditionExpression: "attribute_not_exists(entryKey)" }),
        }};
        rotationFenceIndexes.push(tx.length);
        tx.push(stageCondition);
        let matchingCount = 0;
        const staleKeys: AttributeValue[] = [];
        let exclusiveStartKey: Record<string, AttributeValue> | undefined;
        do {
          const queried = await db.send(
            new QueryCommand({
              TableName: syncTable,
              ConsistentRead: true,
              KeyConditionExpression:
                "#pk = :pk AND begins_with(#sk, :prefix)",
              ExpressionAttributeNames: { "#pk": "vaultKey", "#sk": "entryKey" },
              ExpressionAttributeValues: {
                ":pk": S(targetPartition),
                ":prefix": S("item#"),
              },
              ProjectionExpression: "entryKey, rotationId, rotationSource",
              ...(exclusiveStartKey
                ? { ExclusiveStartKey: exclusiveStartKey }
                : {}),
            }),
          );
          for (const entry of queried.Items ?? []) {
            if (entry.rotationId?.S === route.payload.rotationId &&
                entry.rotationSource?.S === rotationSource) {
              matchingCount++;
            } else if (entry.entryKey?.S) {
              staleKeys.push(entry.entryKey);
            }
          }
          exclusiveStartKey = queried.LastEvaluatedKey;
        } while (exclusiveStartKey);

        if (matchingCount !== route.payload.itemCount) {
          return reply(409, { error: "rotation_incomplete" });
        }
        for (let index = 0; index < staleKeys.length; index += 20) {
          try {
            await transactWriteWithConflictRetry(db, [
                { ConditionCheck: sourceVaultCondition },
                stageCondition,
                ...staleKeys.slice(index, index + 20).map((entryKey) => ({
                  Delete: {
                    TableName: syncTable,
                    Key: { vaultKey: S(targetPartition), entryKey },
                  },
                })),
            ]);
          } catch (error) {
            if (error instanceof TransactionCanceledException)
              return reply(409, { error: "rotation_sync_changed" });
            throw error;
          }
        }
      }

      const {
        browserPublicKey: oldBrowserPublicKey,
        recoveryEnvelope: oldRecoveryEnvelope,
        recoveryPublicKey: oldRecoveryPublicKey,
        ...vaultBase
      } = vault;
      const keepRecovery =
        route.payload.recoveryEnvelope && route.payload.recoveryPublicKey
          ? {
            recoveryEnvelope: route.payload.recoveryEnvelope,
            recoveryPublicKey: route.payload.recoveryPublicKey,
          }
          : undefined;
      const nextMinReaderVersion = Math.max(
        vault.minReaderVersion ?? 1,
        route.payload.minReaderVersion ?? 1,
      );
      responsePayload = {
        ...vaultBase,
        revision: nextRevision,
        keyVersion: route.payload.keyVersion,
        keyEnvelope: route.payload.keyEnvelope,
        ...(keepRecovery ?? {}),
        ...(route.payload.browserPublicKey
          ? { browserPublicKey: route.payload.browserPublicKey }
          : {}),
        ...(nextMinReaderVersion > 1
          ? { minReaderVersion: nextMinReaderVersion }
          : {}),
      };
      const setClauses = [
        "revision = :nextRev",
        "keyVersion = :nextKv",
        "keyEnvelope = :keyEnv",
        "updatedAt = :updatedAt",
      ];
      const removeClauses: string[] = [];
      const values: Record<string, AttributeValue> = {
        ":expectedRev": N(vault.revision),
        ":oldKv": N(vault.keyVersion),
        ":readerVer": N(clientReaderVersion),
        ":nextRev": N(nextRevision),
        ":nextKv": N(route.payload.keyVersion),
        ":keyEnv": S(JSON.stringify(route.payload.keyEnvelope)),
        ":updatedAt": S(nowIso),
      };
      if (nextMinReaderVersion > 1) {
        setClauses.push("minReaderVersion = :nextMinReader");
        values[":nextMinReader"] = N(nextMinReaderVersion);
      }
      if (keepRecovery) {
        setClauses.push("recoveryEnvelope = :recEnv", "recoveryPublicKey = :recPub");
        values[":recEnv"] = S(JSON.stringify(keepRecovery.recoveryEnvelope));
        values[":recPub"] = S(keepRecovery.recoveryPublicKey);
      } else if (oldRecoveryEnvelope || oldRecoveryPublicKey) {
        removeClauses.push("recoveryEnvelope", "recoveryPublicKey");
      }
      if (route.payload.browserPublicKey) {
        setClauses.push("browserPublicKey = :browserPub");
        values[":browserPub"] = S(route.payload.browserPublicKey);
      } else if (oldBrowserPublicKey) {
        removeClauses.push("browserPublicKey");
      }

      if (syncTable && route.payload.itemCount > 0) {
        tx.push(
          {
            Put: {
              TableName: syncTable,
              Item: {
                vaultKey: S(targetPartition),
                entryKey: S("head"),
                sequence: N(1),
                stamp: S(route.payload.rotationId),
              },
              ConditionExpression: "attribute_not_exists(entryKey)",
            },
          },
          {
            Put: {
              TableName: syncTable,
              Item: {
                vaultKey: S(targetPartition),
                entryKey: S("change#" + String(1).padStart(16, "0")),
                sequence: N(1),
                stamp: S(route.payload.rotationId),
                expiresAt: N(now + syncRetentionSeconds),
              },
              ConditionExpression: "attribute_not_exists(entryKey)",
            },
          },
        );
      }

      vaultUpdate = {
        Update: {
          TableName: vaultsTable,
          Key: owner,
          ReturnValuesOnConditionCheckFailure: "ALL_OLD",
          ConditionExpression:
            "attribute_exists(subject) AND revision = :expectedRev AND keyVersion = :oldKv AND (attribute_not_exists(minReaderVersion) OR minReaderVersion <= :readerVer)",
          UpdateExpression:
            "SET " +
            setClauses.join(", ") +
            (removeClauses.length ? " REMOVE " + removeClauses.join(", ") : ""),
          ExpressionAttributeValues: values,
        },
      };
    } else if (route.name === "rewrapKey") {
      if (
        route.payload.keyVersion !== undefined &&
        route.payload.keyVersion !== vault.keyVersion
      ) {
        return reply(400, { error: "invalid_request" });
      }
      const passwordProofKey = route.payload.passwordProof
        ? vault.browserPublicKey
        : undefined;
      if (route.payload.passwordProof) {
        if (!passwordProofKey || !route.payload.browserPublicKey) {
          return reply(403, { error: "invalid_password_change_proof" });
        }
        const verifier = createPublicKey({
          key: { kty: "OKP", crv: "Ed25519", x: passwordProofKey },
          format: "jwk",
        });
        const message = passwordChangeMessage(
          { issuer: String(auth.claims.iss), subject: auth.subject },
          vault.vaultId,
          vault.revision,
          vault.keyVersion,
          route.payload.keyEnvelope,
          route.payload.browserPublicKey,
        );
        if (
          !verify(
            null,
            message,
            verifier,
            Buffer.from(route.payload.passwordProof, "base64url"),
          )
        ) {
          return reply(403, { error: "invalid_password_change_proof" });
        }
      }
      const {
        browserPublicKey: oldBrowserPublicKey,
        ...vaultWithoutBrowserKey
      } = vault;
      // Old extension builds cannot provision proof for the replacement password.
      responsePayload = {
        ...vaultWithoutBrowserKey,
        revision: nextRevision,
        keyEnvelope: route.payload.keyEnvelope,
        ...(route.payload.browserPublicKey
          ? { browserPublicKey: route.payload.browserPublicKey }
          : {}),
      };
      vaultUpdate = {
        Update: {
          TableName: vaultsTable,
          Key: owner,
          ConditionExpression:
            "attribute_exists(subject) AND revision = :expectedRev AND keyVersion = :kv" +
            (passwordProofKey
              ? " AND vaultId = :proofVaultId AND browserPublicKey = :proofKey"
              : ""),
          UpdateExpression:
            "SET revision = :nextRev, keyEnvelope = :keyEnv, updatedAt = :updatedAt" +
            (route.payload.browserPublicKey
              ? ", browserPublicKey = :browserPub"
              : oldBrowserPublicKey
                ? " REMOVE browserPublicKey"
                : ""),
          ExpressionAttributeValues: {
            ":expectedRev": N(vault.revision),
            ":kv": N(vault.keyVersion),
            ":nextRev": N(nextRevision),
            ":keyEnv": S(JSON.stringify(route.payload.keyEnvelope)),
            ":updatedAt": S(nowIso),
            ...(passwordProofKey
              ? {
                  ":proofVaultId": S(vault.vaultId),
                  ":proofKey": S(passwordProofKey),
                }
              : {}),
            ...(route.payload.browserPublicKey
              ? { ":browserPub": S(route.payload.browserPublicKey) }
              : {}),
          },
        },
      };
    } else {
      const recovery = "disable" in route.payload ? undefined : route.payload;
      const passwordProofKey = route.payload.passwordProof
        ? vault.browserPublicKey
        : undefined;
      if (route.payload.passwordProof) {
        if (!passwordProofKey) {
          return reply(403, { error: "invalid_password_change_proof" });
        }
        const verifier = createPublicKey({
          key: { kty: "OKP", crv: "Ed25519", x: passwordProofKey },
          format: "jwk",
        });
        const message = recoveryEnvelopeChangeMessage(
          { issuer: String(auth.claims.iss), subject: auth.subject },
          vault.vaultId,
          vault.revision,
          recovery
            ? {
                recoveryEnvelope: recovery.recoveryEnvelope,
                recoveryPublicKey: recovery.recoveryPublicKey,
              }
            : { disable: true },
        );
        if (
          !verify(
            null,
            message,
            verifier,
            Buffer.from(route.payload.passwordProof, "base64url"),
          )
        ) {
          return reply(403, { error: "invalid_password_change_proof" });
        }
      }
      const updated = { ...vault };
      delete updated.recoveryEnvelope;
      delete updated.recoveryPublicKey;
      responsePayload = {
        ...updated,
        revision: nextRevision,
        ...(recovery
          ? {
            recoveryEnvelope: recovery.recoveryEnvelope,
            recoveryPublicKey: recovery.recoveryPublicKey,
          }
          : {}),
      };
      vaultUpdate = {
        Update: {
          TableName: vaultsTable,
          Key: owner,
          ConditionExpression:
            "attribute_exists(subject) AND revision = :expectedRev" +
            (passwordProofKey
              ? " AND vaultId = :proofVaultId AND browserPublicKey = :proofKey"
              : ""),
          UpdateExpression:
            "SET revision = :nextRev, updatedAt = :updatedAt" +
            (recovery
              ? ", recoveryEnvelope = :recEnv, recoveryPublicKey = :recPub"
              : " REMOVE recoveryEnvelope, recoveryPublicKey"),
          ExpressionAttributeValues: {
            ":expectedRev": N(vault.revision),
            ":nextRev": N(nextRevision),
            ":updatedAt": S(nowIso),
            ...(passwordProofKey
              ? {
                  ":proofVaultId": S(vault.vaultId),
                  ":proofKey": S(passwordProofKey),
                }
              : {}),
            ...(recovery
              ? {
                ":recEnv": S(JSON.stringify(recovery.recoveryEnvelope)),
                ":recPub": S(recovery.recoveryPublicKey),
              }
              : {}),
          },
        },
      };
    }

    idemWriteIndex = tx.length;
    tx.push({
      Put: {
        TableName: accessTable,
        Item: {
          ...owner,
          recordId: S(idemRecordId!),
          fingerprint: S(reqFingerprint),
          responseStatus: N(200),
          responseBody: S(JSON.stringify(responsePayload)),
          expiresAt: N(now + idempotencyRetentionSeconds),
        },
        ConditionExpression: "attribute_not_exists(recordId)",
      },
    });
    vaultWriteIndex = tx.length;
    tx.push(vaultUpdate);
    if (route.name === "rotateKey") {
      tx.push(accountEventWrite(accessTable, auth.subject, "vault_key_rotated", now));
      if (vault.recoveryPublicKey !== responsePayload.recoveryPublicKey) {
        tx.push(accountEventWrite(accessTable, auth.subject, responsePayload.recoveryPublicKey ? "recovery_key_changed" : "recovery_key_removed", now));
      }
    } else if (route.name === "rewrapKey") {
      // Legacy browser-proof provisioning resubmits the existing password envelope.
      if (route.payload.keyEnvelope.wrappedKey !== vault.keyEnvelope.wrappedKey)
        tx.push(accountEventWrite(accessTable, auth.subject, "password_changed", now));
    } else if (vault.recoveryPublicKey !== responsePayload.recoveryPublicKey) {
      tx.push(accountEventWrite(accessTable, auth.subject, responsePayload.recoveryPublicKey ? "recovery_key_changed" : "recovery_key_removed", now));
    }


    await transactWriteWithConflictRetry(db, tx);
    return reply(200, responsePayload!);
  } catch (error) {
    if (error instanceof TransactionCanceledException) {
      const reasons = error.CancellationReasons ?? [];
      if (
        reasons.some(
          (reason) =>
            reason.Code === "ConditionalCheckFailed" &&
            reason.Item?.publicKey?.S === proof.publicKey &&
            reason.Item.deviceStatus?.S === "revoked",
        )
      ) {
        return reply(403, { error: "device_revoked" });
      }
      const readerGateReason = reasons.find(
        (reason) =>
          reason.Code === "ConditionalCheckFailed" &&
          reason.Item?.minReaderVersion?.N !== undefined &&
          Number(reason.Item.minReaderVersion.N) > clientReaderVersion,
      );
      if (readerGateReason) {
        return reply(426, {
          error: "client_update_required",
          minReaderVersion: Number(readerGateReason.Item!.minReaderVersion!.N),
        });
      }
      if (rotationFenceIndexes.some((index) => reasons[index]?.Code === "ConditionalCheckFailed"))
        return reply(409, { error: "rotation_sync_changed" });
      if (
        vaultWriteIndex >= 0 &&
        reasons[vaultWriteIndex]?.Code === "ConditionalCheckFailed"
      ) {
        return reply(409, {
          error:
            route.name === "initialize"
              ? "vault_already_initialized"
              : "vault_revision_conflict",
        });
      }
      if (
        idemWriteIndex >= 0 &&
        reasons[idemWriteIndex]?.Code === "ConditionalCheckFailed"
      ) {
        return reply(409, { error: "idempotency_conflict" });
      }
      if (reasons.some((r) => r.Code === "ConditionalCheckFailed")) {
        return reply(403, { error: "device_authorization_denied" });
      }
    }
    logUnavailableError("vault_unavailable", error, route.method + " " + route.path);
    return reply(503, { error: "unavailable" });
  }
}

async function handleTotalLossRecovery(params: {
  event: GatewayEvent;
  route: Extract<RouteMatch, { name: "recoveryChallenge" | "recoveryEnroll" }>;
  authSubject: string;
  grant: string;
  owner: { subject: AttributeValue };
  deadline: number;
  now: number;
  profilesTable: string;
  devicesTable: string;
  accessTable: string;
  vaultsTable: string;
  kmsKeyId: string;
}) {
  const {
    event,
    route,
    authSubject,
    grant,
    owner,
    deadline,
    now,
    profilesTable,
    devicesTable,
    accessTable,
    vaultsTable,
    kmsKeyId,
  } = params;
  const passwordLogin = route.payload.passwordLogin;
  const recoveryKey = {
    ...owner,
    recordId: S((passwordLogin ? "browser#" : "recovery#") + grant),
  };

  let raceIndex = -1;

  try {
    const [{ Item: profile }, { Item: vaultItem }, { Item: recoveryItem }] =
      await Promise.all([
        db.send(
          new GetItemCommand({
            TableName: profilesTable,
            Key: owner,
            ConsistentRead: true,
            ProjectionExpression:
              "accountStatus, authenticatorState, authenticatorGeneration, authenticatorRecoveryHashes, totpCiphertext, lastTotpStep, totpFailedAttempts, totpLockUntil, firstDeviceId",
          }),
        ),
        db.send(
          new GetItemCommand({
            TableName: vaultsTable,
            Key: owner,
            ConsistentRead: true,
          }),
        ),
        db.send(
          new GetItemCommand({
            TableName: accessTable,
            Key: recoveryKey,
            ConsistentRead: true,
          }),
        ),
      ]);

    const factor = profile?.authenticatorState?.S;
    if (
      !profile ||
      profile.accountStatus?.S !== "active" ||
      (factor !== "disabled" && factor !== "enrolled")
    ) {
      return reply(403, { error: "forbidden" });
    }
    if (!profile.firstDeviceId?.S)
      return reply(passwordLogin ? 404 : 403, {
        error: passwordLogin ? "vault_not_found" : "forbidden",
      });
    const generation = Number(profile.authenticatorGeneration?.N ?? 0);
    const vault = vaultItem ? serializeVaultItem(vaultItem) : null;
    if (!vault)
      return passwordLogin
        ? reply(409, { error: "vault_creation_pending" })
        : reply(404, { error: "vault_not_found" });
    const verificationKey = passwordLogin
      ? vault.browserPublicKey
      : vault.recoveryPublicKey;
    if (!passwordLogin && (!verificationKey || !vault.recoveryEnvelope))
      return reply(409, { error: "recovery_not_configured" });
    if (!verificationKey)
      return reply(409, { error: "browser_sign_in_unavailable" });
    const passwordVault = {
      vaultId: vault.vaultId,
      keyVersion: vault.keyVersion,
      revision: vault.revision,
      salt: vault.keyEnvelope.salt,
      kdf: vault.keyEnvelope.kdf,
      kdfVersion: vault.keyEnvelope.kdfVersion,
      m: vault.keyEnvelope.m,
      t: vault.keyEnvelope.t,
      p: vault.keyEnvelope.p,
    };
    const matchingPasswordChallenge =
      passwordLogin &&
      recoveryItem?.revision?.N === String(vault.revision) &&
      recoveryItem.generation?.N === String(generation) &&
      recoveryItem.grantId?.S === grant &&
      Number(recoveryItem.expiresAt?.N) > now;
    const vaultProofCondition: TransactWriteItem = {
      ConditionCheck: {
        TableName: vaultsTable,
        Key: owner,
        ConditionExpression: passwordLogin
          ? "browserPublicKey = :proofKey AND revision = :revision"
          : "recoveryPublicKey = :proofKey",
        ExpressionAttributeValues: {
          ":proofKey": S(verificationKey),
          ...(passwordLogin ? { ":revision": N(vault.revision) } : {}),
        },
      },
    };

    if (route.name === "recoveryChallenge") {
      const { Item: existingDevice } = await db.send(
        new GetItemCommand({
          TableName: devicesTable,
          Key: { ...owner, deviceId: S(route.payload.candidateDeviceId) },
          ConsistentRead: true,
          ProjectionExpression: "deviceStatus, publicKey",
        }),
      );
      if (
        existingDevice?.publicKey?.S === route.payload.candidateKey.jwk &&
        existingDevice.deviceStatus?.S === "revoked"
      ) {
        return reply(403, { error: "device_revoked" });
      }
      if (existingDevice?.deviceStatus?.S === "active") {
        return reply(409, { error: "device_already_active" });
      }
      if (
        matchingPasswordChallenge &&
        recoveryItem?.candidateDeviceId?.S ===
        route.payload.candidateDeviceId &&
        recoveryItem.publicKey?.S === route.payload.candidateKey.jwk
      ) {
        return reply(200, {
          challenge: recoveryItem.challenge?.S,
          candidateDeviceId: route.payload.candidateDeviceId,
          expiresAt: Number(recoveryItem.expiresAt?.N),
          vault: passwordVault,
        });
      }

      let checkedFactor:
        { step: number } | { recoveryHash: string } | undefined;
      if (factor === "enrolled") {
        if (!kmsKeyId) return reply(503, { error: "unavailable" });
        if (!route.payload.totpCode) {
          return reply(403, { error: "authenticator_required" });
        }
        const checked = await verifyAuthenticatorSignInCode({
          db,
          kms,
          profilesTable,
          keyId: kmsKeyId,
          subject: authSubject,
          profile,
          ciphertextAttr: profile.totpCiphertext?.B,
          code: route.payload.totpCode,
          now,
          enforceReplay: true,
        });
        if ("errorResponse" in checked) return checked.errorResponse;
        checkedFactor = checked;
      }

      const challenge = randomBytes(32).toString("base64url");
      const expiresAt = Math.min(deadline, now + 120);
      if (expiresAt <= now) {
        return reply(403, { error: "recent_sign_in_required" });
      }

      const profileTx =
        checkedFactor && "step" in checkedFactor
          ? commitAuthenticatorUse(
            profilesTable,
            owner,
            generation,
            checkedFactor,
          )
          : stepupProfileCondition(
            profilesTable,
            owner,
            factor,
            generation,
            passwordLogin,
          );

      await transactWriteWithConflictRetry(db, [
            profileTx,
            ...(passwordLogin ? [vaultProofCondition] : []),
            {
              Put: {
                TableName: accessTable,
                Item: {
                  ...recoveryKey,
                  challenge: S(challenge),
                  candidateDeviceId: S(route.payload.candidateDeviceId),
                  publicKey: S(route.payload.candidateKey.jwk),
                  grantId: S(grant),
                  generation: N(generation),
                  expiresAt: N(expiresAt),
                  ...(checkedFactor && "recoveryHash" in checkedFactor
                    ? {
                      authenticatorRecoveryHash: S(
                        checkedFactor.recoveryHash,
                      ),
                    }
                    : {}),
                  ...(passwordLogin ? { revision: N(vault.revision) } : {}),
                },
                ...(passwordLogin
                  ? {
                    ConditionExpression:
                      "attribute_not_exists(recordId) OR expiresAt <= :now OR revision <> :revision OR generation <> :generation",
                    ExpressionAttributeValues: {
                      ":now": N(now),
                      ":revision": N(vault.revision),
                      ":generation": N(generation),
                    },
                  }
                  : {}),
              },
            },
          ],
      );
      return reply(200, {
        challenge,
        candidateDeviceId: route.payload.candidateDeviceId,
        expiresAt,
        ...(passwordLogin ? { vault: passwordVault } : {}),
      });
    }

    // POST /api/v1/vault/recovery/enroll
    if (
      !recoveryItem ||
      recoveryItem.challenge?.S !== route.payload.challenge ||
      recoveryItem.grantId?.S !== grant ||
      Number(recoveryItem.generation?.N ?? 0) !== generation ||
      !(Number(recoveryItem.expiresAt?.N) > now) ||
      !recoveryItem.publicKey?.S ||
      !recoveryItem.candidateDeviceId?.S ||
      (passwordLogin && !matchingPasswordChallenge)
    ) {
      return reply(409, { error: "challenge_unavailable" });
    }

    const candidateDeviceId = recoveryItem.candidateDeviceId.S;
    const candidateJwk = recoveryItem.publicKey.S;
    const candidateKey = createPublicKey({
      key: JSON.parse(candidateJwk),
      format: "jwk",
    });
    const deviceSigOk = verify(
      "sha256",
      Buffer.from(
        passwordLogin
          ? browserEnrollmentMessage(route.payload.challenge, candidateDeviceId)
          : recoveryChallengeDeviceMessage(route.payload.challenge),
      ),
      { key: candidateKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(route.payload.deviceSignature, "base64url"),
    );
    if (!deviceSigOk) {
      return reply(403, { error: "invalid_device_proof" });
    }

    if (passwordLogin) {
      const bucket = Math.floor(now / 900);
      try {
        await db.send(
          new UpdateItemCommand({
            TableName: accessTable,
            Key: { ...owner, recordId: S("browser-attempts#" + bucket) },
            UpdateExpression: "SET expiresAt = :expires ADD attempts :one",
            ConditionExpression:
              "attribute_not_exists(attempts) OR attempts < :limit",
            ExpressionAttributeValues: {
              ":expires": N((bucket + 1) * 900),
              ":one": N(1),
              ":limit": N(10),
            },
          }),
        );
      } catch (cause) {
        if (cause instanceof ConditionalCheckFailedException)
          return reply(429, { error: "browser_sign_in_rate_limited" });
        throw cause;
      }
    }

    const edPublicKey = createPublicKey({
      key: { kty: "OKP", crv: "Ed25519", x: verificationKey },
      format: "jwk",
    });
    const recoverySigOk = verify(
      null,
      Buffer.from(
        passwordLogin
          ? browserEnrollmentMessage(route.payload.challenge, candidateDeviceId)
          : recoveryProofMessage(route.payload.challenge, candidateDeviceId),
      ),
      edPublicKey,
      Buffer.from(route.payload.recoverySignature, "base64url"),
    );
    if (!recoverySigOk) {
      return reply(403, {
        error: passwordLogin
          ? "invalid_browser_proof"
          : "invalid_recovery_proof",
      });
    }

    const committingNow = clock();
    if (deadline <= committingNow) {
      return reply(403, { error: "recent_sign_in_required" });
    }

    const recoveryHash = recoveryItem.authenticatorRecoveryHash?.S;
    if (
      recoveryHash &&
      !profile.authenticatorRecoveryHashes?.SS?.includes(recoveryHash)
    )
      return reply(403, { error: "invalid_recovery_code" });

    const tx: TransactWriteItem[] = [
      recoveryHash
        ? commitAuthenticatorUse(profilesTable, owner, generation, {
          recoveryHash,
        })
        : stepupProfileCondition(
          profilesTable,
          owner,
          factor,
          generation,
          passwordLogin,
        ),
      vaultProofCondition,
      {
        Delete: {
          TableName: accessTable,
          Key: recoveryKey,
          ConditionExpression:
            "challenge = :challenge AND grantId = :grant AND candidateDeviceId = :dev AND expiresAt > :now",
          ExpressionAttributeValues: {
            ":challenge": S(route.payload.challenge),
            ":grant": S(grant),
            ":dev": S(candidateDeviceId),
            ":now": N(committingNow),
          },
        },
      },
    ];
    raceIndex = tx.length;
    tx.push({
      Put: {
        TableName: devicesTable,
        Item: {
          ...owner,
          deviceId: S(candidateDeviceId),
          publicKey: S(candidateJwk),
          deviceStatus: active,
          registeredAt: S(new Date(committingNow * 1000).toISOString()),
          ...deviceActivity(event, committingNow),
          approvedBy: S(passwordLogin ? "master-password" : "recovery"),
        },
        ConditionExpression: "attribute_not_exists(deviceId)",
      },
    });
    if (factor === "enrolled") {
      tx.push({
        Put: {
          TableName: accessTable,
          Item: {
            ...owner,
            recordId: S("stepup#" + grant),
            deviceId: S(candidateDeviceId),
            grantId: S(grant),
            generation: N(generation),
            expiresAt: N(Math.min(Number(deadline), committingNow + 900)),
          },
        },
      });
    }

    tx.push(accountEventWrite(accessTable, authSubject, passwordLogin ? "browser_registered" : "browser_recovered", committingNow));
    await transactWriteWithConflictRetry(db, tx);
    await sendBrowserSecurityEmail(event, authSubject, !passwordLogin);
    return reply(201, {
      deviceId: candidateDeviceId,
      deviceStatus: "active",
      vault,
    });
  } catch (error) {
    if (error instanceof TransactionCanceledException) {
      const reasons = error.CancellationReasons ?? [];
      if (
        raceIndex >= 0 &&
        reasons[raceIndex]?.Code === "ConditionalCheckFailed"
      ) {
        return reply(409, { error: "device_already_active" });
      }
      if (reasons.some((r) => r.Code === "ConditionalCheckFailed")) {
        return reply(409, { error: "recovery_state_changed" });
      }
    }
    logUnavailableError("vault_recovery_unavailable", error, route.method + " " + route.path);
    return reply(503, { error: "unavailable" });
  }
}
