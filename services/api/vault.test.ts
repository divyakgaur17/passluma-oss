import { createHash, randomBytes, randomUUID, sign } from "node:crypto";
import {
  ConditionalCheckFailedException,
  DynamoDBClient,
} from "@aws-sdk/client-dynamodb";
import { KMSClient } from "@aws-sdk/client-kms";
import { exportJWK, generateKeyPair, generateSecret, SignJWT } from "jose";
import {
  browserEnrollmentMaterial,
  browserEnrollmentMessage,
  generateRecoverySecret,
  initializeCloudVaultKeyMaterial,
  initializeCloudVaultMaterial,
  passwordChangeMessage,
  recoveryChallengeDeviceMessage,
  recoveryEnvelopeChangeMessage,
  rewrapCloudVaultPassword,
  rotateCloudRecoveryMaterial,
  rotateCloudVaultKeyMaterial,
  signRecoveryProof,
} from "@passluma/crypto";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { handler } from "./src/handlers/vault.js";
import { hotpCode } from "./src/handlers/totp.js";

const subject = "a0000000-0000-4000-8000-000000000011";
const grant = "b0000000-0000-4000-8000-000000000022";
const issuer =
  "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Synthetic";
const origin = "https://a123456789.execute-api.ap-south-1.amazonaws.com";
const digest = (v: string) =>
  createHash("sha256").update(v).digest("base64url");

let pair: Awaited<ReturnType<typeof generateKeyPair>>;
let jwk: Awaited<ReturnType<typeof exportJWK>>;
let deviceId: string;
let publicKeyJson: string;

beforeEach(async () => {
  pair = await generateKeyPair("ES256");
  jwk = await exportJWK(pair.publicKey);
  const normalized = { crv: "P-256", kty: "EC", x: jwk.x, y: jwk.y };
  publicKeyJson = JSON.stringify(normalized);
  deviceId = digest(publicKeyJson);
  vi.stubEnv("POOL_ISSUER", issuer);
  vi.stubEnv("APP_CLIENT_ID", "syntheticclient");
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("DEVICES_TABLE", "devices");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
  vi.stubEnv("VAULTS_TABLE", "vaults");
  vi.stubEnv("DEVICE_API_ORIGIN", origin);
  vi.stubEnv("TOTP_KMS_KEY_ID", "arn:aws:kms:ap-south-1:123456789012:key/test");
  // Dummy use to avoid tree-shaking unused import
  void generateSecret;
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

async function signedEvent(options: {
  routeKey: string;
  path: string;
  method: "GET" | "POST" | "PATCH";
  body?: string;
  query?: string;
  headers?: Record<string, string>;
  scopes?: string[];
  authTimeOffset?: number;
  withDpop?: boolean;
  clientId?: string;
}) {
  const now = Math.floor(Date.now() / 1000);
  const dpop =
    options.withDpop === false
      ? undefined
      : await new SignJWT({
          htm: options.method,
          htu: origin + options.path,
          ath: digest("access-token"),
          body_hash: digest(options.body ?? ""),
          ...(options.query !== undefined
            ? { query_hash: digest(options.query) }
            : {}),
          iat: now,
          jti: randomUUID(),
        })
          .setProtectedHeader({ typ: "dpop+jwt", jwk, alg: "ES256" })
          .sign(pair.privateKey);
  return {
    routeKey: options.routeKey,
    ...(options.query ? { rawQueryString: options.query } : {}),
    ...(options.body !== undefined ? { body: options.body } : {}),
    headers: {
      authorization: "Bearer access-token",
      ...(dpop ? { dpop } : {}),
      ...options.headers,
    },
    requestContext: {
      authorizer: {
        jwt: {
          scopes: options.scopes ?? ["passluma/vault.access"],
          claims: {
            sub: subject,
            username: subject,
            origin_jti: grant,
            token_use: "access",
            iss: issuer,
            client_id: options.clientId ?? "syntheticclient",
            auth_time: now - (options.authTimeOffset ?? 10),
            exp: now + 3600,
          },
        },
      },
    },
  };
}

test("rejects missing vault scope, unauthenticated callers, and out-of-bounds KDF params before DB", async () => {
  const sendSpy = vi.spyOn(DynamoDBClient.prototype, "send");

  const unauth = await handler({ routeKey: "GET /api/v1/vault" });
  expect(unauth.statusCode).toBe(401);

  const wrongScope = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/vault",
      path: "/api/v1/vault",
      method: "GET",
      scopes: ["passluma/profile.read"],
    }),
  );
  expect(wrongScope.statusCode).toBe(403);

  const initMaterial = await initializeCloudVaultMaterial({
    owner: { issuer, subject },
    vaultId: "vault_test_01",
    password: "synthetic-master-password-15",
    passwordEntropy: {
      kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
    },
  });

  const hugeM = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/initialize",
      path: "/api/v1/vault/initialize",
      method: "POST",
      headers: { "idempotency-key": "idem-init-bounds-test-01" },
      body: JSON.stringify({
        vaultId: initMaterial.vaultId,
        keyEnvelope: { ...initMaterial.keyEnvelope, m: 524288 },
        recoveryEnvelope: initMaterial.recoveryEnvelope,
        recoveryPublicKey: initMaterial.recoveryPublicKey,
      }),
    }),
  );
  expect(hugeM.statusCode).toBe(400);
  expect(sendSpy).not.toHaveBeenCalled();

  const partialRecovery = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/initialize",
      path: "/api/v1/vault/initialize",
      method: "POST",
      headers: { "idempotency-key": "idem-init-partial-rec-01" },
      body: JSON.stringify({
        vaultId: initMaterial.vaultId,
        keyEnvelope: initMaterial.keyEnvelope,
        recoveryPublicKey: initMaterial.recoveryPublicKey,
      }),
    }),
  );
  expect(partialRecovery.statusCode).toBe(400);
  expect(sendSpy).not.toHaveBeenCalled();
});

test("initializes vault, reads metadata, rewraps password & recovery envelopes with optimistic revision", async () => {
  const initMaterial = await initializeCloudVaultMaterial({
    owner: { issuer, subject },
    vaultId: "vault_test_02",
    password: "first-master-password-15",
    passwordEntropy: {
      kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
    },
  });

  let storedVault: Record<string, unknown> | undefined;
  let storedIdem: Record<string, unknown> | undefined;

  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
    (async (command: {
      input: Record<string, unknown>;
      constructor: { name: string };
    }) => {
      const cmd = command.constructor.name;
      if (cmd === "GetItemCommand") {
        const table = command.input.TableName as string;
        const key = command.input.Key as Record<string, { S?: string }>;
        if (table === "devices") {
          return {
            Item: {
              deviceStatus: { S: "active" },
              publicKey: { S: publicKeyJson },
            },
          };
        }
        if (table === "profiles") {
          return {
            Item: {
              accountStatus: { S: "active" },
              authenticatorState: { S: "disabled" },
              firstDeviceId: { S: deviceId },
            },
          };
        }
        if (table === "vaults") {
          return { Item: storedVault };
        }
        if (table === "access" && key.recordId?.S?.startsWith("idem#")) {
          return { Item: storedIdem };
        }
        return { Item: undefined };
      }
      if (cmd === "TransactWriteItemsCommand") {
        const items = command.input.TransactItems as Array<
          Record<
            string,
            {
              TableName: string;
              Item?: Record<string, unknown>;
              ExpressionAttributeValues?: Record<string, unknown>;
            }
          >
        >;
        for (const tx of items) {
          if (tx.Put?.TableName === "vaults") {
            storedVault = tx.Put.Item;
          }
          if (
            tx.Put?.TableName === "access" &&
            (tx.Put.Item?.recordId as { S?: string })?.S?.startsWith("idem#")
          ) {
            storedIdem = tx.Put.Item;
          }
          if (tx.Update?.TableName === "vaults" && storedVault) {
            const vals = tx.Update.ExpressionAttributeValues as Record<
              string,
              unknown
            >;
            storedVault = {
              ...storedVault,
              revision: vals[":nextRev"],
              ...(vals[":keyEnv"] ? { keyEnvelope: vals[":keyEnv"] } : {}),
              ...(vals[":recEnv"] ? { recoveryEnvelope: vals[":recEnv"] } : {}),
              ...(vals[":recPub"]
                ? { recoveryPublicKey: vals[":recPub"] }
                : {}),
            };
          }
        }
        return {};
      }
      return {};
    }) as never,
  );

  // GET before init -> 404
  const beforeInit = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/vault",
      path: "/api/v1/vault",
      method: "GET",
    }),
  );
  expect(beforeInit.statusCode).toBe(404);

  // POST initialize -> 201
  const initBody = JSON.stringify({
    vaultId: initMaterial.vaultId,
    keyEnvelope: initMaterial.keyEnvelope,
    recoveryEnvelope: initMaterial.recoveryEnvelope,
    recoveryPublicKey: initMaterial.recoveryPublicKey,
  });
  const initRes = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/initialize",
      path: "/api/v1/vault/initialize",
      method: "POST",
      headers: { "idempotency-key": "idem-vault-init-0001" },
      body: initBody,
    }),
  );
  expect(initRes.statusCode).toBe(201);
  expect(JSON.parse(initRes.body)).toMatchObject({
    vaultId: "vault_test_02",
    revision: 1,
    keyVersion: 1,
    recoveryPublicKey: initMaterial.recoveryPublicKey,
  });

  // Idempotency replay returns same 201
  const initReplay = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/initialize",
      path: "/api/v1/vault/initialize",
      method: "POST",
      headers: { "idempotency-key": "idem-vault-init-0001" },
      body: initBody,
    }),
  );
  expect(initReplay.statusCode).toBe(201);

  // Idempotency key reused with altered vaultId -> 409 conflict
  const initConflict = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/initialize",
      path: "/api/v1/vault/initialize",
      method: "POST",
      headers: { "idempotency-key": "idem-vault-init-0001" },
      body: JSON.stringify({
        vaultId: "vault_other_02",
        keyEnvelope: initMaterial.keyEnvelope,
        recoveryEnvelope: initMaterial.recoveryEnvelope,
        recoveryPublicKey: initMaterial.recoveryPublicKey,
      }),
    }),
  );
  expect(initConflict.statusCode).toBe(409);

  // Clear cached idempotency item cleanly so GET/PATCH proceed with distinct idempotency keys
  const newKeyEnv = await rewrapCloudVaultPassword({
    owner: { issuer, subject },
    vaultId: initMaterial.vaultId,
    keyVersion: 1,
    currentEnvelope: initMaterial.keyEnvelope,
    currentPassword: "first-master-password-15",
    newPassword: "second-master-password-15",
    entropy: {
      kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
    },
  });

  // Stale auth_time on PATCH -> 403 recent_sign_in_required
  const stalePatch = await handler(
    await signedEvent({
      routeKey: "PATCH /api/v1/vault/key-envelope",
      path: "/api/v1/vault/key-envelope",
      method: "PATCH",
      headers: { "idempotency-key": "idem-vault-rewrap-01" },
      authTimeOffset: 600,
      body: JSON.stringify({ expectedRevision: 1, keyEnvelope: newKeyEnv }),
    }),
  );
  expect(stalePatch.statusCode).toBe(403);
  expect(JSON.parse(stalePatch.body)).toEqual({
    error: "recent_sign_in_required",
  });

  // Wrong expectedRevision -> 409
  storedIdem = undefined;
  const wrongRev = await handler(
    await signedEvent({
      routeKey: "PATCH /api/v1/vault/key-envelope",
      path: "/api/v1/vault/key-envelope",
      method: "PATCH",
      headers: { "idempotency-key": "idem-vault-rewrap-02" },
      body: JSON.stringify({ expectedRevision: 9, keyEnvelope: newKeyEnv }),
    }),
  );
  expect(wrongRev.statusCode).toBe(409);

  // Valid PATCH updates revision to 2
  const okPatch = await handler(
    await signedEvent({
      routeKey: "PATCH /api/v1/vault/key-envelope",
      path: "/api/v1/vault/key-envelope",
      method: "PATCH",
      headers: { "idempotency-key": "idem-vault-rewrap-03" },
      body: JSON.stringify({ expectedRevision: 1, keyEnvelope: newKeyEnv }),
    }),
  );
  expect(okPatch.statusCode).toBe(200);
  expect(JSON.parse(okPatch.body)).toMatchObject({ revision: 2 });

  // Rotate recovery envelope at expectedRevision 2 -> revision 3
  storedIdem = undefined;
  const rotated = await rotateCloudRecoveryMaterial({
    owner: { issuer, subject },
    vaultId: initMaterial.vaultId,
    keyVersion: 1,
    currentEnvelope: newKeyEnv,
    password: "second-master-password-15",
  });
  const okRecoveryRotate = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/recovery-envelope",
      path: "/api/v1/vault/recovery-envelope",
      method: "POST",
      headers: { "idempotency-key": "idem-vault-recovery-01" },
      body: JSON.stringify({
        expectedRevision: 2,
        recoveryEnvelope: rotated.recoveryEnvelope,
        recoveryPublicKey: rotated.recoveryPublicKey,
      }),
    }),
  );
  expect(okRecoveryRotate.statusCode).toBe(200);
  expect(JSON.parse(okRecoveryRotate.body)).toMatchObject({
    revision: 3,
    recoveryPublicKey: rotated.recoveryPublicKey,
  });
});

test("initializes vault without recovery key, rejects premature recovery challenge, and configures recovery on demand", async () => {
  const initMaterial = await initializeCloudVaultKeyMaterial({
    owner: { issuer, subject },
    vaultId: "vault_deferred_rec_01",
    password: "deferred-master-password-15",
    passwordEntropy: {
      kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
    },
  });

  let storedVault: Record<string, unknown> | undefined;

  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
    (async (command: {
      input: Record<string, unknown>;
      constructor: { name: string };
    }) => {
      const cmd = command.constructor.name;
      if (cmd === "GetItemCommand") {
        const table = command.input.TableName as string;
        if (table === "devices") {
          return {
            Item: {
              deviceStatus: { S: "active" },
              publicKey: { S: publicKeyJson },
            },
          };
        }
        if (table === "profiles") {
          return {
            Item: {
              accountStatus: { S: "active" },
              authenticatorState: { S: "disabled" },
              firstDeviceId: { S: deviceId },
            },
          };
        }
        if (table === "vaults") {
          return { Item: storedVault };
        }
        return { Item: undefined };
      }
      if (cmd === "TransactWriteItemsCommand") {
        const items = command.input.TransactItems as Array<
          Record<
            string,
            {
              TableName: string;
              Item?: Record<string, unknown>;
              ExpressionAttributeValues?: Record<string, unknown>;
            }
          >
        >;
        for (const tx of items) {
          if (tx.Put?.TableName === "vaults") {
            storedVault = tx.Put.Item;
          }
          if (tx.Update?.TableName === "vaults" && storedVault) {
            const vals = tx.Update.ExpressionAttributeValues as Record<
              string,
              unknown
            >;
            storedVault = {
              ...storedVault,
              revision: vals[":nextRev"],
              ...(vals[":keyEnv"] ? { keyEnvelope: vals[":keyEnv"] } : {}),
              ...(vals[":recEnv"] ? { recoveryEnvelope: vals[":recEnv"] } : {}),
              ...(vals[":recPub"]
                ? { recoveryPublicKey: vals[":recPub"] }
                : {}),
            };
          }
        }
        return {};
      }
      return {};
    }) as never,
  );

  const initRes = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/initialize",
      path: "/api/v1/vault/initialize",
      method: "POST",
      headers: { "idempotency-key": "idem-deferred-init-0001" },
      body: JSON.stringify({
        vaultId: initMaterial.vaultId,
        keyEnvelope: initMaterial.keyEnvelope,
      }),
    }),
  );
  expect(initRes.statusCode).toBe(201);
  const initBody = JSON.parse(initRes.body) as Record<string, unknown>;
  expect(initBody).toMatchObject({
    vaultId: "vault_deferred_rec_01",
    revision: 1,
    keyVersion: 1,
  });
  expect(initBody.recoveryEnvelope).toBeUndefined();
  expect(initBody.recoveryPublicKey).toBeUndefined();

  const getBefore = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/vault",
      path: "/api/v1/vault",
      method: "GET",
    }),
  );
  expect(getBefore.statusCode).toBe(200);
  const getBeforeBody = JSON.parse(getBefore.body) as Record<string, unknown>;
  expect(getBeforeBody.recoveryEnvelope).toBeUndefined();
  expect(getBeforeBody.recoveryPublicKey).toBeUndefined();

  const candidatePair = await generateKeyPair("ES256");
  const candidateJwk = await exportJWK(candidatePair.publicKey);
  const prematureChallenge = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/recovery/challenge",
      path: "/api/v1/vault/recovery/challenge",
      method: "POST",
      withDpop: false,
      body: JSON.stringify({ x: candidateJwk.x, y: candidateJwk.y }),
    }),
  );
  expect(prematureChallenge.statusCode).toBe(409);
  expect(JSON.parse(prematureChallenge.body)).toEqual({
    error: "recovery_not_configured",
  });

  const generated = await rotateCloudRecoveryMaterial({
    owner: { issuer, subject },
    vaultId: initMaterial.vaultId,
    keyVersion: 1,
    currentEnvelope: initMaterial.keyEnvelope,
    password: "deferred-master-password-15",
  });
  const configureRes = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/recovery-envelope",
      path: "/api/v1/vault/recovery-envelope",
      method: "POST",
      headers: { "idempotency-key": "idem-deferred-rec-0001" },
      body: JSON.stringify({
        expectedRevision: 1,
        recoveryEnvelope: generated.recoveryEnvelope,
        recoveryPublicKey: generated.recoveryPublicKey,
      }),
    }),
  );
  expect(configureRes.statusCode).toBe(200);
  expect(JSON.parse(configureRes.body)).toMatchObject({
    revision: 2,
    recoveryEnvelope: generated.recoveryEnvelope,
    recoveryPublicKey: generated.recoveryPublicKey,
  });

  const getAfter = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/vault",
      path: "/api/v1/vault",
      method: "GET",
    }),
  );
  expect(getAfter.statusCode).toBe(200);
  expect(JSON.parse(getAfter.body)).toMatchObject({
    revision: 2,
    recoveryPublicKey: generated.recoveryPublicKey,
  });
});

test.each(["recovery", "browser"] as const)(
  "enrolls through %s with Ed25519, P-256 and an authenticator or 2FA recovery code",
  async (mode) => {
    const basePath = "/api/v1/vault/" + mode;
    const password = "recovery-master-password-15";
    if (mode === "browser") {
      vi.stubEnv("ENABLE_BROWSER_SIGN_IN", "true");
      vi.stubEnv("SYNC_PILOT_SUBJECT", "c0000000-0000-4000-8000-000000000003");
      vi.stubEnv("ENABLE_VAULT_SYNC_ALL_ACCOUNTS", "true");
    }
    const recoverySecret = generateRecoverySecret();
    const initMaterial = await initializeCloudVaultMaterial({
      owner: { issuer, subject },
      vaultId: "vault_recovery_test",
      password,
      recoverySecretOverride: recoverySecret,
      passwordEntropy: {
        kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
      },
    });

    const browser = await browserEnrollmentMaterial(
      { issuer, subject },
      initMaterial.vaultId,
      initMaterial.keyEnvelope,
      password,
    );
    let revision = 1;
    let hasBrowserVerifier = true;
    const replacementPair = await generateKeyPair("ES256");
    const replacementJwk = await exportJWK(replacementPair.publicKey);
    const replacementNormalized = {
      crv: "P-256",
      kty: "EC",
      x: replacementJwk.x,
      y: replacementJwk.y,
    };
    const replacementDeviceId = digest(JSON.stringify(replacementNormalized));

    const totpRaw = randomBytes(20);
    const currentTotp = hotpCode(totpRaw, Math.floor(Date.now() / 1000 / 30));
    const backupCode = "1111-2222-3333-4444-5555-6666";
    const backupHash = digest(backupCode.replaceAll("-", ""));
    let backupConsumed = false;

    vi.spyOn(KMSClient.prototype, "send").mockImplementation((async () => ({
      Plaintext: totpRaw,
    })) as never);

    let storedRecoveryChallenge: Record<string, unknown> | undefined;
    let enrolledDeviceItem: Record<string, unknown> | undefined;
    let attemptsExhausted = false;

    vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
      (async (command: {
        input: Record<string, unknown>;
        constructor: { name: string };
      }) => {
        const cmd = command.constructor.name;
        if (cmd === "UpdateItemCommand" && attemptsExhausted)
          throw new ConditionalCheckFailedException({ $metadata: {} });
        if (cmd === "GetItemCommand") {
          const table = command.input.TableName as string;
          const key = command.input.Key as Record<string, { S?: string }>;
          if (table === "profiles") {
            return {
              Item: {
                accountStatus: { S: "active" },
                authenticatorState: { S: "enrolled" },
                authenticatorGeneration: { N: "1" },
                totpCiphertext: { B: Uint8Array.from([1, 2, 3]) },
                firstDeviceId: { S: deviceId },
                ...(mode === "browser"
                  ? { authenticatorMode: { S: "new_browser" } }
                  : {}),
                ...(!backupConsumed
                  ? { authenticatorRecoveryHashes: { SS: [backupHash] } }
                  : {}),
              },
            };
          }
          if (table === "vaults") {
            return {
              Item: {
                subject: { S: subject },
                vaultId: { S: initMaterial.vaultId },
                revision: { N: String(revision) },
                keyVersion: { N: "1" },
                keyEnvelope: { S: JSON.stringify(initMaterial.keyEnvelope) },
                recoveryEnvelope: {
                  S: JSON.stringify(initMaterial.recoveryEnvelope),
                },
                recoveryPublicKey: { S: initMaterial.recoveryPublicKey },
                ...(hasBrowserVerifier
                  ? { browserPublicKey: { S: browser.publicKey } }
                  : {}),
              },
            };
          }
          if (table === "devices") {
            return { Item: enrolledDeviceItem };
          }
          if (table === "access" && key.recordId?.S?.startsWith(mode + "#")) {
            return { Item: storedRecoveryChallenge };
          }
          return { Item: undefined };
        }
        if (cmd === "TransactWriteItemsCommand") {
          const items = command.input.TransactItems as Array<
            Record<
              string,
              {
                TableName: string;
                Item?: Record<string, unknown>;
                ExpressionAttributeValues?: Record<string, unknown>;
                UpdateExpression?: string;
              }
            >
          >;
          for (const tx of items) {
            if (
              tx.Update?.UpdateExpression?.includes(
                "DELETE authenticatorRecoveryHashes",
              )
            ) {
              expect(tx.Update.ExpressionAttributeValues?.[":used"]).toEqual({
                SS: [backupHash],
              });
              backupConsumed = true;
            }
            if (
              tx.Put?.TableName === "access" &&
              (tx.Put.Item?.recordId as { S?: string })?.S?.startsWith(
                mode + "#",
              )
            ) {
              storedRecoveryChallenge = tx.Put.Item;
            }
            if (tx.Delete?.TableName === "access") {
              storedRecoveryChallenge = undefined;
            }
            if (tx.Put?.TableName === "devices") {
              enrolledDeviceItem = tx.Put.Item;
            }
          }
          return {};
        }
        return {};
      }) as never,
    );

    if (mode === "browser") {
      hasBrowserVerifier = false;
      const unavailable = await handler(
        await signedEvent({
          routeKey: "POST " + basePath + "/challenge",
          path: basePath + "/challenge",
          method: "POST",
          withDpop: false,
          body: JSON.stringify({ x: replacementJwk.x, y: replacementJwk.y }),
        }),
      );
      expect(unavailable.statusCode).toBe(409);
      expect(JSON.parse(unavailable.body)).toEqual({
        error: "browser_sign_in_unavailable",
      });
      expect(storedRecoveryChallenge).toBeUndefined();
      hasBrowserVerifier = true;
    }

    // Challenge without totpCode fails with 403 authenticator_required
    const noTotp = await handler(
      await signedEvent({
        routeKey: "POST " + basePath + "/challenge",
        path: basePath + "/challenge",
        method: "POST",
        withDpop: false,
        body: JSON.stringify({ x: replacementJwk.x, y: replacementJwk.y }),
      }),
    );
    expect(noTotp.statusCode).toBe(403);
    expect(JSON.parse(noTotp.body)).toEqual({
      error: "authenticator_required",
    });

    // A recovery code can authorize a new browser without spending it on the challenge.
    const okChallenge = await handler(
      await signedEvent({
        routeKey: "POST " + basePath + "/challenge",
        path: basePath + "/challenge",
        method: "POST",
        withDpop: false,
        body: JSON.stringify({
          x: replacementJwk.x,
          y: replacementJwk.y,
          totpCode: mode === "browser" ? backupCode : currentTotp,
        }),
      }),
    );
    expect(okChallenge.statusCode).toBe(200);
    expect(backupConsumed).toBe(false);
    const { challenge } = JSON.parse(okChallenge.body) as { challenge: string };

    if (mode === "browser") {
      expect(JSON.parse(okChallenge.body).vault).toEqual({
        vaultId: initMaterial.vaultId,
        revision: 1,
        keyVersion: 1,
        salt: initMaterial.keyEnvelope.salt,
        kdf: "argon2id",
        kdfVersion: 19,
        m: 16384,
        t: 1,
        p: 1,
      });
      const retryChallenge = await handler(
        await signedEvent({
          routeKey: "POST " + basePath + "/challenge",
          path: basePath + "/challenge",
          method: "POST",
          withDpop: false,
          body: JSON.stringify({ x: replacementJwk.x, y: replacementJwk.y }),
        }),
      );
      expect(retryChallenge.statusCode).toBe(200);
      expect(JSON.parse(retryChallenge.body).challenge).toBe(challenge);
    }

    const deviceSig = sign(
      "sha256",
      Buffer.from(
        mode === "browser"
          ? browserEnrollmentMessage(challenge, replacementDeviceId)
          : recoveryChallengeDeviceMessage(challenge),
      ),
      { key: replacementPair.privateKey, dsaEncoding: "ieee-p1363" } as never,
    ).toString("base64url");

    const edProof = await signRecoveryProof(
      recoverySecret,
      { issuer, subject },
      challenge,
      replacementDeviceId,
    );

    const signature =
      mode === "recovery"
        ? edProof.signature
        : Buffer.from(
            await crypto.subtle.sign(
              "Ed25519",
              browser.signingKey,
              new TextEncoder().encode(
                browserEnrollmentMessage(challenge, replacementDeviceId),
              ),
            ),
          ).toString("base64url");

    // Reject signatures that do not prove possession of the selected factor.
    const badRecoveryEnroll = await handler(
      await signedEvent({
        routeKey: "POST " + basePath + "/enroll",
        path: basePath + "/enroll",
        method: "POST",
        withDpop: false,
        body: JSON.stringify({
          challenge,
          deviceSignature: deviceSig,
          recoverySignature: Buffer.alloc(64, 1).toString("base64url"),
        }),
      }),
    );
    expect(badRecoveryEnroll.statusCode).toBe(403);
    expect(backupConsumed).toBe(false);
    expect(JSON.parse(badRecoveryEnroll.body)).toEqual({
      error:
        mode === "recovery"
          ? "invalid_recovery_proof"
          : "invalid_browser_proof",
    });

    const enroll = async () =>
      handler(
        await signedEvent({
          routeKey: "POST " + basePath + "/enroll",
          path: basePath + "/enroll",
          method: "POST",
          withDpop: false,
          body: JSON.stringify({
            challenge,
            deviceSignature: deviceSig,
            recoverySignature: signature,
          }),
        }),
      );
    if (mode === "browser") {
      revision = 2;
      expect((await enroll()).statusCode).toBe(409);
      expect(enrolledDeviceItem).toBeUndefined();
      revision = 1;
      attemptsExhausted = true;
      const throttled = await enroll();
      expect(throttled.statusCode).toBe(429);
      expect(JSON.parse(throttled.body)).toEqual({
        error: "browser_sign_in_rate_limited",
      });
      expect(enrolledDeviceItem).toBeUndefined();
      attemptsExhausted = false;
    }
    const okEnroll = await enroll();
    expect(okEnroll.statusCode).toBe(201);
    expect(backupConsumed).toBe(mode === "browser");
    expect(JSON.parse(okEnroll.body)).toMatchObject({
      deviceId: replacementDeviceId,
      deviceStatus: "active",
      vault: {
        vaultId: initMaterial.vaultId,
        recoveryPublicKey: initMaterial.recoveryPublicKey,
      },
    });
    expect(enrolledDeviceItem?.approvedBy).toEqual({
      S: mode === "browser" ? "master-password" : "recovery",
    });
    expect((await enroll()).statusCode).toBe(409);
  },
);

test("rotates cloud vault keyVersion across sync partitions and enforces completeness and version fences", async () => {
  vi.stubEnv("SYNC_TABLE", "sync");
  vi.stubEnv("ENABLE_VAULT_SYNC_ALL_ACCOUNTS", "true");
  vi.stubEnv("SYNC_CURSOR_KEY", Buffer.alloc(32, 7).toString("base64url"));

  const initMaterial = await initializeCloudVaultKeyMaterial({
    owner: { issuer, subject },
    vaultId: "vault_rotate_01",
    password: "rotate-initial-passphrase-15",
    passwordEntropy: {
      kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
    },
  });
  const rotatedRecovery = await rotateCloudRecoveryMaterial({
    owner: { issuer, subject },
    vaultId: initMaterial.vaultId,
    keyVersion: 1,
    currentEnvelope: initMaterial.keyEnvelope,
    password: "rotate-initial-passphrase-15",
    recoveryKey: generateRecoverySecret().formatted,
  });

  type MockAttr = { S?: string; N?: string };
  type MockRow = Record<string, MockAttr>;
  const tables = new Map<string, Map<string, MockRow>>([
    ["vaults", new Map()],
    ["sync", new Map()],
    ["access", new Map()],
  ]);
  tables.get("vaults")!.set(subject, {
    subject: { S: subject },
    vaultId: { S: initMaterial.vaultId },
    revision: { N: "1" },
    keyVersion: { N: "1" },
    keyEnvelope: { S: JSON.stringify(initMaterial.keyEnvelope) },
    recoveryEnvelope: { S: JSON.stringify(rotatedRecovery.recoveryEnvelope) },
    recoveryPublicKey: { S: rotatedRecovery.recoveryPublicKey },
  });

  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
    (async (command: {
      input: {
        TableName?: string;
        Key?: Record<string, MockAttr>;
        ExpressionAttributeValues?: Record<string, MockAttr>;
        TransactItems?: Array<{
          Put?: { TableName: string; Item: MockRow };
          Update?: {
            TableName: string;
            ExpressionAttributeValues: Record<string, MockAttr>;
          };
        }>;
      };
      constructor: { name: string };
    }) => {
      const cmd = command.constructor.name;
      if (cmd === "GetItemCommand") {
        const table = command.input.TableName as string;
        if (table === "devices") {
          return {
            Item: {
              deviceStatus: { S: "active" },
              publicKey: { S: publicKeyJson },
            },
          };
        }
        if (table === "profiles") {
          return {
            Item: {
              accountStatus: { S: "active" },
              authenticatorState: { S: "disabled" },
              firstDeviceId: { S: deviceId },
            },
          };
        }
        if (table === "vaults") {
          return { Item: tables.get("vaults")!.get(subject) };
        }
        if (table === "sync") {
          const pk = command.input.Key!.vaultKey!.S!;
          const sk = command.input.Key!.entryKey!.S!;
          return { Item: tables.get("sync")!.get(`${pk}\n${sk}`) };
        }
        if (table === "access") {
          return {
            Item: tables.get("access")!.get(command.input.Key!.recordId!.S!),
          };
        }
        return { Item: undefined };
      }
      if (cmd === "QueryCommand") {
        const vals = command.input.ExpressionAttributeValues!;
        const pk = vals[":pk"]?.S ?? vals[":owner"]?.S;
        const prefix = vals[":prefix"]?.S ?? "";
        const matched: MockRow[] = [];
        for (const [k, v] of tables.get("sync")!.entries()) {
          const [rowPk, rowSk] = k.split("\n");
          if (rowPk === pk && rowSk!.startsWith(prefix)) matched.push(v);
        }
        return { Items: matched };
      }
      if (cmd === "DeleteItemCommand") {
        const pk = command.input.Key!.vaultKey!.S!;
        const sk = command.input.Key!.entryKey!.S!;
        tables.get("sync")!.delete(`${pk}\n${sk}`);
        return {};
      }
      if (cmd === "TransactWriteItemsCommand") {
        const items = command.input.TransactItems ?? [];
        for (const tx of items) {
          if (tx.Put?.TableName === "sync") {
            const it = tx.Put.Item;
            tables
              .get("sync")!
              .set(`${it.vaultKey!.S!}\n${it.entryKey!.S!}`, it);
          } else if (tx.Put?.TableName === "access") {
            const it = tx.Put.Item;
            tables.get("access")!.set(it.recordId!.S!, it);
          } else if (tx.Update?.TableName === "vaults") {
            const vals = tx.Update.ExpressionAttributeValues;
            const cur = tables.get("vaults")!.get(subject)!;
            tables.get("vaults")!.set(subject, {
              ...cur,
              revision: vals[":nextRev"]!,
              keyVersion: vals[":nextKv"]!,
              keyEnvelope: vals[":keyEnv"]!,
              ...(vals[":recEnv"]
                ? { recoveryEnvelope: vals[":recEnv"]! }
                : {}),
              ...(vals[":recPub"]
                ? { recoveryPublicKey: vals[":recPub"]! }
                : {}),
            });
          }
        }
        return {};
      }
      return {};
    }) as never,
  );

  const rotated = await rotateCloudVaultKeyMaterial({
    owner: { issuer, subject },
    vaultId: initMaterial.vaultId,
    currentKeyVersion: 1,
    nextKeyVersion: 2,
    currentEnvelope: initMaterial.keyEnvelope,
    currentPassword: "rotate-initial-passphrase-15",
    newPassword: "rotate-updated-passphrase-16",
    generateRecovery: true,
    items: [
      {
        itemId: "item_rotate_01",
        revision: 3,
        plaintext: {
          schema: 1,
          title: "GitHub",
          url: "https://github.com",
          username: "octo",
          password: "s3cr3t-password",
          notes: "",
          favorite: false,
          custom: [],
          updatedAt: "2026-11-28T12:00:00.000Z",
        },
      },
    ],
  });

  const pullV1 = await handler(await signedEvent({
    routeKey: "GET /api/v1/sync/pull",
    path: "/api/v1/sync/pull",
    method: "GET",
    query: "",
  }));
  expect(pullV1.statusCode).toBe(200);
  const sourceCursor = JSON.parse(pullV1.body).nextCursor;
  const rotationId = "rot_" + "a".repeat(24);
  const stageRes = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/rotate-key",
      path: "/api/v1/vault/rotate-key",
      method: "POST",
      headers: { "idempotency-key": "idem-rotate-stage-0001" },
      body: JSON.stringify({
        phase: "stage",
        expectedRevision: 1,
        keyVersion: 2,
        rotationId,
        sourceCursor,
        items: rotated.encryptedItems,
      }),
    }),
  );
  expect(stageRes.statusCode).toBe(200);
  expect(JSON.parse(stageRes.body)).toEqual({ staged: 1 });
  expect(
    tables
      .get("sync")!
      .has(`${subject}#${initMaterial.vaultId}#v2\nitem#item_rotate_01`),
  ).toBe(true);

  const incompleteRes = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/rotate-key",
      path: "/api/v1/vault/rotate-key",
      method: "POST",
      headers: { "idempotency-key": "idem-rotate-commit-bad" },
      body: JSON.stringify({
        phase: "commit",
        expectedRevision: 1,
        keyVersion: 2,
        rotationId,
        sourceCursor,
        itemCount: 2,
        keyEnvelope: rotated.keyEnvelope,
        recoveryEnvelope: rotated.recoveryEnvelope,
        recoveryPublicKey: rotated.recoveryPublicKey,
      }),
    }),
  );
  expect(incompleteRes.statusCode).toBe(409);
  expect(JSON.parse(incompleteRes.body)).toEqual({
    error: "rotation_incomplete",
  });

  const commitRes = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/rotate-key",
      path: "/api/v1/vault/rotate-key",
      method: "POST",
      headers: { "idempotency-key": "idem-rotate-commit-ok1" },
      body: JSON.stringify({
        phase: "commit",
        expectedRevision: 1,
        keyVersion: 2,
        rotationId,
        sourceCursor,
        itemCount: 1,
        keyEnvelope: rotated.keyEnvelope,
        recoveryEnvelope: rotated.recoveryEnvelope,
        recoveryPublicKey: rotated.recoveryPublicKey,
      }),
    }),
  );
  expect(commitRes.statusCode).toBe(200);
  expect(JSON.parse(commitRes.body)).toMatchObject({
    vaultId: initMaterial.vaultId,
    revision: 2,
    keyVersion: 2,
    recoveryPublicKey: rotated.recoveryPublicKey,
  });

  const staleCommit = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/rotate-key",
      path: "/api/v1/vault/rotate-key",
      method: "POST",
      headers: { "idempotency-key": "idem-rotate-commit-stale" },
      body: JSON.stringify({
        phase: "commit",
        expectedRevision: 1,
        keyVersion: 2,
        rotationId,
        sourceCursor,
        itemCount: 1,
        keyEnvelope: rotated.keyEnvelope,
        recoveryEnvelope: rotated.recoveryEnvelope,
        recoveryPublicKey: rotated.recoveryPublicKey,
      }),
    }),
  );
  expect(staleCommit.statusCode).toBe(409);
  expect(JSON.parse(staleCommit.body)).toEqual({
    error: "vault_key_changed",
  });

  const pullV2 = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/sync/pull",
      path: "/api/v1/sync/pull",
      method: "GET",
      query: "",
      headers: { "idempotency-key": "idem-pull-v2-check-01" },
    }),
  );
  expect(pullV2.statusCode).toBe(200);
  expect(JSON.parse(pullV2.body)).toMatchObject({
    vaultId: initMaterial.vaultId,
    keyVersion: 2,
    head: 1,
    changes: [{ itemId: "item_rotate_01", revision: 1, keyVersion: 2 }],
  });
});

test("allows trusted-browser sessions to batch-push sync mutations and to change passwords only with proof", async () => {
  vi.stubEnv("TRUSTED_BROWSER_CLIENT_ID", "synthetictrusted");
  vi.stubEnv("ENABLE_VAULT_SYNC_ALL_ACCOUNTS", "true");
  vi.stubEnv("ENABLE_BROWSER_SIGN_IN", "true");
  vi.stubEnv("SYNC_CURSOR_KEY", Buffer.alloc(32, 9).toString("base64url"));

  const now = Math.floor(Date.now() / 1000);
  const batchBody = JSON.stringify({
    mutations: [
      {
        kind: "upsert",
        vaultId: "vault_trusted_sync",
        keyVersion: 1,
        mutationId: randomUUID(),
        submittedAt: now,
        itemId: "item_trusted_01",
        expectedRevision: 0,
        clientRevision: 1,
        envelope: {
          version: 1,
          nonce: randomBytes(12).toString("base64url"),
          ciphertext: randomBytes(48).toString("base64url"),
        },
      },
      {
        kind: "upsert",
        vaultId: "vault_trusted_sync",
        keyVersion: 1,
        mutationId: randomUUID(),
        submittedAt: now,
        itemId: "item_trusted_02",
        expectedRevision: 0,
        clientRevision: 1,
        envelope: {
          version: 1,
          nonce: randomBytes(12).toString("base64url"),
          ciphertext: randomBytes(48).toString("base64url"),
        },
      },
    ],
  });

  // Missing SYNC_TABLE -> 404 before DB access
  const missingSyncTable = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/sync/push",
      path: "/api/v1/sync/push",
      method: "POST",
      clientId: "synthetictrusted",
      body: batchBody,
    }),
  );
  expect(missingSyncTable.statusCode).toBe(404);
  expect(JSON.parse(missingSyncTable.body)).toEqual({ error: "not_found" });

  vi.stubEnv("SYNC_TABLE", "sync");

  const initMaterial = await initializeCloudVaultKeyMaterial({
    owner: { issuer, subject },
    vaultId: "vault_trusted_sync",
    password: "trusted-browser-password-15",
    passwordEntropy: {
      kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
    },
  });

  const owner = { issuer, subject };
  const currentPassword = "trusted-browser-password-15";
  const currentBrowserKey = await browserEnrollmentMaterial(
    owner,
    initMaterial.vaultId,
    initMaterial.keyEnvelope,
    currentPassword,
  );
  const nextPassword = "replacement-master-password-2026";
  const keyEnvelope = await rewrapCloudVaultPassword({
    owner,
    vaultId: initMaterial.vaultId,
    keyVersion: 1,
    currentEnvelope: initMaterial.keyEnvelope,
    currentPassword,
    newPassword: nextPassword,
  });
  const { publicKey: browserPublicKey, signingKey: nextSigningKey } =
    await browserEnrollmentMaterial(
      owner,
      initMaterial.vaultId,
      keyEnvelope,
      nextPassword,
    );
  const passwordProof = Buffer.from(
    await crypto.subtle.sign(
      "Ed25519",
      currentBrowserKey.signingKey,
      passwordChangeMessage(owner, initMaterial.vaultId, 1, 1, keyEnvelope, browserPublicKey),
    ),
  ).toString("base64url");

  type MockAttr = { S?: string; N?: string };
  type MockRow = Record<string, MockAttr>;
  const tables = new Map<string, Map<string, MockRow>>([
    ["sync", new Map()],
    ["access", new Map()],
  ]);

  let authenticatorState = "disabled";
  let vaultRow = {
    subject: { S: subject },
    vaultId: { S: initMaterial.vaultId },
    revision: { N: "1" },
    keyVersion: { N: "1" },
    keyEnvelope: { S: JSON.stringify(initMaterial.keyEnvelope) },
    browserPublicKey: { S: currentBrowserKey.publicKey },
  };

  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
    (async (command: {
      input: {
        TableName?: string;
        Key?: Record<string, MockAttr>;
        ExpressionAttributeValues?: Record<string, MockAttr>;
        TransactItems?: Array<{
          Put?: { TableName: string; Item: MockRow };
          Update?: { TableName: string; ExpressionAttributeValues: MockRow };
        }>;
      };
      constructor: { name: string };
    }) => {
      const cmd = command.constructor.name;
      if (cmd === "GetItemCommand") {
        const table = command.input.TableName as string;
        if (table === "devices") {
          return {
            Item: {
              deviceStatus: { S: "active" },
              publicKey: { S: publicKeyJson },
            },
          };
        }
        if (table === "profiles") {
          return {
            Item: {
              accountStatus: { S: "active" },
              authenticatorState: { S: authenticatorState },
              firstDeviceId: { S: deviceId },
            },
          };
        }
        if (table === "vaults") return { Item: vaultRow };
        if (table === "sync") {
          const pk = command.input.Key!.vaultKey!.S!;
          const sk = command.input.Key!.entryKey!.S!;
          return { Item: tables.get("sync")!.get(`${pk}\n${sk}`) };
        }
        if (table === "access") {
          return {
            Item: tables.get("access")!.get(command.input.Key!.recordId!.S!),
          };
        }
        return { Item: undefined };
      }
      if (cmd === "QueryCommand") {
        const vals = command.input.ExpressionAttributeValues!;
        const pk = vals[":owner"]?.S;
        const prefix = vals[":prefix"]?.S ?? "";
        const matched: MockRow[] = [];
        for (const [k, v] of tables.get("sync")!.entries()) {
          const [rowPk, rowSk] = k.split("\n");
          if (rowPk === pk && (!prefix || rowSk!.startsWith(prefix))) {
            matched.push(v);
          }
        }
        return { Items: matched };
      }
      if (cmd === "TransactWriteItemsCommand") {
        for (const tx of command.input.TransactItems ?? []) {
          if (tx.Update?.TableName === "vaults") {
            const values = tx.Update.ExpressionAttributeValues;
            vaultRow = {
              ...vaultRow,
              revision: { N: values[":nextRev"]!.N! },
              ...(values[":keyEnv"]
                ? { keyEnvelope: { S: values[":keyEnv"]!.S! } }
                : {}),
              ...(values[":browserPub"]
                ? { browserPublicKey: { S: values[":browserPub"]!.S! } }
                : {}),
            };
          } else if (tx.Put?.TableName === "sync") {
            const it = tx.Put.Item;
            tables
              .get("sync")!
              .set(`${it.vaultKey!.S!}\n${it.entryKey!.S!}`, it);
          } else if (tx.Put?.TableName === "access") {
            const it = tx.Put.Item;
            tables.get("access")!.set(it.recordId!.S!, it);
          }
        }
        return {};
      }
      return {};
    }) as never,
  );

  // A trusted browser session on its own cannot change the master password.
  const blockedPatch = await handler(
    await signedEvent({
      routeKey: "PATCH /api/v1/vault/key-envelope",
      path: "/api/v1/vault/key-envelope",
      method: "PATCH",
      clientId: "synthetictrusted",
      headers: { "idempotency-key": "idem-trusted-patch-01" },
      body: JSON.stringify({
        expectedRevision: 1,
        keyEnvelope: initMaterial.keyEnvelope,
      }),
    }),
  );
  expect(blockedPatch.statusCode).toBe(403);
  expect(JSON.parse(blockedPatch.body)).toEqual({
    error: "recent_sign_in_required",
  });

  const metadata = await handler(await signedEvent({
    routeKey: "GET /api/v1/vault",
    path: "/api/v1/vault",
    method: "GET",
    clientId: "synthetictrusted",
  }));
  expect(metadata.statusCode).toBe(200);
  expect(JSON.parse(metadata.body)).toMatchObject({
    browserPublicKey: currentBrowserKey.publicKey,
    passwordChangeProofSupported: true,
  });

  async function changePassword(
    payload: object,
    idempotencyKey: string,
    options: { withDpop?: boolean } = {},
  ) {
    return handler(await signedEvent({
      routeKey: "PATCH /api/v1/vault/key-envelope",
      path: "/api/v1/vault/key-envelope",
      method: "PATCH",
      clientId: "synthetictrusted",
      headers: { "idempotency-key": idempotencyKey },
      body: JSON.stringify(payload),
      ...options,
    }));
  }
  const update = { expectedRevision: 1, keyVersion: 1, keyEnvelope, browserPublicKey, passwordProof };
  const altered = await changePassword(
    { ...update, keyEnvelope: initMaterial.keyEnvelope },
    "idem-trusted-patch-altered",
  );
  expect(altered.statusCode).toBe(403);
  expect(JSON.parse(altered.body)).toEqual({ error: "invalid_password_change_proof" });

  const wrongVerifier = await changePassword(
    { ...update, browserPublicKey: currentBrowserKey.publicKey },
    "idem-trusted-patch-wrong-verifier",
  );
  expect(wrongVerifier.statusCode).toBe(403);
  expect(JSON.parse(wrongVerifier.body)).toEqual({ error: "invalid_password_change_proof" });

  const noDevice = await changePassword(update, "idem-trusted-patch-no-device", {
    withDpop: false,
  });
  expect(noDevice.statusCode).toBe(403);
  expect(JSON.parse(noDevice.body)).toEqual({ error: "invalid_device_proof" });

  authenticatorState = "enrolled";
  const noAuthenticator = await changePassword(update, "idem-trusted-patch-no-factor");
  expect(noAuthenticator.statusCode).toBe(403);
  expect(JSON.parse(noAuthenticator.body)).toEqual({ error: "authenticator_required" });
  authenticatorState = "disabled";

  const updated = await changePassword(update, "idem-trusted-patch-valid");
  expect(updated.statusCode).toBe(200);
  expect(JSON.parse(updated.body)).toMatchObject({
    revision: 2, keyVersion: 1, keyEnvelope, browserPublicKey,
  });

  const retry = await changePassword(update, "idem-trusted-patch-valid");
  expect(retry.statusCode).toBe(200);
  expect(JSON.parse(retry.body)).toEqual(JSON.parse(updated.body));

  const stale = await changePassword(update, "idem-trusted-patch-stale");
  expect(stale.statusCode).toBe(409);
  expect(JSON.parse(stale.body)).toEqual({ error: "vault_revision_conflict" });

  // Recovery envelope changes require recent sign-in OR valid master-password proof.
  const staleRecoveryNoProof = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/recovery-envelope",
      path: "/api/v1/vault/recovery-envelope",
      method: "POST",
      authTimeOffset: 3600,
      headers: { "idempotency-key": "idem-recovery-stale-no-proof" },
      body: JSON.stringify({ expectedRevision: 2, disable: true }),
    }),
  );
  expect(staleRecoveryNoProof.statusCode).toBe(403);
  expect(JSON.parse(staleRecoveryNoProof.body)).toEqual({
    error: "recent_sign_in_required",
  });

  const badRecoveryProof = Buffer.from(
    await crypto.subtle.sign(
      "Ed25519",
      currentBrowserKey.signingKey,
      recoveryEnvelopeChangeMessage(owner, initMaterial.vaultId, 2, {
        disable: true,
      }),
    ),
  ).toString("base64url");
  const invalidRecoveryProofRes = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/recovery-envelope",
      path: "/api/v1/vault/recovery-envelope",
      method: "POST",
      authTimeOffset: 3600,
      headers: { "idempotency-key": "idem-recovery-bad-proof" },
      body: JSON.stringify({
        expectedRevision: 2,
        disable: true,
        passwordProof: badRecoveryProof,
      }),
    }),
  );
  expect(invalidRecoveryProofRes.statusCode).toBe(403);
  expect(JSON.parse(invalidRecoveryProofRes.body)).toEqual({
    error: "invalid_password_change_proof",
  });

  const validRecoveryProof = Buffer.from(
    await crypto.subtle.sign(
      "Ed25519",
      nextSigningKey,
      recoveryEnvelopeChangeMessage(owner, initMaterial.vaultId, 2, {
        disable: true,
      }),
    ),
  ).toString("base64url");
  const okRecoveryWithProof = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/vault/recovery-envelope",
      path: "/api/v1/vault/recovery-envelope",
      method: "POST",
      authTimeOffset: 3600,
      headers: { "idempotency-key": "idem-recovery-valid-proof" },
      body: JSON.stringify({
        expectedRevision: 2,
        disable: true,
        passwordProof: validRecoveryProof,
      }),
    }),
  );
  expect(okRecoveryWithProof.statusCode).toBe(200);
  expect(JSON.parse(okRecoveryWithProof.body)).toMatchObject({ revision: 3 });

  // Trusted browser CAN batch-push sync mutations
  const batchPush = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/sync/push",
      path: "/api/v1/sync/push",
      method: "POST",
      clientId: "synthetictrusted",
      body: batchBody,
    }),
  );
  expect(batchPush.statusCode).toBe(200);
  expect(JSON.parse(batchPush.body)).toEqual({
    results: [
      { status: 200, body: { itemId: "item_trusted_01", revision: 1, sequence: 1 } },
      { status: 200, body: { itemId: "item_trusted_02", revision: 1, sequence: 2 } },
    ],
  });

  // Trusted browser pull returns both batch-pushed items
  const pull = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/sync/pull",
      path: "/api/v1/sync/pull",
      method: "GET",
      query: "",
      clientId: "synthetictrusted",
    }),
  );
  expect(pull.statusCode).toBe(200);
  expect(JSON.parse(pull.body)).toMatchObject({
    vaultId: "vault_trusted_sync",
    head: 2,
    changes: [
      { itemId: "item_trusted_01", revision: 1, sequence: 1 },
      { itemId: "item_trusted_02", revision: 1, sequence: 2 },
    ],
  });
});

test("enforces minimum reader-version compatibility gate atomically on typed writes and blocks legacy v1 clients with 426", async () => {
  vi.stubEnv("SYNC_TABLE", "sync");
  vi.stubEnv("SYNC_CURSOR_KEY", randomBytes(32).toString("base64url"));
  vi.stubEnv("ENABLE_VAULT_SYNC_ALL_ACCOUNTS", "true");

  const initMaterial = await initializeCloudVaultKeyMaterial({
    owner: { issuer, subject },
    vaultId: "vault_reader_gate",
    password: "reader-gate-password-2026",
    passwordEntropy: {
      kdfParams: { kdf: "argon2id", kdfVersion: 19, m: 16384, t: 1, p: 1 },
    },
  });

  const vaultRecord: Record<string, { S?: string; N?: string }> = {
    subject: { S: subject },
    vaultId: { S: "vault_reader_gate" },
    revision: { N: "1" },
    keyVersion: { N: "1" },
    keyEnvelope: { S: JSON.stringify(initMaterial.keyEnvelope) },
  };
  const syncItems = new Map<string, Record<string, { S?: string; N?: string }>>();

  vi.spyOn(DynamoDBClient.prototype, "send").mockImplementation(
    (async (command: {
      input: Record<string, unknown>;
      constructor: { name: string };
    }) => {
      const cmd = command.constructor.name;
      if (cmd === "GetItemCommand") {
        const table = command.input.TableName as string;
        if (table === "devices") {
          return {
            Item: {
              deviceStatus: { S: "active" },
              publicKey: { S: publicKeyJson },
            },
          };
        }
        if (table === "profiles") {
          return {
            Item: {
              accountStatus: { S: "active" },
              authenticatorState: { S: "disabled" },
              firstDeviceId: { S: deviceId },
            },
          };
        }
        if (table === "vaults") return { Item: vaultRecord };
        if (table === "sync") {
          const key = command.input.Key as Record<string, { S: string }>;
          return { Item: syncItems.get(`${key.vaultKey.S}|${key.entryKey.S}`) };
        }
        return { Item: undefined };
      }
      if (cmd === "QueryCommand") {
        return { Items: [] };
      }
      if (cmd === "TransactWriteItemsCommand") {
        const items = command.input.TransactItems as Array<
          Record<
            string,
            {
              TableName: string;
              Item?: Record<string, { S?: string; N?: string }>;
              ExpressionAttributeValues?: Record<string, { N?: string }>;
            }
          >
        >;
        for (const tx of items) {
          if (tx.Update?.TableName === "vaults") {
            const nextMin = tx.Update.ExpressionAttributeValues?.[":nextMinReader"]?.N;
            if (nextMin) vaultRecord.minReaderVersion = { N: nextMin };
          }
          if (tx.Put?.TableName === "sync" && tx.Put.Item) {
            const pk = tx.Put.Item.vaultKey?.S ?? "";
            const sk = tx.Put.Item.entryKey?.S ?? "";
            syncItems.set(`${pk}|${sk}`, tx.Put.Item);
          }
        }
        return {};
      }
      return {};
    }) as never,
  );

  // Invalid reader header is rejected with 400.
  const badHeader = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/sync/pull",
      path: "/api/v1/sync/pull",
      method: "GET",
      query: "",
      headers: { "x-passluma-reader-version": "abc" },
    }),
  );
  expect(badHeader.statusCode).toBe(400);

  // Legacy client (no header -> v1) CAN pull before v2 activation.
  const legacyPullBefore = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/sync/pull",
      path: "/api/v1/sync/pull",
      method: "GET",
      query: "",
    }),
  );
  expect(legacyPullBefore.statusCode).toBe(200);

  // Legacy client cannot claim requiredReaderVersion: 2 without reader v2 header.
  const now = Math.floor(Date.now() / 1000);
  const v2Mutation = {
    vaultId: "vault_reader_gate",
    keyVersion: 1,
    mutationId: randomUUID(),
    submittedAt: now,
    itemId: "item_typed_gate_01",
    expectedRevision: 0,
    kind: "upsert",
    clientRevision: 1,
    requiredReaderVersion: 2,
    envelope: {
      version: 1,
      nonce: randomBytes(12).toString("base64url"),
      ciphertext: randomBytes(64).toString("base64url"),
    },
  };
  const forgedPush = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/sync/push",
      path: "/api/v1/sync/push",
      method: "POST",
      body: JSON.stringify(v2Mutation),
    }),
  );
  expect(forgedPush.statusCode).toBe(400);

  // v2 client pushes typed mutation -> atomically raises minReaderVersion to 2.
  const v2Push = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/sync/push",
      path: "/api/v1/sync/push",
      method: "POST",
      headers: { "x-passluma-reader-version": "2" },
      body: JSON.stringify(v2Mutation),
    }),
  );
  expect(v2Push.statusCode).toBe(200);
  expect(vaultRecord.minReaderVersion?.N).toBe("2");

  // GET /api/v1/vault now advertises minReaderVersion: 2.
  const meta = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/vault",
      path: "/api/v1/vault",
      method: "GET",
      headers: { "x-passluma-reader-version": "2" },
    }),
  );
  expect(meta.statusCode).toBe(200);
  expect(JSON.parse(meta.body).minReaderVersion).toBe(2);

  // Legacy client (v1) is now blocked with HTTP 426 client_update_required on pull, push, and rotate.
  const legacyPullAfter = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/sync/pull",
      path: "/api/v1/sync/pull",
      method: "GET",
      query: "",
    }),
  );
  expect(legacyPullAfter.statusCode).toBe(426);
  expect(JSON.parse(legacyPullAfter.body)).toEqual({
    error: "client_update_required",
    minReaderVersion: 2,
  });

  const legacyPushAfter = await handler(
    await signedEvent({
      routeKey: "POST /api/v1/sync/push",
      path: "/api/v1/sync/push",
      method: "POST",
      body: JSON.stringify({
        vaultId: "vault_reader_gate",
        keyVersion: 1,
        mutationId: randomUUID(),
        submittedAt: now,
        itemId: "item_legacy_02",
        expectedRevision: 0,
        kind: "upsert",
        clientRevision: 1,
        envelope: {
          version: 1,
          nonce: randomBytes(12).toString("base64url"),
          ciphertext: randomBytes(64).toString("base64url"),
        },
      }),
    }),
  );
  expect(legacyPushAfter.statusCode).toBe(426);

  // v2 client continues pulling cleanly.
  const v2PullAfter = await handler(
    await signedEvent({
      routeKey: "GET /api/v1/sync/pull",
      path: "/api/v1/sync/pull",
      method: "GET",
      query: "",
      headers: { "x-passluma-reader-version": "2" },
    }),
  );
  expect(v2PullAfter.statusCode).toBe(200);
});
