import { createHash, generateKeyPairSync, randomUUID, sign } from "node:crypto";
import {
  DynamoDBClient,
  TransactWriteItemsCommand,
} from "@aws-sdk/client-dynamodb";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { deviceAccess } from "./src/handlers/device-access";
import { jwkThumbprint } from "./src/handlers/device-proof";

const subject = "b0000000-0000-4000-8000-000000000001";
const issuer =
  "https://cognito-idp.ap-south-1.amazonaws.com/ap-south-1_Synthetic";
const apiOrigin = "https://api.passluma.example";
const mobileClientId = "syntheticmobileclient";

function makeDevice() {
  const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const exported = pair.publicKey.export({ format: "jwk" });
  const canonicalJwk = JSON.stringify({
    crv: "P-256",
    kty: "EC",
    x: exported.x,
    y: exported.y,
  });
  const deviceId = jwkThumbprint(canonicalJwk);
  return { pair, jwk: { crv: "P-256", kty: "EC", x: exported.x!, y: exported.y! }, canonicalJwk, deviceId };
}

function makeDpopProof(params: {
  device: ReturnType<typeof makeDevice>;
  path: string;
  accessToken: string;
  body: string;
  tamperSig?: boolean;
}) {
  const now = Math.floor(Date.now() / 1000);
  const header = Buffer.from(
    JSON.stringify({
      typ: "dpop+jwt",
      alg: "ES256",
      jwk: params.device.jwk,
    }),
  ).toString("base64url");
  const ath = createHash("sha256")
    .update(params.accessToken)
    .digest("base64url");
  const bodyHash = createHash("sha256")
    .update(params.body)
    .digest("base64url");
  const payload = Buffer.from(
    JSON.stringify({
      jti: randomUUID(),
      htm: "POST",
      htu: apiOrigin + params.path,
      iat: now,
      ath,
      body_hash: bodyHash,
    }),
  ).toString("base64url");
  const signingInput = `${header}.${payload}`;
  const sigBuf = sign("sha256", Buffer.from(signingInput), {
    key: params.device.pair.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  if (params.tamperSig) {
    sigBuf[0] = (sigBuf[0]! ^ 0xff) & 0xff;
  }
  return `${signingInput}.${sigBuf.toString("base64url")}`;
}

function makeEvent(params: {
  path: string;
  device: ReturnType<typeof makeDevice>;
  body: Record<string, unknown>;
  authTimeOffsetSec?: number;
  grant?: string;
  tamperSig?: boolean;
}) {
  const now = Math.floor(Date.now() / 1000);
  const accessToken = "eyJhbGciOiJSUzI1NiJ9.payload." + randomUUID();
  const bodyStr = JSON.stringify(params.body);
  const dpop = makeDpopProof({
    device: params.device,
    path: params.path,
    accessToken,
    body: bodyStr,
    tamperSig: params.tamperSig,
  });
  return {
    routeKey: `POST ${params.path}`,
    body: bodyStr,
    headers: {
      authorization: `Bearer ${accessToken}`,
      dpop,
    },
    requestContext: {
      authorizer: {
        jwt: {
          scopes: ["passluma/devices.enroll"],
          claims: {
            sub: subject,
            origin_jti: params.grant ?? randomUUID(),
            iss: issuer,
            client_id: mobileClientId,
            token_use: "access",
            exp: now + 900,
            auth_time: now - (params.authTimeOffsetSec ?? 30),
          },
        },
      },
    },
  };
}

beforeEach(() => {
  vi.stubEnv("POOL_ISSUER", issuer);
  vi.stubEnv("APP_CLIENT_ID", "syntheticclient");
  vi.stubEnv("MOBILE_CLIENT_ID", mobileClientId);
  vi.stubEnv("DEVICE_API_ORIGIN", apiOrigin);
  vi.stubEnv("PROFILES_TABLE", "profiles");
  vi.stubEnv("DEVICES_TABLE", "devices");
  vi.stubEnv("DEVICE_ACCESS_TABLE", "access");
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

test("creates a 120s short-lived QR pairing challenge with passluma://pair URI", async () => {
  const trusted = makeDevice();
  const candidate = makeDevice();
  const send = vi.spyOn(DynamoDBClient.prototype, "send");
  send
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
        firstDeviceId: { S: trusted.deviceId },
      },
    })
    .mockResolvedValueOnce({ Item: undefined })
    .mockResolvedValueOnce({ Item: undefined })
    .mockResolvedValueOnce({});

  const before = Math.floor(Date.now() / 1000);
  const res = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/request",
      device: candidate,
      body: { mode: "qr", deviceLabel: "iPhone 17" },
    }),
  );

  expect(res.statusCode).toBe(200);
  const parsed = JSON.parse(res.body) as Record<string, unknown>;
  expect(parsed.candidateDeviceId).toBe(candidate.deviceId);
  expect(parsed.candidatePubKeyThumbprint).toBe(candidate.deviceId);
  expect(parsed.challengeId).toBe(parsed.nonce);
  expect(parsed.pairing).toBe(`${String(parsed.nonce)}.${candidate.deviceId}`);
  expect(parsed.deviceLabel).toBe("iPhone 17");
  expect(Number(parsed.expiresAt)).toBeGreaterThanOrEqual(before + 115);
  expect(Number(parsed.expiresAt)).toBeLessThanOrEqual(before + 125);
  expect(String(parsed.qrUri)).toContain("passluma://pair?");
  expect(String(parsed.qrUri)).toContain(`k=${candidate.deviceId}`);

  const txCmd = send.mock.calls[3]?.[0] as TransactWriteItemsCommand;
  const pendingPut = txCmd.input.TransactItems?.find(
    (item) => item.Put?.Item?.recordId?.S === "pending",
  );
  expect(pendingPut?.Put?.Item?.pairingMode?.S).toBe("qr");
  expect(pendingPut?.Put?.Item?.deviceLabel?.S).toBe("iPhone 17");
});

test("rejects unknown/secret fields and tampered DPoP signatures", async () => {
  const candidate = makeDevice();
  const send = vi.spyOn(DynamoDBClient.prototype, "send");

  // Never allow Master Password or vault key fields through the pairing API
  const badFieldRes = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/request",
      device: candidate,
      body: { mode: "qr", masterPassword: "should-never-be-accepted" },
    }),
  );
  expect(badFieldRes.statusCode).toBe(400);

  const badSigRes = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/request",
      device: candidate,
      body: { mode: "qr" },
      tamperSig: true,
    }),
  );
  expect(badSigRes.statusCode).toBe(403);
  expect(JSON.parse(badSigRes.body).error).toBe("invalid_device_proof");
  expect(send).not.toHaveBeenCalled();
});

test("approves QR pairing from trusted device with DPoP proof, and rejects replay, expiry, and self-approval", async () => {
  const trusted = makeDevice();
  const candidate = makeDevice();
  const nonce = "N".repeat(22);
  const pairing = `${nonce}.${candidate.deviceId}`;
  const sessionHandle = "S".repeat(43);
  const now = Math.floor(Date.now() / 1000);

  const send = vi.spyOn(DynamoDBClient.prototype, "send");

  // 1. Valid QR approval from trusted device (even when auth_time > 5 min ago)
  send
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
        firstDeviceId: { S: trusted.deviceId },
      },
    })
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: trusted.canonicalJwk },
        deviceStatus: { S: "active" },
      },
    })
    .mockResolvedValueOnce({
      Item: {
        recordId: { S: "pending" },
        deviceId: { S: candidate.deviceId },
        publicKey: { S: candidate.canonicalJwk },
        pairing: { S: pairing },
        pairingMode: { S: "qr" },
        deviceLabel: { S: "Pixel 10" },
        expiresAt: { N: String(now + 90) },
      },
    })
    .mockResolvedValueOnce({});

  const okRes = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/confirm",
      device: trusted,
      authTimeOffsetSec: 7200,
      body: {
        mode: "qr",
        session: sessionHandle,
        pairing,
        challengeId: nonce,
        nonce,
        candidatePubKeyThumbprint: candidate.deviceId,
      },
    }),
  );
  expect(okRes.statusCode).toBe(201);
  expect(JSON.parse(okRes.body)).toEqual({
    deviceStatus: "active",
    deviceId: candidate.deviceId,
    deviceLabel: "Pixel 10",
  });

  // Verify single-use atomic Delete of pending record
  const txCmd = send.mock.calls[3]?.[0] as TransactWriteItemsCommand;
  const pendingDelete = txCmd.input.TransactItems?.find(
    (item) => item.Delete?.Key?.recordId?.S === "pending",
  );
  expect(pendingDelete?.Delete?.ConditionExpression).toContain(
    "pairing = :pair AND deviceId = :candidate AND expiresAt > :now",
  );

  // 2. Replay rejection (pending deleted after single use)
  send
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
        firstDeviceId: { S: trusted.deviceId },
      },
    })
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: trusted.canonicalJwk },
        deviceStatus: { S: "active" },
      },
    })
    .mockResolvedValueOnce({ Item: undefined });

  const replayRes = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/confirm",
      device: trusted,
      body: {
        mode: "qr",
        session: sessionHandle,
        pairing,
        challengeId: nonce,
        nonce,
        candidatePubKeyThumbprint: candidate.deviceId,
      },
    }),
  );
  expect(replayRes.statusCode).toBe(409);
  expect(JSON.parse(replayRes.body).error).toBe("approval_unavailable");

  // 3. Expiry rejection
  send
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
        firstDeviceId: { S: trusted.deviceId },
      },
    })
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: trusted.canonicalJwk },
        deviceStatus: { S: "active" },
      },
    })
    .mockResolvedValueOnce({
      Item: {
        recordId: { S: "pending" },
        deviceId: { S: candidate.deviceId },
        publicKey: { S: candidate.canonicalJwk },
        pairing: { S: pairing },
        expiresAt: { N: String(now - 5) },
      },
    });

  const expiredRes = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/confirm",
      device: trusted,
      body: {
        mode: "qr",
        session: sessionHandle,
        pairing,
        challengeId: nonce,
        nonce,
        candidatePubKeyThumbprint: candidate.deviceId,
      },
    }),
  );
  expect(expiredRes.statusCode).toBe(409);

  // 4. Self-approval rejection
  send
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
        firstDeviceId: { S: trusted.deviceId },
      },
    })
    .mockResolvedValueOnce({
      Item: undefined,
    })
    .mockResolvedValueOnce({
      Item: {
        recordId: { S: "pending" },
        deviceId: { S: candidate.deviceId },
        publicKey: { S: candidate.canonicalJwk },
        pairing: { S: pairing },
        expiresAt: { N: String(now + 60) },
      },
    });

  const selfRes = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/confirm",
      device: candidate,
      body: {
        mode: "qr",
        session: sessionHandle,
        pairing,
        challengeId: nonce,
        nonce,
        candidatePubKeyThumbprint: candidate.deviceId,
      },
    }),
  );
  expect(selfRes.statusCode).toBe(409);
});

test("blocks mobile auto-approve for additional devices and enforces QR pairingMode (SEC-2)", async () => {
  const existing = makeDevice();
  const attackerDevice = makeDevice();
  const send = vi.spyOn(DynamoDBClient.prototype, "send");

  // Existing account with firstDeviceId + enrolled TOTP in new_browser mode:
  // a brand-new mobile device must NOT be auto-approved via POST /api/v1/devices/session.
  send
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "enrolled" },
        authenticatorMode: { S: "new_browser" },
        authenticatorGeneration: { N: "1" },
        firstDeviceId: { S: existing.deviceId },
      },
    })
    .mockResolvedValueOnce({ Item: undefined });

  const additionalRes = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/session",
      device: attackerDevice,
      body: {},
    }),
  );
  expect(additionalRes.statusCode).toBe(403);
  expect(JSON.parse(additionalRes.body)).toEqual({
    error: "device_authorization_denied",
  });

  // Non-QR pending approval cannot be confirmed using mode: "qr"
  const nonce = "N".repeat(22);
  const pairing = `${nonce}.${attackerDevice.deviceId}`;
  const sessionHandle = "S".repeat(43);
  const now = Math.floor(Date.now() / 1000);
  send
    .mockResolvedValueOnce({
      Item: {
        accountStatus: { S: "active" },
        authenticatorState: { S: "disabled" },
        firstDeviceId: { S: existing.deviceId },
      },
    })
    .mockResolvedValueOnce({
      Item: {
        publicKey: { S: existing.canonicalJwk },
        deviceStatus: { S: "active" },
      },
    })
    .mockResolvedValueOnce({
      Item: {
        recordId: { S: "pending" },
        deviceId: { S: attackerDevice.deviceId },
        publicKey: { S: attackerDevice.canonicalJwk },
        pairing: { S: pairing },
        expiresAt: { N: String(now + 200) },
      },
    });

  const nonQrConfirm = await deviceAccess(
    makeEvent({
      path: "/api/v1/devices/approval/confirm",
      device: existing,
      authTimeOffsetSec: 7200,
      body: {
        mode: "qr",
        session: sessionHandle,
        pairing,
        challengeId: nonce,
        nonce,
        candidatePubKeyThumbprint: attackerDevice.deviceId,
      },
    }),
  );
  expect(nonQrConfirm.statusCode).toBe(409);
  expect(JSON.parse(nonQrConfirm.body)).toEqual({
    error: "approval_unavailable",
  });
});
