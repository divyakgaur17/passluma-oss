import assert from "node:assert/strict";
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign,
} from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { chromium } from "playwright";

const EXTENSION_ID = "mobncpghklgglbgpeomlakfingibaoaj";

// Minimal valid 1x1 transparent PNG (67 bytes)
const VALID_1X1_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==",
  "base64",
);

function deviceIdFromJwk({ crv, kty, x, y }) {
  return createHash("sha256")
    .update(JSON.stringify({ crv, kty, x, y }))
    .digest("base64url");
}

function jwkFromDpop(headerValue) {
  const headerJson = Buffer.from(
    headerValue.split(".")[0],
    "base64url",
  ).toString("utf8");
  return JSON.parse(headerJson).jwk;
}

function cursorToken(seq) {
  const sig = createHash("sha256").update(`cursor:${seq}`).digest("base64url");
  return `seq_${seq}.${sig}`;
}

test("Phase 3 Sections 15, 16, and 18: Redesigned Sidebar, Client-Encrypted File Attachments with Presigned S3, and E2EE Sharing Center across two browsers", async (t) => {
  const out = await mkdtemp(join(tmpdir(), "passluma-phase3-"));
  t.after(() => rm(out, { recursive: true, force: true }));

  const baseConfig = JSON.parse(
    await readFile(resolve("tests/fixtures/cognito.json"), "utf8"),
  );
  const attachmentsEndpoint = `https://passluma-attachments-synth.s3.${baseConfig.region}.amazonaws.com`;
  const authConfig = {
    ...baseConfig,
    attachmentsEndpoint,
    deviceEnrollment: true,
    deviceSessions: true,
    accountManagement: true,
    vaultApi: true,
    vaultSync: true,
    fileAttachments: true,
    inlineSignIn: true,
    emailAuthStart: true,
    browserSignIn: true,
  };
  const configFile = join(out, "auth.json");
  await writeFile(configFile, JSON.stringify(authConfig));

  execFileSync("pnpm", ["--filter", "@passluma/extension", "build:chrome"], {
    env: {
      ...process.env,
      npm_config_manage_package_manager_versions: "false",
      PASSLUMA_AUTH_CONFIG: configFile,
      PASSLUMA_BUILD_DIR: out,
    },
    stdio: "inherit",
  });

  const extension = join(out, "chrome-mv3");
  const aliceProfile = join(out, "profile-alice");
  const bobProfile = join(out, "profile-bob");
  const issuer = `https://cognito-idp.${authConfig.region}.amazonaws.com/${authConfig.poolId}`;

  const previousAttachToOther = process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
  process.env.PW_CHROMIUM_ATTACH_TO_OTHER = "1";
  t.after(() => {
    if (previousAttachToOther === undefined)
      delete process.env.PW_CHROMIUM_ATTACH_TO_OTHER;
    else process.env.PW_CHROMIUM_ATTACH_TO_OTHER = previousAttachToOther;
  });

  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const jwk = publicKey.export({ format: "jwk" });
  const b64u = (val) => Buffer.from(JSON.stringify(val)).toString("base64url");
  function signIdToken({ sub, email }) {
    const now = Math.floor(Date.now() / 1000);
    const header = b64u({ alg: "RS256", kid: "phase3-test-kid" });
    const claims = b64u({
      iss: issuer,
      token_use: "id",
      sub,
      aud: authConfig.clientId,
      iat: now,
      exp: now + 900,
      email,
      email_verified: true,
    });
    const sig = sign(
      "sha256",
      Buffer.from(`${header}.${claims}`),
      privateKey,
    ).toString("base64url");
    return `${header}.${claims}.${sig}`;
  }

  const subjectAlice = "sub-alice-" + randomUUID().slice(0, 8);
  const subjectBob = "sub-bob-" + randomUUID().slice(0, 8);
  const ACCOUNT_QUOTA_BYTES = 100 * 1024 * 1024;

  const usersByEmail = new Map([
    [
      "alice@example.test",
      {
        sub: subjectAlice,
        email: "alice@example.test",
        vault: null,
        devices: new Map(),
        records: [],
        sequence: 0,
        attachmentBytesUsed: 0,
        attachments: new Map(), // attachmentId -> { ciphertextBytes, ciphertextSha256, status }
        sharingIdentity: null,
      },
    ],
    [
      "bob@example.test",
      {
        sub: subjectBob,
        email: "bob@example.test",
        vault: null,
        devices: new Map(),
        records: [],
        sequence: 0,
        attachmentBytesUsed: 0,
        attachments: new Map(),
        sharingIdentity: null,
      },
    ],
  ]);
  const usersBySub = new Map(
    [...usersByEmail.values()].map((u) => [u.sub, u]),
  );

  // Synthetic S3 private object store: key -> Buffer
  const s3Objects = new Map();
  // Synthetic Sharing Center store: shareId -> share record + audit events
  const sharesById = new Map();
  const shareEventsById = new Map();

  const tokens = new Map();
  const pendingChallenges = new Map();
  const browserChallenges = new Map();

  function userForAuth(headers) {
    const token = headers.authorization?.replace(/^Bearer\s+/, "");
    return tokens.get(token);
  }

  function sanitizeShareForViewer(share, viewerSub) {
    const nowSec = Math.floor(Date.now() / 1000);
    const expired =
      share.expiresAt !== undefined && share.expiresAt <= nowSec;
    const inactive =
      share.status === "revoked" || share.status === "declined" || expired;
    const ownerUser = usersBySub.get(share.ownerSubject);
    const recipUser = usersBySub.get(share.recipientSubject);
    const base = {
      shareId: share.shareId,
      ownerSubject: share.ownerSubject,
      ownerEmail: ownerUser?.email ?? "unknown@example.test",
      recipientSubject: share.recipientSubject,
      recipientEmail: recipUser?.email ?? "unknown@example.test",
      status: share.status,
      expired,
      permission: share.permission,
      ...(share.expiresAt !== undefined ? { expiresAt: share.expiresAt } : {}),
      shareKeyVersion: share.shareKeyVersion,
      itemRevision: share.itemRevision,
      recipientKeyVersion: share.recipientKeyVersion,
      recipientEncryptionThumbprint: share.recipientEncryptionThumbprint,
      ownerSigningPublicKey: share.ownerSigningPublicKey,
      ...(share.recipientSigningPublicKey
        ? { recipientSigningPublicKey: share.recipientSigningPublicKey }
        : {}),
      authorSubject: share.authorSubject,
      signature: share.signature,
      createdAt: share.createdAt,
      updatedAt: share.updatedAt,
      ...(share.respondedAt ? { respondedAt: share.respondedAt } : {}),
      ...(share.revokedAt ? { revokedAt: share.revokedAt } : {}),
    };
    if (viewerSub === share.ownerSubject) {
      return {
        ...base,
        ...(share.sourceVaultId ? { sourceVaultId: share.sourceVaultId } : {}),
        ...(share.sourceItemId ? { sourceItemId: share.sourceItemId } : {}),
        ...(!inactive
          ? {
              encryptedItem: share.encryptedItem,
              ownerWrappedKey: share.ownerWrappedKey,
            }
          : {}),
      };
    }
    return {
      ...base,
      ...(!inactive
        ? {
            encryptedItem: share.encryptedItem,
            recipientWrappedKey: share.recipientWrappedKey,
          }
        : {}),
    };
  }

  const publicLinks = new Map();
  async function installRoutes(context) {
    const pageErrors = [];
    await context.route(/^https?:/, async (route) => {
      const req = route.request();
      const url = new URL(req.url());
      const headers = await req.allHeaders();

      // Synthetic Presigned S3 Bucket handling
      if (url.origin === attachmentsEndpoint) {
        const objectKey = decodeURIComponent(url.pathname.slice(1));
        if (req.method() === "PUT") {
          const bodyBytes = req.postDataBuffer() ?? Buffer.alloc(0);
          s3Objects.set(objectKey, bodyBytes);
          return route.fulfill({ status: 200, body: "" });
        }
        if (req.method() === "GET") {
          const stored = s3Objects.get(objectKey);
          if (!stored) {
            return route.fulfill({ status: 404, body: "NoSuchKey" });
          }
          return route.fulfill({
            status: 200,
            headers: {
              "content-type": "application/octet-stream",
              "content-disposition": "attachment",
            },
            body: stored,
          });
        }
        return route.abort();
      }

      // Cognito IDP synthetic endpoints
      if (url.hostname === `cognito-idp.${authConfig.region}.amazonaws.com`) {
        if (url.pathname.endsWith("/.well-known/jwks.json")) {
          return route.fulfill({
            json: {
              keys: [
                { ...jwk, kid: "phase3-test-kid", alg: "RS256", use: "sig" },
              ],
            },
          });
        }
        const op = req.headers()["x-amz-target"]?.split(".").pop();
        const body = req.postDataJSON();
        if (op === "InitiateAuth") {
          const email = body.AuthParameters?.USERNAME;
          const user = usersByEmail.get(email);
          if (!user) {
            return route.fulfill({
              status: 400,
              json: { __type: "UserNotFoundException" },
            });
          }
          const session = "chal-" + randomUUID();
          pendingChallenges.set(session, user.email);
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: { ChallengeName: "EMAIL_OTP", Session: session },
          });
        }
        if (op === "RespondToAuthChallenge") {
          const email = pendingChallenges.get(body.Session);
          const user = usersByEmail.get(email);
          assert.ok(user);
          assert.equal(body.ChallengeResponses.EMAIL_OTP_CODE, "654321");
          pendingChallenges.delete(body.Session);
          const accessToken = "access-" + randomUUID();
          const refreshToken = "refresh-" + randomUUID();
          tokens.set(accessToken, user);
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: {
              AuthenticationResult: {
                IdToken: signIdToken(user),
                AccessToken: accessToken,
                RefreshToken: refreshToken,
                ExpiresIn: 900,
                TokenType: "Bearer",
              },
            },
          });
        }
        if (op === "RevokeToken") {
          return route.fulfill({
            contentType: "application/x-amz-json-1.1",
            json: {},
          });
        }
      }

      if (url.origin !== authConfig.profileEndpoint) {
        return route.abort();
      }

      if (url.pathname === "/api/v1/auth/email/start") {
        const { email } = req.postDataJSON();
        const user = usersByEmail.get(email);
        assert.ok(user, `unexpected email start for ${email}`);
        const session = "chal-" + randomUUID();
        pendingChallenges.set(session, user.email);
        return route.fulfill({
          json: { mode: "signin", email: user.email, session },
        });
      }

      const user = userForAuth(headers);
      assert.ok(user, `unauthenticated call to ${url.pathname}`);

      if (url.pathname === "/api/v1/devices/register/challenge") {
        const { x, y } = req.postDataJSON();
        const candidateDeviceId = deviceIdFromJwk({
          crv: "P-256",
          kty: "EC",
          x,
          y,
        });
        const challenge = randomBytes(32).toString("base64url");
        browserChallenges.set(challenge, {
          sub: user.sub,
          candidateDeviceId,
        });
        return route.fulfill({ json: { challenge } });
      }

      if (url.pathname === "/api/v1/devices/register") {
        const { challenge } = req.postDataJSON();
        const entry = browserChallenges.get(challenge);
        assert.ok(entry && entry.sub === user.sub);
        browserChallenges.delete(challenge);
        user.devices.set(entry.candidateDeviceId, { registration: "first" });
        return route.fulfill({ status: 201, json: { deviceStatus: "active" } });
      }

      if (url.pathname === "/api/v1/devices") {
        const currentDeviceId = deviceIdFromJwk(jwkFromDpop(headers.dpop));
        return route.fulfill({
          json: {
            currentDeviceId,
            authenticatorState: "disabled",
            devices: [...user.devices].map(([deviceId, entry]) => ({
              deviceId,
              status: "active",
              registration: entry.registration,
              registeredAt: new Date().toISOString(),
            })),
          },
        });
      }

      if (url.pathname === "/api/v1/devices/session") {
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        const reg = user.devices.get(deviceId);
        if (!reg) {
          return route.fulfill({
            status: 403,
            json: { error: "device_authorization_denied" },
          });
        }
        return route.fulfill({
          json: {
            session: randomBytes(32).toString("base64url"),
            registration: reg.registration,
            expiresAt: Math.floor(Date.now() / 1000) + 900,
          },
        });
      }

      if (url.pathname === "/api/v1/account/events") {
        return route.fulfill({ json: { events: [] } });
      }

      if (url.pathname === "/api/v1/vault") {
        if (!user.vault) {
          return route.fulfill({
            status: 404,
            json: { error: "vault_not_found" },
          });
        }
        return route.fulfill({ json: user.vault });
      }

      if (url.pathname === "/api/v1/vault/browser/challenge") {
        const { x, y } = req.postDataJSON();
        const candidateDeviceId = deviceIdFromJwk({
          crv: "P-256",
          kty: "EC",
          x,
          y,
        });
        if (!user.vault) {
          return route.fulfill({
            status: 404,
            json: { error: "vault_not_found" },
          });
        }
        const challenge = randomBytes(32).toString("base64url");
        browserChallenges.set(challenge, {
          sub: user.sub,
          candidateDeviceId,
        });
        return route.fulfill({
          json: {
            challenge,
            candidateDeviceId,
            vault: {
              vaultId: user.vault.vaultId,
              revision: user.vault.revision,
              keyVersion: user.vault.keyVersion,
              salt: user.vault.keyEnvelope.salt,
              kdf: user.vault.keyEnvelope.kdf,
              kdfVersion: user.vault.keyEnvelope.kdfVersion,
              m: user.vault.keyEnvelope.m,
              t: user.vault.keyEnvelope.t,
              p: user.vault.keyEnvelope.p,
            },
          },
        });
      }

      if (url.pathname === "/api/v1/vault/browser/enroll") {
        const { challenge } = req.postDataJSON();
        const entry = browserChallenges.get(challenge);
        assert.ok(entry && entry.sub === user.sub);
        browserChallenges.delete(challenge);
        user.devices.set(entry.candidateDeviceId, {
          registration: "additional",
        });
        return route.fulfill({
          status: 201,
          json: {
            deviceStatus: "active",
            deviceId: entry.candidateDeviceId,
            vault: user.vault,
          },
        });
      }

      if (url.pathname === "/api/v1/vault/initialize") {
        const body = req.postDataJSON();
        user.vault = {
          vaultId: body.vaultId,
          revision: 1,
          keyVersion: body.keyVersion,
          keyEnvelope: body.keyEnvelope,
          ...(body.browserPublicKey
            ? {
                browserPublicKey: body.browserPublicKey,
                browserSignInEligible: true,
              }
            : {}),
        };
        const devJwk = jwkFromDpop(headers.dpop);
        const deviceId = deviceIdFromJwk(devJwk);
        if (!user.devices.has(deviceId)) {
          user.devices.set(deviceId, { registration: "first" });
        }
        return route.fulfill({ status: 201, json: user.vault });
      }

      if (url.pathname === "/api/v1/sync/push") {
        const request = req.postDataJSON();
        function push(mutation) {
          const seq = ++user.sequence;
          const existingIdx = user.records.findIndex((r) => r.itemId === mutation.itemId);
          const previous = user.records[existingIdx];
          const revision = (previous?.revision ?? 0) + 1;
          const attachmentIds = mutation.kind === "upsert"
            ? mutation.attachmentIds ?? previous?.attachmentIds ?? []
            : [];
          for (const id of mutation.stagedAttachmentIds ?? []) {
            const attachment = user.attachments.get(id);
            assert.ok(attachment && ["ready", "active"].includes(attachment.status));
            assert.equal(attachment.itemId, mutation.itemId);
            attachment.status = "active";
          }
          const removed = new Set([
            ...(mutation.removedAttachmentIds ?? []),
            ...(previous?.attachmentIds ?? []).filter((id) => !attachmentIds.includes(id)),
          ]);
          for (const id of removed) {
            const attachment = user.attachments.get(id);
            if (!attachment) continue;
            s3Objects.delete(attachment.s3Key);
            user.attachmentBytesUsed -= attachment.ciphertextBytes;
            user.attachments.delete(id);
          }

          const record = mutation.kind === "upsert"
            ? {
                kind: "upsert",
                itemId: mutation.itemId,
                revision,
                sequence: seq,
                keyVersion: mutation.keyVersion,
                clientRevision: mutation.clientRevision,
                envelope: mutation.envelope,
                attachmentIds,
              }
            : { kind: "delete", itemId: mutation.itemId, revision, sequence: seq, deletedAt: Math.floor(Date.now() / 1000) };
          if (existingIdx >= 0) user.records[existingIdx] = record;
          else user.records.push(record);
          return { itemId: mutation.itemId, revision, sequence: seq };
        }
        if (Array.isArray(request.mutations)) {
          return route.fulfill({ json: { results: request.mutations.map((mutation) => ({ status: 200, body: push(mutation) })) } });
        }
        return route.fulfill({ json: push(request) });
      }

      if (url.pathname === "/api/v1/sync/pull") {
        const cursor = url.searchParams.get("cursor");
        if (!cursor) {
          return route.fulfill({
            json: {
              vaultId: user.vault.vaultId,
              mode: "snapshot",
              head: user.sequence,
              changes: user.records,
              nextCursor: cursorToken(user.sequence),
              hasMore: false,
            },
          });
        }
        const afterSeq =
          Number(cursor.split(".")[0].replace(/^seq_/, "")) || 0;
        const changes = user.records.filter((r) => r.sequence > afterSeq);
        return route.fulfill({
          json: {
            vaultId: user.vault.vaultId,
            mode: "changes",
            head: user.sequence,
            changes,
            nextCursor: cursorToken(user.sequence),
            hasMore: false,
          },
        });
      }

      // ---- Phase 3 Attachment Routes ----
      if (url.pathname === "/api/v1/attachments/quota") {
        return route.fulfill({
          json: {
            usedBytes: user.attachmentBytesUsed,
            quotaBytes: ACCOUNT_QUOTA_BYTES,
          },
        });
      }

      if (url.pathname === "/api/v1/attachments/upload-url") {
        const { vaultId, attachmentId, itemId, ciphertextBytes, ciphertextSha256 } =
          req.postDataJSON();
        if (user.attachmentBytesUsed + ciphertextBytes > ACCOUNT_QUOTA_BYTES) {
          return route.fulfill({
            status: 413,
            json: { error: "attachment_quota_exceeded" },
          });
        }
        const s3Key = `${user.sub}/${vaultId}/${attachmentId}.platt`;
        user.attachments.set(attachmentId, {
          s3Key,
          ciphertextBytes,
          ciphertextSha256,
          status: "pending",
          itemId,
        });
        user.attachmentBytesUsed += ciphertextBytes;
        const checksumSha256Base64 = Buffer.from(
          ciphertextSha256,
          "base64url",
        ).toString("base64");
        return route.fulfill({
          json: {
            attachmentId,
            uploadUrl: `${attachmentsEndpoint}/${s3Key}?X-Amz-Expires=120`,
            expiresIn: 120,
            checksumSha256Base64,
            usedBytes: user.attachmentBytesUsed,
            quotaBytes: ACCOUNT_QUOTA_BYTES,
          },
        });
      }

      if (url.pathname === "/api/v1/attachments/complete") {
        const { attachmentId } = req.postDataJSON();
        const meta = user.attachments.get(attachmentId);
        assert.ok(meta, "pending attachment metadata must exist");
        const uploaded = s3Objects.get(meta.s3Key);
        assert.ok(uploaded, "S3 object must be uploaded before complete");
        assert.equal(uploaded.byteLength, meta.ciphertextBytes);
        if (meta.status === "pending") meta.status = "ready";
        return route.fulfill({
          json: {
            status: meta.status === "active" ? "committed" : "ready",
            usedBytes: user.attachmentBytesUsed,
            quotaBytes: ACCOUNT_QUOTA_BYTES,
          },
        });
      }

      if (url.pathname === "/api/v1/attachments/download-url") {
        const { attachmentId } = req.postDataJSON();
        const meta = user.attachments.get(attachmentId);
        if (!meta || meta.status !== "active") {
          return route.fulfill({
            status: 404,
            json: { error: "attachment_not_found" },
          });
        }
        return route.fulfill({
          json: {
            downloadUrl: `${attachmentsEndpoint}/${meta.s3Key}?X-Amz-Expires=60`,
            ciphertextBytes: meta.ciphertextBytes,
            ciphertextSha256: meta.ciphertextSha256,
          },
        });
      }

      if (url.pathname === "/api/v1/sharing/links/revoke") {
        const { linkId } = req.postDataJSON();
        const found = [...publicLinks.entries()].find(([, entry]) => entry.linkId === linkId && entry.owner === user.sub);
        if (!found) return route.fulfill({ status: 404, json: { error: "link_unavailable" } });
        publicLinks.delete(found[0]);
        return route.fulfill({ json: { revoked: true } });
      }
      if (url.pathname === "/api/v1/sharing/links") {
        if (req.method() === "GET") {
          return route.fulfill({ json: { links: [...publicLinks.values()]
            .filter((entry) => entry.owner === user.sub)
            .map(({ linkId, expiresAt }) => ({ linkId, expiresAt })) } });
        }
        const token = randomBytes(32).toString("base64url");
        const envelope = req.postDataJSON();
        assert.deepEqual(Object.keys(envelope).sort(), ["ciphertext", "iv"]);
        const linkId = createHash("sha256").update(token).digest("hex");
        const expiresAt = Math.floor(Date.now() / 1000) + 86400;
        publicLinks.set(token, { envelope, linkId, expiresAt, owner: user.sub });
        return route.fulfill({ status: 201, json: { token, linkId, expiresAt } });
      }
      // ---- Phase 3 Sharing Center Routes ----
      if (url.pathname === "/api/v1/sharing/identity") {
        if (req.method() === "GET") {
          if (!user.sharingIdentity) {
            return route.fulfill({
              status: 404,
              json: { error: "sharing_identity_not_found" },
            });
          }
          return route.fulfill({ json: user.sharingIdentity });
        }
        if (req.method() === "POST") {
          const body = req.postDataJSON();
          const nowIso = new Date().toISOString();
          user.sharingIdentity = {
            publicBundle: { ...body.publicBundle, updatedAt: nowIso },
            encryptedKeyring: body.encryptedKeyring,
          };
          return route.fulfill({ json: user.sharingIdentity });
        }
      }

      if (url.pathname === "/api/v1/sharing/recipient/lookup") {
        const { email } = req.postDataJSON();
        const target = usersByEmail.get(String(email).trim().toLowerCase());
        if (!target || !target.sharingIdentity) {
          return route.fulfill({
            status: 404,
            json: { error: "recipient_not_found" },
          });
        }
        // Server never returns target.sharingIdentity.encryptedKeyring!
        return route.fulfill({
          json: {
            email: target.email,
            publicBundle: target.sharingIdentity.publicBundle,
          },
        });
      }

      if (url.pathname === "/api/v1/sharing/shares") {
        if (req.method() === "GET") {
          const incoming = [];
          const outgoing = [];
          for (const share of sharesById.values()) {
            if (share.recipientSubject === user.sub) {
              incoming.push(sanitizeShareForViewer(share, user.sub));
            }
            if (share.ownerSubject === user.sub) {
              outgoing.push(sanitizeShareForViewer(share, user.sub));
            }
          }
          return route.fulfill({ json: { incoming, outgoing } });
        }
        if (req.method() === "POST") {
          const body = req.postDataJSON();
          const nowIso = new Date().toISOString();
          const share = {
            shareId: body.shareId,
            ownerSubject: user.sub,
            recipientSubject: body.recipientSubject,
            sourceVaultId: body.sourceVaultId,
            sourceItemId: body.sourceItemId,
            status: "pending",
            permission: body.permission,
            ...(body.expiresAt !== undefined
              ? { expiresAt: body.expiresAt }
              : {}),
            shareKeyVersion: body.shareKeyVersion,
            itemRevision: body.itemRevision,
            encryptedItem: body.encryptedItem,
            ownerWrappedKey: body.ownerWrappedKey,
            recipientWrappedKey: body.recipientWrappedKey,
            recipientKeyVersion: body.recipientKeyVersion,
            recipientEncryptionThumbprint: body.recipientEncryptionThumbprint,
            ownerSigningPublicKey: body.ownerSigningPublicKey,
            authorSubject: user.sub,
            signature: body.signature,
            createdAt: nowIso,
            updatedAt: nowIso,
          };
          sharesById.set(share.shareId, share);
          shareEventsById.set(share.shareId, [
            {
              eventId: randomUUID(),
              eventType: "invited",
              actorRole: "owner",
              occurredAt: nowIso,
              permission: share.permission,
              ...(share.expiresAt !== undefined
                ? { expiresAt: share.expiresAt }
                : {}),
              shareKeyVersion: share.shareKeyVersion,
              itemRevision: share.itemRevision,
            },
          ]);
          return route.fulfill({
            status: 201,
            json: {
              shareId: share.shareId,
              status: "pending",
              createdAt: nowIso,
            },
          });
        }
      }

      if (url.pathname === "/api/v1/sharing/shares/respond") {
        const { shareId, decision } = req.postDataJSON();
        const share = sharesById.get(shareId);
        assert.ok(share && share.recipientSubject === user.sub);
        const nowIso = new Date().toISOString();
        share.status = decision === "accept" ? "accepted" : "declined";
        share.respondedAt = nowIso;
        share.updatedAt = nowIso;
        shareEventsById.get(shareId).push({
          eventId: randomUUID(),
          eventType: share.status,
          actorRole: "recipient",
          occurredAt: nowIso,
          permission: share.permission,
          shareKeyVersion: share.shareKeyVersion,
          itemRevision: share.itemRevision,
        });
        return route.fulfill({ json: { shareId, status: share.status } });
      }

      if (url.pathname === "/api/v1/sharing/shares/item") {
        const body = req.postDataJSON();
        const share = sharesById.get(body.shareId);
        assert.ok(share);
        if (
          user.sub === share.recipientSubject &&
          share.permission !== "edit"
        ) {
          return route.fulfill({
            status: 403,
            json: { error: "share_read_only" },
          });
        }
        const nowIso = new Date().toISOString();
        share.itemRevision = body.itemRevision;
        share.encryptedItem = body.encryptedItem;
        share.authorSubject = body.authorSubject;
        share.signature = body.signature;
        if (user.sub === share.recipientSubject && user.sharingIdentity) {
          share.recipientSigningPublicKey =
            user.sharingIdentity.publicBundle.signingPublicKey;
        }
        share.updatedAt = nowIso;
        shareEventsById.get(share.shareId).push({
          eventId: randomUUID(),
          eventType: "item_updated",
          actorRole: user.sub === share.ownerSubject ? "owner" : "recipient",
          occurredAt: nowIso,
          permission: share.permission,
          shareKeyVersion: share.shareKeyVersion,
          itemRevision: share.itemRevision,
        });
        return route.fulfill({
          json: { itemRevision: share.itemRevision, updatedAt: nowIso },
        });
      }

      if (url.pathname === "/api/v1/sharing/shares/access") {
        const body = req.postDataJSON();
        const share = sharesById.get(body.shareId);
        assert.ok(share && share.ownerSubject === user.sub);
        const nowIso = new Date().toISOString();
        share.permission = body.permission;
        if (body.expiresAt !== undefined) share.expiresAt = body.expiresAt;
        else delete share.expiresAt;
        share.shareKeyVersion = body.shareKeyVersion;
        share.itemRevision = body.itemRevision;
        share.encryptedItem = body.encryptedItem;
        share.ownerWrappedKey = body.ownerWrappedKey;
        share.recipientWrappedKey = body.recipientWrappedKey;
        share.recipientKeyVersion = body.recipientKeyVersion;
        share.recipientEncryptionThumbprint =
          body.recipientEncryptionThumbprint;
        share.ownerSigningPublicKey = body.ownerSigningPublicKey;
        share.authorSubject = user.sub;
        share.signature = body.signature;
        share.updatedAt = nowIso;
        shareEventsById.get(share.shareId).push(
          {
            eventId: randomUUID(),
            eventType: "permission_updated",
            actorRole: "owner",
            occurredAt: nowIso,
            permission: share.permission,
            shareKeyVersion: share.shareKeyVersion,
            itemRevision: share.itemRevision,
          },
          {
            eventId: randomUUID(),
            eventType: "key_rotated",
            actorRole: "owner",
            occurredAt: nowIso,
            permission: share.permission,
            shareKeyVersion: share.shareKeyVersion,
            itemRevision: share.itemRevision,
          },
        );
        return route.fulfill({
          json: {
            shareKeyVersion: share.shareKeyVersion,
            itemRevision: share.itemRevision,
          },
        });
      }

      if (url.pathname === "/api/v1/sharing/shares/revoke") {
        const { shareId } = req.postDataJSON();
        const share = sharesById.get(shareId);
        assert.ok(share);
        const nowIso = new Date().toISOString();
        share.status = "revoked";
        share.revokedAt = nowIso;
        share.updatedAt = nowIso;
        shareEventsById.get(shareId).push({
          eventId: randomUUID(),
          eventType: "revoked",
          actorRole: user.sub === share.ownerSubject ? "owner" : "recipient",
          occurredAt: nowIso,
        });
        return route.fulfill({ json: { shareId, status: "revoked" } });
      }

      if (url.pathname === "/api/v1/sharing/shares/history") {
        const { shareId } = req.postDataJSON();
        return route.fulfill({
          json: {
            shareId,
            events: shareEventsById.get(shareId) ?? [],
          },
        });
      }

      return route.fulfill({ status: 404, json: { error: "not_found" } });
    });
    return pageErrors;
  }

  async function launchBrowser(profileDir) {
    const context = await chromium.launchPersistentContext(profileDir, {
      channel: "chromium",
      headless: true,
      viewport: { width: 1440, height: 900 },
      args: [
        "--enable-unsafe-extension-debugging",
        "--disable-extensions-except=" + extension,
        "--load-extension=" + extension,
      ],
    });
    const pageErrors = await installRoutes(context);
    return { context, pageErrors };
  }

  async function signInAndCreateVault(page, email, masterPassword) {
    await page.goto(`chrome-extension://${EXTENSION_ID}/vault.html`);
    await page.getByLabel("Email address").fill(email);
    await page.getByRole("button", { name: "Continue with email" }).click();
    await page.getByLabel("Verification code").fill("654321");
    await page.getByRole("button", { name: "Verify & continue" }).click();
    await page
      .getByRole("heading", { name: "Create your master password" })
      .waitFor({ timeout: 15_000 });
    await page.getByLabel("Master password", { exact: true }).fill(masterPassword);
    await page.getByLabel("Confirm master password").fill(masterPassword);
    await page.getByRole("checkbox").check();
    await page.getByRole("button", { name: "Set up vault" }).click();
    await page
      .getByText("Vault unlocked.", { exact: false })
      .waitFor({ timeout: 20_000 });
  }

  const aliceBrowser = await launchBrowser(aliceProfile);
  t.after(() => aliceBrowser.context.close().catch(() => {}));
  const alicePage = await aliceBrowser.context.newPage();
  alicePage.on("pageerror", (e) => aliceBrowser.pageErrors.push(e.message));

  const alicePassword = "AlicePhase3MasterPassphrase#2026";
  await signInAndCreateVault(
    alicePage,
    "alice@example.test",
    alicePassword,
  );

  const sharingHeading = alicePage.getByRole("heading", { name: "Sharing Center", exact: true });
  await alicePage.getByRole("button", { name: "Sharing Center", exact: true }).click();
  assert.equal(new URL(alicePage.url()).hash, "#sharing");
  await alicePage.reload();
  await sharingHeading.waitFor();
  await alicePage.getByRole("button", { name: "Secure Notes", exact: true }).click();
  assert.equal(new URL(alicePage.url()).hash, "#notes");
  await alicePage.goBack();
  await sharingHeading.waitFor();
  await alicePage.evaluate(() =>
    globalThis.chrome.runtime.sendMessage({ vault: { action: "lock" } }),
  );
  await alicePage.getByLabel("Master password", { exact: true }).fill(alicePassword);
  await alicePage.getByRole("button", { name: "Unlock vault", exact: true }).click();
  await sharingHeading.waitFor();
  await alicePage.getByRole("button", { name: "Logins", exact: true }).click();

  // =========================================================================
  // 1. SECTION 18 — Sidebar Structure & Feature Flags
  // =========================================================================
  const sidebar = alicePage.getByRole("complementary").first();
  const sidebarBox = await sidebar.boundingBox();
  assert.equal(Math.round(sidebarBox.width), 256);

  // Verify exact top-to-bottom order of sidebar items and sticky bottom Settings
  const navButtons = await sidebar
    .locator("nav button")
    .evaluateAll((els) =>
      els.map((el) => el.textContent.trim() || el.getAttribute("aria-label") || ""),
    );
  assert.deepEqual(navButtons, [
    "Search/",
    "Notifications",
    "Logins",
    "Passkeys",
    "Payments",
    "Secure Notes",
    "Personal Info",
    "IDs",
    "Favorites",
    "Sharing Center",
    "Password Health",
    "Password Generator",
    "All collections",
    "Create collection",
    "Settings",
  ]);

  // Verify Settings is pinned near the bottom of the 900px viewport sidebar
  const settingsBtnBox = await sidebar
    .getByRole("button", { name: "Settings", exact: true })
    .boundingBox();
  assert.ok(
    settingsBtnBox.y + settingsBtnBox.height >= sidebarBox.height - 40,
    `Expected Settings button to be bottom-pinned, got y=${settingsBtnBox.y}`,
  );

  // Verify Account / Vault switcher does NOT expose unimplemented Multiple Vaults UI when multipleVaults=false
  await alicePage.getByRole("button", { name: "Vault account" }).click();
  const accountDialog = alicePage.getByRole("dialog", { name: "Vault account" });
  await accountDialog.getByRole("button", { name: "Account Settings" }).waitFor();
  await accountDialog.getByRole("button", { name: "Log Out" }).waitFor();
  assert.equal(
    await accountDialog.getByText("Personal Vault").count(),
    0,
  );
  await alicePage.keyboard.press("Escape");
  await accountDialog.waitFor({ state: "hidden" });

  // =========================================================================
  // 2. SECTION 16 — Client-Encrypted File Attachments & Presigned S3
  // =========================================================================
  await sidebar.getByRole("button", { name: "IDs", exact: true }).click();
  await alicePage.getByRole("button", { name: "Add ID" }).click();
  await alicePage.getByRole("dialog", { name: "Add ID" }).getByRole("button", { name: "Passport", exact: true }).click();
  const idDialog = alicePage.getByRole("dialog");
  await idDialog.getByLabel("Title").fill("Alice Passport");
  await idDialog.getByLabel("Holder name").fill("Alice Vance");
  await idDialog
    .getByRole("textbox", { name: "Passport number" })
    .fill("P99887766");
  await idDialog.getByRole("button", { name: "Save", exact: true }).click();
  await alicePage.getByText("Document added.").first().waitFor();

  // Open Alice Passport and attach a PDF scan
  await alicePage.getByRole("button", { name: /^Alice Passport/ }).click();
  const viewIdDialog = alicePage.getByRole("dialog");
  await viewIdDialog.getByRole("tab", { name: /^Attached files/ }).click();
  await viewIdDialog.getByText("List of attached files").waitFor();

  const secretPdfPayload = Buffer.from(
    "%PDF-1.4\n%SYNTHETIC_PASSPORT_SECRET_BYTES_2026\n%%EOF",
    "utf8",
  );
  await viewIdDialog.locator('input[type="file"]').setInputFiles({
    name: "passport-scan.pdf",
    mimeType: "application/pdf",
    buffer: secretPdfPayload,
  });
  await viewIdDialog
    .getByText("passport-scan.pdf", { exact: true })
    .waitFor({ timeout: 10_000 });

  // Verify S3 stored ONLY encrypted PLATT1 binary ciphertext and zero plaintext
  assert.equal(s3Objects.size, 1);
  const [firstS3Key, firstS3Blob] = [...s3Objects.entries()][0];
  assert.ok(firstS3Key.startsWith(`${subjectAlice}/`));
  assert.equal(firstS3Blob.subarray(0, 6).toString("ascii"), "PLATT1");
  assert.equal(
    firstS3Blob.includes(Buffer.from("SYNTHETIC_PASSPORT_SECRET_BYTES_2026")),
    false,
  );
  assert.equal(
    firstS3Blob.includes(Buffer.from("passport-scan.pdf")),
    false,
  );

  // Verify IndexedDB and chrome.storage.local contain ZERO plaintext filename or file bytes
  const storageAudit = await alicePage.evaluate(async () => {
    const localDump = JSON.stringify(
      await globalThis.chrome.storage.local.get(null),
    );
    const idbDump = await new Promise((resolveOpen, rejectOpen) => {
      const req = globalThis.indexedDB.open("passluma-vault");
      req.onerror = () => rejectOpen(req.error);
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction(["records", "attachments"], "readonly");
        const recsReq = tx.objectStore("records").getAll();
        const attsReq = tx.objectStore("attachments").getAll();
        tx.oncomplete = () => {
          db.close();
          resolveOpen(
            JSON.stringify({
              records: recsReq.result,
              attachments: attsReq.result,
            }),
          );
        };
      };
    });
    return { localDump, idbDump };
  });
  assert.equal(
    storageAudit.localDump.includes("SYNTHETIC_PASSPORT_SECRET_BYTES_2026"),
    false,
  );
  assert.equal(storageAudit.localDump.includes("passport-scan.pdf"), false);
  assert.equal(
    storageAudit.idbDump.includes("SYNTHETIC_PASSPORT_SECRET_BYTES_2026"),
    false,
  );
  assert.equal(storageAudit.idbDump.includes("passport-scan.pdf"), false);

  // Verify PDF does NOT expose active preview or iframe/embed, and downloads exact decrypted bytes
  assert.equal(
    await viewIdDialog
      .getByRole("button", { name: "Preview passport-scan.pdf" })
      .count(),
    0,
  );
  assert.equal(await alicePage.locator("iframe, embed, object").count(), 0);

  const pdfDownloadPromise = alicePage.waitForEvent("download");
  await viewIdDialog
    .getByRole("button", { name: "Download passport-scan.pdf" })
    .click();
  const pdfDownload = await pdfDownloadPromise;
  assert.equal(pdfDownload.suggestedFilename(), "passport-scan.pdf");
  const downloadedPdfBytes = await readFile(await pdfDownload.path());
  assert.deepEqual(downloadedPdfBytes, secretPdfPayload);

  // Edit ID title directly (no Edit button; Save appears only after editing) and verify attachment reference is preserved
  await viewIdDialog.getByRole("tab", { name: "ID details" }).click();
  assert.equal(await viewIdDialog.getByRole("button", { name: "Edit", exact: true }).count(), 0);
  assert.equal(await viewIdDialog.getByRole("button", { name: "Save", exact: true }).count(), 0);
  assert.equal(await viewIdDialog.getByRole("button", { name: "Close", exact: true }).count(), 1);
  await viewIdDialog.getByLabel("Title").fill("Alice Passport Renewed");
  await viewIdDialog.getByRole("button", { name: "Save", exact: true }).click();
  await alicePage.getByText("Document saved.").first().waitFor();

  await alicePage
    .getByRole("button", { name: /^Alice Passport Renewed/ })
    .first()
    .click();
  const reopenedIdDialog = alicePage.getByRole("dialog");
  await reopenedIdDialog.getByRole("tab", { name: /^Attached files/ }).click();
  await reopenedIdDialog
    .getByText("passport-scan.pdf", { exact: true })
    .waitFor();

  // Duplicate ID from row actions and verify copy does NOT alias encrypted attachment blobs
  await reopenedIdDialog.getByRole("button", { name: "Close", exact: true }).click();
  await reopenedIdDialog.waitFor({ state: "hidden" });
  await alicePage
    .getByRole("button", { name: "Actions for Alice Passport Renewed" })
    .click();
  await alicePage.getByRole("dialog", { name: "Actions for Alice Passport Renewed" })
    .getByRole("button", { name: "Duplicate" }).click();
  await alicePage
    .locator(".astryx-toast")
    .filter({ hasText: /duplicated/i })
    .waitFor();
  await alicePage
    .getByRole("button", { name: /^Alice Passport Renewed \(copy\)/i })
    .click();
  const copyIdDialog = alicePage.getByRole("dialog");
  await copyIdDialog.getByRole("tab", { name: /^Attached files/ }).click();
  await copyIdDialog
    .getByText("Get started by uploading a file to this item.")
    .waitFor();
  assert.equal(
    await copyIdDialog.getByText("passport-scan.pdf", { exact: true }).count(),
    0,
  );
  await copyIdDialog.getByRole("button", { name: "Close", exact: true }).click();

  // Attach a raster PNG to a Secure Note, preview via off-DOM canvas PNG transcoding, then delete attachment
  await sidebar.getByRole("button", { name: "Secure Notes", exact: true }).click();
  await alicePage.getByRole("button", { name: "Add note" }).click();
  const createNoteDialog = alicePage.getByRole("dialog", {
    name: "Add a secure note",
  });
  await createNoteDialog.getByLabel("Title").fill("Architecture Diagram Note");
  await createNoteDialog
    .getByLabel("Content")
    .fill("Confidential diagram attached.");
  await createNoteDialog.getByRole("button", { name: "Save", exact: true }).click();
  await alicePage.getByText("Note created.").first().waitFor();

  await alicePage
    .getByRole("button", { name: /^Architecture Diagram Note/ })
    .click();
  const noteDrawer = alicePage.getByRole("dialog", {
    name: "Architecture Diagram Note",
  });
  await noteDrawer.waitFor();
  await noteDrawer.getByRole("tab", { name: /^Attached files/ }).click();
  await noteDrawer.locator('input[type="file"]').setInputFiles({
    name: "diagram.png",
    mimeType: "image/png",
    buffer: VALID_1X1_PNG,
  });
  await noteDrawer
    .getByText("diagram.png", { exact: true })
    .waitFor({ timeout: 10_000 });
  assert.equal(s3Objects.size, 2);

  await noteDrawer
    .getByRole("button", { name: "Preview diagram.png" })
    .click();
  const previewModal = alicePage.getByRole("dialog", { name: "diagram.png" });
  const previewSrc = await previewModal.locator("img").getAttribute("src");
  assert.ok(previewSrc?.startsWith("data:image/png;base64,"));
  await previewModal
    .getByRole("button", { name: "Close", exact: true })
    .click();

  await noteDrawer
    .getByRole("button", { name: "Delete diagram.png" })
    .click();
  const deleteAttModal = alicePage.getByRole("dialog", {
    name: "Delete encrypted attachment?",
  });
  await deleteAttModal
    .getByRole("button", { name: "Delete attachment" })
    .click();
  await noteDrawer
    .getByText("Get started by uploading a file to this item.")
    .waitFor();
  for (let attempt = 0; s3Objects.size !== 1 && attempt < 50; attempt++) {
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.equal(s3Objects.size, 1);
  await alicePage.keyboard.press("Escape");
  await noteDrawer.waitFor({ state: "detached" });

  // =========================================================================
  // 3. SECTION 15 — E2EE Sharing Center (Alice Browser <-> Bob Browser)
  // =========================================================================
  // Alice creates a Login item to share
  await sidebar.getByRole("button", { name: "Logins", exact: true }).click();
  await alicePage.getByRole("button", { name: "Add new" }).click();
  await alicePage
    .getByLabel("Item name", { exact: true })
    .fill("Shared Staging Console");
  await alicePage
    .getByLabel("Website", { exact: true })
    .fill("https://staging.acme.test");
  await alicePage
    .getByLabel("Username", { exact: true })
    .fill("ops@acme.test");
  await alicePage
    .getByLabel("Password", { exact: true })
    .fill("SharedSecret#2026!E2EE");
  await alicePage.getByRole("button", { name: "Save", exact: true }).click();
  await alicePage
    .getByRole("button", { name: /^Shared Staging Console/ })
    .waitFor();

  // Launch Bob's browser, sign in, create Bob's vault, and open Sharing Center so Bob's public bundle is published
  const bobBrowser = await launchBrowser(bobProfile);
  t.after(() => bobBrowser.context.close().catch(() => {}));
  const bobPage = await bobBrowser.context.newPage();
  bobPage.on("pageerror", (e) => bobBrowser.pageErrors.push(e.message));

  await signInAndCreateVault(
    bobPage,
    "bob@example.test",
    "BobPhase3MasterPassphrase#2026",
  );
  const bobSidebar = bobPage.getByRole("complementary").first();
  await bobSidebar
    .getByRole("button", { name: "Sharing Center", exact: true })
    .click();
  await bobPage.getByRole("heading", { name: "Start sharing items" }).waitFor();
  assert.equal(await bobPage.getByText("Your E2EE Sharing Identity").count(), 0);
  await bobPage.getByRole("button", { name: "Sharing settings" }).click();
  const settings = bobPage.getByRole("dialog", { name: "Sharing settings" });
  const bobDisplayedFingerprint = (await settings.locator("code").textContent()).trim();
  assert.ok(bobDisplayedFingerprint.length >= 16);
  await settings.getByRole("button", { name: "Close dialog" }).click();

  // Alice clicks "Share" right from the Login drawer -> opens Sharing Center Share modal preselected!
  await alicePage
    .getByRole("button", { name: /^Shared Staging Console/ })
    .click();
  const aliceLoginDrawer = alicePage.locator("dialog.vault-login-drawer[open]");
  await aliceLoginDrawer.getByRole("button", { name: "Share" }).click();

  const shareModal = alicePage.getByRole("dialog", { name: "Who are you sharing with?" });
  await shareModal.getByText("Shared Staging Console").waitFor();
  await shareModal.getByLabel("Recipient email").fill("bob@example.test");
  await shareModal.getByRole("button", { name: "Find recipient" }).click();
  await shareModal.getByText("First-time recipient").waitFor();

  // Confirm Alice sees the EXACT same Fingerprint ID that Bob sees on Bob's browser
  await shareModal.getByText(bobDisplayedFingerprint).waitFor();

  const next = shareModal.getByRole("button", { name: "Next" });
  assert.equal(await next.isDisabled(), true);
  await shareModal.getByLabel("I compared the safety code with my recipient").check();
  await next.click();
  const review = alicePage.getByRole("dialog", { name: "Review and share" });
  await review.getByText(/Revoking access stops future access/).waitFor();
  await review.getByLabel("Permission").selectOption("read");
  await review.getByLabel("Expiration").selectOption("7d");
  await review.getByRole("button", { name: "Share", exact: true }).click();
  await alicePage
    .locator(".astryx-toast")
    .filter({ hasText: "Invitation sent to bob@example.test." })
    .waitFor();

  // Verify server stored ZERO plaintext secrets in the share package
  assert.equal(sharesById.size, 1);
  const rawServerShareJson = JSON.stringify([...sharesById.values()][0]);
  assert.equal(rawServerShareJson.includes("SharedSecret#2026!E2EE"), false);
  assert.equal(rawServerShareJson.includes("Shared Staging Console"), false);

  // A fresh vault tab checks for invitations even when the sharing flag is omitted.
  await bobSidebar.getByRole("button", { name: "Logins", exact: true }).click();
  await bobPage.reload();
  await bobSidebar.locator('[title="1 pending invitation"]').waitFor();
  await bobSidebar.getByRole("button", { name: /Sharing Center/ }).click();
  await bobPage.getByText("Shared Staging Console").waitFor();
  await bobSidebar.getByRole("button", { name: /Notifications/ }).click();
  await bobPage
    .getByText("Shared item invitation from alice@example.test")
    .waitFor();
  await bobPage.getByRole("button", { name: "Open Sharing Center" }).click();

  // Bob accepts invitation and views read-only decrypted secret
  await bobPage
    .getByRole("button", {
      name: "Accept shared item from alice@example.test",
    })
    .click();
  await bobPage
    .getByText("Accepted shared item from alice@example.test.")
    .first()
    .waitFor();

  await bobPage
    .getByRole("button", { name: "Open shared item Shared Staging Console" })
    .click();
  const bobInspectModal = bobPage.getByRole("dialog", {
    name: "Shared Staging Console",
  });
  await bobInspectModal.getByText("ops@acme.test").waitFor();
  await bobInspectModal
    .getByRole("button", { name: "Reveal Password" })
    .click();
  await bobInspectModal.getByText("SharedSecret#2026!E2EE").waitFor();
  // Read-only recipient must NOT see Edit button
  assert.equal(
    await bobInspectModal
      .getByRole("button", { name: "Edit shared item" })
      .count(),
    0,
  );
  await bobInspectModal
    .getByRole("button", { name: "Close", exact: true })
    .click();

  // Alice upgrades Bob's permission to "Can view & edit" (rotating Share Key v1 -> v2)
  await alicePage
    .getByRole("button", { name: "Manage access for bob@example.test" })
    .click();
  const manageModal = alicePage.getByRole("dialog", {
    name: "Manage access",
  });
  await manageModal.getByLabel("Permission").selectOption("edit");
  await manageModal.getByRole("button", { name: "Save changes" }).click();
  await alicePage
    .locator(".astryx-toast")
    .filter({ hasText: "Updated access for bob@example.test." })
    .waitFor();


  // Bob refreshes, edits the shared password collaboratively, and saves signed ciphertext
  await bobPage.getByRole("button", { name: "Refresh" }).click();
  await bobPage
    .getByRole("button", { name: "Open shared item Shared Staging Console" })
    .click();
  await bobInspectModal
    .getByRole("button", { name: "Edit shared item" })
    .click();
  await bobInspectModal
    .getByLabel("Password", { exact: true })
    .fill("CollaborativeUpdated#2026!");
  await bobInspectModal
    .getByRole("button", { name: "Save shared changes" })
    .click();
  await bobInspectModal
    .getByRole("button", { name: "Edit shared item" })
    .waitFor();
  await bobInspectModal
    .getByRole("button", { name: "Close", exact: true })
    .click();
  await bobPage
    .getByText("Saved end-to-end encrypted changes to shared item.")
    .first()
    .waitFor();

  // Alice refreshes, inspects Bob's ECDSA-verified edit, and checks Sharing History
  await alicePage.getByRole("button", { name: "Refresh" }).click();
  await alicePage
    .getByRole("button", { name: "Inspect outgoing share for bob@example.test" })
    .click();
  const aliceInspectModal = alicePage.getByRole("dialog", {
    name: "Shared Staging Console",
  });
  await aliceInspectModal
    .getByRole("button", { name: "Reveal Password" })
    .click();
  await aliceInspectModal.getByText("CollaborativeUpdated#2026!").waitFor();
  await aliceInspectModal
    .getByRole("button", { name: "Close", exact: true })
    .click();

  await alicePage
    .getByRole("button", {
      name: "Sharing history for Shared Staging Console",
    })
    .click();
  const historyDialog = alicePage.getByRole("dialog", {
    name: "Sharing history",
  });
  await historyDialog.getByText("Invitation created").waitFor();
  await historyDialog.getByText("Invitation accepted").waitFor();
  await historyDialog.getByText("Share key rotated").waitFor();
  await historyDialog.getByText("Encrypted item updated").waitFor();
  await historyDialog
    .getByRole("button", { name: "Close", exact: true })
    .click();

  // Public-Key Substitution / Rotation Detection: Bob rotates his E2EE Sharing Identity (v1 -> v2)
  await bobPage.getByRole("button", { name: "Sharing settings" }).click();
  await bobPage.getByRole("button", { name: "Rotate sharing keys" }).click();
  const rotateDialog = bobPage.getByRole("dialog", {
    name: "Rotate sharing key pair?",
  });
  await rotateDialog.getByRole("button", { name: "Rotate keys" }).click();
  await bobPage.getByText(/Your sharing keys have been updated/).first().waitFor();

  // Alice tries to share another item with Bob -> PassLuma detects key change against pinned fingerprint!
  await alicePage.getByRole("button", { name: "Share items" }).click();
  const picker = alicePage.getByRole("dialog", { name: "Select items to share" });
  assert.equal(await picker.getByRole("button", { name: "Next" }).isDisabled(), true);
  await picker.getByRole("checkbox", { name: /Shared Staging Console/ }).check();
  await picker.getByRole("button", { name: "Next" }).click();
  await shareModal.getByLabel("Recipient email").fill("bob@example.test");
  await shareModal.getByRole("button", { name: "Find recipient" }).click();
  await shareModal.getByText("Key changed", { exact: true }).waitFor();
  await shareModal
    .getByText(/Security warning: bob@example\.test’s public key changed/)
    .waitFor();
  assert.equal(await next.isDisabled(), true);
  await alicePage.keyboard.press("Escape");
  await shareModal.waitFor({ state: "detached" });

  // Alice revokes access and Bob loses access immediately
  await alicePage
    .getByRole("button", { name: "Revoke access for bob@example.test" })
    .click();
  const revokeDialog = alicePage.getByRole("dialog", {
    name: "Revoke shared access?",
  });
  await revokeDialog
    .getByText(
      "Revoking access stops future access and edits, but cannot erase secrets a recipient has already viewed or copied.",
    )
    .waitFor();
  await revokeDialog.getByRole("button", { name: "Revoke access" }).click();
  await alicePage.getByText("Revoked access for bob@example.test.").first().waitFor();

  await bobPage.getByRole("button", { name: "Refresh" }).click();
  await bobPage.getByText("Revoked shared item").waitFor();
  assert.equal(
    await bobPage
      .getByRole("button", { name: /Open shared item/ })
      .count(),
    0,
  );

  // Send a login and a note in one invitation flow after verifying the new code.
  await alicePage.getByRole("button", { name: "Share items" }).click();
  await picker.getByRole("checkbox", { name: /Shared Staging Console/ }).check();
  await picker.getByRole("checkbox", { name: /Architecture Diagram Note/ }).check();
  await picker.getByRole("button", { name: "Next" }).click();
  await shareModal.getByLabel("Recipient email").fill("bob@example.test");
  await shareModal.getByRole("button", { name: "Find recipient" }).click();
  await shareModal.getByLabel("I compared the new safety code with my recipient").check();
  await next.click();
  await review.getByRole("button", { name: "Share", exact: true }).click();
  await alicePage.getByText("2 invitations sent to bob@example.test.").first().waitFor();
  await bobPage.getByRole("button", { name: "Refresh" }).click();
  await bobPage.getByText("Architecture Diagram Note").waitFor();
  await bobPage.getByText("Shared Staging Console").waitFor();

  await alicePage.getByRole("button", {name:"Share items"}).click();
  await picker.getByRole("checkbox", {name:/Shared Staging Console/}).check();
  await picker.getByRole("button", {name:"Next"}).click();
  await shareModal.getByRole("button", {name:"Share by link"}).click();
  await alicePage.getByRole("button", {name:"Generate link"}).click();
  const link = await alicePage.getByLabel("Sharing link", {exact:true}).inputValue();
  execFileSync("pnpm", ["--filter", "@passluma/api", "build"]);
  const { shareLinkPage } = await import("../../services/api/dist/handlers/share-link.js");
  const guest = await chromium.launch({channel:"chromium"});
  t.after(() => guest.close());
  const guestPage = await guest.newPage();
  await guestPage.route("**/share", route => {
    const {body, headers} = shareLinkPage();
    return route.fulfill({body,headers});
  });
  await guestPage.route("**/share/open", route => {
    const {token} = route.request().postDataJSON();
    const envelope = publicLinks.get(token)?.envelope;
    publicLinks.delete(token);
    return route.fulfill({status:envelope ? 200 : 410, json:envelope ?? {}});
  });
  await guestPage.goto(link);
  assert.equal(publicLinks.size, 1);
  await guestPage.getByRole("button", {name:"Open shared item"}).click();
  await guestPage.getByRole("heading", {name:"Shared Staging Console"}).waitFor();
  await guestPage.getByRole("button", {name:"Show password"}).click();
  await guestPage.getByText("SharedSecret#2026!E2EE", {exact:true}).waitFor();
  // Reload the full link in a fresh navigation for a second deliberate claim.
  await guestPage.goto("about:blank");
  await guestPage.goto(link);
  await guestPage.getByRole("button", {name:"Open shared item"}).click();
  await guestPage.getByRole("heading", {name:"This link is no longer available"}).waitFor();

  await alicePage.getByRole("button", { name: "Done", exact: true }).click();
  await alicePage.getByRole("button", { name: "Share items" }).click();
  await picker.getByRole("checkbox", {name:/Shared Staging Console/}).check();
  await picker.getByRole("button", {name:"Next"}).click();
  await shareModal.getByRole("button", {name:"Share by link"}).click();
  await alicePage.getByRole("button", {name:"Generate link"}).click();
  const revokedUrl = await alicePage.getByLabel("Sharing link", {exact:true}).inputValue();
  await alicePage.getByRole("button", { name: "Done", exact: true }).click();
  await alicePage.getByRole("button", { name: "Active links", exact: true }).click();
  const activeLinks = alicePage.getByRole("dialog", { name: "Active sharing links" });
  await activeLinks.getByRole("button", { name: /^Revoke link / }).click();
  await activeLinks.getByText("No active links.").waitFor();
  await guestPage.goto("about:blank");
  await guestPage.goto(revokedUrl);
  await guestPage.getByRole("button", { name: "Open shared item" }).click();
  await guestPage.getByRole("heading", { name: "This link is no longer available" }).waitFor();

  assert.deepEqual(aliceBrowser.pageErrors, []);
  assert.deepEqual(bobBrowser.pageErrors, []);
});
