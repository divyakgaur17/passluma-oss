import {
  isValidSharePermission,
  normalizeP256PublicKeyJwk,
  normalizeSharingEmail,
  validateInviteWrappedShareKey,
  validateItemId,
  validateRecordEnvelopeV1,
  validateShareId,
  validateSharingKeyringEnvelope,
  validateVaultId,
  validateWrappedShareKey,
  type InviteWrappedShareKeyV1,
  type P256PublicKeyJwk,
  type SharePermission,
  type SharingKeyringEnvelopeV1,
  type WrappedShareKeyV1,
} from "@passluma/crypto";
import { base64urlBytes } from "../device-proof.js";
import {
  assertAllowedKeys,
  header,
  parseJsonBody,
  reply,
  type GatewayEvent,
} from "../gateway.js";
import { IDEMPOTENCY_PATTERN } from "./constants.js";
import { pendingSubjectForEmail, validateOptionalItemType } from "./helpers.js";

export type SharingRoute =
  | { name: "sharingCreateLink"; path: "/api/v1/sharing/links"; method: "POST"; payload: { ciphertext: string; iv: string } }
  | { name: "sharingListLinks"; path: "/api/v1/sharing/links"; method: "GET" }
  | { name: "sharingRevokeLink"; path: "/api/v1/sharing/links/revoke"; method: "POST"; payload: { linkId: string } }
  | {
      name: "sharingGetIdentity";
      path: "/api/v1/sharing/identity";
      method: "GET";
    }
  | {
      name: "sharingPutIdentity";
      path: "/api/v1/sharing/identity";
      method: "POST";
      idempotencyKey: string;
      payload: {
        publicBundle: unknown;
        encryptedKeyring: SharingKeyringEnvelopeV1;
      };
    }
  | {
      name: "sharingLookupRecipient";
      path: "/api/v1/sharing/recipient/lookup";
      method: "POST";
      payload: {
        email: string;
      };
    }
  | {
      name: "sharingListShares";
      path: "/api/v1/sharing/shares";
      method: "GET";
    }
  | {
      name: "sharingCreateShare";
      path: "/api/v1/sharing/shares";
      method: "POST";
      idempotencyKey: string;
      payload: {
        shareId: string;
        recipientSubject: string;
        recipientEmail?: string;
        inviteMode?: "direct" | "email_invite";
        inviteWrappedKey?: InviteWrappedShareKeyV1;
        itemType?: "login" | "note";
        sourceVaultId?: string;
        sourceItemId?: string;
        replaceOwnerShareId?: string;
        permission: SharePermission;
        expiresAt?: number;
        shareKeyVersion: number;
        itemRevision: number;
        encryptedItem: ReturnType<typeof validateRecordEnvelopeV1>;
        ownerWrappedKey: WrappedShareKeyV1;
        recipientWrappedKey?: WrappedShareKeyV1;
        recipientKeyVersion: number;
        recipientEncryptionThumbprint: string;
        ownerSigningPublicKey: P256PublicKeyJwk;
        signature: string;
      };
    }
  | {
      name: "sharingRespond";
      path: "/api/v1/sharing/shares/respond";
      method: "POST";
      idempotencyKey: string;
      payload: {
        shareId: string;
        decision: "accept" | "decline";
        recipientWrappedKey?: WrappedShareKeyV1;
        recipientKeyVersion?: number;
        recipientEncryptionThumbprint?: string;
      };
    }
  | {
      name: "sharingUpdateItem";
      path: "/api/v1/sharing/shares/item";
      method: "PATCH";
      idempotencyKey: string;
      payload: {
        shareId: string;
        expectedItemRevision: number;
        shareKeyVersion: number;
        itemRevision: number;
        encryptedItem: ReturnType<typeof validateRecordEnvelopeV1>;
        authorSubject: string;
        signature: string;
      };
    }
  | {
      name: "sharingUpdateAccess";
      path: "/api/v1/sharing/shares/access";
      method: "PATCH";
      idempotencyKey: string;
      payload: {
        shareId: string;
        expectedShareKeyVersion: number;
        recipientSubject?: string;
        permission: SharePermission;
        expiresAt?: number;
        shareKeyVersion: number;
        itemRevision: number;
        encryptedItem: ReturnType<typeof validateRecordEnvelopeV1>;
        ownerWrappedKey: WrappedShareKeyV1;
        recipientWrappedKey?: WrappedShareKeyV1;
        inviteWrappedKey?: InviteWrappedShareKeyV1;
        resendInvite?: boolean;
        recipientKeyVersion: number;
        recipientEncryptionThumbprint: string;
        ownerSigningPublicKey: P256PublicKeyJwk;
        signature: string;
      };
    }
  | {
      name: "sharingRevoke";
      path: "/api/v1/sharing/shares/revoke";
      method: "POST";
      idempotencyKey: string;
      payload: {
        shareId: string;
        target?: "owner";
      };
    }
  | {
      name: "sharingHistory";
      path: "/api/v1/sharing/shares/history";
      method: "POST";
      payload: {
        shareId: string;
        target?: "owner";
      };
    };

export function isSharingRoute(routeKey: string | undefined): boolean {
  return (
    routeKey === "POST /api/v1/sharing/links" ||
    routeKey === "GET /api/v1/sharing/links" ||
    routeKey === "POST /api/v1/sharing/links/revoke" ||
    routeKey === "GET /api/v1/sharing/identity" ||
    routeKey === "POST /api/v1/sharing/identity" ||
    routeKey === "POST /api/v1/sharing/recipient/lookup" ||
    routeKey === "GET /api/v1/sharing/shares" ||
    routeKey === "POST /api/v1/sharing/shares" ||
    routeKey === "POST /api/v1/sharing/shares/respond" ||
    routeKey === "PATCH /api/v1/sharing/shares/item" ||
    routeKey === "PATCH /api/v1/sharing/shares/access" ||
    routeKey === "POST /api/v1/sharing/shares/revoke" ||
    routeKey === "POST /api/v1/sharing/shares/history"
  );
}

function validatePermission(value: unknown): SharePermission {
  if (!isValidSharePermission(value)) {
    throw new Error("Invalid share permission");
  }
  return value;
}

function validateOptionalEpoch(value: unknown): number | undefined {
  if (value === undefined) return undefined;
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 1_700_000_000 ||
    value > 9_999_999_999
  ) {
    throw new Error("Invalid expiresAt timestamp");
  }
  return value;
}

export function parseSharingRoute(
  event: GatewayEvent,
): { route: SharingRoute } | { error: ReturnType<typeof reply> } {
  if (event.rawQueryString || event.isBase64Encoded) {
    return { error: reply(400, { error: "invalid_request" }) };
  }
  const key = event.routeKey;
  if (key === "GET /api/v1/sharing/links") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return { route: { name: "sharingListLinks", path: "/api/v1/sharing/links", method: "GET" } };
  }
  if (key === "POST /api/v1/sharing/links/revoke") {
    const body = parseJsonBody(event, 128);
    if (!body || Object.keys(body).length !== 1 ||
        typeof body.linkId !== "string" || !/^[0-9a-f]{64}$/.test(body.linkId)) {
      return { error: reply(400, { error: "invalid_request" }) };
    }
    return { route: { name: "sharingRevokeLink", path: "/api/v1/sharing/links/revoke", method: "POST", payload: { linkId: body.linkId } } };
  }
  if (key === "GET /api/v1/sharing/identity") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return {
      route: {
        name: "sharingGetIdentity",
        path: "/api/v1/sharing/identity",
        method: "GET",
      },
    };
  }
  if (key === "GET /api/v1/sharing/shares") {
    if (event.body) return { error: reply(400, { error: "invalid_request" }) };
    return {
      route: {
        name: "sharingListShares",
        path: "/api/v1/sharing/shares",
        method: "GET",
      },
    };
  }

  if (key === "POST /api/v1/sharing/links") {
    const body = parseJsonBody(event, 100 * 1024);
    if (!body || Object.keys(body).length !== 2 ||
        typeof body.iv !== "string" || !/^[\w-]{16}$/.test(body.iv) ||
        typeof body.ciphertext !== "string" || !/^[\w-]{24,100000}$/.test(body.ciphertext)) {
      return { error: reply(400, { error: "invalid_link" }) };
    }
    return { route: { name: "sharingCreateLink", method: "POST", path: "/api/v1/sharing/links", payload: { iv: body.iv, ciphertext: body.ciphertext } } };
  }
  const maxBytes =
    key === "POST /api/v1/sharing/identity" ||
    key === "POST /api/v1/sharing/shares" ||
    key === "PATCH /api/v1/sharing/shares/item" ||
    key === "PATCH /api/v1/sharing/shares/access"
      ? 160 * 1024
      : 4096;
  const body = parseJsonBody(event, maxBytes);
  if (!body) return { error: reply(400, { error: "invalid_request" }) };

  try {
    if (key === "POST /api/v1/sharing/recipient/lookup") {
      assertAllowedKeys(body, ["email"]);
      if (typeof body.email !== "string") {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "sharingLookupRecipient",
          path: "/api/v1/sharing/recipient/lookup",
          method: "POST",
          payload: { email: normalizeSharingEmail(body.email) },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares/history") {
      assertAllowedKeys(body, ["shareId"]);
      return {
        route: {
          name: "sharingHistory",
          path: "/api/v1/sharing/shares/history",
          method: "POST",
          payload: { shareId: validateShareId(body.shareId) },
        },
      };
    }

    const idem = header(event, "idempotency-key");
    if (!idem || !IDEMPOTENCY_PATTERN.test(idem)) {
      return { error: reply(400, { error: "invalid_request" }) };
    }

    if (key === "POST /api/v1/sharing/identity") {
      assertAllowedKeys(body, ["publicBundle", "encryptedKeyring"]);
      return {
        route: {
          name: "sharingPutIdentity",
          path: "/api/v1/sharing/identity",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            publicBundle: body.publicBundle,
            encryptedKeyring: validateSharingKeyringEnvelope(
              body.encryptedKeyring,
            ),
          },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares") {
      // SEC-1: inviteClaimSecret is strictly rejected (zero-knowledge boundary).
      // Legacy clients may still include itemLabel; it is accepted in the schema
      // and immediately discarded without being persisted or emailed.
      assertAllowedKeys(body, [
        "shareId",
        "recipientSubject",
        "recipientEmail",
        "inviteMode",
        "inviteWrappedKey",
        "itemLabel",
        "itemType",
        "sourceVaultId",
        "sourceItemId",
        "replaceOwnerShareId",
        "permission",
        "expiresAt",
        "shareKeyVersion",
        "itemRevision",
        "encryptedItem",
        "ownerWrappedKey",
        "recipientWrappedKey",
        "recipientKeyVersion",
        "recipientEncryptionThumbprint",
        "ownerSigningPublicKey",
        "signature",
      ]);
      const inviteMode =
        body.inviteMode === "email_invite" ? "email_invite" : "direct";
      const isUuidSubject =
        typeof body.recipientSubject === "string" &&
        /^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(
          body.recipientSubject,
        );
      const isPendingSubject =
        typeof body.recipientSubject === "string" &&
        /^pending:[A-Za-z0-9_-]{43}$/.test(body.recipientSubject);
      if (
        (inviteMode === "direct" && !isUuidSubject) ||
        (inviteMode === "email_invite" && !isPendingSubject) ||
        body.shareKeyVersion !== 1 ||
        body.itemRevision !== 1 ||
        typeof body.recipientKeyVersion !== "number" ||
        !Number.isSafeInteger(body.recipientKeyVersion) ||
        body.recipientKeyVersion < 1 ||
        !base64urlBytes(body.recipientEncryptionThumbprint, 32) ||
        !base64urlBytes(body.signature, 64)
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      let normalizedRecipientEmail: string | undefined;
      let validatedInviteWrappedKey: InviteWrappedShareKeyV1 | undefined;
      if (inviteMode === "email_invite") {
        if (typeof body.recipientEmail !== "string") {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        normalizedRecipientEmail = normalizeSharingEmail(body.recipientEmail);
        if (
          body.recipientSubject !==
          pendingSubjectForEmail(normalizedRecipientEmail)
        ) {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        if (body.inviteWrappedKey !== undefined) {
          validatedInviteWrappedKey = validateInviteWrappedShareKey(
            body.inviteWrappedKey,
          );
        }
      } else if (body.recipientEmail !== undefined) {
        if (typeof body.recipientEmail !== "string") {
          return { error: reply(400, { error: "invalid_request" }) };
        }
        normalizedRecipientEmail = normalizeSharingEmail(body.recipientEmail);
      }
      const expiresAt = validateOptionalEpoch(body.expiresAt);
      const itemType = validateOptionalItemType(body.itemType);
      return {
        route: {
          name: "sharingCreateShare",
          path: "/api/v1/sharing/shares",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            recipientSubject: body.recipientSubject as string,
            inviteMode,
            ...(normalizedRecipientEmail
              ? { recipientEmail: normalizedRecipientEmail }
              : {}),
            ...(validatedInviteWrappedKey
              ? { inviteWrappedKey: validatedInviteWrappedKey }
              : {}),
            ...(itemType ? { itemType } : {}),
            ...(body.sourceVaultId !== undefined
              ? { sourceVaultId: validateVaultId(body.sourceVaultId) }
              : {}),
            ...(body.sourceItemId !== undefined
              ? { sourceItemId: validateItemId(body.sourceItemId) }
              : {}),
            ...(body.replaceOwnerShareId !== undefined
              ? (() => {
                  if (inviteMode !== "direct") {
                    throw new Error("replaceOwnerShareId requires direct share");
                  }
                  return {
                    replaceOwnerShareId: validateShareId(
                      body.replaceOwnerShareId,
                    ),
                  };
                })()
              : {}),
            permission: validatePermission(body.permission),
            ...(expiresAt !== undefined ? { expiresAt } : {}),
            shareKeyVersion: 1,
            itemRevision: 1,
            encryptedItem: validateRecordEnvelopeV1(body.encryptedItem),
            ownerWrappedKey: validateWrappedShareKey(body.ownerWrappedKey),
            ...(inviteMode === "direct"
              ? {
                  recipientWrappedKey: validateWrappedShareKey(
                    body.recipientWrappedKey,
                  ),
                }
              : {}),
            recipientKeyVersion: body.recipientKeyVersion,
            recipientEncryptionThumbprint:
              body.recipientEncryptionThumbprint as string,
            ownerSigningPublicKey: normalizeP256PublicKeyJwk(
              body.ownerSigningPublicKey,
            ),
            signature: body.signature as string,
          },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares/respond") {
      assertAllowedKeys(body, [
        "shareId",
        "decision",
        "recipientWrappedKey",
        "recipientKeyVersion",
        "recipientEncryptionThumbprint",
      ]);
      if (body.decision !== "accept" && body.decision !== "decline") {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      const hasClaimWrap = body.recipientWrappedKey !== undefined;
      if (hasClaimWrap) {
        if (
          body.decision !== "accept" ||
          typeof body.recipientKeyVersion !== "number" ||
          !Number.isSafeInteger(body.recipientKeyVersion) ||
          body.recipientKeyVersion < 1 ||
          !base64urlBytes(body.recipientEncryptionThumbprint, 32)
        ) {
          return { error: reply(400, { error: "invalid_request" }) };
        }
      }
      return {
        route: {
          name: "sharingRespond",
          path: "/api/v1/sharing/shares/respond",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            decision: body.decision,
            ...(hasClaimWrap
              ? {
                  recipientWrappedKey: validateWrappedShareKey(
                    body.recipientWrappedKey,
                  ),
                  recipientKeyVersion: body.recipientKeyVersion as number,
                  recipientEncryptionThumbprint:
                    body.recipientEncryptionThumbprint as string,
                }
              : {}),
          },
        },
      };
    }

    if (key === "PATCH /api/v1/sharing/shares/item") {
      assertAllowedKeys(body, [
        "shareId",
        "expectedItemRevision",
        "shareKeyVersion",
        "itemRevision",
        "encryptedItem",
        "authorSubject",
        "signature",
      ]);
      if (
        typeof body.expectedItemRevision !== "number" ||
        !Number.isSafeInteger(body.expectedItemRevision) ||
        body.expectedItemRevision < 1 ||
        typeof body.shareKeyVersion !== "number" ||
        !Number.isSafeInteger(body.shareKeyVersion) ||
        body.shareKeyVersion < 1 ||
        typeof body.itemRevision !== "number" ||
        !Number.isSafeInteger(body.itemRevision) ||
        body.itemRevision !== body.expectedItemRevision + 1 ||
        typeof body.authorSubject !== "string" ||
        !base64urlBytes(body.signature, 64)
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "sharingUpdateItem",
          path: "/api/v1/sharing/shares/item",
          method: "PATCH",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            expectedItemRevision: body.expectedItemRevision,
            shareKeyVersion: body.shareKeyVersion,
            itemRevision: body.itemRevision,
            encryptedItem: validateRecordEnvelopeV1(body.encryptedItem),
            authorSubject: body.authorSubject,
            signature: body.signature,
          },
        },
      };
    }

    if (key === "PATCH /api/v1/sharing/shares/access") {
      // SEC-1: inviteClaimSecret is strictly rejected (zero-knowledge boundary).
      assertAllowedKeys(body, [
        "shareId",
        "expectedShareKeyVersion",
        "recipientSubject",
        "permission",
        "expiresAt",
        "shareKeyVersion",
        "itemRevision",
        "encryptedItem",
        "ownerWrappedKey",
        "recipientWrappedKey",
        "inviteWrappedKey",
        "resendInvite",
        "recipientKeyVersion",
        "recipientEncryptionThumbprint",
        "ownerSigningPublicKey",
        "signature",
      ]);
      const hasRecipientKey = body.recipientWrappedKey !== undefined;
      const hasInviteKey = body.inviteWrappedKey !== undefined;
      if (hasRecipientKey && hasInviteKey) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      if (
        body.resendInvite !== undefined &&
        typeof body.resendInvite !== "boolean"
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      if (
        (body.recipientSubject !== undefined &&
          (typeof body.recipientSubject !== "string" ||
            !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(
              body.recipientSubject,
            ))) ||
        typeof body.expectedShareKeyVersion !== "number" ||
        !Number.isSafeInteger(body.expectedShareKeyVersion) ||
        body.expectedShareKeyVersion < 1 ||
        typeof body.shareKeyVersion !== "number" ||
        body.shareKeyVersion !== body.expectedShareKeyVersion + 1 ||
        typeof body.itemRevision !== "number" ||
        !Number.isSafeInteger(body.itemRevision) ||
        body.itemRevision < 2 ||
        typeof body.recipientKeyVersion !== "number" ||
        !Number.isSafeInteger(body.recipientKeyVersion) ||
        body.recipientKeyVersion < 1 ||
        !base64urlBytes(body.recipientEncryptionThumbprint, 32) ||
        !base64urlBytes(body.signature, 64)
      ) {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      const expiresAt = validateOptionalEpoch(body.expiresAt);
      return {
        route: {
          name: "sharingUpdateAccess",
          path: "/api/v1/sharing/shares/access",
          method: "PATCH",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            expectedShareKeyVersion: body.expectedShareKeyVersion,
            ...(body.recipientSubject !== undefined
              ? { recipientSubject: body.recipientSubject as string }
              : {}),
            permission: validatePermission(body.permission),
            ...(expiresAt !== undefined ? { expiresAt } : {}),
            shareKeyVersion: body.shareKeyVersion,
            itemRevision: body.itemRevision,
            encryptedItem: validateRecordEnvelopeV1(body.encryptedItem),
            ownerWrappedKey: validateWrappedShareKey(body.ownerWrappedKey),
            ...(hasRecipientKey
              ? {
                  recipientWrappedKey: validateWrappedShareKey(
                    body.recipientWrappedKey,
                  ),
                }
              : {}),
            ...(hasInviteKey
              ? {
                  inviteWrappedKey: validateInviteWrappedShareKey(
                    body.inviteWrappedKey,
                  ),
                }
              : {}),
            ...(body.resendInvite === true ? { resendInvite: true } : {}),
            recipientKeyVersion: body.recipientKeyVersion,
            recipientEncryptionThumbprint: body.recipientEncryptionThumbprint,
            ownerSigningPublicKey: normalizeP256PublicKeyJwk(
              body.ownerSigningPublicKey,
            ),
            signature: body.signature,
          },
        },
      };
    }

    if (key === "POST /api/v1/sharing/shares/revoke") {
      assertAllowedKeys(body, ["shareId", "target"]);
      if (body.target !== undefined && body.target !== "owner") {
        return { error: reply(400, { error: "invalid_request" }) };
      }
      return {
        route: {
          name: "sharingRevoke",
          path: "/api/v1/sharing/shares/revoke",
          method: "POST",
          idempotencyKey: idem,
          payload: {
            shareId: validateShareId(body.shareId),
            ...(body.target === "owner" ? { target: "owner" as const } : {}),
          },
        },
      };
    }
  } catch {
    return { error: reply(400, { error: "invalid_request" }) };
  }
  return { error: reply(404, { error: "not_found" }) };
}
