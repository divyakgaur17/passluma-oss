import {
  VAULT_READER_PROTOCOL_VERSION,
  browserEnrollmentMaterial,
  toBase64Url,
  wrapRawVaultKeyWithPassword,
  type EncryptedSharePackageV1,
  type InviteWrappedShareKeyV1,
  type KeyEnvelopeV1,
  type P256PublicKeyJwk,
  type RecordEnvelopeV1,
  type SharePermission,
  type ShareStatus,
  type SharingKeyringEnvelopeV1,
  type SharingPublicKeyBundleV1,
  type VaultOwner,
  type WrappedShareKeyV1,
} from "@passluma/crypto";
import {
  syncAckSchema,
  syncPageSchema,
  validateMasterPasswordStrength,
  type SyncAck,
  type SyncMutation,
  type SyncPage,
} from "@passluma/vault-core";
import { createDPoPProof, type DPoPKeyPair } from "./dpop";
import { fetchWithTimeout } from "./fetch-timeout";

export class MobileApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message?: string,
  ) {
    super(message ?? `API error ${status}: ${code}`);
    this.name = "MobileApiError";
  }
}

export function isVaultNotFoundError(err: unknown): boolean {
  return (
    err instanceof MobileApiError &&
    err.status === 404 &&
    err.code === "vault_not_found"
  );
}

export function isVaultAlreadyInitializedError(err: unknown): boolean {
  return (
    err instanceof MobileApiError &&
    err.status === 409 &&
    err.code === "vault_already_initialized"
  );
}

export type InitializeVaultPayload = {
  vaultId: string;
  keyVersion: 1;
  keyEnvelope: KeyEnvelopeV1;
  browserPublicKey?: string;
};

export async function buildInitializeVaultPayload(params: {
  owner: VaultOwner;
  password: string;
}): Promise<{ rawKey: Uint8Array; payload: InitializeVaultPayload }> {
  const strength = validateMasterPasswordStrength(params.password);
  if (!strength.ok) {
    throw new Error(strength.message);
  }
  const vaultId = toBase64Url(crypto.getRandomValues(new Uint8Array(16)));
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  try {
    const keyEnvelope = await wrapRawVaultKeyWithPassword(
      rawKey,
      params.owner,
      vaultId,
      1,
      params.password,
      true,
    );
    let browserPublicKey: string | undefined;
    try {
      browserPublicKey = (
        await browserEnrollmentMaterial(
          params.owner,
          vaultId,
          keyEnvelope,
          params.password,
        )
      ).publicKey;
    } catch {
      // Optional on initialize if the runtime lacks Ed25519 WebCrypto support.
    }
    return {
      rawKey,
      payload: {
        vaultId,
        keyVersion: 1,
        keyEnvelope,
        ...(browserPublicKey ? { browserPublicKey } : {}),
      },
    };
  } catch (err) {
    rawKey.fill(0);
    throw err;
  }
}

export type DeviceSessionResponse = {
  session: string;
  registration: "first" | "additional";
  expiresAt: number;
};

export type PairingRequestResponse = {
  pairing: string;
  expiresAt: number;
};

export type QrPairingRequestResponse = {
  pairing: string;
  challengeId: string;
  nonce: string;
  candidateDeviceId: string;
  candidatePubKeyThumbprint: string;
  deviceLabel?: string;
  expiresAt: number;
  qrUri: string;
};

export type CloudVaultMetadata = {
  vaultId: string;
  revision: number;
  keyVersion: number;
  keyEnvelope: Record<string, unknown>;
  recoveryEnvelope?: Record<string, unknown>;
  recoveryPublicKey?: string;
  browserPublicKey?: string;
  passwordChangeProofSupported?: boolean;
};

export type AccountDevice = {
  deviceId: string;
  status: "active" | "revoked" | "pending";
  createdAt: string;
  lastSeenAt?: string;
  label?: string;
};

export type DevicesListResponse = {
  authenticatorState: "disabled" | "enrolled";
  currentDeviceId: string;
  devices: AccountDevice[];
};

export type AccountSecurityEvent = {
  eventId: string;
  type: string;
  createdAt: string;
  deviceId?: string;
};

export type ShareCoParticipant = {
  shareId: string;
  subject: string;
  email: string;
  permission: SharePermission;
  status: ShareStatus;
};

export type RawIncomingShare = {
  shareId: string;
  ownerSubject: string;
  ownerEmail: string;
  recipientSubject: string;
  recipientEmail?: string;
  inviteMode?: "direct" | "email_invite";
  itemLabel?: string;
  itemType?: "login" | "note";
  coParticipants?: ShareCoParticipant[];
  status: ShareStatus;
  expired: boolean;
  permission: SharePermission;
  expiresAt?: number;
  shareKeyVersion: number;
  itemRevision: number;
  encryptedItem?: RecordEnvelopeV1;
  recipientWrappedKey?: WrappedShareKeyV1;
  inviteWrappedKey?: InviteWrappedShareKeyV1;
  manifestRecipientSubject?: string;
  manifestRecipientEncryptionThumbprint?: string;
  recipientKeyVersion: number;
  recipientEncryptionThumbprint: string;
  ownerSigningPublicKey: P256PublicKeyJwk;
  recipientSigningPublicKey?: P256PublicKeyJwk;
  authorSubject: string;
  signature: string;
  createdAt: string;
  updatedAt: string;
  respondedAt?: string;
  revokedAt?: string;
  ownerRevoked?: boolean;
};

export type RawOutgoingShare = EncryptedSharePackageV1 & {
  recipientEmail: string;
  inviteMode?: "direct" | "email_invite";
  itemLabel?: string;
  itemType?: "login" | "note";
  sourceVaultId?: string;
  sourceItemId?: string;
  expired: boolean;
  createdAt: string;
  updatedAt: string;
  respondedAt?: string;
  revokedAt?: string;
  ownerRevoked?: boolean;
};

export type ListSharesResponse = {
  incoming: RawIncomingShare[];
  outgoing: RawOutgoingShare[];
};

export type SharingIdentityResponse = {
  publicBundle: SharingPublicKeyBundleV1;
  encryptedKeyring: SharingKeyringEnvelopeV1;
};

export type RecipientLookupResponse = {
  email: string;
  publicBundle: SharingPublicKeyBundleV1;
};

export type AttachmentQuotaResponse = {
  usedBytes: number;
  quotaBytes: number;
  count: number;
};

export type MobileApiClientConfig = {
  apiOrigin: string;
  getAccessToken: () => Promise<string>;
  getDeviceKeyPair: () => Promise<DPoPKeyPair>;
  onDeviceRevoked: () => Promise<void>;
  fetchImpl?: typeof fetch;
};

export function createMobileApiClient(config: MobileApiClientConfig) {
  const fetchFn = config.fetchImpl ?? fetch;
  const origin = config.apiOrigin.replace(/\/+$/, "");

  async function request<T>(opts: {
    method: "GET" | "POST" | "PATCH" | "DELETE";
    path: string;
    body?: Record<string, unknown>;
    rawQuery?: string;
    idempotencyKey?: string;
  }): Promise<T> {
    const accessToken = await config.getAccessToken();
    const keyPair = await config.getDeviceKeyPair();
    const serializedBody =
      opts.body !== undefined ? JSON.stringify(opts.body) : undefined;

    const dpop = await createDPoPProof({
      keyPair,
      method: opts.method,
      origin,
      path: opts.path,
      accessToken,
      body: serializedBody,
      rawQuery: opts.rawQuery,
    });

    const url =
      opts.rawQuery && opts.rawQuery.length > 0
        ? `${origin}${opts.path}?${opts.rawQuery}`
        : `${origin}${opts.path}`;

    const headers: Record<string, string> = {
      Authorization: `Bearer ${accessToken}`,
      DPoP: dpop,
      "X-PassLuma-Reader-Version": String(VAULT_READER_PROTOCOL_VERSION),
    };
    if (serializedBody !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (opts.idempotencyKey) {
      headers["Idempotency-Key"] = opts.idempotencyKey;
    }

    const res = await fetchWithTimeout(
      fetchFn,
      url,
      {
        method: opts.method,
        headers,
        body: serializedBody,
        redirect: "error",
      },
      opts.path.startsWith("/api/v1/sync") ? 20_000 : 15_000,
    );

    const parsed =
      res.status === 204
        ? null
        : ((await res.json().catch(() => null)) as Record<
            string,
            unknown
          > | null);

    if (!res.ok) {
      const code =
        typeof parsed?.error === "string"
          ? parsed.error
          : typeof parsed?.code === "string"
            ? parsed.code
            : `http_${res.status}`;
      // INV-04 & F-08: Confirmed device revocation wipes local secrets without masking the 403 error.
      if (res.status === 403 && code === "device_revoked") {
        await config.onDeviceRevoked().catch(() => undefined);
      }
      throw new MobileApiError(res.status, code);
    }

    return parsed as T;
  }

  return {
    getUserProfile() {
      return request<{
        accountStatus: string;
        marketingEmailsEnabled?: boolean;
        createdAt: string;
        updatedAt: string;
      }>({
        method: "GET",
        path: "/api/v1/user/me",
      });
    },

    updateEmailPreferences(marketingEmailsEnabled: boolean) {
      return request<{ marketingEmailsEnabled: boolean }>({
        method: "PATCH",
        path: "/api/v1/account/email-preferences",
        body: { marketingEmailsEnabled },
      });
    },

    createDeviceSession() {
      return request<DeviceSessionResponse>({
        method: "POST",
        path: "/api/v1/devices/session",
        body: {},
      });
    },

    requestDeviceApproval() {
      return request<PairingRequestResponse>({
        method: "POST",
        path: "/api/v1/devices/approval/request",
        body: {},
      });
    },

    requestQrDeviceApproval(deviceLabel?: string) {
      return request<QrPairingRequestResponse>({
        method: "POST",
        path: "/api/v1/devices/approval/request",
        body: {
          mode: "qr",
          ...(deviceLabel?.trim()
            ? { deviceLabel: deviceLabel.trim().slice(0, 64) }
            : {}),
        },
      });
    },

    confirmDeviceApproval(session: string, pairing: string) {
      return request<{ deviceId: string; deviceStatus: string }>({
        method: "POST",
        path: "/api/v1/devices/approval/confirm",
        body: { session, pairing },
      });
    },

    confirmQrDeviceApproval(params: {
      session: string;
      pairing: string;
      challengeId: string;
      nonce: string;
      candidatePubKeyThumbprint: string;
    }) {
      return request<{
        deviceId: string;
        deviceStatus: string;
        deviceLabel?: string;
      }>({
        method: "POST",
        path: "/api/v1/devices/approval/confirm",
        body: {
          mode: "qr",
          session: params.session,
          pairing: params.pairing,
          challengeId: params.challengeId,
          nonce: params.nonce,
          candidatePubKeyThumbprint: params.candidatePubKeyThumbprint,
        },
      });
    },

    getVault() {
      return request<CloudVaultMetadata>({
        method: "GET",
        path: "/api/v1/vault",
      });
    },

    initializeVault(payload: Record<string, unknown>, idempotencyKey: string) {
      return request<CloudVaultMetadata>({
        method: "POST",
        path: "/api/v1/vault/initialize",
        body: payload,
        idempotencyKey,
      });
    },

    // --- Phase 4: Account Management, 2FA, Recovery & Deletion ---

    listDevices() {
      return request<DevicesListResponse>({
        method: "GET",
        path: "/api/v1/devices",
      });
    },

    revokeDevice(deviceId: string, idempotencyKey: string, totpCode?: string) {
      return request<void>({
        method: "POST",
        path: `/api/v1/devices/${encodeURIComponent(deviceId)}/revoke`,
        body: totpCode ? { totpCode } : {},
        idempotencyKey,
      });
    },

    listAccountEvents() {
      return request<{ events: AccountSecurityEvent[] }>({
        method: "GET",
        path: "/api/v1/account/events",
      });
    },

    enrollAuthenticator() {
      return request<{ secret: string; expiresAt: number }>({
        method: "POST",
        path: "/api/v1/authenticator/enroll",
        body: {},
      });
    },

    confirmAuthenticator(code: string) {
      return request<{ authenticatorState: "enrolled" }>({
        method: "POST",
        path: "/api/v1/authenticator/confirm",
        body: { code },
      });
    },

    verifyAuthenticator(code: string, purpose?: string, target?: string) {
      return request<{ verified: boolean; expiresAt: number }>({
        method: "POST",
        path: "/api/v1/authenticator/verify",
        body: { code, ...(purpose ? { purpose } : {}), ...(target ? { target } : {}) },
      });
    },

    disableAuthenticator(code: string, idempotencyKey: string) {
      return request<{ authenticatorState: "disabled" }>({
        method: "POST",
        path: "/api/v1/authenticator/disable",
        body: { code },
        idempotencyKey,
      });
    },

    updateVaultKeyEnvelope(
      payload: Record<string, unknown>,
      idempotencyKey: string,
    ) {
      return request<CloudVaultMetadata>({
        method: "PATCH",
        path: "/api/v1/vault/key-envelope",
        body: payload,
        idempotencyKey,
      });
    },

    updateRecoveryEnvelope(
      payload: Record<string, unknown>,
      idempotencyKey: string,
    ) {
      return request<CloudVaultMetadata>({
        method: "POST",
        path: "/api/v1/vault/recovery-envelope",
        body: payload,
        idempotencyKey,
      });
    },

    requestBrowserEnrollmentChallenge(payload: {
      x: string;
      y: string;
      totpCode?: string;
    }) {
      return request<{
        challenge: string;
        candidateDeviceId: string;
        vault: {
          vaultId: string;
          keyVersion: number;
          revision: number;
          salt: string;
          kdf: string;
          kdfVersion: number;
          m: number;
          t: number;
          p: number;
        };
      }>({
        method: "POST",
        path: "/api/v1/vault/browser/challenge",
        body: payload as unknown as Record<string, unknown>,
      });
    },

    enrollBrowserDevice(payload: {
      challenge: string;
      deviceSignature: string;
      recoverySignature: string;
    }) {
      return request<{
        deviceId: string;
        deviceStatus: "active";
        vault: CloudVaultMetadata;
      }>({
        method: "POST",
        path: "/api/v1/vault/browser/enroll",
        body: payload,
      });
    },

    requestRecoveryChallenge(payload: {
      x: string;
      y: string;
      totpCode?: string;
    }) {
      return request<{ challenge: string; candidateDeviceId: string }>({
        method: "POST",
        path: "/api/v1/vault/recovery/challenge",
        body: payload as unknown as Record<string, unknown>,
      });
    },

    enrollRecoveryDevice(payload: {
      challenge: string;
      deviceSignature: string;
      recoverySignature: string;
    }) {
      return request<{
        deviceId: string;
        deviceStatus: "active";
        vault: CloudVaultMetadata;
      }>({
        method: "POST",
        path: "/api/v1/vault/recovery/enroll",
        body: payload,
      });
    },

    deleteAccount(idempotencyKey: string, totpCode?: string) {
      return request<{
        accountStatus: "deleting";
        deletionRequestedAt: string;
        deletionScheduledFor: string;
      }>({
        method: "DELETE",
        path: "/api/v1/user/me",
        body: totpCode ? { totpCode } : {},
        idempotencyKey,
      });
    },

    // --- Phase 5: E2EE Sharing Center & Encrypted File Attachments ---

    getSharingIdentity() {
      return request<SharingIdentityResponse>({
        method: "GET",
        path: "/api/v1/sharing/identity",
      });
    },

    putSharingIdentity(
      payload: {
        publicBundle: SharingPublicKeyBundleV1;
        encryptedKeyring: SharingKeyringEnvelopeV1;
      },
      idempotencyKey: string,
    ) {
      return request<SharingIdentityResponse>({
        method: "POST",
        path: "/api/v1/sharing/identity",
        body: payload as unknown as Record<string, unknown>,
        idempotencyKey,
      });
    },

    lookupShareRecipient(email: string) {
      return request<RecipientLookupResponse>({
        method: "POST",
        path: "/api/v1/sharing/recipient/lookup",
        body: { email },
      });
    },

    listShares() {
      return request<ListSharesResponse>({
        method: "GET",
        path: "/api/v1/sharing/shares",
      });
    },

    createShare(payload: Record<string, unknown>, idempotencyKey: string) {
      return request<Record<string, unknown>>({
        method: "POST",
        path: "/api/v1/sharing/shares",
        body: payload,
        idempotencyKey,
      });
    },

    respondToShare(
      shareId: string,
      decision: "accept" | "decline",
      idempotencyKey: string,
      claimWrap?: {
        recipientWrappedKey: WrappedShareKeyV1;
        recipientKeyVersion: number;
        recipientEncryptionThumbprint: string;
      },
    ) {
      return request<Record<string, unknown>>({
        method: "POST",
        path: "/api/v1/sharing/shares/respond",
        body: {
          shareId,
          decision,
          ...(claimWrap
            ? {
                recipientWrappedKey: claimWrap.recipientWrappedKey,
                recipientKeyVersion: claimWrap.recipientKeyVersion,
                recipientEncryptionThumbprint:
                  claimWrap.recipientEncryptionThumbprint,
              }
            : {}),
        },
        idempotencyKey,
      });
    },

    updateShareItem(
      payload: Record<string, unknown>,
      idempotencyKey: string,
    ) {
      return request<Record<string, unknown>>({
        method: "PATCH",
        path: "/api/v1/sharing/shares/item",
        body: payload,
        idempotencyKey,
      });
    },

    updateShareAccess(
      payload: Record<string, unknown>,
      idempotencyKey: string,
    ) {
      return request<Record<string, unknown>>({
        method: "PATCH",
        path: "/api/v1/sharing/shares/access",
        body: payload,
        idempotencyKey,
      });
    },

    revokeShare(
      shareId: string,
      idempotencyKey: string,
      options?: { target?: "owner" },
    ) {
      return request<Record<string, unknown>>({
        method: "POST",
        path: "/api/v1/sharing/shares/revoke",
        body: {
          shareId,
          ...(options?.target ? { target: options.target } : {}),
        },
        idempotencyKey,
      });
    },

    createShareLink(ciphertext: string, iv: string) {
      return request<{ linkId: string; token: string; expiresAt: number }>({
        method: "POST",
        path: "/api/v1/sharing/links",
        body: { ciphertext, iv },
      });
    },

    listShareLinks() {
      return request<{ links: { linkId: string; expiresAt: number }[] }>({
        method: "GET",
        path: "/api/v1/sharing/links",
      });
    },

    revokeShareLink(linkId: string) {
      return request<void>({
        method: "POST",
        path: "/api/v1/sharing/links/revoke",
        body: { linkId },
      });
    },

    getAttachmentQuota() {
      return request<AttachmentQuotaResponse>({
        method: "GET",
        path: "/api/v1/attachments/quota",
      });
    },

    requestAttachmentUploadUrl(
      payload: {
        vaultId: string;
        attachmentId: string;
        itemId: string;
        ciphertextBytes: number;
        ciphertextSha256: string;
      },
      idempotencyKey: string,
    ) {
      return request<{
        attachmentId: string;
        uploadUrl: string;
        expiresIn: number;
        checksumSha256Base64?: string;
        usedBytes: number;
        quotaBytes: number;
      }>({
        method: "POST",
        path: "/api/v1/attachments/upload-url",
        body: payload,
        idempotencyKey,
      });
    },

    completeAttachmentUpload(
      payload: { vaultId: string; attachmentId: string },
      idempotencyKey: string,
    ) {
      return request<{ status: string; usedBytes: number; quotaBytes: number }>({
        method: "POST",
        path: "/api/v1/attachments/complete",
        body: payload,
        idempotencyKey,
      });
    },

    requestAttachmentDownloadUrl(payload: {
      vaultId: string;
      attachmentId: string;
    }) {
      return request<{
        downloadUrl: string;
        ciphertextBytes: number;
        ciphertextSha256: string;
      }>({
        method: "POST",
        path: "/api/v1/attachments/download-url",
        body: payload,
      });
    },

    deleteAttachment(
      payload: { vaultId: string; attachmentId: string },
      idempotencyKey: string,
    ) {
      return request<{ usedBytes?: number; quotaBytes?: number }>({
        method: "POST",
        path: "/api/v1/attachments/delete",
        body: payload,
        idempotencyKey,
      });
    },

    async pushSyncMutation(mutation: SyncMutation): Promise<SyncAck> {
      const raw = await request<unknown>({
        method: "POST",
        path: "/api/v1/sync/push",
        body: mutation as unknown as Record<string, unknown>,
      });
      return syncAckSchema.parse(raw);
    },

    async pullSyncPage(cursor?: string, largePage = true): Promise<SyncPage> {
      const params = new URLSearchParams();
      if (cursor) params.set("cursor", cursor);
      if (largePage) params.set("limit", "100");
      const rawQuery = params.toString();
      const raw = await request<unknown>({
        method: "GET",
        path: "/api/v1/sync/pull",
        rawQuery,
      });
      return syncPageSchema.parse(raw);
    },

    /**
     * Loops paginated `GET /api/v1/sync/pull` until `hasMore === false`.
     * Callers handle `409 snapshot_changed`, `409 vault_key_changed`, `410 cursor_expired`.
     */
    async pullAllPages(
      initialCursor?: string,
      maxPages = 200,
      onPage?: (downloadedCount: number, pageIndex: number) => void,
    ): Promise<{ pages: SyncPage[]; finalCursor: string; head: number }> {
      const pages: SyncPage[] = [];
      let cursor = initialCursor;
      let total = 0;
      for (let i = 0; i < maxPages; i += 1) {
        const page = await this.pullSyncPage(cursor);
        pages.push(page);
        total += page.changes.length;
        onPage?.(total, i + 1);
        if (page.hasMore && page.nextCursor === cursor) {
          throw new MobileApiError(500, "sync_cursor_stuck");
        }
        cursor = page.nextCursor;
        if (!page.hasMore) {
          return { pages, finalCursor: cursor, head: page.head };
        }
      }
      throw new MobileApiError(500, "sync_pagination_limit_exceeded");
    },
  };
}
