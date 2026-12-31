import {
  VAULT_READER_PROTOCOL_VERSION,
  browserEnrollmentMaterial,
  fromBase64Url,
  toBase64Url,
  wrapRawVaultKeyWithPassword,
  type EncryptedSharePackageV1,
  type SharingPublicKeyBundleV1,
  type SharingKeyringEnvelopeV1,
  type KeyEnvelopeV1,
  type P256PublicKeyJwk,
  type RecordEnvelopeV1,
  type SharePermission,
  type ShareStatus,
  type VaultOwner,
  type WrappedShareKeyV1,
  type InviteWrappedShareKeyV1,
} from "@passluma/crypto";
import {
  syncAckSchema,
  syncPageSchema,
  validateMasterPasswordStrength,
  type SyncAck,
  type SyncMutation,
  type SyncPage,
} from "@passluma/vault-core";
import type { DesktopRuntimeConfig } from "./desktop-config";
import { createDesktopDPoPProof, type DesktopDPoPKeyPair } from "./dpop";

export class DesktopApiError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: string,
    message?: string,
  ) {
    super(message ?? `API error ${status}: ${code}`);
    this.name = "DesktopApiError";
  }
}

export type StoredOnlineSession = {
  email: string;
  subject: string;
  accessToken: string;
  refreshToken?: string;
  expiresAt: number;
};

export type EmailOtpChallenge = {
  email: string;
  challengeToken: string;
};

export type CloudVaultMetadata = {
  vaultId: string;
  revision: number;
  keyVersion: number;
  keyEnvelope: KeyEnvelopeV1;
  recoveryEnvelope?: Record<string, unknown>;
  recoveryPublicKey?: string;
  browserPublicKey?: string;
  passwordChangeProofSupported?: boolean;
};

export type DesktopShareRecord = {
  shareId: string;
  ownerSubject: string;
  ownerEmail: string;
  recipientSubject: string;
  recipientEmail?: string;
  itemLabel?: string;
  itemType?: "login" | "note";
  status: ShareStatus;
  expired: boolean;
  permission: SharePermission;
  shareKeyVersion: number;
  itemRevision: number;
  encryptedItem?: RecordEnvelopeV1;
  recipientWrappedKey?: WrappedShareKeyV1;
  inviteWrappedKey?: InviteWrappedShareKeyV1;
  recipientKeyVersion: number;
  recipientEncryptionThumbprint: string;
  authorSubject: string;
  signature: string;
  manifestRecipientSubject?: string;
  manifestRecipientEncryptionThumbprint?: string;
  recipientSigningPublicKey?: P256PublicKeyJwk;
  expiresAt?: number;
  ownerSigningPublicKey: P256PublicKeyJwk;
  createdAt: string;
  updatedAt: string;
};

export type DesktopOutgoingShare = EncryptedSharePackageV1 & {
  recipientEmail: string;
  sourceItemId?: string;
  sourceVaultId?: string;
  itemLabel?: string;
  expired: boolean;
};

export function isCurrentShare(
  share: Pick<DesktopShareRecord, "status" | "expired">,
) {
  return (
    !share.expired &&
    (share.status === "pending" || share.status === "accepted")
  );
}

export type DesktopSharesResponse = {
  incoming: DesktopShareRecord[];
  outgoing: DesktopOutgoingShare[];
};

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs = 15_000,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchFn(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

function decodeJwtSubject(token: string): string {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid access token format");
  const payload = JSON.parse(
    new TextDecoder().decode(fromBase64Url(parts[1]!)),
  ) as { sub?: unknown };
  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new Error("Access token missing subject");
  }
  return payload.sub;
}

export async function startEmailOtpSignIn(
  config: DesktopRuntimeConfig,
  email: string,
  turnstileToken?: string,
  fetchFn: typeof fetch = fetch,
): Promise<EmailOtpChallenge> {
  const normalized = email.trim().toLowerCase();
  const body: Record<string, unknown> = { email: normalized };
  if (turnstileToken) {
    body.turnstileToken = turnstileToken;
  }
  const res = await fetchWithTimeout(
    fetchFn,
    `${config.apiOrigin}/api/v1/auth/email/start`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      redirect: "error",
    },
  );
  const data = (await res.json().catch(() => ({}))) as Record<string, unknown>;
  if (!res.ok) {
    throw new DesktopApiError(
      res.status,
      typeof data.error === "string" ? data.error : "email_start_failed",
    );
  }
  if (
    data.codeSent !== true ||
    typeof data.challengeToken !== "string" ||
    !data.challengeToken
  ) {
    throw new DesktopApiError(502, "invalid_email_challenge");
  }
  return {
    email: typeof data.email === "string" ? data.email : normalized,
    challengeToken: data.challengeToken,
  };
}

export async function verifyEmailOtpSignIn(
  config: DesktopRuntimeConfig,
  challenge: EmailOtpChallenge,
  code: string,
  fetchFn: typeof fetch = fetch,
): Promise<StoredOnlineSession> {
  const res = await fetchWithTimeout(
    fetchFn,
    `${config.apiOrigin}/api/v1/auth/email/verify`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: challenge.email,
        challengeToken: challenge.challengeToken,
        code: code.trim(),
      }),
      redirect: "error",
    },
  );
  const data = (await res.json().catch(() => ({}))) as {
    email?: unknown;
    error?: unknown;
    accessToken?: unknown;
    refreshToken?: unknown;
    expiresIn?: unknown;
    authenticationResult?: {
      AccessToken?: unknown;
      RefreshToken?: unknown;
      ExpiresIn?: unknown;
    };
  };
  if (!res.ok) {
    throw new DesktopApiError(
      res.status,
      typeof data.error === "string" ? data.error : "email_verify_failed",
    );
  }
  const authResult = data.authenticationResult;
  const accessToken =
    typeof authResult?.AccessToken === "string" && authResult.AccessToken
      ? authResult.AccessToken
      : typeof data.accessToken === "string"
        ? data.accessToken
        : "";
  if (!accessToken) {
    throw new DesktopApiError(502, "missing_access_token");
  }
  const refreshToken =
    typeof authResult?.RefreshToken === "string" && authResult.RefreshToken
      ? authResult.RefreshToken
      : typeof data.refreshToken === "string"
        ? data.refreshToken
        : undefined;
  const rawExpiresIn =
    typeof authResult?.ExpiresIn === "number"
      ? authResult.ExpiresIn
      : typeof data.expiresIn === "number"
        ? data.expiresIn
        : 900;
  const expiresIn = rawExpiresIn > 0 ? rawExpiresIn : 900;
  const resolvedEmail =
    typeof data.email === "string" && data.email.trim()
      ? data.email.trim().toLowerCase()
      : challenge.email;
  return {
    email: resolvedEmail,
    subject: decodeJwtSubject(accessToken),
    accessToken,
    ...(refreshToken ? { refreshToken } : {}),
    expiresAt: Date.now() + expiresIn * 1000,
  };
}

function decodeJwtClientId(token: string, fallback: string): string {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return fallback;
    const payload = JSON.parse(
      new TextDecoder().decode(fromBase64Url(parts[1]!)),
    ) as { client_id?: unknown };
    if (typeof payload.client_id === "string" && payload.client_id) {
      return payload.client_id;
    }
  } catch {
    // Use fallback
  }
  return fallback;
}

export async function refreshDesktopSession(
  config: DesktopRuntimeConfig,
  current: StoredOnlineSession,
  fetchFn: typeof fetch = fetch,
): Promise<StoredOnlineSession> {
  if (!current.refreshToken) {
    throw new DesktopApiError(401, "session_expired");
  }
  const res = await fetchWithTimeout(
    fetchFn,
    `https://cognito-idp.${config.region}.amazonaws.com/`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/x-amz-json-1.1",
        "X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth",
      },
      body: JSON.stringify({
        ClientId: decodeJwtClientId(current.accessToken, config.clientId),
        AuthFlow: "REFRESH_TOKEN_AUTH",
        AuthParameters: {
          REFRESH_TOKEN: current.refreshToken,
        },
      }),
      redirect: "error",
    },
  );
  const data = (await res.json().catch(() => ({}))) as {
    AuthenticationResult?: {
      AccessToken?: unknown;
      RefreshToken?: unknown;
      ExpiresIn?: unknown;
    };
  };
  const auth = data.AuthenticationResult;
  if (!res.ok || typeof auth?.AccessToken !== "string" || !auth.AccessToken) {
    throw new DesktopApiError(res.status || 401, "session_refresh_failed");
  }
  const expiresIn =
    typeof auth.ExpiresIn === "number" && auth.ExpiresIn > 0
      ? auth.ExpiresIn
      : 900;
  const nextRefresh =
    typeof auth.RefreshToken === "string" && auth.RefreshToken
      ? auth.RefreshToken
      : current.refreshToken;
  return {
    email: current.email,
    subject: decodeJwtSubject(auth.AccessToken),
    accessToken: auth.AccessToken,
    ...(nextRefresh ? { refreshToken: nextRefresh } : {}),
    expiresAt: Date.now() + expiresIn * 1000,
  };
}

export async function buildInitializeVaultPayload(params: {
  owner: VaultOwner;
  password: string;
}): Promise<{
  rawKey: Uint8Array;
  payload: {
    vaultId: string;
    keyVersion: 1;
    keyEnvelope: KeyEnvelopeV1;
    browserPublicKey?: string;
  };
}> {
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
      // Optional if Ed25519 WebCrypto unavailable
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

export type DeviceSummary = {
  currentDeviceId: string;
  authenticatorState: "disabled" | "enrolled";
  devices: {
    deviceId: string;
    status: "active" | "revoked" | "pending";
    label?: string;
    createdAt: string;
    lastSeenAt?: string;
  }[];
};

export class DesktopApiClient {
  constructor(
    private readonly apiOrigin: string,
    private readonly getAccessToken: () => Promise<string>,
    private readonly getKeyPair: () => Promise<DesktopDPoPKeyPair>,
    private readonly fetchFn: typeof fetch = fetch,
  ) {}

  private async request<T>(
    method: "GET" | "POST" | "PATCH" | "DELETE",
    path: string,
    options?: {
      body?: unknown;
      query?: string;
      timeoutMs?: number;
      idempotencyKey?: string;
    },
  ): Promise<T> {
    const accessToken = await this.getAccessToken();
    const keyPair = await this.getKeyPair();
    const bodyString =
      options?.body !== undefined ? JSON.stringify(options.body) : "";
    const rawQuery = options?.query;
    const dpop = await createDesktopDPoPProof({
      keyPair,
      method,
      origin: this.apiOrigin,
      path,
      accessToken,
      body: bodyString,
      ...(rawQuery !== undefined ? { rawQuery } : {}),
    });

    const url =
      this.apiOrigin + path + (rawQuery !== undefined ? `?${rawQuery}` : "");
    const headers: Record<string, string> = {
      Authorization: `Bearer ${accessToken}`,
      DPoP: dpop,
      "X-PassLuma-Reader-Version": String(VAULT_READER_PROTOCOL_VERSION),
    };
    if (options?.body !== undefined) {
      headers["Content-Type"] = "application/json";
    }
    if (options?.idempotencyKey) {
      headers["Idempotency-Key"] = options.idempotencyKey;
    }

    const res = await fetchWithTimeout(
      this.fetchFn,
      url,
      {
        method,
        headers,
        ...(options?.body !== undefined ? { body: bodyString } : {}),
        redirect: "error",
        cache: "no-store",
      },
      options?.timeoutMs ?? 15_000,
    );

    const text = await res.text();
    let parsed: Record<string, unknown> = {};
    if (text) {
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        // Leave empty
      }
    }
    if (!res.ok) {
      const code =
        typeof parsed.error === "string" ? parsed.error : `http_${res.status}`;
      throw new DesktopApiError(res.status, code);
    }
    return parsed as T;
  }

  createDeviceSession(): Promise<{
    deviceId: string;
    status: string;
    session?: string;
  }> {
    return this.request("POST", "/api/v1/devices/session", { body: {} });
  }

  confirmQrDeviceApproval(payload: {
    session: string;
    pairing: string;
    challengeId: string;
    nonce: string;
    candidatePubKeyThumbprint: string;
  }): Promise<{ ok: boolean; deviceLabel?: string }> {
    return this.request("POST", "/api/v1/devices/approval/confirm", {
      body: {
        mode: "qr",
        ...payload,
      },
      idempotencyKey: `qrapp_${crypto.randomUUID()}`,
    });
  }

  requestBrowserEnrollmentChallenge(payload: {
    x: string;
    y: string;
    totpCode?: string;
  }): Promise<{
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
  }> {
    return this.request("POST", "/api/v1/vault/browser/challenge", {
      body: payload,
    });
  }

  enrollBrowserDevice(payload: {
    challenge: string;
    deviceSignature: string;
    recoverySignature: string;
  }): Promise<{
    deviceId: string;
    deviceStatus: "active";
    vault: CloudVaultMetadata;
  }> {
    return this.request("POST", "/api/v1/vault/browser/enroll", {
      body: payload,
    });
  }

  getVaultMetadata(): Promise<CloudVaultMetadata> {
    return this.request<CloudVaultMetadata>("GET", "/api/v1/vault");
  }

  initializeVault(payload: {
    vaultId: string;
    keyVersion: 1;
    keyEnvelope: KeyEnvelopeV1;
    browserPublicKey?: string;
  }): Promise<CloudVaultMetadata> {
    return this.request<CloudVaultMetadata>(
      "POST",
      "/api/v1/vault/initialize",
      {
        body: payload,
        idempotencyKey: `init_${crypto.randomUUID()}`,
      },
    );
  }

  async pullSyncPage(cursor?: string, limit = 100): Promise<SyncPage> {
    const params = new URLSearchParams();
    if (cursor) params.set("cursor", cursor);
    if (limit === 100) params.set("limit", "100");
    const rawQuery = params.toString();
    const raw = await this.request<unknown>("GET", "/api/v1/sync/pull", {
      ...(rawQuery ? { query: rawQuery } : {}),
      timeoutMs: 25_000,
    });
    return syncPageSchema.parse(raw);
  }

  async pullAllPages(
    initialCursor?: string,
    maxPages = 200,
  ): Promise<{ pages: SyncPage[]; finalCursor: string; head: number }> {
    const pages: SyncPage[] = [];
    let cursor = initialCursor;
    let head = 0;

    for (let i = 0; i < maxPages; i++) {
      const page = await this.pullSyncPage(cursor);
      pages.push(page);
      head = Math.max(head, page.head);
      if (!page.hasMore) {
        return { pages, finalCursor: page.nextCursor, head };
      }
      if (!page.nextCursor || page.nextCursor === cursor) {
        throw new DesktopApiError(500, "sync_cursor_stuck");
      }
      cursor = page.nextCursor;
    }

    throw new DesktopApiError(500, "sync_pagination_limit_exceeded");
  }

  async pushSyncMutation(mutation: SyncMutation): Promise<SyncAck> {
    const raw = await this.request<unknown>("POST", "/api/v1/sync/push", {
      body: mutation,
      timeoutMs: 20_000,
    });
    return syncAckSchema.parse(raw);
  }

  profile() {
    return this.request<{ marketingEmailsEnabled?: boolean }>(
      "GET",
      "/api/v1/user/me",
    );
  }
  setEmailPreference(marketingEmailsEnabled: boolean) {
    return this.request<{ marketingEmailsEnabled: boolean }>(
      "PATCH",
      "/api/v1/account/email-preferences",
      { body: { marketingEmailsEnabled } },
    );
  }
  devices() {
    return this.request<DeviceSummary>("GET", "/api/v1/devices");
  }
  revokeDevice(id: string, totpCode: string) {
    return this.request(
      "POST",
      "/api/v1/devices/" + encodeURIComponent(id) + "/revoke",
      {
        body: totpCode ? { totpCode } : {},
        idempotencyKey: crypto.randomUUID(),
      },
    );
  }
  deleteAccount(totpCode: string) {
    return this.request("DELETE", "/api/v1/user/me", {
      body: totpCode ? { totpCode } : {},
      idempotencyKey: crypto.randomUUID(),
    });
  }
  enrollAuthenticator() {
    return this.request<{ secret: string }>(
      "POST",
      "/api/v1/authenticator/enroll",
      { body: {} },
    );
  }
  setAuthenticator(code: string, disable: boolean) {
    return this.request(
      "POST",
      disable
        ? "/api/v1/authenticator/disable"
        : "/api/v1/authenticator/confirm",
      { body: { code }, idempotencyKey: crypto.randomUUID() },
    );
  }
  updateEnvelope(body: Record<string, unknown>, recovery: boolean) {
    return this.request<CloudVaultMetadata>(
      recovery ? "POST" : "PATCH",
      recovery
        ? "/api/v1/vault/recovery-envelope"
        : "/api/v1/vault/key-envelope",
      { body, idempotencyKey: crypto.randomUUID() },
    );
  }

  getSharingIdentity() {
    return this.request<{ encryptedKeyring: SharingKeyringEnvelopeV1 }>(
      "GET",
      "/api/v1/sharing/identity",
    );
  }

  registerSharingIdentity(
    publicBundle: SharingPublicKeyBundleV1,
    encryptedKeyring: SharingKeyringEnvelopeV1,
  ) {
    return this.request("POST", "/api/v1/sharing/identity", {
      body: { publicBundle, encryptedKeyring },
      idempotencyKey: crypto.randomUUID(),
    });
  }

  async lookupRecipient(email: string) {
    try {
      const result = await this.request<{
        publicBundle: SharingPublicKeyBundleV1;
      }>("POST", "/api/v1/sharing/recipient/lookup", { body: { email } });
      return result.publicBundle;
    } catch (error) {
      if (
        error instanceof DesktopApiError &&
        error.status === 404 &&
        error.code === "recipient_sharing_unavailable"
      )
        return null;
      throw error;
    }
  }

  saveShare(body: Record<string, unknown>, update: boolean) {
    return this.request(
      update ? "PATCH" : "POST",
      update ? "/api/v1/sharing/shares/access" : "/api/v1/sharing/shares",
      {
        body,
        idempotencyKey: crypto.randomUUID(),
      },
    );
  }

  listShares(): Promise<DesktopSharesResponse> {
    return this.request<DesktopSharesResponse>("GET", "/api/v1/sharing/shares");
  }

  respondToShare(
    shareId: string,
    decision: "accept" | "decline",
  ): Promise<{ ok: boolean }> {
    return this.request("POST", "/api/v1/sharing/shares/respond", {
      body: { shareId, decision },
      idempotencyKey: `shresp_${crypto.randomUUID()}`,
    });
  }

  revokeShare(shareId: string): Promise<{ ok: boolean }> {
    return this.request("POST", "/api/v1/sharing/shares/revoke", {
      body: { shareId },
      idempotencyKey: `shrev_${crypto.randomUUID()}`,
    });
  }

  getAttachmentQuota(): Promise<{
    usedBytes: number;
    quotaBytes: number;
    count: number;
  }> {
    return this.request("GET", "/api/v1/attachments/quota");
  }

  requestAttachmentUploadUrl(
    payload: {
      vaultId: string;
      attachmentId: string;
      itemId: string;
      ciphertextBytes: number;
      ciphertextSha256: string;
    },
    idempotencyKey: string,
  ): Promise<{
    attachmentId: string;
    uploadUrl: string;
    expiresIn: number;
    checksumSha256Base64?: string;
    usedBytes: number;
    quotaBytes: number;
  }> {
    return this.request("POST", "/api/v1/attachments/upload-url", {
      body: payload,
      idempotencyKey,
    });
  }

  completeAttachmentUpload(
    payload: { vaultId: string; attachmentId: string },
    idempotencyKey: string,
  ): Promise<{ status: string; usedBytes: number; quotaBytes: number }> {
    return this.request("POST", "/api/v1/attachments/complete", {
      body: payload,
      idempotencyKey,
    });
  }

  requestAttachmentDownloadUrl(payload: {
    vaultId: string;
    attachmentId: string;
  }): Promise<{
    downloadUrl: string;
    ciphertextBytes: number;
    ciphertextSha256: string;
  }> {
    return this.request("POST", "/api/v1/attachments/download-url", {
      body: payload,
    });
  }

  deleteAttachment(
    payload: { vaultId: string; attachmentId: string },
    idempotencyKey: string,
  ): Promise<{ usedBytes?: number; quotaBytes?: number }> {
    return this.request("POST", "/api/v1/attachments/delete", {
      body: payload,
      idempotencyKey,
    });
  }
}
