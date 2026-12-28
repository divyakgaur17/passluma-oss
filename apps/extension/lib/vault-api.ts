import { normalizeAuthenticatorRecoveryCode } from "@passluma/crypto";
import {
  browserEnrollmentMaterial,
  browserEnrollmentMessage,
  recoveryChallengeDeviceMessage,
  signRecoveryProof,
  toBase64Url,
  unlockCloudVaultWithPassword,
  utf8Bytes,
  validateKeyEnvelopeV1,
  validateKdfParams,
  validateRecoveryEnvelopeV1,
  validateVaultId,
  VAULT_READER_PROTOCOL_VERSION,
  type KeyEnvelopeV1,
  type P256PublicKeyJwk,
  type RecordEnvelopeV1,
  type RecoveryEnvelopeV1,
  type SessionKeySealer,
  type ShareHistoryEventType,
  type SharePermission,
  type ShareStatus,
  type SharingKeyringEnvelopeV1,
  type SharingPublicKeyBundleV1,
  type VaultOwner,
  type WrappedShareKeyV1,
} from "@passluma/crypto";
import { signedDeviceRequest, throwKnownDeviceError } from "./device-access";
import { EnrollmentError } from "./device-enrollment";
import { findDeviceKey, prepareCandidateKey } from "./device-key";

const legacyVaultSignIn =
  "In a browser that already has access, sign in again, complete any authenticator check, and unlock your vault online. Then try again here.";

export type CloudVaultMetadata = {
  vaultId: string;
  revision: number;
  keyVersion: number;
  keyEnvelope: KeyEnvelopeV1;
  recoveryEnvelope?: RecoveryEnvelopeV1;
  recoveryPublicKey?: string;
  browserPublicKey?: string;
  browserSignInEligible?: true;
  passwordChangeProofSupported?: true;
  minReaderVersion?: number;
};

function parseCloudVault(raw: unknown): CloudVaultMetadata {
  if (!raw || typeof raw !== "object") {
    throw new Error("Invalid cloud vault response");
  }
  const obj = raw as Record<string, unknown>;
  const hasRecoveryEnvelope = obj.recoveryEnvelope !== undefined;
  const hasRecoveryPublicKey = obj.recoveryPublicKey !== undefined;
  if (
    !Number.isSafeInteger(obj.revision) ||
    (obj.revision as number) < 1 ||
    !Number.isSafeInteger(obj.keyVersion) ||
    (obj.keyVersion as number) < 1 ||
    hasRecoveryEnvelope !== hasRecoveryPublicKey ||
    (hasRecoveryPublicKey &&
      (typeof obj.recoveryPublicKey !== "string" ||
        !/^[\w-]{43}$/.test(obj.recoveryPublicKey)))
  ) {
    throw new Error("Invalid cloud vault metadata");
  }
  return {
    vaultId: validateVaultId(obj.vaultId),
    revision: obj.revision as number,
    keyVersion: obj.keyVersion as number,
    keyEnvelope: validateKeyEnvelopeV1(obj.keyEnvelope),
    ...(hasRecoveryEnvelope
      ? {
          recoveryEnvelope: validateRecoveryEnvelopeV1(obj.recoveryEnvelope),
          recoveryPublicKey: obj.recoveryPublicKey as string,
        }
      : {}),
    ...(typeof obj.browserPublicKey === "string" &&
    /^[\w-]{43}$/.test(obj.browserPublicKey)
      ? { browserPublicKey: obj.browserPublicKey }
      : {}),
    ...(obj.browserSignInEligible === true
      ? { browserSignInEligible: true }
      : {}),
    ...(obj.passwordChangeProofSupported === true
      ? { passwordChangeProofSupported: true }
      : {}),
    ...(typeof obj.minReaderVersion === "number" &&
    Number.isSafeInteger(obj.minReaderVersion) &&
    obj.minReaderVersion >= 1
      ? { minReaderVersion: obj.minReaderVersion }
      : {}),
  };
}

export function vaultApi(
  owner: VaultOwner,
  endpoint: string,
  token: string,
  onRevoked?: () => Promise<void>,
  shareLinkOrigin?: string,
) {
  async function requireRegisteredPair(): Promise<CryptoKeyPair> {
    const pair = await findDeviceKey(owner);
    if (!pair) {
      throw new EnrollmentError(
        "Register this browser or recover access with your recovery key first.",
        "browser_unregistered",
      );
    }
    return pair;
  }

  async function deviceCall(
    method: "GET" | "POST" | "PATCH",
    path: string,
    input?: object,
    extraHeaders?: Record<string, string>,
  ) {
    const pair = await requireRegisteredPair();
    const res = await signedDeviceRequest({
      owner,
      endpoint,
      token,
      pair,
      method,
      path,
      ...(input !== undefined ? { input } : {}),
      extraHeaders: {
        "X-PassLuma-Reader-Version": String(VAULT_READER_PROTOCOL_VERSION),
        ...extraHeaders,
      },
      ...(onRevoked ? { onRevoked } : {}),
    });
    return res;
  }

  async function bearerPost(path: string, input: object) {
    const response = await fetch(new URL(path, endpoint), {
      method: "POST",
      headers: {
        Authorization: "Bearer " + token,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(input),
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(10000),
    });
    const result = (await response.json().catch(() => null)) as Record<
      string,
      unknown
    > | null;
    if (!response.ok) {
      if (
        path === "/api/v1/vault/browser/challenge" &&
        result?.error === "vault_not_found"
      )
        throw new EnrollmentError(
          "This account has no synced vault.",
          "vault_not_found",
        );
      if (
        path === "/api/v1/vault/browser/challenge" &&
        result?.error === "vault_creation_pending"
      )
        throw new EnrollmentError(
          "Finish creating your vault where you started, then sign in here again.",
        );
      if (
        path === "/api/v1/vault/browser/challenge" &&
        result?.error === "browser_sign_in_unavailable"
      )
        throw new EnrollmentError(
          legacyVaultSignIn,
          "browser_sign_in_unavailable",
        );
      if (result?.error === "device_already_active")
        throw new EnrollmentError(
          "This browser is already registered. Try unlocking again.",
          "device_already_active",
        );
      if (
        path.startsWith("/api/v1/vault/browser/") &&
        (result?.error === "challenge_unavailable" ||
          result?.error === "recovery_state_changed")
      )
        throw new EnrollmentError(
          "This sign-in changed or expired. Verify this browser again.",
          "browser_challenge_expired",
        );
      if (
        path.startsWith("/api/v1/vault/browser/") &&
        result?.error === "recent_sign_in_required"
      )
        throw new EnrollmentError(
          "Verify your email again to continue.",
          "recent_sign_in_required",
        );
      if (result?.error === "invalid_browser_proof")
        throw new EnrollmentError(
          "Couldn’t open the vault. Check your master password.",
        );
      if (result?.error === "browser_sign_in_rate_limited")
        throw new EnrollmentError(
          "Too many sign-in attempts. Wait a few minutes and try again.",
        );
      if (result?.error === "device_revoked")
        throw new EnrollmentError(
          "This browser’s access was revoked.",
          "device_revoked",
        );
      throwKnownDeviceError(
        result?.error,
        "Vault recovery service unavailable",
      );
    }
    return result;
  }

  async function getBrowserChallenge(totpCode?: string) {
    const pair = await prepareCandidateKey(owner);
    const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
    const result = await bearerPost("/api/v1/vault/browser/challenge", {
      x,
      y,
      ...(totpCode ? { totpCode } : {}),
    });
    if (result?.browserSignInBootstrap === true)
      throw new EnrollmentError(
        legacyVaultSignIn,
        "browser_sign_in_unavailable",
      );
    if (
      typeof result?.challenge !== "string" ||
      !/^[\w-]{43}$/.test(result.challenge) ||
      typeof result.candidateDeviceId !== "string" ||
      !/^[\w-]{43}$/.test(result.candidateDeviceId)
    ) {
      throw new Error("Invalid browser challenge response");
    }
    return {
      pair,
      challenge: result.challenge,
      candidateDeviceId: result.candidateDeviceId,
      vault: result.vault,
    };
  }

  return {
    async prepareBrowserSignIn(totpCode?: string) {
      await getBrowserChallenge(totpCode);
    },

    async enrollBrowserWithPassword(
      password: string,
      rememberWrappingKey?: (key: CryptoKey) => void,
      createSessionSealer?: (
        vaultId: string,
        keyVersion: number,
      ) => SessionKeySealer,
    ) {
      const { pair, challenge, candidateDeviceId, vault } =
        await getBrowserChallenge();
      if (
        !vault ||
        typeof vault !== "object" ||
        !("vaultId" in vault) ||
        !("keyVersion" in vault) ||
        !("salt" in vault) ||
        !("revision" in vault) ||
        typeof vault.salt !== "string" ||
        typeof vault.keyVersion !== "number" ||
        typeof vault.revision !== "number"
      ) {
        throw new Error("Invalid browser vault response");
      }
      const vaultId = validateVaultId(vault.vaultId);
      const { signingKey } = await browserEnrollmentMaterial(
        owner,
        vaultId,
        { ...validateKdfParams(vault), salt: vault.salt },
        password,
      );
      const proof = utf8Bytes(
        browserEnrollmentMessage(challenge, candidateDeviceId),
      );
      const [deviceSignature, recoverySignature] = await Promise.all([
        crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          pair.privateKey,
          proof,
        ),
        crypto.subtle.sign("Ed25519", signingKey, proof),
      ]);
      const result = await bearerPost("/api/v1/vault/browser/enroll", {
        challenge,
        deviceSignature: toBase64Url(new Uint8Array(deviceSignature)),
        recoverySignature: toBase64Url(new Uint8Array(recoverySignature)),
      });
      const enrolledVault = parseCloudVault(result?.vault);
      if (
        result?.deviceStatus !== "active" ||
        result.deviceId !== candidateDeviceId ||
        enrolledVault.vaultId !== vaultId ||
        enrolledVault.revision !== vault.revision ||
        enrolledVault.keyVersion !== vault.keyVersion
      ) {
        throw new Error("Invalid browser enrollment response");
      }
      const key = await unlockCloudVaultWithPassword({
        owner,
        vaultId,
        keyVersion: enrolledVault.keyVersion,
        keyEnvelope: enrolledVault.keyEnvelope,
        password,
        ...(rememberWrappingKey ? { rememberWrappingKey } : {}),
        ...(createSessionSealer
          ? {
              rememberSessionKey: createSessionSealer(
                vaultId,
                enrolledVault.keyVersion,
              ),
            }
          : {}),
      });
      return { key, vault: enrolledVault };
    },
    async getVault(): Promise<CloudVaultMetadata | null> {
      const res = await deviceCall("GET", "/api/v1/vault");
      if (res.status === 404 && res.result?.error === "vault_not_found") {
        return null;
      }
      if (!res.ok) {
        throwKnownDeviceError(res.result?.error, "Vault service unavailable");
      }
      return parseCloudVault(res.result);
    },

    async initializeVault(
      payload: {
        vaultId: string;
        keyVersion: number;
        keyEnvelope: KeyEnvelopeV1;
        recoveryEnvelope?: RecoveryEnvelopeV1;
        recoveryPublicKey?: string;
        browserPublicKey?: string;
      },
      idempotencyKey: string = crypto.randomUUID(),
    ): Promise<CloudVaultMetadata> {
      const res = await deviceCall(
        "POST",
        "/api/v1/vault/initialize",
        payload,
        { "Idempotency-Key": idempotencyKey },
      );
      if (!res.ok) {
        throwKnownDeviceError(res.result?.error, "Vault service unavailable");
      }
      return parseCloudVault(res.result);
    },

    async updateKeyEnvelope(payload: {
      expectedRevision: number;
      keyVersion?: number;
      keyEnvelope: KeyEnvelopeV1;
      browserPublicKey?: string;
      passwordProof?: string;
    }): Promise<CloudVaultMetadata> {
      const res = await deviceCall(
        "PATCH",
        "/api/v1/vault/key-envelope",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (!res.ok) {
        if (res.result?.error === "invalid_password_change_proof") {
          throw new EnrollmentError(
            "Couldn’t verify this password change. Reopen your vault and try again.",
          );
        }
        throwKnownDeviceError(res.result?.error, "Vault service unavailable");
      }
      return parseCloudVault(res.result);
    },

    async rotateVaultKeyStage(payload: {
      expectedRevision: number;
      keyVersion: number;
      rotationId: string;
      sourceCursor?: string;
      items: ReadonlyArray<{
        itemId: string;
        clientRevision: number;
        envelope: RecordEnvelopeV1;
      }>;
    }): Promise<{ staged: number }> {
      const res = await deviceCall(
        "POST",
        "/api/v1/vault/rotate-key",
        { phase: "stage", ...payload },
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (
        res.status === 426 ||
        res.result?.error === "client_update_required"
      ) {
        throw new Error(
          "Update PassLuma before rotating this vault’s encryption key.",
        );
      }
      if (
        res.result?.error === "rotation_sync_required" ||
        res.result?.error === "rotation_sync_changed" ||
        res.result?.error === "rotation_incomplete"
      ) {
        throw new Error(
          "The vault changed during rotation. Sync and try again with the latest extension.",
        );
      }
      if (!res.ok) {
        throwKnownDeviceError(res.result?.error, "Vault service unavailable");
      }
      return {
        staged:
          typeof res.result?.staged === "number"
            ? res.result.staged
            : payload.items.length,
      };
    },

    async rotateVaultKeyCommit(payload: {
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
    }): Promise<CloudVaultMetadata> {
      const res = await deviceCall(
        "POST",
        "/api/v1/vault/rotate-key",
        { phase: "commit", ...payload },
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (
        res.status === 426 ||
        res.result?.error === "client_update_required"
      ) {
        throw new Error(
          "Update PassLuma before rotating this vault’s encryption key.",
        );
      }
      if (
        res.result?.error === "rotation_sync_required" ||
        res.result?.error === "rotation_sync_changed" ||
        res.result?.error === "rotation_incomplete"
      ) {
        throw new Error(
          "The vault changed during rotation. Sync and try again with the latest extension.",
        );
      }
      if (!res.ok) {
        throwKnownDeviceError(res.result?.error, "Vault service unavailable");
      }
      return parseCloudVault(res.result);
    },

    async rotateRecoveryEnvelope(
      payload: { expectedRevision: number; passwordProof?: string } & (
        | { disable: true }
        | { recoveryEnvelope: RecoveryEnvelopeV1; recoveryPublicKey: string }
      ),
    ): Promise<CloudVaultMetadata> {
      const res = await deviceCall(
        "POST",
        "/api/v1/vault/recovery-envelope",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (!res.ok) {
        throwKnownDeviceError(res.result?.error, "Vault service unavailable");
      }
      return parseCloudVault(res.result);
    },

    async recoverDeviceWithSecret(
      recoverySecret: Uint8Array,
      totpCode?: string,
    ): Promise<{
      deviceId: string;
      deviceStatus: "active";
      vault: CloudVaultMetadata;
    }> {
      if (
        totpCode !== undefined &&
        !/^\d{6}$/.test(totpCode) &&
        !normalizeAuthenticatorRecoveryCode(totpCode)
      ) {
        throw new EnrollmentError(
          "Enter an authenticator code or a 2FA recovery code.",
        );
      }
      const pair = await prepareCandidateKey(owner);
      const { x, y } = await crypto.subtle.exportKey("jwk", pair.publicKey);
      if (!x || !y) {
        throw new Error("Invalid device public key");
      }
      const challengeRes = await bearerPost(
        "/api/v1/vault/recovery/challenge",
        {
          x,
          y,
          ...(totpCode ? { totpCode } : {}),
        },
      );
      if (
        typeof challengeRes?.challenge !== "string" ||
        !/^[\w-]{43}$/.test(challengeRes.challenge) ||
        typeof challengeRes.candidateDeviceId !== "string"
      ) {
        throw new Error("Invalid recovery challenge response");
      }
      const challenge = challengeRes.challenge;
      const candidateDeviceId = challengeRes.candidateDeviceId;

      const deviceSigRaw = new Uint8Array(
        await crypto.subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          pair.privateKey,
          utf8Bytes(recoveryChallengeDeviceMessage(challenge)),
        ),
      );
      const deviceSignature = toBase64Url(deviceSigRaw);
      const { signature: recoverySignature } = await signRecoveryProof(
        recoverySecret,
        owner,
        challenge,
        candidateDeviceId,
      );

      const enrollRes = await bearerPost("/api/v1/vault/recovery/enroll", {
        challenge,
        deviceSignature,
        recoverySignature,
      });
      if (
        enrollRes?.deviceStatus !== "active" ||
        enrollRes.deviceId !== candidateDeviceId
      ) {
        throw new Error("Invalid recovery enrollment response");
      }
      const vault = parseCloudVault(enrollRes.vault);
      if (!vault.recoveryEnvelope || !vault.recoveryPublicKey) {
        throw new Error("Invalid recovery enrollment response");
      }
      return {
        deviceId: enrollRes.deviceId as string,
        deviceStatus: "active",
        vault,
      };
    },

    async getAttachmentQuota(): Promise<{
      usedBytes: number;
      quotaBytes: number;
      maxFileBytes: number;
      attachmentCount: number;
    }> {
      const res = await deviceCall("GET", "/api/v1/attachments/quota");
      if (!res.ok) {
        throwKnownDeviceError(
          res.result?.error,
          "Attachment quota unavailable",
        );
      }
      return {
        usedBytes: Number(res.result?.usedBytes ?? 0),
        quotaBytes: Number(res.result?.quotaBytes ?? 0),
        maxFileBytes: Number(res.result?.maxFileBytes ?? 0),
        attachmentCount: Number(res.result?.attachmentCount ?? 0),
      };
    },

    async requestAttachmentUploadUrl(payload: {
      vaultId: string;
      attachmentId: string;
      itemId: string;
      ciphertextBytes: number;
      ciphertextSha256: string;
    }): Promise<{
      attachmentId: string;
      uploadUrl: string;
      expiresIn: number;
      checksumSha256Base64: string;
      usedBytes: number;
      quotaBytes: number;
    }> {
      const res = await deviceCall(
        "POST",
        "/api/v1/attachments/upload-url",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (res.status === 413) {
        throw new EnrollmentError(
          "This attachment exceeds your encrypted storage quota.",
        );
      }
      if (!res.ok || typeof res.result?.uploadUrl !== "string") {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t authorize encrypted attachment upload.",
        );
      }
      return {
        attachmentId: String(res.result.attachmentId),
        uploadUrl: res.result.uploadUrl,
        expiresIn: Number(res.result.expiresIn ?? 120),
        checksumSha256Base64: String(res.result.checksumSha256Base64 ?? ""),
        usedBytes: Number(res.result.usedBytes ?? 0),
        quotaBytes: Number(res.result.quotaBytes ?? 0),
      };
    },

    async completeAttachmentUpload(payload: {
      vaultId: string;
      attachmentId: string;
    }): Promise<{ usedBytes: number; quotaBytes: number }> {
      const res = await deviceCall(
        "POST",
        "/api/v1/attachments/complete",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (!res.ok || (res.result?.status !== "ready" && res.result?.status !== "committed")) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t finalize encrypted attachment upload.",
        );
      }
      return {
        usedBytes: Number(res.result?.usedBytes ?? 0),
        quotaBytes: Number(res.result?.quotaBytes ?? 0),
      };
    },

    async requestAttachmentDownloadUrl(payload: {
      vaultId: string;
      attachmentId: string;
    }): Promise<{
      downloadUrl: string;
      ciphertextBytes: number;
      ciphertextSha256: string;
    }> {
      const res = await deviceCall(
        "POST",
        "/api/v1/attachments/download-url",
        payload,
      );
      if (!res.ok || typeof res.result?.downloadUrl !== "string") {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t authorize encrypted attachment download.",
        );
      }
      return {
        downloadUrl: res.result.downloadUrl,
        ciphertextBytes: Number(res.result.ciphertextBytes ?? 0),
        ciphertextSha256: String(res.result.ciphertextSha256 ?? ""),
      };
    },

    async deleteAttachment(payload: {
      vaultId: string;
      attachmentId: string;
    }): Promise<{ usedBytes: number; quotaBytes: number }> {
      const res = await deviceCall(
        "POST",
        "/api/v1/attachments/delete",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (!res.ok) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t delete encrypted attachment.",
        );
      }
      return {
        usedBytes: Number(res.result?.usedBytes ?? 0),
        quotaBytes: Number(res.result?.quotaBytes ?? 0),
      };
    },

    async getSharingIdentity(): Promise<{
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    } | null> {
      const res = await deviceCall("GET", "/api/v1/sharing/identity");
      if (
        res.status === 404 &&
        (res.result?.error === "sharing_identity_not_found" ||
          res.result?.error === "sharing_unavailable")
      ) {
        return null;
      }
      if (!res.ok || !res.result?.publicBundle || !res.result?.encryptedKeyring) {
        throwKnownDeviceError(
          res.result?.error,
          "Sharing identity unavailable.",
        );
      }
      return {
        publicBundle: res.result.publicBundle as SharingPublicKeyBundleV1,
        encryptedKeyring: res.result
          .encryptedKeyring as SharingKeyringEnvelopeV1,
      };
    },

    async putSharingIdentity(payload: {
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    }): Promise<{
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    }> {
      const res = await deviceCall("POST", "/api/v1/sharing/identity", payload, {
        "Idempotency-Key": crypto.randomUUID(),
      });
      if (!res.ok || !res.result?.publicBundle || !res.result?.encryptedKeyring) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t publish sharing keys.",
        );
      }
      return {
        publicBundle: res.result.publicBundle as SharingPublicKeyBundleV1,
        encryptedKeyring: res.result
          .encryptedKeyring as SharingKeyringEnvelopeV1,
      };
    },

    async createSharingLink(item: { title: string; fields: string[][] }) {
      const clear = utf8Bytes(JSON.stringify(item));
      if (clear.length > 74000) throw new EnrollmentError("This item is too large to share by link.");
      const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const encrypted = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, clear);
      const res = await deviceCall("POST", "/api/v1/sharing/links", {
        iv: toBase64Url(iv), ciphertext: toBase64Url(new Uint8Array(encrypted)),
      });
      const token = res.result?.token;
      const expiresAt = res.result?.expiresAt;
      if (!res.ok || typeof token !== "string" || !/^[\w-]{43}$/.test(token) || typeof expiresAt !== "number") {
        if (res.result?.error === "share_link_limit_reached") {
          throw new EnrollmentError("You have reached the maximum of 50 active sharing links. Revoke an existing link before creating another.");
        }
        throwKnownDeviceError(res.result?.error, "Couldn’t create a sharing link. Check that link sharing is available on this server.");
      }
      const link = new URL("/share", shareLinkOrigin ?? endpoint);
      link.hash = token + "." + toBase64Url(new Uint8Array(await crypto.subtle.exportKey("raw", key)));
      const linkId = res.result?.linkId;
      return {
        url: link.href,
        expiresAt,
        ...(typeof linkId === "string" && /^[0-9a-f]{64}$/.test(linkId) ? { linkId } : {}),
      };
    },

    async listSharingLinks(): Promise<{ linkId: string; expiresAt: number }[]> {
      const res = await deviceCall("GET", "/api/v1/sharing/links");
      const links = res.result?.links;
      if (!res.ok || !Array.isArray(links)) {
        throwKnownDeviceError(res.result?.error, "Couldn’t load active sharing links.");
      }
      return links.map((link: { linkId?: unknown; expiresAt?: unknown }) => {
        if (!link || typeof link.linkId !== "string" ||
            !/^[0-9a-f]{64}$/.test(link.linkId) ||
            typeof link.expiresAt !== "number" || !Number.isSafeInteger(link.expiresAt)) {
          throw new EnrollmentError("Invalid active sharing link.");
        }
        return { linkId: link.linkId, expiresAt: link.expiresAt };
      });
    },

    async revokeSharingLink(linkId: string) {
      const res = await deviceCall("POST", "/api/v1/sharing/links/revoke", { linkId });
      if (res.status === 404 && res.result?.error === "link_unavailable") return;
      if (!res.ok || res.result?.revoked !== true) {
        throwKnownDeviceError(res.result?.error, "Couldn’t revoke this sharing link.");
      }
    },

    async lookupSharingRecipient(email: string): Promise<{
      email: string;
      publicBundle: SharingPublicKeyBundleV1;
    }> {
      const res = await deviceCall("POST", "/api/v1/sharing/recipient/lookup", {
        email,
      });
      if (res.status === 404 && res.result?.error === "recipient_sharing_unavailable") {
        throw new EnrollmentError(
          "This address isn’t ready for an account invitation. Check their email or ask them to sign in and open Sharing Center.",
        );
      }
      if (res.status === 429) {
        throw new EnrollmentError(
          "Too many recipient lookups. Wait a few minutes and try again.",
        );
      }
      if (!res.ok || !res.result?.publicBundle || typeof res.result.email !== "string") {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t look up recipient keys.",
        );
      }
      return {
        email: res.result.email,
        publicBundle: res.result.publicBundle as SharingPublicKeyBundleV1,
      };
    },

    async listShares(): Promise<{
      incoming: Array<Record<string, unknown>>;
      outgoing: Array<Record<string, unknown>>;
    }> {
      const res = await deviceCall("GET", "/api/v1/sharing/shares");
      if (!res.ok) {
        throwKnownDeviceError(res.result?.error, "Couldn’t load shares.");
      }
      return {
        incoming: Array.isArray(res.result?.incoming)
          ? (res.result.incoming as Array<Record<string, unknown>>)
          : [],
        outgoing: Array.isArray(res.result?.outgoing)
          ? (res.result.outgoing as Array<Record<string, unknown>>)
          : [],
      };
    },

    async createShare(payload: {
      shareId: string;
      recipientSubject: string;
      recipientEmail?: string;
      inviteMode?: "direct" | "email_invite";
      itemType?: "login" | "note";
      sourceVaultId?: string;
      sourceItemId?: string;
      permission: SharePermission;
      expiresAt?: number;
      shareKeyVersion: number;
      itemRevision: number;
      encryptedItem: RecordEnvelopeV1;
      ownerWrappedKey: WrappedShareKeyV1;
      recipientWrappedKey: WrappedShareKeyV1;
      recipientKeyVersion: number;
      recipientEncryptionThumbprint: string;
      ownerSigningPublicKey: P256PublicKeyJwk;
      signature: string;
    }): Promise<{ shareId: string; status: ShareStatus; createdAt: string }> {
      const res = await deviceCall("POST", "/api/v1/sharing/shares", payload, {
        "Idempotency-Key": crypto.randomUUID(),
      });
      if (!res.ok) {
        throwKnownDeviceError(res.result?.error, "Couldn’t send shared item.");
      }
      return {
        shareId: String(res.result?.shareId ?? payload.shareId),
        status: (res.result?.status as ShareStatus) ?? "pending",
        createdAt: String(res.result?.createdAt ?? new Date().toISOString()),
      };
    },

    async respondToShare(payload: {
      shareId: string;
      decision: "accept" | "decline";
      recipientWrappedKey?: WrappedShareKeyV1;
      recipientKeyVersion?: number;
      recipientEncryptionThumbprint?: string;
    }): Promise<{ shareId: string; status: ShareStatus }> {
      const res = await deviceCall(
        "POST",
        "/api/v1/sharing/shares/respond",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (!res.ok) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t respond to invitation.",
        );
      }
      return {
        shareId: String(res.result?.shareId ?? payload.shareId),
        status: (res.result?.status as ShareStatus) ?? "accepted",
      };
    },

    async updateSharedItem(payload: {
      shareId: string;
      expectedItemRevision: number;
      shareKeyVersion: number;
      itemRevision: number;
      encryptedItem: RecordEnvelopeV1;
      authorSubject: string;
      signature: string;
    }): Promise<{ itemRevision: number; updatedAt: string }> {
      const res = await deviceCall(
        "PATCH",
        "/api/v1/sharing/shares/item",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (res.status === 403 && res.result?.error === "share_read_only") {
        throw new EnrollmentError(
          "You only have read-only access to this shared item.",
        );
      }
      if (!res.ok) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t update shared item.",
        );
      }
      return {
        itemRevision: Number(res.result?.itemRevision ?? payload.itemRevision),
        updatedAt: String(res.result?.updatedAt ?? new Date().toISOString()),
      };
    },

    async updateShareAccess(payload: {
      shareId: string;
      expectedShareKeyVersion: number;
      permission: SharePermission;
      expiresAt?: number;
      shareKeyVersion: number;
      itemRevision: number;
      encryptedItem: RecordEnvelopeV1;
      ownerWrappedKey: WrappedShareKeyV1;
      recipientWrappedKey: WrappedShareKeyV1;
      recipientKeyVersion: number;
      recipientEncryptionThumbprint: string;
      ownerSigningPublicKey: P256PublicKeyJwk;
      signature: string;
    }): Promise<{ shareKeyVersion: number; itemRevision: number }> {
      const res = await deviceCall(
        "PATCH",
        "/api/v1/sharing/shares/access",
        payload,
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (!res.ok) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t update share permissions.",
        );
      }
      return {
        shareKeyVersion: Number(
          res.result?.shareKeyVersion ?? payload.shareKeyVersion,
        ),
        itemRevision: Number(res.result?.itemRevision ?? payload.itemRevision),
      };
    },

    async revokeShare(shareId: string): Promise<void> {
      const res = await deviceCall(
        "POST",
        "/api/v1/sharing/shares/revoke",
        { shareId },
        { "Idempotency-Key": crypto.randomUUID() },
      );
      if (!res.ok) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t revoke shared access.",
        );
      }
    },

    async getShareHistory(shareId: string): Promise<{
      shareId: string;
      events: Array<{
        eventId: string;
        eventType: ShareHistoryEventType;
        actorRole: "owner" | "recipient";
        occurredAt: string;
        permission?: SharePermission;
        expiresAt?: number;
        shareKeyVersion?: number;
        itemRevision?: number;
      }>;
    }> {
      const res = await deviceCall("POST", "/api/v1/sharing/shares/history", {
        shareId,
      });
      if (!res.ok) {
        throwKnownDeviceError(
          res.result?.error,
          "Couldn’t load sharing history.",
        );
      }
      return {
        shareId: String(res.result?.shareId ?? shareId),
        events: Array.isArray(res.result?.events)
          ? (res.result.events as Array<{
              eventId: string;
              eventType: ShareHistoryEventType;
              actorRole: "owner" | "recipient";
              occurredAt: string;
              permission?: SharePermission;
              expiresAt?: number;
              shareKeyVersion?: number;
              itemRevision?: number;
            }>)
          : [],
      };
    },
  };
}
