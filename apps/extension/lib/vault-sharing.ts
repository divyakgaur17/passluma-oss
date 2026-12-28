import {
  buildPublicIdentityBundle,
  computeSharingSafetyFingerprint,
  createSharingIdentity,
  decryptSharedItemPackage,
  fromBase64Url,
  openSharingKeyring,
  p256PublicKeyThumbprint,
  randomBytes,
  rotateSharingIdentity,
  sealSharingKeyring,
  toBase64Url,
  utf8Bytes,
  utf8String,
  validateSharingKeyringPlaintext,
  verifySharingPublicKeyBundle,
  type EncryptedSharePackageV1,
  type P256PublicKeyJwk,
  type ShareHistoryEventType,
  type SharePermission,
  type ShareStatus,
  type SharingKeyringEnvelopeV1,
  type SharingKeyringPlaintextV1,
  type SharingPublicKeyBundleV1,
  type VaultItemPlaintext,
  type VaultOwner,
} from "@passluma/crypto";
import { browser } from "wxt/browser";
import { ownerStorageKey } from "./vault-store";

export type TrustedRecipientPin = {
  subject: string;
  email: string;
  keyVersion: number;
  encryptionThumbprint: string;
  signingThumbprint: string;
  fingerprintId: string;
  safetyCode: string;
  verifiedAt: string;
};

export type RecipientLookupSummary = {
  email: string;
  subject: string;
  keyVersion: number;
  publicBundle: SharingPublicKeyBundleV1;
  safetyCode: string;
  fingerprintId: string;
  pinStatus: "unverified" | "verified" | "key_changed";
  previousFingerprintId?: string;
};

export type DecryptedIncomingShareView = {
  shareId: string;
  ownerSubject: string;
  ownerEmail: string;
  ownerSafetyCode: string;
  ownerFingerprintId: string;
  status: ShareStatus;
  expired: boolean;
  permission: SharePermission;
  expiresAt?: number;
  shareKeyVersion: number;
  itemRevision: number;
  authorRole: "owner" | "recipient";
  createdAt: string;
  updatedAt: string;
  respondedAt?: string;
  revokedAt?: string;
  plaintext?: VaultItemPlaintext;
  decryptionError?: string;
};

export type DecryptedOutgoingShareView = {
  shareId: string;
  recipientSubject: string;
  recipientEmail: string;
  recipientFingerprintId?: string;
  sourceItemId?: string;
  status: ShareStatus;
  expired: boolean;
  permission: SharePermission;
  expiresAt?: number;
  shareKeyVersion: number;
  itemRevision: number;
  authorRole: "owner" | "recipient";
  createdAt: string;
  updatedAt: string;
  respondedAt?: string;
  revokedAt?: string;
  plaintext?: VaultItemPlaintext;
  decryptionError?: string;
};

export type ShareHistoryEventView = {
  eventId: string;
  eventType: ShareHistoryEventType;
  actorRole: "owner" | "recipient";
  occurredAt: string;
  permission?: SharePermission;
  expiresAt?: number;
  shareKeyVersion?: number;
  itemRevision?: number;
};

export type SharingIdentityView = {
  subject: string;
  keyVersion: number;
  safetyCode: string;
  fingerprintId: string;
  updatedAt?: string;
  cloudSynced: boolean;
};

export type SharingOverviewResult = {
  sharingOverview: {
    cloudAvailable: boolean;
    identity: SharingIdentityView;
    incoming: DecryptedIncomingShareView[];
    outgoing: DecryptedOutgoingShareView[];
    trustedPins: TrustedRecipientPin[];
  };
};

type LocalSharingState = {
  version: 1;
  keyring?: SharingKeyringPlaintextV1;
  publicBundle?: SharingPublicKeyBundleV1;
  cloudSynced?: boolean;
  trustedPins: Record<string, TrustedRecipientPin>;
  watermarks: Record<
    string,
    {
      shareKeyVersion: number;
      itemRevision: number;
      ownerSigningThumbprint?: string;
    }
  >;
  cachedIncoming: Array<Record<string, unknown>>;
  cachedOutgoing: Array<Record<string, unknown>>;
};

const STORAGE_PREFIX = "passluma.sharing.v1:";

function sharingStorageKey(
  owner: VaultOwner,
  vaultId: string,
  vaultKeyVersion: number,
): string {
  return `${STORAGE_PREFIX}${ownerStorageKey(owner)}:${JSON.stringify([
    vaultId,
    vaultKeyVersion,
  ])}`;
}

function sharingLocalStateAad(
  owner: VaultOwner,
  vaultId: string,
  vaultKeyVersion: number,
): Uint8Array<ArrayBuffer> {
  return utf8Bytes(
    JSON.stringify([
      "passluma-sharing-local-state",
      1,
      owner.issuer,
      owner.subject,
      vaultId,
      vaultKeyVersion,
    ]),
  );
}

function emptySharingState(): LocalSharingState {
  return {
    version: 1,
    trustedPins: {},
    watermarks: {},
    cachedIncoming: [],
    cachedOutgoing: [],
  };
}

export async function readLocalSharingState(
  vaultKey: CryptoKey,
  owner: VaultOwner,
  vaultId: string,
  vaultKeyVersion: number,
): Promise<LocalSharingState> {
  const key = sharingStorageKey(owner, vaultId, vaultKeyVersion);
  const stored = (await browser.storage.local.get(key))[key] as
    | { nonce?: unknown; ciphertext?: unknown }
    | undefined;
  if (stored === undefined) {
    return emptySharingState();
  }
  if (
    !stored ||
    typeof stored.nonce !== "string" ||
    typeof stored.ciphertext !== "string"
  ) {
    throw new Error("Local sharing trust state is malformed.");
  }
  try {
    const plainBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromBase64Url(stored.nonce, 12),
        additionalData: sharingLocalStateAad(owner, vaultId, vaultKeyVersion),
        tagLength: 128,
      },
      vaultKey,
      fromBase64Url(stored.ciphertext),
    );
    const bytes = new Uint8Array(plainBuf);
    try {
      const parsed = JSON.parse(utf8String(bytes)) as Partial<LocalSharingState>;
      if (parsed.version !== 1) {
        throw new Error("Unsupported local sharing trust state version.");
      }
      return {
        version: 1,
        ...(parsed.keyring
          ? { keyring: validateSharingKeyringPlaintext(parsed.keyring) }
          : {}),
        ...(parsed.publicBundle ? { publicBundle: parsed.publicBundle } : {}),
        ...(parsed.cloudSynced ? { cloudSynced: true } : {}),
        trustedPins: parsed.trustedPins ?? {},
        watermarks: parsed.watermarks ?? {},
        cachedIncoming: Array.isArray(parsed.cachedIncoming)
          ? parsed.cachedIncoming
          : [],
        cachedOutgoing: Array.isArray(parsed.cachedOutgoing)
          ? parsed.cachedOutgoing
          : [],
      };
    } finally {
      bytes.fill(0);
    }
  } catch (error) {
    throw error instanceof Error
      ? error
      : new Error("Local sharing trust state could not be verified.");
  }
}

export async function writeLocalSharingState(
  vaultKey: CryptoKey,
  owner: VaultOwner,
  vaultId: string,
  vaultKeyVersion: number,
  state: LocalSharingState,
): Promise<void> {
  const key = sharingStorageKey(owner, vaultId, vaultKeyVersion);
  const nonce = randomBytes(12);
  const plainBytes = utf8Bytes(JSON.stringify(state));
  try {
    const cipherBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: sharingLocalStateAad(owner, vaultId, vaultKeyVersion),
        tagLength: 128,
      },
      vaultKey,
      plainBytes,
    );
    await browser.storage.local.set({
      [key]: {
        nonce: toBase64Url(nonce),
        ciphertext: toBase64Url(new Uint8Array(cipherBuf)),
      },
    });
  } finally {
    plainBytes.fill(0);
  }
}

export async function deleteLocalSharingState(ownerKey: string): Promise<void> {
  const all = await browser.storage.local.get(null);
  const prefix = `${STORAGE_PREFIX}${ownerKey}:`;
  const keys = Object.keys(all).filter((k) => k.startsWith(prefix));
  if (keys.length > 0) {
    await browser.storage.local.remove(keys);
  }
}

export async function migrateSharingStateOnVaultKeyRotation(input: {
  previousVaultKey: CryptoKey;
  nextVaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  previousKeyVersion: number;
  nextKeyVersion: number;
}): Promise<{
  publicBundle: SharingPublicKeyBundleV1;
  encryptedKeyring: SharingKeyringEnvelopeV1;
} | null> {
  const prior = await readLocalSharingState(
    input.previousVaultKey,
    input.owner,
    input.vaultId,
    input.previousKeyVersion,
  );
  if (!prior.keyring) return null;
  const publicBundle = await buildPublicIdentityBundle(
    input.owner,
    prior.keyring,
  );
  const encryptedKeyring = await sealSharingKeyring({
    keyring: prior.keyring,
    vaultKey: input.nextVaultKey,
    owner: input.owner,
    vaultId: input.vaultId,
    vaultKeyVersion: input.nextKeyVersion,
  });
  await writeLocalSharingState(
    input.nextVaultKey,
    input.owner,
    input.vaultId,
    input.nextKeyVersion,
    {
      ...prior,
      publicBundle,
      cloudSynced: false,
    },
  );
  const oldKey = sharingStorageKey(
    input.owner,
    input.vaultId,
    input.previousKeyVersion,
  );
  await browser.storage.local.remove(oldKey).catch(() => {});
  return { publicBundle, encryptedKeyring };
}

export async function ensureUnlockedSharingIdentity(input: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  email?: string;
  vaultId: string;
  vaultKeyVersion: number;
  cloudClient?: {
    getSharingIdentity(): Promise<{
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    } | null>;
    putSharingIdentity(payload: {
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    }): Promise<{
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    }>;
  };
}): Promise<{
  state: LocalSharingState;
  keyring: SharingKeyringPlaintextV1;
  publicBundle: SharingPublicKeyBundleV1;
  identityView: SharingIdentityView;
}> {
  const state = await readLocalSharingState(
    input.vaultKey,
    input.owner,
    input.vaultId,
    input.vaultKeyVersion,
  );

  let keyring = state.keyring;
  let publicBundle = state.publicBundle;
  let cloudSynced = Boolean(state.cloudSynced);

  if (input.cloudClient && (!keyring || !cloudSynced)) {
    try {
      const remote = await input.cloudClient.getSharingIdentity();
      if (remote) {
        const verified = await verifySharingPublicKeyBundle(remote.publicBundle);
        const opened = await openSharingKeyring({
          envelope: remote.encryptedKeyring,
          vaultKey: input.vaultKey,
          owner: input.owner,
          vaultId: input.vaultId,
          vaultKeyVersion: input.vaultKeyVersion,
        });
        keyring = opened;
        publicBundle = verified;
        cloudSynced = true;
      }
    } catch {
      /* Offline or vault key changed; reconcile below. */
    }
  }

  if (!keyring || !publicBundle) {
    const created = await createSharingIdentity({ owner: input.owner });
    keyring = created.keyring;
    publicBundle = created.publicBundle;
    cloudSynced = false;
  }

  if (input.cloudClient && !cloudSynced) {
    try {
      const sealed = await sealSharingKeyring({
        keyring,
        vaultKey: input.vaultKey,
        owner: input.owner,
        vaultId: input.vaultId,
        vaultKeyVersion: input.vaultKeyVersion,
      });
      const published = await input.cloudClient.putSharingIdentity({
        publicBundle,
        encryptedKeyring: sealed,
      });
      publicBundle = published.publicBundle;
      cloudSynced = true;
    } catch {
      /* Keep local encrypted state if offline. */
    }
  }

  const nextState: LocalSharingState = {
    ...state,
    keyring,
    publicBundle,
    cloudSynced,
  };
  await writeLocalSharingState(
    input.vaultKey,
    input.owner,
    input.vaultId,
    input.vaultKeyVersion,
    nextState,
  );

  const fp = await computeSharingSafetyFingerprint({
    subject: publicBundle.subject,
    ...(input.email ? { email: input.email } : {}),
    keyVersion: publicBundle.keyVersion,
    encryptionPublicKey: publicBundle.encryptionPublicKey,
    signingPublicKey: publicBundle.signingPublicKey,
  });

  return {
    state: nextState,
    keyring,
    publicBundle,
    identityView: {
      subject: publicBundle.subject,
      keyVersion: publicBundle.keyVersion,
      safetyCode: fp.safetyCode,
      fingerprintId: fp.fingerprintId,
      ...(publicBundle.updatedAt ? { updatedAt: publicBundle.updatedAt } : {}),
      cloudSynced,
    },
  };
}

export async function rotateUnlockedSharingIdentity(input: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  email?: string;
  vaultId: string;
  vaultKeyVersion: number;
  cloudClient?: {
    getSharingIdentity(): Promise<{
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    } | null>;
    putSharingIdentity(payload: {
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    }): Promise<{
      publicBundle: SharingPublicKeyBundleV1;
      encryptedKeyring: SharingKeyringEnvelopeV1;
    }>;
  };
}): Promise<SharingIdentityView> {
  const ensured = await ensureUnlockedSharingIdentity(input);
  const rotated = await rotateSharingIdentity({
    owner: input.owner,
    currentKeyring: ensured.keyring,
  });
  let publicBundle = rotated.publicBundle;
  let cloudSynced = false;
  if (input.cloudClient) {
    const sealed = await sealSharingKeyring({
      keyring: rotated.keyring,
      vaultKey: input.vaultKey,
      owner: input.owner,
      vaultId: input.vaultId,
      vaultKeyVersion: input.vaultKeyVersion,
    });
    const published = await input.cloudClient.putSharingIdentity({
      publicBundle,
      encryptedKeyring: sealed,
    });
    publicBundle = published.publicBundle;
    cloudSynced = true;
  }
  await writeLocalSharingState(
    input.vaultKey,
    input.owner,
    input.vaultId,
    input.vaultKeyVersion,
    {
      ...ensured.state,
      keyring: rotated.keyring,
      publicBundle,
      cloudSynced,
    },
  );
  const fp = await computeSharingSafetyFingerprint({
    subject: publicBundle.subject,
    ...(input.email ? { email: input.email } : {}),
    keyVersion: publicBundle.keyVersion,
    encryptionPublicKey: publicBundle.encryptionPublicKey,
    signingPublicKey: publicBundle.signingPublicKey,
  });
  return {
    subject: publicBundle.subject,
    keyVersion: publicBundle.keyVersion,
    safetyCode: fp.safetyCode,
    fingerprintId: fp.fingerprintId,
    ...(publicBundle.updatedAt ? { updatedAt: publicBundle.updatedAt } : {}),
    cloudSynced,
  };
}

export async function evaluateRecipientPin(
  state: LocalSharingState,
  email: string,
  bundle: SharingPublicKeyBundleV1,
): Promise<RecipientLookupSummary> {
  const verified = await verifySharingPublicKeyBundle(bundle);
  const fp = await computeSharingSafetyFingerprint({
    subject: verified.subject,
    email,
    keyVersion: verified.keyVersion,
    encryptionPublicKey: verified.encryptionPublicKey,
    signingPublicKey: verified.signingPublicKey,
  });
  const existing = state.trustedPins[verified.subject];
  let pinStatus: "unverified" | "verified" | "key_changed" = "unverified";
  if (existing) {
    if (
      existing.encryptionThumbprint === fp.encryptionThumbprint &&
      existing.signingThumbprint === fp.signingThumbprint &&
      existing.keyVersion === verified.keyVersion
    ) {
      pinStatus = "verified";
    } else {
      pinStatus = "key_changed";
    }
  }
  return {
    email,
    subject: verified.subject,
    keyVersion: verified.keyVersion,
    publicBundle: verified,
    safetyCode: fp.safetyCode,
    fingerprintId: fp.fingerprintId,
    pinStatus,
    ...(existing && pinStatus === "key_changed"
      ? { previousFingerprintId: existing.fingerprintId }
      : {}),
  };
}

export async function pinVerifiedRecipient(input: {
  vaultKey: CryptoKey;
  owner: VaultOwner;
  vaultId: string;
  vaultKeyVersion: number;
  email: string;
  bundle: SharingPublicKeyBundleV1;
}): Promise<TrustedRecipientPin> {
  const state = await readLocalSharingState(
    input.vaultKey,
    input.owner,
    input.vaultId,
    input.vaultKeyVersion,
  );
  const verified = await verifySharingPublicKeyBundle(input.bundle);
  const fp = await computeSharingSafetyFingerprint({
    subject: verified.subject,
    email: input.email,
    keyVersion: verified.keyVersion,
    encryptionPublicKey: verified.encryptionPublicKey,
    signingPublicKey: verified.signingPublicKey,
  });
  const pin: TrustedRecipientPin = {
    subject: verified.subject,
    email: input.email.trim().toLowerCase(),
    keyVersion: verified.keyVersion,
    encryptionThumbprint: fp.encryptionThumbprint,
    signingThumbprint: fp.signingThumbprint,
    fingerprintId: fp.fingerprintId,
    safetyCode: fp.safetyCode,
    verifiedAt: new Date().toISOString(),
  };
  state.trustedPins[verified.subject] = pin;
  await writeLocalSharingState(
    input.vaultKey,
    input.owner,
    input.vaultId,
    input.vaultKeyVersion,
    state,
  );
  return pin;
}

async function computeSigningOnlySafety(
  subject: string,
  email: string,
  signingPublicKey: P256PublicKeyJwk,
): Promise<{ safetyCode: string; fingerprintId: string }> {
  const fp = await computeSharingSafetyFingerprint({
    subject,
    ...(email && email.includes("@") ? { email } : {}),
    keyVersion: 1,
    encryptionPublicKey: signingPublicKey,
    signingPublicKey,
  });
  return { safetyCode: fp.safetyCode, fingerprintId: fp.fingerprintId };
}

export async function hydrateShareViews(input: {
  viewerSubject: string;
  keyring: SharingKeyringPlaintextV1;
  rawIncoming: Array<Record<string, unknown>>;
  rawOutgoing: Array<Record<string, unknown>>;
  state: LocalSharingState;
}): Promise<{
  incoming: DecryptedIncomingShareView[];
  outgoing: DecryptedOutgoingShareView[];
  pendingIncomingInvites: Array<{ shareId: string; ownerEmail: string; createdAt: string }>;
}> {
  const nowSec = Math.floor(Date.now() / 1000);
  const incoming: DecryptedIncomingShareView[] = [];
  const outgoing: DecryptedOutgoingShareView[] = [];
  const pendingIncomingInvites: Array<{
    shareId: string;
    ownerEmail: string;
    createdAt: string;
  }> = [];

  for (const raw of input.rawIncoming) {
    const shareId = String(raw.shareId ?? "");
    const ownerSubject = String(raw.ownerSubject ?? "");
    const ownerEmail = String(raw.ownerEmail ?? "PassLuma user");
    const status = (raw.status as ShareStatus) ?? "pending";
    const expiresAt =
      typeof raw.expiresAt === "number" ? raw.expiresAt : undefined;
    const expired = Boolean(
      raw.expired === true || (expiresAt !== undefined && expiresAt <= nowSec),
    );
    const permission = (raw.permission as SharePermission) ?? "read";
    const shareKeyVersion = Number(raw.shareKeyVersion ?? 1);
    const itemRevision = Number(raw.itemRevision ?? 1);
    const ownerSigningPublicKey = raw.ownerSigningPublicKey as P256PublicKeyJwk;

    const senderFp = await computeSigningOnlySafety(
      ownerSubject,
      ownerEmail,
      ownerSigningPublicKey,
    ).catch(() => ({ safetyCode: "", fingerprintId: "" }));

    if (status === "pending" && !expired) {
      pendingIncomingInvites.push({
        shareId,
        ownerEmail,
        createdAt: String(raw.createdAt ?? new Date().toISOString()),
      });
    }

    let plaintext: VaultItemPlaintext | undefined;
    let decryptionError: string | undefined;

    const prevMark = input.state.watermarks[shareId];
    if (
      prevMark &&
      (shareKeyVersion < prevMark.shareKeyVersion ||
        (shareKeyVersion === prevMark.shareKeyVersion &&
          itemRevision < prevMark.itemRevision))
    ) {
      decryptionError =
        "Blocked stale or rolled-back shared item version from server.";
    } else if (
      status !== "revoked" &&
      status !== "declined" &&
      !expired &&
      raw.encryptedItem &&
      raw.recipientWrappedKey
    ) {
      try {
        const expectedOwnerSigningThumbprint =
          input.state.trustedPins[ownerSubject]?.signingThumbprint ??
          prevMark?.ownerSigningThumbprint;
        plaintext = await decryptSharedItemPackage({
          share: raw as unknown as EncryptedSharePackageV1,
          viewerSubject: input.viewerSubject,
          viewerKeyring: input.keyring,
          nowSec,
          ...(expectedOwnerSigningThumbprint
            ? { expectedOwnerSigningThumbprint }
            : {}),
        });
        const ownerSigningThumbprint = await p256PublicKeyThumbprint(
          ownerSigningPublicKey,
        );
        input.state.watermarks[shareId] = {
          shareKeyVersion,
          itemRevision,
          ownerSigningThumbprint,
        };
      } catch (err) {
        decryptionError =
          err instanceof Error
            ? err.message
            : "Couldn’t verify or decrypt shared item.";
      }
    }

    incoming.push({
      shareId,
      ownerSubject,
      ownerEmail,
      ownerSafetyCode: senderFp.safetyCode,
      ownerFingerprintId: senderFp.fingerprintId,
      status,
      expired,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      shareKeyVersion,
      itemRevision,
      authorRole: raw.authorSubject === ownerSubject ? "owner" : "recipient",
      createdAt: String(raw.createdAt ?? ""),
      updatedAt: String(raw.updatedAt ?? ""),
      ...(typeof raw.respondedAt === "string"
        ? { respondedAt: raw.respondedAt }
        : {}),
      ...(typeof raw.revokedAt === "string"
        ? { revokedAt: raw.revokedAt }
        : {}),
      ...(plaintext ? { plaintext } : {}),
      ...(decryptionError ? { decryptionError } : {}),
    });
  }

  for (const raw of input.rawOutgoing) {
    const shareId = String(raw.shareId ?? "");
    const recipientSubject = String(raw.recipientSubject ?? "");
    const recipientEmail = String(raw.recipientEmail ?? "PassLuma user");
    const status = (raw.status as ShareStatus) ?? "pending";
    const expiresAt =
      typeof raw.expiresAt === "number" ? raw.expiresAt : undefined;
    const expired = Boolean(
      raw.expired === true || (expiresAt !== undefined && expiresAt <= nowSec),
    );
    const permission = (raw.permission as SharePermission) ?? "read";
    const shareKeyVersion = Number(raw.shareKeyVersion ?? 1);
    const itemRevision = Number(raw.itemRevision ?? 1);

    let plaintext: VaultItemPlaintext | undefined;
    let decryptionError: string | undefined;

    const pin = input.state.trustedPins[recipientSubject];
    if (status !== "revoked" && status !== "declined" && !expired && raw.encryptedItem && raw.ownerWrappedKey) {
      try {
        plaintext = await decryptSharedItemPackage({
          share: raw as unknown as EncryptedSharePackageV1,
          viewerSubject: input.viewerSubject,
          viewerKeyring: input.keyring,
          nowSec,
          ...(pin?.signingThumbprint
            ? { expectedRecipientSigningThumbprint: pin.signingThumbprint }
            : {}),
        });
      } catch (err) {
        decryptionError =
          err instanceof Error
            ? err.message
            : "Couldn’t decrypt outgoing share snapshot.";
      }
    }
    outgoing.push({
      shareId,
      recipientSubject,
      recipientEmail,
      ...(pin?.fingerprintId ? { recipientFingerprintId: pin.fingerprintId } : {}),
      ...(typeof raw.sourceItemId === "string"
        ? { sourceItemId: raw.sourceItemId }
        : {}),
      status,
      expired,
      permission,
      ...(expiresAt !== undefined ? { expiresAt } : {}),
      shareKeyVersion,
      itemRevision,
      authorRole:
        raw.authorSubject === input.viewerSubject ? "owner" : "recipient",
      createdAt: String(raw.createdAt ?? ""),
      updatedAt: String(raw.updatedAt ?? ""),
      ...(typeof raw.respondedAt === "string"
        ? { respondedAt: raw.respondedAt }
        : {}),
      ...(typeof raw.revokedAt === "string"
        ? { revokedAt: raw.revokedAt }
        : {}),
      ...(plaintext ? { plaintext } : {}),
      ...(decryptionError ? { decryptionError } : {}),
    });
  }

  incoming.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
  outgoing.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));

  return { incoming, outgoing, pendingIncomingInvites };
}
