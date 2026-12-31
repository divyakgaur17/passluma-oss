import {
  decryptSharedItemPackage,
  createSharingIdentity,
  sealSharingKeyring,
  openSharingKeyring,
  createEncryptedSharePackage,
  createKeylessPendingEmailInvitePackage,
  rotateSharePackageKey,
  rotateKeylessPendingEmailInvitePackage,
  type SharePermission,
} from "@passluma/crypto";
import {
  DesktopApiError,
  type DesktopApiClient,
  type DesktopOutgoingShare,
  type DesktopShareRecord,
} from "./api-client";
import type { UnlockedDesktopVault, DesktopVaultEntry } from "./vault-service";

async function sharingKeys(
  client: DesktopApiClient,
  vault: UnlockedDesktopVault,
) {
  const { owner, vaultKey, vaultId, keyVersion: vaultKeyVersion } = vault;
  const context = { owner, vaultKey, vaultId, vaultKeyVersion };
  try {
    const identity = await client.getSharingIdentity();
    return await openSharingKeyring({
      ...context,
      envelope: identity.encryptedKeyring,
    });
  } catch (error) {
    if (!(
      error instanceof DesktopApiError &&
      error.status === 404 &&
      error.code === "sharing_identity_not_found"
    ))
      throw error;
    const { keyring, publicBundle } = await createSharingIdentity({ owner });
    await client.registerSharingIdentity(
      publicBundle,
      await sealSharingKeyring({ ...context, keyring }),
    );
    return keyring;
  }
}

export async function saveAccess(
  client: DesktopApiClient,
  vault: UnlockedDesktopVault,
  target: DesktopVaultEntry | DesktopOutgoingShare,
  email: string,
  permission: SharePermission,
  resendInvite = false,
) {
  email = email.trim().toLowerCase();
  if (!email || !email.includes("@"))
    throw new Error("Enter a recipient email address.");
  if (
    "shareId" in target &&
    (target.ownerSubject !== vault.owner.subject ||
      target.expired ||
      (target.status !== "pending" && target.status !== "accepted") ||
      target.recipientEmail?.toLowerCase() !== email)
  )
    throw new Error("This invitation is no longer available.");
  if (!("shareId" in target) && target.item.trashedAt)
    throw new Error("Choose an active item.");
  const ownerKeyring = await sharingKeys(client, vault);
  const recipientBundle = await client.lookupRecipient(email);
  if (recipientBundle?.subject === vault.owner.subject)
    throw new Error("Choose someone else to share with.");
  const existing = "shareId" in target;
  if (
    existing &&
    !recipientBundle &&
    !target.recipientSubject.startsWith("pending:")
  )
    throw new Error("Recipient identity unavailable.");
  let pkg;
  let details;
  if (existing) {
    const rotation = {
      share: target,
      ownerKeyring,
      nextPermission: permission,
    };
    pkg = recipientBundle
      ? await rotateSharePackageKey({
          ...rotation,
          recipientBundle,
          expectedRecipientEmail: email,
        })
      : await rotateKeylessPendingEmailInvitePackage({
          ...rotation,
          recipientEmail: email,
        });
    details = {
      expectedShareKeyVersion: target.shareKeyVersion,
      ...(recipientBundle && target.recipientSubject.startsWith("pending:")
        ? { recipientSubject: recipientBundle.subject }
        : {}),
      ...(!recipientBundle || resendInvite ? { resendInvite: true } : {}),
    };
  } else {
    const item = target.item;
    if (item.schema !== 1 && item.type !== "SECURE_NOTE")
      throw new Error("Choose a login or secure note.");
    const input = {
      ownerSubject: vault.owner.subject,
      ownerKeyring,
      itemPlaintext: item,
      permission,
    };
    pkg = recipientBundle
      ? await createEncryptedSharePackage({ ...input, recipientBundle })
      : await createKeylessPendingEmailInvitePackage({
          ...input,
          recipientEmail: email,
        });
    details = {
      recipientSubject: pkg.recipientSubject,
      recipientEmail: email,
      inviteMode: recipientBundle ? "direct" : "email_invite",
      itemType: item.schema === 1 ? "login" : "note",
      sourceVaultId: vault.vaultId,
      sourceItemId: target.id,
    };
  }
  const {
    shareId,
    expiresAt,
    shareKeyVersion,
    itemRevision,
    encryptedItem,
    ownerWrappedKey,
    recipientWrappedKey,
    recipientKeyVersion,
    recipientEncryptionThumbprint,
    ownerSigningPublicKey,
    signature,
  } = pkg;
  await client.saveShare(
    {
      ...details,
      shareId,
      permission,
      expiresAt,
      shareKeyVersion,
      itemRevision,
      encryptedItem,
      ownerWrappedKey,
      recipientWrappedKey,
      recipientKeyVersion,
      recipientEncryptionThumbprint,
      ownerSigningPublicKey,
      signature,
    },
    existing,
  );
}

export async function prepareAcceptance(
  client: DesktopApiClient,
  vault: UnlockedDesktopVault,
) {
  await sharingKeys(client, vault);
}

export async function readSharedItem(
  client: DesktopApiClient,
  vault: UnlockedDesktopVault,
  share: DesktopShareRecord,
) {
  if (
    !share.encryptedItem ||
    !share.recipientWrappedKey ||
    share.expired ||
    share.status !== "accepted" ||
    share.recipientSubject !== vault.owner.subject
  )
    throw new Error("Waiting for the sender to finish granting access.");
  const viewerKeyring = await sharingKeys(client, vault);
  return decryptSharedItemPackage({
    share: { ...share, encryptedItem: share.encryptedItem },
    viewerKeyring,
    viewerSubject: vault.owner.subject,
  });
}
