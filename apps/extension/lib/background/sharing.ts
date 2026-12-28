import {
  claimPendingEmailInviteShare,
  createEncryptedSharePackage,
  normalizeSharingEmail,
  rotateSharePackageKey,
  updateSharedItemPackage,
  verifySharingPublicKeyBundle,
  type EncryptedSharePackageV1,
  type InviteWrappedShareKeyV1,
  type SharingKeyringEnvelopeV1,
  type SharingPublicKeyBundleV1,
} from "@passluma/crypto";
import { browser } from "wxt/browser";
import {
  isVaultItemRecord,
  validateVaultRecordPlaintext,
} from "../vault-crypto";
import type { VaultRequest, VaultResult } from "../vault-messages";
import {
  ensureUnlockedSharingIdentity,
  evaluateRecipientPin,
  hydrateShareViews,
  pinVerifiedRecipient,
  rotateUnlockedSharingIdentity,
  writeLocalSharingState,
} from "../vault-sharing";
import { readEncryptedRecord, readVaultAccountEmail } from "../vault-store";
import type { UnlockedVaultActionContext } from "./types";

export async function handleSharingAction(
  request: VaultRequest,
  ctx: UnlockedVaultActionContext,
): Promise<VaultResult | null> {
  if (
    request.action !== "sharing-overview" &&
    request.action !== "sharing-rotate-identity" &&
    request.action !== "sharing-lookup-recipient" &&
    request.action !== "sharing-create-link" &&
    request.action !== "sharing-list-links" &&
    request.action !== "sharing-revoke-link" &&
    request.action !== "sharing-create" &&
    request.action !== "sharing-respond" &&
    request.action !== "sharing-update-item" &&
    request.action !== "sharing-update-access" &&
    request.action !== "sharing-revoke" &&
    request.action !== "sharing-history"
  ) {
    return null;
  }

  const {
    activeVault,
    version,
    vaultActive,
    featureFlags,
    config,
    accounts,
    runExclusive,
    decryptStoredItem,
    resetLockTimer,
    purgeRevokedVault,
    notifySync,
  } = ctx;

  if (!featureFlags.sharingCenter) {
    return { error: "Sharing Center is disabled." };
  }

  return runExclusive(version, async () => {
    if (!vaultActive()) return { state: "locked" };
    const ownerEmail =
      activeVault.email ??
      (await readVaultAccountEmail(activeVault.owner).catch(() => undefined));
    const cloudAvailable = Boolean(
      activeVault.vaultMode === "cloud" && config?.vaultApi && accounts,
    );
    const sessionId = "sessionId" in request ? request.sessionId : undefined;
    const onRevoked = () => purgeRevokedVault(activeVault.owner);
    const cloudClient =
      cloudAvailable && accounts && sessionId
        ? {
            getSharingIdentity: () =>
              accounts.withVaultApi(
                sessionId,
                (api) => api.getSharingIdentity(),
                onRevoked,
              ),
            putSharingIdentity: (payload: {
              publicBundle: SharingPublicKeyBundleV1;
              encryptedKeyring: SharingKeyringEnvelopeV1;
            }) =>
              accounts.withVaultApi(
                sessionId,
                (api) => api.putSharingIdentity(payload),
                onRevoked,
              ),
          }
        : undefined;

    if (
      request.action === "sharing-list-links" ||
      request.action === "sharing-revoke-link"
    ) {
      if (!cloudAvailable || !accounts || !sessionId) {
        return { error: "Sign in to manage sharing links." };
      }
      if (request.action === "sharing-revoke-link") {
        await accounts.withVaultApi(
          sessionId,
          (api) => api.revokeSharingLink(request.linkId),
          onRevoked,
        );
        return { sharingLinkRevoked: true };
      }
      const sharingLinks = await accounts.withVaultApi(
        sessionId,
        (api) => api.listSharingLinks(),
        onRevoked,
      );
      return { sharingLinks };
    }

    if (request.action === "sharing-create-link") {
      if (!cloudAvailable || !accounts || !sessionId) {
        return { error: "Sign in to cloud sync to create a link." };
      }
      const record = await readEncryptedRecord(
        activeVault.owner,
        request.itemId,
      );
      if (!record) return { error: "This item is no longer available." };
      const item = await decryptStoredItem(activeVault, record);
      if (
        !isVaultItemRecord(item) ||
        item.trashedAt ||
        (item.schema !== 1 && item.type !== "SECURE_NOTE")
      ) {
        return { error: "Choose one login or secure note to share by link." };
      }
      const fields =
        item.schema === 1
          ? [
              ["Username", item.username],
              ["Email", item.email ?? ""],
              ["Password", item.password],
              ["Website", item.url],
            ]
          : [["Note", item.notes]];
      const sharingLink = await accounts.withVaultApi(
        sessionId,
        (api) =>
          api.createSharingLink({
            title: item.title || "Untitled",
            fields: fields.filter(([, value]) => Boolean(value)),
          }),
        onRevoked,
      );
      return { sharingLink };
    }

    if (request.action === "sharing-rotate-identity") {
      try {
        const sharingIdentityRotated = await rotateUnlockedSharingIdentity({
          vaultKey: activeVault.key,
          owner: activeVault.owner,
          ...(ownerEmail ? { email: ownerEmail } : {}),
          vaultId: activeVault.vaultId,
          vaultKeyVersion: activeVault.keyVersion,
          ...(cloudClient ? { cloudClient } : {}),
        });
        resetLockTimer();
        return { sharingIdentityRotated };
      } catch (err) {
        return {
          error:
            err instanceof Error
              ? err.message
              : "Couldn’t rotate sharing keys.",
        };
      }
    }

    const identityCtx = await ensureUnlockedSharingIdentity({
      vaultKey: activeVault.key,
      owner: activeVault.owner,
      ...(ownerEmail ? { email: ownerEmail } : {}),
      vaultId: activeVault.vaultId,
      vaultKeyVersion: activeVault.keyVersion,
      ...(cloudClient ? { cloudClient } : {}),
    });

    if (request.action === "sharing-overview") {
      let rawIncoming = identityCtx.state.cachedIncoming;
      let rawOutgoing = identityCtx.state.cachedOutgoing;
      if (
        cloudAvailable &&
        accounts &&
        sessionId &&
        request.refresh !== false
      ) {
        try {
          const listed = await accounts.withVaultApi(
            sessionId,
            (api) => api.listShares(),
            onRevoked,
          );
          rawIncoming = listed.incoming;
          rawOutgoing = listed.outgoing;
          identityCtx.state.cachedIncoming = rawIncoming;
          identityCtx.state.cachedOutgoing = rawOutgoing;
        } catch {
          /* Offline fallback to encrypted local share cache. */
        }
      }
      const hydrated = await hydrateShareViews({
        viewerSubject: activeVault.owner.subject,
        keyring: identityCtx.keyring,
        rawIncoming,
        rawOutgoing,
        state: identityCtx.state,
      });
      await writeLocalSharingState(
        activeVault.key,
        activeVault.owner,
        activeVault.vaultId,
        activeVault.keyVersion,
        identityCtx.state,
      );
      if (!vaultActive()) return { state: "locked" };
      resetLockTimer();
      return {
        sharingOverview: {
          cloudAvailable,
          identity: identityCtx.identityView,
          incoming: hydrated.incoming,
          outgoing: hydrated.outgoing,
          trustedPins: Object.values(identityCtx.state.trustedPins),
        },
      };
    }

    if (!cloudAvailable || !accounts || !sessionId) {
      return {
        error:
          "Connect to your cloud-synced PassLuma account to share items with other users.",
      };
    }

    if (request.action === "sharing-lookup-recipient") {
      try {
        const normalizedEmail = normalizeSharingEmail(request.email);
        const found = await accounts.withVaultApi(
          sessionId,
          (api) => api.lookupSharingRecipient(normalizedEmail),
          onRevoked,
        );
        const recipientLookup = await evaluateRecipientPin(
          identityCtx.state,
          found.email,
          found.publicBundle,
        );
        resetLockTimer();
        return { recipientLookup };
      } catch (err) {
        return {
          error:
            err instanceof Error
              ? err.message
              : "Couldn’t look up recipient.",
        };
      }
    }

    if (request.action === "sharing-create") {
      try {
        const bundle = await verifySharingPublicKeyBundle(
          request.recipientBundle,
        );
        const pinEval = await evaluateRecipientPin(
          identityCtx.state,
          request.recipientEmail,
          bundle,
        );
        if (pinEval.pinStatus === "key_changed" && !request.verifiedFingerprint) {
          return {
            error:
              "Recipient’s public key changed since last verified. Confirm the new Safety Fingerprint out-of-band before sharing.",
          };
        }
        if (pinEval.pinStatus !== "verified" && !request.verifiedFingerprint) {
          return {
            error:
              "Verify the recipient’s Safety Fingerprint before sending an encrypted share.",
          };
        }
        if (request.verifiedFingerprint) {
          await pinVerifiedRecipient({
            vaultKey: activeVault.key,
            owner: activeVault.owner,
            vaultId: activeVault.vaultId,
            vaultKeyVersion: activeVault.keyVersion,
            email: request.recipientEmail,
            bundle,
          });
        }

        const record = await readEncryptedRecord(
          activeVault.owner,
          request.itemId,
        );
        if (!record) return { error: "Select a valid vault item to share." };
        const itemPlaintext = await decryptStoredItem(activeVault, record);
        if (!isVaultItemRecord(itemPlaintext) || itemPlaintext.trashedAt) {
          return { error: "Only active vault items can be shared." };
        }
        const shareablePlaintext = structuredClone(itemPlaintext);
        delete shareablePlaintext.attachments;
        delete shareablePlaintext.collectionIds;
        if (shareablePlaintext.schema === 1) {
          delete shareablePlaintext.collections;
          delete shareablePlaintext.passwordHistory;
        }

        const pkg = await createEncryptedSharePackage({
          ownerSubject: activeVault.owner.subject,
          ownerKeyring: identityCtx.keyring,
          recipientBundle: bundle,
          itemPlaintext: shareablePlaintext,
          permission: request.permission,
          ...(request.expiresAt !== undefined
            ? { expiresAt: request.expiresAt }
            : {}),
        });

        const itemType: "login" | "note" =
          shareablePlaintext.schema === 1 ? "login" : "note";

        const created = await accounts.withVaultApi(
          sessionId,
          (api) =>
            api.createShare({
              shareId: pkg.shareId,
              recipientSubject: pkg.recipientSubject,
              itemType,
              sourceVaultId: activeVault.vaultId,
              sourceItemId: request.itemId,
              permission: pkg.permission,
              ...(pkg.expiresAt !== undefined
                ? { expiresAt: pkg.expiresAt }
                : {}),
              shareKeyVersion: pkg.shareKeyVersion,
              itemRevision: pkg.itemRevision,
              encryptedItem: pkg.encryptedItem,
              ownerWrappedKey: pkg.ownerWrappedKey!,
              recipientWrappedKey: pkg.recipientWrappedKey!,
              recipientKeyVersion: pkg.recipientKeyVersion,
              recipientEncryptionThumbprint:
                pkg.recipientEncryptionThumbprint,
              ownerSigningPublicKey: pkg.ownerSigningPublicKey,
              signature: pkg.signature,
            }),
          onRevoked,
        );
        resetLockTimer(true);
        return { shareCreated: { shareId: created.shareId } };
      } catch (err) {
        return {
          error: err instanceof Error ? err.message : "Couldn’t share item.",
        };
      }
    }

    if (request.action === "sharing-respond") {
      try {
        let claimPayload:
          | {
              recipientWrappedKey: NonNullable<
                EncryptedSharePackageV1["recipientWrappedKey"]
              >;
              recipientKeyVersion: number;
              recipientEncryptionThumbprint: string;
            }
          | undefined;

        if (request.decision === "accept") {
          const listed = await accounts.withVaultApi(
            sessionId,
            (api) => api.listShares(),
            onRevoked,
          );
          const rawShare = listed.incoming.find(
            (s) => s.shareId === request.shareId,
          ) as
            | (EncryptedSharePackageV1 & {
                recipientEmail?: string;
                inviteWrappedKey?: InviteWrappedShareKeyV1;
              })
            | undefined;

          if (rawShare?.recipientSubject?.startsWith("pending:")) {
            const sessionBag = (await browser.storage.session
              .get("passluma.pendingShareClaim")
              .catch(() => ({}))) as Record<string, unknown>;
            const stored = sessionBag["passluma.pendingShareClaim"] as
              | {
                  shareId?: string;
                  claim?: string;
                  email?: string;
                  storedAt?: number;
                }
              | undefined;
            // SEC-31: Enforce a 10-minute TTL on pending share claim secrets.
            const claimFresh =
              typeof stored?.storedAt === "number" &&
              Number.isFinite(stored.storedAt) &&
              Date.now() - stored.storedAt <= 10 * 60_000;
            if (stored && !claimFresh) {
              await browser.storage.session
                .remove("passluma.pendingShareClaim")
                .catch(() => undefined);
            }
            const claimSecret =
              claimFresh && stored?.shareId === request.shareId && stored.claim
                ? stored.claim
                : undefined;
            if (claimSecret && rawShare.inviteWrappedKey) {
              const accountEmail =
                rawShare.recipientEmail ??
                stored?.email ??
                (await readVaultAccountEmail(activeVault.owner));
              if (!accountEmail) {
                return { error: "Couldn’t verify your account email." };
              }
              const claimed = await claimPendingEmailInviteShare({
                share: rawShare,
                inviteWrappedKey: rawShare.inviteWrappedKey,
                inviteClaimSecret: claimSecret,
                recipientEmail: accountEmail,
                recipientSubject: activeVault.owner.subject,
                recipientKeyring: identityCtx.keyring,
              });
              claimPayload = {
                recipientWrappedKey: claimed.recipientWrappedKey,
                recipientKeyVersion: claimed.recipientKeyVersion,
                recipientEncryptionThumbprint:
                  claimed.recipientEncryptionThumbprint,
              };
            }
            // Keyless pending email invite: accept directly so the server binds
            // our account & public key and the sender's client delivers the E2EE key.
          }
        }

        const res = await accounts.withVaultApi(
          sessionId,
          (api) =>
            api.respondToShare({
              shareId: request.shareId,
              decision: request.decision,
              ...(claimPayload ?? {}),
            }),
          onRevoked,
        );
        if (claimPayload) {
          await browser.storage.session
            .remove("passluma.pendingShareClaim")
            .catch(() => undefined);
        }
        notifySync(false, true);
        resetLockTimer(true);
        return {
          shareResponded: { shareId: res.shareId, status: res.status },
        };
      } catch (err) {
        return {
          error:
            err instanceof Error
              ? err.message
              : "Couldn’t update invitation.",
        };
      }
    }

    if (request.action === "sharing-update-item") {
      try {
        const validatedNext = validateVaultRecordPlaintext(request.plaintext);
        if (!isVaultItemRecord(validatedNext)) {
          return { error: "Invalid shared item payload." };
        }
        const listed = await accounts.withVaultApi(
          sessionId,
          (api) => api.listShares(),
          onRevoked,
        );
        const rawShare =
          listed.outgoing.find((s) => s.shareId === request.shareId) ??
          listed.incoming.find((s) => s.shareId === request.shareId);
        if (!rawShare) {
          return { error: "Shared item not found." };
        }
        const sharePkg = rawShare as unknown as EncryptedSharePackageV1;
        const expectedOwnerThumbprint =
          identityCtx.state.trustedPins[sharePkg.ownerSubject]
            ?.signingThumbprint ??
          identityCtx.state.watermarks[sharePkg.shareId]
            ?.ownerSigningThumbprint;
        const expectedRecipientThumbprint =
          identityCtx.state.trustedPins[sharePkg.recipientSubject]
            ?.signingThumbprint;
        const editPkg = await updateSharedItemPackage({
          share: sharePkg,
          editorSubject: activeVault.owner.subject,
          editorKeyring: identityCtx.keyring,
          nextPlaintext: validatedNext,
          ...(expectedOwnerThumbprint
            ? { expectedOwnerSigningThumbprint: expectedOwnerThumbprint }
            : {}),
          ...(expectedRecipientThumbprint
            ? {
                expectedRecipientSigningThumbprint: expectedRecipientThumbprint,
              }
            : {}),
        });
        await accounts.withVaultApi(
          sessionId,
          (api) =>
            api.updateSharedItem({
              shareId: request.shareId,
              expectedItemRevision: sharePkg.itemRevision,
              shareKeyVersion: sharePkg.shareKeyVersion,
              itemRevision: editPkg.itemRevision,
              encryptedItem: editPkg.encryptedItem,
              authorSubject: editPkg.authorSubject,
              signature: editPkg.signature,
            }),
          onRevoked,
        );
        resetLockTimer(true);
        return { shareUpdated: { shareId: request.shareId } };
      } catch (err) {
        return {
          error:
            err instanceof Error
              ? err.message
              : "Couldn’t save shared item changes.",
        };
      }
    }

    if (request.action === "sharing-update-access") {
      try {
        const [listed, foundRecip] = await Promise.all([
          accounts.withVaultApi(sessionId, (api) => api.listShares(), onRevoked),
          accounts.withVaultApi(
            sessionId,
            (api) => api.lookupSharingRecipient(request.recipientEmail),
            onRevoked,
          ),
        ]);
        const rawShare = listed.outgoing.find(
          (s) => s.shareId === request.shareId,
        );
        if (!rawShare) {
          return { error: "Outgoing share not found." };
        }
        const verifiedBundle = await verifySharingPublicKeyBundle(
          foundRecip.publicBundle,
        );
        const pinEval = await evaluateRecipientPin(
          identityCtx.state,
          request.recipientEmail,
          verifiedBundle,
        );
        if (pinEval.pinStatus === "key_changed") {
          return {
            error:
              "Recipient’s public key changed since last verified. Confirm the new Safety Fingerprint out-of-band before updating access.",
          };
        }
        if (pinEval.pinStatus !== "verified") {
          return {
            error:
              "Verify the recipient’s Safety Fingerprint before updating shared access.",
          };
        }
        const currentPkg = rawShare as unknown as EncryptedSharePackageV1;
        const pinnedSigningThumbprint =
          identityCtx.state.trustedPins[currentPkg.recipientSubject]
            ?.signingThumbprint;
        const rotatedPkg = await rotateSharePackageKey({
          share: currentPkg,
          ownerKeyring: identityCtx.keyring,
          recipientBundle: verifiedBundle,
          ...(pinnedSigningThumbprint
            ? {
                expectedPreviousRecipientSigningThumbprint:
                  pinnedSigningThumbprint,
              }
            : {}),
          nextPermission: request.permission,
          ...(request.expiresAt !== undefined
            ? { nextExpiresAt: request.expiresAt }
            : {}),
        });
        await accounts.withVaultApi(
          sessionId,
          (api) =>
            api.updateShareAccess({
              shareId: rotatedPkg.shareId,
              expectedShareKeyVersion: currentPkg.shareKeyVersion,
              permission: rotatedPkg.permission,
              ...(rotatedPkg.expiresAt !== undefined
                ? { expiresAt: rotatedPkg.expiresAt }
                : {}),
              shareKeyVersion: rotatedPkg.shareKeyVersion,
              itemRevision: rotatedPkg.itemRevision,
              encryptedItem: rotatedPkg.encryptedItem,
              ownerWrappedKey: rotatedPkg.ownerWrappedKey!,
              recipientWrappedKey: rotatedPkg.recipientWrappedKey!,
              recipientKeyVersion: rotatedPkg.recipientKeyVersion,
              recipientEncryptionThumbprint:
                rotatedPkg.recipientEncryptionThumbprint,
              ownerSigningPublicKey: rotatedPkg.ownerSigningPublicKey,
              signature: rotatedPkg.signature,
            }),
          onRevoked,
        );
        resetLockTimer(true);
        return { shareUpdated: { shareId: request.shareId } };
      } catch (err) {
        return {
          error:
            err instanceof Error
              ? err.message
              : "Couldn’t update share access.",
        };
      }
    }

    if (request.action === "sharing-revoke") {
      try {
        await accounts.withVaultApi(
          sessionId,
          (api) => api.revokeShare(request.shareId),
          onRevoked,
        );
        resetLockTimer(true);
        return { shareRevoked: { shareId: request.shareId } };
      } catch (err) {
        return {
          error:
            err instanceof Error
              ? err.message
              : "Couldn’t revoke shared access.",
        };
      }
    }

    // sharing-history
    try {
      const history = await accounts.withVaultApi(
        sessionId,
        (api) => api.getShareHistory(request.shareId),
        onRevoked,
      );
      resetLockTimer();
      return { shareHistory: history };
    } catch (err) {
      return {
        error:
          err instanceof Error
            ? err.message
            : "Couldn’t load sharing history.",
      };
    }
  });
}
