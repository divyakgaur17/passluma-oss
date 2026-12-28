import {
  decryptAttachmentBlob,
  encryptAttachmentBlob,
  fromBase64Url,
  isSafeRasterPreviewImage,
  MAX_ATTACHMENT_CIPHERTEXT_BYTES,
  MAX_ATTACHMENT_PLAINTEXT_BYTES,
  MAX_ITEM_ATTACHMENTS,
  toBase64Url,
} from "@passluma/crypto";
import {
  assertNonceBudget,
  encryptRecord,
  isVaultItemRecord,
  recordRequiresReaderVersion,
  validateVaultRecordPlaintext,
  type VaultItemPlaintext,
} from "../vault-crypto";
import type { VaultRequest, VaultResult } from "../vault-messages";
import {
  commitRecordMutation,
  deleteEncryptedAttachmentBlob,
  getLocalAttachmentQuota,
  ownerStorageKey,
  readEncryptedAttachmentBlob,
  readEncryptedRecord,
  readSyncQueue,
  readVault,
  saveEncryptedAttachmentBlob,
} from "../vault-store";
import type { UnlockedVaultActionContext } from "./types";

export async function handleAttachmentAction(
  request: VaultRequest,
  ctx: UnlockedVaultActionContext,
): Promise<VaultResult | null> {
  const {
    activeVault,
    version,
    vaultActive,
    recordVault,
    featureFlags,
    config,
    accounts,
    runExclusive,
    decryptStoredItem,
    upsertCachedItem,
    resetLockTimer,
    purgeRevokedVault,
    notifySync,
    scheduleSync,
    flushSyncNow,
  } = ctx;

  function allowedPresignedOrigin(urlString: string): boolean {
    try {
      const parsed = new URL(urlString);
      if (parsed.protocol !== "https:") return false;
      const allowed = new Set<string>();
      if (config?.attachmentsEndpoint) allowed.add(config.attachmentsEndpoint);
      if (config?.profileEndpoint) allowed.add(config.profileEndpoint);
      return allowed.has(parsed.origin);
    } catch {
      return false;
    }
  }

  if (request.action === "attachment-quota") {
    if (!featureFlags.fileAttachments) {
      return { error: "Encrypted attachments are disabled." };
    }
    // Read-only quota lookup must not hold the exclusive vault lock while awaiting the network.
    if (!vaultActive()) return { state: "locked" };
    if (
      activeVault.vaultMode === "cloud" &&
      config?.vaultApi &&
      config?.attachmentsEndpoint &&
      accounts &&
      request.sessionId
    ) {
      try {
        const remoteQuota = await accounts.withVaultApi(
          request.sessionId,
          (api) => api.getAttachmentQuota(),
          () => purgeRevokedVault(activeVault.owner),
        );
        if (!vaultActive()) return { state: "locked" };
        return { attachmentQuota: remoteQuota };
      } catch {
        /* Fall back to local encrypted quota summary when offline. */
      }
    }
    try {
      const attachmentQuota = await getLocalAttachmentQuota(activeVault.owner);
      if (!vaultActive()) return { state: "locked" };
      return { attachmentQuota };
    } catch (error) {
      return {
        error:
          error instanceof Error && error.message
            ? error.message
            : "Couldn’t check attachment quota.",
      };
    }
  }

  if (request.action === "upload-item-attachment") {
    if (!featureFlags.fileAttachments) {
      return { error: "Encrypted attachments are disabled." };
    }
    return runExclusive(version, async () => {
      if (!vaultActive()) return { state: "locked" };
      const cloud = activeVault.vaultMode === "cloud";
      const cloudSessionId = request.sessionId;
      if (
        cloud &&
        (!config?.vaultApi ||
          !config.vaultSync ||
          !config.attachmentsEndpoint ||
          !accounts ||
          !cloudSessionId)
      ) {
        return {
          error: "Connect to cloud sync to attach a file to this vault.",
        };
      }
      const record = await readEncryptedRecord(
        activeVault.owner,
        request.itemId,
      );
      if (!record || record.envelope.nonce !== request.editToken) {
        return { error: "This item changed. Reopen it and try again." };
      }
      const previous = await decryptStoredItem(activeVault, record);
      if (!isVaultItemRecord(previous)) {
        return { error: "This record does not support file attachments." };
      }
      if (previous.trashedAt) {
        return { error: "Restore this item before adding attachments." };
      }
      const currentAttachments = previous.attachments ?? [];
      if (currentAttachments.length >= MAX_ITEM_ATTACHMENTS) {
        return {
          error: `Each item supports up to ${MAX_ITEM_ATTACHMENTS} encrypted attachments.`,
        };
      }

      let plainBytes: Uint8Array<ArrayBuffer>;
      try {
        plainBytes = fromBase64Url(request.base64Data);
      } catch {
        return { error: "Invalid attachment file encoding." };
      }
      if (plainBytes.byteLength < 1) {
        return { error: "Cannot attach an empty file." };
      }
      if (plainBytes.byteLength > MAX_ATTACHMENT_PLAINTEXT_BYTES) {
        plainBytes.fill(0);
        return { error: "Attachment exceeds the 10 MB per-file size limit." };
      }

      let encrypted: Awaited<ReturnType<typeof encryptAttachmentBlob>>;
      try {
        encrypted = await encryptAttachmentBlob({
          plaintextBytes: plainBytes,
          fileName: request.fileName,
          mimeType: request.mimeType,
        });
      } catch (err) {
        return {
          error:
            err instanceof Error
              ? err.message
              : "Couldn’t encrypt attachment.",
        };
      } finally {
        plainBytes.fill(0);
      }

      const now = new Date().toISOString();
      let cloudQuota:
        | {
            usedBytes: number;
            quotaBytes: number;
            maxFileBytes: number;
            attachmentCount: number;
          }
        | undefined;

      if (cloud && accounts && cloudSessionId) {
        try {
          const onRevoked = () => purgeRevokedVault(activeVault.owner);
          const uploadMeta = await accounts.withVaultApi(
            cloudSessionId,
            (api) =>
              api.requestAttachmentUploadUrl({
                vaultId: activeVault.vaultId,
                attachmentId: encrypted.ref.attachmentId,
                itemId: record.itemId,
                ciphertextBytes: encrypted.ref.ciphertextBytes,
                ciphertextSha256: encrypted.ref.ciphertextSha256,
              }),
            onRevoked,
          );
          if (!allowedPresignedOrigin(uploadMeta.uploadUrl)) {
            return { error: "Blocked untrusted attachment upload origin." };
          }
          const putRes = await fetch(uploadMeta.uploadUrl, {
            method: "PUT",
            headers: {
              "Content-Type": "application/octet-stream",
              "If-None-Match": "*",
              ...(uploadMeta.checksumSha256Base64
                ? { "x-amz-checksum-sha256": uploadMeta.checksumSha256Base64 }
                : {}),
            },
            body: encrypted.encryptedBytes,
            credentials: "omit",
            redirect: "error",
            cache: "no-store",
            signal: AbortSignal.timeout(120_000),
          });
          if (!putRes.ok) {
            return {
              error:
                "Couldn’t upload encrypted attachment to storage. Check your connection and try again.",
            };
          }
          const completed = await accounts.withVaultApi(
            cloudSessionId,
            (api) =>
              api.completeAttachmentUpload({
                vaultId: activeVault.vaultId,
                attachmentId: encrypted.ref.attachmentId,
              }),
            onRevoked,
          );
          cloudQuota = {
            usedBytes: completed.usedBytes,
            quotaBytes: completed.quotaBytes,
            maxFileBytes: MAX_ATTACHMENT_PLAINTEXT_BYTES,
            attachmentCount: currentAttachments.length + 1,
          };
        } catch (err) {
          return {
            error:
              err instanceof Error
                ? err.message
                : "Couldn’t upload encrypted attachment.",
          };
        }
      }

      const nextPlaintext: VaultItemPlaintext = {
        ...previous,
        attachments: [...currentAttachments, encrypted.ref],
        updatedAt: now,
      };
      const persisted = await readVault(activeVault.owner);
      const encryptionCount =
        persisted?.version === 2
          ? (persisted.recordEncryptionCount ?? 0)
          : activeVault.recordEncryptionCount;
      assertNonceBudget(encryptionCount);
      const nextRevision = record.revision + 1;
      const envelope = await encryptRecord({
        vaultKey: activeVault.key,
        owner: activeVault.owner,
        vaultId: activeVault.vaultId,
        itemId: record.itemId,
        keyVersion: activeVault.keyVersion,
        clientRevision: nextRevision,
        plaintext: nextPlaintext,
        encryptionCount,
      });
      const reqVer = recordRequiresReaderVersion(nextPlaintext);
      if (!vaultActive()) return { state: "locked" };
      try {
        await commitRecordMutation(recordVault, {
          kind: "upsert",
          records: [
            {
              ownerKey: ownerStorageKey(activeVault.owner),
              itemId: record.itemId,
              revision: nextRevision,
              keyVersion: activeVault.keyVersion,
              updatedAt: now,
              ciphertextBytes: envelope.ciphertext.length,
              envelope,
              ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
            },
          ],
          editToken: record.envelope.nonce,
          attachmentIds: nextPlaintext.attachments!.map(
            (att) => att.attachmentId,
          ),
          attachmentBlob: {
            vaultId: activeVault.vaultId,
            attachmentId: encrypted.ref.attachmentId,
            ciphertextBytes: encrypted.ref.ciphertextBytes,
            ciphertextSha256: encrypted.ref.ciphertextSha256,
            bytes: encrypted.encryptedBytes,
            cloudCommitted: false,
            updatedAt: now,
          },
        });
      } catch (error) {
        if (cloud && accounts && cloudSessionId) {
          await accounts
            .withVaultApi(cloudSessionId, (api) =>
              api.deleteAttachment({
                vaultId: activeVault.vaultId,
                attachmentId: encrypted.ref.attachmentId,
              }),
            )
            .catch(() => {});
        }
        return {
          error:
            error instanceof Error
              ? error.message
              : "Couldn’t save the attachment.",
        };
      }
      if (vaultActive()) {
        upsertCachedItem(activeVault, {
          itemId: record.itemId,
          revision: nextRevision,
          editToken: envelope.nonce,
          plaintext: nextPlaintext,
        });
        activeVault.recordEncryptionCount = encryptionCount + 1;
        resetLockTimer(true);
      }
      notifySync(true);
      let cloudSyncPending = false;
      if (cloud) {
        await flushSyncNow();
        if (vaultActive()) {
          const queue = await readSyncQueue({
            owner: activeVault.owner,
            vaultId: activeVault.vaultId,
            keyVersion: activeVault.keyVersion,
          }).catch(() => []);
          cloudSyncPending = queue.some(
            (entry) => entry.itemId === record.itemId,
          );
        }
      } else {
        scheduleSync(150);
      }
      return {
        attachmentUploaded: true,
        attachment: encrypted.ref,
        editToken: envelope.nonce,
        quota: cloudQuota ?? (await getLocalAttachmentQuota(activeVault.owner)),
        ...(cloudSyncPending ? { cloudSyncPending: true } : {}),
      };
    });
  }

  if (request.action === "download-item-attachment") {
    if (!featureFlags.fileAttachments) {
      return { error: "Encrypted attachments are disabled." };
    }
    return runExclusive(version, async () => {
      if (!vaultActive()) return { state: "locked" };
      const record = await readEncryptedRecord(
        activeVault.owner,
        request.itemId,
      );
      if (!record) return { error: "Item not found." };
      const item = await decryptStoredItem(activeVault, record);
      if (!isVaultItemRecord(item)) {
        return { error: "This record does not have attachments." };
      }
      const ref = (item.attachments ?? []).find(
        (entry) => entry.attachmentId === request.attachmentId,
      );
      if (!ref) {
        return { error: "Attachment not found on this item." };
      }

      let encryptedBytes: Uint8Array | undefined;
      const cached = await readEncryptedAttachmentBlob(
        activeVault.owner,
        ref.attachmentId,
      );
      if (cached?.bytes) {
        encryptedBytes = cached.bytes;
      } else if (
        activeVault.vaultMode === "cloud" &&
        config?.vaultApi &&
        accounts &&
        request.sessionId
      ) {
        try {
          const dl = await accounts.withVaultApi(
            request.sessionId,
            (api) =>
              api.requestAttachmentDownloadUrl({
                vaultId: activeVault.vaultId,
                attachmentId: ref.attachmentId,
              }),
            () => purgeRevokedVault(activeVault.owner),
          );
          if (!allowedPresignedOrigin(dl.downloadUrl)) {
            return { error: "Blocked untrusted attachment download origin." };
          }
          const getRes = await fetch(dl.downloadUrl, {
            method: "GET",
            credentials: "omit",
            redirect: "error",
            cache: "no-store",
            signal: AbortSignal.timeout(120_000),
          });
          if (!getRes.ok) {
            return { error: "Couldn’t download encrypted attachment." };
          }
          const declaredLen = Number(getRes.headers.get("content-length") ?? "0");
          if (
            Number.isFinite(declaredLen) &&
            declaredLen > MAX_ATTACHMENT_CIPHERTEXT_BYTES
          ) {
            await getRes.body?.cancel?.().catch(() => {});
            return {
              error: "Downloaded attachment exceeds maximum allowed size.",
            };
          }
          let fetched: Uint8Array;
          if (getRes.body && typeof getRes.body.getReader === "function") {
            const reader = getRes.body.getReader();
            const chunks: Uint8Array[] = [];
            let total = 0;
            try {
              for (;;) {
                const { done, value } = await reader.read();
                if (done) break;
                if (!value || value.byteLength === 0) continue;
                total += value.byteLength;
                if (total > MAX_ATTACHMENT_CIPHERTEXT_BYTES) {
                  await reader.cancel().catch(() => {});
                  return {
                    error: "Downloaded attachment exceeds maximum allowed size.",
                  };
                }
                chunks.push(value);
              }
            } finally {
              reader.releaseLock();
            }
            fetched = new Uint8Array(total);
            let offset = 0;
            for (const chunk of chunks) {
              fetched.set(chunk, offset);
              offset += chunk.byteLength;
            }
          } else {
            fetched = new Uint8Array(await getRes.arrayBuffer());
            if (fetched.byteLength > MAX_ATTACHMENT_CIPHERTEXT_BYTES) {
              return {
                error: "Downloaded attachment exceeds maximum allowed size.",
              };
            }
          }
          encryptedBytes = fetched;
        } catch (err) {
          return {
            error:
              err instanceof Error
                ? err.message
                : "Couldn’t download encrypted attachment.",
          };
        }
      }

      if (!encryptedBytes) {
        return {
          error:
            "Encrypted attachment file is not cached on this browser. Connect online to download it.",
        };
      }

      let plainBytes: Uint8Array<ArrayBuffer>;
      try {
        plainBytes = await decryptAttachmentBlob({ encryptedBytes, ref });
      } catch {
        if (
          cached &&
          activeVault.vaultMode === "cloud" &&
          cached.cloudCommitted
        ) {
          await deleteEncryptedAttachmentBlob(
            activeVault.owner,
            ref.attachmentId,
          ).catch(() => {});
        }
        return {
          error:
            "Attachment integrity check failed. The encrypted file could not be verified.",
        };
      }
      try {
        if (!vaultActive()) return { state: "locked" };
        if (!cached) {
          await saveEncryptedAttachmentBlob(activeVault.owner, {
            vaultId: activeVault.vaultId,
            attachmentId: ref.attachmentId,
            ciphertextBytes: ref.ciphertextBytes,
            ciphertextSha256: ref.ciphertextSha256,
            bytes: encryptedBytes,
            cloudCommitted: true,
            updatedAt: new Date().toISOString(),
          }).catch(() => {});
          if (!vaultActive()) return { state: "locked" };
        }
        const canPreviewRaster = isSafeRasterPreviewImage(
          ref.mimeType,
          plainBytes,
        );
        const base64Data = toBase64Url(plainBytes);
        resetLockTimer();
        return {
          attachmentDownloaded: {
            fileName: ref.fileName,
            mimeType: ref.mimeType,
            sizeBytes: ref.sizeBytes,
            base64Data,
            canPreviewRaster,
          },
        };
      } finally {
        plainBytes.fill(0);
      }
    });
  }

  if (request.action === "delete-item-attachment") {
    if (!featureFlags.fileAttachments) {
      return { error: "Encrypted attachments are disabled." };
    }
    return runExclusive(version, async () => {
      if (!vaultActive()) return { state: "locked" };
      const record = await readEncryptedRecord(
        activeVault.owner,
        request.itemId,
      );
      if (!record || record.envelope.nonce !== request.editToken) {
        return { error: "This item changed. Reopen it and try again." };
      }
      const previous = await decryptStoredItem(activeVault, record);
      if (!isVaultItemRecord(previous)) {
        return { error: "This record does not have attachments." };
      }
      const currentAttachments = previous.attachments ?? [];
      const remaining = currentAttachments.filter(
        (entry) => entry.attachmentId !== request.attachmentId,
      );
      if (remaining.length === currentAttachments.length) {
        return { error: "Attachment was already removed." };
      }

      const now = new Date().toISOString();
      const restPrev = { ...previous } as Record<string, unknown>;
      if (remaining.length > 0) {
        restPrev.attachments = remaining;
      } else {
        delete restPrev.attachments;
      }
      restPrev.updatedAt = now;
      const nextPlaintext = validateVaultRecordPlaintext(
        restPrev,
      ) as VaultItemPlaintext;

      const persisted = await readVault(activeVault.owner);
      const encryptionCount =
        persisted?.version === 2
          ? (persisted.recordEncryptionCount ?? 0)
          : activeVault.recordEncryptionCount;
      assertNonceBudget(encryptionCount);
      const nextRevision = record.revision + 1;
      const envelope = await encryptRecord({
        vaultKey: activeVault.key,
        owner: activeVault.owner,
        vaultId: activeVault.vaultId,
        itemId: record.itemId,
        keyVersion: activeVault.keyVersion,
        clientRevision: nextRevision,
        plaintext: nextPlaintext,
        encryptionCount,
      });
      const reqVer = recordRequiresReaderVersion(nextPlaintext);
      if (!vaultActive()) return { state: "locked" };
      await commitRecordMutation(recordVault, {
        kind: "upsert",
        records: [
          {
            ownerKey: ownerStorageKey(activeVault.owner),
            itemId: record.itemId,
            revision: nextRevision,
            keyVersion: activeVault.keyVersion,
            updatedAt: now,
            ciphertextBytes: envelope.ciphertext.length,
            envelope,
            ...(reqVer === 2 ? { requiredReaderVersion: 2 as const } : {}),
          },
        ],
        editToken: record.envelope.nonce,
        attachmentIds: remaining.map((att) => att.attachmentId),
        removedAttachmentIds: [request.attachmentId],
      });
      if (vaultActive()) {
        upsertCachedItem(activeVault, {
          itemId: record.itemId,
          revision: nextRevision,
          editToken: envelope.nonce,
          plaintext: nextPlaintext,
        });
        activeVault.recordEncryptionCount = encryptionCount + 1;
        resetLockTimer(true);
      }
      notifySync(true);
      scheduleSync(150);
      const quota = await getLocalAttachmentQuota(activeVault.owner);
      return {
        attachmentDeleted: true,
        editToken: envelope.nonce,
        quota,
      };
    });
  }

  return null;
}
