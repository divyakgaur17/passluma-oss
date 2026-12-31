import {
  MAX_ATTACHMENT_PLAINTEXT_BYTES,
  MAX_ITEM_ATTACHMENTS,
  decryptAttachmentBlob,
  encryptAttachmentBlob,
  normalizeAttachmentMimeType,
  sanitizeAttachmentFileName,
  type VaultAttachmentRefV1,
} from "@passluma/crypto";
import type { DesktopApiClient } from "./api-client";
import { saveFileBytes } from "./native-bridge";
import type { DesktopVaultEntry, UnlockedDesktopVault } from "./vault-service";

export function formatAttachmentSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  if (bytes >= 1024) {
    return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  }
  return `${bytes} B`;
}

export async function uploadDesktopAttachment(params: {
  client: DesktopApiClient;
  vault: UnlockedDesktopVault;
  entry: DesktopVaultEntry;
  file: File;
  fetchFn?: typeof fetch;
}): Promise<VaultAttachmentRefV1> {
  const existing = params.entry.item.attachments ?? [];
  if (existing.length >= MAX_ITEM_ATTACHMENTS) {
    throw new Error(
      `Up to ${MAX_ITEM_ATTACHMENTS} attachments are allowed per item.`,
    );
  }
  if (params.file.size < 1) {
    throw new Error("Cannot attach an empty file.");
  }
  if (params.file.size > MAX_ATTACHMENT_PLAINTEXT_BYTES) {
    throw new Error("File exceeds the 10 MB per-file size limit.");
  }

  const plaintextBytes = new Uint8Array(await params.file.arrayBuffer());
  const fileName = sanitizeAttachmentFileName(
    params.file.name || "attachment.bin",
  );
  const mimeType = normalizeAttachmentMimeType(params.file.type);
  const encrypted = await encryptAttachmentBlob({
    plaintextBytes,
    fileName,
    mimeType,
  });

  const upload = await params.client.requestAttachmentUploadUrl(
    {
      vaultId: params.vault.vaultId,
      attachmentId: encrypted.ref.attachmentId,
      itemId: params.entry.id,
      ciphertextBytes: encrypted.ref.ciphertextBytes,
      ciphertextSha256: encrypted.ref.ciphertextSha256,
    },
    `attup_${crypto.randomUUID()}`,
  );

  const headers: Record<string, string> = {
    "Content-Type": "application/octet-stream",
  };
  if (upload.checksumSha256Base64) {
    headers["x-amz-checksum-sha256"] = upload.checksumSha256Base64;
  }

  const putBytes = new Uint8Array(encrypted.encryptedBytes.byteLength);
  putBytes.set(encrypted.encryptedBytes);
  const putRes = await (params.fetchFn ?? fetch)(upload.uploadUrl, {
    method: "PUT",
    headers,
    body: putBytes,
    redirect: "error",
  });
  if (!putRes.ok) {
    throw new Error("Failed to upload encrypted attachment.");
  }

  await params.client.completeAttachmentUpload(
    {
      vaultId: params.vault.vaultId,
      attachmentId: encrypted.ref.attachmentId,
    },
    `attcmp_${crypto.randomUUID()}`,
  );

  return encrypted.ref;
}

export async function downloadAndSaveDesktopAttachment(params: {
  client: DesktopApiClient;
  vault: UnlockedDesktopVault;
  ref: VaultAttachmentRefV1;
  fetchFn?: typeof fetch;
}): Promise<boolean> {
  const dl = await params.client.requestAttachmentDownloadUrl({
    vaultId: params.vault.vaultId,
    attachmentId: params.ref.attachmentId,
  });
  const res = await (params.fetchFn ?? fetch)(dl.downloadUrl, {
    method: "GET",
    redirect: "error",
    cache: "no-store",
  });
  if (!res.ok) {
    throw new Error("Failed to download encrypted attachment.");
  }
  const encryptedBytes = new Uint8Array(await res.arrayBuffer());
  const plainBytes = await decryptAttachmentBlob({
    encryptedBytes,
    ref: params.ref,
  });
  try {
    return await saveFileBytes(
      plainBytes,
      sanitizeAttachmentFileName(params.ref.fileName),
    );
  } finally {
    plainBytes.fill(0);
  }
}
