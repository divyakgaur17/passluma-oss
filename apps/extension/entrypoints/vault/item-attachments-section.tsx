import { useActionToast } from "../../components/action-toast";
import { useEffect, useId, useRef, useState, type RefObject } from "react";
import {
  Download,
  Eye,
  FileKey2,
  FileText,
  Image as ImageIcon,
  Paperclip,
  Trash2,
} from "lucide-react";
import {
  fromBase64Url,
  MAX_ATTACHMENT_PLAINTEXT_BYTES,
  MAX_ITEM_ATTACHMENTS,
  toBase64Url,
  toExactBytes,
  type VaultAttachmentRefV1,
} from "@passluma/crypto";
import { Button, ModalDialog } from "@passluma/ui";
import { requestVault, type VaultRequest, type VaultResult } from "../../lib/vault-messages";
import { downloadBlobFile } from "./vault-shared";
import type { AttachmentQuotaSummary } from "../../lib/vault-store";

function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function triggerSafeBinaryDownload(bytes: Uint8Array, fileName: string): void {
  // Force application/octet-stream and download attribute; NEVER navigate or frame in extension origin.
  const blob = new Blob([toExactBytes(bytes)], {
    type: "application/octet-stream",
  });
  downloadBlobFile(blob, fileName || "attachment.bin");
}

async function transcodeSafeRasterPreview(
  bytes: Uint8Array,
  mimeType: string,
): Promise<string> {
  // Decode raster bitmap and re-encode to clean PNG via off-DOM canvas to strip metadata/polyglots.
  const blob = new Blob([toExactBytes(bytes)], { type: mimeType });
  const bitmap = await createImageBitmap(blob);
  try {
    const maxDim = 1600;
    const scale = Math.min(1, maxDim / Math.max(bitmap.width, bitmap.height, 1));
    const width = Math.max(1, Math.round(bitmap.width * scale));
    const height = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("Canvas unavailable");
    ctx.drawImage(bitmap, 0, 0, width, height);
    return canvas.toDataURL("image/png");
  } finally {
    bitmap.close();
  }
}

function attachmentIcon(mimeType: string) {
  if (
    mimeType === "image/png" ||
    mimeType === "image/jpeg" ||
    mimeType === "image/webp"
  ) {
    return ImageIcon;
  }
  if (
    mimeType.includes("pem") ||
    mimeType.includes("pkcs") ||
    mimeType.includes("x509")
  ) {
    return FileKey2;
  }
  return FileText;
}

async function requestVaultWithBusyRetry(
  payload: VaultRequest,
): Promise<VaultResult> {
  let res = await requestVault(payload);
  // A background sync or list refresh can briefly hold the vault lock; retry before surfacing an error.
  for (const delay of [50, 100, 200, 400, 800]) {
    if (!("busy" in res) || !res.busy) break;
    await new Promise((resolve) => setTimeout(resolve, delay));
    res = await requestVault(payload);
  }
  return res;
}

export async function uploadPendingAttachments(
  itemId: string,
  initialEditToken: string,
  files: readonly File[],
  sessionId?: string,
): Promise<{ uploaded: number; failed: number }> {
  let editToken = initialEditToken;
  let uploaded = 0;
  let failed = 0;
  for (const file of files) {
    try {
      const buffer = await file.arrayBuffer();
      const rawBytes = new Uint8Array(buffer);
      let base64Data = "";
      try {
        base64Data = toBase64Url(rawBytes);
      } finally {
        rawBytes.fill(0);
      }
      const res = await requestVaultWithBusyRetry({
        action: "upload-item-attachment",
        itemId,
        editToken,
        fileName: file.name,
        mimeType: file.type || "application/octet-stream",
        base64Data,
        ...(sessionId ? { sessionId } : {}),
      });
      if ("attachmentUploaded" in res) {
        editToken = res.editToken;
        uploaded += 1;
      } else {
        failed += 1;
      }
    } catch {
      failed += 1;
    }
  }
  return { uploaded, failed };
}

export function ItemAttachmentsSection({
  itemId,
  editToken,
  attachments = [],
  pendingFiles = [],
  onAddPendingFile,
  onRemovePendingFile,
  sessionId,
  disabled = false,
  fileInputRef: externalFileInputRef,
  onUploadingChange,
  onChanged,
}: {
  itemId?: string | undefined;
  editToken?: string | undefined;
  attachments?: readonly VaultAttachmentRefV1[] | undefined;
  pendingFiles?: readonly File[] | undefined;
  onAddPendingFile?: ((file: File) => void) | undefined;
  onRemovePendingFile?: ((index: number) => void) | undefined;
  sessionId?: string | undefined;
  disabled?: boolean;
  fileInputRef?: RefObject<HTMLInputElement | null> | undefined;
  onUploadingChange?: ((uploading: boolean) => void) | undefined;
  onChanged: () => Promise<void> | void;
}) {
  const inputId = useId();
  const internalFileInputRef = useRef<HTMLInputElement>(null);
  const fileInputRef = externalFileInputRef ?? internalFileInputRef;
  const [quota, setQuota] = useState<AttachmentQuotaSummary | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [uploading, setUploading] = useState(false);
  const showError = useActionToast("error");
  const showNotice = useActionToast();
  const [confirmDelete, setConfirmDelete] =
    useState<VaultAttachmentRefV1 | null>(null);
  const [rasterPreview, setRasterPreview] = useState<{
    fileName: string;
    dataUrl: string;
  } | null>(null);

  useEffect(() => {
    onUploadingChange?.(uploading);
  }, [uploading, onUploadingChange]);

  useEffect(() => {
    if (!itemId) return;
    let active = true;
    void requestVault({
      action: "attachment-quota",
      ...(sessionId ? { sessionId } : {}),
    })
      .then((res) => {
        if (active && "attachmentQuota" in res) {
          setQuota(res.attachmentQuota);
        }
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [itemId, sessionId, attachments.length]);

  const busy = disabled || uploading || busyId !== null;
  const totalCount = attachments.length + pendingFiles.length;
  const atLimit = totalCount >= MAX_ITEM_ATTACHMENTS;

  async function handleFileSelect(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    if (file.size < 1) {
      showError("Cannot attach an empty file.");
      return;
    }
    if (file.size > MAX_ATTACHMENT_PLAINTEXT_BYTES) {
      showError("File exceeds the 10 MB per-attachment limit.");
      return;
    }
    if (!itemId || !editToken) {
      if (onAddPendingFile) {
        onAddPendingFile(file);
        showNotice(`Added "${file.name}". It will be encrypted when you save.`);
      } else {
        showError("Save this item first to attach files.");
      }
      return;
    }

    setUploading(true);
    try {
      const buffer = await file.arrayBuffer();
      const rawBytes = new Uint8Array(buffer);
      let base64Data = "";
      try {
        base64Data = toBase64Url(rawBytes);
      } finally {
        rawBytes.fill(0);
      }
      const res = await requestVaultWithBusyRetry({
        action: "upload-item-attachment",
        itemId,
        editToken,
        fileName: file.name,
        mimeType: file.type || "application/octet-stream",
        base64Data,
        ...(sessionId ? { sessionId } : {}),
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      if ("attachmentUploaded" in res) {
        setQuota(res.quota);
        showNotice(
          res.cloudSyncPending
            ? `Encrypted and attached "${res.attachment.fileName}". Waiting for cloud sync.`
            : `Encrypted and attached "${res.attachment.fileName}".`,
        );
        await onChanged();
      }
    } catch {
      showError("Couldn’t encrypt and attach this file.");
    } finally {
      setUploading(false);
    }
  }

  async function handleDownloadOrPreview(
    att: VaultAttachmentRefV1,
    mode: "download" | "preview",
  ) {
    if (!itemId) return;
    setBusyId(att.attachmentId);

    try {
      const res = await requestVaultWithBusyRetry({
        action: "download-item-attachment",
        itemId,
        attachmentId: att.attachmentId,
        ...(sessionId ? { sessionId } : {}),
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      if (!("attachmentDownloaded" in res)) {
        showError("Couldn’t decrypt attachment.");
        return;
      }
      const { fileName, mimeType, base64Data, canPreviewRaster } =
        res.attachmentDownloaded;
      const bytes = fromBase64Url(base64Data);
      try {
        if (mode === "preview") {
          if (!canPreviewRaster) {
            showError(
              "Active documents are never rendered inside PassLuma. Download the file to view it safely.",
            );
            return;
          }
          const dataUrl = await transcodeSafeRasterPreview(bytes, mimeType);
          setRasterPreview({ fileName, dataUrl });
        } else {
          triggerSafeBinaryDownload(bytes, fileName);
          showNotice(`Saved decrypted copy of "${fileName}".`);
        }
      } finally {
        bytes.fill(0);
      }
    } catch {
      showError("Couldn’t decrypt attachment.");
    } finally {
      setBusyId(null);
    }
  }

  async function handleConfirmDelete() {
    if (!confirmDelete || !itemId || !editToken) return;
    const target = confirmDelete;
    setBusyId(target.attachmentId);

    try {
      const res = await requestVaultWithBusyRetry({
        action: "delete-item-attachment",
        itemId,
        editToken,
        attachmentId: target.attachmentId,
        ...(sessionId ? { sessionId } : {}),
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      if ("attachmentDeleted" in res) {
        setQuota(res.quota);
        setConfirmDelete(null);
        showNotice(`Removed "${target.fileName}".`);
        await onChanged();
      }
    } catch {
      showError("Couldn’t delete attachment.");
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section
      aria-label="List of attached files"
      className="vault-drawer-section space-y-4"
    >
      <div className="flex items-center justify-between gap-2">
        <h3 className="m-0 text-base font-medium text-heading">
          List of attached files
        </h3>
        {totalCount > 0 && (
          <span className="text-xs text-muted tabular-nums">
            {totalCount}/{MAX_ITEM_ATTACHMENTS}
            {quota
              ? ` · ${formatFileSize(quota.usedBytes)} / ${formatFileSize(quota.quotaBytes)}`
              : ""}
          </span>
        )}
      </div>

      <input
        ref={fileInputRef}
        id={inputId}
        type="file"
        className="sr-only"
        disabled={busy || atLimit}
        onChange={(e) => void handleFileSelect(e)}
      />

      {totalCount === 0 ? (
        <div className="flex flex-col items-center justify-center gap-3 py-8 text-center">
          <span
            className="grid size-12 place-items-center rounded-xl border border-border-subtle bg-surface-elevated text-icon-secondary"
            aria-hidden="true"
          >
            <Paperclip className="size-5" />
          </span>
          <p className="m-0 text-sm text-fg">
            Get started by uploading a file to this item.
          </p>
        </div>
      ) : (
        <ul className="m-0 list-none space-y-2 p-0">
          {pendingFiles.map((file, idx) => {
            const Icon = attachmentIcon(file.type || "application/octet-stream");
            return (
              <li
                key={`pending-${idx}-${file.name}`}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border-subtle bg-surface px-3 py-2"
              >
                <div className="flex min-w-0 flex-1 items-center gap-2.5">
                  <span
                    className="grid size-8 shrink-0 place-items-center rounded-[8px] border border-[var(--item-icon-border)] bg-item-icon-outer"
                    aria-hidden="true"
                  >
                    <span className="grid size-5 place-items-center rounded-[5px] bg-item-icon-inner text-item-icon-fg">
                      <Icon className="size-3" />
                    </span>
                  </span>
                  <div className="min-w-0 flex-1">
                    <p
                      className="m-0 truncate text-sm font-medium text-fg"
                      title={file.name}
                    >
                      {file.name}
                    </p>
                    <p className="m-0 text-xs text-muted">
                      {formatFileSize(file.size)} · Ready to upload on save
                    </p>
                  </div>
                </div>
                {onRemovePendingFile && (
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="text-danger-text"
                    aria-label={`Remove ${file.name}`}
                    disabled={busy}
                    onClick={() => onRemovePendingFile(idx)}
                  >
                    <Trash2 className="size-4" aria-hidden="true" />
                  </Button>
                )}
              </li>
            );
          })}
          {attachments.map((att) => {
            const Icon = attachmentIcon(att.mimeType);
            const isRasterCandidate =
              att.mimeType === "image/png" ||
              att.mimeType === "image/jpeg" ||
              att.mimeType === "image/webp";
            const rowBusy = busyId === att.attachmentId;
            return (
              <li
                key={att.attachmentId}
                className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border-subtle bg-surface px-3 py-2"
              >
                <div className="flex min-w-0 flex-1 items-center gap-2.5">
                  <span
                    className="grid size-8 shrink-0 place-items-center rounded-[8px] border border-[var(--item-icon-border)] bg-item-icon-outer"
                    aria-hidden="true"
                  >
                    <span className="grid size-5 place-items-center rounded-[5px] bg-item-icon-inner text-item-icon-fg">
                      <Icon className="size-3" />
                    </span>
                  </span>
                  <div className="min-w-0 flex-1">
                    <p
                      className="m-0 truncate text-sm font-medium text-fg"
                      title={att.fileName}
                    >
                      {att.fileName}
                    </p>
                    <p className="m-0 text-xs text-muted">
                      {formatFileSize(att.sizeBytes)} ·{" "}
                      {new Date(att.createdAt).toLocaleDateString()}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-1">
                  {isRasterCandidate && (
                    <Button
                      type="button"
                      size="icon"
                      variant="ghost"
                      aria-label={`Preview ${att.fileName}`}
                      disabled={busy}
                      onClick={() =>
                        void handleDownloadOrPreview(att, "preview")
                      }
                    >
                      <Eye className="size-4" aria-hidden="true" />
                    </Button>
                  )}
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    aria-label={`Download ${att.fileName}`}
                    disabled={busy}
                    onClick={() =>
                      void handleDownloadOrPreview(att, "download")
                    }
                  >
                    <Download className="size-4" aria-hidden="true" />
                  </Button>
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="text-danger-text"
                    aria-label={`Delete ${att.fileName}`}
                    disabled={busy}
                    onClick={() => setConfirmDelete(att)}
                  >
                    <Trash2 className="size-4" aria-hidden="true" />
                  </Button>
                  {rowBusy && (
                    <span className="sr-only" role="status">
                      Processing {att.fileName}
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}

      <ModalDialog
        open={Boolean(confirmDelete)}
        onClose={() => {
          if (!busyId) setConfirmDelete(null);
        }}
        dismissible={!busyId}
        title="Delete encrypted attachment?"
        description={
          confirmDelete
            ? `Permanently delete "${confirmDelete.fileName}" from this item and reclaim its encrypted storage?`
            : undefined
        }
      >
        <div className="flex justify-end gap-2 pt-2">
          <Button
            type="button"
            variant="neutral"
            autoFocus
            disabled={Boolean(busyId)}
            onClick={() => setConfirmDelete(null)}
          >
            Cancel
          </Button>
          <Button
            type="button"
            variant="destructive"
            disabled={Boolean(busyId)}
            onClick={() => void handleConfirmDelete()}
          >
            {busyId ? "Deleting…" : "Delete attachment"}
          </Button>
        </div>
      </ModalDialog>

      <ModalDialog
        open={Boolean(rasterPreview)}
        onClose={() => setRasterPreview(null)}
        title={rasterPreview?.fileName ?? "Image preview"}
        description="Safe raster bitmap preview (re-encoded locally without active content)."
        className="w-[min(42rem,calc(100vw-2rem))]"
      >
        {rasterPreview && (
          <div className="space-y-3">
            <div className="grid max-h-[65dvh] place-items-center overflow-auto rounded-md border border-border-subtle bg-bg p-2">
              <img
                src={rasterPreview.dataUrl}
                alt={rasterPreview.fileName}
                className="max-h-[60dvh] max-w-full rounded object-contain"
              />
            </div>
            <div className="flex justify-end">
              <Button
                type="button"
                variant="neutral"
                onClick={() => setRasterPreview(null)}
              >
                Close
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </section>
  );
}
