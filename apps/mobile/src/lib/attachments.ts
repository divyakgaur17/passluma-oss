import {
  MAX_ATTACHMENT_PLAINTEXT_BYTES,
  normalizeAttachmentMimeType,
  sanitizeAttachmentFileName,
  type VaultAttachmentRefV1,
} from "@passluma/crypto";
import { File, Paths } from "expo-file-system";

export type PickedAttachmentFile = {
  bytes: Uint8Array;
  fileName: string;
  mimeType: string;
};

const previewTempFiles = new Set<File>();

/**
 * Opens the native phone file picker and reads the selected file bytes,
 * enforcing the 10 MiB per-file limit before loading into memory.
 */
async function readPickedFile(
  file: File,
  fallbackMimeType?: string,
): Promise<PickedAttachmentFile> {
  const info = file.info();
  if (
    typeof info.size === "number" &&
    info.size > MAX_ATTACHMENT_PLAINTEXT_BYTES
  ) {
    throw new Error("Selected file exceeds the 10 MB per-file size limit.");
  }
  const bytes = await file.bytes();
  if (bytes.byteLength < 1) {
    throw new Error("Cannot attach an empty file.");
  }
  if (bytes.byteLength > MAX_ATTACHMENT_PLAINTEXT_BYTES) {
    throw new Error("Selected file exceeds the 10 MB per-file size limit.");
  }
  const rawName =
    file.name ||
    decodeURIComponent(file.uri.split("/").pop() || "attachment.bin");
  return {
    bytes,
    fileName: sanitizeAttachmentFileName(rawName),
    mimeType: normalizeAttachmentMimeType(file.type || fallbackMimeType),
  };
}

export async function pickPhoneFileForAttachment(): Promise<PickedAttachmentFile | null> {
  const picked = await File.pickFileAsync({ multipleFiles: false });
  if (picked.canceled || !picked.result) {
    return null;
  }
  return readPickedFile(picked.result);
}

export async function pickPhonePhotoForAttachment(): Promise<PickedAttachmentFile | null> {
  const picked = await File.pickFileAsync({
    multipleFiles: false,
    mimeTypes: "image/*",
  });
  if (picked.canceled || !picked.result) {
    return null;
  }
  return readPickedFile(picked.result, "image/jpeg");
}

export async function readCameraPhotoForAttachment(
  uri: string,
  kind: "photo" | "scan" = "photo",
): Promise<PickedAttachmentFile> {
  const file = new File(uri);
  const picked = await readPickedFile(file, "image/jpeg");
  const stamp = new Date()
    .toISOString()
    .replace(/[-:T]/g, "")
    .slice(0, 14);
  const fileName = sanitizeAttachmentFileName(
    kind === "scan" ? `scan_${stamp}.jpeg` : `file_${stamp}.jpeg`,
  );
  return {
    ...picked,
    fileName,
    mimeType: "image/jpeg",
  };
}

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

export function formatAttachmentUploadDate(iso?: string): string {
  const ts = iso ? Date.parse(iso) : NaN;
  if (!Number.isFinite(ts)) return "Uploaded recently";
  const d = new Date(ts);
  const months = [
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
  ];
  const day = d.getDate();
  const month = months[d.getMonth()] ?? "";
  const year = d.getFullYear();
  let hours = d.getHours();
  const minutes = String(d.getMinutes()).padStart(2, "0");
  const ampm = hours >= 12 ? "PM" : "AM";
  hours = hours % 12 || 12;
  return `Uploaded ${day} ${month} ${year} at ${hours}:${minutes} ${ampm}`;
}

/**
 * Writes a decrypted attachment into the app's private cache directory and opens
 * the OS previewer (Quick Look on iOS, ACTION_VIEW on Android). All temp preview
 * files are purged immediately on vault lock or device wipe.
 */
export async function previewDecryptedAttachment(
  plainBytes: Uint8Array,
  ref: VaultAttachmentRefV1,
): Promise<void> {
  const safeName = sanitizeAttachmentFileName(ref.fileName);
  const tempFile = new File(Paths.cache, `platt_${ref.attachmentId}_${safeName}`);
  await tempFile.write(plainBytes);
  previewTempFiles.add(tempFile);
  await File.preview(tempFile, {
    title: safeName,
    mimeType: ref.mimeType,
  });
}

/**
 * Purges all temporary decrypted attachment previews and plaintext exports
 * from the app cache (INV-02 / INV-04 / SEC-35).
 */
export function purgeDecryptedAttachmentPreviews(): void {
  for (const file of previewTempFiles) {
    try {
      if (file.exists) file.delete();
    } catch {
      // Best-effort cleanup
    }
  }
  previewTempFiles.clear();
  try {
    for (const child of Paths.cache.list()) {
      if (!(child instanceof File)) continue;
      const lower = child.name.toLowerCase();
      if (
        lower.startsWith("platt_") ||
        lower.startsWith("passluma-export-") ||
        lower.startsWith("passluma-recovery-") ||
        lower.endsWith(".csv") ||
        lower.endsWith(".pdf") ||
        lower.endsWith(".zip")
      ) {
        try {
          child.delete();
        } catch {
          // Ignore
        }
      }
    }
  } catch {
    // Ignore
  }
}
