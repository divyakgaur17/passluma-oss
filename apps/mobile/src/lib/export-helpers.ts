import { File, Paths } from "expo-file-system";
import { Platform, Share } from "react-native";

function escapePdfText(text: string): string {
  return text
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(")
    .replace(/\)/g, "\\)");
}

/**
 * Generates a compact, standards-compliant PDF 1.4 printable Recovery Key sheet
 * with zero external dependencies.
 */
export function buildRecoveryKeyPdf(
  email: string,
  recoveryKey: string,
  generatedAtIso: string = new Date().toISOString().slice(0, 10),
): Uint8Array {
  const lines = [
    { size: 22, y: 740, bold: true, text: "PassLuma Account Recovery Key" },
    {
      size: 11,
      y: 712,
      bold: false,
      text: `Account: ${email || "PassLuma Account"}   |   Generated: ${generatedAtIso}`,
    },
    {
      size: 11,
      y: 676,
      bold: false,
      text: "Keep this document in a safe place (offline safe or printed copy).",
    },
    {
      size: 11,
      y: 658,
      bold: false,
      text: "Anyone with this key and access to your email can reset your Master Password.",
    },
    { size: 12, y: 618, bold: true, text: "YOUR RECOVERY KEY" },
    { size: 15, y: 590, bold: true, text: recoveryKey },
    {
      size: 10,
      y: 540,
      bold: false,
      text: "To recover your account: open PassLuma, tap 'Forgot your password?', and enter this key.",
    },
  ];

  const streamOps = [
    "BT",
    ...lines.map(
      (l) =>
        `${l.bold ? "/F2" : "/F1"} ${l.size} Tf 1 0 0 1 54 ${l.y} Tm (${escapePdfText(l.text)}) Tj`,
    ),
    "ET",
  ].join("\n");

  const objects: string[] = [
    "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
    "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
    "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R /F2 5 0 R >> >> /Contents 6 0 R >>\nendobj\n",
    "4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    "5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>\nendobj\n",
    `6 0 obj\n<< /Length ${streamOps.length} >>\nstream\n${streamOps}\nendstream\nendobj\n`,
  ];

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  for (const obj of objects) {
    offsets.push(pdf.length);
    pdf += obj;
  }
  const xrefStart = pdf.length;
  pdf += `xref\n0 ${objects.length + 1}\n`;
  pdf += "0000000000 65535 f \n";
  for (let i = 1; i < offsets.length; i += 1) {
    pdf += `${String(offsets[i]).padStart(10, "0")} 00000 n \n`;
  }
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefStart}\n%%EOF\n`;

  const bytes = new Uint8Array(pdf.length);
  for (let i = 0; i < pdf.length; i += 1) {
    bytes[i] = pdf.charCodeAt(i) & 0xff;
  }
  return bytes;
}

/**
 * Writes an exported file into temporary cache and hands it off to the native OS
 * Share / Save sheet (iOS Share Sheet or Android file preview/share).
 */
export async function shareExportedFile(
  filename: string,
  content: string | Uint8Array,
): Promise<void> {
  const safeName = `platt_export_${filename.replace(/[^A-Za-z0-9._-]/g, "_")}`;
  const out = new File(Paths.cache, safeName);
  out.write(content);
  if (Platform.OS === "ios") {
    await Share.share({
      title: filename,
      url: out.uri,
    });
  } else {
    // On Android, Share.share does not attach file URIs cleanly; preview/save via File.preview
    await out.preview();
  }
}
