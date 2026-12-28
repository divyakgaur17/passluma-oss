import { SendEmailCommand, SESv2Client } from "@aws-sdk/client-sesv2";
import { emailContent, emailHtml, escapeHtml } from "./email-template.js";

const ses = new SESv2Client({ maxAttempts: 1 });

export function buildShareAccessUrl(params: {
  shareId: string;
  recipientEmail: string;
}): string {
  const base =
    process.env.PASSLUMA_WEB_ORIGIN?.trim().replace(/\/+$/, "") ||
    "https://passluma.com";
  const query = new URLSearchParams({
    shareId: params.shareId,
    email: params.recipientEmail,
  });
  return `${base}/shared?${query.toString()}`;
}

/**
 * Best-effort SES notification sent from PassLuma's verified passluma.com
 * sender address whenever a user shares an item. Strictly zero-knowledge:
 * never accepts or transmits item titles, passwords, or decryption/claim secrets.
 */
export async function sendShareInviteEmail(params: {
  senderEmail: string;
  recipientEmail: string;
  shareId: string;
  itemType?: "login" | "note";
  sesClient?: Pick<SESv2Client, "send">;
}): Promise<void> {
  const sender = process.env.SECURITY_EMAIL_FROM?.trim();
  if (!sender) return;

  const accessUrl = buildShareAccessUrl({
    shareId: params.shareId,
    recipientEmail: params.recipientEmail,
  });
  const isNote = params.itemType === "note";
  const subject = isNote
    ? `${params.senderEmail} sent you a secure note`
    : `${params.senderEmail} sent you a password`;
  const kindLabel = isNote ? "Secure Note" : "Login";
  const safeItemLabel = isNote
    ? "Encrypted secure note"
    : params.itemType === "login"
      ? "Encrypted login"
      : "Shared vault item";

  const text = [
    `${params.senderEmail} shared the following item with you in PassLuma:`,
    "",
    `${kindLabel} ${safeItemLabel}`,
    "",
    `Get access now: ${accessUrl}`,
    "",
    "If you already have a PassLuma account, open the link to accept and access this item directly. If you're new to PassLuma, install the PassLuma browser extension or mobile app, create an account with this email address, and click Accept.",
    "",
    "To learn more about sharing passwords securely with PassLuma, visit https://passluma.com/security",
  ].join("\n");

  const html = emailHtml(
    subject,
    `<p style="margin:0 0 18px"><strong>${escapeHtml(params.senderEmail)}</strong> shared the following item with you in PassLuma:</p>
<div style="padding:16px 18px;background:#f2f7f5;border:1px solid #d9e8e2;border-radius:10px;margin:0 0 22px">
  <div style="font-size:13px;color:#40554a;margin-bottom:4px"><strong>${escapeHtml(kindLabel)}</strong></div>
  <div style="font-size:16px;font-weight:600;color:#14271f;word-break:break-word">${escapeHtml(safeItemLabel)}</div>
</div>
<p style="margin:0 0 24px">
  <a href="${escapeHtml(accessUrl)}" style="display:inline-block;padding:13px 24px;background:#0e6d74;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:600;font-size:15px">Get access now</a>
</p>
<p style="margin:0;font-size:14px;color:#40554a;line-height:1.55">To learn more about sharing passwords securely with PassLuma, <a style="color:#076244" href="https://passluma.com/security">visit our website</a>.</p>`,
  );

  const client = params.sesClient ?? ses;
  try {
    await client.send(
      new SendEmailCommand({
        FromEmailAddress: sender,
        ConfigurationSetName: process.env.SES_CONFIGURATION_SET || undefined,
        Destination: { ToAddresses: [params.recipientEmail] },
        Content: {
          Simple: emailContent({
            title: subject,
            text,
            html,
          }),
        },
      }),
      { abortSignal: AbortSignal.timeout(2000) },
    );
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "share_invite_email_failed",
        errorName: error instanceof Error ? error.name : "unknown",
      }),
    );
  }
}
