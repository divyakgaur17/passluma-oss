import type { Message } from "@aws-sdk/client-sesv2";
import { EMAIL_LOGO_BASE64 } from "./email-logo.js";

const logoId = "passluma-logo";
const supportUrl = "https://passluma.com/support.html";

export function escapeHtml(value: string) {
  return value.replace(
    /[&<>"']/g,
    (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
        c
      ]!,
  );
}

export function emailHtml(title: string, content: string) {
  return `<!doctype html>
<html lang="en"><body style="margin:0;background:#edf4f0;color:#14271f;font-family:Arial,sans-serif">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:#edf4f0">
<tr><td align="center" style="padding:24px 12px">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:560px;background:#fff;border-radius:14px">
<tr><td align="center" style="padding:28px 24px;border-bottom:1px solid #e2ede7">
<table role="presentation" cellspacing="0" cellpadding="0"><tr>
<td><img src="cid:${logoId}" width="40" height="40" alt="" style="display:block"></td>
<td style="padding-left:8px;color:#14271f;font-size:26px;font-weight:bold">PassLuma</td>
</tr></table>
</td></tr>
<tr><td style="padding:28px 28px 20px;font-size:16px;line-height:1.55">
<h1 style="margin:0 0 16px;font-size:25px;line-height:1.25">${escapeHtml(title)}</h1>
${content}
</td></tr>
<tr><td style="padding:18px 28px 24px;background:#f7faf8;border-top:1px solid #e2ede7;color:#40554a;font-size:13px;line-height:1.55">
PassLuma will never ask you to email your verification code, master password or recovery key.
<p style="margin:10px 0 0"><a style="color:#076244" href="${supportUrl}">PassLuma Support</a></p>
</td></tr>
</table></td></tr></table></body></html>`;
}

export function emailContent(message: {
  title: string;
  text: string;
  html: string;
}): Message {
  return {
    Subject: { Data: message.title, Charset: "UTF-8" },
    Body: {
      Text: {
        Data: `${message.text}\n\nPassLuma Support: ${supportUrl}`,
        Charset: "UTF-8",
      },
      Html: { Data: message.html, Charset: "UTF-8" },
    },
    Attachments: [
      {
        FileName: "passluma.png",
        ContentType: "image/png",
        ContentId: logoId,
        ContentDisposition: "INLINE",
        ContentTransferEncoding: "BASE64",
        RawContent: Buffer.from(EMAIL_LOGO_BASE64, "base64"),
      },
    ],
  };
}
