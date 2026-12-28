import {
  AdminGetUserCommand,
  CognitoIdentityProviderClient,
} from "@aws-sdk/client-cognito-identity-provider";
import { SendEmailCommand, SESv2Client } from "@aws-sdk/client-sesv2";
import { deviceActivity } from "./device-activity.js";
import { emailContent, emailHtml, escapeHtml } from "./email-template.js";
import type { GatewayEvent } from "./gateway.js";

const cognito = new CognitoIdentityProviderClient({});
const ses = new SESv2Client({ maxAttempts: 1 });

// Registration has already committed. A notification failure must not undo it.
export async function sendBrowserSecurityEmail(
  event: GatewayEvent,
  subject: string,
  recovered: boolean,
) {
  const sender = process.env.SECURITY_EMAIL_FROM;
  const pool = process.env.USER_POOL_ID;
  if (!sender || !pool) return;
  try {
    const user = await cognito.send(
      new AdminGetUserCommand({ UserPoolId: pool, Username: subject }),
      { abortSignal: AbortSignal.timeout(1500) },
    );
    const attrs = user.UserAttributes ?? [];
    const email = attrs.find((a) => a.Name === "email")?.Value;
    if (
      user.Enabled === false ||
      !email ||
      attrs.find((a) => a.Name === "email_verified")?.Value !== "true"
    )
      return;
    const activity = deviceActivity(event, Math.floor(Date.now() / 1000));
    const title = recovered
      ? "Your PassLuma vault was recovered"
      : "A new browser can access your PassLuma vault";
    const details = `IP address: ${activity.lastSessionIp?.S ?? "Unavailable"}\nPlatform: ${activity.devicePlatform.S}\nTime: ${activity.lastSessionAt.S} (UTC)`;
    const advice =
      "If this was you, no action is needed. If you don’t recognize this activity, open PassLuma on a trusted browser and revoke the unfamiliar browser in Settings → Account & devices.";
    await ses.send(
      new SendEmailCommand({
        FromEmailAddress: sender,
        ConfigurationSetName: process.env.SES_CONFIGURATION_SET || undefined,
        Destination: { ToAddresses: [email] },
        Content: {
          Simple: emailContent({
            title,
            text: `${title}\n\n${details}\n\n${advice}`,
            html: emailHtml(
              title,
              `<p style="padding:16px;background:#e6f5ed;border-radius:8px">${escapeHtml(details).replaceAll("\n", "<br>")}</p><p>${escapeHtml(advice)}</p>`,
            ),
          }),
        },
      }),
      { abortSignal: AbortSignal.timeout(1500) },
    );
  } catch (error) {
    console.error(
      JSON.stringify({
        event: "security_email_failed",
        errorName: error instanceof Error ? error.name : "unknown",
      }),
    );
  }
}
