import { createHash } from "node:crypto";
import {
  buildClient,
  CommitmentPolicy,
  KmsKeyringNode,
} from "@aws-crypto/client-node";
import {
  ConditionalCheckFailedException,
  DeleteItemCommand,
  DynamoDBClient,
} from "@aws-sdk/client-dynamodb";
import { SendEmailCommand, SESv2Client } from "@aws-sdk/client-sesv2";
import { emailContent, emailHtml, escapeHtml } from "./email-template.js";

const { decrypt } = buildClient(CommitmentPolicy.REQUIRE_ENCRYPT_ALLOW_DECRYPT);
const cachedKmsKeyrings = new Map<string, KmsKeyringNode>();
const ses = new SESv2Client({ maxAttempts: 1 });
const db = new DynamoDBClient({});
const allowedTriggers = new Set([
  "CustomEmailSender_SignUp",
  "CustomEmailSender_ResendCode",
  "CustomEmailSender_Authentication",
  "CustomEmailSender_AdminCreateUser",
  "CustomEmailSender_AccountTakeOverNotification",
]);
const ticketGatedTriggers = new Set([
  "CustomEmailSender_SignUp",
  "CustomEmailSender_ResendCode",
  "CustomEmailSender_Authentication",
]);
type SenderEvent = {
  userPoolId: string;
  userName?: string;
  triggerSource: string;
  request: {
    code?: string;
    userAttributes: Record<string, string | undefined>;
  };
};

export function verificationMessage(
  source: string,
  code: string,
  username = "",
) {
  const signup =
    source === "CustomEmailSender_SignUp" ||
    source === "CustomEmailSender_ResendCode";
  const invitation = source === "CustomEmailSender_AdminCreateUser";
  const title = signup
    ? "Verify your PassLuma email"
    : invitation
      ? "Your PassLuma invitation"
      : "Verify your PassLuma sign-in";
  const instruction = invitation
    ? `Your account name is ${username}. Your temporary account password is:`
    : "Enter this verification code in the PassLuma window where you requested it:";
  const expiry =
    source === "CustomEmailSender_Authentication"
      ? "This code expires in 15 minutes. "
      : "Use the most recent code. ";
  return {
    title,
    text: `${instruction}\n\n${code}\n\n${expiry}Never share this code. If you didn’t request it, you can ignore this email.`,
    html: emailHtml(
      title,
      `<p>${escapeHtml(instruction)}</p><p style="font-family:monospace;font-size:30px;font-weight:bold;letter-spacing:3px;padding:16px;background:#e6f5ed;border-radius:8px;text-align:center;overflow-wrap:anywhere">${escapeHtml(code)}</p><p>${expiry}Never share this code. If you didn’t request it, you can ignore this email.</p>`,
    ),
  };
}

export async function handler(event: SenderEvent) {
  const sender = process.env.SECURITY_EMAIL_FROM;
  const keyArn = process.env.AUTH_EMAIL_KMS_KEY;
  const email = event.request.userAttributes.email;
  if (
    !sender ||
    !keyArn ||
    !email ||
    event.userPoolId !== process.env.USER_POOL_ID
  )
    throw new Error("Email sender configuration unavailable");
  if (!allowedTriggers.has(event.triggerSource)) {
    throw new Error("Unsupported Cognito email trigger");
  }
  const accessTable = process.env.DEVICE_ACCESS_TABLE;
  if (accessTable && ticketGatedTriggers.has(event.triggerSource)) {
    const emailHash = createHash("sha256")
      .update(email.trim().toLowerCase())
      .digest("base64url");
    try {
      await db.send(
        new DeleteItemCommand({
          TableName: accessTable,
          Key: {
            subject: { S: "auth#send#" + emailHash },
            recordId: { S: "ticket" },
          },
          ConditionExpression: "expiresAt > :now",
          ExpressionAttributeValues: {
            ":now": { N: String(Math.floor(Date.now() / 1000)) },
          },
        }),
        { abortSignal: AbortSignal.timeout(2500) },
      );
    } catch (error) {
      if (error instanceof ConditionalCheckFailedException) {
        // eslint-disable-next-line preserve-caught-error -- keep DynamoDB diagnostics out of Cognito trigger failures
        throw new Error("Email verification must start through PassLuma");
      }
      throw error;
    }
  }
  let message;
  if (event.triggerSource === "CustomEmailSender_AccountTakeOverNotification") {
    const title = "Review your PassLuma account security";
    const text =
      "Unusual account activity was detected. Open PassLuma on a trusted browser and review your authorized devices.";
    message = { title, text, html: emailHtml(title, `<p>${text}</p>`) };
  } else {
    if (!event.request.code)
      throw new Error("Missing encrypted verification code");
    let keyring = cachedKmsKeyrings.get(keyArn);
    if (!keyring) {
      keyring = new KmsKeyringNode({ keyIds: [keyArn] });
      cachedKmsKeyrings.set(keyArn, keyring);
    }
    const { plaintext } = await decrypt(
      keyring,
      Buffer.from(event.request.code, "base64"),
    );
    try {
      const code = Buffer.from(plaintext)
        .toString("utf8")
        .replaceAll("&lt;", "<")
        .replaceAll("&gt;", ">");
      message = verificationMessage(event.triggerSource, code, event.userName);
    } finally {
      plaintext.fill(0);
    }
  }
  await ses.send(
    new SendEmailCommand({
      FromEmailAddress: sender,
      ConfigurationSetName: process.env.SES_CONFIGURATION_SET || undefined,
      Destination: { ToAddresses: [email] },
      Content: { Simple: emailContent(message) },
    }),
    { abortSignal: AbortSignal.timeout(3500) },
  );
}
