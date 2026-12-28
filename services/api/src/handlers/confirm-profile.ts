import {
  ConditionalCheckFailedException,
  DynamoDBClient,
  PutItemCommand,
} from "@aws-sdk/client-dynamodb";

const dynamo = new DynamoDBClient({});

type Confirmation = {
  triggerSource: string;
  request: { userAttributes: Record<string, string | undefined> };
};

// Cognito invokes this hook again on password reset. Only confirmation creates a profile.
export async function handler(event: Confirmation) {
  if (event.triggerSource !== "PostConfirmation_ConfirmSignUp") return event;
  const { sub, email_verified } = event.request.userAttributes;
  if (!sub || email_verified !== "true")
    throw new Error("Verified account required");
  const now = new Date().toISOString();
  try {
    await dynamo.send(
      new PutItemCommand({
        TableName: process.env.PROFILES_TABLE,
        Item: {
          subject: { S: sub },
          accountStatus: { S: "active" },
          authenticatorState: { S: "disabled" },
          createdAt: { S: now },
          updatedAt: { S: now },
        },
        ConditionExpression: "attribute_not_exists(#subject)",
        ExpressionAttributeNames: { "#subject": "subject" },
      }),
    );
  } catch (error) {
    if (!(error instanceof ConditionalCheckFailedException)) {
      // eslint-disable-next-line preserve-caught-error -- keep SDK diagnostics out of Cognito trigger failures
      throw new Error("Profile provisioning unavailable");
    }
  }
  return event;
}
