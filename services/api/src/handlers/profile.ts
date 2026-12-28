import { DynamoDBClient, GetItemCommand } from "@aws-sdk/client-dynamodb";
import {
  accessClaims,
  hasValidOriginProxySecret,
  reply,
  validGrant,
  type GatewayEvent,
} from "./gateway.js";

const dynamo = new DynamoDBClient({});
const route = "GET /api/v1/user/me";
const scope = "passluma/profile.read";

export async function handler(event: GatewayEvent) {
  if (!hasValidOriginProxySecret(event)) return reply(403, { error: "forbidden" });
  if (event.routeKey !== route) return reply(404, { error: "not_found" });
  // API Gateway verifies the signature. Only its scoped GET integration may invoke this function.
  const auth = accessClaims(event);
  if (!auth) return reply(401, { error: "unauthorized" });
  if (!auth.scopes?.includes(scope)) return reply(403, { error: "forbidden" });
  if (event.body || event.rawQueryString)
    return reply(400, { error: "invalid_request" });

  try {
    const { Item } = await dynamo.send(
      new GetItemCommand({
        TableName: process.env.PROFILES_TABLE,
        Key: { subject: { S: auth.subject } },
        ConsistentRead: true,
        ProjectionExpression:
          "accountStatus, authenticatorState, authenticatorGeneration, authenticatorMode, marketingEmailsEnabled, createdAt, updatedAt",
      }),
    );
    const factor = Item?.authenticatorState?.S;
    // Provisioning is a separate lifecycle operation. Unknown factor states fail closed.
    if (
      Item?.accountStatus?.S !== "active" ||
      (factor !== "disabled" && factor !== "enrolled")
    )
      return reply(403, { error: "forbidden" });
    if (factor === "enrolled" && Item.authenticatorMode?.S !== "new_browser") {
      const accessTable = process.env.DEVICE_ACCESS_TABLE;
      const grant = validGrant(auth.claims);
      if (!accessTable || !grant)
        return reply(403, { error: "authenticator_required" });
      const now = Math.floor(Date.now() / 1000);
      const generation = Number(Item.authenticatorGeneration?.N ?? 0);
      const { Item: stepup } = await dynamo.send(
        new GetItemCommand({
          TableName: accessTable,
          Key: {
            subject: { S: auth.subject },
            recordId: { S: "stepup#" + grant },
          },
          ConsistentRead: true,
          ProjectionExpression: "generation, expiresAt",
        }),
      );
      if (
        !stepup ||
        Number(stepup.generation?.N) !== generation ||
        !(Number(stepup.expiresAt?.N) > now)
      )
        return reply(403, { error: "authenticator_required" });
    }
    if (!Item.createdAt?.S || !Item.updatedAt?.S)
      return reply(503, { error: "unavailable" });
    return reply(200, {
      accountStatus: "active",
      ...(Item.marketingEmailsEnabled?.BOOL !== undefined
        ? { marketingEmailsEnabled: Item.marketingEmailsEnabled.BOOL }
        : {}),
      createdAt: Item.createdAt.S,
      updatedAt: Item.updatedAt.S,
    });
  } catch {
    return reply(503, { error: "unavailable" });
  }
}
