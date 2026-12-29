import {
  ConditionalCheckFailedException,
  DeleteItemCommand,
  QueryCommand,
  UpdateItemCommand,
  type AttributeValue,
  type DynamoDBClient,
} from "@aws-sdk/client-dynamodb";
import { N, S } from "../gateway.js";
import { SHARE_ORPHAN_TTL_SECONDS } from "./constants.js";
import { emailHashHex } from "./helpers.js";

export async function purgeSubjectSharingRecords(
  db: DynamoDBClient,
  sharingTable: string,
  subject: string,
  abortSignal?: AbortSignal,
): Promise<void> {
  const options = abortSignal ? { abortSignal } : undefined;
  const nowSec = Math.floor(Date.now() / 1000);
  const nowIso = new Date(nowSec * 1000).toISOString();
  const orphanTtl = nowSec + SHARE_ORPHAN_TTL_SECONDS;
  let cursor: Record<string, AttributeValue> | undefined;
  do {
    const page = await db.send(
      new QueryCommand({
        TableName: sharingTable,
        KeyConditionExpression: "pk = :pk",
        ExpressionAttributeValues: { ":pk": S("USER#" + subject) },
        ConsistentRead: true,
        ExclusiveStartKey: cursor,
        Limit: 25,
      }),
      options,
    );
    for (const row of page.Items ?? []) {
      const sk = row.sk?.S ?? "";
      if (sk.startsWith("LINK#")) {
        await db.send(
          new DeleteItemCommand({
            TableName: sharingTable,
            Key: { pk: S(sk), sk: S("CONTENT") },
          }),
          options,
        );
      }
      const shareId = row.shareId?.S;
      if (shareId && (sk.startsWith("OUTGOING#") || sk.startsWith("INCOMING#"))) {
        const updated = await db
          .send(
            new UpdateItemCommand({
              TableName: sharingTable,
              Key: { pk: S("SHARE#" + shareId), sk: S("META") },
              ConditionExpression: "attribute_exists(sk)",
              UpdateExpression:
                "SET #status = :revoked, revokedAt = if_not_exists(revokedAt, :now), updatedAt = :now, ttlExpiresAt = if_not_exists(ttlExpiresAt, :ttl) REMOVE recipientWrappedKey, ownerWrappedKey, inviteWrappedKey",
              ExpressionAttributeNames: { "#status": "status" },
              ExpressionAttributeValues: {
                ":revoked": S("revoked"),
                ":now": S(nowIso),
                ":ttl": N(orphanTtl),
              },
              ReturnValues: "ALL_NEW",
            }),
            options,
          )
          .catch((error: unknown) => {
            if (error instanceof ConditionalCheckFailedException) return null;
            throw error;
          });
        const attrs = updated?.Attributes;
        // SEC-23: Delete orphaned EMAIL_INVITE# edges when owner deletes their account.
        if (
          attrs?.ownerSubject?.S === subject &&
          attrs.recipientSubject?.S?.startsWith("pending:") &&
          attrs.recipientEmail?.S
        ) {
          await db
            .send(
              new DeleteItemCommand({
                TableName: sharingTable,
                Key: {
                  pk: S("EMAIL_INVITE#" + emailHashHex(attrs.recipientEmail.S)),
                  sk: S("SHARE#" + shareId),
                },
              }),
              options,
            )
            .catch(() => undefined);
        }
        const otherSubject =
          attrs?.ownerSubject?.S === subject
            ? attrs?.recipientSubject?.S
            : attrs?.ownerSubject?.S;
        if (attrs && otherSubject) {
          const otherEdgeSk =
            (attrs.ownerSubject?.S === subject ? "INCOMING#" : "OUTGOING#") +
            shareId;
          const otherEdge =
            otherSubject === subject
              ? { Items: [] }
              : await db.send(
                  new QueryCommand({
                    TableName: sharingTable,
                    KeyConditionExpression: "pk = :pk AND sk = :sk",
                    ExpressionAttributeValues: {
                      ":pk": S("USER#" + otherSubject),
                      ":sk": S(otherEdgeSk),
                    },
                    ConsistentRead: true,
                    Limit: 1,
                  }),
                  options,
                );
          const deletePartitionNow = (otherEdge.Items?.length ?? 0) === 0;
          let shareCursor: Record<string, AttributeValue> | undefined;
          do {
            const shareRows = await db.send(
              new QueryCommand({
                TableName: sharingTable,
                KeyConditionExpression: "pk = :pk",
                ExpressionAttributeValues: { ":pk": S("SHARE#" + shareId) },
                ConsistentRead: true,
                ExclusiveStartKey: shareCursor,
                Limit: 25,
              }),
              options,
            );
            for (const shareRow of shareRows.Items ?? []) {
              const rowSk = shareRow.sk?.S;
              if (!rowSk) continue;
              if (deletePartitionNow) {
                await db.send(
                  new DeleteItemCommand({
                    TableName: sharingTable,
                    Key: { pk: S("SHARE#" + shareId), sk: S(rowSk) },
                  }),
                  options,
                );
              } else if (rowSk.startsWith("EVENT#")) {
                await db.send(
                  new UpdateItemCommand({
                    TableName: sharingTable,
                    Key: { pk: S("SHARE#" + shareId), sk: S(rowSk) },
                    UpdateExpression:
                      "SET ttlExpiresAt = if_not_exists(ttlExpiresAt, :ttl)",
                    ExpressionAttributeValues: { ":ttl": N(orphanTtl) },
                  }),
                  options,
                );
              }
            }
            shareCursor = shareRows.LastEvaluatedKey;
          } while (shareCursor);
        }
      }
      await db.send(
        new DeleteItemCommand({
          TableName: sharingTable,
          Key: { pk: S("USER#" + subject), sk: S(sk) },
        }),
        options,
      );
    }
    cursor = page.LastEvaluatedKey;
  } while (cursor);
}
