import {
  DynamoDBClient,
  GetItemCommand,
  QueryCommand,
} from "@aws-sdk/client-dynamodb";
import { expect, test, vi } from "vitest";
import { parseSyncRoute, pullSync } from "./src/handlers/sync.js";

test("downloads an 851-record snapshot in nine requests and preserves legacy page sizes", async () => {
  const now = 1_800_000_000;
  const rows = Array.from({ length: 851 }, (_, index) => ({
    itemId: { S: "login-" + String(index).padStart(4, "0") },
    revision: { N: "1" },
    sequence: { N: String(index + 1) },
    keyVersion: { N: "1" },
    clientRevision: { N: "1" },
    envelope: {
      S: JSON.stringify({
        version: 1,
        nonce: Buffer.alloc(12).toString("base64url"),
        ciphertext: Buffer.alloc(32).toString("base64url"),
      }),
    },
  }));
  const db = new DynamoDBClient({});
  vi.spyOn(db, "send").mockImplementation(async (command: unknown) => {
    if (command instanceof GetItemCommand) {
      return { Item: { sequence: { N: "851" }, stamp: { S: "head" } } };
    }
    if (command instanceof QueryCommand) {
      const after = command.input.ExclusiveStartKey?.entryKey?.S;
      const start = after
        ? rows.findIndex((row) => "item#" + row.itemId.S === after) + 1
        : 0;
      return { Items: rows.slice(start, start + command.input.Limit!) };
    }
    return {};
  });
  const context = {
    db,
    now,
    table: "sync",
    subject: "account",
    vault: { vaultId: "vault", keyVersion: 1 },
    signingKey: Buffer.alloc(32),
    authorization: [],
  };

  async function pull(query: string) {
    const route = parseSyncRoute({
      routeKey: "GET /api/v1/sync/pull",
      rawQueryString: query,
    });
    if (route?.name !== "syncPull") throw new Error("Expected a pull route");
    const response = await pullSync(context, route.cursor, route.pageSize);
    expect(response.statusCode).toBe(200);
    return JSON.parse(response.body);
  }

  expect((await pull("")).changes).toHaveLength(10);
  let page = await pull("limit=100");
  const ids: string[] = [];
  for (let request = 1; request <= 9; request++) {
    ids.push(
      ...page.changes.map((change: { itemId: string }) => change.itemId),
    );
    expect(page.hasMore).toBe(request < 9);
    if (page.hasMore)
      page = await pull("cursor=" + page.nextCursor + "&limit=100");
  }
  expect(ids).toEqual(rows.map((row) => row.itemId.S));
});
