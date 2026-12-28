import { createHash } from "node:crypto";
import {
  ConditionalCheckFailedException,
  DeleteItemCommand,
  DynamoDBClient,
  UpdateItemCommand,
} from "@aws-sdk/client-dynamodb";
import {
  clientSourceIp,
  hasValidOriginProxySecret,
  header,
  parseJsonBody,
  reply,
  type GatewayEvent,
} from "./gateway.js";

const dbClient = new DynamoDBClient({});

const shareOpenWindowSeconds = 600;
const maxShareOpenPerIp = 30;

// This page runs without a vault session. The fragment stays in the browser.
const script = `
const card = document.querySelector("main");
const [token, secret, extra] = location.hash.slice(1).split(".");
history.replaceState(null, "", location.pathname);
const valid = value => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
const bytes = value => Uint8Array.from(atob(value.replaceAll("-", "+").replaceAll("_", "/")), c => c.charCodeAt(0));
function element(tag, text, parent) {
  const node = document.createElement(tag);
  node.textContent = text;
  parent.append(node);
  return node;
}
function message(title, detail) {
  card.replaceChildren();
  element("h1", title, card);
  element("p", detail, card);
}
function invalid() {
  message("This link is no longer available", "Ask the sender for a new link. This one may have expired or already been opened.");
}
if (!valid(token) || !valid(secret) || extra !== undefined) invalid();
else document.querySelector("button").onclick = async event => {
  event.target.disabled = true;
  try {
    const key = await crypto.subtle.importKey("raw", bytes(secret), "AES-GCM", false, ["decrypt"]);
    const result = await fetch("/share/open", {method:"POST", credentials:"omit", redirect:"error", cache:"no-store", headers:{"Content-Type":"application/json"}, body:JSON.stringify({token})});
    if (result.status === 410) return invalid();
    if (!result.ok) throw Error();
    const data = await result.json();
    const clear = await crypto.subtle.decrypt({name:"AES-GCM", iv:bytes(data.iv)}, key, bytes(data.ciphertext));
    const item = JSON.parse(new TextDecoder().decode(clear));
    message(item.title, "One-time view · 0 views remaining");
    for (const [name, value] of item.fields) {
      const section = element("section", "", card);
      element("small", name, section);
      const hidden = name === "Password";
      const field = element("div", hidden ? "••••••••" : value, section);
      if (hidden) {
        const toggle = element("button", "Show password", section);
        toggle.onclick = () => {
          const reveal = toggle.textContent === "Show password";
          field.textContent = reveal ? value : "••••••••";
          toggle.textContent = reveal ? "Hide password" : "Show password";
        };
      }
      const copy = element("button", "Copy " + name.toLowerCase(), section);
      copy.onclick = async () => {
        try { await navigator.clipboard.writeText(value); copy.textContent = "Copied"; }
        catch { copy.textContent = "Clipboard unavailable"; }
      };
    }
  } catch { message("Couldn’t open this item", "Reopen the original link or ask the sender for a new one."); }
};
addEventListener("pagehide", () => card.replaceChildren());
`;
const scriptHash = createHash("sha256").update(script).digest("base64");
export function shareLinkPage() {
  return {
    statusCode: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
      "content-security-policy": `default-src 'none'; script-src 'sha256-${scriptHash}'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    },
    body: `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Shared item · PassLuma</title>
<style>*{box-sizing:border-box}body{margin:0;background:#f5f7f7;color:#20282c;font:16px/1.5 system-ui}header{padding:24px 5vw;font-size:20px;font-weight:650}main{margin:10vh auto;padding:clamp(24px,6vw,44px);width:min(92%,560px);border:1px solid #d7dddd;border-radius:10px;background:white;overflow-wrap:anywhere}h1{line-height:1.2;font-size:28px}p,small{color:#52646b}button{font:inherit;cursor:pointer;padding:9px 16px;color:white;background:#086e79;border:0;border-radius:5px}section{border-top:1px solid #d7dddd;padding:14px 0}section div{white-space:pre-wrap}section button{font-size:13px;margin:8px 8px 0 0;background:#edf4f4;color:#075963}</style>
<header>PassLuma</header><main><h1>Someone shared an item with you</h1><p>Open the item when you’re ready. This uses the link’s only view.</p><button>Open shared item</button></main><script>${script}</script></html>`,
  };
}

export async function openShareLink(
  db: DynamoDBClient,
  table: string,
  event: GatewayEvent,
  now: number,
  accessTable?: string,
) {
  const body = parseJsonBody(event, 128);
  if (typeof body?.token !== "string" || !/^[\w-]{43}$/.test(body.token))
    return reply(400, { error: "invalid_request" });
  const sourceIp = clientSourceIp(event);
  if (accessTable && sourceIp) {
    const bucket = Math.floor(now / shareOpenWindowSeconds);
    const ipHash = createHash("sha256").update(sourceIp).digest("base64url");
    try {
      await db.send(
        new UpdateItemCommand({
          TableName: accessTable,
          Key: {
            subject: { S: `rate#share-open#ip#${ipHash}` },
            recordId: { S: `window#${bucket}` },
          },
          UpdateExpression:
            "SET #count = if_not_exists(#count, :zero) + :one, expiresAt = :expiresAt",
          ConditionExpression: "attribute_not_exists(#count) OR #count < :limit",
          ExpressionAttributeNames: { "#count": "count" },
          ExpressionAttributeValues: {
            ":zero": { N: "0" },
            ":one": { N: "1" },
            ":limit": { N: String(maxShareOpenPerIp) },
            ":expiresAt": { N: String((bucket + 1) * shareOpenWindowSeconds + 60) },
          },
        }),
      );
    } catch (err) {
      if (err instanceof ConditionalCheckFailedException)
        return reply(429, { error: "rate_limited" });
      return reply(503, { error: "temporarily_unavailable" });
    }
  }
  const digest = createHash("sha256").update(body.token).digest("hex");
  try {
    const { Attributes } = await db.send(
      new DeleteItemCommand({
        TableName: table,
        Key: { pk: { S: "LINK#" + digest }, sk: { S: "CONTENT" } },
        ConditionExpression: "ttlExpiresAt > :now",
        ExpressionAttributeValues: { ":now": { N: String(now) } },
        ReturnValues: "ALL_OLD",
      }),
    );
    return reply(200, {
      iv: Attributes?.iv?.S,
      ciphertext: Attributes?.ciphertext?.S,
    });
  } catch (err) {
    if (err instanceof ConditionalCheckFailedException)
      return reply(410, { error: "link_unavailable" });
    return reply(503, { error: "temporarily_unavailable" });
  }
}

// Standalone least-privilege Lambda handler for public unauthenticated /share routes.
export async function handler(event: GatewayEvent) {
  if (!hasValidOriginProxySecret(event)) {
    return reply(403, { error: "forbidden" });
  }
  const allowedHost = process.env.SHARE_ALLOWED_HOST?.trim().toLowerCase();
  if (allowedHost) {
    const reqHost = header(event, "host")
      ?.trim()
      .toLowerCase()
      .replace(/:\d+$/, "");
    if (reqHost !== allowedHost) {
      return reply(404, { error: "not_found" });
    }
  }
  if (event.routeKey === "GET /share") {
    return shareLinkPage();
  }
  if (event.routeKey === "POST /share/open") {
    const sharingTable = process.env.SHARING_TABLE;
    if (!sharingTable) return reply(404, { error: "not_found" });
    return openShareLink(
      dbClient,
      sharingTable,
      event,
      Math.floor(Date.now() / 1000),
      process.env.DEVICE_ACCESS_TABLE,
    );
  }
  return reply(404, { error: "not_found" });
}
