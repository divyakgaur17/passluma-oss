import { randomInt, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import {
  TransactWriteItemsCommand,
  TransactionCanceledException,
  type AttributeValue,
  type DynamoDBClient,
  type TransactWriteItem,
} from "@aws-sdk/client-dynamodb";

export const S = (value: string): AttributeValue => ({ S: value });
export const N = (value: number): AttributeValue => ({ N: String(value) });

export function assertAllowedKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      throw new Error(`Unexpected key ${key}`);
    }
  }
}

export function isBaseAuthCancellation(
  err: TransactionCanceledException,
  baseCount: number,
): boolean {
  const reasons = err.CancellationReasons ?? [];
  return reasons
    .slice(0, baseCount)
    .some((r) => r.Code === "ConditionalCheckFailed");
}

/**
 * Returns true only when a transaction was canceled due to a business-logic
 * `ConditionalCheckFailed` (at or after `baseCount`), never for base-auth
 * failures or transient `TransactionConflict` cancellations.
 */
export function isBusinessConditionFailure(
  err: TransactionCanceledException,
  baseCount: number,
): boolean {
  if (isBaseAuthCancellation(err, baseCount)) return false;
  const reasons = err.CancellationReasons ?? [];
  return reasons
    .slice(baseCount)
    .some((r) => r?.Code === "ConditionalCheckFailed");
}

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function isTransactionConflictError(error: unknown): boolean {
  if (!error || typeof error !== "object") return false;
  if ((error as { name?: unknown }).name === "TransactionConflictException") {
    return true;
  }
  if (error instanceof TransactionCanceledException) {
    const reasons = error.CancellationReasons ?? [];
    const hasConflict = reasons.some((r) => r?.Code === "TransactionConflict");
    const hasConditionalFailure = reasons.some(
      (r) => r?.Code === "ConditionalCheckFailed",
    );
    return hasConflict && !hasConditionalFailure;
  }
  return false;
}

/**
 * Executes a DynamoDB `TransactWriteItemsCommand`, retrying only transient
 * `TransactionConflict` / `TransactionConflictException` cancellations with
 * short jittered exponential backoff. Never retries `ConditionalCheckFailed`
 * so revocation, replay, and revision checks stay fail-closed.
 */
export async function transactWriteWithConflictRetry(
  db: Pick<DynamoDBClient, "send">,
  transactItems: TransactWriteItem[],
  options?: { maxRetries?: number; baseDelayMs?: number },
): Promise<void> {
  const maxRetries = options?.maxRetries ?? 4;
  const baseDelayMs = options?.baseDelayMs ?? 25;
  for (let attempt = 0; ; attempt += 1) {
    try {
      await db.send(
        new TransactWriteItemsCommand({ TransactItems: transactItems }),
      );
      return;
    } catch (error) {
      if (attempt >= maxRetries || !isTransactionConflictError(error)) {
        throw error;
      }
      const cap = Math.min(200, baseDelayMs * 2 ** attempt);
      await sleepMs(randomInt(Math.max(1, Math.floor(cap / 2)), cap + 1));
    }
  }
}

/**
 * Emits a structured, secret-free diagnostic line before returning HTTP 503.
 * Never logs subjects, emails, tokens, request bodies, or DynamoDB items.
 */
export function logUnavailableError(
  event: string,
  error: unknown,
  route?: string,
): void {
  const cancellationCodes =
    error instanceof TransactionCanceledException
      ? (error.CancellationReasons ?? []).map((r) => r?.Code ?? "None")
      : [];
  const errorName =
    error instanceof Error
      ? error.name
      : error && typeof error === "object" && "name" in error
        ? String((error as { name?: unknown }).name)
        : typeof error;
  console.error(
    JSON.stringify({
      event,
      ...(route ? { route } : {}),
      errorName,
      ...(cancellationCodes.length > 0 ? { cancellationCodes } : {}),
    }),
  );
}

export type GatewayEvent = {
  routeKey?: string;
  body?: string;
  headers?: Record<string, string>;
  pathParameters?: Record<string, string>;
  rawQueryString?: string;
  isBase64Encoded?: boolean;
  requestContext?: {
    http?: { sourceIp?: string };
    authorizer?: {
      jwt?: { claims?: Record<string, unknown>; scopes?: string[] };
    };
  };
};

export function header(event: GatewayEvent, name: string): string | undefined {
  const headers = event.headers;
  if (!headers) return undefined;
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === lower) return value;
  }
  return undefined;
}

const ORIGIN_PROXY_SECRET_HEADER = "x-passluma-origin-secret";

// Enforces a Cloudflare-injected shared secret when configured so direct-to-origin requests
// and spoofed CF-Connecting-IP headers cannot bypass proxy controls.
export function hasValidOriginProxySecret(event: GatewayEvent): boolean {
  const expected = process.env.CLOUDFLARE_ORIGIN_SECRET?.trim();
  if (!expected) return true;
  const provided = header(event, ORIGIN_PROXY_SECRET_HEADER)?.trim();
  if (!provided) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

export function clientSourceIp(event: GatewayEvent): string | undefined {
  const expected = process.env.CLOUDFLARE_ORIGIN_SECRET?.trim();
  if (expected && hasValidOriginProxySecret(event)) {
    const cfIp = header(event, "cf-connecting-ip")?.trim();
    if (cfIp && isIP(cfIp)) return cfIp;
  }
  const sourceIp = event.requestContext?.http?.sourceIp?.trim();
  return sourceIp && isIP(sourceIp) ? sourceIp : undefined;
}

export function reply(statusCode: number, payload?: object) {
  return {
    statusCode,
    headers:
      payload === undefined
        ? {
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
          }
        : {
            "content-type": "application/json",
            "cache-control": "no-store",
            "x-content-type-options": "nosniff",
          },
    body: payload === undefined ? "" : JSON.stringify(payload),
  };
}

export function parseJsonBody(
  event: GatewayEvent,
  maxBytes = 512,
): Record<string, unknown> | null {
  if (
    !event.body ||
    Buffer.byteLength(event.body, "utf8") > maxBytes ||
    event.rawQueryString ||
    event.isBase64Encoded
  )
    return null;
  try {
    const body = JSON.parse(event.body);
    return body && typeof body === "object" && !Array.isArray(body)
      ? (body as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export function validGrant(claims: Record<string, unknown>): string | null {
  const grant = claims.origin_jti;
  return typeof grant === "string" && /^[a-f\d-]{36}$/i.test(grant)
    ? grant
    : null;
}

export function isTrustedBrowserSession(claims: Record<string, unknown>) {
  return Boolean(
    process.env.TRUSTED_BROWSER_CLIENT_ID &&
    claims.client_id === process.env.TRUSTED_BROWSER_CLIENT_ID,
  );
}

export function recentAuthDeadline(
  claims: Record<string, unknown>,
  now: number,
  lifetime = 300,
): number | null {
  if (isTrustedBrowserSession(claims)) {
    return null;
  }
  const recent = Number(claims.auth_time);
  const exp = Number(claims.exp);
  if (
    !Number.isSafeInteger(recent) ||
    recent <= 0 ||
    recent > now ||
    recent + lifetime <= now ||
    !Number.isSafeInteger(exp)
  )
    return null;
  const deadline = Math.min(recent + lifetime, exp);
  return deadline > now ? deadline : null;
}

export function accessClaims(event: GatewayEvent) {
  const claims = event.requestContext?.authorizer?.jwt?.claims;
  const subject = claims?.sub;
  const allowedClientId =
    claims?.client_id === process.env.APP_CLIENT_ID ||
    (Boolean(process.env.TRUSTED_BROWSER_CLIENT_ID) &&
      claims?.client_id === process.env.TRUSTED_BROWSER_CLIENT_ID) ||
    (Boolean(process.env.MOBILE_CLIENT_ID) &&
      claims?.client_id === process.env.MOBILE_CLIENT_ID);
  if (
    claims?.token_use !== "access" ||
    typeof claims.iss !== "string" ||
    claims.iss !== process.env.POOL_ISSUER ||
    typeof claims.client_id !== "string" ||
    !allowedClientId ||
    typeof subject !== "string" ||
    !/^[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}$/i.test(subject) ||
    !Number.isSafeInteger(Number(claims.exp)) ||
    Number(claims.exp) <= Date.now() / 1000
  )
    return null;
  return {
    claims,
    subject,
    scopes: event.requestContext?.authorizer?.jwt?.scopes,
  };
}
