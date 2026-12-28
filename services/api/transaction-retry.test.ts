import { TransactionCanceledException } from "@aws-sdk/client-dynamodb";
import { describe, expect, it, vi } from "vitest";
import {
  isBusinessConditionFailure,
  isTransactionConflictError,
  logUnavailableError,
  parseJsonBody,
  reply,
  transactWriteWithConflictRetry,
} from "./src/handlers/gateway.js";

function canceledError(codes: string[]) {
  return new TransactionCanceledException({
    message: "Transaction cancelled",
    $metadata: {},
    CancellationReasons: codes.map((Code) => ({ Code })),
  });
}

describe("DynamoDB transaction conflict retry & unavailable logging", () => {
  it("detects TransactionConflict and TransactionConflictException only", () => {
    expect(isTransactionConflictError(canceledError(["TransactionConflict", "None"]))).toBe(true);
    expect(isTransactionConflictError({ name: "TransactionConflictException" })).toBe(true);
    expect(
      isTransactionConflictError(canceledError(["TransactionConflict", "ConditionalCheckFailed"])),
    ).toBe(false);
    expect(isTransactionConflictError(canceledError(["ConditionalCheckFailed", "None"]))).toBe(false);
    expect(isTransactionConflictError(new Error("boom"))).toBe(false);
  });

  it("distinguishes business ConditionalCheckFailed from base-auth and TransactionConflict", () => {
    expect(
      isBusinessConditionFailure(
        canceledError(["None", "None", "ConditionalCheckFailed"]),
        2,
      ),
    ).toBe(true);
    expect(
      isBusinessConditionFailure(
        canceledError(["ConditionalCheckFailed", "None", "ConditionalCheckFailed"]),
        2,
      ),
    ).toBe(false);
    expect(
      isBusinessConditionFailure(
        canceledError(["TransactionConflict", "None", "None"]),
        2,
      ),
    ).toBe(false);
  });

  it("retries transient TransactionConflict and succeeds", async () => {
    let calls = 0;
    const db = {
      send: vi.fn(async () => {
        calls += 1;
        if (calls < 3) throw canceledError(["TransactionConflict", "None"]);
        return {};
      }),
    };

    await transactWriteWithConflictRetry(db as never, [], {
      maxRetries: 4,
      baseDelayMs: 1,
    });
    expect(calls).toBe(3);
  });

  it("never retries ConditionalCheckFailed", async () => {
    const err = canceledError(["ConditionalCheckFailed", "None"]);
    const db = {
      send: vi.fn(async () => {
        throw err;
      }),
    };

    await expect(
      transactWriteWithConflictRetry(db as never, [], {
        maxRetries: 4,
        baseDelayMs: 1,
      }),
    ).rejects.toBe(err);
    expect(db.send).toHaveBeenCalledTimes(1);
  });

  it("throws after exhausting maxRetries on persistent TransactionConflict", async () => {
    const db = {
      send: vi.fn(async () => {
        throw canceledError(["TransactionConflict"]);
      }),
    };

    await expect(
      transactWriteWithConflictRetry(db as never, [], {
        maxRetries: 2,
        baseDelayMs: 1,
      }),
    ).rejects.toBeInstanceOf(TransactionCanceledException);
    expect(db.send).toHaveBeenCalledTimes(3);
  });

  it("logs only non-sensitive error metadata before returning 503", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      logUnavailableError(
        "vault_unavailable",
        canceledError(["TransactionConflict", "None"]),
        "GET /api/v1/vault",
      );
      expect(spy).toHaveBeenCalledTimes(1);
      const parsed = JSON.parse(String(spy.mock.calls[0]![0]));
      expect(parsed).toEqual({
        event: "vault_unavailable",
        route: "GET /api/v1/vault",
        errorName: "TransactionCanceledException",
        cancellationCodes: ["TransactionConflict", "None"],
      });
    } finally {
      spy.mockRestore();
    }
  });

  it("enforces UTF-8 byte limits in parseJsonBody and sets nosniff on reply", () => {
    const emojiPayload = JSON.stringify({ note: "🔐".repeat(20) });
    // UTF-16 length is ~52, but UTF-8 byte length is 92 bytes.
    expect(parseJsonBody({ body: emojiPayload }, 64)).toBeNull();
    expect(parseJsonBody({ body: emojiPayload }, 128)).toEqual({
      note: "🔐".repeat(20),
    });

    const res = reply(200, { ok: true });
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["cache-control"]).toBe("no-store");
  });
});
