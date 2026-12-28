import { describe, expect, test, vi } from "vitest";
import {
  stageEncryptedAttachmentBlobInTx,
  sumOwnerAttachmentsInTx,
  type StoredEncryptedAttachment,
} from "./vault-store";

function createCursorStoreStub(entries: StoredEncryptedAttachment[]) {
  const putCalls: StoredEncryptedAttachment[] = [];
  const getAllSpy = vi.fn(() => {
    throw new Error("getAll should not be called for attachment quota checks");
  });

  const store = {
    getAll: getAllSpy,
    openCursor: vi.fn(() => {
      const req: {
        result: { value: StoredEncryptedAttachment; continue: () => void } | null;
        onsuccess: (() => void) | null;
        onerror: (() => void) | null;
        error: unknown;
      } = {
        result: null,
        onsuccess: null,
        onerror: null,
        error: null,
      };
      let idx = 0;
      const step = () => {
        if (idx < entries.length) {
          const current = entries[idx++]!;
          req.result = { value: current, continue: step };
        } else {
          req.result = null;
        }
        req.onsuccess?.();
      };
      queueMicrotask(step);
      return req;
    }),
    put: vi.fn((item: StoredEncryptedAttachment) => {
      putCalls.push(item);
      const req: {
        onsuccess: (() => void) | null;
        onerror: (() => void) | null;
        error: unknown;
      } = {
        onsuccess: null,
        onerror: null,
        error: null,
      };
      queueMicrotask(() => req.onsuccess?.());
      return req;
    }),
  };

  return { store: store as unknown as IDBObjectStore, putCalls, getAllSpy };
}

function makeBlob(
  attachmentId: string,
  ciphertextBytes: number,
): StoredEncryptedAttachment {
  return {
    ownerKey: "iss\nsub",
    vaultId: "vault_1",
    attachmentId,
    ciphertextBytes,
    ciphertextSha256: "sha",
    bytes: new Uint8Array(8),
    cloudCommitted: false,
    updatedAt: "2026-12-01T00:00:00.000Z",
  };
}

describe("vault-store attachment cursor quota and synchronous staging", () => {
  test("sumOwnerAttachmentsInTx walks openCursor without calling getAll and excludes replaced id", async () => {
    const prevKeyRange = (globalThis as Record<string, unknown>).IDBKeyRange;
    (globalThis as Record<string, unknown>).IDBKeyRange = {
      bound: (lo: unknown, hi: unknown) => ({ lo, hi }),
    };
    try {
      const { store, getAllSpy } = createCursorStoreStub([
        makeBlob("att_1", 1000),
        makeBlob("att_2", 2500),
      ]);
      const totals = await new Promise<{
        usedBytes: number;
        attachmentCount: number;
      }>((resolve, reject) => {
        sumOwnerAttachmentsInTx(store, "iss\nsub", "att_1", resolve, reject);
      });
      expect(getAllSpy).not.toHaveBeenCalled();
      expect(totals).toEqual({ usedBytes: 2500, attachmentCount: 1 });
    } finally {
      if (prevKeyRange === undefined) {
        delete (globalThis as Record<string, unknown>).IDBKeyRange;
      } else {
        (globalThis as Record<string, unknown>).IDBKeyRange = prevKeyRange;
      }
    }
  });

  test("stageEncryptedAttachmentBlobInTx rejects over-quota blobs before calling store.put", async () => {
    const prevKeyRange = (globalThis as Record<string, unknown>).IDBKeyRange;
    (globalThis as Record<string, unknown>).IDBKeyRange = {
      bound: (lo: unknown, hi: unknown) => ({ lo, hi }),
    };
    try {
      const { store, putCalls } = createCursorStoreStub([
        makeBlob("att_1", 900),
      ]);
      const error = await new Promise<unknown>((resolve) => {
        stageEncryptedAttachmentBlobInTx(
          store,
          "iss\nsub",
          {
            vaultId: "vault_1",
            attachmentId: "att_2",
            ciphertextBytes: 200,
            ciphertextSha256: "sha2",
            bytes: new Uint8Array(8),
            cloudCommitted: false,
            updatedAt: "2026-12-01T00:00:00.000Z",
          },
          1000,
          () => resolve(null),
          (err) => resolve(err),
        );
      });
      expect(error).toBeInstanceOf(Error);
      expect((error as Error).message).toMatch(/quota/i);
      expect(putCalls).toHaveLength(0);

      // Within quota stages cleanly and returns summary.
      const staged = await new Promise((resolve, reject) => {
        stageEncryptedAttachmentBlobInTx(
          store,
          "iss\nsub",
          {
            vaultId: "vault_1",
            attachmentId: "att_2",
            ciphertextBytes: 100,
            ciphertextSha256: "sha2",
            bytes: new Uint8Array(8),
            cloudCommitted: false,
            updatedAt: "2026-12-01T00:00:00.000Z",
          },
          1000,
          resolve,
          reject,
        );
      });
      expect(putCalls).toHaveLength(1);
      expect(staged).toMatchObject({ usedBytes: 1000, attachmentCount: 2 });
    } finally {
      if (prevKeyRange === undefined) {
        delete (globalThis as Record<string, unknown>).IDBKeyRange;
      } else {
        (globalThis as Record<string, unknown>).IDBKeyRange = prevKeyRange;
      }
    }
  });
});
