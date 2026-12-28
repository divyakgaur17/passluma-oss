import { beforeEach, describe, expect, test, vi } from "vitest";

const { requestVaultMock } = vi.hoisted(() => ({ requestVaultMock: vi.fn() }));

vi.mock("./vault-messages", () => ({
  requestVault: requestVaultMock,
}));

import { completeSignOutFlow, startSignOutFlow } from "./sign-out";

describe("sign-out flow branching", () => {
  beforeEach(() => {
    requestVaultMock.mockReset();
  });

  test("immediately discards cache when there are no unsynced/local items and sign-out is unblocked", async () => {
    requestVaultMock
      .mockResolvedValueOnce({
        signOut: { unsyncedCount: 0, localOnlyCount: 0, blocked: false },
      })
      .mockResolvedValueOnce({ signedOut: true, tokenRevoked: true });

    await expect(startSignOutFlow()).resolves.toEqual({
      kind: "signed-out",
      tokenRevoked: true,
    });
    expect(requestVaultMock).toHaveBeenNthCalledWith(1, {
      action: "sign-out-status",
    });
    expect(requestVaultMock).toHaveBeenNthCalledWith(2, {
      action: "sign-out",
      mode: "discard-cache",
    });
  });

  test("prompts the user when unsynced changes, local-only items, or sync blocks exist", async () => {
    const status = { unsyncedCount: 2, localOnlyCount: 0, blocked: false };
    requestVaultMock.mockResolvedValueOnce({ signOut: status });

    await expect(startSignOutFlow()).resolves.toEqual({
      kind: "prompt",
      status,
    });
    expect(requestVaultMock).toHaveBeenCalledTimes(1);
  });

  test("surfaces backend errors and preserves tokenRevoked=false on completeSignOutFlow", async () => {
    requestVaultMock.mockResolvedValueOnce({ error: "Sync failed" });
    await expect(completeSignOutFlow("sync")).resolves.toEqual({
      kind: "error",
      message: "Sync failed",
    });

    requestVaultMock.mockResolvedValueOnce({
      signedOut: true,
      tokenRevoked: false,
    });
    await expect(completeSignOutFlow("keep-cache")).resolves.toEqual({
      kind: "signed-out",
      tokenRevoked: false,
    });
  });
});
