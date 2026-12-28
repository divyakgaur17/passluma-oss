import { describe, expect, it, vi } from "vitest";
import { createMessageRouter } from "./router";

describe("createMessageRouter", () => {
  it("ignores messages from other extensions or without a sender URL", () => {
    const domain = vi.fn(() => false as const);
    const handleVault = vi.fn(async () => ({ state: "locked" as const }));
    const respond = vi.fn();
    const router = createMessageRouter({
      runtimeId: "ext-id",
      handlers: [domain],
      handleVault,
    });

    expect(
      router(
        { vault: { action: "status" } },
        { id: "other-ext", url: "chrome-extension://ext-id/popup.html" },
        respond,
      ),
    ).toBeUndefined();
    expect(
      router({ vault: { action: "status" } }, { id: "ext-id" }, respond),
    ).toBeUndefined();
    expect(domain).not.toHaveBeenCalled();
    expect(handleVault).not.toHaveBeenCalled();
    expect(respond).not.toHaveBeenCalled();
  });

  it("stops at the first domain handler that claims a message", () => {
    const first = vi.fn(() => false as const);
    const second = vi.fn(() => true as const);
    const third = vi.fn(() => "handled" as const);
    const handleVault = vi.fn(async () => ({ state: "locked" as const }));
    const respond = vi.fn();
    const router = createMessageRouter({
      runtimeId: "ext-id",
      handlers: [first, second, third],
      handleVault,
    });

    const result = router(
      { passLumaWebAuthnCheck: true },
      { id: "ext-id", url: "https://example.com/login" },
      respond,
    );

    expect(result).toBe(true);
    expect(first).toHaveBeenCalledTimes(1);
    expect(second).toHaveBeenCalledTimes(1);
    expect(third).not.toHaveBeenCalled();
    expect(handleVault).not.toHaveBeenCalled();
  });

  it("returns undefined when a domain handler finishes synchronously", () => {
    const syncDomain = vi.fn(() => "handled" as const);
    const handleVault = vi.fn(async () => ({ state: "locked" as const }));
    const router = createMessageRouter({
      runtimeId: "ext-id",
      handlers: [syncDomain],
      handleVault,
    });

    const result = router(
      { vaultAccountChanged: true },
      { id: "ext-id", url: "chrome-extension://ext-id/account.html" },
      vi.fn(),
    );

    expect(result).toBeUndefined();
    expect(syncDomain).toHaveBeenCalledTimes(1);
    expect(handleVault).not.toHaveBeenCalled();
  });

  it("routes vault messages with stripped page URL and toolbar flag, with error fallback", async () => {
    const handleVault = vi
      .fn()
      .mockResolvedValueOnce({ state: "locked" as const })
      .mockRejectedValueOnce(new Error("boom"));
    const respond = vi.fn();
    const router = createMessageRouter({
      runtimeId: "ext-id",
      handlers: [() => false],
      handleVault,
    });

    const ret1 = router(
      { vault: { action: "status" } },
      { id: "ext-id", url: "chrome-extension://ext-id/popup.html?x=1#top" },
      respond,
    );
    expect(ret1).toBe(true);
    await vi.waitFor(() =>
      expect(respond).toHaveBeenCalledWith({ state: "locked" }),
    );
    expect(handleVault).toHaveBeenCalledWith(
      { action: "status" },
      "chrome-extension://ext-id/popup.html",
      true,
    );

    const ret2 = router(
      { vault: { action: "status" } },
      {
        id: "ext-id",
        url: "chrome-extension://ext-id/vault.html#items",
        tab: { id: 7 } as NonNullable<
          NonNullable<Parameters<typeof router>[1]>["tab"]
        >,
      },
      respond,
    );
    expect(ret2).toBe(true);
    await vi.waitFor(() =>
      expect(respond).toHaveBeenCalledWith({
        error: "Couldn’t access the local vault.",
      }),
    );
    expect(handleVault).toHaveBeenLastCalledWith(
      { action: "status" },
      "chrome-extension://ext-id/vault.html",
      false,
    );
  });
});
