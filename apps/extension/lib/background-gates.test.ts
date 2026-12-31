import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, test } from "vitest";
import {
  canPageChangeVault,
  canRunLifecycleAction,
  checkPreAuthVaultActionGate,
  isInlineSearchAllSenderValid,
  isInlineSearchClaimSenderValid,
  sameSiteOrigin,
} from "./background-gates";

const PAGES = {
  vaultPage: "chrome-extension://ext123/vault.html",
  accountPage: "chrome-extension://ext123/account.html",
  popupPage: "chrome-extension://ext123/popup.html",
  inlineSearchPage: "chrome-extension://ext123/inline-search.html",
  extensionOrigin: "chrome-extension://ext123",
};

describe("background sender and action gates", () => {
  test("sameSiteOrigin requires exact origin equality", () => {
    expect(sameSiteOrigin("https://app.example.com", "https://app.example.com")).toBe(true);
    expect(sameSiteOrigin("https://sub.example.com", "https://example.com")).toBe(false);
    expect(sameSiteOrigin("http://example.com", "https://example.com")).toBe(false);
  });

  test("canRunLifecycleAction allows lock-device from popup but restricts purge-account", () => {
    expect(canRunLifecycleAction("lock-device", PAGES.popupPage, PAGES)).toBe(true);
    expect(canRunLifecycleAction("lock-device", PAGES.accountPage, PAGES)).toBe(true);
    expect(canRunLifecycleAction("lock-device", PAGES.vaultPage, PAGES)).toBe(true);
    expect(canRunLifecycleAction("purge-account", PAGES.popupPage, PAGES)).toBe(false);
    expect(canRunLifecycleAction("purge-account", PAGES.accountPage, PAGES)).toBe(true);
    expect(canRunLifecycleAction("purge-account", PAGES.vaultPage, PAGES)).toBe(true);
    expect(canRunLifecycleAction("lock-device", "https://evil.example", PAGES)).toBe(false);
  });

  test("checkPreAuthVaultActionGate enforces toolbar-only autofill and vault/toolbar resume", () => {
    expect(checkPreAuthVaultActionGate("fill-login", PAGES.popupPage, true, PAGES)).toEqual({ ok: true });
    expect(checkPreAuthVaultActionGate("fill-login", PAGES.popupPage, false, PAGES).ok).toBe(false);
    expect(checkPreAuthVaultActionGate("fill-login", PAGES.vaultPage, false, PAGES).ok).toBe(false);
    expect(checkPreAuthVaultActionGate("site-login-status", PAGES.vaultPage, true, PAGES).ok).toBe(false);
    expect(checkPreAuthVaultActionGate("resume-inline-autofill", PAGES.vaultPage, false, PAGES)).toEqual({ ok: true });
    expect(checkPreAuthVaultActionGate("resume-inline-autofill", PAGES.popupPage, true, PAGES)).toEqual({ ok: true });
    expect(checkPreAuthVaultActionGate("resume-inline-autofill", PAGES.popupPage, false, PAGES).ok).toBe(false);
  });

  test("canPageChangeVault restricts popup to quick-access actions and rejects foreign pages", () => {
    expect(canPageChangeVault("list-items", PAGES.popupPage, PAGES)).toBe(true);
    expect(canPageChangeVault("list-vault-items", PAGES.popupPage, PAGES)).toBe(true);
    expect(canPageChangeVault("list-popup-data", PAGES.popupPage, PAGES)).toBe(true);
    expect(canPageChangeVault("list-popup-data", PAGES.accountPage, PAGES)).toBe(false);
    expect(canPageChangeVault("list-popup-data", "https://evil.example", PAGES)).toBe(false);
    expect(
      canPageChangeVault("verify-master-password", PAGES.popupPage, PAGES),
    ).toBe(true);
    expect(
      canPageChangeVault("record-item-usage", PAGES.popupPage, PAGES),
    ).toBe(true);
    expect(
      canPageChangeVault("record-item-usage", PAGES.accountPage, PAGES),
    ).toBe(false);
    expect(canPageChangeVault("export-csv", PAGES.popupPage, PAGES)).toBe(false);
    expect(canPageChangeVault("set-auto-lock", PAGES.popupPage, PAGES)).toBe(false);
    expect(canPageChangeVault("export-csv", PAGES.vaultPage, PAGES)).toBe(true);
    expect(canPageChangeVault("list-items", PAGES.accountPage, PAGES)).toBe(false);
    expect(canPageChangeVault("unlock", "https://evil.example", PAGES)).toBe(false);
  });

  test("inline search sender gates enforce active extension subframe and session binding", () => {
    const validSender = {
      url: `${PAGES.inlineSearchPage}#frame`,
      origin: PAGES.extensionOrigin,
      frameId: 7,
      documentLifecycle: "active",
      tab: { id: 10, active: true },
    };
    expect(isInlineSearchClaimSenderValid(validSender, PAGES)).toBe(true);
    expect(
      isInlineSearchClaimSenderValid({ ...validSender, frameId: 0 }, PAGES),
    ).toBe(false);
    expect(
      isInlineSearchClaimSenderValid(
        { ...validSender, origin: "https://evil.example" },
        PAGES,
      ),
    ).toBe(false);

    const now = 1_700_000_000_000;
    const session = { frameId: 7, expiresAt: now + 60_000 };
    expect(isInlineSearchAllSenderValid(validSender, session, PAGES, now)).toBe(true);
    expect(
      isInlineSearchAllSenderValid(
        { ...validSender, tab: { id: 10, active: false } },
        session,
        PAGES,
        now,
      ),
    ).toBe(false);
    expect(
      isInlineSearchAllSenderValid(
        { ...validSender, frameId: 8 },
        session,
        PAGES,
        now,
      ),
    ).toBe(false);
    expect(
      isInlineSearchAllSenderValid(validSender, session, PAGES, now + 60_001),
    ).toBe(false);

    // Firefox MV3 uses moz-extension:// origins and omits documentLifecycle.
    const firefoxPages = {
      inlineSearchPage: "moz-extension://ff-uuid-123/inline-search.html",
      extensionOrigin: "moz-extension://ff-uuid-123",
    };
    const firefoxSender = {
      url: "moz-extension://ff-uuid-123/inline-search.html#frame",
      origin: "moz-extension://ff-uuid-123",
      frameId: 7,
      tab: { id: 10, active: true },
    };
    expect(isInlineSearchClaimSenderValid(firefoxSender, firefoxPages)).toBe(
      true,
    );
    expect(
      isInlineSearchAllSenderValid(firefoxSender, session, firefoxPages, now),
    ).toBe(true);
    expect(
      isInlineSearchClaimSenderValid(
        { ...validSender, documentLifecycle: "prerender" },
        PAGES,
      ),
    ).toBe(false);
    expect(
      isInlineSearchAllSenderValid(
        { ...validSender, documentLifecycle: "cached" },
        session,
        PAGES,
        now,
      ),
    ).toBe(false);

    // Safari Web Extension uses safari-web-extension:// origins and omits documentLifecycle.
    const safariPages = {
      inlineSearchPage:
        "safari-web-extension://safari-uuid-456/inline-search.html",
      extensionOrigin: "safari-web-extension://safari-uuid-456",
    };
    const safariSender = {
      url: "safari-web-extension://safari-uuid-456/inline-search.html#frame",
      origin: "safari-web-extension://safari-uuid-456",
      frameId: 7,
      tab: { id: 10, active: true },
    };
    expect(isInlineSearchClaimSenderValid(safariSender, safariPages)).toBe(
      true,
    );
    expect(
      isInlineSearchAllSenderValid(safariSender, session, safariPages, now),
    ).toBe(true);
  });

  test("every popup requestVault action is permitted by canPageChangeVault or pre-auth gates", () => {
    const preAuthOrLifecycle = new Set([
      "status",
      "lock",
      "sign-out",
      "sign-out-status",
      "clear-revoked-cache",
      "lock-device",
      "purge-account",
      "setup",
      "sign-in-browser",
      "unlock-recovery",
      "upgrade-cloud",
      "recover-device",
      "refresh-vault",
      "sync-email",
      "sync-now",
      "sync-status",
      "pause-inline-autofill",
      "resume-inline-autofill",
      "list-paused-autofill-origins",
    ]);
    const popupDir = resolve(__dirname, "../entrypoints/popup");
    const popupActions = new Set<string>();
    for (const file of readdirSync(popupDir)) {
      if (!file.endsWith(".ts") && !file.endsWith(".tsx")) continue;
      const src = readFileSync(resolve(popupDir, file), "utf8");
      for (const match of src.matchAll(
        /requestVault\(\{[^}]*action:\s*"([^"]+)"/g,
      )) {
        if (match[1]) popupActions.add(match[1]);
      }
    }
    expect(popupActions.size).toBeGreaterThan(0);
    for (const action of popupActions) {
      if (preAuthOrLifecycle.has(action)) continue;
      expect(
        canPageChangeVault(action, PAGES.popupPage, PAGES),
        `Popup action "${action}" must be allowed by canPageChangeVault`,
      ).toBe(true);
    }
  });
});
