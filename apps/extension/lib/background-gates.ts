export type ExtensionPages = {
  vaultPage: string;
  accountPage: string;
  popupPage: string;
  inlineSearchPage: string;
  extensionOrigin: string;
};

export type InlineSearchSenderLike = {
  url?: string | undefined;
  origin?: string | undefined;
  frameId?: number | undefined;
  documentLifecycle?: string | undefined;
  tab?: { id?: number | undefined; active?: boolean | undefined } | undefined;
};

const AUTOFILL_VAULT_ACTIONS = new Set([
  "probe-login",
  "fill-login",
  "probe-form-autofill",
  "fill-payment-card",
  "fill-personal-info",
  "fill-totp",
  "inline-autofill-status",
]);

const QUICK_ACCESS_VAULT_ACTIONS = new Set([
  "unlock",
  "unlock-biometric",
  "verify-master-password",
  "list-items",
  "list-vault-items",
  "list-popup-data",
  "list-passkeys",
  "save-item",
  "password-history",
  "record-item-usage",
]);

export function sameSiteOrigin(a: string, b: string): boolean {
  return a === b;
}

export function isAutofillVaultAction(action: string): boolean {
  return AUTOFILL_VAULT_ACTIONS.has(action);
}

export function isSiteVaultAction(action: string): boolean {
  return action.endsWith("site-login") || action === "site-login-status";
}

export function canRunLifecycleAction(
  action: "lock-device" | "purge-account",
  page: string,
  pages: Pick<ExtensionPages, "accountPage" | "vaultPage" | "popupPage">,
): boolean {
  if (page === pages.accountPage || page === pages.vaultPage) return true;
  return action === "lock-device" && page === pages.popupPage;
}

export function checkPreAuthVaultActionGate(
  action: string,
  page: string,
  fromToolbar: boolean,
  pages: Pick<ExtensionPages, "vaultPage" | "popupPage">,
): { ok: true } | { ok: false; error: string } {
  const autofill = isAutofillVaultAction(action);
  const siteAction = isSiteVaultAction(action);
  if ((autofill || siteAction) && (page !== pages.popupPage || !fromToolbar)) {
    return {
      ok: false,
      error:
        "Open PassLuma from the browser toolbar to use browser integration.",
    };
  }
  if (
    (action === "pause-inline-autofill" ||
      action === "resume-inline-autofill" ||
      action === "list-paused-autofill-origins") &&
    page !== pages.vaultPage &&
    (page !== pages.popupPage || !fromToolbar)
  ) {
    return {
      ok: false,
      error:
        "Open PassLuma from the browser toolbar or vault settings to manage autofill.",
    };
  }
  return { ok: true };
}

export function canPageChangeVault(
  action: string,
  page: string,
  pages: Pick<ExtensionPages, "vaultPage" | "popupPage">,
): boolean {
  if (page === pages.vaultPage) return true;
  if (isAutofillVaultAction(action) || isSiteVaultAction(action)) return true;
  return page === pages.popupPage && QUICK_ACCESS_VAULT_ACTIONS.has(action);
}

const ALLOWED_EXTENSION_PROTOCOLS = new Set([
  "chrome-extension:",
  "moz-extension:",
  "safari-web-extension:",
]);

function isActiveDocumentLifecycle(
  documentLifecycle: string | undefined,
): boolean {
  return documentLifecycle === undefined || documentLifecycle === "active";
}

function isExtensionSubframeUrlMatch(
  url: string | undefined,
  origin: string | undefined,
  expectedPage: string,
  extensionOrigin: string,
): boolean {
  if (!url || !origin) return false;
  const cleanUrl = url.split("#", 1)[0] ?? "";
  if (cleanUrl === expectedPage && origin === extensionOrigin) return true;
  try {
    const parsed = new URL(cleanUrl);
    const expectedPath = new URL(expectedPage).pathname;
    // Support Chrome MV3 `use_dynamic_url: true` dynamic extension origins and
    // Firefox `moz-extension:` origins (caller enforces sender.id === browser.runtime.id).
    return (
      ALLOWED_EXTENSION_PROTOCOLS.has(parsed.protocol) &&
      parsed.pathname === expectedPath &&
      origin === parsed.origin
    );
  } catch {
    return false;
  }
}

export function isInlineSearchClaimSenderValid(
  sender: InlineSearchSenderLike,
  pages: Pick<ExtensionPages, "inlineSearchPage" | "extensionOrigin">,
): boolean {
  return Boolean(
    sender.tab?.id !== undefined &&
      isExtensionSubframeUrlMatch(
        sender.url,
        sender.origin,
        pages.inlineSearchPage,
        pages.extensionOrigin,
      ) &&
      sender.frameId !== 0 &&
      isActiveDocumentLifecycle(sender.documentLifecycle),
  );
}

export function isInlineSearchAllSenderValid(
  sender: InlineSearchSenderLike,
  session: { frameId: number; expiresAt: number } | undefined,
  pages: Pick<ExtensionPages, "inlineSearchPage" | "extensionOrigin">,
  nowMs = Date.now(),
): boolean {
  return Boolean(
    sender.tab?.id !== undefined &&
      session &&
      session.expiresAt > nowMs &&
      sender.tab.active === true &&
      isExtensionSubframeUrlMatch(
        sender.url,
        sender.origin,
        pages.inlineSearchPage,
        pages.extensionOrigin,
      ) &&
      sender.frameId === session.frameId &&
      isActiveDocumentLifecycle(sender.documentLifecycle),
  );
}
