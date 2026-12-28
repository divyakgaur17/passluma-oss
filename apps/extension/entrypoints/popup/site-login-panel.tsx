import { useActionToast } from "../../components/action-toast";
import { useCallback, useEffect, useState } from "react";
import { browser } from "wxt/browser";
import { parseUrlInfo } from "@passluma/vault-core";
import { Button, SiteAvatar } from "@passluma/ui";
import { promptSite } from "../../lib/site-login-prompts";
import {
  requestVault,
  type VaultRequest,
  type VaultResult,
} from "../../lib/vault-messages";

type SiteLogin = Extract<VaultResult, { siteLogin: unknown }>["siteLogin"];

export function SiteLoginPanel({
  site: controlledSite,
  showSetup = true,
  onRefresh,
  onSaved,
}: {
  site?: SiteLogin;
  showSetup?: boolean;
  onRefresh?: () => Promise<void>;
  onSaved: () => void;
}) {
  const [internalSite, setInternalSite] = useState<SiteLogin>(null);
  const [busy, setBusy] = useState(false);
  const showMessage = useActionToast();
  const site = controlledSite !== undefined ? controlledSite : internalSite;

  const refresh = useCallback(async () => {
    if (onRefresh) {
      await onRefresh();
      return;
    }
    const result = await requestVault({ action: "site-login-status" });
    setInternalSite("siteLogin" in result ? result.siteLogin : null);
  }, [onRefresh]);

  useEffect(() => {
    if (controlledSite === undefined) {
      void refresh().catch(() => {});
    }
  }, [controlledSite, refresh]);

  async function act(request: VaultRequest, success: string) {
    setBusy(true);

    try {
      let result = await requestVault(request);
      if (
        request.action === "enable-site-login" &&
        "error" in result &&
        result.error.includes("site access")
      ) {
        const permission = promptSite(request.origin);
        if (
          permission &&
          (await browser.permissions.request({
            origins: [permission.pattern],
          }))
        ) {
          result = await requestVault(request);
        } else {
          showMessage("Chrome site access was declined.", "error");
          return;
        }
      }
      showMessage(
        "error" in result
          ? result.error
          : "siteLoginHandled" in result
            ? result.historyWarning
              ? "Login saved. The previous password couldn’t be added to history."
              : success
            : "Unlock the vault and try again.",
        "error" in result ||
          !("siteLoginHandled" in result) ||
          result.historyWarning
          ? "error"
          : "info",
      );
      await refresh();
      if (
        request.action === "confirm-site-login" &&
        "siteLoginHandled" in result
      )
        onSaved();
    } catch {
      showMessage("Couldn’t complete the request. Try again.", "error");
    } finally {
      setBusy(false);
    }
  }

  if (!site) return null;
  const proposal = site.proposal;
  if (!showSetup && !proposal) return null;
  const targetOrigin = proposal?.origin ?? site.origin;
  const displayHost =
    parseUrlInfo(targetOrigin).displayLabel || targetOrigin;
  const headerLabel = proposal
    ? proposal.kind === "update"
      ? "Update password"
      : proposal.kind === "ambiguous"
        ? "Multiple matching logins"
        : "Save new login"
    : "Save prompts";

  return (
    <section
      aria-label="Login save prompts"
      className="pl-autofill-surface space-y-2.5 p-3"
    >
      <div className="flex items-center justify-between gap-2">
        <span className="pl-section-label">{headerLabel}</span>
        {!showSetup && site.enabled && (
          <button
            type="button"
            disabled={busy}
            aria-label="Turn off save prompts"
            className="cursor-pointer border-0 bg-transparent p-0 text-[11px] font-medium text-muted hover:text-fg disabled:opacity-50"
            onClick={() =>
              void act(
                {
                  action: "disable-site-login",
                  origin: site.origin,
                },
                "Save prompts turned off.",
              )
            }
          >
            Don’t ask here
          </button>
        )}
      </div>
      {proposal ? (
        <>
          <div className="flex min-w-0 items-center gap-2.5">
            <SiteAvatar
              title={
                proposal.kind === "update"
                  ? proposal.title || displayHost
                  : displayHost
              }
              url={targetOrigin}
              size="sm"
            />
            <div className="min-w-0 flex-1">
              <p className="m-0 truncate text-[13.5px] font-medium text-fg">
                {proposal.kind === "update"
                  ? proposal.title || displayHost
                  : displayHost}
              </p>
              <p className="m-0 truncate text-[12px] text-muted">
                {proposal.kind === "ambiguous"
                  ? `Multiple logins for ${proposal.username} — update in Vault`
                  : proposal.username}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            {proposal.kind !== "ambiguous" && (
              <Button
                size="sm"
                className="flex-1"
                disabled={busy}
                onClick={() =>
                  void act(
                    {
                      action: "confirm-site-login",
                      proposalId: proposal.id,
                      ...(proposal.kind === "update"
                        ? { editToken: proposal.editToken }
                        : {}),
                    },
                    proposal.kind === "update"
                      ? "Password updated."
                      : "Login saved.",
                  )
                }
              >
                {proposal.kind === "update" ? "Update password" : "Save login"}
              </Button>
            )}
            <Button
              size="sm"
              variant="neutral"
              disabled={busy}
              onClick={() =>
                void act(
                  {
                    action: "discard-site-login",
                    proposalId: proposal.id,
                  },
                  "Login discarded.",
                )
              }
            >
              Discard
            </Button>
          </div>
        </>
      ) : (
        <>
          {!site.enabled && (
            <p className="m-0 text-xs text-muted">
              Allow PassLuma to offer to save logins you submit on {displayHost}.
            </p>
          )}
          <Button
            size="sm"
            variant="ghost"
            disabled={busy}
            onClick={() =>
              void act(
                {
                  action: site.enabled ? "disable-site-login" : "enable-site-login",
                  origin: site.origin,
                },
                site.enabled
                  ? "Save prompts turned off."
                  : "Save prompts enabled.",
              )
            }
          >
            {site.enabled ? "Turn off save prompts" : "Enable save prompts"}
          </Button>
        </>
      )}
    </section>
  );
}
