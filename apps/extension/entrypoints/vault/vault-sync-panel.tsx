import { useActionToast } from "../../components/action-toast";
import { useEffect, useState } from "react";
import { browser } from "wxt/browser";
import { Button } from "@passluma/ui";
import { requestVault, type VaultSyncStatus } from "../../lib/vault-messages";

export function VaultSyncPanel({
  onError,
}: {
  onError: (message: string) => void;
}) {
  const [status, setStatus] = useState<VaultSyncStatus>();
  const [working, setWorking] = useState(false);

  useEffect(() => {
    let active = true;
    let request = 0;
    async function refresh() {
      const current = ++request;
      try {
        const result = await requestVault({ action: "sync-status" });
        if (active && current === request && "sync" in result)
          setStatus(result.sync);
      } catch {
        // The vault view handles a stopped or locked worker.
      }
    }
    function changed(message: { vaultSyncChanged?: boolean }) {
      if (message.vaultSyncChanged) void refresh();
    }
    browser.runtime.onMessage.addListener(changed);
    void refresh();
    return () => {
      active = false;
      browser.runtime.onMessage.removeListener(changed);
    };
  }, []);

  async function resolve(
    conflict: VaultSyncStatus["conflicts"][number],
    choice: "local" | "cloud" | "both",
  ) {
    setWorking(true);
    onError("");
    try {
      const result = await requestVault({
        action: "resolve-sync",
        itemId: conflict.itemId,
        mutationId: conflict.mutationId,
        cloudRevision: conflict.cloudRevision,
        choice,
      });
      if ("error" in result) onError(result.error);
    } catch {
      onError("Couldn’t resolve the conflict. Try again.");
    } finally {
      setWorking(false);
    }
  }

  return (
    <section className="vault-settings-section" aria-label="Sync">
      <h3 className="pl-section-label">Sync</h3>
      <div className="vault-settings-list">
        <div className="vault-settings-row">
          <div className="vault-settings-row-info">
            <span className="vault-settings-row-title">Cloud sync</span>
            <p className="vault-settings-row-desc" role="status">
              {status
                ? `${status.pending} pending · ${status.message}`
                : "Checking sync status…"}
            </p>
          </div>
          <div className="vault-settings-row-control">
            <Button
              size="sm"
              variant="secondary"
              disabled={status?.blocked || working}
              onClick={() => {
                void requestVault({ action: "sync-now" })
                  .then((result) => {
                    if ("error" in result) onError(result.error);
                  })
                  .catch(() => onError("Couldn’t start sync."));
              }}
            >
              Sync now
            </Button>
          </div>
        </div>
        {status?.conflicts.map((conflict) => (
          <section
            key={conflict.itemId}
            className="p-4 bg-bg space-y-3"
          >
            <h4 className="text-sm font-medium text-heading m-0">
              {conflict.secureNote
                ? "Review note conflict"
                : "Review credential conflict"}
            </h4>
            <dl className="grid sm:grid-cols-2 gap-3 text-sm break-words m-0">
              <div>
                <dt className="text-muted">This browser</dt>
                <dd className="m-0">
                  {conflict.local
                    ? [conflict.local.title, conflict.local.username]
                        .filter(Boolean)
                        .join(" · ")
                    : "Deleted"}
                </dd>
              </div>
              <div>
                <dt className="text-muted">Cloud vault</dt>
                <dd className="m-0">
                  {conflict.cloud
                    ? [conflict.cloud.title, conflict.cloud.username]
                        .filter(Boolean)
                        .join(" · ")
                    : "Deleted"}
                </dd>
              </div>
            </dl>
            {conflict.differences.length > 0 && (
              <p className="text-sm text-muted m-0">
                Different fields include {conflict.differences.join(", ")}.
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              {!conflict.blockKeepLocal && (
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={working || status.blocked}
                  onClick={() => void resolve(conflict, "local")}
                >
                  Keep this browser’s change
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                disabled={working || status.blocked}
                onClick={() => void resolve(conflict, "cloud")}
              >
                Use cloud version
              </Button>
              {conflict.local &&
                (conflict.cloud || conflict.copyAfterDeletion) && (
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={working || status.blocked}
                    onClick={() => void resolve(conflict, "both")}
                  >
                    {conflict.copyAfterDeletion
                      ? "Save as a new note"
                      : "Keep both copies"}
                  </Button>
                )}
            </div>
          </section>
        ))}
      </div>
    </section>
  );
}

export function VaultSyncSummary({
  status: externalStatus,
  onStatus,
  suppressAttention = false,
}: {
  status?: VaultSyncStatus | undefined;
  onStatus?: ((status: VaultSyncStatus) => void) | undefined;
  suppressAttention?: boolean;
}) {
  const [internalStatus, setInternalStatus] = useState<VaultSyncStatus>();
  const status = externalStatus ?? internalStatus;
  const showError = useActionToast("error");
  useEffect(() => {
    if (externalStatus !== undefined) return;
    let active = true;
    let request = 0;
    async function refresh() {
      const current = ++request;
      const result = await requestVault({ action: "sync-status" }).catch(
        () => null,
      );
      if (active && current === request && result && "sync" in result) {
        setInternalStatus(result.sync);
        onStatus?.(result.sync);
      }
    }
    function changed(message: { vaultSyncChanged?: boolean }) {
      if (message.vaultSyncChanged) void refresh();
    }
    browser.runtime.onMessage.addListener(changed);
    void refresh();
    return () => {
      active = false;
      browser.runtime.onMessage.removeListener(changed);
    };
  }, [externalStatus, onStatus]);
  const isTransientConnectivityIssue = Boolean(
    status?.message &&
      (status.message.startsWith("Offline.") ||
        status.message.startsWith("Sync couldn’t reach the vault service.") ||
        status.message.startsWith("Sync is unavailable on the vault service.")),
  );
  const showAttention =
    !suppressAttention &&
    Boolean(status?.needsAttention && !isTransientConnectivityIssue);
  if (!status?.blocked && !status?.conflicts.length && !showAttention)
    return null;
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-subtle px-5 py-3">
      <p className="m-0 text-sm text-muted" role="status">
        {status
          ? `${status.message}${status.pending ? ` ${status.pending} ${status.pending === 1 ? "change" : "changes"} pending.` : ""}`
          : "Checking encrypted vault sync…"}
      </p>
      <Button
        size="sm"
        variant="secondary"
        disabled={status?.blocked}
        onClick={() => {
          void requestVault({ action: "sync-now" })
            .then((result) => {
              if ("error" in result) showError(result.error);
            })
            .catch(() => showError("Couldn’t start sync. Try again."));
        }}
      >
        Sync now
      </Button>
    </div>
  );
}
