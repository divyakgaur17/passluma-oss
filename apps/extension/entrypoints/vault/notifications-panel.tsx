import { useActionToast } from "../../components/action-toast";
import { useState } from "react";
import { Bell } from "lucide-react";
import {
  Button,
  Checkbox,
  EmptyState,
  PageHeader,
  PassLumaLoader,
  StatusBanner,
} from "@passluma/ui";
import type { DecryptedUniversalItem } from "../../lib/vault-messages";
import type {
  NotificationChange,
  VaultInbox,
} from "../../lib/vault-notifications";

const categories = [
  ["account", "Account security changes"],
  ["sharing", "Shared item invitations"],
  ["card", "Payment card expiry"],
  ["document", "Identity document expiry"],
] as const;

export function NotificationsPanel({
  inbox,
  items,
  loading,
  loadError,
  onOpenSharing,
  onOpenItem,
  onRefresh,
  onChange,
}: {
  inbox: VaultInbox | null;
  items: DecryptedUniversalItem[];
  loading: boolean;
  loadError: string;
  onOpenSync?: () => void;
  onOpenSharing?: () => void;
  onOpenItem: (item: DecryptedUniversalItem) => void;
  onRefresh: () => Promise<unknown>;
  onChange: (scope: string, change: NotificationChange) => Promise<void>;
}) {
  const [pending, setPending] = useState<NotificationChange>();
  const saving = Boolean(pending);
  const showError = useActionToast("error");
  const [preferencesOpen, setPreferencesOpen] = useState(false);
  async function change(action: NotificationChange) {
    if (!inbox || saving) return;
    setPending(action);

    try {
      await onChange(inbox.scope, action);
    } catch (cause) {
      showError(
        cause instanceof Error
          ? cause.message
          : "Couldn’t update notifications.",
      );
    } finally {
      setPending(undefined);
    }
  }

  const byId = new Map(items.map((item) => [item.itemId, item]));
  return (
    <div className="pl-page-section">
      <PageHeader title="Notifications">
        {inbox && (
          <Button
            variant="neutral"
            aria-expanded={preferencesOpen}
            onClick={() => setPreferencesOpen(!preferencesOpen)}
          >
            Preferences
          </Button>
        )}
      </PageHeader>
      {preferencesOpen && inbox && (
        <fieldset
          className="space-y-2 rounded-lg border border-border bg-surface p-5"
          disabled={saving}
        >
          <legend className="px-1 pl-section-label">
            Show alerts on this browser
          </legend>
          {categories.map(([kind, label]) => (
            <label className="flex items-center gap-2.5 text-sm cursor-pointer" key={kind}>
              <Checkbox
                checked={
                  pending?.operation === "preference" && pending.kind === kind
                    ? pending.enabled
                    : !inbox.muted.includes(kind)
                }
                onChange={(event) =>
                  void change({
                    operation: "preference",
                    kind,
                    enabled: event.target.checked,
                  })
                }
              />
              {label}
            </label>
          ))}
        </fieldset>
      )}
      {loadError || (!loading && !inbox) ? (
        <StatusBanner tone="danger">
          {loadError || "Couldn’t read private notifications on this browser."}
          <Button variant="ghost" size="sm" onClick={() => void onRefresh()}>
            Retry
          </Button>
        </StatusBanner>
      ) : loading || !inbox ? (
        <PassLumaLoader
          size="sm"
          label="Checking notifications…"
          className="py-16"
        />
      ) : (
        <div>
          <header className="mb-3 flex flex-wrap items-center justify-between gap-2">
            {inbox.entries.some((entry) => !entry.read) && (
              <Button
                size="sm"
                variant="neutral"
                disabled={saving}
                onClick={() => void change({ operation: "read-all" })}
              >
                Mark all as read
              </Button>
            )}
          </header>
          {(["Account security", "Private vault alerts"] as const).map(
            (section) => {
              const entries = inbox.entries.filter(
                (entry) =>
                  (entry.kind === "account") ===
                  (section === "Account security"),
              );
              if (section === "Account security" && !entries.length)
                return null;
              return (
                <section key={section} aria-label={section} className="mb-6">
                  <h3 className="mb-2.5 pl-section-label">
                    {section}
                  </h3>
                  {entries.length === 0 ? (
                    <EmptyState
                      icon={Bell}
                      title="No private vault alerts"
                      description="Sharing and expiry alerts appear here when they need your attention."
                    />
                  ) : (
                    <ul className="m-0 list-none rounded-lg border border-border bg-surface p-0 overflow-hidden">
                      {entries.map((entry) => {
                        const item = entry.itemId
                          ? byId.get(entry.itemId)
                          : undefined;
                        return (
                          <li
                            key={entry.id}
                            className="flex flex-wrap items-center gap-3 px-6 py-3.5 hover:bg-hover transition-colors"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-2">
                                {!entry.read && (
                                  <span className="size-2 shrink-0 rounded-full bg-accent">
                                    <span className="sr-only">Unread</span>
                                  </span>
                                )}
                                <span className="font-medium">
                                  {entry.message}
                                </span>
                              </div>
                              {item && (
                                <button
                                  className="block max-w-full truncate text-sm text-accent-text hover:underline"
                                  onClick={() => onOpenItem(item)}
                                >
                                  {item.plaintext.title}
                                </button>
                              )}
                              {entry.kind === "sharing" && onOpenSharing && (
                                <button
                                  type="button"
                                  className="block text-sm text-accent-text hover:underline"
                                  onClick={onOpenSharing}
                                >
                                  Open Sharing Center
                                </button>
                              )}
                              <time
                                className="text-xs text-muted"
                                dateTime={new Date(
                                  entry.detectedAt,
                                ).toISOString()}
                              >
                                {entry.kind !== "account" && "Detected "}
                                {new Date(entry.detectedAt).toLocaleString()}
                              </time>
                            </div>
                            {!entry.read && (
                              <Button
                                size="sm"
                                variant="ghost"
                                disabled={saving}
                                onClick={() =>
                                  void change({
                                    operation: "read",
                                    id: entry.id,
                                  })
                                }
                              >
                                Mark as read
                              </Button>
                            )}
                            <Button
                              size="sm"
                              variant="ghost"
                              disabled={saving}
                              onClick={() =>
                                void change({
                                  operation: "dismiss",
                                  id: entry.id,
                                })
                              }
                            >
                              Dismiss
                            </Button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </section>
              );
            },
          )}
        </div>
      )}
    </div>
  );
}
