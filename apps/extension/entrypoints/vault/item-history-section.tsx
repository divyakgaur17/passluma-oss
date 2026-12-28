import { useActionToast } from "../../components/action-toast";
import { useCallback, useEffect, useState } from "react";
import {
  Clock,
  Copy,
  Eye,
  EyeOff,
  History,
  RotateCcw,
  Trash2,
} from "lucide-react";
import { Badge, Button } from "@passluma/ui";
import type { ItemRevisionEntry } from "../../lib/item-history";
import { requestVault } from "../../lib/vault-messages";

const REASON_LABELS: Record<ItemRevisionEntry["reason"], string> = {
  edit: "Edited",
  password_change: "Password changed",
  restore: "Restored",
  merge: "Merged",
};

function formatDateTime(iso: string): string {
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return iso;
  return new Date(parsed).toLocaleString();
}

export function ItemHistorySection({
  itemId,
  editToken,
  lastUsedAt,
  passwordChangedAt,
  onCopySecret,
  onRestored,
  disabled = false,
}: {
  itemId: string;
  editToken: string;
  lastUsedAt?: string | undefined;
  passwordChangedAt?: string | undefined;
  onCopySecret?: (value: string, label: string) => void;
  onRestored: () => Promise<void> | void;
  disabled?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [mutating, setMutating] = useState(false);
  const [revisions, setRevisions] = useState<ItemRevisionEntry[]>([]);
  const [revealedIds, setRevealedIds] = useState<ReadonlySet<string>>(
    new Set(),
  );
  const showError = useActionToast("error");
  const showNotice = useActionToast();

  const loadRevisions = useCallback(async () => {
    setLoading(true);

    try {
      const reply = await requestVault({ action: "item-history", itemId });
      if ("itemRevisions" in reply) {
        setRevisions(reply.itemRevisions);
      } else if ("error" in reply) {
        showError(reply.error);
      }
    } catch {
      showError("Couldn’t load revision history.");
    } finally {
      setLoading(false);
    }
  }, [itemId, showError]);

  useEffect(() => {
    setRevealedIds(new Set());

    if (open) {
      void loadRevisions();
    }
  }, [itemId, editToken, open, loadRevisions]);

  async function handleRestore(revisionId: string) {
    if (disabled || mutating) return;
    setMutating(true);

    try {
      const reply = await requestVault({
        action: "restore-item-revision",
        itemId,
        editToken,
        revisionId,
      });
      if ("itemChanged" in reply) {
        showNotice("Previous revision restored.");
        await onRestored();
      } else {
        showError(
          "error" in reply ? reply.error : "Couldn’t restore that revision.",
        );
      }
    } catch {
      showError("Couldn’t restore that revision.");
    } finally {
      setMutating(false);
    }
  }

  async function handleDeleteEntry(revisionId?: string) {
    if (disabled || mutating) return;
    setMutating(true);

    try {
      const reply = await requestVault({
        action: "delete-item-revision",
        itemId,
        ...(revisionId ? { revisionId } : {}),
      });
      if ("itemRevisions" in reply) {
        setRevisions(reply.itemRevisions);
        showNotice(
          revisionId ? "Revision removed from history." : "History cleared.",
        );
      } else {
        showError("error" in reply ? reply.error : "Couldn’t update history.");
      }
    } catch {
      showError("Couldn’t update history.");
    } finally {
      setMutating(false);
    }
  }

  return (
    <div className="space-y-3 border-t border-border-subtle pt-4">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
        <div className="flex flex-wrap items-center gap-3">
          {lastUsedAt && (
            <span className="inline-flex items-center gap-1.5">
              <Clock className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                Last used:{" "}
                <strong className="font-medium text-fg">
                  {formatDateTime(lastUsedAt)}
                </strong>
              </span>
            </span>
          )}
          {passwordChangedAt && (
            <span>
              Password changed:{" "}
              <strong className="font-medium text-fg">
                {formatDateTime(passwordChangedAt)}
              </strong>
            </span>
          )}
        </div>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          aria-expanded={open}
          onClick={() => setOpen((prev) => !prev)}
        >
          <History className="h-3.5 w-3.5" aria-hidden="true" />
          {open ? "Hide revision history" : "Revision history"}
        </Button>
      </div>

      {open && (
        <div className="space-y-2.5 rounded-lg border border-border-subtle bg-bg p-3.5">
          {loading ? (
            <p className="m-0 text-xs text-muted" role="status">
              Loading history…
            </p>
          ) : revisions.length === 0 ? (
            <p className="m-0 text-xs text-muted">No history yet.</p>
          ) : (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h4 className="m-0 text-sm font-medium text-heading">
                  Revision history
                </h4>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  disabled={disabled || mutating}
                  onClick={() => void handleDeleteEntry()}
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Clear history
                </Button>
              </div>
              <ul className="m-0 list-none divide-y divide-border-subtle p-0">
              {revisions.map((entry) => {
                const revealed = revealedIds.has(entry.revisionId);
                return (
                  <li
                    key={entry.revisionId}
                    className="py-2.5 first:pt-0 last:pb-0 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <Badge
                          variant={
                            entry.reason === "password_change"
                              ? "accent"
                              : "neutral"
                          }
                        >
                          {REASON_LABELS[entry.reason]}
                        </Badge>
                        <time
                          className="text-xs text-muted"
                          dateTime={entry.savedAt}
                        >
                          {formatDateTime(entry.savedAt)}
                        </time>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <Button
                          type="button"
                          size="sm"
                          variant="accentSecondary"
                          disabled={disabled || mutating}
                          onClick={() => void handleRestore(entry.revisionId)}
                        >
                          <RotateCcw
                            className="h-3.5 w-3.5"
                            aria-hidden="true"
                          />
                          Restore
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          aria-label="Delete revision"
                          disabled={disabled || mutating}
                          onClick={() =>
                            void handleDeleteEntry(entry.revisionId)
                          }
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                        </Button>
                      </div>
                    </div>

                    <div className="text-xs text-muted">
                      Saved title:{" "}
                      <span className="text-fg">{entry.snapshot.title}</span>
                      {entry.changedFields.length > 0 && (
                        <span>
                          {" "}
                          · Changed: {entry.changedFields.join(", ")}
                        </span>
                      )}
                    </div>

                    {entry.previousPassword && (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-border-subtle bg-elevated/40 px-2.5 py-1.5 text-xs">
                        <span className="font-mono break-all text-fg">
                          {revealed ? entry.previousPassword : "••••••••••••"}
                        </span>
                        <div className="flex items-center gap-1">
                          <Button
                            type="button"
                            size="sm"
                            variant="ghost"
                            onClick={() =>
                              setRevealedIds((prev) => {
                                const next = new Set(prev);
                                if (next.has(entry.revisionId))
                                  next.delete(entry.revisionId);
                                else next.add(entry.revisionId);
                                return next;
                              })
                            }
                          >
                            {revealed ? (
                              <EyeOff
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                            ) : (
                              <Eye
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                            )}
                            {revealed ? "Hide" : "Reveal"}
                          </Button>
                          {onCopySecret && (
                            <Button
                              type="button"
                              size="sm"
                              variant="ghost"
                              onClick={() =>
                                onCopySecret(
                                  entry.previousPassword!,
                                  "Previous password",
                                )
                              }
                            >
                              <Copy
                                className="h-3.5 w-3.5"
                                aria-hidden="true"
                              />
                              Copy
                            </Button>
                          )}
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
            </>
          )}
        </div>
      )}
    </div>
  );
}
