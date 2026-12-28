import { Button, ModalDialog } from "@passluma/ui";
import type { SignOutMode, SignOutStatus } from "../lib/vault-messages";

export function SignOutDialog({
  prompt,
  busy,
  onChoose,
  onCancel,
}: {
  prompt: SignOutStatus | null;
  busy: boolean;
  onChoose: (mode: SignOutMode) => void;
  onCancel: () => void;
}) {
  const unsynced = prompt?.unsyncedCount ?? 0;
  const localOnly = prompt?.localOnlyCount ?? 0;
  const description = prompt?.blocked
    ? `Sync is paused and ${unsynced > 0 ? `${unsynced} pending ${unsynced === 1 ? "edit hasn’t" : "edits haven’t"} synced` : "your local encrypted cache has unresolved changes"}.`
    : unsynced > 0
      ? `You have ${unsynced} unsynced ${unsynced === 1 ? "edit" : "edits"} in this browser${prompt?.email ? ` for ${prompt.email}` : ""}.`
      : `Your local vault has ${localOnly} ${localOnly === 1 ? "item that isn’t" : "items that aren’t"} synced to the cloud.`;

  return (
    <ModalDialog
      className="pl-auth pl-auth-dialog"
      open={Boolean(prompt)}
      dismissible={!busy}
      onClose={onCancel}
      title="Handle cached vault before signing out"
      description={description}
      focusOnTitleChange
    >
      <p className="m-0 text-sm text-muted leading-relaxed">
        Keeping the encrypted cache preserves your offline changes for{" "}
        {prompt?.email ?? "this account"} while signing this browser out. Other
        accounts won’t see this cache. Discarding permanently removes local
        unsynced changes.
      </p>


      <div className="flex flex-col gap-2 pt-1">
        {prompt?.canSyncNow && unsynced > 0 && !prompt.blocked && (
          <Button
            type="button"
            variant="primary"
            disabled={busy}
            onClick={() => onChoose("sync")}
          >
            {busy ? "Working…" : "Sync & sign out"}
          </Button>
        )}
        <Button
          type="button"
          variant={
            prompt?.canSyncNow && unsynced > 0 && !prompt.blocked
              ? "secondary"
              : "primary"
          }
          disabled={busy}
          onClick={() => onChoose("keep-cache")}
        >
          Keep encrypted cache &amp; sign out
        </Button>
        <Button
          type="button"
          variant="destructive"
          disabled={busy}
          onClick={() => onChoose("discard-cache")}
        >
          {unsynced > 0
            ? "Discard unsynced edits & sign out"
            : "Delete local cache & sign out"}
        </Button>
        <Button
          type="button"
          variant="ghost"
          autoFocus
          disabled={busy}
          onClick={onCancel}
        >
          Cancel
        </Button>
      </div>
    </ModalDialog>
  );
}
