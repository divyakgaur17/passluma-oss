import { useActionToast } from "../../components/action-toast";
import { VaultDrawer, VaultDrawerSection } from "./vault-drawer";
import {
  useEffect,
  useMemo,
  useState,
  type FormEvent,
} from "react";
import {
  ExternalLink,
  Lock,
  MoreHorizontal,
  Trash2,
} from "lucide-react";
import type { PasskeyRecordPlaintext } from "@passluma/crypto";
import {
  ActionPopover,
  Button,
  buttonVariants,
  cn,
  EmptyState,
  FloatingLabelInput,
  FloatingLabelTextarea,
  ModalDialog,
  PageHeader,
  StatusBanner,
  PassLumaLoader,
  VaultPasskeyIcon,
} from "@passluma/ui";
import { formatRelativeTime } from "../../lib/item-history";
import {
  requestVault,
  type DecryptedUniversalItem,
  type TypedItemInput,
} from "../../lib/vault-messages";
import {
  SortableHeaderButton,
  VaultItemIcon,
  onRowBackgroundClick,
  useVaultAction,
} from "./vault-shared";

type DecryptedPasskeyItem = Omit<DecryptedUniversalItem, "plaintext"> & {
  plaintext: PasskeyRecordPlaintext;
};

function isPasskeyItem(
  item: DecryptedUniversalItem,
): item is DecryptedPasskeyItem {
  return item.plaintext.schema === 2 && item.plaintext.type === "PASSKEY";
}

function passkeyAccountLabel(p: PasskeyRecordPlaintext): string {
  return p.userDisplayName || p.userName || p.rpId;
}

export function PasskeysWorkspace({
  vaultItems,
  loading,
  loadError,
  initialSelectedItemId,
  onConsumedInitialSelection,
  onRefresh,
  passkeysEnabled,
  onOpenSettings,
}: {
  vaultItems: readonly DecryptedUniversalItem[];
  loading: boolean;
  loadError: string;
  initialSelectedItemId?: string;
  onConsumedInitialSelection?: () => void;
  onRefresh: () => Promise<void>;
  passkeysEnabled: boolean;
  onOpenSettings: () => void;
}) {
  const [sortBy, setSortBy] = useState<"title" | "lastUsed">("lastUsed");
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("desc");

  function toggleSort(column: "title" | "lastUsed") {
    if (sortBy === column) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(column);
      setSortDirection(column === "lastUsed" ? "desc" : "asc");
    }
  }

  const items = useMemo(() => {
    const dir = sortDirection === "asc" ? 1 : -1;
    return vaultItems
      .filter(isPasskeyItem)
      .filter((item) => !item.plaintext.trashedAt)
      .sort((a, b) => {
        if (sortBy === "title") {
          return (
            a.plaintext.title.localeCompare(b.plaintext.title, undefined, {
              sensitivity: "base",
            }) * dir
          );
        }
        return (
          (a.lastUsedAt ?? a.plaintext.updatedAt).localeCompare(
            b.lastUsedAt ?? b.plaintext.updatedAt,
          ) * dir
        );
      });
  }, [vaultItems, sortBy, sortDirection]);
  const [selected, setSelected] = useState<DecryptedPasskeyItem>();
  const [confirmDelete, setConfirmDelete] = useState<DecryptedPasskeyItem>();
  const showActionError = useActionToast("error");
  const showActionNotice = useActionToast();
  const { busy, runAction } = useVaultAction({
    onRefresh,
    onError: showActionError,
    onNotice: showActionNotice,
    fallbackError: "Couldn’t update this passkey. Try again.",
    onLocked: () => {
      setSelected(undefined);
      setConfirmDelete(undefined);
    },
    onSuccess: () => {
      setConfirmDelete(undefined);
    },
  });

  useEffect(() => {
    if (!initialSelectedItemId) return;
    const match = items.find((i) => i.itemId === initialSelectedItemId);
    if (match) {
      setSelected(match);
      onConsumedInitialSelection?.();
    }
  }, [initialSelectedItemId, items, onConsumedInitialSelection]);

  useEffect(() => {
    if (!selected) return;
    const updated = items.find((i) => i.itemId === selected.itemId);
    if (!updated) {
      setSelected(undefined);
    } else if (updated.editToken !== selected.editToken) {
      setSelected(updated);
    }
  }, [items, selected]);

  function deletePasskey(item: DecryptedPasskeyItem) {
    void runAction(
      () =>
        requestVault({
          action: "change-vault-item",
          itemId: item.itemId,
          editToken: item.editToken,
          operation: "delete",
        }),
      "Passkey deleted.",
    );
  }

  return (
    <section aria-labelledby="passkeys-heading" className="vault-page">
      <PageHeader title="Passkeys" headingId="passkeys-heading" />

      {!passkeysEnabled && (
        <StatusBanner tone="warning">
          <span>
            Website passkeys are currently turned off in browser settings.
          </span>{" "}
          <button
            type="button"
            className="underline font-medium bg-transparent border-0 p-0 text-current cursor-pointer"
            onClick={onOpenSettings}
          >
            Enable in Settings
          </button>
        </StatusBanner>
      )}

      {loadError && <StatusBanner tone="danger">{loadError}</StatusBanner>}
      {loading && !loadError && (
        <PassLumaLoader size="sm" label="Loading Passkeys…" className="py-16" />
      )}
      {!loading && items.length === 0 && (
        <EmptyState
          icon={VaultPasskeyIcon}
          title="No passkeys yet"
          description="Create a passkey on any supported website to save it here."
        />
      )}
      {items.length > 0 && (
        <div className="vault-login-list">
          <div className="vault-list-columns vault-list-columns--compact vault-list-header">
            <SortableHeaderButton
              label="Item name"
              active={sortBy === "title"}
              direction={sortDirection}
              onClick={() => toggleSort("title")}
            />
            <SortableHeaderButton
              label="Last used"
              active={sortBy === "lastUsed"}
              direction={sortDirection}
              className="vault-col-secondary-hide"
              onClick={() => toggleSort("lastUsed")}
            />
            <span className="sr-only">Actions</span>
          </div>
          <ul className="m-0 list-none p-0">
            {items.map((item) => {
              const lastUsed = item.lastUsedAt ?? item.plaintext.lastUsedAt;
              const websiteHref =
                item.plaintext.origin ?? `https://${item.plaintext.rpId}`;
              return (
                <li
                  key={item.itemId}
                  className={cn(
                    "vault-list-columns vault-list-columns--compact vault-login-row",
                    selected?.itemId === item.itemId &&
                      "vault-login-row--selected",
                  )}
                  onClick={(e) =>
                    onRowBackgroundClick(e, () => setSelected(item))
                  }
                >
                  <button
                    type="button"
                    data-vault-item-row={item.itemId}
                    className="flex min-w-0 items-center gap-3 self-stretch py-2.5 text-start bg-transparent border-0 cursor-pointer"
                    onClick={() => setSelected(item)}
                  >
                    <VaultItemIcon
                      type="LOGIN"
                      title={item.plaintext.title}
                      url={websiteHref}
                    />
                    <span className="min-w-0 flex-1">
                      <span className="vault-login-name block truncate">
                        {item.plaintext.title}
                      </span>
                      <span className="vault-login-meta">
                        <span className="truncate">
                          {passkeyAccountLabel(item.plaintext)}
                        </span>
                      </span>
                    </span>
                  </button>
                  <span className="vault-col-secondary-hide vault-cell-muted truncate">
                    {formatRelativeTime(lastUsed, Date.now(), "—")}
                  </span>
                  <ActionPopover
                    label={`Actions for ${item.plaintext.title}`}
                    className={cn(
                      buttonVariants({ variant: "ghost", size: "icon" }),
                      "text-accent-text hover:text-accent-text",
                    )}
                    trigger={
                      <MoreHorizontal className="size-5" aria-hidden="true" />
                    }
                  >
                    <button
                      type="button"
                      className="pl-popover-item"
                      onClick={() => setSelected(item)}
                    >
                      Open
                    </button>
                    <button
                      type="button"
                      className="pl-popover-item text-danger-text"
                      onClick={() => setConfirmDelete(item)}
                    >
                      Delete
                    </button>
                  </ActionPopover>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {selected && (
        <PasskeyDetailDrawer
          item={selected}
          busy={busy}
          onClose={() => setSelected(undefined)}
          onSave={async (plaintext) => {
            await runAction(
              () =>
                requestVault({
                  action: "save-vault-item",
                  target: {
                    itemId: selected.itemId,
                    editToken: selected.editToken,
                  },
                  plaintext,
                }),
              "Passkey saved.",
            );
          }}
          onDelete={() => setConfirmDelete(selected)}
        />
      )}

      {confirmDelete && (
        <ModalDialog
          open
          title="Delete passkey?"
          onClose={() => setConfirmDelete(undefined)}
        >
          <p className="m-0 text-sm text-muted">
            Delete the passkey for{" "}
            <strong className="text-fg">
              {passkeyAccountLabel(confirmDelete.plaintext)}
            </strong>{" "}
            on <strong className="text-fg">{confirmDelete.plaintext.rpId}</strong>
            ? Make sure you have another way to sign in before deleting it.
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <Button
              type="button"
              variant="neutral"
              disabled={busy}
              onClick={() => setConfirmDelete(undefined)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy}
              onClick={() => deletePasskey(confirmDelete)}
            >
              Delete
            </Button>
          </div>
        </ModalDialog>
      )}
    </section>
  );
}

function PasskeyDetailDrawer({
  item,
  busy,
  onClose,
  onSave,
  onDelete,
}: {
  item: DecryptedPasskeyItem;
  busy: boolean;
  onClose: () => void;
  onSave: (plaintext: TypedItemInput) => Promise<void>;
  onDelete: () => void;
}) {
  const [title, setTitle] = useState(item.plaintext.title);
  const [notes, setNotes] = useState(item.plaintext.notes);

  useEffect(() => {
    setTitle(item.plaintext.title);
    setNotes(item.plaintext.notes);
  }, [item]);

  const dirty =
    title.trim() !== item.plaintext.title || notes !== item.plaintext.notes;

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    const cleanedTitle =
      title.trim() || item.plaintext.rpName || item.plaintext.rpId;
    const {
      schema: _s,
      createdAt: _c,
      updatedAt: _u,
      trashedAt: _t,
      ...rest
    } = item.plaintext;
    void _s;
    void _c;
    void _u;
    void _t;
    await onSave({
      ...rest,
      title: cleanedTitle,
      notes,
    });
  }

  const websiteHref = item.plaintext.origin ?? `https://${item.plaintext.rpId}`;
  const usernameValue = passkeyAccountLabel(item.plaintext);

  return (
    <VaultDrawer
      title={item.plaintext.title}
      icon={
        <VaultItemIcon
          type="LOGIN"
          title={item.plaintext.title}
          url={websiteHref}
          size="lg"
        />
      }
      hasUnsavedChanges={dirty}
      onClose={onClose}
    >
      <form
        id="passkey-detail-form"
        className="vault-login-form"
        onSubmit={(e) => void handleSubmit(e)}
      >
        <div className="vault-login-form-body vault-drawer-body">
          <VaultDrawerSection title="Passkey details">
            <div className="pl-floating-field" data-filled="true">
              <label htmlFor="passkey-username">Username</label>
              <div
                id="passkey-username"
                className="pl-field flex items-center gap-2 text-fg"
                aria-readonly="true"
              >
                <Lock
                  className="size-3.5 shrink-0 text-muted"
                  aria-hidden="true"
                />
                <span className="truncate">{usernameValue}</span>
              </div>
            </div>

            <FloatingLabelInput
              id="passkey-website"
              label="Website"
              value={item.plaintext.rpId}
              readOnly
              trailing={
                <a
                  href={websiteHref}
                  target="_blank"
                  rel="noreferrer"
                  className="pl-field-action text-accent-text"
                  aria-label={`Open ${item.plaintext.rpId}`}
                  title={`Open ${item.plaintext.rpId}`}
                >
                  <ExternalLink aria-hidden="true" />
                </a>
              }
            />

            <FloatingLabelTextarea
              id="passkey-note"
              label="Note"
              rows={3}
              value={notes}
              maxLength={16384}
              disabled={busy}
              onChange={(e) => setNotes(e.target.value)}
            />
          </VaultDrawerSection>

          <VaultDrawerSection title="Item organization">
            <FloatingLabelInput
              id="passkey-item-name"
              label="Item name"
              value={title}
              maxLength={256}
              disabled={busy}
              onChange={(e) => setTitle(e.target.value)}
            />
          </VaultDrawerSection>
        </div>

        <footer className="vault-detail-footer">
          <Button
            type="button"
            size="icon"
            variant="ghost"
            className="mr-auto text-danger-text hover:text-danger-text"
            aria-label="Delete passkey"
            title="Delete passkey"
            disabled={busy}
            onClick={onDelete}
          >
            <Trash2 className="size-4" aria-hidden="true" />
          </Button>
          {dirty && (
            <Button type="submit" variant="primary" disabled={busy}>
              Save
            </Button>
          )}
          <Button
            type="button"
            variant="neutral"
            disabled={busy}
            onClick={onClose}
          >
            {dirty ? "Cancel" : "Close"}
          </Button>
        </footer>
      </form>
    </VaultDrawer>
  );
}
