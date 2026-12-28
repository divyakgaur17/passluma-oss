import { useActionToast } from "../../components/action-toast";
import { VaultDrawer } from "./vault-drawer";
import { useMemo, useState, type FormEvent } from "react";
import {
  ArrowLeft,
  MoreHorizontal,
  Pencil,
  Plus,
  Star,
  Trash2,
  UserPlus,
  X,
} from "lucide-react";
import { getVaultRecordType, type VaultItemType } from "@passluma/crypto";
import {
  vaultItemSubtitle,
  vaultItemTypeLabel,
} from "@passluma/vault-core";
import {
  ActionPopover,
  Button,
  buttonVariants,
  Checkbox,
  EmptyState,
  FloatingLabelInput,
  ModalDialog,
  PageHeader,
  VaultCollectionIcon,
  cn,
  getSecureNoteColorHex,
} from "@passluma/ui";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
} from "../../lib/vault-messages";
import { VaultItemIcon, useVaultAction } from "./vault-shared";

export function CollectionsWorkspace({
  collections,
  vaultItems,
  selectedCollectionId,
  createModalOpen,
  onCloseCreateModal,
  onOpenCreateModal,
  onSelectCollection,
  onOpenItem,
  onShareCollection,
  onRefresh,
}: {
  collections: readonly DecryptedCollection[];
  vaultItems: readonly DecryptedUniversalItem[];
  selectedCollectionId?: string;
  createModalOpen: boolean;
  onCloseCreateModal: () => void;
  onOpenCreateModal: () => void;
  onSelectCollection: (collectionId: string | undefined) => void;
  onOpenItem: (item: DecryptedUniversalItem) => void;
  onShareCollection?: (collection: DecryptedCollection) => void;
  onRefresh: () => Promise<void>;
}) {
  const activeItems = useMemo(
    () => vaultItems.filter((item) => !item.plaintext.trashedAt),
    [vaultItems],
  );
  const selectedCollection = useMemo(
    () => collections.find((c) => c.itemId === selectedCollectionId),
    [collections, selectedCollectionId],
  );

  const [selectedItemIds, setSelectedItemIds] = useState<string[]>([]);
  const [renameTarget, setRenameTarget] = useState<DecryptedCollection>();
  const [deleteTarget, setDeleteTarget] = useState<DecryptedCollection>();
  const [addItemsOpen, setAddItemsOpen] = useState(false);
  const showError = useActionToast("error");
  const showNotice = useActionToast();
  const { busy, runAction } = useVaultAction({
    onRefresh,
    onError: showError,
    onNotice: showNotice,
    fallbackError: "Couldn’t update this collection. Try again.",
    onLocked: () => {
      setRenameTarget(undefined);
      setDeleteTarget(undefined);
      setAddItemsOpen(false);
      onCloseCreateModal();
    },
    onSuccess: () => {
      setRenameTarget(undefined);
      setDeleteTarget(undefined);
      setAddItemsOpen(false);
      setSelectedItemIds([]);
      onCloseCreateModal();
    },
  });

  const countByCollectionId = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of activeItems) {
      for (const colId of item.plaintext.collectionIds ?? []) {
        counts.set(colId, (counts.get(colId) ?? 0) + 1);
      }
    }
    return counts;
  }, [activeItems]);

  const collator = useMemo(
    () => new Intl.Collator(undefined, { numeric: true, sensitivity: "base" }),
    [],
  );
  const sortedCollections = useMemo(
    () =>
      [...collections].sort((a, b) =>
        collator.compare(a.plaintext.title, b.plaintext.title),
      ),
    [collections, collator],
  );

  const memberItems = useMemo(() => {
    if (!selectedCollection) return [];
    return activeItems
      .filter((item) => item.plaintext.collectionIds?.includes(selectedCollection.itemId))
      .sort((a, b) => collator.compare(a.plaintext.title, b.plaintext.title));
  }, [activeItems, selectedCollection, collator]);

  function removeItemsFromCollection(targets: DecryptedUniversalItem[]) {
    if (!selectedCollection || targets.length === 0) return;
    void runAction(
      () =>
        requestVault({
          action: "bulk-change-vault-items",
          targets: targets.map((t) => ({
            itemId: t.itemId,
            editToken: t.editToken,
          })),
          operation: "remove-collection",
          collectionId: selectedCollection.itemId,
        }),
      `Removed ${targets.length} ${targets.length === 1 ? "item" : "items"} from ${selectedCollection.plaintext.title}.`,
    );
  }

  return (
    <section
      aria-labelledby="collections-heading"
      className="vault-page"
    >
      {selectedCollection ? (
        <>
          <div className="space-y-2">
            <Button
              type="button"
              size="sm"
              variant="ghost"
              className="-ml-2"
              onClick={() => {
                setSelectedItemIds([]);
                onSelectCollection(undefined);
              }}
            >
              <ArrowLeft className="size-4" aria-hidden="true" /> All collections
            </Button>
            <PageHeader
              title={selectedCollection.plaintext.title}
              headingId="collections-heading"
            >
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  type="button"
                  variant="primary"
                  onClick={() => {
                    setAddItemsOpen(true);
                  }}
                >
                  <Plus aria-hidden="true" /> Add items
                </Button>
                {onShareCollection && (
                  <Button
                    type="button"
                    variant="secondary"
                    onClick={() => onShareCollection(selectedCollection)}
                  >
                    <UserPlus aria-hidden="true" /> Share
                  </Button>
                )}
                <Button
                  type="button"
                  variant="secondary"
                  onClick={() => {
                    setRenameTarget(selectedCollection);
                  }}
                >
                  <Pencil aria-hidden="true" /> Rename
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  className="text-danger-text"
                  onClick={() => {
                    setDeleteTarget(selectedCollection);
                  }}
                >
                  <Trash2 aria-hidden="true" /> Delete
                </Button>
              </div>
            </PageHeader>
            {selectedCollection.plaintext.description && (
              <p className="m-0 text-sm text-muted">
                {selectedCollection.plaintext.description}
              </p>
            )}
          </div>

          {selectedItemIds.length > 0 && (
            <div className="vault-selection-toolbar">
              <span className="text-sm font-medium text-fg">
                {selectedItemIds.length} selected
              </span>
              <div className="flex items-center gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={busy}
                  onClick={() =>
                    removeItemsFromCollection(
                      memberItems.filter((i) =>
                        selectedItemIds.includes(i.itemId),
                      ),
                    )
                  }
                >
                  <X className="size-3.5" aria-hidden="true" /> Remove from collection
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => setSelectedItemIds([])}
                >
                  Clear
                </Button>
              </div>
            </div>
          )}

          {memberItems.length === 0 ? (
            <EmptyState
              icon={VaultCollectionIcon}
              title="This collection is empty"
              description="Add logins, payment items, secure notes, personal profiles, or IDs to organize them together."
            />
          ) : (
            <div
              className={cn(
                "vault-login-list",
                selectedItemIds.length > 0 && "vault-list--selecting",
              )}
            >
              <div className="vault-list-columns vault-list-columns--collection-items vault-list-header">
                <Checkbox
                  aria-label="Select all items in collection"
                  className="vault-row-checkbox"
                  checked={
                    memberItems.length > 0 &&
                    selectedItemIds.length === memberItems.length
                  }
                  ref={(el) => {
                    if (el) {
                      el.indeterminate =
                        selectedItemIds.length > 0 &&
                        selectedItemIds.length < memberItems.length;
                    }
                  }}
                  onChange={(e) =>
                    setSelectedItemIds(
                      e.target.checked
                        ? memberItems.map((item) => item.itemId)
                        : [],
                    )
                  }
                />
                <span>Item name</span>
                <span className="vault-col-tertiary-hide">Category</span>
                <span className="sr-only">Actions</span>
              </div>
              <ul className="m-0 list-none p-0">
                {memberItems.map((item) => {
                  const type = getVaultRecordType(
                    item.plaintext,
                  ) as VaultItemType;
                  const isChecked = selectedItemIds.includes(item.itemId);
                  return (
                    <li
                      key={item.itemId}
                      className={cn(
                        "vault-list-columns vault-list-columns--collection-items vault-login-row",
                        isChecked && "vault-login-row--selected",
                      )}
                    >
                      <Checkbox
                        aria-label={`Select ${item.plaintext.title}`}
                        className="vault-row-checkbox"
                        checked={isChecked}
                        onChange={(e) =>
                          setSelectedItemIds((prev) =>
                            e.target.checked
                              ? [...prev, item.itemId]
                              : prev.filter((id) => id !== item.itemId),
                          )
                        }
                      />
                      <button
                        type="button"
                        className="flex min-w-0 items-center gap-3 self-stretch py-2.5 text-start bg-transparent border-0 cursor-pointer"
                        onClick={() => onOpenItem(item)}
                      >
                        <VaultItemIcon
                          type={type}
                          title={item.plaintext.title}
                          url={
                            item.plaintext.schema === 1
                              ? item.plaintext.url
                              : undefined
                          }
                          innerBackground={
                            item.plaintext.schema === 2 &&
                            item.plaintext.type === "SECURE_NOTE"
                              ? getSecureNoteColorHex(item.plaintext.color)
                              : undefined
                          }
                        />
                        <span className="min-w-0 flex-1">
                          <span className="flex min-w-0 items-center gap-2">
                            <span className="vault-login-name truncate">
                              {item.plaintext.title || "Untitled"}
                            </span>
                            {item.plaintext.favorite && (
                              <Star
                                className="size-3.5 shrink-0 fill-current text-warning-text"
                                aria-label="Favorite"
                              />
                            )}
                          </span>
                          <span className="vault-login-meta">
                            <span className="truncate">
                              {vaultItemSubtitle(item.plaintext)}
                            </span>
                          </span>
                        </span>
                      </button>
                      <span className="vault-col-tertiary-hide vault-cell-muted truncate">
                        {vaultItemTypeLabel(type)}
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={busy}
                        aria-label={`Remove ${item.plaintext.title} from collection`}
                        onClick={() => removeItemsFromCollection([item])}
                      >
                        Remove
                      </Button>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </>
      ) : (
        <>
          <PageHeader title="Collections" headingId="collections-heading">
            <Button
              type="button"
              variant="primary"
              onClick={() => {
                onOpenCreateModal();
              }}
            >
              <Plus aria-hidden="true" /> Create collection
            </Button>
          </PageHeader>

          {sortedCollections.length === 0 ? (
            <EmptyState
              icon={VaultCollectionIcon}
              title="No collections yet"
              description="Group logins, payment cards, secure notes, personal info, and IDs into encrypted collections synced across your devices."
            />
          ) : (
            <div className="vault-login-list">
              <div className="vault-list-columns vault-list-columns--compact vault-list-header">
                <span>Collection</span>
                <span className="vault-col-tertiary-hide">Items</span>
                <span className="sr-only">Actions</span>
              </div>
              <ul className="m-0 list-none p-0">
                {sortedCollections.map((col) => {
                  const count = countByCollectionId.get(col.itemId) ?? 0;
                  return (
                    <li
                      key={col.itemId}
                      className="vault-list-columns vault-list-columns--compact vault-login-row"
                    >
                      <button
                        type="button"
                        className="flex min-w-0 items-center gap-3 self-stretch py-2.5 text-start bg-transparent border-0 cursor-pointer"
                        onClick={() => onSelectCollection(col.itemId)}
                      >
                        <VaultItemIcon type="COLLECTION" />
                        <span className="min-w-0 flex-1">
                          <span className="vault-login-name block truncate">
                            {col.plaintext.title}
                          </span>
                          {col.plaintext.description && (
                            <span className="vault-login-meta block truncate">
                              {col.plaintext.description}
                            </span>
                          )}
                        </span>
                      </button>
                      <span className="vault-col-tertiary-hide vault-cell-muted tabular-nums">
                        {count} {count === 1 ? "item" : "items"}
                      </span>
                      <ActionPopover
                        label={`Actions for ${col.plaintext.title}`}
                        className={cn(
                          buttonVariants({ variant: "ghost", size: "icon" }),
                          "text-accent-text hover:text-accent-text",
                        )}
                        trigger={
                          <MoreHorizontal className="size-5" aria-hidden="true" />
                        }
                      >
                        {onShareCollection && (
                          <button
                            type="button"
                            className="pl-popover-item"
                            onClick={() => onShareCollection(col)}
                          >
                            Share
                          </button>
                        )}
                        <button
                          type="button"
                          className="pl-popover-item"
                          onClick={() => setRenameTarget(col)}
                        >
                          Rename
                        </button>
                        <hr className="pl-popover-separator" />
                        <button
                          type="button"
                          className="pl-popover-item text-danger-text"
                          onClick={() => setDeleteTarget(col)}
                        >
                          Delete collection…
                        </button>
                      </ActionPopover>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}
        </>
      )}

      {(createModalOpen || renameTarget) && (
        <CollectionEditor
          key={renameTarget?.itemId ?? "new-collection"}
          {...(renameTarget ? { collection: renameTarget } : {})}
          busy={busy}
          onClose={() => {
            setRenameTarget(undefined);
            onCloseCreateModal();
          }}
          onSave={(title, description) => {
            void runAction(
              () =>
                requestVault({
                  action: "save-collection",
                  ...(renameTarget
                    ? {
                        target: {
                          itemId: renameTarget.itemId,
                          editToken: renameTarget.editToken,
                        },
                      }
                    : {}),
                  title,
                  ...(description ? { description } : {}),
                }),
              renameTarget ? "Collection renamed." : "Collection created.",
              (res) => {
                if (!renameTarget && "itemId" in res && res.itemId) {
                  onSelectCollection(res.itemId);
                }
              },
            );
          }}
        />
      )}

      {deleteTarget && (
        <ModalDialog
          open
          dismissible={!busy}
          title={`Delete “${deleteTarget.plaintext.title}”?`}
          description="Deleting this collection will NOT delete any vault items inside it. Your items will remain safely in your vault."
          onClose={() => setDeleteTarget(undefined)}
        >
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => setDeleteTarget(undefined)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy}
              onClick={() => {
                const deletedId = deleteTarget.itemId;
                void runAction(
                  () =>
                    requestVault({
                      action: "delete-collection",
                      itemId: deletedId,
                      editToken: deleteTarget.editToken,
                    }),
                  "Collection deleted. All vault items were kept.",
                  () => {
                    if (selectedCollectionId === deletedId) {
                      onSelectCollection(undefined);
                    }
                  },
                );
              }}
            >
              Delete collection
            </Button>
          </div>
        </ModalDialog>
      )}

      {addItemsOpen && selectedCollection && (
        <AddItemsDrawer
          collection={selectedCollection}
          activeItems={activeItems}
          busy={busy}
          onClose={() => setAddItemsOpen(false)}
          onAdd={(chosen) => {
            void runAction(
              () =>
                requestVault({
                  action: "bulk-change-vault-items",
                  targets: chosen.map((item) => ({
                    itemId: item.itemId,
                    editToken: item.editToken,
                  })),
                  operation: "add-collection",
                  collectionId: selectedCollection.itemId,
                }),
              `Added ${chosen.length} ${chosen.length === 1 ? "item" : "items"} to ${selectedCollection.plaintext.title}.`,
            );
          }}
        />
      )}
    </section>
  );
}

function CollectionEditor({
  collection,
  busy,

  onClose,
  onSave,
}: {
  collection?: DecryptedCollection;
  busy: boolean;

  onClose: () => void;
  onSave: (title: string, description: string) => void;
}) {
  const [title, setTitle] = useState(collection?.plaintext.title ?? "");
  const [description, setDescription] = useState(
    collection?.plaintext.description ?? "",
  );

  function submit(e: FormEvent) {
    e.preventDefault();
    if (!busy && title.trim()) onSave(title.trim(), description.trim());
  }

  return (
    <VaultDrawer
      icon={<VaultItemIcon type="COLLECTION" size="lg" />}
      dismissible={!busy}
      title={collection ? "Rename collection" : "Create collection"}
      onClose={onClose}
    >
      <form onSubmit={submit} className="vault-login-form" autoComplete="off">
        <section className="vault-login-form-body vault-drawer-body">
          <div className="vault-drawer-section">
            <h3>Collection details</h3>
            <div className="vault-drawer-section-fields">
              <FloatingLabelInput
                id="collection-name-input"
                label="Collection name"
                required
                maxLength={128}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
              <FloatingLabelInput
                id="collection-desc-input"
                label="Description"
                maxLength={512}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
              />
            </div>
          </div>
        </section>
        <footer className="vault-detail-footer">
          <Button
            type="button"
            variant="secondary"
            disabled={busy}
            onClick={onClose}
          >
            Cancel
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={busy || !title.trim()}
          >
            {busy
              ? "Saving…"
              : collection
                ? "Save changes"
                : "Create collection"}
          </Button>
        </footer>
      </form>
    </VaultDrawer>
  );
}

function AddItemsDrawer({
  collection,
  activeItems,
  busy,
  onClose,
  onAdd,
}: {
  collection: DecryptedCollection;
  activeItems: readonly DecryptedUniversalItem[];
  busy: boolean;
  onClose: () => void;
  onAdd: (items: DecryptedUniversalItem[]) => void;
}) {
  const [pickedIds, setPickedIds] = useState<string[]>([]);

  const eligible = useMemo(
    () =>
      activeItems.filter(
        (item) => !item.plaintext.collectionIds?.includes(collection.itemId),
      ),
    [activeItems, collection.itemId],
  );

  return (
    <VaultDrawer
      icon={<VaultItemIcon type="COLLECTION" size="lg" />}
      dismissible={!busy}
      title={`Add items to ${collection.plaintext.title}`}
      onClose={onClose}
    >
      <section className="vault-login-form-body vault-drawer-body">
        {eligible.length === 0 ? (
          <p className="m-0 py-6 text-center text-sm text-muted">
            No additional vault items available to add.
          </p>
        ) : (
          <ul className="m-0 list-none rounded-lg border border-border bg-surface p-1">
            {eligible.map((item) => {
              const type = getVaultRecordType(item.plaintext) as VaultItemType;
              const checked = pickedIds.includes(item.itemId);
              return (
                <li key={item.itemId} className="rounded-md px-3 py-2 hover:bg-hover">
                  <label className="flex cursor-pointer items-center gap-3">
                    <Checkbox
                      checked={checked}
                      onChange={(e) =>
                        setPickedIds((prev) =>
                          e.target.checked
                            ? [...prev, item.itemId]
                            : prev.filter((id) => id !== item.itemId),
                        )
                      }
                    />
                    <VaultItemIcon
                      type={type}
                      size="sm"
                      title={item.plaintext.title}
                      url={
                        item.plaintext.schema === 1
                          ? item.plaintext.url
                          : undefined
                      }
                    />
                    <span className="min-w-0 flex-1">
                      <span className="block truncate text-sm font-medium text-fg">
                        {item.plaintext.title || "Untitled"}
                      </span>
                      <span className="block truncate text-xs text-muted">
                        {vaultItemTypeLabel(type)} ·{" "}
                        {vaultItemSubtitle(item.plaintext)}
                      </span>
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
        )}
      </section>
      <footer className="vault-detail-footer">
        <Button
          type="button"
          variant="secondary"
          disabled={busy}
          onClick={onClose}
        >
          Cancel
        </Button>
        <Button
          type="button"
          variant="primary"
          disabled={busy || pickedIds.length === 0}
          onClick={() =>
            onAdd(eligible.filter((i) => pickedIds.includes(i.itemId)))
          }
        >
          Add {pickedIds.length || ""}{" "}
          {pickedIds.length === 1 ? "item" : "items"}
        </Button>
      </footer>
    </VaultDrawer>
  );
}
