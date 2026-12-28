import { useActionToast } from "../../components/action-toast";
import { useMemo, useState } from "react";
import { Star } from "lucide-react";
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
  PageHeader,
  StatusBanner,
  cn,
  PassLumaLoader,
  getSecureNoteColorHex,
} from "@passluma/ui";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
} from "../../lib/vault-messages";
import {
  VaultItemIcon,
  onRowBackgroundClick,
  useVaultAction,
} from "./vault-shared";

export function FavoritesWorkspace({
  vaultItems,
  collections,
  loading,
  loadError,
  onOpenItem,
  onRefresh,
}: {
  vaultItems: readonly DecryptedUniversalItem[];
  collections: readonly DecryptedCollection[];
  loading: boolean;
  loadError: string;
  onOpenItem: (item: DecryptedUniversalItem) => void;
  onRefresh: () => Promise<void>;
}) {
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const showError = useActionToast("error");
  const showNotice = useActionToast();
  const { busy, runAction } = useVaultAction({
    onRefresh,
    onError: showError,
    onNotice: showNotice,
    fallbackError: "Couldn’t update favorites. Try again.",
    onSuccess: () => setSelectedIds([]),
  });

  const favorites = useMemo(() => {
    const collator = new Intl.Collator(undefined, {
      numeric: true,
      sensitivity: "base",
    });
    return vaultItems
      .filter((item) => item.plaintext.favorite && !item.plaintext.trashedAt)
      .sort((a, b) => collator.compare(a.plaintext.title, b.plaintext.title));
  }, [vaultItems]);

  function runBulk(
    operation: "unfavorite" | "add-collection",
    collectionId?: string,
  ) {
    const targets = favorites
      .filter((item) => selectedIds.includes(item.itemId))
      .map((item) => ({ itemId: item.itemId, editToken: item.editToken }));
    if (targets.length === 0) return;
    void runAction(
      () =>
        requestVault({
          action: "bulk-change-vault-items",
          targets,
          operation,
          ...(collectionId ? { collectionId } : {}),
        }),
      `Updated ${targets.length} ${targets.length === 1 ? "item" : "items"}.`,
    );
  }

  return (
    <section
      aria-labelledby="favorites-heading"
      className="vault-page"
    >
      <PageHeader title="Favorites" headingId="favorites-heading" />

      {selectedIds.length > 0 && (
        <div className="vault-selection-toolbar">
          <span className="text-sm font-medium text-fg">
            {selectedIds.length} selected
          </span>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => runBulk("unfavorite")}
            >
              Unfavorite selected
            </Button>
            {collections.length > 0 && (
              <ActionPopover
                label="Add selected favorites to collection"
                className={buttonVariants({ variant: "neutral", size: "sm" })}
                trigger="Add to collection"
              >
                {collections.map((c) => (
                  <button
                    key={c.itemId}
                    type="button"
                    className="pl-popover-item"
                    onClick={() => runBulk("add-collection", c.itemId)}
                  >
                    {c.plaintext.title}
                  </button>
                ))}
              </ActionPopover>
            )}
            <Button
              type="button"
              size="sm"
              variant="ghost"
              onClick={() => setSelectedIds([])}
            >
              Clear
            </Button>
          </div>
        </div>
      )}

      {loadError && <StatusBanner tone="danger">{loadError}</StatusBanner>}
      {loading && !loadError && (
        <PassLumaLoader
          size="sm"
          label="Loading Favorites…"
          className="py-16"
        />
      )}
      {!loading && favorites.length === 0 && (
        <EmptyState
          icon={Star}
          title="No favorites yet"
          description="Star any login, payment card, secure note, personal profile, or ID document to pin it here."
        />
      )}
      {favorites.length > 0 && (
        <div
          role="region"
          aria-label="Credential list"
          className={cn(
            "vault-login-list",
            selectedIds.length > 0 && "vault-list--selecting",
          )}
        >
          <div className="vault-list-columns vault-list-columns--selectable vault-list-header">
            <Checkbox
              aria-label="Select all favorites"
              className="vault-row-checkbox"
              checked={
                favorites.length > 0 && selectedIds.length === favorites.length
              }
              ref={(el) => {
                if (el) {
                  el.indeterminate =
                    selectedIds.length > 0 &&
                    selectedIds.length < favorites.length;
                }
              }}
              onChange={(e) =>
                setSelectedIds(
                  e.target.checked ? favorites.map((item) => item.itemId) : [],
                )
              }
            />
            <span>Item name</span>
            <span className="vault-col-tertiary-hide">Category</span>
            <span className="vault-col-secondary-hide">Last updated</span>
            <span className="sr-only">Actions</span>
          </div>
          <ul className="m-0 list-none p-0">
            {favorites.map((item) => {
              const type = getVaultRecordType(item.plaintext) as VaultItemType;
              const isChecked = selectedIds.includes(item.itemId);
              return (
                <li
                  key={item.itemId}
                  className={cn(
                    "vault-list-columns vault-list-columns--selectable vault-login-row",
                    isChecked && "vault-login-row--selected",
                  )}
                  onClick={(e) =>
                    onRowBackgroundClick(e, () => onOpenItem(item))
                  }
                >
                  <Checkbox
                    aria-label={`Select ${item.plaintext.title}`}
                    className="vault-row-checkbox"
                    checked={isChecked}
                    onChange={(e) =>
                      setSelectedIds((prev) =>
                        e.target.checked
                          ? [...prev, item.itemId]
                          : prev.filter((id) => id !== item.itemId),
                      )
                    }
                  />
                  <button
                    type="button"
                    {...(item.plaintext.schema === 1
                      ? { "data-login-row": item.itemId }
                      : {})}
                    data-vault-item-row={item.itemId}
                    aria-label={item.plaintext.title || "Untitled"}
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
                      <span className="vault-login-name block truncate">
                        {item.plaintext.title || "Untitled"}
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
                  <time
                    className="vault-col-secondary-hide vault-cell-muted truncate"
                    dateTime={item.plaintext.updatedAt}
                  >
                    {new Date(item.plaintext.updatedAt).toLocaleDateString(
                      undefined,
                      { dateStyle: "medium" },
                    )}
                  </time>
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    disabled={busy}
                    aria-label={`Remove ${item.plaintext.title} from favorites`}
                    aria-pressed="true"
                    onClick={() =>
                      void runAction(
                        () =>
                          requestVault({
                            action: "change-vault-item",
                            itemId: item.itemId,
                            editToken: item.editToken,
                            operation: "toggle-favorite",
                          }),
                        "Removed from favorites.",
                      )
                    }
                  >
                    <Star
                      className="size-4 fill-current text-warning-text"
                      aria-hidden="true"
                    />
                  </Button>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </section>
  );
}
