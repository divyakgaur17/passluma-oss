import { useEffect, useMemo, useState } from "react";
import {
  Button,
  Checkbox,
  ModalDialog,
  VaultSearchIcon,
  cn,
  getSecureNoteColorHex,
} from "@passluma/ui";
import { getVaultRecordType } from "@passluma/crypto";
import { credentialLoginIdentifier } from "@passluma/vault-core";
import type { DecryptedUniversalItem } from "../../lib/vault-messages";
import { VaultItemIcon } from "./vault-shared";

export type SharePickerTab = "logins" | "notes";

export function filterShareableItems(
  items: readonly DecryptedUniversalItem[],
  tab: SharePickerTab,
  query: string,
): DecryptedUniversalItem[] {
  const normalized = query.trim().toLowerCase();
  return items.filter(({ plaintext }) => {
    if (plaintext.trashedAt) return false;
    const matchesTab =
      tab === "logins"
        ? plaintext.schema === 1
        : plaintext.schema === 2 && plaintext.type === "SECURE_NOTE";
    if (!matchesTab) return false;
    if (!normalized) return true;
    if ((plaintext.title || "").toLowerCase().includes(normalized)) return true;
    if (plaintext.schema === 1) {
      const id = credentialLoginIdentifier(plaintext).toLowerCase();
      if (id.includes(normalized)) return true;
      if ((plaintext.url || "").toLowerCase().includes(normalized)) return true;
    }
    return false;
  });
}

export function ShareItemPicker({
  items,
  selected,
  onChange,
}: {
  items: readonly DecryptedUniversalItem[];
  selected: string[];
  onChange: (ids: string[]) => void;
}) {
  const chosen = new Set(selected);

  return (
    <div className="space-y-4">
      <div className="min-h-24">
        {items.map(({ itemId, plaintext }) => (
          <label
            key={itemId}
            className="flex cursor-pointer items-center gap-3 rounded-md px-2 py-2.5 hover:bg-hover"
          >
            <Checkbox
              checked={chosen.has(itemId)}
              onChange={(e) => {
                const next = e.target.checked
                  ? [...selected, itemId]
                  : selected.filter((id) => id !== itemId);
                onChange(next);
              }}
            />
            <VaultItemIcon
              type={getVaultRecordType(plaintext)}
              title={plaintext.title}
              url={plaintext.schema === 1 ? plaintext.url : undefined}
              innerBackground={
                plaintext.schema === 2 && plaintext.type === "SECURE_NOTE"
                  ? getSecureNoteColorHex(plaintext.color)
                  : undefined
              }
            />
            <span className="min-w-0">
              <span className="vault-login-name block truncate">
                {plaintext.title || "Untitled"}
              </span>
              {plaintext.schema === 1 && (
                <span className="vault-login-meta block truncate">
                  {credentialLoginIdentifier(plaintext)}
                </span>
              )}
            </span>
          </label>
        ))}
        {items.length === 0 && (
          <p className="py-6 text-center text-sm text-muted">
            No items available to share.
          </p>
        )}
      </div>
    </div>
  );
}

export function ShareItemsModal({
  open,
  initialTab,
  items,
  onClose,
  onNext,
}: {
  open: boolean;
  initialTab: SharePickerTab;
  items: readonly DecryptedUniversalItem[];
  onClose: () => void;
  onNext: (itemIds: string[]) => void;
}) {
  const [tab, setTab] = useState<SharePickerTab>(initialTab);
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string[]>([]);

  useEffect(() => {
    if (!open) return;
    setTab(initialTab);
    setQuery("");
    setSelected([]);
  }, [open, initialTab]);

  const visibleItems = useMemo(
    () => filterShareableItems(items, tab, query),
    [items, tab, query],
  );
  const chosen = useMemo(() => new Set(selected), [selected]);

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      title="Select the items you want to share"
      className="w-[min(36rem,calc(100vw-2rem))]"
    >
      <div className="flex flex-col gap-4">
        <div
          role="tablist"
          aria-label="Shareable item types"
          className="grid grid-cols-2 rounded-[var(--radius-sm)] border border-border-subtle bg-secondary-bg p-1"
        >
          {(
            [
              { id: "logins", label: "Logins" },
              { id: "notes", label: "Secure Notes" },
            ] as const
          ).map(({ id, label }) => {
            const active = tab === id;
            return (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={active}
                className={cn(
                  "cursor-pointer rounded-[4px] border-0 px-3 py-2 text-sm transition-colors",
                  active
                    ? "bg-bg font-medium text-accent-text"
                    : "bg-transparent font-normal text-muted hover:text-fg",
                )}
                onClick={() => setTab(id)}
              >
                {label}
              </button>
            );
          })}
        </div>

        <div className="relative">
          <VaultSearchIcon
            className="pointer-events-none absolute left-3.5 top-1/2 size-4 -translate-y-1/2 text-muted"
            aria-hidden="true"
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Enter an item name"
            aria-label="Enter an item name"
            className="pl-field h-11 w-full rounded-[var(--radius-sm)] border pl-10 pr-3.5 text-sm placeholder:text-muted"
          />
        </div>

        <div className="-mx-2 max-h-[22rem] min-h-[14rem] overflow-y-auto px-2">
          {visibleItems.length > 0 ? (
            visibleItems.map(({ itemId, plaintext }) => {
              const subtitle =
                plaintext.schema === 1
                  ? credentialLoginIdentifier(plaintext)
                  : "";
              return (
                <label
                  key={itemId}
                  className="flex cursor-pointer items-center gap-3 rounded-md px-2 py-2.5 hover:bg-hover"
                >
                  <Checkbox
                    checked={chosen.has(itemId)}
                    onChange={(e) => {
                      setSelected((prev) =>
                        e.target.checked
                          ? [...prev, itemId]
                          : prev.filter((id) => id !== itemId),
                      );
                    }}
                  />
                  <VaultItemIcon
                    type={getVaultRecordType(plaintext)}
                    title={plaintext.title}
                    url={plaintext.schema === 1 ? plaintext.url : undefined}
                    innerBackground={
                      plaintext.schema === 2 && plaintext.type === "SECURE_NOTE"
                        ? getSecureNoteColorHex(plaintext.color)
                        : undefined
                    }
                  />
                  <span className="min-w-0 flex-1">
                    <span className="vault-login-name block truncate">
                      {plaintext.title || "Untitled"}
                    </span>
                    {subtitle && (
                      <span className="vault-login-meta block truncate">
                        {subtitle}
                      </span>
                    )}
                  </span>
                </label>
              );
            })
          ) : (
            <p className="py-12 text-center text-sm text-muted">
              {query.trim()
                ? `No matching ${tab === "logins" ? "logins" : "secure notes"}.`
                : `No ${tab === "logins" ? "logins" : "secure notes"} available to share.`}
            </p>
          )}
        </div>

        <div className="flex items-center justify-between gap-3 pt-1">
          <span className="text-xs text-muted">
            {selected.length > 0
              ? `${selected.length} item${selected.length === 1 ? "" : "s"} selected`
              : ""}
          </span>
          <Button
            type="button"
            variant="primary"
            disabled={selected.length === 0}
            onClick={() => onNext(selected)}
          >
            Next
          </Button>
        </div>
      </div>
    </ModalDialog>
  );
}
