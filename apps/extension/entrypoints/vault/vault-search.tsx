import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowUpRight, Search, X } from "lucide-react";
import { Button, Input, getSecureNoteColorHex } from "@passluma/ui";
import {
  buildUniversalSearchIndex,
  searchUniversalVault,
  type UniversalSearchResult,
} from "@passluma/vault-core";
import type {
  DecryptedCollection,
  DecryptedUniversalItem,
} from "../../lib/vault-messages";
import { VaultItemIcon } from "./vault-shared";

function highlight(value: string, matcher: RegExp | undefined) {
  return matcher
    ? value.split(matcher).map((part, index) =>
        index % 2 ? (
          <mark key={index} className="vault-search-match">
            {part}
          </mark>
        ) : (
          part
        ),
      )
    : value;
}

export function VaultSearch({
  vaultItems,
  collections,
  loading,
  loadError,
  editing,
  busy,
  onClose,
  onOpenResult,
}: {
  vaultItems: readonly DecryptedUniversalItem[];
  collections: readonly DecryptedCollection[];
  loading: boolean;
  loadError: string;
  editing: boolean;
  busy: boolean;
  onClose: () => void;
  onOpenResult: (result: UniversalSearchResult) => void;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const resultsContainerRef = useRef<HTMLDivElement>(null);
  const [query, setQuery] = useState("");
  const [pendingResult, setPendingResult] = useState<UniversalSearchResult>();
  const trimmed = query.trim();

  const noteColorById = useMemo(() => {
    const map = new Map<string, string | undefined>();
    for (const item of vaultItems) {
      if (item.plaintext.schema === 2 && item.plaintext.type === "SECURE_NOTE") {
        map.set(item.itemId, getSecureNoteColorHex(item.plaintext.color));
      }
    }
    return map;
  }, [vaultItems]);

  const indexed = useMemo(
    () => buildUniversalSearchIndex([...vaultItems, ...collections]),
    [vaultItems, collections],
  );
  const groups = useMemo(
    () => (trimmed ? searchUniversalVault(indexed, trimmed, 25) : []),
    [indexed, trimmed],
  );
  const flatResults = useMemo(
    () => groups.flatMap((group) => group.results),
    [groups],
  );

  const matcher = useMemo(() => {
    if (!trimmed) return undefined;
    const escaped = trimmed
      .split(/\s+/)
      .map((token) => token.replace(/[\\^$.*+?()[\]{}|]/g, "\\$&"));
    return new RegExp("(" + escaped.join("|") + ")", "gi");
  }, [trimmed]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog?.open) dialog?.showModal();
    inputRef.current?.focus();
  }, []);

  useEffect(() => {
    if (pendingResult)
      dialogRef.current
        ?.querySelector<HTMLElement>("#vault-search-keep-editing")
        ?.focus();
  }, [pendingResult]);

  function dismiss() {
    dialogRef.current?.close();
    onClose();
  }

  function openResult(result: UniversalSearchResult) {
    if (editing && !pendingResult) {
      setPendingResult(result);
      return;
    }
    dialogRef.current?.close();
    onOpenResult(result);
  }

  function focusResultAt(index: number) {
    const buttons =
      resultsContainerRef.current?.querySelectorAll<HTMLButtonElement>(
        "button.vault-search-result",
      );
    if (!buttons?.length) return;
    if (index < 0) {
      inputRef.current?.focus();
      return;
    }
    buttons[Math.min(index, buttons.length - 1)]?.focus();
  }

  let runningIndex = 0;

  return (
    <dialog
      ref={dialogRef}
      className="vault-search-dialog"
      aria-label="Search vault"
      onCancel={(event) => {
        event.preventDefault();
        dismiss();
      }}
      onClick={(event) => {
        if (event.target === event.currentTarget) dismiss();
      }}
    >
      <div className="vault-search-content">
        <div className="vault-search-bar">
          <span className="vault-search-icon">
            <Search className="size-5" aria-hidden="true" />
          </span>
          <Input
            id="vault-global-search"
            ref={inputRef}
            type="search"
            autoComplete="off"
            aria-label="Search vault items"
            placeholder="Search your vault"
            value={query}
            maxLength={512}
            onChange={(event) => {
              setQuery(event.target.value);
              setPendingResult(undefined);
            }}
            onKeyDown={(event) => {
              if (event.nativeEvent.isComposing) return;
              if (event.key === "Escape") {
                event.preventDefault();
                dismiss();
                return;
              }
              if (busy || pendingResult || !flatResults.length) return;
              if (event.key === "ArrowDown") {
                event.preventDefault();
                focusResultAt(0);
              } else if (event.key === "Enter") {
                event.preventDefault();
                openResult(flatResults[0]!);
              }
            }}
          />
          <Button
            type="button"
            size="icon"
            variant="ghost"
            aria-label="Close search"
            onClick={dismiss}
          >
            <X aria-hidden="true" />
          </Button>
        </div>

        {pendingResult ? (
          <div className="vault-search-message space-y-3">
            <p className="m-0 text-fg">
              Leave this edit? Unsaved changes will be discarded.
            </p>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                type="button"
                id="vault-search-keep-editing"
                variant="neutral"
                onClick={dismiss}
              >
                Keep editing
              </Button>
              <Button
                type="button"
                disabled={busy}
                variant="destructive"
                onClick={() => openResult(pendingResult)}
              >
                Discard and open item
              </Button>
            </div>
          </div>
        ) : (
          trimmed && (
            <div className="vault-search-results" ref={resultsContainerRef}>
              {loading ? (
                <div role="status" className="vault-search-message pl-section-label">
                  Loading vault items…
                </div>
              ) : groups.length === 0 ? (
                <div role="status" className="vault-search-message pl-section-label">
                  {loadError || "No matching vault items"}
                </div>
              ) : (
                <>
                  <span role="status" className="sr-only">
                    {flatResults.length} matching vault{" "}
                    {flatResults.length === 1 ? "item" : "items"} across{" "}
                    {groups.length}{" "}
                    {groups.length === 1 ? "category" : "categories"}.
                  </span>
                  {groups.map((group) => (
                    <div key={group.key}>
                      <div className="vault-search-message pl-section-label">
                        {group.label} ·{" "}
                        {group.total > group.results.length
                          ? `${group.results.length} of `
                          : ""}
                        {group.total}
                      </div>
                      <ul className="m-0 list-none p-0">
                        {group.results.map((result) => {
                          const flatIndex = runningIndex++;
                          return (
                            <li key={`${result.group}-${result.itemId}`}>
                              <button
                                type="button"
                                className="vault-search-result"
                                disabled={busy}
                                onClick={() => openResult(result)}
                                onKeyDown={(event) => {
                                  if (
                                    event.key !== "ArrowDown" &&
                                    event.key !== "ArrowUp"
                                  )
                                    return;
                                  event.preventDefault();
                                  focusResultAt(
                                    flatIndex +
                                      (event.key === "ArrowDown" ? 1 : -1),
                                  );
                                }}
                              >
                                <VaultItemIcon
                                  type={result.recordType}
                                  title={result.title}
                                  url={result.url}
                                  innerBackground={noteColorById.get(result.itemId)}
                                  size="sm"
                                />
                                <span className="min-w-0 flex-1">
                                  <span className="vault-login-name block truncate">
                                    {highlight(result.title || "Untitled", matcher)}
                                  </span>
                                  {result.subtitle && (
                                    <span className="vault-login-meta block truncate">
                                      {highlight(result.subtitle, matcher)}
                                    </span>
                                  )}
                                </span>
                                <ArrowUpRight
                                  className="size-4 shrink-0 text-icon-secondary"
                                  aria-hidden="true"
                                />
                              </button>
                            </li>
                          );
                        })}
                      </ul>
                    </div>
                  ))}
                </>
              )}
            </div>
          )
        )}
      </div>
    </dialog>
  );
}
