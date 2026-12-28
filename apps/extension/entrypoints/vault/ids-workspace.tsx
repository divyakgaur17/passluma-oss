import { useActionToast } from "../../components/action-toast";
import {
  VaultDrawer,
  VaultDrawerFavoriteButton,
  VaultDrawerSection,
  VaultDrawerTabs,
} from "./vault-drawer";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
} from "react";
import {
  ItemAttachmentsSection,
  uploadPendingAttachments,
} from "./item-attachments-section";
import {
  Copy,
  MoreHorizontal,
  Paperclip,
  Plus,
  Star,
  Trash2,
  UserPlus,
} from "lucide-react";
import type {
  GovernmentIdDocumentType,
  GovernmentIdRecordPlaintext,
} from "@passluma/crypto";
import {
  getDateExpiryStatus,
  getGovernmentIdConfig,
  GOVERNMENT_ID_CATALOG,
  vaultItemSubtitle,
} from "@passluma/vault-core";
import {
  ActionPopover,
  Button,
  buttonVariants,
  cn,
  EmptyState,
  FloatingLabelInput,
  ModalDialog,
  PageHeader,
  PassLumaLoader,
  SecureInput,
  StatusBanner,
  VaultIdCardIcon,
} from "@passluma/ui";
import { copyWithAutoClear } from "../../lib/preferences";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
  type TypedItemInput,
} from "../../lib/vault-messages";
import {
  SortableHeaderButton,
  useVaultAction,
  ExpiryBadge,
  VaultItemIcon,
  onRowBackgroundClick,
} from "./vault-shared";

const updatedDate = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
});

type DecryptedGovIdItem = Omit<DecryptedUniversalItem, "plaintext"> & {
  plaintext: GovernmentIdRecordPlaintext;
};

function isGovIdItem(
  item: DecryptedUniversalItem,
): item is DecryptedGovIdItem {
  return (
    item.plaintext.schema === 2 && item.plaintext.type === "GOVERNMENT_ID"
  );
}

export function IdsWorkspace({
  vaultItems,
  loading,
  loadError,
  initialSelectedItemId,
  onConsumedInitialSelection,
  onRefresh,
  clipboardClearSeconds,
  sessionId,
  fileAttachmentsEnabled = true,
  onShareItem,
}: {
  vaultItems: readonly DecryptedUniversalItem[];
  collections: readonly DecryptedCollection[];
  loading: boolean;
  loadError: string;
  initialSelectedItemId?: string;
  onConsumedInitialSelection?: () => void;
  onRefresh: () => Promise<void>;
  clipboardClearSeconds: number;
  sessionId?: string | undefined;
  fileAttachmentsEnabled?: boolean;
  onShareItem?: ((itemId: string) => void) | undefined;
}) {
  const [sortBy, setSortBy] = useState<"title" | "updated">("updated");
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("desc");

  function toggleSort(column: "title" | "updated") {
    if (sortBy === column) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(column);
      setSortDirection(column === "updated" ? "desc" : "asc");
    }
  }

  const items = useMemo(() => {
    const dir = sortDirection === "asc" ? 1 : -1;
    return vaultItems
      .filter(isGovIdItem)
      .filter((item) => !item.plaintext.trashedAt)
      .sort((a, b) => {
        if (sortBy === "title") {
          return (
            a.plaintext.title.localeCompare(b.plaintext.title, undefined, {
              sensitivity: "base",
            }) * dir
          );
        }
        return a.plaintext.updatedAt.localeCompare(b.plaintext.updatedAt) * dir;
      });
  }, [vaultItems, sortBy, sortDirection]);
  const [editor, setEditor] = useState<{
    item: DecryptedGovIdItem | null;
    documentType: GovernmentIdDocumentType;
  }>();
  const [confirmDelete, setConfirmDelete] = useState<DecryptedGovIdItem>();
  const showActionError = useActionToast("error");
  const showActionNotice = useActionToast();
  const { busy, runAction } = useVaultAction({
    onRefresh,
    onError: showActionError,
    onNotice: showActionNotice,
    fallbackError: "Couldn’t update this document. Try again.",
    onLocked: () => {
      setEditor(undefined);
      setConfirmDelete(undefined);
    },
    onSuccess: () => {
      setEditor(undefined);
      setConfirmDelete(undefined);
    },
  });

  useEffect(() => {
    if (!initialSelectedItemId) return;
    const match = items.find((i) => i.itemId === initialSelectedItemId);
    if (match) {
      setEditor({ item: match, documentType: match.plaintext.documentType });
      onConsumedInitialSelection?.();
    }
  }, [initialSelectedItemId, items, onConsumedInitialSelection]);

  const expiringCount = useMemo(
    () =>
      items.filter((item) => {
        const exp = getDateExpiryStatus(item.plaintext.expirationDate, 90);
        return exp.status === "expired" || exp.status === "expiring_soon";
      }).length,
    [items],
  );

  function changeItem(
    item: DecryptedGovIdItem,
    operation: "duplicate" | "delete" | "toggle-favorite",
  ) {
    void runAction(
      () =>
        requestVault({
          action: "change-vault-item",
          itemId: item.itemId,
          editToken: item.editToken,
          operation,
        }),
      operation === "duplicate"
        ? "Document duplicated."
        : operation === "delete"
          ? "Deleted permanently."
          : item.plaintext.favorite
            ? "Removed from favorites."
            : "Added to favorites.",
    );
  }

  return (
    <section
      aria-labelledby="ids-heading"
      className="vault-page"
    >
      <PageHeader title="IDs" headingId="ids-heading">
        <ActionPopover
          label="Add ID"
          className={buttonVariants({ variant: "primary" })}
          trigger={
            <>
              <Plus aria-hidden="true" />
              <span>Add ID</span>
            </>
          }
        >
          {GOVERNMENT_ID_CATALOG.map((doc) => (
            <button
              key={doc.type}
              type="button"
              className="pl-popover-item"
              onClick={() =>
                setEditor({ item: null, documentType: doc.type })
              }
            >
              <VaultIdCardIcon
                className="size-4 shrink-0 text-icon-secondary"
                aria-hidden="true"
              />
              <span>{doc.label}</span>
            </button>
          ))}
        </ActionPopover>
      </PageHeader>

      {expiringCount > 0 && (
        <StatusBanner tone="warning">
          {expiringCount === 1
            ? "1 identity document is expired or expiring within 90 days."
            : `${expiringCount} identity documents are expired or expiring within 90 days.`}
        </StatusBanner>
      )}

      {loadError && <StatusBanner tone="danger">{loadError}</StatusBanner>}
      {loading && !loadError && (
        <PassLumaLoader size="sm" label="Loading IDs…" className="py-16" />
      )}
      {!loading && items.length === 0 && (
        <EmptyState icon={VaultIdCardIcon} title="No IDs or documents yet" />
      )}
      {items.length > 0 && (
        <div className="vault-login-list">
          <div className="vault-list-columns vault-list-columns--typed vault-list-header">
            <SortableHeaderButton
              label="Item name"
              active={sortBy === "title"}
              direction={sortDirection}
              onClick={() => toggleSort("title")}
            />
            <span className="vault-col-tertiary-hide">Status</span>
            <SortableHeaderButton
              label="Last updated"
              active={sortBy === "updated"}
              direction={sortDirection}
              className="vault-col-secondary-hide"
              onClick={() => toggleSort("updated")}
            />
            <span className="sr-only">Actions</span>
          </div>
          <ul className="m-0 list-none p-0">
            {items.map((item) => {
              const expiry = getDateExpiryStatus(
                item.plaintext.expirationDate,
                90,
              );
              return (
                <li
                  key={item.itemId}
                  className="vault-list-columns vault-list-columns--typed vault-login-row"
                  onClick={(e) =>
                    onRowBackgroundClick(e, () =>
                      setEditor({
                        item,
                        documentType: item.plaintext.documentType,
                      }),
                    )
                  }
                >
                  <button
                    type="button"
                    className="flex min-w-0 items-center gap-3 self-stretch py-2.5 text-start bg-transparent border-0 cursor-pointer"
                    onClick={() => {
                      setEditor({
                        item,
                        documentType: item.plaintext.documentType,
                      });
                    }}
                  >
                    <VaultItemIcon type="GOVERNMENT_ID" />
                    <span className="min-w-0 flex-1">
                      <span className="flex min-w-0 items-center gap-2">
                        <span className="vault-login-name truncate">
                          {item.plaintext.title}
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
                  <div className="vault-col-tertiary-hide min-w-0">
                    {expiry.status !== "none" && expiry.label ? (
                      <ExpiryBadge expiry={expiry} />
                    ) : (
                      <span className="vault-cell-muted" aria-hidden="true">
                        —
                      </span>
                    )}
                  </div>
                  <time
                    dateTime={item.plaintext.updatedAt}
                    className="vault-col-secondary-hide vault-cell-muted truncate"
                  >
                    {updatedDate.format(new Date(item.plaintext.updatedAt))}
                  </time>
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
                      onClick={() => changeItem(item, "toggle-favorite")}
                    >
                      {item.plaintext.favorite
                        ? "Remove from favorites"
                        : "Add to favorites"}
                    </button>
                    <button
                      type="button"
                      className="pl-popover-item"
                      onClick={() => changeItem(item, "duplicate")}
                    >
                      Duplicate
                    </button>
                    <hr className="pl-popover-separator" />
                    <button
                      type="button"
                      className="pl-popover-item text-danger-text"
                      onClick={() => setConfirmDelete(item)}
                    >
                      Delete permanently…
                    </button>
                  </ActionPopover>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {editor && (() => {
        const liveItem = editor.item
          ? (items.find((i) => i.itemId === editor.item!.itemId) ?? editor.item)
          : null;
        return (
          <GovIdEditor
            key={liveItem?.itemId ?? `new-id-${editor.documentType}`}
            item={liveItem}
            initialDocumentType={editor.documentType}
            busy={busy}
            clipboardClearSeconds={clipboardClearSeconds}
            sessionId={sessionId}
            fileAttachmentsEnabled={fileAttachmentsEnabled}
            onAttachmentsChanged={onRefresh}
            {...(onShareItem ? { onShareItem } : {})}
            onClose={() => setEditor(undefined)}
            onSave={(payload, pendingFiles) => {
              const existing = liveItem;
              void runAction(
                async () => {
                  const res = await requestVault({
                    action: "save-vault-item",
                    plaintext: payload,
                    ...(existing
                      ? {
                          target: {
                            itemId: existing.itemId,
                            editToken: existing.editToken,
                          },
                        }
                      : {}),
                  });
                  if (
                    "itemChanged" in res &&
                    res.editToken &&
                    pendingFiles.length > 0
                  ) {
                    await uploadPendingAttachments(
                      res.itemId,
                      res.editToken,
                      pendingFiles,
                      sessionId,
                    );
                  }
                  return res;
                },
                existing ? "Document saved." : "Document added.",
              );
            }}
            onDelete={() => {
              if (liveItem) setConfirmDelete(liveItem);
            }}
          />
        );
      })()}

      {confirmDelete && (
        <ModalDialog
          open
          dismissible={!busy}
          title="Delete document permanently?"
          description="This document will be permanently removed across synced browsers."
          onClose={() => {
            setConfirmDelete(undefined);
          }}
        >
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => {
                setConfirmDelete(undefined);
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy}
              onClick={() => changeItem(confirmDelete, "delete")}
            >
              Delete permanently
            </Button>
          </div>
        </ModalDialog>
      )}
    </section>
  );
}

function GovIdEditor({
  item,
  initialDocumentType,
  busy,
  clipboardClearSeconds,
  sessionId,
  fileAttachmentsEnabled = true,
  onAttachmentsChanged,
  onShareItem,
  onClose,
  onSave,
  onDelete,
}: {
  item: DecryptedGovIdItem | null;
  initialDocumentType: GovernmentIdDocumentType;
  busy: boolean;
  clipboardClearSeconds: number;
  sessionId?: string | undefined;
  fileAttachmentsEnabled?: boolean;
  onAttachmentsChanged: () => Promise<void>;
  onShareItem?: ((itemId: string) => void) | undefined;
  onClose: () => void;
  onSave: (payload: TypedItemInput, pendingFiles: readonly File[]) => void;
  onDelete: () => void;
}) {
  const p = item?.plaintext;
  const showToast = useActionToast();
  const [drawerTab, setDrawerTab] = useState<"details" | "files">("details");
  const [uploadingFile, setUploadingFile] = useState(false);
  const [pendingFiles, setPendingFiles] = useState<File[]>([]);
  const attachmentInputRef = useRef<HTMLInputElement>(null);
  const initialConfig = getGovernmentIdConfig(
    p?.documentType ?? initialDocumentType,
  );
  const documentType = p?.documentType ?? initialDocumentType;
  const [customDocumentLabel, setCustomDocumentLabel] = useState(
    p?.customDocumentLabel ?? "",
  );
  const [title, setTitle] = useState(p?.title ?? "");
  const [documentNumber, setDocumentNumber] = useState(p?.documentNumber ?? "");
  const [holderName, setHolderName] = useState(p?.holderName ?? "");
  const [issuingAuthority, setIssuingAuthority] = useState(
    p?.issuingAuthority ?? (item ? "" : (initialConfig.defaultAuthority ?? "")),
  );
  const [country, setCountry] = useState(
    p?.country ?? (item ? "" : (initialConfig.defaultCountry ?? "")),
  );
  const [issueDate, setIssueDate] = useState(p?.issueDate ?? "");
  const [expirationDate, setExpirationDate] = useState(p?.expirationDate ?? "");
  const [additionalInfo, setAdditionalInfo] = useState(p?.additionalInfo ?? "");
  const [favorite, setFavorite] = useState(p?.favorite ?? false);

  useEffect(() => {
    const next = item?.plaintext;
    const cfg = getGovernmentIdConfig(next?.documentType ?? initialDocumentType);
    setCustomDocumentLabel(next?.customDocumentLabel ?? "");
    setTitle(next?.title ?? "");
    setDocumentNumber(next?.documentNumber ?? "");
    setHolderName(next?.holderName ?? "");
    setIssuingAuthority(
      next?.issuingAuthority ?? (item ? "" : (cfg.defaultAuthority ?? "")),
    );
    setCountry(next?.country ?? (item ? "" : (cfg.defaultCountry ?? "")));
    setIssueDate(next?.issueDate ?? "");
    setExpirationDate(next?.expirationDate ?? "");
    setAdditionalInfo(next?.additionalInfo ?? "");
    setFavorite(next?.favorite ?? false);
  }, [item, initialDocumentType]);

  const docConfig = getGovernmentIdConfig(documentType);

  const dirty =
    pendingFiles.length > 0 ||
    customDocumentLabel.trim() !== (p?.customDocumentLabel ?? "") ||
    title.trim() !== (p?.title ?? "") ||
    documentNumber.trim() !== (p?.documentNumber ?? "") ||
    holderName.trim() !== (p?.holderName ?? "") ||
    issuingAuthority.trim() !== (p?.issuingAuthority ?? "") ||
    country.trim() !== (p?.country ?? "") ||
    issueDate.trim() !== (p?.issueDate ?? "") ||
    expirationDate.trim() !== (p?.expirationDate ?? "") ||
    additionalInfo.trim() !== (p?.additionalInfo ?? "") ||
    favorite !== (p?.favorite ?? false);

  async function copyField(label: string, value: string, sensitive = false) {
    if (!value) return;
    try {
      await copyWithAutoClear(value, clipboardClearSeconds, sensitive);
      showToast(`${label} copied.`);
    } catch {
      showToast(`Couldn’t copy ${label.toLowerCase()}.`, "error");
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !title.trim()) return;
    onSave({
      type: "GOVERNMENT_ID",
      title: title.trim(),
      documentType,
      ...(documentType === "custom" && customDocumentLabel.trim()
        ? { customDocumentLabel: customDocumentLabel.trim() }
        : {}),
      documentNumber: documentNumber.trim(),
      holderName: holderName.trim(),
      ...(issuingAuthority.trim()
        ? { issuingAuthority: issuingAuthority.trim() }
        : {}),
      ...(country.trim() ? { country: country.trim() } : {}),
      ...(docConfig.showIssueDate && issueDate.trim()
        ? { issueDate: issueDate.trim() }
        : {}),
      ...(docConfig.showExpirationDate && expirationDate.trim()
        ? { expirationDate: expirationDate.trim() }
        : {}),
      ...(additionalInfo.trim()
        ? { additionalInfo: additionalInfo.trim() }
        : {}),
      notes: p?.notes ?? "",
      favorite,
      custom: p?.custom ?? [],
      ...(p?.collectionIds?.length ? { collectionIds: p.collectionIds } : {}),
    }, pendingFiles);
  }

  return (
    <VaultDrawer
      icon={<VaultItemIcon type="GOVERNMENT_ID" size="lg" />}
      title={item ? docConfig.label : `Add ${docConfig.label.toLowerCase()}`}
      dismissible={!busy}
      hasUnsavedChanges={dirty}
      onClose={onClose}
    >
      {fileAttachmentsEnabled && (
        <VaultDrawerTabs
          activeTab={drawerTab}
          detailsLabel="ID details"
          attachmentCount={
            (item?.plaintext.attachments?.length ?? 0) + pendingFiles.length
          }
          onChange={setDrawerTab}
        />
      )}
      <form
        onSubmit={submit}
        className="vault-login-form"
        autoComplete="off"
      >
        <section className="vault-login-form-body vault-drawer-body">
          {drawerTab === "files" && fileAttachmentsEnabled ? (
            <ItemAttachmentsSection
              itemId={item?.itemId}
              editToken={item?.editToken}
              attachments={item?.plaintext.attachments}
              pendingFiles={pendingFiles}
              onAddPendingFile={(file) =>
                setPendingFiles((prev) => [...prev, file])
              }
              onRemovePendingFile={(idx) =>
                setPendingFiles((prev) => prev.filter((_, i) => i !== idx))
              }
              sessionId={sessionId}
              disabled={busy}
              fileInputRef={attachmentInputRef}
              onUploadingChange={setUploadingFile}
              onChanged={onAttachmentsChanged}
            />
          ) : (
            <>
              <VaultDrawerSection title={`${docConfig.label} details`}>
                <FloatingLabelInput
                  id="id-title"
                  label="Title"
                  required
                  disabled={busy}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                />

                {documentType === "custom" && (
                  <FloatingLabelInput
                    id="id-custom-label"
                    label="Custom document type"
                    disabled={busy}
                    value={customDocumentLabel}
                    onChange={(e) => setCustomDocumentLabel(e.target.value)}
                  />
                )}

                <FloatingLabelInput
                  id="id-holder"
                  label="Holder name"
                  required
                  disabled={busy}
                  value={holderName}
                  onChange={(e) => setHolderName(e.target.value)}
                />

                <SecureInput
                  id="id-number"
                  label={docConfig.numberLabel}
                  toggleLabel={docConfig.numberLabel.toLowerCase()}
                  spellCheck={false}
                  required
                  disabled={busy}
                  value={documentNumber}
                  trailing={
                    documentNumber ? (
                      <button
                        type="button"
                        className="pl-field-action"
                        disabled={busy}
                        aria-label={`Copy ${docConfig.numberLabel.toLowerCase()}`}
                        title={`Copy ${docConfig.numberLabel.toLowerCase()}`}
                        onClick={() =>
                          void copyField(
                            docConfig.numberLabel,
                            documentNumber,
                            true,
                          )
                        }
                      >
                        <Copy aria-hidden="true" />
                      </button>
                    ) : undefined
                  }
                  onChange={(e) => setDocumentNumber(e.target.value)}
                />

                {docConfig.showIssueDate && (
                  <FloatingLabelInput
                    id="id-issue-date"
                    label="Issue date"
                    type="date"
                    disabled={busy}
                    value={issueDate}
                    onChange={(e) => setIssueDate(e.target.value)}
                  />
                )}

                {docConfig.showExpirationDate && (
                  <FloatingLabelInput
                    id="id-exp-date"
                    label="Expiration date"
                    type="date"
                    disabled={busy}
                    value={expirationDate}
                    onChange={(e) => setExpirationDate(e.target.value)}
                  />
                )}

                <FloatingLabelInput
                  id="id-country"
                  label="Country"
                  disabled={busy}
                  value={country}
                  onChange={(e) => setCountry(e.target.value)}
                />

                <FloatingLabelInput
                  id="id-authority"
                  label="Issuing authority"
                  disabled={busy}
                  value={issuingAuthority}
                  onChange={(e) => setIssuingAuthority(e.target.value)}
                />

                <FloatingLabelInput
                  id="id-additional"
                  label={docConfig.additionalInfoLabel}
                  disabled={busy}
                  value={additionalInfo}
                  onChange={(e) => setAdditionalInfo(e.target.value)}
                />
              </VaultDrawerSection>
            </>
          )}
        </section>
        <footer className="vault-detail-footer">
          {drawerTab === "files" && fileAttachmentsEnabled ? (
            <>
              <Button
                type="button"
                variant="secondary"
                className="mr-auto"
                disabled={busy || uploadingFile}
                onClick={() => attachmentInputRef.current?.click()}
              >
                <Paperclip className="size-4" aria-hidden="true" />
                {uploadingFile ? "Encrypting…" : "Attach file"}
              </Button>
              {(!item || dirty) && (
                <Button
                  type="submit"
                  variant="primary"
                  disabled={busy || !title.trim()}
                >
                  {busy ? "Saving…" : "Save"}
                </Button>
              )}
              <Button
                type="button"
                variant="neutral"
                disabled={busy}
                onClick={onClose}
              >
                {!item || dirty ? "Cancel" : "Close"}
              </Button>
            </>
          ) : (
            <>
              <div className="mr-auto flex items-center gap-1">
                {item && (
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="text-danger-text hover:text-danger-text"
                    aria-label="Delete document"
                    title="Delete document"
                    disabled={busy}
                    onClick={onDelete}
                  >
                    <Trash2 className="size-4" aria-hidden="true" />
                  </Button>
                )}
                {item && onShareItem && (
                  <button
                    type="button"
                    className="vault-drawer-share-btn"
                    disabled={busy || dirty}
                    onClick={() => {
                      onClose();
                      onShareItem(item.itemId);
                    }}
                  >
                    <UserPlus className="size-4" aria-hidden="true" />
                    <span>Share</span>
                  </button>
                )}
                <VaultDrawerFavoriteButton
                  favorite={favorite}
                  disabled={busy}
                  onToggle={() => setFavorite((prev) => !prev)}
                />
              </div>
              {(!item || dirty) && (
                <Button
                  type="submit"
                  variant="primary"
                  disabled={busy || !title.trim()}
                >
                  {busy ? "Saving…" : "Save"}
                </Button>
              )}
              <Button
                type="button"
                variant="neutral"
                disabled={busy}
                onClick={onClose}
              >
                {!item || dirty ? "Cancel" : "Close"}
              </Button>
            </>
          )}
        </footer>
      </form>
    </VaultDrawer>
  );
}
