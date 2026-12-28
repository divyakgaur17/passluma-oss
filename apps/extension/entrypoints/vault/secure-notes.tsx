import { useActionToast } from "../../components/action-toast";
import {
  VaultDrawer,
  VaultDrawerFavoriteButton,
  VaultDrawerSection,
  VaultDrawerTabs,
} from "./vault-drawer";
import {
  useCallback,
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
import { SecureNotesImportView } from "./secure-notes-import";
import {
  Copy,
  Lock,
  MoreHorizontal,
  Paperclip,
  Plus,
  Star,
  Trash2,
  UserPlus,
} from "lucide-react";
import {
  SECURE_NOTE_COLORS,
  type SecureNoteColor,
  type SecureNoteRecordPlaintext,
} from "@passluma/crypto";
import {
  ActionPopover,
  Button,
  buttonVariants,
  Checkbox,
  cn,
  EmptyState,
  FloatingLabelInput,
  FloatingLabelSelect,
  FloatingLabelTextarea,
  ModalDialog,
  PageHeader,
  PasswordInput,
  StatusBanner,
  VaultImportIcon,
  VaultSecureNoteIcon,
  VaultSharingIcon,
  PassLumaLoader,
  getSecureNoteColorHex,
} from "@passluma/ui";
import { copyWithAutoClear } from "../../lib/preferences";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
} from "../../lib/vault-messages";
import {
  CollectionPicker,
  CopyRevealField,
  SortableHeaderButton,
  VaultItemIcon,
  onRowBackgroundClick,
  useVaultAction,
} from "./vault-shared";

type DecryptedNoteItem = Omit<DecryptedUniversalItem, "plaintext"> & {
  plaintext: SecureNoteRecordPlaintext;
};

function isSecureNoteItem(
  item: DecryptedUniversalItem,
): item is DecryptedNoteItem {
  return item.plaintext.schema === 2 && item.plaintext.type === "SECURE_NOTE";
}

const NOTE_COLOR_META: Record<
  SecureNoteColor,
  { label: string; innerBg?: string | undefined; fg: string }
> = {
  blue: { label: "Blue", innerBg: getSecureNoteColorHex("blue"), fg: "#60a5fa" },
  gray: { label: "Gray", fg: "#97a9b4" },
  purple: { label: "Purple", innerBg: getSecureNoteColorHex("purple"), fg: "#c084fc" },
  pink: { label: "Pink", innerBg: getSecureNoteColorHex("pink"), fg: "#f472b6" },
  red: { label: "Red", innerBg: getSecureNoteColorHex("red"), fg: "#f87171" },
  brown: { label: "Brown", innerBg: getSecureNoteColorHex("brown"), fg: "#d19a66" },
  green: { label: "Green", innerBg: getSecureNoteColorHex("green"), fg: "#a3e635" },
  orange: { label: "Orange", innerBg: getSecureNoteColorHex("orange"), fg: "#fb923c" },
  yellow: { label: "Yellow", innerBg: getSecureNoteColorHex("yellow"), fg: "#facc15" },
};

const MAX_NOTE_CHARS = 16384;
const PROTECT_UNLOCK_DURATION_MS = 5 * 60 * 1000;
let protectedItemsUnlockedUntil = 0;

function isProtectedItemsUnlocked(): boolean {
  return Date.now() < protectedItemsUnlockedUntil;
}

const updatedDate = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
});

function NoteColorBadge({
  color = "gray",
  size = "md",
}: {
  color?: SecureNoteColor | undefined;
  size?: "md" | "lg";
}) {
  const meta = NOTE_COLOR_META[color] ?? NOTE_COLOR_META.gray;
  return (
    <VaultItemIcon
      type="SECURE_NOTE"
      size={size}
      innerBackground={meta.innerBg}
    />
  );
}

type PendingProtectedAction =
  | { kind: "open"; item: DecryptedNoteItem }
  | { kind: "duplicate"; item: DecryptedNoteItem };

export function SecureNotes({
  vaultItems,
  collections,
  loading,
  loadError,
  initialSelectedItemId,
  onConsumedInitialSelection,
  onRefresh,
  clipboardClearSeconds,
  sessionId,
  fileAttachmentsEnabled = true,
  onShareItem,
  onOpenSharePicker,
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
  onOpenSharePicker?: (() => void) | undefined;
}) {
  const [sortBy, setSortBy] = useState<"title" | "updated" | "collections">(
    "updated",
  );
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("desc");

  const collectionNameById = useMemo(
    () => new Map(collections.map((c) => [c.itemId, c.plaintext.title])),
    [collections],
  );

  function toggleSort(column: "title" | "updated" | "collections") {
    if (sortBy === column) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(column);
      setSortDirection(column === "updated" ? "desc" : "asc");
    }
  }

  const notes = useMemo(() => {
    const dir = sortDirection === "asc" ? 1 : -1;
    const firstCollection = (item: DecryptedNoteItem) =>
      (item.plaintext.collectionIds ?? [])
        .map((id) => collectionNameById.get(id))
        .filter((name): name is string => Boolean(name))[0] ?? "";
    return vaultItems
      .filter(isSecureNoteItem)
      .filter((item) => !item.plaintext.trashedAt)
      .sort((a, b) => {
        if (sortBy === "title") {
          return (
            a.plaintext.title.localeCompare(b.plaintext.title, undefined, {
              sensitivity: "base",
            }) * dir
          );
        }
        if (sortBy === "collections") {
          const ac = firstCollection(a);
          const bc = firstCollection(b);
          if (!ac && bc) return 1;
          if (ac && !bc) return -1;
          return ac.localeCompare(bc, undefined, { sensitivity: "base" }) * dir;
        }
        return a.plaintext.updatedAt.localeCompare(b.plaintext.updatedAt) * dir;
      });
  }, [vaultItems, sortBy, sortDirection, collectionNameById]);
  const [editor, setEditor] = useState<{
    item: DecryptedNoteItem | null;
  }>();
  const [pendingUnlock, setPendingUnlock] = useState<PendingProtectedAction>();
  const [confirmDelete, setConfirmDelete] = useState<DecryptedNoteItem>();
  const [importingNotes, setImportingNotes] = useState(false);
  const showActionError = useActionToast("error");
  const showActionNotice = useActionToast();
  const { busy, runAction } = useVaultAction({
    onRefresh,
    onError: showActionError,
    onNotice: showActionNotice,
    fallbackError: "Couldn’t update this note. Reopen it and try again.",
    refreshFirst: true,
    onLocked: () => {
      protectedItemsUnlockedUntil = 0;
      setEditor(undefined);
      setPendingUnlock(undefined);
      setConfirmDelete(undefined);
      setImportingNotes(false);
    },
    onSuccess: () => {
      setEditor(undefined);
      setPendingUnlock(undefined);
      setConfirmDelete(undefined);
    },
  });

  const openNoteItem = useCallback((item: DecryptedNoteItem) => {
    if (item.plaintext.requireMasterPassword && !isProtectedItemsUnlocked()) {
      setPendingUnlock({ kind: "open", item });
      return;
    }
    setEditor({ item });
  }, []);

  useEffect(() => {
    if (!initialSelectedItemId) return;
    const match = notes.find((n) => n.itemId === initialSelectedItemId);
    if (match) {
      openNoteItem(match);
      onConsumedInitialSelection?.();
    }
  }, [initialSelectedItemId, notes, openNoteItem, onConsumedInitialSelection]);

  const changeItem = useCallback(
    (
      item: DecryptedNoteItem,
      operation: "duplicate" | "delete" | "toggle-favorite",
    ) => {
      const labelMap = {
        duplicate: "Note duplicated.",
        delete: "Deleted permanently.",
        "toggle-favorite": item.plaintext.favorite
          ? "Removed from favorites."
          : "Added to favorites.",
      } as const;
      void runAction(
        () =>
          operation !== "duplicate"
            ? requestVault({
                action: "change-vault-item",
                itemId: item.itemId,
                editToken: item.editToken,
                operation,
              })
            : requestVault({
                action: "change-note",
                itemId: item.itemId,
                editToken: item.editToken,
                operation,
              }),
        labelMap[operation],
      );
    },
    [runAction],
  );

  function requestDuplicate(item: DecryptedNoteItem) {
    if (item.plaintext.requireMasterPassword && !isProtectedItemsUnlocked()) {
      setPendingUnlock({ kind: "duplicate", item });
      return;
    }
    changeItem(item, "duplicate");
  }

  if (importingNotes) {
    return (
      <SecureNotesImportView
        onCancel={() => setImportingNotes(false)}
        onImported={async () => {
          await onRefresh();
          setImportingNotes(false);
        }}
      />
    );
  }

  return (
    <section
      aria-labelledby="secure-notes-heading"
      className="vault-page"
    >
      <PageHeader title="Secure Notes" headingId="secure-notes-heading">
        <div className="flex flex-wrap items-center gap-2.5">
          <Button
            variant="primary"
            type="button"
            onClick={() => {
              setEditor({ item: null });
            }}
          >
            <Plus aria-hidden="true" /> Add note
          </Button>
          <Button
            variant="accentSecondary"
            type="button"
            onClick={() => setImportingNotes(true)}
          >
            <VaultImportIcon aria-hidden="true" /> Import data
          </Button>
          {onOpenSharePicker && (
            <Button
              variant="neutral"
              type="button"
              onClick={onOpenSharePicker}
            >
              <VaultSharingIcon aria-hidden="true" /> Share
            </Button>
          )}
        </div>
      </PageHeader>

      {loadError && (
        <StatusBanner tone="danger">
          {loadError}{" "}
          <button
            type="button"
            className="underline"
            onClick={() => void onRefresh()}
          >
            Retry
          </button>
        </StatusBanner>
      )}
      {loading && !loadError && (
        <PassLumaLoader
          size="sm"
          label="Loading Secure Notes…"
          className="py-16"
        />
      )}
      {!loading && notes.length === 0 && (
        <EmptyState icon={VaultSecureNoteIcon} title="No Secure Notes yet" />
      )}
      {notes.length > 0 && (
        <div className="vault-login-list">
          <div className="vault-list-columns vault-list-columns--typed vault-list-header">
            <SortableHeaderButton
              label="Item name"
              active={sortBy === "title"}
              direction={sortDirection}
              onClick={() => toggleSort("title")}
            />
            <SortableHeaderButton
              label="Last updated"
              active={sortBy === "updated"}
              direction={sortDirection}
              className="vault-col-tertiary-hide"
              onClick={() => toggleSort("updated")}
            />
            <SortableHeaderButton
              label="Collections"
              active={sortBy === "collections"}
              direction={sortDirection}
              className="vault-col-secondary-hide"
              onClick={() => toggleSort("collections")}
            />
            <span className="sr-only">Actions</span>
          </div>
          <ul className="m-0 list-none p-0">
            {notes.map((item) => {
              const noteCollections = (item.plaintext.collectionIds ?? [])
                .map((id) => collectionNameById.get(id))
                .filter((name): name is string => Boolean(name));
              return (
                <li
                  key={item.itemId}
                  className="vault-list-columns vault-list-columns--typed vault-login-row"
                  onClick={(e) =>
                    onRowBackgroundClick(e, () => openNoteItem(item))
                  }
                >
                  <button
                    type="button"
                    className="flex min-w-0 items-center gap-3 self-stretch py-2.5 text-start bg-transparent border-0 cursor-pointer"
                    onClick={() => openNoteItem(item)}
                  >
                    <NoteColorBadge color={item.plaintext.color} />
                    <span className="flex min-w-0 items-center gap-2">
                      <span className="vault-login-name truncate">
                        {item.plaintext.title}
                      </span>
                      {item.plaintext.requireMasterPassword && (
                        <Lock
                          className="size-3.5 shrink-0 text-muted"
                          aria-label="Protected with Master Password"
                        />
                      )}
                      {item.plaintext.favorite && (
                        <Star
                          className="size-3.5 shrink-0 fill-current text-warning-text"
                          aria-label="Favorite"
                        />
                      )}
                    </span>
                  </button>
                  <time
                    dateTime={item.plaintext.updatedAt}
                    className="vault-col-tertiary-hide vault-cell-muted truncate"
                  >
                    {updatedDate.format(new Date(item.plaintext.updatedAt))}
                  </time>
                  <div className="vault-col-secondary-hide vault-collection-list">
                    {noteCollections.length > 0 && (
                      <>
                        {noteCollections.slice(0, 2).map((name) => (
                          <span
                            key={name}
                            className="vault-collection-pill"
                            title={name}
                          >
                            {name}
                          </span>
                        ))}
                        {noteCollections.length > 2 && (
                          <span className="text-xs text-muted">
                            +{noteCollections.length - 2}
                          </span>
                        )}
                      </>
                    )}
                  </div>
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
                      onClick={() => openNoteItem(item)}
                    >
                      Edit note
                    </button>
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
                      onClick={() => requestDuplicate(item)}
                    >
                      Duplicate
                    </button>
                    {!item.plaintext.requireMasterPassword && (
                      <>
                        <hr className="pl-popover-separator" />
                        <button
                          type="button"
                          className="pl-popover-item text-danger-text"
                          onClick={() => setConfirmDelete(item)}
                        >
                          Delete permanently…
                        </button>
                      </>
                    )}
                  </ActionPopover>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {editor && (() => {
        const liveItem = editor.item
          ? (notes.find((n) => n.itemId === editor.item!.itemId) ?? editor.item)
          : null;
        return (
          <SecureNoteDrawer
            key={liveItem?.itemId ?? "new-secure-note"}
            item={liveItem}
            collections={collections}
            busy={busy}
            clipboardClearSeconds={clipboardClearSeconds}
            sessionId={sessionId}
            fileAttachmentsEnabled={fileAttachmentsEnabled}
            onAttachmentsChanged={onRefresh}
            {...(onShareItem ? { onShareItem } : {})}
            onClose={() => {
              setEditor(undefined);
            }}
            onSave={(payload, pendingFiles) => {
              const target = liveItem
                ? {
                    itemId: liveItem.itemId,
                    editToken: liveItem.editToken,
                  }
                : undefined;
              void runAction(
                async () => {
                  const res = await requestVault({
                    action: "save-note",
                    ...(target ? { target } : {}),
                    plaintext: payload,
                  });
                  if (
                    "noteChanged" in res &&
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
                target ? "Note saved." : "Note created.",
              );
            }}
            onDelete={() => {
              if (liveItem) setConfirmDelete(liveItem);
            }}
          />
        );
      })()}

      {pendingUnlock && (
        <MasterPasswordConfirmModal
          title="Unlock your secure items for 5 minutes"
          onClose={() => setPendingUnlock(undefined)}
          onConfirmed={() => {
            protectedItemsUnlockedUntil =
              Date.now() + PROTECT_UNLOCK_DURATION_MS;
            const action = pendingUnlock;
            setPendingUnlock(undefined);
            if (action.kind === "open") {
              setEditor({
                item: action.item,
              });
            } else {
              changeItem(action.item, "duplicate");
            }
          }}
        />
      )}

      {confirmDelete && (
        <ModalDialog
          open
          dismissible={!busy}
          title="Delete note permanently?"
          description={`“${confirmDelete.plaintext.title}” will be removed from this vault and cannot be restored.`}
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

function MasterPasswordConfirmModal({
  title,
  description,
  onClose,
  onConfirmed,
}: {
  title: string;
  description?: string | undefined;
  onClose: () => void;
  onConfirmed: () => void;
}) {
  const [password, setPassword] = useState("");
  const [verifying, setVerifying] = useState(false);
  const showError = useActionToast("error");

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!password || verifying) return;
    setVerifying(true);

    try {
      const result = await requestVault({
        action: "verify-master-password",
        password,
      });
      setPassword("");
      if ("masterPasswordConfirmed" in result) {
        onConfirmed();
      } else {
        showError(
          "error" in result ? result.error : "Master password didn’t match.",
        );
      }
    } catch {
      showError("Couldn’t verify your Master Password. Try again.");
    } finally {
      setVerifying(false);
    }
  }

  return (
    <ModalDialog
      open
      dismissible={!verifying}
      title={title}
      description={description}
      onClose={onClose}
    >
      <form onSubmit={(e) => void submit(e)} className="space-y-4" autoComplete="off">
        <PasswordInput
          id="protect-note-master-pw"
          aria-label="Master Password"
          placeholder="Enter your Master Password..."
          autoFocus
          required
          toggleLabel="Master Password"
          labelVisibilityToggle
          disabled={verifying}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <div className="flex flex-wrap justify-end gap-2">
          <Button
            type="button"
            variant="secondary"
            disabled={verifying}
            onClick={onClose}
          >
            Cancel
          </Button>
          <Button
            type="submit"
            variant="primary"
            disabled={verifying || !password}
          >
            {verifying ? "Checking…" : "Unlock"}
          </Button>
        </div>
      </form>
    </ModalDialog>
  );
}

function SecureNoteDrawer({
  item,
  collections,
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
  item: DecryptedNoteItem | null;
  collections: readonly DecryptedCollection[];
  busy: boolean;
  clipboardClearSeconds: number;
  sessionId?: string | undefined;
  fileAttachmentsEnabled?: boolean;
  onAttachmentsChanged: () => Promise<void>;
  onShareItem?: ((itemId: string) => void) | undefined;
  onClose: () => void;
  onSave: (
    plaintext: {
      title: string;
      notes: string;
      favorite: boolean;
      custom: SecureNoteRecordPlaintext["custom"];
      color: SecureNoteColor;
      requireMasterPassword: boolean;
      collectionIds?: string[];
    },
    pendingFiles: readonly File[],
  ) => void;
  onDelete: () => void;
}) {
  const [title, setTitle] = useState(item?.plaintext.title ?? "");
  const [notes, setNotes] = useState(item?.plaintext.notes ?? "");
  const [color, setColor] = useState<SecureNoteColor>(
    item?.plaintext.color ?? "gray",
  );
  const [favorite, setFavorite] = useState(item?.plaintext.favorite ?? false);
  const [collectionIds, setCollectionIds] = useState<string[]>(
    item?.plaintext.collectionIds ?? [],
  );
  const [requireMasterPassword, setRequireMasterPassword] = useState(
    item?.plaintext.requireMasterPassword ?? false,
  );
  const [confirmProtectOpen, setConfirmProtectOpen] = useState(false);
  const [drawerTab, setDrawerTab] = useState<"details" | "files">("details");
  const [uploadingFile, setUploadingFile] = useState(false);
  const [pendingFiles, setPendingFiles] = useState<File[]>([]);
  const attachmentInputRef = useRef<HTMLInputElement>(null);
  const noteBodyRef = useRef<HTMLTextAreaElement>(null);
  const showFeedback = useActionToast();

  useEffect(() => {
    if (drawerTab !== "details") return;
    const el = noteBodyRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${el.scrollHeight}px`;
  }, [notes, drawerTab]);

  function copyNoteContent() {
    void copyWithAutoClear(notes, clipboardClearSeconds, true)
      .then(() => showFeedback("Note copied."))
      .catch(() => showFeedback("Couldn’t copy note.", "error"));
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (busy || !title.trim()) return;
    onSave(
      {
        title: title.trim(),
        notes,
        favorite,
        custom: item?.plaintext.custom ?? [],
        color,
        requireMasterPassword,
        ...(collectionIds.length > 0 ? { collectionIds } : {}),
      },
      pendingFiles,
    );
  }

  const hasUnsavedChanges =
    title !== (item?.plaintext.title ?? "") ||
    notes !== (item?.plaintext.notes ?? "") ||
    color !== (item?.plaintext.color ?? "gray") ||
    favorite !== (item?.plaintext.favorite ?? false) ||
    requireMasterPassword !==
      (item?.plaintext.requireMasterPassword ?? false) ||
    JSON.stringify([...collectionIds].sort()) !==
      JSON.stringify([...(item?.plaintext.collectionIds ?? [])].sort()) ||
    pendingFiles.length > 0;

  return (
    <>
      <VaultDrawer
        title={item ? item.plaintext.title : "Add a secure note"}
        icon={<NoteColorBadge color={color} size="lg" />}
        description={
          item
            ? `Updated ${updatedDate.format(new Date(item.plaintext.updatedAt))}`
            : undefined
        }
        dismissible={!busy && !confirmProtectOpen}
        hasUnsavedChanges={hasUnsavedChanges}
        onClose={onClose}
      >
        {fileAttachmentsEnabled && (
          <VaultDrawerTabs
            activeTab={drawerTab}
            detailsLabel="Note details"
            attachmentCount={
              (item?.plaintext.attachments?.length ?? 0) + pendingFiles.length
            }
            onChange={setDrawerTab}
          />
        )}
        <form onSubmit={submit} className="vault-login-form" autoComplete="off">
          <div className="vault-login-form-body vault-drawer-body">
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
            {/* Note details */}
            <VaultDrawerSection title="Note details">
              <FloatingLabelInput
                id="secure-note-title-input"
                label="Title"
                required
                spellCheck={false}
                maxLength={256}
                disabled={busy}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />

              <div className="space-y-1.5">
                <div className="relative">
                  <FloatingLabelTextarea
                    ref={noteBodyRef}
                    id="secure-note-body"
                    label="Content"
                    spellCheck={false}
                    disabled={busy}
                    maxLength={MAX_NOTE_CHARS}
                    rows={4}
                    value={notes}
                    className={cn(
                      "overflow-hidden resize-none",
                      notes.trim() && "pr-11",
                    )}
                    onChange={(e) => setNotes(e.target.value)}
                  />
                  {notes.trim() && (
                    <div className="absolute right-2 top-3 flex flex-col items-center gap-1">
                      <button
                        type="button"
                        className="pl-field-action"
                        aria-label="Copy note"
                        title="Copy note"
                        disabled={busy}
                        onClick={copyNoteContent}
                      >
                        <Copy aria-hidden="true" />
                      </button>
                    </div>
                  )}
                </div>
                <p className="m-0 text-xs text-muted">
                  {notes.length.toLocaleString()} /{" "}
                  {MAX_NOTE_CHARS.toLocaleString()} characters
                </p>
              </div>

              {/* Preserve viewing any legacy custom fields if present on an older note */}
              {(item?.plaintext.custom.length ?? 0) > 0 && (
                <div className="space-y-2 border-t border-border-subtle pt-3">
                  {item!.plaintext.custom.map((field, index) => (
                    <CopyRevealField
                      key={`${field.label}-${index}`}
                      label={field.label}
                      value={field.value}
                      sensitive={field.hidden !== false}
                      clipboardClearSeconds={clipboardClearSeconds}
                    />
                  ))}
                </div>
              )}
            </VaultDrawerSection>

            {/* Item organization */}
            <VaultDrawerSection title="Item organization">
              <FloatingLabelSelect
                id="secure-note-color"
                label="Color"
                disabled={busy}
                value={color}
                onChange={(e) => setColor(e.target.value as SecureNoteColor)}
              >
                {SECURE_NOTE_COLORS.map((key) => (
                  <option key={key} value={key}>
                    {NOTE_COLOR_META[key].label}
                  </option>
                ))}
              </FloatingLabelSelect>

              <CollectionPicker
                collections={collections}
                selectedIds={collectionIds}
                onChange={setCollectionIds}
                onCollectionCreated={onAttachmentsChanged}
                disabled={busy}
              />
            </VaultDrawerSection>

            {/* Preferences */}
            <VaultDrawerSection title="Preferences">
              <label className="flex cursor-pointer items-start gap-2.5">
                <Checkbox
                  id="secure-note-protect"
                  className="mt-0.5"
                  checked={requireMasterPassword}
                  disabled={busy}
                  onChange={(e) => {
                    if (e.target.checked) {
                      setConfirmProtectOpen(true);
                    } else {
                      setRequireMasterPassword(false);
                    }
                  }}
                />
                <span className="space-y-0.5">
                  <span className="block text-sm font-medium text-fg">
                    Protect item
                  </span>
                  <span className="block text-xs text-muted">
                    Ask for your Master Password to unlock this secure note.
                  </span>
                </span>
              </label>
            </VaultDrawerSection>
              </>
            )}
          </div>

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
                {(!item || hasUnsavedChanges) && (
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
                  {!item || hasUnsavedChanges ? "Cancel" : "Close"}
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
                      aria-label="Delete note"
                      title="Delete note"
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
                      disabled={busy || hasUnsavedChanges}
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
                {(!item || hasUnsavedChanges) && (
                  <Button
                    key="save-note"
                    type="submit"
                    variant="primary"
                    disabled={busy || !title.trim()}
                  >
                    {busy ? "Saving…" : "Save"}
                  </Button>
                )}
                <Button
                  key="cancel"
                  type="button"
                  variant="neutral"
                  disabled={busy}
                  onClick={onClose}
                >
                  {!item || hasUnsavedChanges ? "Cancel" : "Close"}
                </Button>
              </>
            )}
          </footer>
        </form>
      </VaultDrawer>

      {confirmProtectOpen && (
        <MasterPasswordConfirmModal
          title="Turn on require Master Password?"
          description="You’ll have to enter your Master Password to unlock this Secure Note."
          onClose={() => setConfirmProtectOpen(false)}
          onConfirmed={() => {
            setConfirmProtectOpen(false);
            setRequireMasterPassword(true);
          }}
        />
      )}
    </>
  );
}
