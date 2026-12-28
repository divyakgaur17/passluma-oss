import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type PointerEvent,
  type ReactNode,
} from "react";
import { ChevronDown, MoreHorizontal, Star } from "lucide-react";
import { VaultSharingIcon } from "@passluma/ui";
import {
  ActionPopover,
  Button,
  ModalDialog,
  StatusBanner,
  cn,
} from "@passluma/ui";

export function VaultDrawer({
  title,
  icon,
  description,
  children,
  onClose,
  dismissible = true,
  dismissOnBackdrop = true,
  hasUnsavedChanges = false,
  initialFocusId,
  focusOnTitleChange = false,
}: {
  title: string;
  icon?: ReactNode;
  description?: ReactNode;
  children: ReactNode;
  onClose: () => void;
  dismissible?: boolean;
  dismissOnBackdrop?: boolean;
  hasUnsavedChanges?: boolean;
  focusOnTitleChange?: boolean;
  initialFocusId?: string | undefined;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const backdropPointer = useRef<number | null>(null);
  const titleId = useId();
  const titleRef = useRef<HTMLHeadingElement>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);

  function requestClose() {
    if (!dismissible) return;
    if (hasUnsavedChanges) {
      setConfirmDiscard(true);
      return;
    }
    onClose();
  }

  useLayoutEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    dialog.showModal();
    if (initialFocusId && window.matchMedia("(width >= 1024px)").matches) {
      const target = document.getElementById(initialFocusId);
      if (dialog.contains(target)) target?.focus();
    }
    return () => dialog.close();
  }, [initialFocusId]);

  useEffect(() => {
    if (!focusOnTitleChange) return;
    dialogRef.current?.querySelector(".vault-drawer-body")?.scrollTo(0, 0);
    titleRef.current?.focus();
  }, [focusOnTitleChange, title]);

  function isBackdrop(event: PointerEvent<HTMLDialogElement>) {
    if (event.target !== event.currentTarget) return false;
    const { left, right, top, bottom } =
      event.currentTarget.getBoundingClientRect();
    return (
      event.clientX < left ||
      event.clientX > right ||
      event.clientY < top ||
      event.clientY > bottom
    );
  }

  return (
    <>
      <dialog
        ref={dialogRef}
        className="vault-login-drawer"
        aria-labelledby={titleId}
        onCancel={(event) => {
          if (event.target !== event.currentTarget) return;
          event.preventDefault();
          event.stopPropagation();
          if (!confirmDiscard) requestClose();
        }}
        onPointerDown={(event) => {
          backdropPointer.current = isBackdrop(event) ? event.pointerId : null;
        }}
        onPointerUp={(event) => {
          const pressedOnBackdrop =
            backdropPointer.current === event.pointerId;
          backdropPointer.current = null;
          if (
            dismissible &&
            dismissOnBackdrop &&
            !confirmDiscard &&
            pressedOnBackdrop &&
            isBackdrop(event)
          ) {
            requestClose();
          }
        }}
        onPointerCancel={() => {
          backdropPointer.current = null;
        }}
      >
        <header className="vault-detail-heading">
          {icon && (
            <div className="vault-drawer-icon-wrap" aria-hidden="true">
              {icon}
            </div>
          )}
          <hgroup className="vault-drawer-title">
            <h2
              id={titleId}
              ref={titleRef}
              tabIndex={focusOnTitleChange ? -1 : undefined}
            >
              {title}
            </h2>
            {description && <p>{description}</p>}
          </hgroup>
        </header>
        {children}
      </dialog>
      <ModalDialog
        open={confirmDiscard}
        onClose={() => setConfirmDiscard(false)}
        title="Discard unsaved changes?"
        description="You have unsaved changes. Do you want to keep editing or discard them?"
      >
        <div className="flex flex-wrap justify-end gap-2">
          <Button
            type="button"
            variant="neutral"
            autoFocus
            onClick={() => setConfirmDiscard(false)}
          >
            Keep editing
          </Button>
          <Button
            type="button"
            variant="destructive"
            onClick={() => {
              setConfirmDiscard(false);
              onClose();
            }}
          >
            Discard
          </Button>
        </div>
      </ModalDialog>
    </>
  );
}

export function VaultDrawerSection({
  title,
  children,
  collapsible = false,
  defaultExpanded = true,
}: {
  title: string;
  children: ReactNode;
  collapsible?: boolean;
  defaultExpanded?: boolean;
}) {
  const titleId = useId();
  const [expanded, setExpanded] = useState(defaultExpanded);

  if (collapsible) {
    return (
      <section className="vault-drawer-section" aria-labelledby={titleId}>
        <button
          type="button"
          id={titleId}
          aria-expanded={expanded}
          onClick={() => setExpanded((prev) => !prev)}
          className="flex w-full items-center justify-between gap-2 text-start text-base font-medium text-heading cursor-pointer"
        >
          <span>{title}</span>
          <ChevronDown
            className={cn(
              "size-4 shrink-0 text-icon-secondary transition-transform",
              expanded && "rotate-180",
            )}
            aria-hidden="true"
          />
        </button>
        {expanded && (
          <div className="vault-drawer-section-fields mt-4">{children}</div>
        )}
      </section>
    );
  }

  return (
    <section className="vault-drawer-section" aria-labelledby={titleId}>
      <h3 id={titleId}>{title}</h3>
      <div className="vault-drawer-section-fields">{children}</div>
    </section>
  );
}

export function VaultDrawerFavoriteButton({
  favorite,
  disabled = false,
  onToggle,
}: {
  favorite: boolean;
  disabled?: boolean;
  onToggle: () => void;
}) {
  return (
    <Button
      type="button"
      size="icon"
      variant="ghost"
      className={cn(
        favorite && "text-warning-text hover:text-warning-text",
      )}
      aria-label="Mark as favorite"
      title={favorite ? "Remove from favorites" : "Mark as favorite"}
      aria-pressed={favorite}
      disabled={disabled}
      onClick={onToggle}
    >
      <Star
        className={cn("size-4", favorite && "fill-current")}
        aria-hidden="true"
      />
    </Button>
  );
}

export function VaultDrawerRecordActions({
  busy,
  onEdit,
  onShare,
  onDuplicate,
  onDelete,
  favorite,
  onToggleFavorite,
  editLabel = "Edit",
}: {
  busy: boolean;
  onEdit: () => void;
  onShare?: (() => void) | undefined;
  onDuplicate: () => void;
  onDelete: () => void;
  favorite?: boolean;
  onToggleFavorite?: (() => void) | undefined;
  editLabel?: string;
}) {
  return (
    <>
      <div className="mr-auto flex items-center gap-1">
        <ActionPopover
          label="More item actions"
          alignStart
          trigger={<MoreHorizontal aria-hidden="true" />}
          className="vault-drawer-more"
          disabled={busy}
        >
          <button
            type="button"
            className="pl-popover-item"
            onClick={onDuplicate}
          >
            Duplicate
          </button>
          <button
            type="button"
            className="pl-popover-item text-danger-text"
            onClick={onDelete}
          >
            Delete permanently…
          </button>
        </ActionPopover>
        {onToggleFavorite && (
          <VaultDrawerFavoriteButton
            favorite={Boolean(favorite)}
            disabled={busy}
            onToggle={onToggleFavorite}
          />
        )}
      </div>
      {onShare && (
        <Button
          type="button"
          variant="secondary"
          disabled={busy}
          onClick={onShare}
        >
          <VaultSharingIcon aria-hidden="true" />
          Share
        </Button>
      )}
      <Button type="button" variant="primary" disabled={busy} onClick={onEdit}>
        {editLabel}
      </Button>
    </>
  );
}

export function VaultDrawerTabs({
  activeTab,
  detailsLabel = "Item details",
  attachmentCount = 0,
  onChange,
}: {
  activeTab: "details" | "files";
  detailsLabel?: string;
  attachmentCount?: number;
  onChange: (tab: "details" | "files") => void;
}) {
  return (
    <div
      role="tablist"
      aria-label="Item sections"
      className="vault-drawer-tabs"
      onKeyDown={(event) => {
        if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
        event.preventDefault();
        onChange(activeTab === "details" ? "files" : "details");
      }}
    >
      <button
        type="button"
        role="tab"
        aria-selected={activeTab === "details"}
        tabIndex={activeTab === "details" ? 0 : -1}
        className="vault-drawer-tab"
        onClick={() => onChange("details")}
      >
        {detailsLabel}
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={activeTab === "files"}
        tabIndex={activeTab === "files" ? 0 : -1}
        className="vault-drawer-tab"
        onClick={() => onChange("files")}
      >
        <span>
          {attachmentCount > 0
            ? `Attached files (${attachmentCount})`
            : "Attached files"}
        </span>
      </button>
    </div>
  );
}

export function VaultDrawerError({ message }: { message: string | undefined }) {
  const errorRef = useRef<HTMLElement>(null);

  useEffect(() => {
    if (message) errorRef.current?.scrollIntoView({ block: "nearest" });
  }, [message]);

  return message ? (
    <section ref={errorRef}>
      <StatusBanner tone="danger">{message}</StatusBanner>
    </section>
  ) : null;
}
