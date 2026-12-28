import { useEffect, useId, useRef, type ReactNode } from "react";
import { X } from "lucide-react";
import { cn } from "../lib/utils";
import { Button } from "./button";

export function ModalDialog({
  open,
  onClose,
  title,
  description,
  children,
  className,
  dismissible = true,
  focusOnTitleChange = false,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string | undefined;
  children: ReactNode;
  className?: string;
  dismissible?: boolean;
  focusOnTitleChange?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const titleRef = useRef<HTMLHeadingElement>(null);
  const descId = useId();

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    if (open && focusOnTitleChange) titleRef.current?.focus();
  }, [open, title, focusOnTitleChange]);

  return (
    <dialog
      ref={ref}
      aria-labelledby={titleId}
      aria-describedby={description ? descId : undefined}
      onCancel={(event) => {
        if (event.target !== event.currentTarget) return;
        event.stopPropagation();
        if (!dismissible) event.preventDefault();
      }}
      onClose={(event) => {
        if (event.target !== event.currentTarget) return;
        event.stopPropagation();
        if (ref.current) ref.current.returnValue = "";
        onClose();
      }}
      onClick={(event) => {
        event.stopPropagation();
      }}
      onPointerDown={(event) => {
        event.stopPropagation();
      }}
      onPointerUp={(event) => {
        event.stopPropagation();
      }}
      className={cn(
        "m-auto w-[min(28rem,calc(100vw-2rem))] rounded-[var(--radius-md)] border border-border bg-surface p-0 text-fg",
        className,
      )}
    >
      <div className="flex flex-col gap-5 p-6">
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-1.5">
            <h1
              id={titleId}
              ref={titleRef}
              tabIndex={focusOnTitleChange ? -1 : undefined}
              className="m-0 text-xl font-medium text-heading"
            >
              {title}
            </h1>
            {description && (
              <p id={descId} className="m-0 text-sm text-muted">
                {description}
              </p>
            )}
          </div>
          <Button
            variant="ghost"
            size="icon"
            aria-label="Close dialog"
            disabled={!dismissible}
            onClick={() => ref.current?.close()}
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </Button>
        </div>
        {children}
      </div>
    </dialog>
  );
}

export function ConfirmationDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  destructive = false,
  busy = false,
  onConfirm,
  onClose,
}: {
  open: boolean;
  title: string;
  description?: string | undefined;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onClose: () => void;
}) {
  return (
    <ModalDialog
      open={open}
      dismissible={!busy}
      title={title}
      description={description}
      onClose={onClose}
    >
      <div className="flex flex-wrap justify-end gap-2.5">
        <Button
          type="button"
          variant="secondary"
          disabled={busy}
          autoFocus={destructive}
          onClick={onClose}
        >
          {cancelLabel}
        </Button>
        <Button
          type="button"
          variant={destructive ? "destructive" : "primary"}
          disabled={busy}
          onClick={onConfirm}
        >
          {confirmLabel}
        </Button>
      </div>
    </ModalDialog>
  );
}
