import { useId, useRef, useState, type ReactNode } from "react";
import { cn } from "../lib/utils";

export function ActionPopover({
  label,
  trigger,
  children,
  className,
  menuClassName,
  alignStart = false,
  matchTriggerWidth = false,
  disabled,
}: {
  label: string;
  trigger: ReactNode;
  children: ReactNode;
  className: string;
  menuClassName?: string;
  alignStart?: boolean;
  matchTriggerWidth?: boolean;
  disabled?: boolean;
}) {
  const id = useId();
  const menuRef = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        type="button"
        aria-label={label}
        aria-haspopup="dialog"
        aria-expanded={open}
        aria-controls={id}
        title={label}
        disabled={disabled}
        className={className}
        onClick={(event) => {
          const menu = menuRef.current;
          if (!menu || menu.open) return;
          const anchor = event.currentTarget.getBoundingClientRect();
          menu.style.minWidth = matchTriggerWidth
            ? `${Math.round(anchor.width)}px`
            : "";
          menu.showModal();
          setOpen(true);
          const { width, height } = menu.getBoundingClientRect();
          const left = alignStart ? anchor.left : anchor.right - width;
          const top =
            anchor.bottom + 4 + height > window.innerHeight
              ? anchor.top - height - 4
              : anchor.bottom + 4;
          menu.style.left =
            Math.max(8, Math.min(left, window.innerWidth - width - 8)) + "px";
          menu.style.top = Math.max(8, top) + "px";
        }}
      >
        {trigger}
      </button>
      <dialog
        id={id}
        ref={menuRef}
        aria-label={label}
        className={cn("pl-popover", menuClassName)}
        onClose={() => setOpen(false)}
        onClick={(event) => {
          const target = event.target as HTMLElement;
          if (target === event.currentTarget || target.closest("a, button")) {
            event.currentTarget.close();
          }
        }}
      >
        {children}
      </dialog>
    </>
  );
}
