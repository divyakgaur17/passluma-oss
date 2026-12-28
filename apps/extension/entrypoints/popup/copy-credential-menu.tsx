import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type KeyboardEvent,
} from "react";
import { Check, Copy } from "lucide-react";
import { buttonVariants, cn } from "@passluma/ui";

const supportsPopover =
  typeof HTMLElement !== "undefined" &&
  Object.hasOwn(HTMLElement.prototype, "popover");

const supportsInvokerCommands =
  typeof HTMLButtonElement !== "undefined" &&
  "commandForElement" in HTMLButtonElement.prototype;

const supportsAnchorPosition =
  typeof CSS !== "undefined" && CSS.supports("position-area: block-end");

const supportsFocusGroup =
  typeof HTMLElement !== "undefined" && "focusGroup" in HTMLElement.prototype;

type PopoverElement = HTMLDivElement & {
  hidePopover?: () => void;
};

function positionFallbackPopover(trigger: HTMLElement, popover: HTMLElement) {
  const anchor = trigger.getBoundingClientRect();
  const rect = popover.getBoundingClientRect();
  const margin = 8;
  const gap = 4;
  const left = Math.max(
    margin,
    Math.min(
      anchor.right - rect.width,
      window.innerWidth - rect.width - margin,
    ),
  );
  const top =
    anchor.bottom + gap + rect.height > window.innerHeight - margin
      ? Math.max(margin, anchor.top - rect.height - gap)
      : anchor.bottom + gap;
  popover.style.left = `${Math.round(left)}px`;
  popover.style.top = `${Math.round(top)}px`;
}

export function CopyCredentialMenu({
  title,
  username,
  password,
  copied,
  onCopyPassword,
  onCopyUsername,
}: {
  title: string;
  username: string;
  password: string;
  copied: boolean;
  onCopyPassword: () => void;
  onCopyUsername: () => void;
}) {
  const hasPassword = Boolean(password);
  const hasUsername = Boolean(username);
  const baseId = useId();
  const triggerId = `${baseId}-trigger`;
  const menuId = `${baseId}-menu`;
  const triggerRef = useRef<HTMLButtonElement>(null);
  const popoverRef = useRef<PopoverElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [open, setOpen] = useState(false);
  const pointerPressedRef = useRef(false);
  const enterOnOpenRef = useRef(false);

  const getEnabledItems = useCallback((): HTMLButtonElement[] => {
    const menu = menuRef.current;
    if (!menu) return [];
    return [
      ...menu.querySelectorAll<HTMLButtonElement>("button:not(:disabled)"),
    ];
  }, []);

  const closeMenu = useCallback((restoreFocus: boolean) => {
    const popover = popoverRef.current;
    if (supportsPopover) {
      if (popover?.matches(":popover-open")) {
        popover.hidePopover?.();
      }
    } else {
      setOpen(false);
    }
    if (restoreFocus) {
      triggerRef.current?.focus({ preventScroll: true });
    }
  }, []);

  useEffect(() => {
    const popover = popoverRef.current;
    if (!popover || !supportsPopover) return;

    const handleToggle = (event: Event) => {
      const nextOpen = (event as ToggleEvent).newState === "open";
      setOpen(nextOpen);
      if (!nextOpen) {
        enterOnOpenRef.current = false;
        pointerPressedRef.current = false;
        return;
      }

      const trigger = triggerRef.current;
      if (trigger && !supportsAnchorPosition) {
        positionFallbackPopover(trigger, popover);
      }

      if (enterOnOpenRef.current) {
        enterOnOpenRef.current = false;
        pointerPressedRef.current = false;
        getEnabledItems()[0]?.focus({ preventScroll: true });
      } else if (pointerPressedRef.current) {
        pointerPressedRef.current = false;
        trigger?.focus({ preventScroll: true });
      }
    };

    popover.addEventListener("toggle", handleToggle);
    return () => popover.removeEventListener("toggle", handleToggle);
  }, [getEnabledItems]);

  useEffect(() => {
    if (!open) return;
    const onFocusIn = (event: FocusEvent) => {
      const target = event.target as Node | null;
      if (
        target &&
        !popoverRef.current?.contains(target) &&
        !triggerRef.current?.contains(target)
      ) {
        closeMenu(false);
      }
    };
    document.addEventListener("focusin", onFocusIn);
    return () => document.removeEventListener("focusin", onFocusIn);
  }, [open, closeMenu]);

  useEffect(() => {
    if (supportsPopover || !open) return;
    const trigger = triggerRef.current;
    const popover = popoverRef.current;
    if (trigger && popover) {
      positionFallbackPopover(trigger, popover);
    }
    if (enterOnOpenRef.current) {
      enterOnOpenRef.current = false;
      getEnabledItems()[0]?.focus({ preventScroll: true });
    }

    const onPointerDown = (event: PointerEvent) => {
      const target = event.target as Node | null;
      if (
        target &&
        !popoverRef.current?.contains(target) &&
        !triggerRef.current?.contains(target)
      ) {
        closeMenu(false);
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => document.removeEventListener("pointerdown", onPointerDown);
  }, [open, closeMenu, getEnabledItems]);

  if (!hasPassword && !hasUsername) {
    return null;
  }

  function isMenuOpen() {
    return supportsPopover
      ? Boolean(popoverRef.current?.matches(":popover-open"))
      : open;
  }

  function handleTriggerKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    const currentlyOpen = isMenuOpen();
    if (event.key === "Escape" && currentlyOpen) {
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
      return;
    }
    if (event.key === "Tab" && currentlyOpen) {
      closeMenu(false);
      return;
    }
    if (event.key === "Enter" || event.key === " ") {
      if (!currentlyOpen) {
        enterOnOpenRef.current = true;
        pointerPressedRef.current = false;
      }
      return;
    }
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (currentlyOpen) {
        getEnabledItems()[0]?.focus({ preventScroll: true });
      } else {
        enterOnOpenRef.current = true;
        pointerPressedRef.current = false;
        triggerRef.current?.click();
      }
    }
  }

  function handleMenuKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const enabled = getEnabledItems();
    const currentIndex = enabled.indexOf(
      document.activeElement as HTMLButtonElement,
    );

    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeMenu(true);
      return;
    }

    if (event.key === "Tab") {
      closeMenu(true);
      return;
    }

    if (event.key === "Home" && enabled.length > 0) {
      event.preventDefault();
      enabled[0]?.focus({ preventScroll: true });
      return;
    }

    if (event.key === "End" && enabled.length > 0) {
      event.preventDefault();
      enabled[enabled.length - 1]?.focus({ preventScroll: true });
      return;
    }

    if (
      !supportsFocusGroup &&
      (event.key === "ArrowDown" || event.key === "ArrowUp") &&
      enabled.length > 0
    ) {
      event.preventDefault();
      const delta = event.key === "ArrowUp" ? -1 : 1;
      const startIndex = currentIndex >= 0 ? currentIndex : 0;
      const nextIndex = (startIndex + delta + enabled.length) % enabled.length;
      enabled[nextIndex]?.focus({ preventScroll: true });
    }
  }

  function activateOption(action: () => void) {
    action();
    closeMenu(true);
  }

  const triggerAttrs: Record<string, string> = supportsPopover
    ? supportsInvokerCommands
      ? { commandfor: menuId, command: "toggle-popover" }
      : { popovertarget: menuId }
    : { "aria-controls": menuId };

  const menuAttrs: Record<string, string> = supportsFocusGroup
    ? { focusgroup: "menu nomemory" }
    : { role: "menu" };

  const itemAttrs: Record<string, string> = supportsFocusGroup
    ? {}
    : { role: "menuitem" };

  const triggerLabel = `Copy options for ${title}`;

  return (
    <>
      <button
        ref={triggerRef}
        id={triggerId}
        type="button"
        aria-label={triggerLabel}
        title={triggerLabel}
        aria-haspopup="menu"
        aria-expanded={open}
        className={cn(
          buttonVariants({ variant: "ghost", size: "icon" }),
          "text-accent-text hover:text-accent-text",
          open &&
            "bg-accent-soft text-accent-text hover:bg-accent-soft hover:text-accent-text",
        )}
        onPointerDown={() => {
          pointerPressedRef.current = true;
          enterOnOpenRef.current = false;
        }}
        onClick={
          supportsPopover
            ? undefined
            : () => {
                setOpen((prev) => !prev);
              }
        }
        onKeyDown={handleTriggerKeyDown}
        {...triggerAttrs}
      >
        {copied && !open ? (
          <Check className="h-3.5 w-3.5 text-success-text" aria-hidden="true" />
        ) : (
          <Copy className="h-3.5 w-3.5" aria-hidden="true" />
        )}
      </button>
      <div
        ref={popoverRef}
        id={menuId}
        popover="auto"
        className={cn(
          "popup-copy-popover",
          !supportsPopover && open && ":popover-open",
        )}
      >
        <div
          ref={menuRef}
          aria-labelledby={triggerId}
          className="popup-copy-menu"
          onKeyDown={handleMenuKeyDown}
          {...menuAttrs}
        >
          <button
            type="button"
            disabled={!hasPassword}
            className="popup-copy-item"
            onPointerMove={(event) => {
              if (
                !event.currentTarget.disabled &&
                document.activeElement !== event.currentTarget
              ) {
                event.currentTarget.focus({ preventScroll: true });
              }
            }}
            onClick={() => activateOption(onCopyPassword)}
            {...itemAttrs}
          >
            Copy password
          </button>
          <button
            type="button"
            disabled={!hasUsername}
            className="popup-copy-item"
            onPointerMove={(event) => {
              if (
                !event.currentTarget.disabled &&
                document.activeElement !== event.currentTarget
              ) {
                event.currentTarget.focus({ preventScroll: true });
              }
            }}
            onClick={() => activateOption(onCopyUsername)}
            {...itemAttrs}
          >
            Copy username
          </button>
        </div>
      </div>
    </>
  );
}
