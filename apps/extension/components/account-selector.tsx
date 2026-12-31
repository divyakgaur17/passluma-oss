import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown, ChevronUp } from "lucide-react";
import { cn } from "@passluma/ui";

export function AccountSelector({
  accounts,
  selectedEmail,
  disabled = false,
  defaultOpen = true,
  onSelectAccount,
  onUseOtherAccount,
}: {
  accounts: string[];
  selectedEmail: string;
  disabled?: boolean;
  defaultOpen?: boolean;
  onSelectAccount: (email: string) => void;
  onUseOtherAccount: () => void;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(event: MouseEvent) {
      if (
        rootRef.current &&
        !rootRef.current.contains(event.target as Node | null)
      ) {
        setOpen(false);
      }
    }
    function onKeyDown(event: KeyboardEvent) {
      if (event.key === "Escape") setOpen(false);
    }
    document.addEventListener("mousedown", onPointerDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onPointerDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open]);

  const current = selectedEmail || accounts[0] || "";

  return (
    <div ref={rootRef} className="relative">
      <button
        type="button"
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((prev) => !prev)}
        className={cn(
          "flex w-full items-center justify-between gap-2 rounded-md border bg-surface px-3.5 py-2 text-left transition-colors cursor-pointer",
          open ? "border-accent-text" : "border-border hover:border-muted",
          disabled && "opacity-60 cursor-not-allowed",
        )}
      >
        <div className="min-w-0 flex-1">
          <div className="text-[11px] font-medium leading-tight text-accent-text">
            Select your account
          </div>
          <div className="truncate text-sm text-fg leading-snug pt-0.5">
            {current}
          </div>
        </div>
        {open ? (
          <ChevronUp
            className="h-4 w-4 shrink-0 text-muted"
            aria-hidden="true"
          />
        ) : (
          <ChevronDown
            className="h-4 w-4 shrink-0 text-muted"
            aria-hidden="true"
          />
        )}
      </button>

      {open && (
        <div
          role="listbox"
          aria-label="Remembered accounts"
          className="mt-1.5 w-full overflow-hidden rounded-md border border-border bg-elevated py-1 shadow-lg"
        >
          {accounts.map((email) => {
            const active = email.toLowerCase() === current.toLowerCase();
            return (
              <button
                key={email}
                type="button"
                role="option"
                aria-selected={active}
                disabled={disabled}
                onClick={() => {
                  setOpen(false);
                  onSelectAccount(email);
                }}
                className={cn(
                  "flex w-full items-center justify-between gap-2 px-3.5 py-2.5 text-left text-sm text-fg transition-colors cursor-pointer",
                  active ? "bg-selected" : "hover:bg-hover",
                )}
              >
                <span className="truncate">{email}</span>
                {active && (
                  <Check
                    className="h-4 w-4 shrink-0 text-accent-text"
                    aria-hidden="true"
                  />
                )}
              </button>
            );
          })}
          <button
            type="button"
            role="option"
            aria-selected={false}
            disabled={disabled}
            onClick={() => {
              setOpen(false);
              onUseOtherAccount();
            }}
            className="flex w-full items-center px-3.5 py-2.5 text-left text-sm text-fg hover:bg-hover transition-colors cursor-pointer"
          >
            --Use other account--
          </button>
        </div>
      )}
    </div>
  );
}
