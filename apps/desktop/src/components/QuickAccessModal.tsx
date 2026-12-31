import { useEffect, useMemo, useRef, useState } from "react";
import { Copy, KeyRound, Search, Sparkles, X } from "lucide-react";
import {
  DEFAULT_PASSWORD_OPTIONS,
  generatePassword,
  generateTotp,
} from "@passluma/vault-core";
import { SiteAvatar, VaultItemIcon, getSecureNoteColorHex } from "@passluma/ui";
import { entrySubtitle, entryTitle } from "../lib/desktop-helpers";
import type { DesktopVaultEntry } from "../lib/vault-service";

export type QuickAccessModalProps = {
  open: boolean;
  entries: DesktopVaultEntry[];
  onClose: () => void;
  onCopy: (value: string, label: string, isSecret: boolean) => void;
  onSelectEntry: (entry: DesktopVaultEntry) => void;
};

export function QuickAccessModal({
  open,
  entries,
  onClose,
  onCopy,
  onSelectEntry,
}: QuickAccessModalProps) {
  const [query, setQuery] = useState("");
  const [cursor, setCursor] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setCursor(0);
    setTimeout(() => inputRef.current?.focus(), 0);
  }, [open]);

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = entries.filter((entry) => {
      if (!q) return true;
      const item = entry.item;
      const hay = [
        item.title,
        item.schema === 1 ? item.username : "",
        item.schema === 1 ? (item.email ?? "") : "",
        item.schema === 1 ? item.url : "",
        item.notes,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
    return list.slice(0, 12);
  }, [entries, query]);

  useEffect(() => {
    if (cursor >= matches.length) setCursor(0);
  }, [cursor, matches.length]);

  if (!open) return null;

  async function copyPrimarySecret(entry: DesktopVaultEntry) {
    const item = entry.item;
    if (item.schema === 1) {
      onCopy(item.password, `${item.title} password`, true);
    } else if (item.type === "PAYMENT_CARD") {
      onCopy(item.cardNumber, `${item.title} card number`, true);
    } else if (item.type === "GOVERNMENT_ID") {
      onCopy(item.documentNumber, `${item.title} number`, true);
    } else if (item.type === "WIFI_CREDENTIAL") {
      onCopy(item.password, `${item.ssid} Wi-Fi password`, true);
    } else if (item.notes) {
      onCopy(item.notes, item.title, true);
    }
    onClose();
  }

  async function copyTotp(entry: DesktopVaultEntry) {
    if (entry.item.schema !== 1 || !entry.item.totp) return;
    const res = await generateTotp(entry.item.totp);
    if (res) {
      onCopy(res.code, `${entry.item.title} 2FA code`, true);
      onClose();
    }
  }

  return (
    <div
      className="pl-mac-modal-backdrop items-start pt-20"
      onClick={onClose}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="PassLuma Quick Access"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.preventDefault();
            onClose();
          } else if (e.key === "ArrowDown") {
            e.preventDefault();
            setCursor((c) => (matches.length ? (c + 1) % matches.length : 0));
          } else if (e.key === "ArrowUp") {
            e.preventDefault();
            setCursor((c) =>
              matches.length ? (c - 1 + matches.length) % matches.length : 0,
            );
          } else if (e.key === "Enter" && matches[cursor]) {
            e.preventDefault();
            void copyPrimarySecret(matches[cursor]!);
          }
        }}
        className="w-full max-w-[540px] overflow-hidden rounded-[18px] border border-[var(--border)] bg-[var(--drawer-background)] shadow-2xl"
      >
        <div className="flex items-center gap-2.5 border-b border-[var(--border-subtle)] px-4 py-3.5">
          <Search size={17} className="text-[var(--accent-text)]" />
          <input
            ref={inputRef}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Quick Access — search logins, 2FA, or notes…"
            className="flex-1 bg-transparent text-[15px] text-[var(--text-primary)] outline-none placeholder:text-[var(--text-muted)]"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Quick Access"
            className="pl-mac-circle-btn h-7 w-7"
          >
            <X size={14} />
          </button>
        </div>

        <div className="pl-desktop-scroll max-h-[340px] space-y-1 p-2">
          {matches.length === 0 ? (
            <div className="py-10 text-center text-[13.5px] text-[var(--text-secondary)]">
              No matching vault items.
            </div>
          ) : (
            matches.map((entry, idx) => {
              const item = entry.item;
              const selected = idx === cursor;
              return (
                <div
                  key={entry.id}
                  onMouseEnter={() => setCursor(idx)}
                  className={`flex items-center justify-between gap-3 rounded-[12px] px-3 py-2.5 transition ${
                    selected ? "bg-[var(--surface-hover)]" : ""
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => {
                      onSelectEntry(entry);
                      onClose();
                    }}
                    className="flex min-w-0 flex-1 items-center gap-3 text-left"
                  >
                    {item.schema === 1 ? (
                      <SiteAvatar title={item.title} url={item.url} size="sm" />
                    ) : (
                      <VaultItemIcon
                        type={item.type}
                        title={item.title}
                        innerBackground={
                          item.type === "SECURE_NOTE"
                            ? getSecureNoteColorHex(item.color)
                            : undefined
                        }
                        size="sm"
                      />
                    )}
                    <div className="min-w-0">
                      <div className="truncate text-[13.5px] font-medium text-[var(--text-heading)]">
                        {entryTitle(item)}
                      </div>
                      <div className="truncate text-[12px] text-[var(--text-secondary)]">
                        {entrySubtitle(item)}
                      </div>
                    </div>
                  </button>

                  <div className="flex shrink-0 items-center gap-1.5">
                    {item.schema === 1 && (item.email || item.username) && (
                      <button
                        type="button"
                        onClick={() => {
                          onCopy(
                            item.email || item.username,
                            "Username",
                            false,
                          );
                          onClose();
                        }}
                        className="pl-mac-pill-secondary h-7 px-2.5 text-[12px]"
                      >
                        User
                      </button>
                    )}
                    {item.schema === 1 && item.totp && (
                      <button
                        type="button"
                        onClick={() => void copyTotp(entry)}
                        className="pl-mac-pill-secondary h-7 px-2.5 text-[12px]"
                      >
                        2FA
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => void copyPrimarySecret(entry)}
                      className="pl-mac-pill-btn h-7 px-3 text-[12px]"
                    >
                      <Copy size={12} />
                      Copy
                    </button>
                  </div>
                </div>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-[var(--border-subtle)] bg-[var(--sidebar-background)] px-4 py-2.5 text-[12px] text-[var(--text-muted)]">
          <span className="inline-flex items-center gap-1.5">
            <KeyRound size={13} />
            Enter to copy · Esc to close
          </span>
          <button
            type="button"
            onClick={() => {
              const pw = generatePassword(DEFAULT_PASSWORD_OPTIONS);
              onCopy(pw, "Generated password", true);
              onClose();
            }}
            className="inline-flex items-center gap-1 font-medium text-[var(--accent-text)] hover:underline"
          >
            <Sparkles size={13} />
            Generate &amp; copy password
          </button>
        </div>
      </div>
    </div>
  );
}
