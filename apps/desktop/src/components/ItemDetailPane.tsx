import { useEffect, useRef, useState } from "react";
import {
  Check,
  ChevronLeft,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Mail,
  MapPin,
  Paperclip,
  Phone,
  Share2,
  Trash2,
  UserRound,
  Building2,
  Globe,
} from "lucide-react";
import type { VaultAttachmentRefV1 } from "@passluma/crypto";
import { formatAttachmentSize } from "../lib/attachments";
import {
  evaluatePasswordStrength,
  generateTotp,
  getGovernmentIdConfig,
  parseUrlInfo,
} from "@passluma/vault-core";
import { SiteAvatar, VaultItemIcon, getSecureNoteColorHex } from "@passluma/ui";
import {
  NOTE_COLOR_META,
  entryTitle,
  formatRelativeTime,
  getPersonalSubtype,
} from "../lib/desktop-helpers";
import type {
  DesktopVaultCollection,
  DesktopVaultEntry,
} from "../lib/vault-service";

export type ItemDetailPaneProps = {
  entry: DesktopVaultEntry;
  collections: DesktopVaultCollection[];
  sidebarOpen?: boolean;
  onBack: () => void;
  onEdit: (entry: DesktopVaultEntry) => void;
  onDelete: (entry: DesktopVaultEntry) => void;
  onCopy: (value: string, label: string, isSecret: boolean) => void;
  onUpdateCollections: (
    entry: DesktopVaultEntry,
    collectionIds: string[],
  ) => void;
  onToggleProtectItem: (entry: DesktopVaultEntry, protect: boolean) => void;
  sharedWith: string[];
  onOpenSharing: () => void;
  attachmentsSupported?: boolean;
  onUploadAttachment?: (entry: DesktopVaultEntry, file: File) => Promise<void>;
  onDownloadAttachment?: (ref: VaultAttachmentRefV1) => Promise<void>;
  onDeleteAttachment?: (
    entry: DesktopVaultEntry,
    ref: VaultAttachmentRefV1,
  ) => Promise<void>;
};

export function ItemDetailPane({
  entry,
  collections,
  sidebarOpen = true,
  onBack,
  onEdit,
  onDelete,
  onCopy,
  onUpdateCollections,
  onToggleProtectItem,
  sharedWith,
  onOpenSharing,
  attachmentsSupported = false,
  onUploadAttachment,
  onDownloadAttachment,
  onDeleteAttachment,
}: ItemDetailPaneProps) {
  const [revealSecret, setRevealSecret] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [showCollections, setShowCollections] = useState(false);
  const [attachmentBusy, setAttachmentBusy] = useState(false);
  const attachmentInputRef = useRef<HTMLInputElement | null>(null);
  const [totpState, setTotpState] = useState<{
    code: string;
    remaining: number;
  } | null>(null);

  const item = entry.item;

  useEffect(() => {
    setRevealSecret(false);
    setConfirmDelete(false);
    setShowCollections(false);
  }, [entry.id]);

  // Live 1s TOTP tick for logins with 2FA secret
  useEffect(() => {
    if (item.schema !== 1 || !item.totp) {
      setTotpState(null);
      return;
    }
    const secret = item.totp;
    let active = true;
    const refresh = async () => {
      try {
        const res = await generateTotp(secret);
        if (active && res) {
          setTotpState({
            code: res.code,
            remaining: Math.max(
              1,
              Math.ceil((res.expiresAt - Date.now()) / 1000),
            ),
          });
        }
      } catch {
        if (active) setTotpState(null);
      }
    };
    void refresh();
    const timer = setInterval(() => void refresh(), 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [item]);

  const itemCollectionIds = item.collectionIds ?? [];
  const assignedCollections = collections.filter((c) =>
    itemCollectionIds.includes(c.id),
  );

  function renderHeaderIcon() {
    if (item.schema === 1) {
      return <SiteAvatar title={item.title} url={item.url} size="lg" />;
    }
    if (item.type === "SECURE_NOTE") {
      return (
        <VaultItemIcon
          type="SECURE_NOTE"
          title={item.title}
          innerBackground={getSecureNoteColorHex(item.color)}
          size="lg"
        />
      );
    }
    if (item.type === "PERSONAL_IDENTITY" || item.type === "ADDRESS") {
      const sub = getPersonalSubtype(item);
      const subIcon =
        sub === "email" ? (
          <Mail size={20} />
        ) : sub === "phone" ? (
          <Phone size={20} />
        ) : sub === "address" ? (
          <MapPin size={20} />
        ) : sub === "company" ? (
          <Building2 size={20} />
        ) : sub === "website" ? (
          <Globe size={20} />
        ) : (
          <UserRound size={20} />
        );
      return (
        <VaultItemIcon
          type={item.type}
          title={item.title}
          icon={subIcon}
          size="lg"
        />
      );
    }
    return <VaultItemIcon type={item.type} title={item.title} size="lg" />;
  }

  return (
    <div className="pl-anim-detail flex h-full flex-col bg-[var(--background)]">
      {/* Top Bar matching macOS: circular < left, pill Edit right */}
      <div className="pl-desktop-drag flex h-[72px] shrink-0 items-center justify-between px-5 pb-2 pt-8">
        <button
          type="button"
          onClick={onBack}
          aria-label="Back to list"
          className={`pl-mac-circle-btn pl-desktop-no-drag ${
            sidebarOpen ? "" : "ml-9"
          }`}
        >
          <ChevronLeft size={18} />
        </button>

        <button
          type="button"
          onClick={() => onEdit(entry)}
          className="pl-mac-pill-secondary pl-desktop-no-drag"
        >
          Edit
        </button>
      </div>

      {/* Scrollable Body */}
      <div className="pl-desktop-scroll flex-1 px-6 pb-12 pt-2">
        <div className="mx-auto max-w-[780px] space-y-5">
          {/* Centered 52x52 Squircle Icon + Title (Exact Screenshot 11) */}
          <div className="flex flex-col items-center pb-2 text-center">
            {renderHeaderIcon()}
            <h1 className="mt-2.5 text-[16px] font-semibold text-[var(--text-heading)]">
              {entryTitle(item)}
            </h1>
          </div>

          {/* Primary Item Fields Card */}
          <div className="pl-mac-card">
            {/* LOGIN */}
            {item.schema === 1 && (
              <>
                {(item.email || item.username) && (
                  <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                    <div className="min-w-0">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        {item.email ? "Email" : "Username"}
                      </div>
                      <div className="mt-0.5 truncate text-[14.5px] text-[var(--text-heading)]">
                        {item.email || item.username}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        onCopy(
                          item.email || item.username,
                          item.email ? "Email" : "Username",
                          false,
                        )
                      }
                      aria-label="Copy username"
                      className="shrink-0 rounded-lg p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                    >
                      <Copy size={16} />
                    </button>
                  </div>
                )}

                {item.email &&
                  item.username &&
                  item.username !== item.email && (
                    <>
                      <div className="pl-mac-card-divider" />
                      <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                        <div className="min-w-0">
                          <div className="text-[11.5px] text-[var(--text-muted)]">
                            Username
                          </div>
                          <div className="mt-0.5 truncate text-[14.5px] text-[var(--text-heading)]">
                            {item.username}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            onCopy(item.username, "Username", false)
                          }
                          aria-label="Copy username"
                          className="shrink-0 rounded-lg p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                        >
                          <Copy size={16} />
                        </button>
                      </div>
                    </>
                  )}

                {item.password && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                      <div className="min-w-0">
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          Password
                        </div>
                        <div className="mt-0.5 break-all font-mono text-[14.5px] text-[var(--text-heading)]">
                          {revealSecret ? item.password : "••••••••••••"}
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          type="button"
                          onClick={() => setRevealSecret((v) => !v)}
                          aria-label={
                            revealSecret ? "Hide password" : "Show password"
                          }
                          className="rounded-lg p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                        >
                          {revealSecret ? (
                            <EyeOff size={16} />
                          ) : (
                            <Eye size={16} />
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            onCopy(item.password, "Password", true)
                          }
                          aria-label="Copy password"
                          className="rounded-lg p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                        >
                          <Copy size={16} />
                        </button>
                      </div>
                    </div>
                  </>
                )}

                {totpState && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                      <div>
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          2FA Token · {totpState.remaining}s
                        </div>
                        <div className="mt-0.5 font-mono text-[19px] font-semibold tracking-[0.16em] text-[var(--accent-text)]">
                          {totpState.code.slice(0, 3)} {totpState.code.slice(3)}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onCopy(totpState.code, "2FA code", true)}
                        aria-label="Copy 2FA code"
                        className="rounded-lg p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                      >
                        <Copy size={16} />
                      </button>
                    </div>
                  </>
                )}

                {item.url && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                      <div className="min-w-0">
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          Website
                        </div>
                        <div className="mt-0.5 truncate text-[14.5px] text-[var(--text-heading)]">
                          {item.url}
                        </div>
                      </div>
                      {parseUrlInfo(item.url).safeHref && (
                        <a
                          href={parseUrlInfo(item.url).safeHref!}
                          target="_blank"
                          rel="noreferrer"
                          aria-label="Open website"
                          className="shrink-0 rounded-lg p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                        >
                          <ExternalLink size={16} />
                        </a>
                      )}
                    </div>
                  </>
                )}

                {item.notes && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Note
                      </div>
                      <div className="mt-1 whitespace-pre-wrap text-[14px] leading-relaxed text-[var(--text-primary)]">
                        {item.notes}
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {/* SECURE NOTE (Exact Screenshot 11) */}
            {item.schema === 2 && item.type === "SECURE_NOTE" && (
              <>
                <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                  <div className="min-w-0">
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Title
                    </div>
                    <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                      {item.title}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      onCopy(item.notes || item.title, "Note", true)
                    }
                    aria-label="Copy note"
                    className="shrink-0 rounded-lg p-2 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                  >
                    <Copy size={16} />
                  </button>
                </div>
                <div className="pl-mac-card-divider" />
                <div className="min-h-[76px] px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Note content
                  </div>
                  <div className="mt-1 whitespace-pre-wrap select-text text-[14px] leading-relaxed text-[var(--text-primary)]">
                    {item.notes || (
                      <span className="text-[var(--text-muted)]">
                        Empty note
                      </span>
                    )}
                  </div>
                </div>
              </>
            )}

            {/* PAYMENT CARD */}
            {item.schema === 2 && item.type === "PAYMENT_CARD" && (
              <>
                <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Cardholder name
                    </div>
                    <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                      {item.cardholderName || "—"}
                    </div>
                  </div>
                  {item.cardholderName && (
                    <button
                      type="button"
                      onClick={() =>
                        onCopy(item.cardholderName, "Cardholder name", false)
                      }
                      className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                    >
                      <Copy size={16} />
                    </button>
                  )}
                </div>
                <div className="pl-mac-card-divider" />
                <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Card number
                    </div>
                    <div className="mt-0.5 font-mono text-[14.5px] text-[var(--text-heading)]">
                      {revealSecret
                        ? item.cardNumber
                        : `•••• •••• •••• ${item.cardNumber.replace(/\D/g, "").slice(-4)}`}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => setRevealSecret((v) => !v)}
                      className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                    >
                      {revealSecret ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onCopy(item.cardNumber, "Card number", true)
                      }
                      className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                    >
                      <Copy size={16} />
                    </button>
                  </div>
                </div>
                <div className="pl-mac-card-divider" />
                <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Expiration date
                    </div>
                    <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                      {String(item.expirationMonth).padStart(2, "0")}/
                      {String(item.expirationYear).slice(-2)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      onCopy(
                        `${String(item.expirationMonth).padStart(2, "0")}/${String(item.expirationYear).slice(-2)}`,
                        "Expiration date",
                        false,
                      )
                    }
                    className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                  >
                    <Copy size={16} />
                  </button>
                </div>
              </>
            )}

            {/* BANK ACCOUNT */}
            {item.schema === 2 && item.type === "BANK_ACCOUNT" && (
              <>
                {item.accountHolderName && (
                  <>
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Account holder
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.accountHolderName}
                      </div>
                    </div>
                    <div className="pl-mac-card-divider" />
                  </>
                )}
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Bank name
                  </div>
                  <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                    {item.bankName || "—"}
                  </div>
                </div>
                <div className="pl-mac-card-divider" />
                <div className="flex items-center justify-between gap-3 px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Account number
                    </div>
                    <div className="mt-0.5 font-mono text-[14.5px] text-[var(--text-heading)]">
                      {revealSecret
                        ? item.accountNumber
                        : `••••••${item.accountNumber.slice(-4)}`}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => setRevealSecret((v) => !v)}
                      className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                    >
                      {revealSecret ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onCopy(item.accountNumber, "Account number", true)
                      }
                      className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                    >
                      <Copy size={16} />
                    </button>
                  </div>
                </div>
                {item.ifsc && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="flex items-center justify-between px-4 py-3.5">
                      <div>
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          IFSC / Routing
                        </div>
                        <div className="mt-0.5 font-mono text-[14.5px] text-[var(--text-heading)]">
                          {item.ifsc}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onCopy(item.ifsc!, "IFSC", false)}
                        className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                      >
                        <Copy size={16} />
                      </button>
                    </div>
                  </>
                )}
                {item.iban && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="flex items-center justify-between px-4 py-3.5">
                      <div>
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          IBAN
                        </div>
                        <div className="mt-0.5 font-mono text-[14.5px] text-[var(--text-heading)]">
                          {item.iban}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => onCopy(item.iban!, "IBAN", false)}
                        className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                      >
                        <Copy size={16} />
                      </button>
                    </div>
                  </>
                )}
              </>
            )}

            {/* UPI ACCOUNT */}
            {item.schema === 2 && item.type === "UPI_ACCOUNT" && (
              <>
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Account name
                  </div>
                  <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                    {item.accountName || "—"}
                  </div>
                </div>
                <div className="pl-mac-card-divider" />
                <div className="flex items-center justify-between px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      UPI ID
                    </div>
                    <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                      {item.upiId}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onCopy(item.upiId, "UPI ID", false)}
                    className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                  >
                    <Copy size={16} />
                  </button>
                </div>
                {item.bankName && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Bank name
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.bankName}
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {/* PERSONAL IDENTITY */}
            {item.schema === 2 && item.type === "PERSONAL_IDENTITY" && (
              <>
                {(item.firstName || item.lastName) && (
                  <div className="px-4 py-3.5">
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Full name
                    </div>
                    <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                      {[item.firstName, item.middleName, item.lastName]
                        .filter(Boolean)
                        .join(" ")}
                    </div>
                  </div>
                )}
                {item.emails[0] && (
                  <>
                    {(item.firstName || item.lastName) && (
                      <div className="pl-mac-card-divider" />
                    )}
                    <div className="flex items-center justify-between px-4 py-3.5">
                      <div>
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          Email address
                        </div>
                        <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                          {item.emails[0]}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          onCopy(item.emails[0]!, "Email address", false)
                        }
                        className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                      >
                        <Copy size={16} />
                      </button>
                    </div>
                  </>
                )}
                {item.phones[0] && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="flex items-center justify-between px-4 py-3.5">
                      <div>
                        <div className="text-[11.5px] text-[var(--text-muted)]">
                          Phone number
                        </div>
                        <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                          {item.phones[0]}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() =>
                          onCopy(item.phones[0]!, "Phone number", false)
                        }
                        className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                      >
                        <Copy size={16} />
                      </button>
                    </div>
                  </>
                )}
                {item.company && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Company
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.company}
                        {item.jobTitle ? ` · ${item.jobTitle}` : ""}
                      </div>
                    </div>
                  </>
                )}
                {item.website && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Website
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.website}
                      </div>
                    </div>
                  </>
                )}
                {item.dateOfBirth && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Date of birth
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.dateOfBirth}
                      </div>
                    </div>
                  </>
                )}
                {item.country && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Country
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.country}
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {/* ADDRESS */}
            {item.schema === 2 && item.type === "ADDRESS" && (
              <>
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Street address
                  </div>
                  <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                    {item.streetLine1}
                    {item.streetLine2 ? `, ${item.streetLine2}` : ""}
                  </div>
                </div>
                {(item.city || item.state || item.postalCode) && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        City / State / ZIP
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {[item.city, item.state, item.postalCode]
                          .filter(Boolean)
                          .join(", ")}
                      </div>
                    </div>
                  </>
                )}
                {item.country && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Country
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.country}
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {/* GOVERNMENT ID */}
            {item.schema === 2 && item.type === "GOVERNMENT_ID" && (
              <>
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Name
                  </div>
                  <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                    {item.holderName || "—"}
                  </div>
                </div>
                <div className="pl-mac-card-divider" />
                <div className="flex items-center justify-between px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Number ({getGovernmentIdConfig(item.documentType).label})
                    </div>
                    <div className="mt-0.5 font-mono text-[14.5px] text-[var(--text-heading)]">
                      {item.documentNumber}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      onCopy(item.documentNumber, "ID number", true)
                    }
                    className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                  >
                    <Copy size={16} />
                  </button>
                </div>
                {item.issueDate && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Issue date
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.issueDate}
                      </div>
                    </div>
                  </>
                )}
                {item.expirationDate && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Expiration date
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.expirationDate}
                      </div>
                    </div>
                  </>
                )}
                {item.country && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Country
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        {item.country}
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {/* WI-FI */}
            {item.schema === 2 && item.type === "WIFI_CREDENTIAL" && (
              <>
                <div className="flex items-center justify-between px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Network name (SSID)
                    </div>
                    <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                      {item.ssid}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onCopy(item.ssid, "Wi-Fi SSID", false)}
                    className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                  >
                    <Copy size={16} />
                  </button>
                </div>
                <div className="pl-mac-card-divider" />
                <div className="flex items-center justify-between px-4 py-3.5">
                  <div>
                    <div className="text-[11.5px] text-[var(--text-muted)]">
                      Password ({item.securityType})
                    </div>
                    <div className="mt-0.5 font-mono text-[14.5px] text-[var(--text-heading)]">
                      {revealSecret ? item.password : "••••••••••••"}
                    </div>
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => setRevealSecret((v) => !v)}
                      className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                    >
                      {revealSecret ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                    <button
                      type="button"
                      onClick={() =>
                        onCopy(item.password, "Wi-Fi password", true)
                      }
                      className="rounded-lg p-2 text-[var(--accent-text)] hover:bg-[var(--surface-hover)]"
                    >
                      <Copy size={16} />
                    </button>
                  </div>
                </div>
                {item.hiddenNetwork && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Hidden network
                      </div>
                      <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                        Yes
                      </div>
                    </div>
                  </>
                )}
              </>
            )}

            {/* PASSKEY */}
            {item.schema === 2 && item.type === "PASSKEY" && (
              <>
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Website (RP ID)
                  </div>
                  <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                    {item.rpId}
                  </div>
                </div>
                <div className="pl-mac-card-divider" />
                <div className="px-4 py-3.5">
                  <div className="text-[11.5px] text-[var(--text-muted)]">
                    Account
                  </div>
                  <div className="mt-0.5 text-[14.5px] text-[var(--text-heading)]">
                    {item.userDisplayName || item.userName}
                  </div>
                </div>
                {item.notes && (
                  <>
                    <div className="pl-mac-card-divider" />
                    <div className="px-4 py-3.5">
                      <div className="text-[11.5px] text-[var(--text-muted)]">
                        Note
                      </div>
                      <div className="mt-1 whitespace-pre-wrap text-[14px] leading-relaxed text-[var(--text-primary)]">
                        {item.notes}
                      </div>
                    </div>
                  </>
                )}
              </>
            )}
          </div>

          {/* Color card for Secure Notes (Exact Screenshot 11) */}
          {item.schema === 2 && item.type === "SECURE_NOTE" && (
            <div className="pl-mac-card px-4 py-3.5">
              <div className="text-[11.5px] text-[var(--text-muted)]">
                Color
              </div>
              <div className="mt-1 flex items-center gap-2 text-[14px] text-[var(--text-heading)]">
                <span
                  className="h-2.5 w-2.5 rounded-full"
                  style={{
                    backgroundColor: NOTE_COLOR_META[item.color ?? "gray"].dot,
                  }}
                />
                {NOTE_COLOR_META[item.color ?? "gray"].label}
              </div>
            </div>
          )}

          {item.schema === 1 && item.password && (
            <section>
              <h2 className="mb-1.5 px-1 text-xs text-[var(--text-secondary)]">
                Password strength
              </h2>
              <div className="pl-mac-card px-4 py-3.5">
                {evaluatePasswordStrength(item.password).label}
              </div>
            </section>
          )}
          {/* Item organization (Exact Screenshot 11) */}
          <div>
            <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
              Item organization
            </div>
            <div className="pl-mac-card">
              <button
                type="button"
                onClick={() => setShowCollections((v) => !v)}
                className="flex w-full items-center justify-between px-4 py-3.5 text-left text-[14px] font-medium text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
              >
                <span>
                  {assignedCollections.length > 0
                    ? assignedCollections.map((c) => c.title).join(", ")
                    : "Add a collection"}
                </span>
              </button>
              {showCollections && (
                <div className="border-t border-[var(--border-subtle)] px-4 py-2.5">
                  {collections.length === 0 ? (
                    <div className="py-1 text-[12.5px] text-[var(--text-muted)]">
                      Create a collection from the left sidebar first.
                    </div>
                  ) : (
                    collections.map((col) => {
                      const active = itemCollectionIds.includes(col.id);
                      return (
                        <button
                          key={col.id}
                          type="button"
                          onClick={() => {
                            const next = active
                              ? itemCollectionIds.filter((id) => id !== col.id)
                              : [...itemCollectionIds, col.id];
                            onUpdateCollections(entry, next);
                          }}
                          className="flex w-full items-center justify-between rounded-lg px-2 py-2 text-[13.5px] text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
                        >
                          <span>{col.title}</span>
                          {active && (
                            <Check
                              size={15}
                              className="text-[var(--accent-text)]"
                            />
                          )}
                        </button>
                      );
                    })
                  )}
                </div>
              )}
            </div>
          </div>

          {sharedWith.length > 0 && (
            <section>
              <h2 className="mb-1.5 px-1 text-xs text-[var(--text-secondary)]">
                Shared access
              </h2>
              <button
                type="button"
                className="pl-mac-card w-full px-4 py-3.5 text-left text-[var(--accent-text)]"
                onClick={onOpenSharing}
              >
                {sharedWith.join(", ")}
              </button>
            </section>
          )}
          {/* Encrypted Attachments */}
          {(attachmentsSupported || (item.attachments?.length ?? 0) > 0) && (
            <div>
              <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
                Attachments
              </div>
              <div className="pl-mac-card">
                {(item.attachments ?? []).map((att, idx) => (
                  <div key={att.attachmentId}>
                    {idx > 0 && <div className="pl-mac-card-divider" />}
                    <div className="flex items-center justify-between gap-3 px-4 py-3">
                      <div className="flex min-w-0 flex-1 items-center gap-2.5">
                        <Paperclip
                          size={15}
                          className="shrink-0 text-[var(--text-muted)]"
                        />
                        <div className="min-w-0">
                          <div className="truncate text-[13.5px] font-medium text-[var(--text-heading)]">
                            {att.fileName}
                          </div>
                          <div className="text-[11.5px] text-[var(--text-muted)]">
                            {formatAttachmentSize(att.sizeBytes)}
                          </div>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-1">
                        {onDownloadAttachment && (
                          <button
                            type="button"
                            disabled={attachmentBusy}
                            aria-label={`Download ${att.fileName}`}
                            onClick={() => {
                              setAttachmentBusy(true);
                              void onDownloadAttachment(att).finally(() =>
                                setAttachmentBusy(false),
                              );
                            }}
                            className="rounded-lg p-1.5 text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)] disabled:opacity-45"
                          >
                            <Download size={15} />
                          </button>
                        )}
                        {onDeleteAttachment && (
                          <button
                            type="button"
                            disabled={attachmentBusy}
                            aria-label={`Delete ${att.fileName}`}
                            onClick={() => {
                              setAttachmentBusy(true);
                              void onDeleteAttachment(entry, att).finally(() =>
                                setAttachmentBusy(false),
                              );
                            }}
                            className="rounded-lg p-1.5 text-[var(--text-muted)] transition hover:bg-[var(--surface-hover)] hover:text-[var(--danger)] disabled:opacity-45"
                          >
                            <Trash2 size={14} />
                          </button>
                        )}
                      </div>
                    </div>
                  </div>
                ))}

                {attachmentsSupported && onUploadAttachment && (
                  <>
                    {(item.attachments?.length ?? 0) > 0 && (
                      <div className="pl-mac-card-divider" />
                    )}
                    <input
                      ref={attachmentInputRef}
                      type="file"
                      className="hidden"
                      onChange={(e) => {
                        const file = e.target.files?.[0];
                        e.target.value = "";
                        if (!file) return;
                        setAttachmentBusy(true);
                        void onUploadAttachment(entry, file).finally(() =>
                          setAttachmentBusy(false),
                        );
                      }}
                    />
                    <button
                      type="button"
                      disabled={attachmentBusy}
                      onClick={() => attachmentInputRef.current?.click()}
                      className="flex w-full items-center justify-between px-4 py-3 text-left text-[13.5px] font-medium text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)] disabled:opacity-45"
                    >
                      <span>
                        {attachmentBusy ? "Working…" : "Attach encrypted file"}
                      </span>
                      <Paperclip size={15} />
                    </button>
                  </>
                )}
              </div>
            </div>
          )}

          {/* Share item card (Exact Screenshot 11) */}
          {(item.schema === 1 ||
            (item.schema === 2 && item.type === "SECURE_NOTE")) && (
            <div className="pl-mac-card">
              <button
                type="button"
                onClick={onOpenSharing}
                className="flex w-full items-center justify-between px-4 py-3.5 text-left text-[14px] font-medium text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
              >
                <span>
                  {item.schema === 1 ? "Share login" : "Share secure note"}
                </span>
                <Share2 size={15} />
              </button>
            </div>
          )}

          {/* Preferences -> Protect item (Exact Screenshot 11) */}
          {item.schema === 2 && item.type === "SECURE_NOTE" && (
            <div>
              <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
                Preferences
              </div>
              <div className="pl-mac-card flex items-center justify-between gap-4 px-4 py-3.5">
                <div>
                  <div className="text-[14px] font-medium text-[var(--text-heading)]">
                    Protect item
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={Boolean(item.requireMasterPassword)}
                  onClick={() =>
                    onToggleProtectItem(entry, !item.requireMasterPassword)
                  }
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>
              <div className="mt-1.5 px-1 text-[12px] text-[var(--text-muted)]">
                Ask for authentication to unlock this item.
              </div>
            </div>
          )}

          {/* Created / Last updated timestamps (Exact Screenshot 11) */}
          <div className="pl-mac-card">
            <div className="px-4 py-3.5">
              <div className="text-[11.5px] text-[var(--text-muted)]">
                Created
              </div>
              <div className="mt-0.5 text-[14px] text-[var(--text-heading)]">
                {formatRelativeTime(entry.createdAt)}
              </div>
            </div>
            <div className="pl-mac-card-divider" />
            <div className="px-4 py-3.5">
              <div className="text-[11.5px] text-[var(--text-muted)]">
                Last updated
              </div>
              <div className="mt-0.5 text-[14px] text-[var(--text-heading)]">
                {formatRelativeTime(entry.updatedAt)}
              </div>
            </div>
          </div>

          {/* Delete item */}
          <div className="pl-mac-card">
            {!confirmDelete ? (
              <button
                type="button"
                onClick={() => setConfirmDelete(true)}
                className="flex w-full items-center justify-between px-4 py-3.5 text-left text-[14px] font-medium text-[var(--danger)] transition hover:bg-[var(--surface-hover)]"
              >
                <span>Delete item</span>
                <Trash2 size={15} />
              </button>
            ) : (
              <div className="flex items-center justify-between gap-3 px-4 py-3">
                <span className="text-[13px] text-[var(--danger)]">
                  Delete &ldquo;{entryTitle(item)}&rdquo; permanently?
                </span>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setConfirmDelete(false)}
                    className="pl-mac-pill-secondary h-8 px-3 text-[12.5px]"
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    onClick={() => onDelete(entry)}
                    className="h-8 rounded-full bg-[var(--danger)] px-3.5 text-[12.5px] font-semibold text-white"
                  >
                    Delete
                  </button>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
