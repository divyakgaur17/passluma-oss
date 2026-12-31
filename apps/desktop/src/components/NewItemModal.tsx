import { useEffect, useRef } from "react";
import {
  ArrowLeftRight,
  Briefcase,
  Building2,
  CreditCard,
  FileText,
  Globe,
  IdCard,
  Lock,
  Mail,
  MapPin,
  Phone,
  Upload,
  UserRound,
  Wifi,
  X,
} from "lucide-react";
import { GOVERNMENT_ID_CATALOG } from "@passluma/vault-core";
import type { NewItemDraftSpec } from "../lib/desktop-helpers";

export type NewItemModalProps = {
  open: boolean;
  onClose: () => void;
  onPick: (spec: NewItemDraftSpec) => void;
  onImportCsvFile: (file: File) => void;
};

type RowItem = {
  icon: typeof Lock;
  title: string;
  subtitle?: string;
  spec: NewItemDraftSpec;
};

const PAYMENT_ROWS: RowItem[] = [
  {
    icon: CreditCard,
    title: "Add credit/debit card",
    spec: { kind: "card", label: "Add credit/debit card" },
  },
  {
    icon: Building2,
    title: "Add bank account",
    spec: { kind: "bank", label: "Add bank account" },
  },
  {
    icon: ArrowLeftRight,
    title: "Add UPI account",
    spec: { kind: "upi", label: "Add UPI account" },
  },
];

const PERSONAL_ROWS: RowItem[] = [
  {
    icon: UserRound,
    title: "Add name",
    spec: { kind: "personal", subtype: "name", label: "Add a name" },
  },
  {
    icon: Mail,
    title: "Add email",
    spec: { kind: "personal", subtype: "email", label: "Add an email" },
  },
  {
    icon: Phone,
    title: "Add phone number",
    spec: { kind: "personal", subtype: "phone", label: "Add a phone number" },
  },
  {
    icon: MapPin,
    title: "Add address",
    spec: { kind: "address", subtype: "address", label: "Add an address" },
  },
  {
    icon: Briefcase,
    title: "Add company",
    spec: { kind: "personal", subtype: "company", label: "Add a company" },
  },
  {
    icon: Globe,
    title: "Add website",
    spec: { kind: "personal", subtype: "website", label: "Add a website" },
  },
];

const ID_ROWS: RowItem[] = GOVERNMENT_ID_CATALOG.map((doc) => ({
  icon: IdCard,
  title: `Add ${doc.label}`,
  spec: {
    kind: "id",
    docType: doc.type,
    label: `Add ${doc.label}`,
  },
}));

export function NewItemModal({
  open,
  onClose,
  onPick,
  onImportCsvFile,
}: NewItemModalProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, open]);

  if (!open) return null;

  const renderRow = (row: RowItem, idx: number) => {
    const Icon = row.icon;
    return (
      <div key={row.title}>
        {idx > 0 && <div className="pl-mac-card-divider" />}
        <button
          type="button"
          onClick={() => onPick(row.spec)}
          className="flex w-full items-center gap-3.5 px-3.5 py-3 text-left transition hover:bg-[var(--surface-hover)]"
        >
          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-[var(--surface-hover)] text-[var(--text-primary)]">
            <Icon size={18} />
          </span>
          <span className="min-w-0 flex-1">
            <span className="block text-[14.5px] font-medium text-[var(--text-heading)]">
              {row.title}
            </span>
            {row.subtitle && (
              <span className="block text-[12px] text-[var(--text-secondary)]">
                {row.subtitle}
              </span>
            )}
          </span>
        </button>
      </div>
    );
  };

  return (
    <div className="pl-mac-modal-backdrop" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="New item"
        onClick={(e) => e.stopPropagation()}
        className="pl-mac-modal"
      >
        <div className="flex items-center justify-between px-4 pb-1 pt-4">
          <button
            type="button"
            aria-label="Close"
            onClick={onClose}
            className="pl-mac-circle-btn"
          >
            <X size={16} />
          </button>
        </div>

        <div className="pl-desktop-scroll flex-1 space-y-4 px-4 pb-5 pt-2">
          <h2 className="text-[26px] font-bold tracking-[-0.02em] text-[var(--text-heading)]">
            New item
          </h2>

          {/* Login */}
          <div className="pl-mac-card">
            {renderRow(
              {
                icon: Lock,
                title: "Add login",
                subtitle: "Save a username and password",
                spec: { kind: "login", label: "Add a login" },
              },
              0,
            )}
          </div>

          {/* Payments */}
          <div>
            <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
              Payments
            </div>
            <div className="pl-mac-card">
              {PAYMENT_ROWS.map((row, idx) => renderRow(row, idx))}
            </div>
          </div>

          {/* Secure Note */}
          <div className="pl-mac-card">
            {renderRow(
              {
                icon: FileText,
                title: "Add Secure Note",
                subtitle: "Store private text and files",
                spec: { kind: "note", label: "Add Secure Note" },
              },
              0,
            )}
          </div>

          {/* Personal Info */}
          <div>
            <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
              Personal Info
            </div>
            <div className="pl-mac-card">
              {PERSONAL_ROWS.map((row, idx) => renderRow(row, idx))}
            </div>
          </div>

          {/* IDs */}
          <div>
            <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
              IDs
            </div>
            <div className="pl-mac-card">
              {ID_ROWS.map((row, idx) => renderRow(row, idx))}
            </div>
          </div>

          {/* Wi-Fi */}
          <div className="pl-mac-card">
            {renderRow(
              {
                icon: Wifi,
                title: "Add Wi-Fi",
                spec: { kind: "wifi", label: "Add Wi-Fi" },
              },
              0,
            )}
          </div>
        </div>

        <div className="border-t border-[var(--border-subtle)] bg-[var(--drawer-background)] p-4">
          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,text/csv"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              if (file) {
                onImportCsvFile(file);
                e.target.value = "";
              }
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="pl-mac-pill-btn w-full"
          >
            <Upload size={16} />
            Import data from another app
          </button>
        </div>
      </div>
    </div>
  );
}
