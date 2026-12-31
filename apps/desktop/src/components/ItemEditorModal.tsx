import { useEffect, useState, type FormEvent } from "react";
import { Check, Eye, EyeOff, Plus, RefreshCw, Trash2, X } from "lucide-react";
import {
  BANK_ACCOUNT_TYPES,
  PAYMENT_CARD_TYPES,
  SECURE_NOTE_COLORS,
  WIFI_SECURITY_TYPES,
  type BankAccountType,
  type GovernmentIdDocumentType,
  type PaymentCardType,
  type SecureNoteColor,
  type VaultItemPlaintext,
  type WifiSecurityType,
} from "@passluma/crypto";
import {
  DEFAULT_PASSWORD_OPTIONS,
  GOVERNMENT_ID_CATALOG,
  evaluatePasswordStrength,
  isValidTotpSetup,
  generatePassword,
  getGovernmentIdConfig,
} from "@passluma/vault-core";
import {
  NOTE_COLOR_META,
  getPersonalSubtype,
  type EditorKind,
  type NewItemDraftSpec,
  type PersonalSubtype,
} from "../lib/desktop-helpers";
import type {
  DesktopVaultCollection,
  DesktopVaultEntry,
} from "../lib/vault-service";

export type ItemEditorModalProps = {
  open: boolean;
  draftSpec?: NewItemDraftSpec | null;
  editing?: DesktopVaultEntry | null;
  collections: DesktopVaultCollection[];
  busy: boolean;
  onClose: () => void;
  onSave: (
    plaintext: VaultItemPlaintext,
    existing?: DesktopVaultEntry,
  ) => Promise<void>;
  onCreateCollection: (title: string) => Promise<DesktopVaultCollection | null>;
};

function inferKind(
  editing?: DesktopVaultEntry | null,
  draft?: NewItemDraftSpec | null,
): EditorKind {
  if (editing) {
    const it = editing.item;
    if (it.schema === 1) return "login";
    if (it.type === "PASSKEY") return "passkey";
    if (it.type === "SECURE_NOTE") return "note";
    if (it.type === "PAYMENT_CARD") return "card";
    if (it.type === "BANK_ACCOUNT") return "bank";
    if (it.type === "UPI_ACCOUNT") return "upi";
    if (it.type === "GOVERNMENT_ID") return "id";
    if (it.type === "ADDRESS") return "address";
    if (it.type === "WIFI_CREDENTIAL") return "wifi";
    return "personal";
  }
  return draft?.kind ?? "login";
}

function inferPersonalSubtype(
  editing?: DesktopVaultEntry | null,
  draft?: NewItemDraftSpec | null,
): PersonalSubtype {
  if (editing && editing.item.schema === 2) {
    if (editing.item.type === "ADDRESS") return "address";
    if (editing.item.type === "PERSONAL_IDENTITY") {
      return getPersonalSubtype(editing.item);
    }
  }
  return draft?.subtype ?? "name";
}

function modalHeaderTitle(
  kind: EditorKind,
  editing?: DesktopVaultEntry | null,
  draft?: NewItemDraftSpec | null,
): string {
  if (editing) {
    switch (kind) {
      case "login":
        return "Edit login";
      case "passkey":
        return "Edit passkey";
      case "note":
        return "Edit Secure Note";
      case "card":
        return "Edit card";
      case "bank":
        return "Edit bank account";
      case "upi":
        return "Edit UPI account";
      case "id":
        return "Edit ID";
      case "wifi":
        return "Edit Wi-Fi";
      default:
        return "Edit personal info";
    }
  }
  return draft?.label ?? "Add a login";
}

export function ItemEditorModal({
  open,
  draftSpec,
  editing,
  collections,
  busy,
  onClose,
  onSave,
  onCreateCollection,
}: ItemEditorModalProps) {
  const kind = inferKind(editing, draftSpec);
  const personalSubtype = inferPersonalSubtype(editing, draftSpec);

  const [title, setTitle] = useState("");
  const [notes, setNotes] = useState("");
  const [favorite, setFavorite] = useState(false);
  const [collectionIds, setCollectionIds] = useState<string[]>([]);
  const [showCollectionPicker, setShowCollectionPicker] = useState(false);
  const [newCollectionName, setNewCollectionName] = useState("");

  // Login
  const [url, setUrl] = useState("");
  const [additionalUrls, setAdditionalUrls] = useState<string[]>([]);
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [totp, setTotp] = useState("");
  const [editingTotp, setEditingTotp] = useState(false);

  // Secure Note
  const [noteColor, setNoteColor] = useState<SecureNoteColor>("gray");
  const [requireMasterPassword, setRequireMasterPassword] = useState(false);

  // Payment Card
  const [cardholderName, setCardholderName] = useState("");
  const [cardNumber, setCardNumber] = useState("");
  const [expMonth, setExpMonth] = useState("12");
  const [expYear, setExpYear] = useState(String(new Date().getFullYear() + 3));
  const [cardType, setCardType] = useState<PaymentCardType>("credit");

  // Bank Account
  const [accountHolderName, setAccountHolderName] = useState("");
  const [bankName, setBankName] = useState("");
  const [accountNumber, setAccountNumber] = useState("");
  const [accountType, setAccountType] = useState<BankAccountType>("checking");
  const [ifsc, setIfsc] = useState("");
  const [iban, setIban] = useState("");

  // UPI
  const [upiName, setUpiName] = useState("");
  const [upiId, setUpiId] = useState("");
  const [upiBank, setUpiBank] = useState("");

  // Personal / Address
  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [dob, setDob] = useState("");
  const [personEmail, setPersonEmail] = useState("");
  const [personPhone, setPersonPhone] = useState("");
  const [company, setCompany] = useState("");
  const [jobTitle, setJobTitle] = useState("");
  const [website, setWebsite] = useState("");
  const [street1, setStreet1] = useState("");
  const [street2, setStreet2] = useState("");
  const [city, setCity] = useState("");
  const [stateName, setStateName] = useState("");
  const [postalCode, setPostalCode] = useState("");
  const [country, setCountry] = useState("");

  // Government ID
  const [docType, setDocType] = useState<GovernmentIdDocumentType>("passport");
  const [holderName, setHolderName] = useState("");
  const [docNumber, setDocNumber] = useState("");
  const [issuingAuthority, setIssuingAuthority] = useState("");
  const [issueDate, setIssueDate] = useState("");
  const [expirationDate, setExpirationDate] = useState("");

  // Wi-Fi
  const [ssid, setSsid] = useState("");
  const [wifiPassword, setWifiPassword] = useState("");
  const [wifiSecurity, setWifiSecurity] = useState<WifiSecurityType>("WPA2");
  const [hiddenNetwork, setHiddenNetwork] = useState(false);

  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setShowPassword(false);
    setEditingTotp(false);
    setShowCollectionPicker(false);
    setNewCollectionName("");

    if (!editing) {
      setTitle("");
      setNotes("");
      setFavorite(false);
      setCollectionIds([]);
      setUrl("");
      setAdditionalUrls([]);
      setUsername("");
      setEmail("");
      setPassword("");
      setTotp("");
      setNoteColor("gray");
      setRequireMasterPassword(false);
      setCardholderName("");
      setCardNumber("");
      setExpMonth("12");
      setExpYear(String(new Date().getFullYear() + 3));
      setCardType("credit");
      setAccountHolderName("");
      setBankName("");
      setAccountNumber("");
      setAccountType("checking");
      setIfsc("");
      setIban("");
      setUpiName("");
      setUpiId("");
      setUpiBank("");
      setFirstName("");
      setLastName("");
      setDob("");
      setPersonEmail("");
      setPersonPhone("");
      setCompany("");
      setJobTitle("");
      setWebsite("");
      setStreet1("");
      setStreet2("");
      setCity("");
      setStateName("");
      setPostalCode("");
      setCountry("");
      setDocType(
        (draftSpec?.docType as GovernmentIdDocumentType | undefined) ??
          "passport",
      );
      setHolderName("");
      setDocNumber("");
      setIssuingAuthority("");
      setIssueDate("");
      setExpirationDate("");
      setSsid("");
      setWifiPassword("");
      setWifiSecurity("WPA2");
      setHiddenNetwork(false);
      return;
    }

    const it = editing.item;
    setTitle(it.title);
    setNotes(it.notes);
    setFavorite(it.favorite);
    setCollectionIds(it.collectionIds ?? []);

    if (it.schema === 1) {
      setUrl(it.url);
      setAdditionalUrls(it.additionalUrls ?? []);
      setUsername(it.username);
      setEmail(it.email ?? "");
      setPassword(it.password);
      setTotp(it.totp ?? "");
    } else if (it.type === "SECURE_NOTE") {
      setNoteColor(it.color ?? "gray");
      setRequireMasterPassword(Boolean(it.requireMasterPassword));
    } else if (it.type === "PAYMENT_CARD") {
      setCardholderName(it.cardholderName);
      setCardNumber(it.cardNumber);
      setExpMonth(String(it.expirationMonth));
      setExpYear(String(it.expirationYear));
      setCardType(it.cardType);
    } else if (it.type === "BANK_ACCOUNT") {
      setAccountHolderName(it.accountHolderName);
      setBankName(it.bankName);
      setAccountNumber(it.accountNumber);
      setAccountType(it.accountType);
      setIfsc(it.ifsc ?? "");
      setIban(it.iban ?? "");
    } else if (it.type === "UPI_ACCOUNT") {
      setUpiName(it.accountName);
      setUpiId(it.upiId);
      setUpiBank(it.bankName ?? "");
    } else if (it.type === "PERSONAL_IDENTITY") {
      setFirstName(it.firstName);
      setLastName(it.lastName);
      setDob(it.dateOfBirth ?? "");
      setPersonEmail(it.emails[0] ?? "");
      setPersonPhone(it.phones[0] ?? "");
      setCompany(it.company ?? "");
      setJobTitle(it.jobTitle ?? "");
      setWebsite(it.website ?? "");
      setCountry(it.country ?? "");
    } else if (it.type === "ADDRESS") {
      setFirstName(it.recipientName ?? "");
      setStreet1(it.streetLine1);
      setStreet2(it.streetLine2 ?? "");
      setCity(it.city ?? "");
      setStateName(it.state ?? "");
      setPostalCode(it.postalCode ?? "");
      setCountry(it.country ?? "");
      setPersonPhone(it.phone ?? "");
    } else if (it.type === "GOVERNMENT_ID") {
      setDocType(it.documentType);
      setHolderName(it.holderName);
      setDocNumber(it.documentNumber);
      setIssuingAuthority(it.issuingAuthority ?? "");
      setCountry(it.country ?? "");
      setIssueDate(it.issueDate ?? "");
      setExpirationDate(it.expirationDate ?? "");
    } else if (it.type === "WIFI_CREDENTIAL") {
      setSsid(it.ssid);
      setWifiPassword(it.password);
      setWifiSecurity(it.securityType);
      setHiddenNetwork(Boolean(it.hiddenNetwork));
    }
  }, [draftSpec?.docType, editing, open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, open]);

  if (!open) return null;

  const strength =
    kind === "login" && password ? evaluatePasswordStrength(password) : null;

  function toggleCollection(id: string) {
    setCollectionIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  }

  async function handleAddNewCollection() {
    const trimmed = newCollectionName.trim();
    if (!trimmed) return;
    const created = await onCreateCollection(trimmed);
    if (created) {
      setCollectionIds((prev) =>
        prev.includes(created.id) ? prev : [...prev, created.id],
      );
      setNewCollectionName("");
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const now = new Date().toISOString();
    const createdAt =
      editing && "createdAt" in editing.item && editing.item.createdAt
        ? editing.item.createdAt
        : now;
    const colField = collectionIds.length > 0 ? { collectionIds } : {};

    let plaintext: VaultItemPlaintext;

    if (kind === "login") {
      if (totp.trim() && !isValidTotpSetup(totp.trim())) {
        setError("Enter a valid Base32 secret or otpauth URI.");
        return;
      }
      const derivedTitle =
        title.trim() ||
        url
          .trim()
          .replace(/^https?:\/\//i, "")
          .replace(/\/.*$/, "");
      if (!derivedTitle) {
        setError("Enter an item name or website.");
        return;
      }
      const cleanUrls = additionalUrls.map((u) => u.trim()).filter(Boolean);
      plaintext = {
        schema: 1,
        title: derivedTitle,
        url: url.trim(),
        ...(cleanUrls.length > 0 ? { additionalUrls: cleanUrls } : {}),
        username: username.trim() || email.trim(),
        ...(email.trim() ? { email: email.trim() } : {}),
        password,
        ...(totp.trim() ? { totp: totp.trim() } : {}),
        notes,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else if (kind === "passkey" && editing?.item.schema === 2 && editing.item.type === "PASSKEY") {
      plaintext = {
        ...editing.item,
        title: title.trim() || editing.item.rpName || editing.item.rpId,
        notes,
        favorite,
        ...colField,
        updatedAt: now,
      };
    } else if (kind === "note") {
      if (!title.trim()) {
        setError("Enter a title for this Secure Note.");
        return;
      }
      plaintext = {
        schema: 2,
        type: "SECURE_NOTE",
        title: title.trim(),
        notes,
        color: noteColor,
        requireMasterPassword,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else if (kind === "card") {
      if (!cardNumber.trim()) {
        setError("Card number is required.");
        return;
      }
      const monthNum = Math.min(12, Math.max(1, Number(expMonth) || 12));
      const yearNum = Math.max(
        2000,
        Number(expYear) || new Date().getFullYear(),
      );
      plaintext = {
        schema: 2,
        type: "PAYMENT_CARD",
        title:
          title.trim() ||
          `Card •••• ${cardNumber.replace(/\D/g, "").slice(-4)}`,
        cardholderName: cardholderName.trim(),
        cardNumber: cardNumber.trim(),
        expirationMonth: monthNum,
        expirationYear: yearNum,
        cardType,
        notes,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else if (kind === "bank") {
      if (!accountNumber.trim()) {
        setError("Account number is required.");
        return;
      }
      plaintext = {
        schema: 2,
        type: "BANK_ACCOUNT",
        title: title.trim() || bankName.trim() || "Bank account",
        accountHolderName: accountHolderName.trim(),
        bankName: bankName.trim(),
        accountNumber: accountNumber.trim(),
        accountType,
        ...(ifsc.trim() ? { ifsc: ifsc.trim() } : {}),
        ...(iban.trim() ? { iban: iban.trim() } : {}),
        notes,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else if (kind === "upi") {
      if (!upiId.trim()) {
        setError("UPI ID is required.");
        return;
      }
      plaintext = {
        schema: 2,
        type: "UPI_ACCOUNT",
        title: title.trim() || upiName.trim() || upiId.trim(),
        accountName: upiName.trim() || title.trim(),
        upiId: upiId.trim(),
        ...(upiBank.trim() ? { bankName: upiBank.trim() } : {}),
        notes,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else if (kind === "address") {
      if (!street1.trim()) {
        setError("Street address is required.");
        return;
      }
      plaintext = {
        schema: 2,
        type: "ADDRESS",
        title: title.trim() || street1.trim(),
        addressType: "residential",
        ...(firstName.trim() ? { recipientName: firstName.trim() } : {}),
        streetLine1: street1.trim(),
        ...(street2.trim() ? { streetLine2: street2.trim() } : {}),
        ...(city.trim() ? { city: city.trim() } : {}),
        ...(stateName.trim() ? { state: stateName.trim() } : {}),
        ...(postalCode.trim() ? { postalCode: postalCode.trim() } : {}),
        ...(country.trim() ? { country: country.trim() } : {}),
        ...(personPhone.trim() ? { phone: personPhone.trim() } : {}),
        notes,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else if (kind === "id") {
      if (!docNumber.trim()) {
        setError("Document number is required.");
        return;
      }
      const docCfg = getGovernmentIdConfig(docType);
      plaintext = {
        schema: 2,
        type: "GOVERNMENT_ID",
        title: title.trim() || docCfg.label,
        documentType: docType,
        holderName: holderName.trim(),
        documentNumber: docNumber.trim(),
        ...(issuingAuthority.trim()
          ? { issuingAuthority: issuingAuthority.trim() }
          : {}),
        ...(country.trim() ? { country: country.trim() } : {}),
        ...(issueDate.trim() ? { issueDate: issueDate.trim() } : {}),
        ...(expirationDate.trim()
          ? { expirationDate: expirationDate.trim() }
          : {}),
        notes,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else if (kind === "wifi") {
      if (!ssid.trim()) {
        setError("Network name (SSID) is required.");
        return;
      }
      plaintext = {
        schema: 2,
        type: "WIFI_CREDENTIAL",
        title: title.trim() || ssid.trim(),
        ssid: ssid.trim(),
        password: wifiPassword,
        securityType: wifiSecurity,
        hiddenNetwork,
        notes,
        favorite,
        custom: editing?.item.custom ?? [],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    } else {
      const derivedTitle =
        title.trim() ||
        (personalSubtype === "email"
          ? personEmail.trim() || "Email"
          : personalSubtype === "phone"
            ? personPhone.trim() || "Phone"
            : personalSubtype === "company"
              ? company.trim() || "Company"
              : personalSubtype === "website"
                ? website.trim() || "Website"
                : `${firstName.trim()} ${lastName.trim()}`.trim() || "Name");
      const baseCustom = (editing?.item.custom ?? []).filter(
        (c) => c.label !== "_subtype",
      );
      plaintext = {
        schema: 2,
        type: "PERSONAL_IDENTITY",
        title: derivedTitle,
        profileType: personalSubtype === "company" ? "business" : "personal",
        firstName: firstName.trim(),
        lastName: lastName.trim(),
        ...(dob.trim() ? { dateOfBirth: dob.trim() } : {}),
        emails: personEmail.trim() ? [personEmail.trim()] : [],
        phones: personPhone.trim() ? [personPhone.trim()] : [],
        ...(company.trim() ? { company: company.trim() } : {}),
        ...(jobTitle.trim() ? { jobTitle: jobTitle.trim() } : {}),
        ...(website.trim() ? { website: website.trim() } : {}),
        ...(country.trim() ? { country: country.trim() } : {}),
        notes,
        favorite,
        custom: [...baseCustom, { label: "_subtype", value: personalSubtype }],
        ...colField,
        createdAt,
        updatedAt: now,
      };
    }

    await onSave(plaintext, editing ?? undefined);
  }

  return (
    <div className="pl-mac-modal-backdrop" onClick={onClose}>
      <form
        role="dialog"
        aria-modal="true"
        aria-label={modalHeaderTitle(kind, editing, draftSpec)}
        onSubmit={handleSubmit}
        onClick={(e) => e.stopPropagation()}
        className="pl-mac-modal"
      >
        {/* Exact Screenshot 8 Header: X left, centered title, teal circle ✓ right */}
        <div className="flex items-center justify-between px-4 pb-3 pt-4">
          <button
            type="button"
            aria-label="Close"
            onClick={onClose}
            className="pl-mac-circle-btn"
          >
            <X size={16} />
          </button>
          <h2 className="text-[15px] font-semibold text-[var(--text-heading)]">
            {modalHeaderTitle(kind, editing, draftSpec)}
          </h2>
          <button
            type="submit"
            disabled={busy}
            aria-label="Save item"
            className="pl-mac-teal-circle-btn"
          >
            <Check size={17} strokeWidth={2.4} />
          </button>
        </div>

        <div className="pl-desktop-scroll flex-1 space-y-4 px-4 pb-5 pt-1">
          {error && (
            <div className="rounded-[12px] border border-[var(--danger)]/40 bg-[var(--status-danger-surface)] px-3.5 py-2.5 text-[13px] text-[var(--danger)]">
              {error}
            </div>
          )}

          {/* LOGIN FORM (Exact Screenshot 8) */}
          {kind === "login" && (
            <>
              <div className="pl-mac-card">
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Item name
                  </label>
                  <input
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="e.g. Amazon"
                    autoFocus
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="pl-mac-card-divider" />
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Email
                  </label>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="you@example.com"
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="pl-mac-card-divider" />
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Username
                  </label>
                  <input
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="Optional username"
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="pl-mac-card-divider" />
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Password
                  </label>
                  <div className="mt-0.5 flex items-center gap-2">
                    <input
                      type={showPassword ? "text" : "password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder="Generate or type a password"
                      className="pl-mac-inline-input font-mono"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={
                        showPassword ? "Hide password" : "Show password"
                      }
                      className="shrink-0 text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                    >
                      {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        setPassword(generatePassword(DEFAULT_PASSWORD_OPTIONS));
                        setShowPassword(true);
                      }}
                      aria-label="Generate strong password"
                      title="Generate strong password"
                      className="shrink-0 text-[var(--accent-text)] hover:opacity-80"
                    >
                      <RefreshCw size={16} />
                    </button>
                  </div>
                  {strength && (
                    <div className="mt-2 h-[2px] w-full overflow-hidden rounded-full bg-[var(--border)]">
                      <div
                        className="h-full transition-all"
                        style={{
                          width: `${Math.max(18, (strength.score + 1) * 20)}%`,
                          backgroundColor:
                            strength.score >= 3
                              ? "var(--success)"
                              : strength.score === 2
                                ? "var(--warning)"
                                : "var(--danger)",
                        }}
                      />
                    </div>
                  )}
                </div>
              </div>

              {/* Website card (Screenshot 8) */}
              <div>
                <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
                  Website
                </div>
                <div className="pl-mac-card">
                  <div className="px-4 py-3">
                    <input
                      value={url}
                      onChange={(e) => setUrl(e.target.value)}
                      placeholder="https://www.example.com"
                      className="pl-mac-inline-input"
                    />
                  </div>
                  {additionalUrls.map((extra, idx) => (
                    <div key={idx}>
                      <div className="pl-mac-card-divider" />
                      <div className="flex items-center gap-2 px-4 py-2.5">
                        <input
                          value={extra}
                          onChange={(e) =>
                            setAdditionalUrls((prev) =>
                              prev.map((u, i) =>
                                i === idx ? e.target.value : u,
                              ),
                            )
                          }
                          placeholder="https://linked-domain.com"
                          className="pl-mac-inline-input text-[13.5px]"
                        />
                        <button
                          type="button"
                          onClick={() =>
                            setAdditionalUrls((prev) =>
                              prev.filter((_, i) => i !== idx),
                            )
                          }
                          aria-label="Remove website"
                          className="text-[var(--text-muted)] hover:text-[var(--danger)]"
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>
                  ))}
                  <div className="pl-mac-card-divider" />
                  <button
                    type="button"
                    onClick={() => setAdditionalUrls((prev) => [...prev, ""])}
                    className="flex w-full items-center gap-2 px-4 py-3 text-[13.5px] font-medium text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                  >
                    <Plus size={15} />
                    Add another website
                  </button>
                </div>
              </div>

              {/* 2-factor authentication (2FA) */}
              <div>
                <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
                  2-factor authentication (2FA)
                </div>
                <div className="pl-mac-card">
                  {totp.trim() && !editingTotp ? (
                    <div className="flex items-center justify-between gap-2 px-4 py-3">
                      <span className="text-[13.5px] text-[var(--text-heading)]">
                        2FA token active
                      </span>
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setEditingTotp(true)}
                          className="text-[13px] font-medium text-[var(--accent-text)] hover:opacity-80"
                        >
                          Edit
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setTotp("");
                            setEditingTotp(false);
                          }}
                          className="text-[13px] font-medium text-[var(--danger)] hover:opacity-80"
                        >
                          Remove
                        </button>
                      </div>
                    </div>
                  ) : editingTotp ? (
                    <div className="px-4 py-3">
                      <div className="flex items-center justify-between gap-2">
                        <label className="block text-[11.5px] text-[var(--text-muted)]">
                          Setup key or otpauth:// URI
                        </label>
                        <button
                          type="button"
                          onClick={() => setEditingTotp(false)}
                          className="text-[12px] text-[var(--text-secondary)] hover:text-[var(--text-heading)]"
                        >
                          Done
                        </button>
                      </div>
                      <input
                        value={totp}
                        onChange={(e) => setTotp(e.target.value)}
                        placeholder="JBSWY3DPEHPK3PXP or otpauth://totp/..."
                        className="pl-mac-inline-input mt-1 font-mono text-[13px]"
                      />
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setEditingTotp(true)}
                      className="flex w-full items-center gap-2 px-4 py-3 text-[13.5px] font-medium text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
                    >
                      <Plus size={15} />
                      Add 2FA token
                    </button>
                  )}
                </div>
              </div>
            </>
          )}

          {/* PASSKEY FORM */}
          {kind === "passkey" && editing?.item.schema === 2 && editing.item.type === "PASSKEY" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Item name
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder={editing.item.rpName || editing.item.rpId}
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <div className="text-[11.5px] text-[var(--text-muted)]">
                  Website (RP ID)
                </div>
                <div className="mt-0.5 text-[14px] text-[var(--text-secondary)]">
                  {editing.item.rpId}
                </div>
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <div className="text-[11.5px] text-[var(--text-muted)]">
                  Account
                </div>
                <div className="mt-0.5 text-[14px] text-[var(--text-secondary)]">
                  {editing.item.userDisplayName || editing.item.userName}
                </div>
              </div>
            </div>
          )}

          {/* SECURE NOTE FORM */}
          {kind === "note" && (
            <>
              <div className="pl-mac-card">
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Title
                  </label>
                  <input
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                    placeholder="Note title"
                    autoFocus
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="pl-mac-card-divider" />
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Note content
                  </label>
                  <textarea
                    rows={6}
                    value={notes}
                    onChange={(e) => setNotes(e.target.value)}
                    placeholder="Write private text…"
                    className="pl-mac-inline-input mt-1 resize-y"
                  />
                </div>
              </div>

              <div>
                <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
                  Color
                </div>
                <div className="pl-mac-card flex flex-wrap items-center gap-2.5 px-4 py-3">
                  {SECURE_NOTE_COLORS.map((color) => {
                    const meta = NOTE_COLOR_META[color];
                    const selected = noteColor === color;
                    return (
                      <button
                        key={color}
                        type="button"
                        onClick={() => setNoteColor(color)}
                        title={meta.label}
                        className={`flex items-center gap-1.5 rounded-full px-2.5 py-1 text-[12px] transition ${
                          selected
                            ? "bg-[var(--accent-surface)] text-[var(--accent-text)] ring-1 ring-[var(--accent)]"
                            : "bg-[var(--surface-hover)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                        }`}
                      >
                        <span
                          className="h-2.5 w-2.5 rounded-full"
                          style={{ backgroundColor: meta.dot }}
                        />
                        {meta.label}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="pl-mac-card flex items-center justify-between gap-4 px-4 py-3.5">
                <div>
                  <div className="text-[14px] font-medium text-[var(--text-heading)]">
                    Protect item
                  </div>
                  <div className="text-[12px] text-[var(--text-secondary)]">
                    Ask for Touch ID or Master Password to unlock.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={requireMasterPassword}
                  onClick={() => setRequireMasterPassword((v) => !v)}
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>
            </>
          )}

          {/* PAYMENT CARD FORM */}
          {kind === "card" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Card name
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Personal Visa"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Cardholder name
                </label>
                <input
                  value={cardholderName}
                  onChange={(e) => setCardholderName(e.target.value)}
                  placeholder="Full name on card"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Card number
                </label>
                <input
                  value={cardNumber}
                  onChange={(e) => setCardNumber(e.target.value)}
                  placeholder="4242 4242 4242 4242"
                  className="pl-mac-inline-input mt-0.5 font-mono"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="grid grid-cols-3 divide-x divide-[var(--border-subtle)]">
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Exp month
                  </label>
                  <input
                    value={expMonth}
                    onChange={(e) => setExpMonth(e.target.value)}
                    placeholder="MM"
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Exp year
                  </label>
                  <input
                    value={expYear}
                    onChange={(e) => setExpYear(e.target.value)}
                    placeholder="YYYY"
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Type
                  </label>
                  <select
                    value={cardType}
                    onChange={(e) =>
                      setCardType(e.target.value as PaymentCardType)
                    }
                    className="pl-mac-inline-input mt-0.5 capitalize"
                  >
                    {PAYMENT_CARD_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          )}

          {/* BANK ACCOUNT FORM */}
          {kind === "bank" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Account name
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Primary Checking"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Bank name
                </label>
                <input
                  value={bankName}
                  onChange={(e) => setBankName(e.target.value)}
                  placeholder="Bank name"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Account holder
                </label>
                <input
                  value={accountHolderName}
                  onChange={(e) => setAccountHolderName(e.target.value)}
                  placeholder="Account holder name"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Account number
                </label>
                <input
                  value={accountNumber}
                  onChange={(e) => setAccountNumber(e.target.value)}
                  placeholder="Account number"
                  className="pl-mac-inline-input mt-0.5 font-mono"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="grid grid-cols-2 divide-x divide-[var(--border-subtle)]">
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Type
                  </label>
                  <select
                    value={accountType}
                    onChange={(e) =>
                      setAccountType(e.target.value as BankAccountType)
                    }
                    className="pl-mac-inline-input mt-0.5 capitalize"
                  >
                    {BANK_ACCOUNT_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    IFSC / Routing
                  </label>
                  <input
                    value={ifsc}
                    onChange={(e) => setIfsc(e.target.value)}
                    placeholder="Optional"
                    className="pl-mac-inline-input mt-0.5 font-mono"
                  />
                </div>
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  IBAN
                </label>
                <input
                  value={iban}
                  onChange={(e) => setIban(e.target.value)}
                  placeholder="Optional IBAN"
                  className="pl-mac-inline-input mt-0.5 font-mono"
                />
              </div>
            </div>
          )}

          {/* UPI FORM */}
          {kind === "upi" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Item name
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="e.g. Personal UPI"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Account name
                </label>
                <input
                  value={upiName}
                  onChange={(e) => setUpiName(e.target.value)}
                  placeholder="Holder name"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  UPI ID
                </label>
                <input
                  value={upiId}
                  onChange={(e) => setUpiId(e.target.value)}
                  placeholder="name@bank"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Bank name
                </label>
                <input
                  value={upiBank}
                  onChange={(e) => setUpiBank(e.target.value)}
                  placeholder="Optional"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
            </div>
          )}

          {/* PERSONAL INFO FORM */}
          {kind === "personal" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Item name
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder={
                    personalSubtype === "email"
                      ? "Personal email"
                      : personalSubtype === "phone"
                        ? "Mobile"
                        : personalSubtype === "company"
                          ? "Company"
                          : personalSubtype === "website"
                            ? "Portfolio"
                            : "Full name"
                  }
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>

              {(personalSubtype === "name" || editing) && (
                <>
                  <div className="pl-mac-card-divider" />
                  <div className="grid grid-cols-2 divide-x divide-[var(--border-subtle)]">
                    <div className="px-4 py-3">
                      <label className="block text-[11.5px] text-[var(--text-muted)]">
                        First name
                      </label>
                      <input
                        value={firstName}
                        onChange={(e) => setFirstName(e.target.value)}
                        className="pl-mac-inline-input mt-0.5"
                      />
                    </div>
                    <div className="px-4 py-3">
                      <label className="block text-[11.5px] text-[var(--text-muted)]">
                        Last name
                      </label>
                      <input
                        value={lastName}
                        onChange={(e) => setLastName(e.target.value)}
                        className="pl-mac-inline-input mt-0.5"
                      />
                    </div>
                  </div>
                  <div className="pl-mac-card-divider" />
                  <div className="px-4 py-3">
                    <label className="block text-[11.5px] text-[var(--text-muted)]">
                      Date of birth
                    </label>
                    <input
                      value={dob}
                      onChange={(e) => setDob(e.target.value)}
                      placeholder="YYYY-MM-DD"
                      className="pl-mac-inline-input mt-0.5"
                    />
                  </div>
                </>
              )}

              {(personalSubtype === "email" || editing) && (
                <>
                  <div className="pl-mac-card-divider" />
                  <div className="px-4 py-3">
                    <label className="block text-[11.5px] text-[var(--text-muted)]">
                      Email address
                    </label>
                    <input
                      type="email"
                      value={personEmail}
                      onChange={(e) => setPersonEmail(e.target.value)}
                      placeholder="you@example.com"
                      className="pl-mac-inline-input mt-0.5"
                    />
                  </div>
                </>
              )}

              {(personalSubtype === "phone" || editing) && (
                <>
                  <div className="pl-mac-card-divider" />
                  <div className="px-4 py-3">
                    <label className="block text-[11.5px] text-[var(--text-muted)]">
                      Phone number
                    </label>
                    <input
                      value={personPhone}
                      onChange={(e) => setPersonPhone(e.target.value)}
                      placeholder="+1 555 010 2000"
                      className="pl-mac-inline-input mt-0.5"
                    />
                  </div>
                </>
              )}

              {(personalSubtype === "company" || editing) && (
                <>
                  <div className="pl-mac-card-divider" />
                  <div className="px-4 py-3">
                    <label className="block text-[11.5px] text-[var(--text-muted)]">
                      Company
                    </label>
                    <input
                      value={company}
                      onChange={(e) => setCompany(e.target.value)}
                      className="pl-mac-inline-input mt-0.5"
                    />
                  </div>
                  <div className="pl-mac-card-divider" />
                  <div className="px-4 py-3">
                    <label className="block text-[11.5px] text-[var(--text-muted)]">
                      Job title
                    </label>
                    <input
                      value={jobTitle}
                      onChange={(e) => setJobTitle(e.target.value)}
                      className="pl-mac-inline-input mt-0.5"
                    />
                  </div>
                </>
              )}

              {(personalSubtype === "website" || editing) && (
                <>
                  <div className="pl-mac-card-divider" />
                  <div className="px-4 py-3">
                    <label className="block text-[11.5px] text-[var(--text-muted)]">
                      Website
                    </label>
                    <input
                      value={website}
                      onChange={(e) => setWebsite(e.target.value)}
                      placeholder="https://example.com"
                      className="pl-mac-inline-input mt-0.5"
                    />
                  </div>
                </>
              )}
            </div>
          )}

          {/* ADDRESS FORM */}
          {kind === "address" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Item name
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder="Home address"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Street address
                </label>
                <input
                  value={street1}
                  onChange={(e) => setStreet1(e.target.value)}
                  placeholder="Street name & number"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Apartment / Suite
                </label>
                <input
                  value={street2}
                  onChange={(e) => setStreet2(e.target.value)}
                  placeholder="Optional"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="grid grid-cols-2 divide-x divide-[var(--border-subtle)]">
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    City
                  </label>
                  <input
                    value={city}
                    onChange={(e) => setCity(e.target.value)}
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    State / Province
                  </label>
                  <input
                    value={stateName}
                    onChange={(e) => setStateName(e.target.value)}
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
              </div>
              <div className="pl-mac-card-divider" />
              <div className="grid grid-cols-2 divide-x divide-[var(--border-subtle)]">
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    ZIP / Postal code
                  </label>
                  <input
                    value={postalCode}
                    onChange={(e) => setPostalCode(e.target.value)}
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Country
                  </label>
                  <input
                    value={country}
                    onChange={(e) => setCountry(e.target.value)}
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
              </div>
            </div>
          )}

          {/* GOVERNMENT ID FORM */}
          {kind === "id" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Document type
                </label>
                <select
                  value={docType}
                  onChange={(e) =>
                    setDocType(e.target.value as GovernmentIdDocumentType)
                  }
                  className="pl-mac-inline-input mt-0.5"
                >
                  {GOVERNMENT_ID_CATALOG.map((d) => (
                    <option key={d.type} value={d.type}>
                      {d.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Item name
                </label>
                <input
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                  placeholder={getGovernmentIdConfig(docType).label}
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Name on ID
                </label>
                <input
                  value={holderName}
                  onChange={(e) => setHolderName(e.target.value)}
                  placeholder="Full name"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Number
                </label>
                <input
                  value={docNumber}
                  onChange={(e) => setDocNumber(e.target.value)}
                  placeholder="Document number"
                  className="pl-mac-inline-input mt-0.5 font-mono"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="grid grid-cols-2 divide-x divide-[var(--border-subtle)]">
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Issue date
                  </label>
                  <input
                    value={issueDate}
                    onChange={(e) => setIssueDate(e.target.value)}
                    placeholder="YYYY-MM-DD"
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
                <div className="px-4 py-3">
                  <label className="block text-[11.5px] text-[var(--text-muted)]">
                    Expiration date
                  </label>
                  <input
                    value={expirationDate}
                    onChange={(e) => setExpirationDate(e.target.value)}
                    placeholder="YYYY-MM-DD"
                    className="pl-mac-inline-input mt-0.5"
                  />
                </div>
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Country
                </label>
                <input
                  value={country}
                  onChange={(e) => setCountry(e.target.value)}
                  placeholder="Issuing country"
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
            </div>
          )}

          {/* WI-FI FORM */}
          {kind === "wifi" && (
            <div className="pl-mac-card">
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Network name (SSID)
                </label>
                <input
                  value={ssid}
                  onChange={(e) => {
                    setSsid(e.target.value);
                    if (!title) setTitle(e.target.value);
                  }}
                  placeholder="Home Wi-Fi"
                  autoFocus
                  className="pl-mac-inline-input mt-0.5"
                />
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Wi-Fi password
                </label>
                <div className="mt-0.5 flex items-center gap-2">
                  <input
                    type={showPassword ? "text" : "password"}
                    value={wifiPassword}
                    onChange={(e) => setWifiPassword(e.target.value)}
                    placeholder="Network password"
                    className="pl-mac-inline-input font-mono"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="text-[var(--text-secondary)] hover:text-[var(--text-primary)]"
                  >
                    {showPassword ? <EyeOff size={16} /> : <Eye size={16} />}
                  </button>
                </div>
              </div>
              <div className="pl-mac-card-divider" />
              <div className="px-4 py-3">
                <label className="block text-[11.5px] text-[var(--text-muted)]">
                  Security type
                </label>
                <select
                  value={wifiSecurity}
                  onChange={(e) =>
                    setWifiSecurity(e.target.value as WifiSecurityType)
                  }
                  className="pl-mac-inline-input mt-0.5"
                >
                  {WIFI_SECURITY_TYPES.map((s) => (
                    <option key={s} value={s}>
                      {s}
                    </option>
                  ))}
                </select>
              </div>
              <div className="pl-mac-card-divider" />
              <div className="flex items-center justify-between px-4 py-3">
                <span className="text-[14px] text-[var(--text-primary)]">
                  Hidden network
                </span>
                <button
                  type="button"
                  role="switch"
                  aria-checked={hiddenNetwork}
                  onClick={() => setHiddenNetwork((v) => !v)}
                  className="pl-mac-switch"
                >
                  <span className="pl-mac-switch-thumb" />
                </button>
              </div>
            </div>
          )}

          {/* Item organization / Collections (Screenshot 8) */}
          <div>
            <div className="mb-1.5 px-1 text-[12px] font-medium text-[var(--text-secondary)]">
              Item organization
            </div>
            <div className="pl-mac-card">
              {collectionIds.length > 0 && (
                <div className="flex flex-wrap gap-1.5 px-4 pt-3">
                  {collectionIds.map((cid) => {
                    const col = collections.find((c) => c.id === cid);
                    if (!col) return null;
                    return (
                      <span
                        key={cid}
                        className="inline-flex items-center gap-1 rounded-full bg-[var(--accent-surface)] px-2.5 py-1 text-[12px] font-medium text-[var(--accent-text)]"
                      >
                        {col.title}
                        <button
                          type="button"
                          onClick={() => toggleCollection(cid)}
                          aria-label={`Remove ${col.title}`}
                        >
                          <X size={12} />
                        </button>
                      </span>
                    );
                  })}
                </div>
              )}
              <button
                type="button"
                onClick={() => setShowCollectionPicker((v) => !v)}
                className="flex w-full items-center gap-2 px-4 py-3 text-[13.5px] font-medium text-[var(--accent-text)] transition hover:bg-[var(--surface-hover)]"
              >
                <Plus size={15} />
                Add a collection
              </button>
              {showCollectionPicker && (
                <div className="space-y-2 border-t border-[var(--border-subtle)] px-4 py-3">
                  {collections.map((col) => {
                    const active = collectionIds.includes(col.id);
                    return (
                      <button
                        key={col.id}
                        type="button"
                        onClick={() => toggleCollection(col.id)}
                        className="flex w-full items-center justify-between rounded-lg px-2 py-1.5 text-[13px] text-[var(--text-primary)] hover:bg-[var(--surface-hover)]"
                      >
                        <span>{col.title}</span>
                        {active && (
                          <Check
                            size={14}
                            className="text-[var(--accent-text)]"
                          />
                        )}
                      </button>
                    );
                  })}
                  <div className="flex gap-2 pt-1">
                    <input
                      value={newCollectionName}
                      onChange={(e) => setNewCollectionName(e.target.value)}
                      placeholder="New collection name…"
                      className="h-8 flex-1 rounded-lg border border-[var(--border)] bg-[var(--background)] px-2.5 text-[12.5px] text-[var(--text-primary)] outline-none focus:border-[var(--accent)]"
                    />
                    <button
                      type="button"
                      onClick={() => void handleAddNewCollection()}
                      className="rounded-lg bg-[var(--primary)] px-3 text-[12px] font-semibold text-white"
                    >
                      Create
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Notes (for non-note types) */}
          {kind !== "note" && (
            <div className="pl-mac-card px-4 py-3">
              <label className="block text-[11.5px] text-[var(--text-muted)]">
                Note
              </label>
              <textarea
                rows={3}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Optional notes…"
                className="pl-mac-inline-input mt-1 resize-y"
              />
            </div>
          )}
        </div>
      </form>
    </div>
  );
}
