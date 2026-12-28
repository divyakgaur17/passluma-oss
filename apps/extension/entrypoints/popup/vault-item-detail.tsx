import { useEffect, useState } from "react";
import {
  ArrowLeft,
  Building2,
  Check,
  Copy,
  Eye,
  EyeOff,
  Home,
  Mail,
  Pencil,
  Smartphone,
} from "lucide-react";
import type { VaultItemPlaintext } from "@passluma/crypto";
import {
  formatCardNumber,
  getGovernmentIdConfig,
  vaultItemTypeLabel,
} from "@passluma/vault-core";
import {
  Button,
  VaultGlobeIcon,
  VaultItemIcon,
  VaultPersonalInfoIcon,
  buttonVariants,
  type VaultItemIconSize,
} from "@passluma/ui";
import type { DecryptedUniversalItem } from "../../lib/vault-messages";
import {
  NOTE_COLOR_INNER_BG,
  formatLongDate,
  getInternalCustomValue,
  getPersonalSubtype,
  getVaultItemType,
  vaultItemEditHref,
} from "./popup-vault-helpers";

type DetailField = {
  id: string;
  label: string;
  value: string;
  copyable?: boolean;
  copyToast?: string;
  secret?: boolean;
  multiline?: boolean;
};

export function PopupItemBadge({
  plaintext,
  size = "sm",
}: {
  plaintext: VaultItemPlaintext;
  size?: VaultItemIconSize;
}) {
  const iconClass = size === "sm" ? "size-3.5" : "size-4";
  const type = getVaultItemType(plaintext);

  if (plaintext.schema === 2 && plaintext.type === "SECURE_NOTE") {
    const innerBackground =
      plaintext.color ? NOTE_COLOR_INNER_BG[plaintext.color] : undefined;
    return (
      <VaultItemIcon
        type="SECURE_NOTE"
        size={size}
        innerBackground={innerBackground}
      />
    );
  }

  if (
    plaintext.schema === 2 &&
    (plaintext.type === "PERSONAL_IDENTITY" || plaintext.type === "ADDRESS")
  ) {
    const subtype = getPersonalSubtype(plaintext);
    const subIcon =
      subtype === "email" ? (
        <Mail className={iconClass} aria-hidden="true" />
      ) : subtype === "phone" ? (
        <Smartphone className={iconClass} aria-hidden="true" />
      ) : subtype === "address" ? (
        <Home className={iconClass} aria-hidden="true" />
      ) : subtype === "company" ? (
        <Building2 className={iconClass} aria-hidden="true" />
      ) : subtype === "website" ? (
        <VaultGlobeIcon className={iconClass} aria-hidden="true" />
      ) : (
        <VaultPersonalInfoIcon className={iconClass} aria-hidden="true" />
      );
    return <VaultItemIcon type={type} size={size} icon={subIcon} />;
  }

  return <VaultItemIcon type={type} size={size} />;
}

function buildDetailFields(plaintext: VaultItemPlaintext): DetailField[] {
  if (plaintext.schema !== 2) return [];
  const fields: DetailField[] = [];
  const consumedCustomLabels = new Set<string>(["_subtype"]);

  const push = (
    id: string,
    label: string,
    value: string | undefined | null,
    opts?: Omit<DetailField, "id" | "label" | "value">,
  ) => {
    const trimmed = value?.trim();
    if (!trimmed) return;
    fields.push({ id, label, value: trimmed, ...opts });
  };

  switch (plaintext.type) {
    case "PAYMENT_CARD":
      push("holder", "Cardholder name", plaintext.cardholderName, {
        copyable: true,
        copyToast: "Cardholder name copied to clipboard",
      });
      push("number", "Card number", formatCardNumber(plaintext.cardNumber), {
        secret: true,
        copyable: true,
        copyToast: "Card number copied to clipboard",
      });
      push(
        "exp",
        "Expiration date",
        `${String(plaintext.expirationMonth).padStart(2, "0")}/${String(plaintext.expirationYear).slice(-2)}`,
        { copyable: true, copyToast: "Expiration date copied to clipboard" },
      );
      push("brand", "Card brand", plaintext.cardBrand);
      push("type", "Card type", plaintext.cardType);
      push("billing", "Billing address", plaintext.billingAddress, {
        multiline: true,
      });
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "BANK_ACCOUNT":
      push("holder", "Account holder", plaintext.accountHolderName);
      push("bank", "Bank name", plaintext.bankName);
      push("number", "Account number", plaintext.accountNumber, {
        secret: true,
        copyable: true,
        copyToast: "Account number copied to clipboard",
      });
      push("type", "Account type", plaintext.accountType);
      push("ifsc", "IFSC", plaintext.ifsc, {
        copyable: true,
        copyToast: "IFSC copied to clipboard",
      });
      push("swift", "SWIFT / BIC", plaintext.swiftBic, {
        copyable: true,
        copyToast: "SWIFT / BIC copied to clipboard",
      });
      push("iban", "IBAN", plaintext.iban, {
        copyable: true,
        copyToast: "IBAN copied to clipboard",
      });
      push("branch", "Branch", plaintext.branchDetails);
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "UPI_ACCOUNT":
      push("upi", "UPI ID", plaintext.upiId, {
        copyable: true,
        copyToast: "UPI ID copied to clipboard",
      });
      push("name", "Account name", plaintext.accountName);
      push("bank", "Bank name", plaintext.bankName);
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "SECURE_NOTE":
      push("notes", "Note", plaintext.notes, {
        multiline: true,
      });
      break;

    case "WIFI_CREDENTIAL":
      push("ssid", "Network name (SSID)", plaintext.ssid, {
        copyable: true,
        copyToast: "Network name copied to clipboard",
      });
      push("pw", "Password", plaintext.password, {
        secret: true,
        copyable: true,
        copyToast: "Wi-Fi password copied to clipboard",
      });
      push("sec", "Security", plaintext.securityType);
      push("routerUrl", "Router URL", plaintext.routerUrl);
      push("routerUser", "Router username", plaintext.routerUsername, {
        copyable: true,
      });
      push("routerPw", "Router password", plaintext.routerPassword, {
        secret: true,
        copyable: true,
      });
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "SSH_KEY":
      push("host", "Host", plaintext.host);
      push("user", "Username", plaintext.username, { copyable: true });
      push("pub", "Public key", plaintext.publicKey, {
        multiline: true,
        copyable: true,
      });
      push("priv", "Private key", plaintext.privateKey, {
        secret: true,
        multiline: true,
        copyable: true,
      });
      push("pass", "Passphrase", plaintext.passphrase, {
        secret: true,
        copyable: true,
      });
      push("fp", "Fingerprint", plaintext.fingerprint);
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "API_KEY":
      push("svc", "Service", plaintext.service);
      push("key", "API key", plaintext.apiKey, {
        secret: true,
        copyable: true,
      });
      push("sec", "API secret", plaintext.apiSecret, {
        secret: true,
        copyable: true,
      });
      push("ep", "Endpoint", plaintext.endpoint);
      push("env", "Environment", plaintext.environment);
      push("exp", "Expires", formatLongDate(plaintext.expiresAt));
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "SOFTWARE_LICENSE":
      push("prod", "Product", plaintext.productName);
      push("key", "License key", plaintext.licenseKey, {
        secret: true,
        copyable: true,
      });
      push("ver", "Version", plaintext.version);
      push("to", "Licensed to", plaintext.licensedTo);
      push("email", "Registered email", plaintext.registeredEmail);
      push("exp", "Expires", formatLongDate(plaintext.expiresAt));
      push("web", "Website", plaintext.website);
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "CUSTOM_ITEM":
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "PERSONAL_IDENTITY": {
      const subtype = getPersonalSubtype(plaintext);
      if (subtype === "email") {
        consumedCustomLabels.add("Email type");
        plaintext.emails.forEach((email, idx) =>
          push(
            `email-${idx}`,
            plaintext.emails.length > 1
              ? `Email address ${idx + 1}`
              : "Email address",
            email,
            { copyable: true, copyToast: "Email address copied to clipboard" },
          ),
        );
        push("itemName", "Item name", plaintext.title);
      } else if (subtype === "phone") {
        consumedCustomLabels.add("Phone type");
        consumedCustomLabels.add("Country code");
        const phoneType = getInternalCustomValue(
          plaintext.custom,
          "Phone type",
        );
        plaintext.phones.forEach((phone, idx) =>
          push(
            `phone-${idx}`,
            plaintext.phones.length > 1
              ? `Phone number ${idx + 1}`
              : "Phone number",
            phone,
            { copyable: true, copyToast: "Phone number copied to clipboard" },
          ),
        );
        push("itemName", "Item name", plaintext.title);
        push("phoneType", "Type", phoneType);
      } else if (subtype === "name") {
        consumedCustomLabels.add("Title");
        consumedCustomLabels.add("Place of birth");
        const nameTitle = getInternalCustomValue(plaintext.custom, "Title");
        const placeOfBirth = getInternalCustomValue(
          plaintext.custom,
          "Place of birth",
        );
        push("title", "Title", nameTitle);
        push("first", "First name", plaintext.firstName, {
          copyable: true,
          copyToast: "First name copied to clipboard",
        });
        push("middle", "Middle name", plaintext.middleName);
        push("last", "Last name", plaintext.lastName, {
          copyable: true,
          copyToast: "Last name copied to clipboard",
        });
        push("display", "Default username", plaintext.displayName, {
          copyable: true,
        });
        push("dob", "Date of birth", formatLongDate(plaintext.dateOfBirth));
        push("pob", "Place of birth", placeOfBirth);
        push("itemName", "Item name", plaintext.title);
      } else if (subtype === "company") {
        push("company", "Company name", plaintext.company, {
          copyable: true,
          copyToast: "Company name copied to clipboard",
        });
        push("job", "Job title", plaintext.jobTitle);
        push("itemName", "Item name", plaintext.title);
      } else if (subtype === "website") {
        push("web", "Website", plaintext.website, {
          copyable: true,
          copyToast: "Website copied to clipboard",
        });
        push("itemName", "Item name", plaintext.title);
      }
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;
    }

    case "ADDRESS":
      push("recipient", "Recipient", plaintext.recipientName);
      push("line1", "Street name", plaintext.streetLine1);
      push("line2", "Apartment / Suite", plaintext.streetLine2);
      push("zip", "ZIP code", plaintext.postalCode);
      push("city", "City", plaintext.city);
      push("state", "State", plaintext.state);
      push("country", "Country", plaintext.country);
      push("phone", "Phone number", plaintext.phone);
      push("itemName", "Item name", plaintext.title);
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;

    case "GOVERNMENT_ID": {
      const docLabel =
        plaintext.customDocumentLabel?.trim() ||
        getGovernmentIdConfig(plaintext.documentType).label;
      push("holder", "Name", plaintext.holderName);
      push("docNum", "Number", plaintext.documentNumber, {
        copyable: true,
        copyToast: `${docLabel} number copied to clipboard`,
      });
      push("issue", "Issue date", formatLongDate(plaintext.issueDate));
      push("exp", "Expiration date", formatLongDate(plaintext.expirationDate));
      push("country", "Country", plaintext.country);
      push("auth", "Issuing authority", plaintext.issuingAuthority);
      push("extra", "Additional info", plaintext.additionalInfo, {
        multiline: true,
      });
      push("notes", "Note", plaintext.notes, { multiline: true });
      break;
    }
  }

  for (const [idx, cf] of plaintext.custom.entries()) {
    if (cf.label.startsWith("_") || consumedCustomLabels.has(cf.label)) {
      continue;
    }
    push(`custom-${idx}`, cf.label || `Field ${idx + 1}`, cf.value, {
      secret: Boolean(cf.hidden),
      copyable: true,
    });
  }

  return fields;
}

export function PopupVaultItemDetail({
  item,
  copiedId,
  backLabel,
  onBack,
  onCopy,
}: {
  item: DecryptedUniversalItem;
  copiedId: string;
  backLabel: string;
  onBack: () => void;
  onCopy: (
    key: string,
    value: string,
    isSecret: boolean,
    toastMessage?: string,
  ) => Promise<void>;
}) {
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});

  useEffect(() => {
    setRevealed({});
  }, [item.itemId]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onBack();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [onBack]);

  const typeLabel = vaultItemTypeLabel(getVaultItemType(item.plaintext));
  const title =
    item.plaintext.schema === 2 && item.plaintext.type === "GOVERNMENT_ID"
      ? item.plaintext.holderName || item.plaintext.title || typeLabel
      : item.plaintext.title || typeLabel;
  const fields = buildDetailFields(item.plaintext);
  const editHref = vaultItemEditHref(item);

  return (
    <div className="flex flex-1 flex-col min-h-0">
      <div className="popup-detail-topbar">
        <Button
          size="icon"
          variant="ghost"
          aria-label={`Back to ${backLabel}`}
          onClick={onBack}
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        </Button>
      </div>

      <main className="flex-1 overflow-y-auto px-4 pb-4 min-h-0 space-y-4">
        <div className="flex items-center gap-3">
          <PopupItemBadge plaintext={item.plaintext} size="md" />
          <h1 className="m-0 min-w-0 flex-1 break-words text-lg font-medium leading-snug text-heading">
            {title}
          </h1>
          <a
            href={editHref}
            target="_blank"
            rel="noreferrer"
            aria-label={`Edit ${title}`}
            className={buttonVariants({ variant: "ghost", size: "icon" })}
          >
            <Pencil className="h-4 w-4 text-accent-text" aria-hidden="true" />
          </a>
        </div>

        <section
          aria-label={`${typeLabel} details`}
          className="pl-autofill-surface popup-detail-card"
        >
          {fields.length === 0 ? (
            <div className="popup-detail-row">
              <p className="m-0 text-sm text-muted">No details saved.</p>
            </div>
          ) : (
            fields.map((field) => {
              const copyKey = `${item.itemId}:${field.id}`;
              const isSecret = Boolean(field.secret);
              const isShown = !isSecret || Boolean(revealed[field.id]);
              const displayValue = isShown
                ? field.value
                : "•".repeat(Math.min(18, Math.max(8, field.value.length)));

              return (
                <div key={field.id} className="popup-detail-row">
                  <div className="min-w-0 flex-1">
                    <p className="popup-detail-label">{field.label}</p>
                    <p
                      className={
                        field.multiline
                          ? "popup-detail-value whitespace-pre-wrap"
                          : "popup-detail-value"
                      }
                    >
                      {displayValue}
                    </p>
                  </div>
                  {(isSecret || field.copyable) && (
                    <div className="flex shrink-0 items-center gap-0.5">
                      {isSecret && (
                        <Button
                          size="icon"
                          variant="ghost"
                          aria-label={
                            isShown
                              ? `Hide ${field.label.toLowerCase()}`
                              : `Show ${field.label.toLowerCase()}`
                          }
                          onClick={() =>
                            setRevealed((prev) => ({
                              ...prev,
                              [field.id]: !prev[field.id],
                            }))
                          }
                        >
                          {isShown ? (
                            <EyeOff
                              className="h-4 w-4 text-accent-text"
                              aria-hidden="true"
                            />
                          ) : (
                            <Eye
                              className="h-4 w-4 text-accent-text"
                              aria-hidden="true"
                            />
                          )}
                        </Button>
                      )}
                      {field.copyable && (
                        <Button
                          size="icon"
                          variant="ghost"
                          aria-label={`Copy ${field.label.toLowerCase()}`}
                          onClick={() =>
                            void onCopy(
                              copyKey,
                              field.value,
                              isSecret,
                              field.copyToast,
                            )
                          }
                        >
                          {copiedId === copyKey ? (
                            <Check
                              className="h-4 w-4 text-success-text"
                              aria-hidden="true"
                            />
                          ) : (
                            <Copy
                              className="h-4 w-4 text-accent-text"
                              aria-hidden="true"
                            />
                          )}
                        </Button>
                      )}
                    </div>
                  )}
                </div>
              );
            })
          )}
        </section>
      </main>
    </div>
  );
}
