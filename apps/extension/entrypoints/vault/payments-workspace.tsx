import { useActionToast } from "../../components/action-toast";
import {
  VaultDrawer,
  VaultDrawerError,
  VaultDrawerFavoriteButton,
  VaultDrawerSection,
} from "./vault-drawer";
import {
  useEffect,
  useMemo,
  useState,
  type FormEvent,
} from "react";
import {
  Copy,
  CreditCard,
  MoreHorizontal,
  Plus,
  Star,
  Trash2,
  UserPlus,
} from "lucide-react";
import type {
  BankAccountRecordPlaintext,
  PaymentCardRecordPlaintext,
  UpiAccountRecordPlaintext,
} from "@passluma/crypto";
import {
  detectCardBrand,
  formatCardNumber,
  getCardExpiryStatus,
  isValidLuhn,
  vaultItemSubtitle,
  vaultItemTypeLabel,
} from "@passluma/vault-core";
import {
  ActionPopover,
  Button,
  buttonVariants,
  cn,
  EmptyState,
  FloatingLabelInput,
  FloatingLabelSelect,
  FloatingLabelTextarea,
  ModalDialog,
  PageHeader,
  SecureInput,
  PassLumaLoader,
  StatusBanner,
} from "@passluma/ui";
import { copyWithAutoClear } from "../../lib/preferences";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
  type TypedItemInput,
} from "../../lib/vault-messages";
import {
  CollectionPicker,
  ExpiryBadge,
  SortableHeaderButton,
  useVaultAction,
  VaultItemIcon,
  onRowBackgroundClick,
} from "./vault-shared";

const updatedDate = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium",
});

type PaymentRecord =
  | PaymentCardRecordPlaintext
  | BankAccountRecordPlaintext
  | UpiAccountRecordPlaintext;

type DecryptedPaymentItem = Omit<DecryptedUniversalItem, "plaintext"> & {
  plaintext: PaymentRecord;
};

type PaymentKind = PaymentRecord["type"];

function isPaymentItem(
  item: DecryptedUniversalItem,
): item is DecryptedPaymentItem {
  return (
    item.plaintext.schema === 2 &&
    (item.plaintext.type === "PAYMENT_CARD" ||
      item.plaintext.type === "BANK_ACCOUNT" ||
      item.plaintext.type === "UPI_ACCOUNT")
  );
}

export function PaymentsWorkspace({
  vaultItems,
  collections,
  loading,
  loadError,
  initialSelectedItemId,
  onConsumedInitialSelection,
  onRefresh,
  clipboardClearSeconds,
  onShareItem,
}: {
  vaultItems: readonly DecryptedUniversalItem[];
  collections: readonly DecryptedCollection[];
  loading: boolean;
  loadError: string;
  initialSelectedItemId?: string;
  onConsumedInitialSelection?: () => void;
  onRefresh: () => Promise<void>;
  clipboardClearSeconds: number;
  onShareItem?: ((itemId: string) => void) | undefined;
}) {
  const [sortBy, setSortBy] = useState<"title" | "type" | "updated">("updated");
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("desc");

  function toggleSort(column: "title" | "type" | "updated") {
    if (sortBy === column) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(column);
      setSortDirection(column === "updated" ? "desc" : "asc");
    }
  }

  const payments = useMemo(() => {
    const dir = sortDirection === "asc" ? 1 : -1;
    return vaultItems
      .filter(isPaymentItem)
      .filter((item) => !item.plaintext.trashedAt)
      .sort((a, b) => {
        if (sortBy === "title") {
          return (
            a.plaintext.title.localeCompare(b.plaintext.title, undefined, {
              sensitivity: "base",
            }) * dir
          );
        }
        if (sortBy === "type") {
          return (
            vaultItemTypeLabel(a.plaintext.type).localeCompare(
              vaultItemTypeLabel(b.plaintext.type),
              undefined,
              { sensitivity: "base" },
            ) * dir
          );
        }
        return a.plaintext.updatedAt.localeCompare(b.plaintext.updatedAt) * dir;
      });
  }, [vaultItems, sortBy, sortDirection]);
  const [editor, setEditor] = useState<{
    item: DecryptedPaymentItem | null;
    kind: PaymentKind;
  }>();
  const [confirmDelete, setConfirmDelete] = useState<DecryptedPaymentItem>();
  const showActionError = useActionToast("error");
  const showActionNotice = useActionToast();
  const { busy, runAction } = useVaultAction({
    onRefresh,
    onError: showActionError,
    onNotice: showActionNotice,
    fallbackError: "Couldn’t update this payment item. Try again.",
    onLocked: () => {
      setEditor(undefined);
      setConfirmDelete(undefined);
    },
    onSuccess: () => {
      setEditor(undefined);
      setConfirmDelete(undefined);
    },
  });

  useEffect(() => {
    if (!initialSelectedItemId) return;
    const match = payments.find((p) => p.itemId === initialSelectedItemId);
    if (match) {
      setEditor({ item: match, kind: match.plaintext.type });
      onConsumedInitialSelection?.();
    }
  }, [initialSelectedItemId, payments, onConsumedInitialSelection]);

  const expiringCardCount = useMemo(
    () =>
      payments.filter((item) => {
        if (item.plaintext.type !== "PAYMENT_CARD")
          return false;
        const exp = getCardExpiryStatus(
          item.plaintext.expirationMonth,
          item.plaintext.expirationYear,
        );
        return exp.status === "expired" || exp.status === "expiring_soon";
      }).length,
    [payments],
  );

  function changeItem(
    item: DecryptedPaymentItem,
    operation: "duplicate" | "delete" | "toggle-favorite",
  ) {
    void runAction(
      () =>
        requestVault({
          action: "change-vault-item",
          itemId: item.itemId,
          editToken: item.editToken,
          operation,
        }),
      operation === "duplicate"
        ? "Payment item duplicated."
        : operation === "delete"
          ? "Deleted permanently."
          : item.plaintext.favorite
            ? "Removed from favorites."
            : "Added to favorites.",
    );
  }

  return (
    <section
      aria-labelledby="payments-heading"
      className="vault-page"
    >
      <PageHeader title="Payments" headingId="payments-heading">
        <ActionPopover
          label="Add new"
          className={buttonVariants({ variant: "primary" })}
          trigger={
            <>
              <Plus aria-hidden="true" /> Add new
            </>
          }
        >
          {([
            ["PAYMENT_CARD", "Credit/debit card"],
            ["BANK_ACCOUNT", "Bank account"],
            ["UPI_ACCOUNT", "UPI"],
          ] as const).map(([kind, label]) => (
            <button
              key={kind}
              type="button"
              className="pl-popover-item"
              onClick={() => {
                setEditor({ item: null, kind });
              }}
            >
              {label}
            </button>
          ))}
        </ActionPopover>
      </PageHeader>

      {expiringCardCount > 0 && (
        <StatusBanner tone="warning">
          {expiringCardCount === 1
            ? "1 payment card is expired or expiring within 60 days."
            : `${expiringCardCount} payment cards are expired or expiring within 60 days.`}
        </StatusBanner>
      )}

      {loadError && <StatusBanner tone="danger">{loadError}</StatusBanner>}
      {loading && !loadError && (
        <PassLumaLoader size="sm" label="Loading Payments…" className="py-16" />
      )}
      {!loading && payments.length === 0 && (
        <EmptyState icon={CreditCard} title="No payments yet" />
      )}
      {payments.length > 0 && (
        <div className="vault-login-list">
          <div className="vault-list-columns vault-list-columns--typed vault-list-header">
            <SortableHeaderButton
              label="Item name"
              active={sortBy === "title"}
              direction={sortDirection}
              onClick={() => toggleSort("title")}
            />
            <SortableHeaderButton
              label="Type"
              active={sortBy === "type"}
              direction={sortDirection}
              className="vault-col-tertiary-hide"
              onClick={() => toggleSort("type")}
            />
            <SortableHeaderButton
              label="Last updated"
              active={sortBy === "updated"}
              direction={sortDirection}
              className="vault-col-secondary-hide"
              onClick={() => toggleSort("updated")}
            />
            <span className="sr-only">Actions</span>
          </div>
          <ul className="m-0 list-none p-0">
            {payments.map((item) => {
              const expiry =
                item.plaintext.type === "PAYMENT_CARD"
                  ? getCardExpiryStatus(
                      item.plaintext.expirationMonth,
                      item.plaintext.expirationYear,
                    )
                  : { status: "none" as const, label: "" };
              return (
                <li
                  key={item.itemId}
                  className="vault-list-columns vault-list-columns--typed vault-login-row"
                  onClick={(e) =>
                    onRowBackgroundClick(e, () =>
                      setEditor({ item, kind: item.plaintext.type }),
                    )
                  }
                >
                  <button
                    type="button"
                    className="flex min-w-0 items-center gap-3 self-stretch py-2.5 text-start bg-transparent border-0 cursor-pointer"
                    onClick={() => {
                      setEditor({ item, kind: item.plaintext.type });
                    }}
                  >
                    <VaultItemIcon type={item.plaintext.type} />
                    <span className="min-w-0 flex-1">
                      <span className="flex min-w-0 items-center gap-2">
                        <span className="vault-login-name truncate">
                          {item.plaintext.title}
                        </span>
                        {item.plaintext.favorite && (
                          <Star
                            className="size-3.5 shrink-0 fill-current text-warning-text"
                            aria-label="Favorite"
                          />
                        )}
                      </span>
                      <span className="vault-login-meta">
                        <span className="truncate">
                          {vaultItemSubtitle(item.plaintext)}
                        </span>
                      </span>
                    </span>
                  </button>
                  <div className="vault-col-tertiary-hide flex min-w-0 items-center gap-2">
                    <span className="vault-cell-muted truncate">
                      {vaultItemTypeLabel(item.plaintext.type)}
                    </span>
                    <ExpiryBadge expiry={expiry} />
                  </div>
                  <time
                    dateTime={item.plaintext.updatedAt}
                    className="vault-col-secondary-hide vault-cell-muted truncate"
                  >
                    {updatedDate.format(new Date(item.plaintext.updatedAt))}
                  </time>
                  <ActionPopover
                    label={`Actions for ${item.plaintext.title}`}
                    className={cn(
                      buttonVariants({ variant: "ghost", size: "icon" }),
                      "text-accent-text hover:text-accent-text",
                    )}
                    trigger={
                      <MoreHorizontal className="size-5" aria-hidden="true" />
                    }
                  >
                    <button
                      type="button"
                      className="pl-popover-item"
                      onClick={() => changeItem(item, "toggle-favorite")}
                    >
                      {item.plaintext.favorite
                        ? "Remove from favorites"
                        : "Add to favorites"}
                    </button>
                    <button
                      type="button"
                      className="pl-popover-item"
                      onClick={() => changeItem(item, "duplicate")}
                    >
                      Duplicate
                    </button>
                    <hr className="pl-popover-separator" />
                    <button
                      type="button"
                      className="pl-popover-item text-danger-text"
                      onClick={() => setConfirmDelete(item)}
                    >
                      Delete permanently…
                    </button>
                  </ActionPopover>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {editor && (() => {
        const liveItem = editor.item
          ? (payments.find((p) => p.itemId === editor.item!.itemId) ?? editor.item)
          : null;
        return (
          <PaymentEditor
            key={liveItem?.itemId ?? `new-${editor.kind}`}
            item={liveItem}
            kind={editor.kind}
            collections={collections}
            busy={busy}
            clipboardClearSeconds={clipboardClearSeconds}
            {...(onShareItem ? { onShareItem } : {})}
            onClose={() => setEditor(undefined)}
            onSave={(payload) => {
              const existing = liveItem;
              void runAction(
                () =>
                  requestVault({
                    action: "save-vault-item",
                    plaintext: payload,
                    ...(existing
                      ? {
                          target: {
                            itemId: existing.itemId,
                            editToken: existing.editToken,
                          },
                        }
                      : {}),
                  }),
                existing ? "Payment item saved." : "Payment item added.",
              );
            }}
            onDelete={() => {
              if (liveItem) setConfirmDelete(liveItem);
            }}
            onRestored={async () => {
              setEditor(undefined);
              await onRefresh();
            }}
          />
        );
      })()}

      {confirmDelete && (
        <ModalDialog
          open
          dismissible={!busy}
          title="Delete payment item permanently?"
          description="This payment record will be permanently removed across synced browsers."
          onClose={() => {
            setConfirmDelete(undefined);
          }}
        >
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={busy}
              onClick={() => {
                setConfirmDelete(undefined);
              }}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy}
              onClick={() => changeItem(confirmDelete, "delete")}
            >
              Delete permanently
            </Button>
          </div>
        </ModalDialog>
      )}
    </section>
  );
}

function PaymentEditor({
  item,
  kind,
  collections,
  busy,
  clipboardClearSeconds,
  onShareItem,
  onClose,
  onSave,
  onDelete,
  onRestored,
}: {
  item: DecryptedPaymentItem | null;
  kind: PaymentKind;
  collections: readonly DecryptedCollection[];
  busy: boolean;
  clipboardClearSeconds: number;
  onShareItem?: ((itemId: string) => void) | undefined;
  onClose: () => void;
  onSave: (payload: TypedItemInput) => void;
  onDelete: () => void;
  onRestored: () => Promise<void>;
}) {
  const p = item?.plaintext;
  const defaultExpYear = useMemo(() => String(new Date().getFullYear() + 3), []);
  const showToast = useActionToast();
  const [title, setTitle] = useState(p?.title ?? "");
  const [notes, setNotes] = useState(p?.notes ?? "");
  const [favorite, setFavorite] = useState(p?.favorite ?? false);
  const [collectionIds, setCollectionIds] = useState<string[]>(
    p?.collectionIds ? [...p.collectionIds] : [],
  );
  // Card
  const [cardholderName, setCardholderName] = useState(
    p?.type === "PAYMENT_CARD" ? p.cardholderName : "",
  );
  const [cardNumber, setCardNumber] = useState(
    p?.type === "PAYMENT_CARD" ? formatCardNumber(p.cardNumber) : "",
  );
  const [expirationMonth, setExpirationMonth] = useState(
    p?.type === "PAYMENT_CARD" ? String(p.expirationMonth).padStart(2, "0") : "01",
  );
  const [expirationYear, setExpirationYear] = useState(
    p?.type === "PAYMENT_CARD" ? String(p.expirationYear) : defaultExpYear,
  );
  // Bank
  const [accountHolderName, setAccountHolderName] = useState(
    p?.type === "BANK_ACCOUNT" ? p.accountHolderName : "",
  );
  const [bankName, setBankName] = useState(
    p?.type === "BANK_ACCOUNT" || p?.type === "UPI_ACCOUNT"
      ? (p.bankName ?? "")
      : "",
  );
  const [accountNumber, setAccountNumber] = useState(
    p?.type === "BANK_ACCOUNT" ? p.accountNumber : "",
  );
  const [ifsc, setIfsc] = useState(
    p?.type === "BANK_ACCOUNT" ? (p.ifsc ?? "") : "",
  );
  const [swiftBic, setSwiftBic] = useState(
    p?.type === "BANK_ACCOUNT" ? (p.swiftBic ?? "") : "",
  );
  const [iban, setIban] = useState(
    p?.type === "BANK_ACCOUNT" ? (p.iban ?? "") : "",
  );
  const [branchDetails, setBranchDetails] = useState(
    p?.type === "BANK_ACCOUNT" ? (p.branchDetails ?? "") : "",
  );
  // UPI
  const [accountName, setAccountName] = useState(
    p?.type === "UPI_ACCOUNT" ? p.accountName : "",
  );
  const [upiId, setUpiId] = useState(
    p?.type === "UPI_ACCOUNT" ? p.upiId : "",
  );
  const [validationError, setValidationError] = useState("");

  useEffect(() => {
    const next = item?.plaintext;
    setTitle(next?.title ?? "");
    setNotes(next?.notes ?? "");
    setFavorite(next?.favorite ?? false);
    setCollectionIds(next?.collectionIds ? [...next.collectionIds] : []);
    setCardholderName(next?.type === "PAYMENT_CARD" ? next.cardholderName : "");
    setCardNumber(
      next?.type === "PAYMENT_CARD" ? formatCardNumber(next.cardNumber) : "",
    );
    setExpirationMonth(
      next?.type === "PAYMENT_CARD"
        ? String(next.expirationMonth).padStart(2, "0")
        : "01",
    );
    setExpirationYear(
      next?.type === "PAYMENT_CARD" ? String(next.expirationYear) : defaultExpYear,
    );
    setAccountHolderName(
      next?.type === "BANK_ACCOUNT" ? next.accountHolderName : "",
    );
    setBankName(
      next?.type === "BANK_ACCOUNT" || next?.type === "UPI_ACCOUNT"
        ? (next.bankName ?? "")
        : "",
    );
    setAccountNumber(next?.type === "BANK_ACCOUNT" ? next.accountNumber : "");
    setIfsc(next?.type === "BANK_ACCOUNT" ? (next.ifsc ?? "") : "");
    setSwiftBic(next?.type === "BANK_ACCOUNT" ? (next.swiftBic ?? "") : "");
    setIban(next?.type === "BANK_ACCOUNT" ? (next.iban ?? "") : "");
    setBranchDetails(
      next?.type === "BANK_ACCOUNT" ? (next.branchDetails ?? "") : "",
    );
    setAccountName(next?.type === "UPI_ACCOUNT" ? next.accountName : "");
    setUpiId(next?.type === "UPI_ACCOUNT" ? next.upiId : "");
    setValidationError("");
  }, [item?.editToken, defaultExpYear]);

  const detectedBrand = detectCardBrand(cardNumber);
  const cardDigits = cardNumber.replace(/\D+/g, "");
  const luhnWarning =
    kind === "PAYMENT_CARD" &&
    cardDigits.length >= 13 &&
    !isValidLuhn(cardDigits);

  const initialCollections = p?.collectionIds ?? [];
  const collectionsDirty =
    collectionIds.length !== initialCollections.length ||
    [...collectionIds].sort().join("\0") !==
      [...initialCollections].sort().join("\0");

  const dirty =
    title.trim() !== (p?.title ?? "") ||
    notes !== (p?.notes ?? "") ||
    favorite !== (p?.favorite ?? false) ||
    collectionsDirty ||
    (kind === "PAYMENT_CARD" &&
      (cardholderName.trim() !==
        (p?.type === "PAYMENT_CARD" ? p.cardholderName : "") ||
        cardDigits !==
          (p?.type === "PAYMENT_CARD"
            ? p.cardNumber.replace(/\D+/g, "")
            : "") ||
        expirationMonth !==
          (p?.type === "PAYMENT_CARD"
            ? String(p.expirationMonth).padStart(2, "0")
            : "01") ||
        expirationYear !==
          (p?.type === "PAYMENT_CARD"
            ? String(p.expirationYear)
            : defaultExpYear))) ||
    (kind === "BANK_ACCOUNT" &&
      (accountHolderName.trim() !==
        (p?.type === "BANK_ACCOUNT" ? p.accountHolderName : "") ||
        bankName.trim() !==
          (p?.type === "BANK_ACCOUNT" ? (p.bankName ?? "") : "") ||
        accountNumber.trim() !==
          (p?.type === "BANK_ACCOUNT" ? p.accountNumber : "") ||
        ifsc.trim().toUpperCase() !==
          (p?.type === "BANK_ACCOUNT" ? (p.ifsc ?? "") : "") ||
        swiftBic.trim().toUpperCase() !==
          (p?.type === "BANK_ACCOUNT" ? (p.swiftBic ?? "") : "") ||
        iban.trim().toUpperCase() !==
          (p?.type === "BANK_ACCOUNT" ? (p.iban ?? "") : "") ||
        branchDetails.trim() !==
          (p?.type === "BANK_ACCOUNT" ? (p.branchDetails ?? "") : ""))) ||
    (kind === "UPI_ACCOUNT" &&
      (accountName.trim() !==
        (p?.type === "UPI_ACCOUNT" ? p.accountName : "") ||
        upiId.trim() !== (p?.type === "UPI_ACCOUNT" ? p.upiId : "") ||
        bankName.trim() !==
          (p?.type === "UPI_ACCOUNT" ? (p.bankName ?? "") : "")));

  async function copyField(label: string, value: string, sensitive = false) {
    if (!value) return;
    try {
      await copyWithAutoClear(value, clipboardClearSeconds, sensitive);
      showToast(`${label} copied.`);
    } catch {
      showToast(`Couldn’t copy ${label.toLowerCase()}.`, "error");
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    setValidationError("");
    if (busy) return;
    if (!title.trim()) {
      setValidationError("Enter a nickname or title.");
      return;
    }
    const common = {
      title: title.trim(),
      notes,
      favorite,
      custom: p?.custom ?? [],
      ...(collectionIds.length ? { collectionIds } : {}),
    };
    if (kind === "PAYMENT_CARD") {
      const monthNum = Number(expirationMonth);
      const yearNum = Number(expirationYear);
      if (cardDigits.length < 8 || cardDigits.length > 19) {
        setValidationError("Enter a valid card number (8–19 digits).");
        return;
      }
      if (!Number.isSafeInteger(monthNum) || monthNum < 1 || monthNum > 12) {
        setValidationError("Select a valid expiration month (01–12).");
        return;
      }
      if (!Number.isSafeInteger(yearNum) || yearNum < 2000 || yearNum > 2150) {
        setValidationError("Enter a 4-digit expiration year (e.g. 2029).");
        return;
      }
      onSave({
        ...common,
        type: "PAYMENT_CARD",
        cardholderName: cardholderName.trim(),
        cardNumber: cardDigits,
        expirationMonth: monthNum,
        expirationYear: yearNum,
        cardType: p?.type === "PAYMENT_CARD" ? p.cardType : "credit",
        cardBrand: detectedBrand,
        ...(p?.type === "PAYMENT_CARD" && p.billingAddress
          ? { billingAddress: p.billingAddress }
          : {}),
      });
      return;
    }
    if (kind === "BANK_ACCOUNT") {
      onSave({
        ...common,
        type: "BANK_ACCOUNT",
        accountHolderName: accountHolderName.trim(),
        bankName: bankName.trim(),
        accountNumber: accountNumber.trim(),
        accountType: p?.type === "BANK_ACCOUNT" ? p.accountType : "savings",
        ...(ifsc.trim() ? { ifsc: ifsc.trim().toUpperCase() } : {}),
        ...(swiftBic.trim() ? { swiftBic: swiftBic.trim().toUpperCase() } : {}),
        ...(iban.trim() ? { iban: iban.trim().toUpperCase() } : {}),
        ...(branchDetails.trim()
          ? { branchDetails: branchDetails.trim() }
          : {}),
      });
      return;
    }
    onSave({
      ...common,
      type: "UPI_ACCOUNT",
      accountName: accountName.trim(),
      upiId: upiId.trim(),
      ...(bankName.trim() ? { bankName: bankName.trim() } : {}),
    });
  }

  return (
    <VaultDrawer
      icon={<VaultItemIcon type={kind} size="lg" />}
      title={
        item
          ? item.plaintext.title
          : kind === "PAYMENT_CARD"
            ? "Add a credit/debit card"
            : kind === "BANK_ACCOUNT"
              ? "Add a bank account"
              : "Add a UPI account"
      }
      dismissible={!busy}
      hasUnsavedChanges={dirty}
      onClose={onClose}
    >
      <form
        onSubmit={submit}
        className="vault-login-form"
        autoComplete="off"
      >
        <section className="vault-login-form-body vault-drawer-body">
          <VaultDrawerError message={validationError} />

          <VaultDrawerSection
            title={
              kind === "PAYMENT_CARD"
                ? "Card details"
                : kind === "BANK_ACCOUNT"
                  ? "Bank details"
                  : "UPI details"
            }
          >
            {kind === "PAYMENT_CARD" && (
              <>
                <FloatingLabelInput
                  id="card-holder"
                  label="Cardholder name"
                  required
                  maxLength={256}
                  disabled={busy}
                  value={cardholderName}
                  onChange={(e) => setCardholderName(e.target.value)}
                />
                <div className="space-y-1">
                  <SecureInput
                    id="card-number"
                    label="Card number"
                    toggleLabel="card number"
                    inputMode="numeric"
                    spellCheck={false}
                    required
                    maxLength={25}
                    disabled={busy}
                    value={cardNumber}
                    trailingTriple={
                      detectedBrand !== "Card" && Boolean(cardDigits)
                    }
                    trailing={
                      detectedBrand !== "Card" || cardDigits ? (
                        <>
                          {detectedBrand !== "Card" && (
                            <span className="px-1.5 text-xs text-muted">
                              {detectedBrand}
                            </span>
                          )}
                          {cardDigits && (
                            <button
                              type="button"
                              className="pl-field-action"
                              disabled={busy}
                              aria-label="Copy card number"
                              title="Copy card number"
                              onClick={() =>
                                void copyField(
                                  "Card number",
                                  formatCardNumber(cardDigits),
                                  true,
                                )
                              }
                            >
                              <Copy aria-hidden="true" />
                            </button>
                          )}
                        </>
                      ) : undefined
                    }
                    onChange={(e) =>
                      setCardNumber(formatCardNumber(e.target.value))
                    }
                  />
                  {luhnWarning && (
                    <p className="m-0 text-xs text-warning-text">
                      Card number checksum looks unusual.
                    </p>
                  )}
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <FloatingLabelSelect
                    id="card-exp-month"
                    label="Expiration month"
                    disabled={busy}
                    value={expirationMonth}
                    onChange={(e) => setExpirationMonth(e.target.value)}
                  >
                    {Array.from({ length: 12 }, (_, idx) => {
                      const mm = String(idx + 1).padStart(2, "0");
                      return (
                        <option key={mm} value={mm}>
                          {mm}
                        </option>
                      );
                    })}
                  </FloatingLabelSelect>
                  <FloatingLabelInput
                    id="card-exp-year"
                    label="Expiration year"
                    type="text"
                    inputMode="numeric"
                    required
                    maxLength={4}
                    disabled={busy}
                    value={expirationYear}
                    onChange={(e) =>
                      setExpirationYear(e.target.value.replace(/\D+/g, ""))
                    }
                  />
                </div>
                <FloatingLabelTextarea
                  id="payment-notes"
                  label="Note"
                  rows={3}
                  maxLength={16384}
                  disabled={busy}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
                <p className="m-0 pt-1 text-xs text-muted">
                  CVVs and PINs are not stored.
                </p>
              </>
            )}

            {kind === "BANK_ACCOUNT" && (
              <>
                <div className="grid gap-2 sm:grid-cols-2">
                  <FloatingLabelInput
                    id="bank-holder"
                    label="Account holder name"
                    required
                    disabled={busy}
                    value={accountHolderName}
                    onChange={(e) => setAccountHolderName(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="bank-name"
                    label="Bank name"
                    required
                    disabled={busy}
                    value={bankName}
                    onChange={(e) => setBankName(e.target.value)}
                  />
                </div>
                <SecureInput
                  id="bank-number"
                  label="Account number"
                  toggleLabel="account number"
                  inputMode="numeric"
                  spellCheck={false}
                  required
                  disabled={busy}
                  value={accountNumber}
                  trailing={
                    accountNumber ? (
                      <button
                        type="button"
                        className="pl-field-action"
                        disabled={busy}
                        aria-label="Copy account number"
                        title="Copy account number"
                        onClick={() =>
                          void copyField("Account number", accountNumber, true)
                        }
                      >
                        <Copy aria-hidden="true" />
                      </button>
                    ) : undefined
                  }
                  onChange={(e) => setAccountNumber(e.target.value)}
                />
                <div className="grid gap-2 sm:grid-cols-3">
                  <FloatingLabelInput
                    id="bank-ifsc"
                    label="IFSC"
                    spellCheck={false}
                    disabled={busy}
                    value={ifsc}
                    onChange={(e) => setIfsc(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="bank-swift"
                    label="SWIFT / BIC"
                    spellCheck={false}
                    disabled={busy}
                    value={swiftBic}
                    onChange={(e) => setSwiftBic(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="bank-iban"
                    label="IBAN"
                    spellCheck={false}
                    disabled={busy}
                    value={iban}
                    onChange={(e) => setIban(e.target.value)}
                  />
                </div>
                <FloatingLabelInput
                  id="bank-branch"
                  label="Branch details"
                  disabled={busy}
                  value={branchDetails}
                  onChange={(e) => setBranchDetails(e.target.value)}
                />
                <FloatingLabelTextarea
                  id="payment-notes"
                  label="Note"
                  rows={3}
                  maxLength={16384}
                  disabled={busy}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
                <p className="m-0 pt-1 text-xs text-muted">
                  PINs are not stored.
                </p>
              </>
            )}

            {kind === "UPI_ACCOUNT" && (
              <>
                <div className="grid gap-2 sm:grid-cols-2">
                  <FloatingLabelInput
                    id="upi-name"
                    label="Account name"
                    required
                    disabled={busy}
                    value={accountName}
                    onChange={(e) => setAccountName(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="upi-id"
                    label="UPI ID"
                    required
                    spellCheck={false}
                    disabled={busy}
                    value={upiId}
                    trailing={
                      upiId ? (
                        <button
                          type="button"
                          className="pl-field-action"
                          disabled={busy}
                          aria-label="Copy UPI ID"
                          title="Copy UPI ID"
                          onClick={() => void copyField("UPI ID", upiId)}
                        >
                          <Copy aria-hidden="true" />
                        </button>
                      ) : undefined
                    }
                    onChange={(e) => setUpiId(e.target.value)}
                  />
                </div>
                <FloatingLabelInput
                  id="upi-bank"
                  label="Bank name"
                  disabled={busy}
                  value={bankName}
                  onChange={(e) => setBankName(e.target.value)}
                />
                <FloatingLabelTextarea
                  id="payment-notes"
                  label="Note"
                  rows={3}
                  maxLength={16384}
                  disabled={busy}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
                <p className="m-0 pt-1 text-xs text-muted">
                  UPI PINs are not stored.
                </p>
              </>
            )}
          </VaultDrawerSection>

          <VaultDrawerSection title="Item organization">
            <FloatingLabelInput
              id="payment-title"
              label={kind === "PAYMENT_CARD" ? "Item name" : "Title"}
              required
              maxLength={256}
              disabled={busy}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />

            <CollectionPicker
              collections={collections}
              selectedIds={collectionIds}
              disabled={busy}
              onChange={setCollectionIds}
              onCollectionCreated={onRestored}
            />
          </VaultDrawerSection>
        </section>

        <footer className="vault-detail-footer">
          <div className="mr-auto flex items-center gap-1">
            {item && (
              <Button
                type="button"
                size="icon"
                variant="ghost"
                className="text-danger-text hover:text-danger-text"
                aria-label="Delete payment item"
                title="Delete payment item"
                disabled={busy}
                onClick={onDelete}
              >
                <Trash2 className="size-4" aria-hidden="true" />
              </Button>
            )}
            {item && onShareItem && (
              <button
                type="button"
                className="vault-drawer-share-btn"
                disabled={busy || dirty}
                onClick={() => {
                  onClose();
                  onShareItem(item.itemId);
                }}
              >
                <UserPlus className="size-4" aria-hidden="true" />
                <span>Share</span>
              </button>
            )}
            <VaultDrawerFavoriteButton
              favorite={favorite}
              disabled={busy}
              onToggle={() => setFavorite((prev) => !prev)}
            />
          </div>
          {(!item || dirty) && (
            <Button type="submit" variant="primary" disabled={busy}>
              {busy ? "Saving…" : "Save"}
            </Button>
          )}
          <Button
            type="button"
            variant="neutral"
            disabled={busy}
            onClick={onClose}
          >
            {!item || dirty ? "Cancel" : "Close"}
          </Button>
        </footer>
      </form>
    </VaultDrawer>
  );
}
