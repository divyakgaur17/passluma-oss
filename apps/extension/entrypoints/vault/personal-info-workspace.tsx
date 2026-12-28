import { useActionToast } from "../../components/action-toast";
import {
  VaultDrawer,
  VaultDrawerFavoriteButton,
  VaultDrawerSection,
  VaultDrawerTabs,
} from "./vault-drawer";
import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type ComponentType,
  type FormEvent,
  type SVGProps,
} from "react";
import {
  ItemAttachmentsSection,
  uploadPendingAttachments,
} from "./item-attachments-section";
import {
  Building2,
  Copy,
  Home,
  Mail,
  Paperclip,
  Phone,
  Plus,
  Star,
  Trash2,
  UserPlus,
} from "lucide-react";
import type {
  AddressRecordPlaintext,
  CredentialCustomField,
  PersonalIdentityRecordPlaintext,
  PersonalProfileType,
} from "@passluma/crypto";
import {
  ActionPopover,
  Button,
  buttonVariants,
  cn,
  EmptyState,
  FloatingLabelInput,
  FloatingLabelSelect,
  ModalDialog,
  PageHeader,
  PassLumaLoader,
  StatusBanner,
  VaultGlobeIcon,
  VaultItemIcon,
  VaultPersonalInfoIcon,
} from "@passluma/ui";
import { copyWithAutoClear } from "../../lib/preferences";
import {
  requestVault,
  type DecryptedCollection,
  type DecryptedUniversalItem,
  type TypedItemInput,
} from "../../lib/vault-messages";
import {
  SortableHeaderButton,
  onRowBackgroundClick,
  useVaultAction,
} from "./vault-shared";

type PersonalRecord = PersonalIdentityRecordPlaintext | AddressRecordPlaintext;
type DecryptedPersonalItem = Omit<DecryptedUniversalItem, "plaintext"> & {
  plaintext: PersonalRecord;
};

type PersonalSubtype =
  | "name"
  | "email"
  | "phone"
  | "address"
  | "company"
  | "website";

const PERSONAL_SUBTYPES: readonly PersonalSubtype[] = [
  "name",
  "email",
  "phone",
  "address",
  "company",
  "website",
];

const SUBTYPE_META: Record<
  PersonalSubtype,
  {
    label: string;
    menuLabel: string;
    addTitle: string;
    headerSubtitle: string;
    icon: ComponentType<SVGProps<SVGSVGElement>>;
  }
> = {
  name: {
    label: "Name",
    menuLabel: "Name",
    addTitle: "Add a name",
    headerSubtitle: "Name",
    icon: VaultPersonalInfoIcon,
  },
  email: {
    label: "Email",
    menuLabel: "Email",
    addTitle: "Add an email",
    headerSubtitle: "Email Address",
    icon: Mail,
  },
  phone: {
    label: "Phone",
    menuLabel: "Phone number",
    addTitle: "Add a phone number",
    headerSubtitle: "Phone Number",
    icon: Phone,
  },
  address: {
    label: "Address",
    menuLabel: "Address",
    addTitle: "Add an address",
    headerSubtitle: "Address",
    icon: Home,
  },
  company: {
    label: "Company",
    menuLabel: "Company",
    addTitle: "Add a company",
    headerSubtitle: "Company",
    icon: Building2,
  },
  website: {
    label: "Website",
    menuLabel: "Website",
    addTitle: "Add a website",
    headerSubtitle: "Personal Website",
    icon: VaultGlobeIcon,
  },
};

const NAME_TITLES = ["", "Mr.", "Mrs.", "Ms.", "Mx.", "Dr."] as const;
const EMAIL_TYPES = ["Personal", "Work", "Other"] as const;
const PHONE_TYPES = ["Cell", "Home", "Work", "Fax", "Other"] as const;
const PHONE_COUNTRY_CODES = [
  "IN (+91)",
  "US (+1)",
  "GB (+44)",
  "CA (+1)",
  "AU (+61)",
  "DE (+49)",
  "FR (+33)",
  "JP (+81)",
  "SG (+65)",
  "AE (+971)",
] as const;

function isPersonalItem(
  item: DecryptedUniversalItem,
): item is DecryptedPersonalItem {
  return (
    item.plaintext.schema === 2 &&
    (item.plaintext.type === "PERSONAL_IDENTITY" ||
      item.plaintext.type === "ADDRESS")
  );
}

function getCustomValue(
  fields: readonly CredentialCustomField[] | undefined,
  label: string,
): string {
  return fields?.find((f) => f.label === label)?.value ?? "";
}

function getPersonalSubtype(p: PersonalRecord): PersonalSubtype {
  if (p.type === "ADDRESS") return "address";
  const tagged = getCustomValue(p.custom, "_subtype");
  if (
    tagged === "name" ||
    tagged === "email" ||
    tagged === "phone" ||
    tagged === "company" ||
    tagged === "website"
  ) {
    return tagged;
  }
  if (p.firstName || p.lastName || p.displayName) return "name";
  if (p.emails.length > 0) return "email";
  if (p.phones.length > 0) return "phone";
  if (p.company || p.jobTitle) return "company";
  if (p.website) return "website";
  return "name";
}

function getPersonalSubtitle(
  p: PersonalRecord,
  subtype: PersonalSubtype,
): string {
  if (subtype === "address" && p.type === "ADDRESS") {
    return [p.streetLine1, p.city, p.postalCode].filter(Boolean).join(", ");
  }
  if (p.type !== "PERSONAL_IDENTITY") return "";
  switch (subtype) {
    case "name":
      return p.displayName ?? "";
    case "email":
      return p.emails[0] ?? "";
    case "phone":
      return p.phones[0] ?? "";
    case "company":
      return p.jobTitle ?? "";
    case "website":
      return p.website ?? "";
    default:
      return "";
  }
}

function getCopyFields(
  p: PersonalRecord,
  subtype: PersonalSubtype,
): { label: string; value: string }[] {
  if (subtype === "address" && p.type === "ADDRESS") {
    return [
      p.streetLine1 ? { label: "Copy street name", value: p.streetLine1 } : null,
      p.postalCode ? { label: "Copy ZIP code", value: p.postalCode } : null,
      p.city ? { label: "Copy city", value: p.city } : null,
    ].filter((x): x is { label: string; value: string } => x !== null);
  }
  if (p.type !== "PERSONAL_IDENTITY") return [];
  switch (subtype) {
    case "name": {
      const fullName = [p.firstName, p.middleName, p.lastName]
        .filter(Boolean)
        .join(" ");
      return fullName || p.title
        ? [{ label: "Copy name", value: fullName || p.title }]
        : [];
    }
    case "email":
      return p.emails[0] ? [{ label: "Copy email", value: p.emails[0] }] : [];
    case "phone":
      return p.phones[0] ? [{ label: "Copy phone", value: p.phones[0] }] : [];
    case "website":
      return p.website ? [{ label: "Copy website", value: p.website }] : [];
    case "company":
      return [
        p.company ? { label: "Copy company name", value: p.company } : null,
        p.jobTitle ? { label: "Copy job title", value: p.jobTitle } : null,
      ].filter((x): x is { label: string; value: string } => x !== null);
    default:
      return [];
  }
}

function SubtypeIconBadge({
  subtype,
  size = "md",
}: {
  subtype: PersonalSubtype;
  size?: "md" | "lg";
}) {
  const Icon = SUBTYPE_META[subtype].icon;
  return (
    <VaultItemIcon
      type={subtype === "address" ? "ADDRESS" : "PERSONAL_IDENTITY"}
      size={size}
      icon={
        <Icon
          className={size === "lg" ? "size-5" : "size-4"}
          aria-hidden="true"
        />
      }
    />
  );
}

export function PersonalInfoWorkspace({
  vaultItems,
  loading,
  loadError,
  initialSelectedItemId,
  onConsumedInitialSelection,
  onRefresh,
  clipboardClearSeconds,
  sessionId,
  fileAttachmentsEnabled = true,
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
  sessionId?: string | undefined;
  fileAttachmentsEnabled?: boolean;
  onShareItem?: ((itemId: string) => void) | undefined;
}) {
  const [sortBy, setSortBy] = useState<"title" | "subtype">("title");
  const [sortDirection, setSortDirection] = useState<"asc" | "desc">("asc");

  function toggleSort(column: "title" | "subtype") {
    if (sortBy === column) {
      setSortDirection((prev) => (prev === "asc" ? "desc" : "asc"));
    } else {
      setSortBy(column);
      setSortDirection("asc");
    }
  }

  const items = useMemo(() => {
    const dir = sortDirection === "asc" ? 1 : -1;
    return vaultItems
      .filter(isPersonalItem)
      .filter((item) => !item.plaintext.trashedAt)
      .sort((a, b) => {
        if (sortBy === "subtype") {
          const sa = SUBTYPE_META[getPersonalSubtype(a.plaintext)].label;
          const sb = SUBTYPE_META[getPersonalSubtype(b.plaintext)].label;
          return sa.localeCompare(sb, undefined, { sensitivity: "base" }) * dir;
        }
        return (
          a.plaintext.title.localeCompare(b.plaintext.title, undefined, {
            sensitivity: "base",
          }) * dir
        );
      });
  }, [vaultItems, sortBy, sortDirection]);

  const [editor, setEditor] = useState<{
    item: DecryptedPersonalItem | null;
    subtype: PersonalSubtype;
  }>();
  const [confirmDelete, setConfirmDelete] = useState<DecryptedPersonalItem>();
  const showActionError = useActionToast("error");
  const showActionNotice = useActionToast();
  const { busy, runAction } = useVaultAction({
    onRefresh,
    onError: showActionError,
    onNotice: showActionNotice,
    fallbackError: "Couldn’t update this item. Try again.",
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
    const match = items.find((i) => i.itemId === initialSelectedItemId);
    if (match) {
      setEditor({
        item: match,
        subtype: getPersonalSubtype(match.plaintext),
      });
      onConsumedInitialSelection?.();
    }
  }, [initialSelectedItemId, items, onConsumedInitialSelection]);

  function changeItem(
    item: DecryptedPersonalItem,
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
        ? "Item duplicated."
        : operation === "delete"
          ? "Deleted permanently."
          : item.plaintext.favorite
            ? "Removed from favorites."
            : "Added to favorites.",
    );
  }

  function handleQuickCopy(value: string) {
    void copyWithAutoClear(value, clipboardClearSeconds, false)
      .then(() => showActionNotice("Copied!"))
      .catch(() => showActionError("Couldn’t copy."));
  }

  return (
    <section
      aria-labelledby="personal-info-heading"
      className="vault-page"
    >
      <PageHeader title="Personal Info" headingId="personal-info-heading">
        <ActionPopover
          label="Add new"
          className={buttonVariants({ variant: "primary" })}
          trigger={
            <>
              <Plus aria-hidden="true" />
              <span>Add new</span>
            </>
          }
        >
          {PERSONAL_SUBTYPES.map((subtype) => {
            const meta = SUBTYPE_META[subtype];
            const Icon = meta.icon;
            return (
              <button
                key={subtype}
                type="button"
                className="pl-popover-item"
                onClick={() => setEditor({ item: null, subtype })}
              >
                <Icon className="size-4 shrink-0 text-icon-secondary" aria-hidden="true" />
                <span>{meta.menuLabel}</span>
              </button>
            );
          })}
        </ActionPopover>
      </PageHeader>

      {loadError && <StatusBanner tone="danger">{loadError}</StatusBanner>}
      {loading && !loadError && (
        <PassLumaLoader
          size="sm"
          label="Loading Personal Info…"
          className="py-16"
        />
      )}
      {!loading && items.length === 0 && (
        <EmptyState icon={VaultPersonalInfoIcon} title="No personal info yet" />
      )}
      {items.length > 0 && (
        <div className="vault-login-list">
          <div className="vault-list-columns vault-list-columns--compact vault-list-header">
            <SortableHeaderButton
              label="Item name"
              active={sortBy === "title"}
              direction={sortDirection}
              onClick={() => toggleSort("title")}
            />
            <SortableHeaderButton
              label="Subtype"
              active={sortBy === "subtype"}
              direction={sortDirection}
              className="vault-col-secondary-hide"
              onClick={() => toggleSort("subtype")}
            />
            <span className="sr-only">Copy</span>
          </div>
          <ul className="m-0 list-none p-0">
            {items.map((item) => {
              const subtype = getPersonalSubtype(item.plaintext);
              const meta = SUBTYPE_META[subtype];
              const subtitle = getPersonalSubtitle(item.plaintext, subtype);
              const copyFields = getCopyFields(item.plaintext, subtype);
              return (
                <li
                  key={item.itemId}
                  className="vault-list-columns vault-list-columns--compact vault-login-row"
                  onClick={(e) =>
                    onRowBackgroundClick(e, () => setEditor({ item, subtype }))
                  }
                >
                  <button
                    type="button"
                    className="flex min-w-0 items-center gap-3 self-stretch py-2.5 text-start bg-transparent border-0 cursor-pointer"
                    onClick={() => setEditor({ item, subtype })}
                  >
                    <SubtypeIconBadge subtype={subtype} />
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
                      {subtitle && (
                        <span className="vault-login-meta">
                          <span className="truncate">{subtitle}</span>
                        </span>
                      )}
                    </span>
                  </button>
                  <span className="vault-col-secondary-hide vault-cell-muted truncate">
                    {meta.label}
                  </span>
                  <div className="flex items-center justify-end">
                    {copyFields.length === 1 ? (
                      <Button
                        type="button"
                        size="icon"
                        variant="ghost"
                        className="text-accent-text hover:text-accent-text"
                        aria-label={copyFields[0]!.label}
                        title={copyFields[0]!.label}
                        onClick={() => handleQuickCopy(copyFields[0]!.value)}
                      >
                        <Copy className="size-4" aria-hidden="true" />
                      </Button>
                    ) : copyFields.length > 1 ? (
                      <ActionPopover
                        label={`Copy options for ${item.plaintext.title}`}
                        className={cn(
                          buttonVariants({ variant: "ghost", size: "icon" }),
                          "text-accent-text hover:text-accent-text",
                        )}
                        trigger={
                          <Copy className="size-4" aria-hidden="true" />
                        }
                      >
                        {copyFields.map((field) => (
                          <button
                            key={field.label}
                            type="button"
                            className="pl-popover-item"
                            onClick={() => handleQuickCopy(field.value)}
                          >
                            <Copy
                              className="size-4 shrink-0 text-icon-secondary"
                              aria-hidden="true"
                            />
                            <span>{field.label}</span>
                          </button>
                        ))}
                      </ActionPopover>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ul>
        </div>
      )}

      {editor && (() => {
        const liveItem = editor.item
          ? (items.find((i) => i.itemId === editor.item!.itemId) ?? editor.item)
          : null;
        return (
          <PersonalEditor
            key={liveItem?.itemId ?? `new-${editor.subtype}`}
            item={liveItem}
            subtype={editor.subtype}
            busy={busy}
            sessionId={sessionId}
            fileAttachmentsEnabled={fileAttachmentsEnabled}
            onAttachmentsChanged={onRefresh}
            {...(onShareItem ? { onShareItem } : {})}
            onClose={() => setEditor(undefined)}
            onSave={(payload, pendingFiles) => {
              const existing = liveItem;
              void runAction(
                async () => {
                  const res = await requestVault({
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
                  });
                  if (
                    "itemChanged" in res &&
                    res.editToken &&
                    pendingFiles.length > 0
                  ) {
                    await uploadPendingAttachments(
                      res.itemId,
                      res.editToken,
                      pendingFiles,
                      sessionId,
                    );
                  }
                  return res;
                },
                existing ? "Saved changes." : "Item saved.",
              );
            }}
            onDelete={() => {
              if (liveItem) setConfirmDelete(liveItem);
            }}
          />
        );
      })()}

      {confirmDelete && (
        <ModalDialog
          open
          dismissible={!busy}
          title="Delete personal info permanently?"
          description="This item will be permanently removed across synced browsers."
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

function PersonalEditor({
  item,
  subtype,
  busy,
  sessionId,
  fileAttachmentsEnabled = true,
  onAttachmentsChanged,
  onShareItem,
  onClose,
  onSave,
  onDelete,
}: {
  item: DecryptedPersonalItem | null;
  subtype: PersonalSubtype;
  busy: boolean;
  sessionId?: string | undefined;
  fileAttachmentsEnabled?: boolean;
  onAttachmentsChanged: () => Promise<void>;
  onShareItem?: ((itemId: string) => void) | undefined;
  onClose: () => void;
  onSave: (payload: TypedItemInput, pendingFiles: readonly File[]) => void;
  onDelete: () => void;
}) {
  const p = item?.plaintext;
  const meta = SUBTYPE_META[subtype];
  const [title, setTitle] = useState(p?.title ?? "");
  const [favorite, setFavorite] = useState(p?.favorite ?? false);
  const [drawerTab, setDrawerTab] = useState<"details" | "files">("details");
  const [uploadingFile, setUploadingFile] = useState(false);
  const [pendingFiles, setPendingFiles] = useState<File[]>([]);
  const attachmentInputRef = useRef<HTMLInputElement>(null);

  // Name fields
  const [nameTitle, setNameTitle] = useState(
    getCustomValue(p?.custom, "Title"),
  );
  const [firstName, setFirstName] = useState(
    p?.type === "PERSONAL_IDENTITY" ? p.firstName : "",
  );
  const [middleName, setMiddleName] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.middleName ?? "") : "",
  );
  const [lastName, setLastName] = useState(
    p?.type === "PERSONAL_IDENTITY" ? p.lastName : "",
  );
  const [defaultUsername, setDefaultUsername] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.displayName ?? "") : "",
  );
  const [dateOfBirth, setDateOfBirth] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.dateOfBirth ?? "") : "",
  );
  const [placeOfBirth, setPlaceOfBirth] = useState(
    getCustomValue(p?.custom, "Place of birth"),
  );

  // Email fields
  const [emailAddress, setEmailAddress] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.emails[0] ?? "") : "",
  );
  const [emailType, setEmailType] = useState(
    getCustomValue(p?.custom, "Email type") ||
      (p?.type === "PERSONAL_IDENTITY" && p.profileType === "business"
        ? "Work"
        : "Personal"),
  );

  // Phone fields
  const [countryCode, setCountryCode] = useState(
    getCustomValue(p?.custom, "Country code") || "IN (+91)",
  );
  const [phoneNumber, setPhoneNumber] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.phones[0] ?? "") : "",
  );
  const [phoneType, setPhoneType] = useState(
    getCustomValue(p?.custom, "Phone type") || "Cell",
  );

  // Company fields
  const [companyName, setCompanyName] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.company ?? "") : "",
  );
  const [jobTitle, setJobTitle] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.jobTitle ?? "") : "",
  );

  // Website fields
  const [websiteUrl, setWebsiteUrl] = useState(
    p?.type === "PERSONAL_IDENTITY" ? (p.website ?? "") : "",
  );

  // Address fields
  const [streetLine1, setStreetLine1] = useState(
    p?.type === "ADDRESS" ? p.streetLine1 : "",
  );
  const [city, setCity] = useState(p?.city ?? "");
  const [stateVal, setStateVal] = useState(p?.state ?? "");
  const [postalCode, setPostalCode] = useState(p?.postalCode ?? "");
  const [country, setCountry] = useState(p?.country ?? "");
  const [recipient, setRecipient] = useState(
    p?.type === "ADDRESS" ? (p.recipientName ?? "") : "",
  );
  const [building, setBuilding] = useState(
    getCustomValue(p?.custom, "Building"),
  );
  const [floor, setFloor] = useState(getCustomValue(p?.custom, "Floor"));
  const [apartment, setApartment] = useState(
    p?.type === "ADDRESS" ? (p.streetLine2 ?? "") : "",
  );
  const [doorCode, setDoorCode] = useState(
    getCustomValue(p?.custom, "Door code"),
  );
  const [addressPhone, setAddressPhone] = useState(
    p?.type === "ADDRESS" ? (p.phone ?? "") : "",
  );

  useEffect(() => {
    const next = item?.plaintext;
    setTitle(next?.title ?? "");
    setFavorite(next?.favorite ?? false);
    setNameTitle(getCustomValue(next?.custom, "Title"));
    setFirstName(next?.type === "PERSONAL_IDENTITY" ? next.firstName : "");
    setMiddleName(
      next?.type === "PERSONAL_IDENTITY" ? (next.middleName ?? "") : "",
    );
    setLastName(next?.type === "PERSONAL_IDENTITY" ? next.lastName : "");
    setDefaultUsername(
      next?.type === "PERSONAL_IDENTITY" ? (next.displayName ?? "") : "",
    );
    setDateOfBirth(
      next?.type === "PERSONAL_IDENTITY" ? (next.dateOfBirth ?? "") : "",
    );
    setPlaceOfBirth(getCustomValue(next?.custom, "Place of birth"));
    setEmailAddress(
      next?.type === "PERSONAL_IDENTITY" ? (next.emails[0] ?? "") : "",
    );
    setEmailType(
      getCustomValue(next?.custom, "Email type") ||
        (next?.type === "PERSONAL_IDENTITY" && next.profileType === "business"
          ? "Work"
          : "Personal"),
    );
    setCountryCode(getCustomValue(next?.custom, "Country code") || "IN (+91)");
    setPhoneNumber(
      next?.type === "PERSONAL_IDENTITY" ? (next.phones[0] ?? "") : "",
    );
    setPhoneType(getCustomValue(next?.custom, "Phone type") || "Cell");
    setCompanyName(
      next?.type === "PERSONAL_IDENTITY" ? (next.company ?? "") : "",
    );
    setJobTitle(
      next?.type === "PERSONAL_IDENTITY" ? (next.jobTitle ?? "") : "",
    );
    setWebsiteUrl(
      next?.type === "PERSONAL_IDENTITY" ? (next.website ?? "") : "",
    );
    setStreetLine1(next?.type === "ADDRESS" ? next.streetLine1 : "");
    setCity(next?.city ?? "");
    setStateVal(next?.state ?? "");
    setPostalCode(next?.postalCode ?? "");
    setCountry(next?.country ?? "");
    setRecipient(next?.type === "ADDRESS" ? (next.recipientName ?? "") : "");
    setBuilding(getCustomValue(next?.custom, "Building"));
    setFloor(getCustomValue(next?.custom, "Floor"));
    setApartment(next?.type === "ADDRESS" ? (next.streetLine2 ?? "") : "");
    setDoorCode(getCustomValue(next?.custom, "Door code"));
    setAddressPhone(next?.type === "ADDRESS" ? (next.phone ?? "") : "");
    setPendingFiles([]);
  }, [item]);

  const initialSubtype = p ? getPersonalSubtype(p) : subtype;
  const dirty =
    title !== (p?.title ?? "") ||
    favorite !== (p?.favorite ?? false) ||
    pendingFiles.length > 0 ||
    (initialSubtype === "name" &&
      (nameTitle !== getCustomValue(p?.custom, "Title") ||
        firstName !== (p?.type === "PERSONAL_IDENTITY" ? p.firstName : "") ||
        middleName !==
          (p?.type === "PERSONAL_IDENTITY" ? (p.middleName ?? "") : "") ||
        lastName !== (p?.type === "PERSONAL_IDENTITY" ? p.lastName : "") ||
        defaultUsername !==
          (p?.type === "PERSONAL_IDENTITY" ? (p.displayName ?? "") : "") ||
        dateOfBirth !==
          (p?.type === "PERSONAL_IDENTITY" ? (p.dateOfBirth ?? "") : "") ||
        placeOfBirth !== getCustomValue(p?.custom, "Place of birth"))) ||
    (initialSubtype === "email" &&
      (emailAddress !==
        (p?.type === "PERSONAL_IDENTITY" ? (p.emails[0] ?? "") : "") ||
        emailType !==
          (getCustomValue(p?.custom, "Email type") ||
            (p?.type === "PERSONAL_IDENTITY" && p.profileType === "business"
              ? "Work"
              : "Personal")))) ||
    (initialSubtype === "phone" &&
      (countryCode !==
        (getCustomValue(p?.custom, "Country code") || "IN (+91)") ||
        phoneNumber !==
          (p?.type === "PERSONAL_IDENTITY" ? (p.phones[0] ?? "") : "") ||
        phoneType !== (getCustomValue(p?.custom, "Phone type") || "Cell"))) ||
    (initialSubtype === "company" &&
      (companyName !==
        (p?.type === "PERSONAL_IDENTITY" ? (p.company ?? "") : "") ||
        jobTitle !==
          (p?.type === "PERSONAL_IDENTITY" ? (p.jobTitle ?? "") : ""))) ||
    (initialSubtype === "website" &&
      websiteUrl !==
        (p?.type === "PERSONAL_IDENTITY" ? (p.website ?? "") : "")) ||
    (initialSubtype === "address" &&
      (streetLine1 !== (p?.type === "ADDRESS" ? p.streetLine1 : "") ||
        city !== (p?.city ?? "") ||
        stateVal !== (p?.state ?? "") ||
        postalCode !== (p?.postalCode ?? "") ||
        country !== (p?.country ?? "") ||
        recipient !== (p?.type === "ADDRESS" ? (p.recipientName ?? "") : "") ||
        building !== getCustomValue(p?.custom, "Building") ||
        floor !== getCustomValue(p?.custom, "Floor") ||
        apartment !== (p?.type === "ADDRESS" ? (p.streetLine2 ?? "") : "") ||
        doorCode !== getCustomValue(p?.custom, "Door code") ||
        addressPhone !== (p?.type === "ADDRESS" ? (p.phone ?? "") : "")));

  const canSubmit = (() => {
    if (busy) return false;
    switch (subtype) {
      case "name":
        return Boolean(firstName.trim() && lastName.trim());
      case "email":
        return Boolean(emailAddress.trim());
      case "phone":
        return Boolean(phoneNumber.trim());
      case "company":
        return Boolean(companyName.trim());
      case "website":
        return Boolean(websiteUrl.trim());
      case "address":
        return Boolean(streetLine1.trim());
    }
  })();

  function resolveDefaultTitle(): string {
    if (title.trim()) return title.trim();
    switch (subtype) {
      case "name":
        return [firstName.trim(), lastName.trim()].filter(Boolean).join(" ");
      case "email":
        return "Email";
      case "phone":
        return phoneNumber.trim();
      case "company":
        return companyName.trim();
      case "website":
        return websiteUrl.trim();
      case "address":
        return streetLine1.trim();
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!canSubmit) return;
    const resolvedTitle = resolveDefaultTitle();
    if (!resolvedTitle) return;

    const collectionPatch = p?.collectionIds?.length
      ? { collectionIds: p.collectionIds }
      : {};

    if (subtype === "address") {
      const addressCustom: CredentialCustomField[] = [
        ...(building.trim()
          ? [{ label: "Building", value: building.trim(), hidden: false }]
          : []),
        ...(floor.trim()
          ? [{ label: "Floor", value: floor.trim(), hidden: false }]
          : []),
        ...(doorCode.trim()
          ? [{ label: "Door code", value: doorCode.trim(), hidden: false }]
          : []),
      ];
      onSave(
        {
          type: "ADDRESS",
          title: resolvedTitle,
          notes: p?.notes ?? "",
          favorite,
          custom: addressCustom,
          ...collectionPatch,
          addressType: p?.type === "ADDRESS" ? p.addressType : "residential",
          ...(recipient.trim() ? { recipientName: recipient.trim() } : {}),
          streetLine1: streetLine1.trim(),
          ...(apartment.trim() ? { streetLine2: apartment.trim() } : {}),
          ...(city.trim() ? { city: city.trim() } : {}),
          ...(stateVal.trim() ? { state: stateVal.trim() } : {}),
          ...(postalCode.trim() ? { postalCode: postalCode.trim() } : {}),
          ...(country.trim() ? { country: country.trim() } : {}),
          ...(addressPhone.trim() ? { phone: addressPhone.trim() } : {}),
        },
        pendingFiles,
      );
      return;
    }

    const identityCustom: CredentialCustomField[] = [
      { label: "_subtype", value: subtype, hidden: false },
      ...(subtype === "name" && nameTitle
        ? [{ label: "Title", value: nameTitle, hidden: false }]
        : []),
      ...(subtype === "name" && placeOfBirth.trim()
        ? [{ label: "Place of birth", value: placeOfBirth.trim(), hidden: false }]
        : []),
      ...(subtype === "email"
        ? [{ label: "Email type", value: emailType, hidden: false }]
        : []),
      ...(subtype === "phone"
        ? [
            { label: "Country code", value: countryCode, hidden: false },
            { label: "Phone type", value: phoneType, hidden: false },
          ]
        : []),
    ];

    const profileType: PersonalProfileType =
      subtype === "company" ||
      (subtype === "email" && emailType === "Work") ||
      (subtype === "phone" && phoneType === "Work")
        ? "business"
        : "personal";

    onSave(
      {
        type: "PERSONAL_IDENTITY",
        profileType,
        title: resolvedTitle,
        notes: p?.notes ?? "",
        favorite,
        custom: identityCustom,
        ...collectionPatch,
        firstName: subtype === "name" ? firstName.trim() : "",
        ...(subtype === "name" && middleName.trim()
          ? { middleName: middleName.trim() }
          : {}),
        lastName: subtype === "name" ? lastName.trim() : "",
        ...(subtype === "name" && defaultUsername.trim()
          ? { displayName: defaultUsername.trim() }
          : {}),
        ...(subtype === "name" && dateOfBirth
          ? { dateOfBirth }
          : {}),
        emails:
          subtype === "email" && emailAddress.trim()
            ? [emailAddress.trim()]
            : [],
        phones:
          subtype === "phone" && phoneNumber.trim()
            ? [phoneNumber.trim()]
            : [],
        ...(subtype === "company" && companyName.trim()
          ? { company: companyName.trim() }
          : {}),
        ...(subtype === "company" && jobTitle.trim()
          ? { jobTitle: jobTitle.trim() }
          : {}),
        ...(subtype === "website" && websiteUrl.trim()
          ? { website: websiteUrl.trim() }
          : {}),
      },
      pendingFiles,
    );
  }

  return (
    <VaultDrawer
      icon={<SubtypeIconBadge subtype={subtype} size="lg" />}
      title={item ? item.plaintext.title : meta.addTitle}
      description={item ? meta.headerSubtitle : undefined}
      dismissible={!busy}
      hasUnsavedChanges={dirty}
      onClose={onClose}
    >
      {item && fileAttachmentsEnabled && (
        <VaultDrawerTabs
          activeTab={drawerTab}
          detailsLabel="Item details"
          attachmentCount={
            (item.plaintext.attachments?.length ?? 0) + pendingFiles.length
          }
          onChange={setDrawerTab}
        />
      )}
      <form
        onSubmit={submit}
        className="vault-login-form"
        autoComplete="off"
      >
        <section className="vault-login-form-body vault-drawer-body">
          {drawerTab === "files" && item && fileAttachmentsEnabled ? (
            <ItemAttachmentsSection
              itemId={item.itemId}
              editToken={item.editToken}
              attachments={item.plaintext.attachments}
              pendingFiles={pendingFiles}
              onAddPendingFile={(file) =>
                setPendingFiles((prev) => [...prev, file])
              }
              onRemovePendingFile={(idx) =>
                setPendingFiles((prev) => prev.filter((_, i) => i !== idx))
              }
              sessionId={sessionId}
              disabled={busy}
              fileInputRef={attachmentInputRef}
              onUploadingChange={setUploadingFile}
              onChanged={onAttachmentsChanged}
            />
          ) : (
            <>
              {subtype === "name" && (
                <VaultDrawerSection title="Identity details">
                  <FloatingLabelSelect
                    id="pi-name-title"
                    label="Title"
                    disabled={busy}
                    value={nameTitle}
                    onChange={(e) => setNameTitle(e.target.value)}
                  >
                    {NAME_TITLES.map((t) => (
                      <option key={t || "none"} value={t}>
                        {t || "None"}
                      </option>
                    ))}
                  </FloatingLabelSelect>
                  <FloatingLabelInput
                    id="pi-first"
                    label="First name"
                    required
                    disabled={busy}
                    value={firstName}
                    onChange={(e) => setFirstName(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-middle"
                    label="Middle name"
                    disabled={busy}
                    value={middleName}
                    onChange={(e) => setMiddleName(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-last"
                    label="Last name"
                    required
                    disabled={busy}
                    value={lastName}
                    onChange={(e) => setLastName(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-default-username"
                    label="Default username"
                    disabled={busy}
                    value={defaultUsername}
                    onChange={(e) => setDefaultUsername(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-dob"
                    label="Date of birth"
                    type="date"
                    disabled={busy}
                    value={dateOfBirth}
                    onChange={(e) => setDateOfBirth(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-birth-place"
                    label="Place of birth"
                    disabled={busy}
                    value={placeOfBirth}
                    onChange={(e) => setPlaceOfBirth(e.target.value)}
                  />
                </VaultDrawerSection>
              )}

              {subtype === "email" && (
                <VaultDrawerSection title="Email details">
                  <FloatingLabelInput
                    id="pi-email"
                    label="Email address"
                    type="email"
                    required
                    disabled={busy}
                    value={emailAddress}
                    onChange={(e) => setEmailAddress(e.target.value)}
                  />
                  <FloatingLabelSelect
                    id="pi-email-type"
                    label="Type"
                    disabled={busy}
                    value={emailType}
                    onChange={(e) => setEmailType(e.target.value)}
                  >
                    {EMAIL_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </FloatingLabelSelect>
                </VaultDrawerSection>
              )}

              {subtype === "phone" && (
                <VaultDrawerSection title="Phone details">
                  <div className="grid gap-2 sm:grid-cols-[10rem_1fr]">
                    <FloatingLabelSelect
                      id="pi-phone-country"
                      label="Country code"
                      disabled={busy}
                      value={countryCode}
                      onChange={(e) => setCountryCode(e.target.value)}
                    >
                      {PHONE_COUNTRY_CODES.map((c) => (
                        <option key={c} value={c}>
                          {c}
                        </option>
                      ))}
                    </FloatingLabelSelect>
                    <FloatingLabelInput
                      id="pi-phone-number"
                      label="Phone number"
                      type="tel"
                      required
                      disabled={busy}
                      value={phoneNumber}
                      onChange={(e) => setPhoneNumber(e.target.value)}
                    />
                  </div>
                  <FloatingLabelSelect
                    id="pi-phone-type"
                    label="Type"
                    disabled={busy}
                    value={phoneType}
                    onChange={(e) => setPhoneType(e.target.value)}
                  >
                    {PHONE_TYPES.map((t) => (
                      <option key={t} value={t}>
                        {t}
                      </option>
                    ))}
                  </FloatingLabelSelect>
                </VaultDrawerSection>
              )}

              {subtype === "address" && (
                <VaultDrawerSection title="Address details">
                  <FloatingLabelInput
                    id="addr-street"
                    label="Street name"
                    required
                    disabled={busy}
                    value={streetLine1}
                    onChange={(e) => setStreetLine1(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-city"
                    label="City"
                    disabled={busy}
                    value={city}
                    onChange={(e) => setCity(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-state"
                    label="State"
                    disabled={busy}
                    value={stateVal}
                    onChange={(e) => setStateVal(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-postal"
                    label="ZIP code"
                    type="text"
                    spellCheck={false}
                    disabled={busy}
                    value={postalCode}
                    onChange={(e) => setPostalCode(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-country"
                    label="Country"
                    disabled={busy}
                    value={country}
                    onChange={(e) => setCountry(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="addr-recipient"
                    label="Recipient"
                    disabled={busy}
                    value={recipient}
                    onChange={(e) => setRecipient(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="addr-building"
                    label="Building"
                    disabled={busy}
                    value={building}
                    onChange={(e) => setBuilding(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="addr-floor"
                    label="Floor"
                    disabled={busy}
                    value={floor}
                    onChange={(e) => setFloor(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="addr-apartment"
                    label="Apartment"
                    disabled={busy}
                    value={apartment}
                    onChange={(e) => setApartment(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="addr-door-code"
                    label="Door code"
                    disabled={busy}
                    value={doorCode}
                    onChange={(e) => setDoorCode(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="addr-phone"
                    label="Phone number"
                    type="tel"
                    disabled={busy}
                    value={addressPhone}
                    onChange={(e) => setAddressPhone(e.target.value)}
                  />
                </VaultDrawerSection>
              )}

              {subtype === "company" && (
                <VaultDrawerSection title="Company details">
                  <FloatingLabelInput
                    id="pi-company"
                    label="Company name"
                    required
                    disabled={busy}
                    value={companyName}
                    onChange={(e) => setCompanyName(e.target.value)}
                  />
                  <FloatingLabelInput
                    id="pi-job"
                    label="Job title"
                    disabled={busy}
                    value={jobTitle}
                    onChange={(e) => setJobTitle(e.target.value)}
                  />
                </VaultDrawerSection>
              )}

              {subtype === "website" && (
                <VaultDrawerSection title="Website details">
                  <FloatingLabelInput
                    id="pi-web"
                    label="Website URL"
                    type="url"
                    required
                    spellCheck={false}
                    disabled={busy}
                    value={websiteUrl}
                    onChange={(e) => setWebsiteUrl(e.target.value)}
                  />
                </VaultDrawerSection>
              )}

              <VaultDrawerSection title="Item organization">
                <FloatingLabelInput
                  id="pi-item-name"
                  label="Item name"
                  disabled={busy}
                  value={title}
                  onChange={(e) => setTitle(e.target.value)}
                />
              </VaultDrawerSection>
            </>
          )}
        </section>
        <footer className="vault-detail-footer">
          {drawerTab === "files" && item && fileAttachmentsEnabled ? (
            <>
              <Button
                type="button"
                variant="secondary"
                className="mr-auto"
                disabled={busy || uploadingFile}
                onClick={() => attachmentInputRef.current?.click()}
              >
                <Paperclip className="size-4" aria-hidden="true" />
                {uploadingFile ? "Encrypting…" : "Attach file"}
              </Button>
              {dirty && (
                <Button
                  type="submit"
                  variant="primary"
                  disabled={!canSubmit}
                >
                  {busy ? "Saving…" : "Save"}
                </Button>
              )}
              <Button
                type="button"
                variant="neutral"
                disabled={busy}
                onClick={onClose}
              >
                {dirty ? "Cancel" : "Close"}
              </Button>
            </>
          ) : (
            <>
              <div className="mr-auto flex items-center gap-1">
                {item && (
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className="text-danger-text hover:text-danger-text"
                    aria-label="Delete item"
                    title="Delete item"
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
                <Button
                  type="submit"
                  variant="primary"
                  disabled={!canSubmit}
                >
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
            </>
          )}
        </footer>
      </form>
    </VaultDrawer>
  );
}
