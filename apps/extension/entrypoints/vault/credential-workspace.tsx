import { useActionToast } from "../../components/action-toast";
import { VaultDrawer, VaultDrawerSection } from "./vault-drawer";
import { useLiveTotp } from "../../components/use-live-totp";
import { requestVault } from "../../lib/vault-messages";
import { PasswordHistoryView } from "./password-history-view";
import {
  DEFAULT_INLINE_GENERATOR_OPTIONS,
  LoginInlinePasswordGenerator,
  createInlinePassword,
} from "./login-password-generator";
import { useEffect, useMemo, useRef, useState } from "react";
import { useForm } from "react-hook-form";
import { zodResolver } from "@hookform/resolvers/zod";
import { z } from "zod";
import {
  ArrowLeft,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  CircleAlert,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  History,
  Lock,
  MessageSquareMore,
  MoreHorizontal,
  Pencil,
  Plus,
  RefreshCw,
  Star,
  Trash2,
  UserPlus,
  X,
} from "lucide-react";
import {
  CREDENTIAL_LIMITS,
  buildVaultSearchIndex,
  credentialFormSchema,
  credentialLoginIdentifier,
  evaluatePasswordStrength,
  filterAndSortVaultItems,
  parseUrlInfo,
  type CredentialFormValues,
  type PasswordGeneratorOptions,
  type PasswordHealthReport,
  type VaultFilterOption,
  type VaultSortDirection,
} from "@passluma/vault-core";
import {
  ActionPopover,
  Button,
  EmptyState,
  Checkbox,
  FieldError,
  FloatingLabelInput,
  FloatingLabelTextarea,
  ModalDialog,
  PageHeader,
  SecureInput,
  StatusBanner,
  VaultCollectionIcon,
  VaultImportIcon,
  VaultItemIcon,
  VaultLockIcon,
  VaultSharingIcon,
  buttonVariants,
  cn,
} from "@passluma/ui";
import { diffChangedFields, formatRelativeTime } from "../../lib/item-history";
import { copyWithAutoClear } from "../../lib/preferences";
import { useVaultUiStore } from "../../lib/vault-ui-store";
import type {
  DecryptedCollection,
  DecryptedVaultItem,
  VaultRecordInput,
} from "../../lib/vault-messages";
import {
  CollectionPicker,
  CustomFieldsEditor,
  onRowBackgroundClick,
} from "./vault-shared";
import { LoginsImportView } from "./logins-import";

const loginEditorSchema = credentialFormSchema
  .extend({
    title: z
      .string()
      .trim()
      .max(
        CREDENTIAL_LIMITS.titleMax,
        `Name must be at most ${CREDENTIAL_LIMITS.titleMax} characters.`,
      ),
    custom: z
      .array(
        z.object({
          label: z
            .string()
            .trim()
            .min(1, "Field label is required.")
            .max(
              CREDENTIAL_LIMITS.customLabelMax,
              `Label must be at most ${CREDENTIAL_LIMITS.customLabelMax} characters.`,
            )
            .refine((value) => !value.startsWith("_"), {
              message: "Field label cannot start with an underscore.",
            }),
          value: z
            .string()
            .max(
              CREDENTIAL_LIMITS.customValueMax,
              `Value must be at most ${CREDENTIAL_LIMITS.customValueMax} characters.`,
            ),
          hidden: z.boolean().optional(),
        }),
      )
      .max(
        CREDENTIAL_LIMITS.customMaxFields,
        `At most ${CREDENTIAL_LIMITS.customMaxFields} custom fields are allowed.`,
      ),
  })
  .refine(
    ({ title, url, additionalUrls }) =>
      Boolean(title || url || additionalUrls?.some(Boolean)),
    {
      path: ["title"],
      message: "Enter a login name or a website.",
    },
  );

function loginDefaults(
  editingItem?: DecryptedVaultItem,
  initialPassword = "",
  initialLogin?: { url: string; title: string },
): CredentialFormValues {
  const item = editingItem?.plaintext;
  return {
    title: item?.title ?? initialLogin?.title ?? "",
    url: item?.url ?? initialLogin?.url ?? "",
    username: item?.username ?? "",
    email: item?.email ?? "",
    alternateUsername: item?.alternateUsername ?? "",
    password: item?.password ?? initialPassword,
    notes: item?.notes ?? "",
    favorite: item?.favorite ?? false,
    custom:
      item?.custom
        .filter((field) => !field.label.startsWith("_"))
        .map((field) => ({
          ...field,
          hidden: field.hidden ?? false,
        })) ?? [],
    additionalUrls: item?.additionalUrls ?? [],
    onlyAutofillAddedWebsites: item?.onlyAutofillAddedWebsites ?? false,
    collections: item?.collections ?? [],
    totp: item?.totp ?? "",
  };
}

function sameStringSet(a: readonly string[] = [], b: readonly string[] = []) {
  if (a.length !== b.length) return false;
  const setA = new Set(a);
  return b.every((entry) => setA.has(entry));
}

function CredentialFormPane({
  isCreating,
  editingItem,
  vaultCollections = [],
  legacyCollections = [],
  busy,
  initialPassword,
  initialLogin,

  onSave,
  onClose,
  onDelete,
  onRestored,
  onAttachmentsChanged,
  onShareItem,
  onOpenPasswordHealth,
  compromised,
  weak,
  reused,
  reusedOtherCount = 0,
  clipboardClearSeconds,
}: {
  isCreating: boolean;
  editingItem: DecryptedVaultItem | undefined;
  vaultCollections?: readonly DecryptedCollection[];
  legacyCollections?: readonly string[];
  busy: boolean;
  initialPassword?: string | undefined;
  initialLogin?: { url: string; title: string } | undefined;

  onSave: (
    itemId: string | undefined,
    plaintext: VaultRecordInput,
    editToken?: string,
  ) => Promise<void>;
  onClose: () => void;
  onDelete: (item: DecryptedVaultItem) => void;
  onRestored: () => void;
  onAttachmentsChanged?: () => Promise<void> | void;
  onShareItem?: ((itemId: string) => void) | undefined;
  onOpenPasswordHealth?:
    | ((filter?: "all" | "compromised" | "reused") => void)
    | undefined;
  compromised: boolean;
  weak: boolean;
  reused: boolean;
  reusedOtherCount?: number;
  clipboardClearSeconds: number;
}) {
  const [drawerView, setDrawerView] = useState<"details" | "linked-websites">(
    "details",
  );
  const [passwordVisible, setPasswordVisible] = useState(false);
  const [passwordFocused, setPasswordFocused] = useState(false);
  const [showGenerator, setShowGenerator] = useState(false);
  const [generatorOptions, setGeneratorOptions] =
    useState<PasswordGeneratorOptions>(DEFAULT_INLINE_GENERATOR_OPTIONS);
  const [generatorPassphrase, setGeneratorPassphrase] = useState(false);
  const [showChangePasswordModal, setShowChangePasswordModal] = useState(false);
  const [showTotpSetup, setShowTotpSetup] = useState(false);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const [togglingFavorite, setTogglingFavorite] = useState(false);
  const showCopyToast = useActionToast();
  const [item, setItem] = useState(editingItem);
  const [selectedCollectionIds, setSelectedCollectionIds] = useState<string[]>(
    editingItem?.plaintext.collectionIds ?? [],
  );
  const [selectedLegacyCollections, setSelectedLegacyCollections] = useState<
    string[]
  >(editingItem?.plaintext.collections ?? []);
  const [linkedDrafts, setLinkedDrafts] = useState<string[]>(() =>
    editingItem?.plaintext.additionalUrls?.length
      ? [...editingItem.plaintext.additionalUrls]
      : [""],
  );
  const {
    register,
    handleSubmit,
    getValues,
    reset,
    watch,
    setValue,
    formState: { errors, isDirty },
  } = useForm<CredentialFormValues>({
    resolver: zodResolver(loginEditorSchema),
    defaultValues: loginDefaults(item, initialPassword, initialLogin),
  });

  const collectionsDirty =
    !sameStringSet(
      selectedCollectionIds,
      item?.plaintext.collectionIds ?? [],
    ) ||
    !sameStringSet(
      selectedLegacyCollections,
      item?.plaintext.collections ?? [],
    );
  const formDirty = isDirty || collectionsDirty;
  const rawNewRevision =
    !isCreating && editingItem?.editToken !== item?.editToken;
  const usageOnlyChange = Boolean(
    rawNewRevision &&
      item &&
      editingItem &&
      editingItem.itemId === item.itemId &&
      editingItem.plaintext.updatedAt === item.plaintext.updatedAt &&
      diffChangedFields(item.plaintext, editingItem.plaintext).length === 0,
  );
  const hasNewRevision = rawNewRevision && !usageOnlyChange;
  const staleDraft = formDirty && hasNewRevision;
  useEffect(() => {
    if (!usageOnlyChange || !editingItem) return;
    setItem(editingItem);
  }, [editingItem, usageOnlyChange]);
  useEffect(() => {
    if (busy || formDirty || !hasNewRevision) return;
    setItem(editingItem);
    setSelectedCollectionIds(editingItem?.plaintext.collectionIds ?? []);
    setSelectedLegacyCollections(editingItem?.plaintext.collections ?? []);
    setLinkedDrafts(
      editingItem?.plaintext.additionalUrls?.length
        ? [...editingItem.plaintext.additionalUrls]
        : [""],
    );
    reset(loginDefaults(editingItem));
    setShowGenerator(false);
    setPasswordVisible(false);
  }, [busy, editingItem, formDirty, hasNewRevision, reset]);
  const contentRevisionKey = item
    ? `${item.itemId}:${item.plaintext.updatedAt}`
    : "new";

  const watchedPassword = watch("password");
  const watchedFavorite = Boolean(watch("favorite"));
  const watchedTotp = watch("totp") ?? "";
  const watchedCustom = watch("custom") ?? [];
  const watchedAdditionalUrls = watch("additionalUrls") ?? [];
  const internalCustomFields = useMemo(
    () =>
      (item?.plaintext.custom ?? []).filter((field) =>
        field.label.startsWith("_"),
      ),
    [item],
  );
  const maxUserCustomFields = Math.max(
    0,
    CREDENTIAL_LIMITS.customMaxFields - internalCustomFields.length,
  );
  const primaryWebsite = parseUrlInfo(watch("url"));
  const linkedCount = watchedAdditionalUrls.filter((u) => u.trim()).length;
  const canSave =
    formDirty || Boolean(isCreating && (initialPassword || initialLogin));
  const showFields = isCreating || Boolean(item);

  // PERF-16: Debounce synchronous zxcvbn password-strength scoring while typing.
  const [debouncedStrengthPassword, setDebouncedStrengthPassword] =
    useState(watchedPassword);
  useEffect(() => {
    if (!watchedPassword) {
      setDebouncedStrengthPassword("");
      return;
    }
    const timer = setTimeout(() => {
      setDebouncedStrengthPassword(watchedPassword);
    }, 120);
    return () => clearTimeout(timer);
  }, [watchedPassword]);

  const strengthResult = useMemo(
    () => evaluatePasswordStrength(debouncedStrengthPassword, "credential"),
    [debouncedStrengthPassword],
  );
  const unchangedSavedPassword = Boolean(
    item && watchedPassword === item.plaintext.password,
  );
  const isCompromisedPassword = Boolean(
    watchedPassword && unchangedSavedPassword && compromised,
  );
  const isWeakPassword = Boolean(
    watchedPassword &&
      ((unchangedSavedPassword && weak) || strengthResult.score <= 1),
  );
  const showHealthBanner = Boolean(
    item &&
      (compromised || weak || reused) &&
      (!watchedPassword ||
        unchangedSavedPassword ||
        strengthResult.score <= 1),
  );

  function requestClose() {
    if (busy) return;
    if (formDirty) setConfirmDiscard(true);
    else onClose();
  }

  function applyGeneratedPassword(
    nextOptions = generatorOptions,
    nextPassphrase = generatorPassphrase,
  ) {
    const pw = createInlinePassword(nextOptions, nextPassphrase);
    setValue("password", pw, { shouldDirty: true, shouldValidate: true });
    setPasswordVisible(true);
    void requestVault({ action: "password-history", generated: pw }).catch(
      () => {},
    );
  }

  function openInlineGenerator() {
    setShowGenerator(true);
    applyGeneratedPassword(generatorOptions, generatorPassphrase);
  }

  function handleChangePasswordAction() {
    if (showGenerator) {
      applyGeneratedPassword();
      return;
    }
    if (item && primaryWebsite.safeHref) {
      setShowChangePasswordModal(true);
      return;
    }
    openInlineGenerator();
  }

  function updateLinkedDrafts(next: string[]) {
    const normalized = next.length > 0 ? next : [""];
    setLinkedDrafts(normalized);
    const cleaned = normalized.map((entry) => entry.trim()).filter(Boolean);
    setValue("additionalUrls", cleaned, {
      shouldDirty: true,
      shouldValidate: true,
    });
  }

  function openLinkedWebsites() {
    const current = getValues("additionalUrls") ?? [];
    setLinkedDrafts(current.length > 0 ? [...current] : [""]);
    setDrawerView("linked-websites");
  }

  async function handleToggleFavorite() {
    if (busy || togglingFavorite || hasNewRevision) return;
    const nextFavorite = !watchedFavorite;
    if (!item || formDirty) {
      setValue("favorite", nextFavorite, { shouldDirty: true });
      return;
    }
    setTogglingFavorite(true);
    try {
      const res = await requestVault({
        action: "change-vault-item",
        itemId: item.itemId,
        editToken: editingItem?.editToken ?? item.editToken,
        operation: "toggle-favorite",
      });
      if ("error" in res) {
        showCopyToast(res.error, "error");
        return;
      }
      await (onAttachmentsChanged ? onAttachmentsChanged() : onRestored());
      showCopyToast(
        nextFavorite ? "Added to favorites." : "Removed from favorites.",
      );
    } catch {
      showCopyToast("Couldn’t update favorite.", "error");
    } finally {
      setTogglingFavorite(false);
    }
  }

  async function copyValue(
    value: string,
    isSecret = false,
    usageEvent?: "copy_password" | "copy_username",
  ) {
    if (hasNewRevision || !value) return;
    try {
      await copyWithAutoClear(value, clipboardClearSeconds, isSecret);
      if (item && usageEvent) {
        void requestVault({
          action: "record-item-usage",
          itemId: item.itemId,
          event: usageEvent,
        }).catch(() => {});
      }
      showCopyToast("Copied to clipboard.");
    } catch {
      showCopyToast("Couldn’t copy to the clipboard.", "error");
    }
  }

  async function onSubmit(values: CredentialFormValues) {
    if (!canSave || busy || hasNewRevision) return;
    const websites = [
      ...new Set(
        [values.url, ...(values.additionalUrls ?? [])]
          .map((website) => parseUrlInfo(website).safeHref)
          .filter((website): website is string => Boolean(website)),
      ),
    ];
    const [url = "", ...additionalUrls] = websites;
    const collections = [...new Set(selectedLegacyCollections.filter(Boolean))];
    const collectionIds = [...new Set(selectedCollectionIds.filter(Boolean))];
    await onSave(
      item?.itemId,
      {
        title:
          values.title ||
          parseUrlInfo(url).displayLabel.slice(0, CREDENTIAL_LIMITS.titleMax),
        url,
        username: values.username,
        ...(values.email ? { email: values.email } : {}),
        ...(values.alternateUsername
          ? { alternateUsername: values.alternateUsername }
          : {}),
        ...(additionalUrls.length ? { additionalUrls } : {}),
        ...(values.onlyAutofillAddedWebsites
          ? { onlyAutofillAddedWebsites: true }
          : {}),
        ...(collections.length ? { collections } : {}),
        ...(collectionIds.length ? { collectionIds } : {}),
        ...(item?.plaintext.createdAt
          ? { createdAt: item.plaintext.createdAt }
          : {}),
        ...(values.totp ? { totp: values.totp } : {}),
        password: values.password,
        notes: values.notes,
        favorite: values.favorite,
        custom: [
          ...internalCustomFields,
          ...values.custom
            .filter((field) => field.label.trim().length > 0 || field.value)
            .map((field) => ({
              label: field.label.trim(),
              value: field.value,
              hidden: Boolean(field.hidden),
            })),
        ].slice(0, CREDENTIAL_LIMITS.customMaxFields),
      },
      item?.editToken,
    );
  }

  const passwordRegister = register("password");
  const canAddAnotherLinked =
    linkedDrafts.length < 20 &&
    Boolean(linkedDrafts[linkedDrafts.length - 1]?.trim());

  const strengthVisual = (() => {
    if (showGenerator) return null;
    if (!watchedPassword) {
      if (!passwordFocused) return null;
      return {
        percent: 0,
        barClass: "bg-border",
        textClass: "text-muted",
        text: "Generate or type a password",
      };
    }
    if (isCompromisedPassword) {
      return {
        percent: 25,
        barClass: "bg-danger-text",
        textClass: "text-danger-text",
        text: "Compromised. Change this password.",
      };
    }
    if (isWeakPassword) {
      const label =
        strengthResult.score === 0
          ? "Very weak password. Risk of unauthorized access."
          : "Weak password. Risk of unauthorized access.";
      return {
        percent: strengthResult.score === 0 ? 22 : 36,
        barClass: "bg-danger-text",
        textClass: "text-danger-text",
        text: label,
      };
    }
    if (strengthResult.score === 2) {
      return {
        percent: 60,
        barClass: "bg-warning-text",
        textClass: "text-warning-text",
        text: "Fair password",
      };
    }
    if (strengthResult.score === 3) {
      return {
        percent: 82,
        barClass: "bg-success-text",
        textClass: "text-success-text",
        text: "Strong password",
      };
    }
    return {
      percent: 100,
      barClass: "bg-success-text",
      textClass: "text-success-text",
      text: "Strong password",
    };
  })();

  return (
    <>
      <VaultDrawer
        title={
          item?.plaintext.title ?? (isCreating ? "Add login" : "Login details")
        }
        icon={
          item ? (
            <VaultItemIcon
              type="LOGIN"
              title={item.plaintext.title}
              url={item.plaintext.url}
              size="lg"
            />
          ) : (
            <VaultItemIcon
              type="LOGIN"
              size="lg"
              icon={<VaultLockIcon className="size-5" aria-hidden="true" />}
            />
          )
        }
        dismissible={!busy && !confirmDiscard && !showChangePasswordModal}
        dismissOnBackdrop
        initialFocusId={isCreating ? "cred-email" : undefined}
        onClose={
          drawerView === "linked-websites"
            ? () => setDrawerView("details")
            : requestClose
        }
      >
        {drawerView === "linked-websites" ? (
          <div className="vault-login-form">
            <div className="vault-login-form-body vault-drawer-body">
              <div>
                <button
                  type="button"
                  className="vault-linked-back"
                  onClick={() => setDrawerView("details")}
                >
                  <ArrowLeft className="size-4" aria-hidden="true" />
                  <span>Linked websites</span>
                </button>
              </div>

              <VaultDrawerSection title="Primary">
                <p className="m-0 -mt-1.5 text-xs text-muted">
                  Edit this website in the login details.
                </p>
                <div className="vault-linked-primary-row">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <Lock
                      className="size-4 shrink-0 text-icon-secondary"
                      aria-hidden="true"
                    />
                    <span className="truncate text-sm text-fg">
                      {primaryWebsite.displayLabel || "No website set"}
                    </span>
                  </div>
                  {primaryWebsite.safeHref && (
                    <a
                      className="pl-field-action"
                      href={primaryWebsite.safeHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      aria-label={`Open ${primaryWebsite.displayLabel}`}
                    >
                      <ExternalLink aria-hidden="true" />
                    </a>
                  )}
                </div>
              </VaultDrawerSection>

              <VaultDrawerSection title="Added by you">
                <div className="space-y-2.5">
                  {linkedDrafts.map((entry, index) => {
                    const trimmed = entry.trim();
                    const invalid =
                      Boolean(trimmed) && !parseUrlInfo(trimmed).safeHref;
                    return (
                      <div key={index} className="space-y-1">
                        <div className="vault-linked-input-row">
                          <input
                            type="text"
                            inputMode="url"
                            aria-label={`Linked website ${index + 1}`}
                            placeholder="example.com"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            maxLength={2048}
                            disabled={busy}
                            aria-invalid={invalid}
                            value={entry}
                            onChange={(event) => {
                              const next = [...linkedDrafts];
                              next[index] = event.currentTarget.value;
                              updateLinkedDrafts(next);
                            }}
                            className="pl-field"
                          />
                          <button
                            type="button"
                            className="pl-field-action"
                            aria-label={`Remove linked website ${index + 1}`}
                            disabled={
                              busy ||
                              (linkedDrafts.length === 1 && !trimmed)
                            }
                            onClick={() => {
                              const next = linkedDrafts.filter(
                                (_, i) => i !== index,
                              );
                              updateLinkedDrafts(next);
                            }}
                          >
                            <Trash2 aria-hidden="true" />
                          </button>
                        </div>
                        {invalid && (
                          <FieldError>Enter a valid website URL.</FieldError>
                        )}
                      </div>
                    );
                  })}
                  {errors.additionalUrls && (
                    <FieldError>
                      Enter up to 20 valid website URLs.
                    </FieldError>
                  )}
                  <div className="flex justify-end pt-1">
                    <button
                      type="button"
                      className="vault-drawer-link"
                      disabled={busy || !canAddAnotherLinked}
                      onClick={() => setLinkedDrafts([...linkedDrafts, ""])}
                    >
                      <span>Add another website</span>
                      <ArrowRight className="size-4" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              </VaultDrawerSection>

              <VaultDrawerSection title="Preferences">
                <label className="flex cursor-pointer items-start gap-2.5 text-sm text-fg">
                  <input
                    type="checkbox"
                    disabled={busy}
                    className="mt-0.5 size-4 shrink-0 rounded border-border-interactive accent-primary"
                    {...register("onlyAutofillAddedWebsites")}
                  />
                  <span className="leading-snug">
                    Only autofill on websites added by me
                    <span className="mt-0.5 block text-xs text-muted">
                      Turns off automatic matching for subdomains and linked
                      brand domains.
                    </span>
                  </span>
                </label>
              </VaultDrawerSection>
            </div>
            <footer className="vault-detail-footer">
              <Button
                type="button"
                variant="neutral"
                onClick={() => setDrawerView("details")}
              >
                Close
              </Button>
            </footer>
          </div>
        ) : (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (canSave && !busy) void handleSubmit(onSubmit)(event);
            }}
            className="vault-login-form"
            noValidate
          >
            <div className="vault-login-form-body vault-drawer-body">
              {staleDraft && (
                <StatusBanner tone="warning">
                  {editingItem
                    ? "This login changed while you were editing. Close and reopen it to start from the latest version."
                    : "This login was removed while you were editing. Your changes can’t be saved."}
                </StatusBanner>
              )}
              {!showFields && (
                <p className="text-sm text-muted">This login is unavailable.</p>
              )}
              {showFields && (
                <>
                  {showHealthBanner && (
                    <div
                      className="vault-health-banner"
                      data-tone={isCompromisedPassword ? "danger" : "warning"}
                      role="region"
                      aria-label="Password security alert"
                    >
                      <div className="vault-health-banner-head">
                        <CircleAlert
                          className="size-4 shrink-0 mt-0.5"
                          aria-hidden="true"
                        />
                        <div className="min-w-0 flex-1">
                          <p className="vault-health-banner-title">
                            {isCompromisedPassword
                              ? "Your password was found on the dark web"
                              : weak && reused
                                ? "This account has a weak and reused password"
                                : weak
                                  ? "This account has a weak password"
                                  : "This account has a reused password"}
                          </p>
                          <p className="vault-health-banner-desc">
                            {isCompromisedPassword ? (
                              "Update your password immediately to prevent unauthorized access to this account."
                            ) : reused ? (
                              reusedOtherCount > 0 ? (
                                <>
                                  This password is{" "}
                                  {weak ? "weak and reused" : "reused"} on{" "}
                                  <strong>
                                    {reusedOtherCount}{" "}
                                    {reusedOtherCount === 1
                                      ? "other account"
                                      : "other accounts"}
                                  </strong>
                                  . To be safe, let’s change it now.
                                </>
                              ) : (
                                `This password is ${weak ? "weak and reused" : "reused"} on other accounts. To be safe, let’s change it now.`
                              )
                            ) : (
                              "This password is easy to guess. To be safe, let’s change it now."
                            )}
                          </p>
                        </div>
                      </div>
                      <div className="vault-health-banner-actions">
                        {onOpenPasswordHealth && (
                          <button
                            type="button"
                            className="vault-health-banner-btn-secondary"
                            disabled={busy}
                            onClick={() =>
                              onOpenPasswordHealth(
                                isCompromisedPassword
                                  ? "compromised"
                                  : reused && !weak
                                    ? "reused"
                                    : "all",
                              )
                            }
                          >
                            {isCompromisedPassword
                              ? "View all compromised passwords"
                              : reused && !weak
                                ? "View all reused passwords"
                                : "View password health"}
                          </button>
                        )}
                        <button
                          type="button"
                          className="vault-health-banner-btn-primary"
                          disabled={busy}
                          onClick={handleChangePasswordAction}
                        >
                          Change this password
                        </button>
                      </div>
                    </div>
                  )}

                  <VaultDrawerSection title="Login details">
                    {(
                      [
                        ["email", "Email"],
                        ["username", "Username"],
                        ["alternateUsername", "Alternate username"],
                      ] as const
                    ).map(([name, label]) => {
                      const fieldValue = watch(name);
                      return (
                        <div className="space-y-1" key={name}>
                          <FloatingLabelInput
                            id={`cred-${name}`}
                            label={label}
                            inputMode={name === "email" ? "email" : "text"}
                            autoComplete="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            maxLength={512}
                            aria-invalid={Boolean(errors[name])}
                            disabled={busy}
                            trailing={
                              fieldValue ? (
                                <button
                                  type="button"
                                  className="pl-field-action"
                                  disabled={busy}
                                  aria-label={`Copy ${label.toLowerCase()}`}
                                  title={`Copy ${label.toLowerCase()}`}
                                  onClick={() =>
                                    void copyValue(
                                      getValues(name) ?? "",
                                      false,
                                      "copy_username",
                                    )
                                  }
                                >
                                  <Copy aria-hidden="true" />
                                </button>
                              ) : undefined
                            }
                            {...register(name)}
                          />
                          <FieldError>{errors[name]?.message}</FieldError>
                        </div>
                      );
                    })}

                    <div className="space-y-1">
                      <FloatingLabelInput
                        key={contentRevisionKey}
                        id="cred-password"
                        label="Password"
                        type={passwordVisible ? "text" : "password"}
                        placeholder="Add password..."
                        showPlaceholderOnFocus
                        autoComplete="off"
                        maxLength={4096}
                        aria-invalid={Boolean(errors.password)}
                        disabled={busy}
                        trailingWide={!watchedPassword}
                        trailingTriple={Boolean(watchedPassword)}
                        onFocus={() => setPasswordFocused(true)}
                        trailing={
                          <>
                            <button
                              type="button"
                              className="pl-field-action"
                              aria-pressed={passwordVisible}
                              aria-label={
                                passwordVisible
                                  ? "Hide password"
                                  : "Reveal password"
                              }
                              title={
                                passwordVisible
                                  ? "Hide password"
                                  : "Reveal password"
                              }
                              disabled={busy}
                              onClick={() =>
                                setPasswordVisible((prev) => !prev)
                              }
                            >
                              {passwordVisible ? (
                                <EyeOff aria-hidden="true" />
                              ) : (
                                <Eye aria-hidden="true" />
                              )}
                            </button>
                            {watchedPassword ? (
                              <>
                                <button
                                  type="button"
                                  className="pl-field-action"
                                  aria-label="Copy password"
                                  title="Copy password"
                                  disabled={busy}
                                  onClick={() =>
                                    void copyValue(
                                      watchedPassword,
                                      true,
                                      "copy_password",
                                    )
                                  }
                                >
                                  <Copy aria-hidden="true" />
                                </button>
                                <button
                                  type="button"
                                  className="pl-field-action"
                                  aria-label={
                                    showGenerator
                                      ? "Regenerate password"
                                      : "Change password"
                                  }
                                  title={
                                    showGenerator
                                      ? "Regenerate password"
                                      : "Change password"
                                  }
                                  disabled={busy}
                                  onClick={handleChangePasswordAction}
                                >
                                  <RefreshCw aria-hidden="true" />
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                className="pl-field-action"
                                aria-label="Generate password"
                                title="Generate password"
                                aria-expanded={showGenerator}
                                disabled={busy}
                                onClick={openInlineGenerator}
                              >
                                <MessageSquareMore aria-hidden="true" />
                              </button>
                            )}
                          </>
                        }
                        {...passwordRegister}
                        onBlur={(event) => {
                          passwordRegister.onBlur(event);
                          setPasswordFocused(false);
                        }}
                      />
                      <FieldError>{errors.password?.message}</FieldError>

                      {!showGenerator && (
                        <div className="min-h-[28px]">
                          {strengthVisual && (
                            <>
                              <div
                                className="vault-password-strength-track"
                                aria-hidden="true"
                              >
                                <div
                                  className={cn(
                                    "vault-password-strength-fill",
                                    strengthVisual.barClass,
                                  )}
                                  style={{
                                    width: `${strengthVisual.percent}%`,
                                  }}
                                />
                              </div>
                              <p
                                className={cn(
                                  "vault-password-strength-label",
                                  strengthVisual.textClass,
                                )}
                              >
                                {strengthVisual.text}
                              </p>
                            </>
                          )}
                        </div>
                      )}

                      {showGenerator && (
                        <LoginInlinePasswordGenerator
                          options={generatorOptions}
                          passphrase={generatorPassphrase}
                          disabled={busy}
                          onChangeOptions={(next) => {
                            setGeneratorOptions(next);
                            applyGeneratedPassword(next, generatorPassphrase);
                          }}
                          onChangePassphrase={(next) => {
                            setGeneratorPassphrase(next);
                            applyGeneratedPassword(generatorOptions, next);
                          }}
                          onRegenerate={() => applyGeneratedPassword()}
                          onClose={() => setShowGenerator(false)}
                        />
                      )}

                      {item?.plaintext.totp && (
                        <div className="pt-2">
                          <LoginVerificationCode
                            key={contentRevisionKey}
                            setup={item.plaintext.totp}
                            onCopy={async (code) => {
                              await copyValue(code, true);
                              void requestVault({
                                action: "record-item-usage",
                                itemId: item.itemId,
                                event: "copy_totp",
                              }).catch(() => {});
                            }}
                          />
                        </div>
                      )}

                      <div className="flex justify-end pt-1">
                        <button
                          type="button"
                          className="vault-drawer-link"
                          aria-expanded={showTotpSetup}
                          disabled={busy}
                          onClick={() => setShowTotpSetup((prev) => !prev)}
                        >
                          <span>
                            {showTotpSetup
                              ? "Hide 2FA setup"
                              : watchedTotp
                                ? "Manage 2FA token"
                                : "Set up 2FA token"}
                          </span>
                          <ArrowRight className="size-4" aria-hidden="true" />
                        </button>
                      </div>

                      {showTotpSetup && (
                        <div className="space-y-1 pt-1">
                          <SecureInput
                            key={contentRevisionKey}
                            id="cred-totp"
                            label="Authenticator setup key"
                            toggleLabel="authenticator setup key"
                            maxLength={2048}
                            disabled={busy}
                            {...register("totp")}
                          />
                          <FieldError>{errors.totp?.message}</FieldError>
                        </div>
                      )}
                    </div>

                    <div className="space-y-1">
                      <FloatingLabelInput
                        id="cred-url"
                        label="Website"
                        type="text"
                        inputMode="url"
                        maxLength={2048}
                        autoCapitalize="none"
                        autoCorrect="off"
                        spellCheck={false}
                        aria-invalid={Boolean(errors.url)}
                        disabled={busy}
                        trailing={
                          primaryWebsite.safeHref ? (
                            <a
                              className="pl-field-action"
                              href={primaryWebsite.safeHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              aria-label="Open site"
                              title="Open site"
                            >
                              <ExternalLink aria-hidden="true" />
                            </a>
                          ) : undefined
                        }
                        {...register("url")}
                      />
                      <FieldError>{errors.url?.message}</FieldError>
                    </div>

                    <div className="flex items-center justify-between gap-2 py-0.5">
                      <span className="text-sm text-muted">
                        {linkedCount === 0
                          ? "No linked websites"
                          : `${linkedCount} linked ${linkedCount === 1 ? "website" : "websites"}`}
                      </span>
                      <button
                        type="button"
                        className="vault-drawer-link"
                        disabled={busy}
                        onClick={openLinkedWebsites}
                      >
                        <span>Manage linked websites</span>
                        <ArrowRight className="size-4" aria-hidden="true" />
                      </button>
                    </div>

                    {watchedCustom.length > 0 ? (
                      <div className="space-y-2 pt-1">
                        <CustomFieldsEditor
                          fields={watchedCustom.map((field) => ({
                            label: field.label,
                            value: field.value,
                            hidden: Boolean(field.hidden),
                          }))}
                          editing
                          busy={busy}
                          clipboardClearSeconds={clipboardClearSeconds}
                          defaultHidden={false}
                          maxFields={maxUserCustomFields}
                          onChange={(next) =>
                            setValue(
                              "custom",
                              next.map((field) => ({
                                ...field,
                                hidden: Boolean(field.hidden),
                              })),
                              { shouldDirty: true, shouldValidate: true },
                            )
                          }
                        />
                        {Array.isArray(errors.custom) &&
                          errors.custom.some((entry) => entry?.label?.message) && (
                            <FieldError>
                              Enter a label for each custom field.
                            </FieldError>
                          )}
                      </div>
                    ) : (
                      <div className="flex justify-end pt-1">
                        <button
                          type="button"
                          className="vault-drawer-link"
                          disabled={busy || maxUserCustomFields === 0}
                          onClick={() =>
                            setValue(
                              "custom",
                              [{ label: "", value: "", hidden: false }],
                              { shouldDirty: true },
                            )
                          }
                        >
                          <span>Add custom field</span>
                          <ArrowRight className="size-4" aria-hidden="true" />
                        </button>
                      </div>
                    )}

                    <div className="space-y-1">
                      <FloatingLabelTextarea
                        id="cred-notes"
                        label="Note"
                        rows={3}
                        maxLength={16384}
                        aria-invalid={Boolean(errors.notes)}
                        disabled={busy}
                        {...register("notes")}
                      />
                      <FieldError>{errors.notes?.message}</FieldError>
                    </div>
                  </VaultDrawerSection>

                  <VaultDrawerSection title="Item organization">
                    <div className="space-y-1">
                      <FloatingLabelInput
                        id="cred-title"
                        label="Item name"
                        type="text"
                        maxLength={CREDENTIAL_LIMITS.titleMax}
                        aria-invalid={Boolean(errors.title)}
                        disabled={busy}
                        {...register("title")}
                      />
                      <FieldError>{errors.title?.message}</FieldError>
                    </div>
                    <CollectionPicker
                      collections={vaultCollections}
                      legacyCollectionNames={legacyCollections}
                      selectedIds={selectedCollectionIds}
                      selectedLegacyNames={selectedLegacyCollections}
                      onChange={setSelectedCollectionIds}
                      onChangeLegacyNames={setSelectedLegacyCollections}
                      onCollectionCreated={onAttachmentsChanged}
                      disabled={busy || hasNewRevision}
                    />
                  </VaultDrawerSection>

                  {item && (
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted">
                      <span>
                        Last updated{" "}
                        <time dateTime={item.plaintext.updatedAt}>
                          {updatedDate.format(
                            new Date(item.plaintext.updatedAt),
                          )}
                        </time>
                      </span>
                    </div>
                  )}
                </>
              )}
            </div>
            <footer className="vault-detail-footer">
              {showFields && (
                <div className="mr-auto flex items-center gap-1">
                  {item && (
                    <Button
                      size="icon"
                      variant="ghost"
                      className="text-danger-text"
                      aria-label="Delete login"
                      title="Delete login"
                      disabled={busy || formDirty || hasNewRevision}
                      onClick={() => onDelete(item)}
                    >
                      <Trash2 className="size-4" aria-hidden="true" />
                    </Button>
                  )}
                  {item && onShareItem && (
                    <button
                      type="button"
                      className="vault-drawer-share-btn"
                      disabled={busy || formDirty || hasNewRevision}
                      onClick={() => onShareItem(item.itemId)}
                    >
                      <UserPlus className="size-4" aria-hidden="true" />
                      <span>Share</span>
                    </button>
                  )}
                  <Button
                    type="button"
                    size="icon"
                    variant="ghost"
                    className={cn(
                      watchedFavorite &&
                        "text-warning-text hover:text-warning-text",
                    )}
                    aria-label="Mark as favorite"
                    aria-pressed={watchedFavorite}
                    disabled={busy || togglingFavorite || hasNewRevision}
                    onClick={() => void handleToggleFavorite()}
                  >
                    <Star
                      className={cn("size-4", watchedFavorite && "fill-current")}
                      aria-hidden="true"
                    />
                  </Button>
                </div>
              )}
              {(isCreating || formDirty) && (
                <Button
                  type="submit"
                  variant="primary"
                  disabled={!canSave || busy || hasNewRevision}
                  aria-busy={busy}
                >
                  Save
                </Button>
              )}
              <Button
                type="button"
                variant="neutral"
                disabled={busy}
                onClick={onClose}
              >
                {isCreating || formDirty ? "Cancel" : "Close"}
              </Button>
            </footer>
          </form>
        )}
      </VaultDrawer>

      <ModalDialog
        open={showChangePasswordModal}
        onClose={() => setShowChangePasswordModal(false)}
        title="Change your password"
        description="This will only take a few minutes, and we're here to help."
        className="w-[min(32rem,calc(100vw-2rem))]"
      >
        <ol className="m-0 list-none space-y-4 p-0">
          <li className="vault-change-pw-step">
            <span className="vault-change-pw-badge" aria-hidden="true">
              1
            </span>
            <span className="pt-0.5">
              Open{" "}
              <span className="inline-flex items-center gap-1.5 align-middle">
                <VaultItemIcon
                  type="LOGIN"
                  title={item?.plaintext.title ?? primaryWebsite.displayLabel}
                  url={watch("url")}
                  size="sm"
                />
                <strong className="font-semibold text-heading">
                  {primaryWebsite.displayLabel}
                </strong>
              </span>
              . If you are logged out, log in.
            </span>
          </li>
          <li className="vault-change-pw-step">
            <span className="vault-change-pw-badge" aria-hidden="true">
              2
            </span>
            <span className="pt-0.5">
              Then, go to the account settings to change your password.
            </span>
          </li>
          <li className="vault-change-pw-step">
            <span className="vault-change-pw-badge" aria-hidden="true">
              3
            </span>
            <span className="pt-0.5">
              PassLuma will automatically prompt to replace your password —
              quickly and securely.
            </span>
          </li>
        </ol>
        <div className="flex flex-wrap items-center justify-center gap-3 pt-2">
          <Button
            type="button"
            variant="neutral"
            onClick={() => setShowChangePasswordModal(false)}
          >
            Not now
          </Button>
          {primaryWebsite.safeHref && (
            <a
              className={buttonVariants({ variant: "primary" })}
              href={primaryWebsite.safeHref}
              target="_blank"
              rel="noopener noreferrer"
              onClick={() => setShowChangePasswordModal(false)}
            >
              <ExternalLink className="size-4" aria-hidden="true" />
              <span>Go to {primaryWebsite.displayLabel}</span>
            </a>
          )}
        </div>
      </ModalDialog>

      <ModalDialog
        open={confirmDiscard}
        onClose={() => setConfirmDiscard(false)}
        title="Discard changes?"
        description="Your unsaved changes to this login will be lost."
      >
        <div className="flex justify-end gap-2 pt-2">
          <Button
            variant="neutral"
            autoFocus
            onClick={() => setConfirmDiscard(false)}
          >
            Keep editing
          </Button>
          <Button variant="destructive" onClick={onClose}>
            Discard changes
          </Button>
        </div>
      </ModalDialog>
    </>
  );
}

const updatedDate = new Intl.DateTimeFormat(undefined, { dateStyle: "medium" });

function SortHeaderButton({
  label,
  active,
  direction,
  sortLabel,
  className,
  onClick,
}: {
  label: string;
  active: boolean;
  direction: VaultSortDirection;
  sortLabel: string;
  className?: string;
  onClick: () => void;
}) {
  const DirectionIcon = direction === "asc" ? ChevronUp : ChevronDown;
  return (
    <button
      type="button"
      className={cn("vault-sort-header", className)}
      aria-pressed={active}
      onClick={onClick}
    >
      <span>{label}</span>
      {active && (
        <>
          <DirectionIcon className="size-3.5 shrink-0" aria-hidden="true" />
          <span className="sr-only"> ({sortLabel})</span>
        </>
      )}
    </button>
  );
}

function LoginHealth({
  compromised,
  weak,
  reused,
}: {
  compromised: boolean;
  weak: boolean;
  reused: boolean;
}) {
  if (!compromised && !weak && !reused) return null;
  const label = compromised
    ? "Compromised"
    : weak && reused
      ? "Weak · Reused"
      : weak
        ? "Weak"
        : "Reused";
  const tooltip = compromised
    ? "Compromised password — found in a known data breach; change it immediately"
    : weak && reused
      ? "Weak and reused password — replace with a unique generated password"
      : weak
        ? "Weak password — replace with a longer unique password"
        : "Reused password — shared with another saved login";
  return (
    <span
      className="vault-login-health"
      data-tone={compromised ? "danger" : "warning"}
      title={tooltip}
      aria-label={tooltip}
    >
      <CircleAlert className="size-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

function LoginVerificationCode({
  setup,
  onCopy,
}: {
  setup: string;
  onCopy: (code: string) => Promise<void>;
}) {
  const [visible, setVisible] = useState(false);
  const verification = useLiveTotp(visible ? setup : undefined);

  return (
    <div className="vault-detail-field">
      <div className="min-w-0 flex-1">
        <dt className="text-xs font-medium text-muted">Verification code</dt>
        <dd className="text-sm font-mono m-0 mt-0.5">
          {visible
            ? verification === undefined
              ? "Loading…"
              : (verification?.code ?? "Unavailable")
            : "••••••"}
        </dd>
      </div>
      {visible && verification && (
        <Button
          size="icon"
          variant="ghost"
          aria-label="Copy verification code"
          onClick={() => {
            if (verification.expiresAt > Date.now())
              void onCopy(verification.code);
          }}
        >
          <Copy className="size-3.5" aria-hidden="true" />
        </Button>
      )}
      <Button
        size="sm"
        variant="ghost"
        aria-pressed={visible}
        onClick={() => {
          setVisible(!visible);
        }}
      >
        {visible ? "Hide code" : "Show code"}
      </Button>
    </div>
  );
}

export function CredentialWorkspace({
  items,
  vaultCollections = [],
  legacyCollections = [],
  health,
  loading,
  loadError,
  onRetry,
  filter,
  collectionFilter,
  busy,
  clipboardClearSeconds,
  draftPassword,
  draftLogin,

  onClearDraftPassword,

  onImport,
  onSave,
  onDelete,
  onDuplicate,
  onBulkAddCollection,
  onAttachmentsChanged,
  onShareItem,
  onOpenSharePicker,
  onOpenPasswordHealth,
}: {
  items: DecryptedVaultItem[];
  vaultCollections?: readonly DecryptedCollection[];
  legacyCollections?: readonly string[];
  health: PasswordHealthReport;
  loading: boolean;
  loadError: string;
  onRetry: () => void;
  filter: VaultFilterOption;
  collectionFilter: string | undefined;
  busy: boolean;
  clipboardClearSeconds: number;
  draftPassword?: string | undefined;
  draftLogin?: { url: string; title: string } | undefined;

  onClearDraftPassword: () => void;

  onImport: () => void;
  onSave: (
    itemId: string | undefined,
    plaintext: VaultRecordInput,
    editToken?: string,
  ) => Promise<{ itemId: string | undefined } | undefined>;
  onDelete: (itemId: string, editToken: string) => Promise<boolean>;
  onDuplicate?: (item: DecryptedVaultItem) => Promise<void>;
  onBulkAddCollection?: (
    items: DecryptedVaultItem[],
    collectionId: string,
  ) => Promise<void>;
  onAttachmentsChanged?: () => Promise<void> | void;
  onShareItem?: ((itemId: string) => void) | undefined;
  onOpenSharePicker?: (() => void) | undefined;
  onOpenPasswordHealth?:
    | ((filter?: "all" | "compromised" | "reused") => void)
    | undefined;
}) {
  const {
    sortBy,
    sortDirection,
    selectedItemId,
    editorMode,
    toggleColumnSort,
    selectItem,
    startCreate,
    startEdit,
  } = useVaultUiStore();

  const [selectedIds, setSelectedIds] = useState<ReadonlySet<string>>(
    new Set(),
  );
  const [nowMs, setNowMs] = useState(() => Date.now());

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 60_000);
    return () => window.clearInterval(timer);
  }, []);
  const selectionScope =
    collectionFilter === undefined ? filter : `collection:${collectionFilter}`;
  const [selectionFilter, setSelectionFilter] = useState(selectionScope);
  const [bulkDeleteTargets, setBulkDeleteTargets] = useState<
    DecryptedVaultItem[] | null
  >(null);
  const [deletingSelection, setDeletingSelection] = useState(false);
  if (selectionFilter !== selectionScope) {
    setSelectionFilter(selectionScope);
    setSelectedIds(new Set());
  }
  const showActionToast = useActionToast();
  const [deleteTarget, setDeleteTarget] = useState<DecryptedVaultItem | null>(
    null,
  );
  const [importingLogins, setImportingLogins] = useState(false);
  const [viewingHistory, setViewingHistory] = useState(false);
  const listRef = useRef<HTMLElement>(null);

  const collectionNameById = useMemo(
    () =>
      new Map(
        vaultCollections.map((col) => [col.itemId, col.plaintext.title]),
      ),
    [vaultCollections],
  );
  const compromisedIds = useMemo(
    () => new Set(health.compromisedItemIds),
    [health.compromisedItemIds],
  );
  const weakIds = useMemo(
    () => new Set(health.weakItems.map(({ itemId }) => itemId)),
    [health.weakItems],
  );
  const reusedIds = useMemo(
    () => new Set(health.reusedItemIds),
    [health.reusedItemIds],
  );
  const indexed = useMemo(() => buildVaultSearchIndex(items), [items]);
  const filtered = useMemo(
    () =>
      filterAndSortVaultItems(indexed, {
        query: "",
        filter,
        ...(collectionFilter ? { collectionFilter } : {}),
        sort: sortBy,
        sortDirection,
      }),
    [indexed, filter, collectionFilter, sortBy, sortDirection],
  );

  const filteredIds = useMemo(
    () => new Set(filtered.map((item) => item.itemId)),
    [filtered],
  );
  const visibleSelectedCount = useMemo(
    () => [...selectedIds].filter((id) => filteredIds.has(id)).length,
    [filteredIds, selectedIds],
  );

  function toggleRowSelection(itemId: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(itemId)) next.delete(itemId);
      else next.add(itemId);
      return next;
    });
  }

  const selectedItem = selectedItemId
    ? items.find((item) => item.itemId === selectedItemId)
    : undefined;
  const showCreateForm = editorMode === "create";
  function closePanel() {
    const row = listRef.current?.querySelector<HTMLButtonElement>(
      'button[aria-current="true"]',
    );
    selectItem(undefined);
    onClearDraftPassword();

    requestAnimationFrame(() => {
      if (document.activeElement && document.activeElement !== document.body) {
        return;
      }
      if (row?.isConnected) row.focus();
      else document.getElementById("vault-add-login")?.focus();
    });
  }

  function addLogin() {
    onClearDraftPassword();
    startCreate();
  }

  function editLogin(item: DecryptedVaultItem) {
    startEdit(item.itemId);
  }

  async function copyField(
    value: string,
    isSecret: boolean,
    usage?: { itemId: string; event: "copy_password" | "copy_username" },
  ) {
    try {
      await copyWithAutoClear(value, clipboardClearSeconds, isSecret);
    } catch {
      showActionToast("Couldn’t copy to the clipboard.", "error");
      return;
    }
    if (usage) {
      void requestVault({
        action: "record-item-usage",
        itemId: usage.itemId,
        event: usage.event,
      }).catch(() => {});
    }
    showActionToast("Copied to clipboard.");
  }

  async function toggleFavorite(item: DecryptedVaultItem) {
    await onSave(
      item.itemId,
      {
        ...item.plaintext,
        favorite: !item.plaintext.favorite,
      },
      item.editToken,
    );
  }

  function handleListKeyDown(
    event: React.KeyboardEvent<HTMLButtonElement>,
    index: number,
  ) {
    if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
    const nextIndex = index + (event.key === "ArrowDown" ? 1 : -1);
    if (!filtered[nextIndex]) return;
    event.preventDefault();
    const rowButtons =
      listRef.current?.querySelectorAll<HTMLButtonElement>("[data-login-row]");
    rowButtons?.[nextIndex]?.focus();
  }

  if (importingLogins) {
    return (
      <LoginsImportView
        onCancel={() => setImportingLogins(false)}
        onImported={async () => {
          setImportingLogins(false);
          await onAttachmentsChanged?.();
        }}
      />
    );
  }

  if (viewingHistory) {
    return (
      <PasswordHistoryView
        onBack={() => setViewingHistory(false)}
        onOpenItem={(itemId) => {
          setViewingHistory(false);
          selectItem(itemId);
        }}
        onCopyPassword={async (password) => {
          await copyField(password, true);
        }}
      />
    );
  }

  return (
    <div className="vault-workspace">
      <div className="vault-toolbar">
        {visibleSelectedCount > 0 ? (
          <div
            className="vault-selection-toolbar"
            role="region"
            aria-label="Selected logins"
          >
            <span role="status">
              {visibleSelectedCount}{" "}
              {visibleSelectedCount === 1 ? "login" : "logins"} selected
            </span>
            <div className="flex items-center gap-2">
              {vaultCollections.length > 0 && onBulkAddCollection && (
                <ActionPopover
                  label="Add selected logins to collection"
                  disabled={busy || deletingSelection}
                  className={buttonVariants({ variant: "neutral", size: "sm" })}
                  trigger={
                    <>
                      <VaultCollectionIcon className="size-3.5" aria-hidden="true" />
                      Add to collection
                    </>
                  }
                >
                  {vaultCollections.map((collection) => (
                    <button
                      key={collection.itemId}
                      type="button"
                      className="pl-popover-item"
                      onClick={() => {
                        const targets = filtered.filter((item) =>
                          selectedIds.has(item.itemId),
                        );
                        void onBulkAddCollection(
                          targets,
                          collection.itemId,
                        ).then(() => setSelectedIds(new Set()));
                      }}
                    >
                      {collection.plaintext.title}
                    </button>
                  ))}
                </ActionPopover>
              )}
              <Button
                variant="neutral"
                disabled={busy || deletingSelection}
                onClick={() =>
                  setBulkDeleteTargets(
                    filtered.filter((item) => selectedIds.has(item.itemId)),
                  )
                }
              >
                <Trash2 aria-hidden="true" /> Delete
              </Button>
              <Button
                variant="neutral"
                aria-label="Clear selection"
                disabled={deletingSelection}
                onClick={() => setSelectedIds(new Set())}
              >
                <X aria-hidden="true" />
              </Button>
            </div>
          </div>
        ) : (
          <PageHeader
            title={
              collectionFilter ??
              (filter === "favorites" ? "Favorites" : "Logins")
            }
          >
            <div className="flex flex-wrap items-center gap-2.5">
              <Button id="vault-add-login" variant="primary" onClick={addLogin}>
                <Plus aria-hidden="true" /> Add new
              </Button>
              <Button
                variant="accentSecondary"
                onClick={() => {
                  setImportingLogins(true);
                  void onImport;
                }}
              >
                <VaultImportIcon aria-hidden="true" /> Import data
              </Button>
              {onOpenSharePicker && (
                <Button
                  type="button"
                  variant="neutral"
                  onClick={onOpenSharePicker}
                >
                  <VaultSharingIcon aria-hidden="true" /> Share
                </Button>
              )}
              <Button
                variant="neutral"
                onClick={() => setViewingHistory(true)}
              >
                <History aria-hidden="true" /> View history
              </Button>
            </div>
          </PageHeader>
        )}

        {loadError && items.length > 0 && (
          <StatusBanner tone="warning">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span>
                Couldn’t refresh the vault. Showing the last loaded logins.
              </span>
              <Button size="sm" variant="ghost" onClick={onRetry}>
                Try again
              </Button>
            </div>
          </StatusBanner>
        )}
      </div>

      <div className="vault-workspace-body">
        <section
          ref={listRef}
          aria-label="Credential list"
          className={cn(
            "vault-login-list",
            visibleSelectedCount > 0 && "vault-list--selecting",
            !loading && !filtered.length && "vault-login-list--empty",
          )}
        >
          {loading && !items.length ? (
            <div role="status" className="vault-list-skeleton">
              <span className="sr-only">Loading logins</span>
              {[0, 1, 2].map((row) => (
                <div key={row} aria-hidden="true">
                  <i />
                  <span />
                </div>
              ))}
            </div>
          ) : loadError && items.length === 0 ? (
            <EmptyState
              icon={CircleAlert}
              title="Couldn’t load logins"
              description={loadError}
            >
              <Button onClick={onRetry}>Try again</Button>
            </EmptyState>
          ) : filtered.length === 0 ? (
            items.length === 0 && filter !== "favorites" ? (
              <EmptyState
                icon={VaultLockIcon}
                title="Your logins live here"
                description="Save your passwords securely and access them whenever you need them."
              >
                <Button variant="primary" onClick={addLogin}>
                  Add a login
                </Button>
                <Button
                  variant="accentSecondary"
                  onClick={() => setImportingLogins(true)}
                >
                  Import passwords
                </Button>
              </EmptyState>
            ) : (
              <EmptyState
                icon={Star}
                title="No favorites yet"
                description="Star a login to keep it within reach."
              />
            )
          ) : (
            <>
              <div className="vault-list-columns vault-list-header">
                <span aria-hidden="true" />
                <SortHeaderButton
                  label="Item name"
                  active={sortBy === "title"}
                  direction={sortBy === "title" ? sortDirection : "asc"}
                  sortLabel={
                    sortDirection === "asc" ? "sorted A to Z" : "sorted Z to A"
                  }
                  onClick={() => toggleColumnSort("title")}
                />
                <SortHeaderButton
                  label="Last used"
                  active={sortBy === "lastUsed"}
                  direction={sortBy === "lastUsed" ? sortDirection : "desc"}
                  sortLabel={
                    sortDirection === "desc" ? "most recent first" : "oldest first"
                  }
                  className="vault-updated"
                  onClick={() => toggleColumnSort("lastUsed")}
                />
                <span className="vault-col-secondary-hide">Collections</span>
                <span className="sr-only">Actions</span>
              </div>
              <ul className="list-none p-0 m-0">
                {filtered.map((item, idx) => {
                  const isSelected = selectedItemId === item.itemId;
                  const isChecked = selectedIds.has(item.itemId);
                  const urlInfo = parseUrlInfo(item.plaintext.url);
                  const subtitle =
                    credentialLoginIdentifier(item.plaintext) ||
                    urlInfo.displayLabel;
                  const compromised = compromisedIds.has(item.itemId);
                  const weak = weakIds.has(item.itemId);
                  const reused = reusedIds.has(item.itemId);
                  const lastUsedAt = item.lastUsedAt ?? item.plaintext.lastUsedAt;
                  const itemCollections = [
                    ...new Set([
                      ...(item.plaintext.collectionIds ?? [])
                        .map((id) => collectionNameById.get(id))
                        .filter((name): name is string => Boolean(name)),
                      ...(item.plaintext.collections ?? []).filter(Boolean),
                    ]),
                  ];
                  return (
                    <li key={item.itemId} className="pl-cv-auto">
                      <div
                        className={cn(
                          "vault-list-columns vault-login-row",
                          (isSelected || isChecked) &&
                            "vault-login-row--selected",
                        )}
                        onClick={(e) =>
                          onRowBackgroundClick(e, () => selectItem(item.itemId))
                        }
                      >
                        <Checkbox
                          aria-label={`Select ${item.plaintext.title}`}
                          className="vault-row-checkbox"
                          disabled={deletingSelection}
                          checked={isChecked}
                          onChange={() => toggleRowSelection(item.itemId)}
                        />
                        <button
                          type="button"
                          data-login-row
                          aria-label={
                            subtitle
                              ? `${item.plaintext.title} ${subtitle}`
                              : item.plaintext.title
                          }
                          aria-description={
                            compromised
                              ? "Compromised password"
                              : weak && reused
                                ? "Weak and reused password"
                                : weak
                                  ? "Weak password"
                                  : reused
                                    ? "Reused password"
                                    : undefined
                          }
                          aria-current={isSelected ? "true" : undefined}
                          onClick={() => selectItem(item.itemId)}
                          onKeyDown={(event) => handleListKeyDown(event, idx)}
                          className="flex min-w-0 items-center gap-3 self-stretch text-left bg-transparent border-0 py-2.5 cursor-pointer"
                        >
                          <VaultItemIcon
                            type="LOGIN"
                            title={item.plaintext.title}
                            url={item.plaintext.url}
                          />
                          <div className="min-w-0 flex-1">
                            <span className="flex min-w-0 items-center gap-2">
                              <span
                                className="vault-login-name truncate"
                                title={item.plaintext.title}
                              >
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
                              {compromised && (
                                <>
                                  <LoginHealth
                                    compromised
                                    weak={weak}
                                    reused={reused}
                                  />
                                  {subtitle && <span aria-hidden="true">·</span>}
                                </>
                              )}
                              {subtitle && (
                                <span className="truncate">{subtitle}</span>
                              )}
                              {!compromised && (
                                <LoginHealth
                                  compromised={false}
                                  weak={weak}
                                  reused={reused}
                                />
                              )}
                            </span>
                          </div>
                        </button>

                        {lastUsedAt ? (
                          <time
                            dateTime={lastUsedAt}
                            title={updatedDate.format(new Date(lastUsedAt))}
                            className="vault-updated vault-cell-muted truncate"
                          >
                            {formatRelativeTime(lastUsedAt, nowMs)}
                          </time>
                        ) : (
                          <span className="vault-updated vault-cell-muted">
                            Not used
                          </span>
                        )}

                        <div className="vault-col-secondary-hide vault-collection-list">
                          {itemCollections.length > 0 && (
                            <>
                              {itemCollections.slice(0, 2).map((name) => (
                                <span
                                  key={name}
                                  className="vault-collection-pill"
                                  title={name}
                                >
                                  {name}
                                </span>
                              ))}
                              {itemCollections.length > 2 && (
                                <span className="text-xs text-muted">
                                  +{itemCollections.length - 2}
                                </span>
                              )}
                            </>
                          )}
                        </div>

                        <ActionPopover
                          label={`Actions for ${item.plaintext.title}`}
                          className={cn(
                            buttonVariants({
                              variant: "ghost",
                              size: "icon",
                            }),
                            "text-accent-text hover:text-accent-text hover:bg-hover",
                          )}
                          trigger={
                            <MoreHorizontal
                              className="size-5"
                              aria-hidden="true"
                            />
                          }
                          disabled={busy}
                        >
                          <button
                            type="button"
                            className="pl-popover-item"
                            onClick={() => editLogin(item)}
                          >
                            <Pencil className="size-4" aria-hidden="true" />{" "}
                            Edit login
                          </button>
                          {item.plaintext.username && (
                            <button
                              type="button"
                              className="pl-popover-item"
                              onClick={() =>
                                void copyField(item.plaintext.username, false, {
                                  itemId: item.itemId,
                                  event: "copy_username",
                                })
                              }
                            >
                              <Copy className="size-4" aria-hidden="true" />{" "}
                              Copy username
                            </button>
                          )}
                          {item.plaintext.password && (
                            <button
                              type="button"
                              className="pl-popover-item"
                              onClick={() =>
                                void copyField(item.plaintext.password, true, {
                                  itemId: item.itemId,
                                  event: "copy_password",
                                })
                              }
                            >
                              <Copy className="size-4" aria-hidden="true" />{" "}
                              Copy password
                            </button>
                          )}
                          <button
                            type="button"
                            className="pl-popover-item"
                            onClick={() => void toggleFavorite(item)}
                          >
                            <Star className="size-4" aria-hidden="true" />
                            {item.plaintext.favorite
                              ? "Remove from favorites"
                              : "Add to favorites"}
                          </button>
                          {onDuplicate && (
                            <button
                              type="button"
                              className="pl-popover-item"
                              onClick={() => void onDuplicate(item)}
                            >
                              <Copy className="size-4" aria-hidden="true" />{" "}
                              Duplicate login
                            </button>
                          )}
                          {urlInfo.safeHref && (
                            <a
                              className="pl-popover-item"
                              href={urlInfo.safeHref}
                              target="_blank"
                              rel="noopener noreferrer"
                            >
                              <ExternalLink
                                className="size-4"
                                aria-hidden="true"
                              />{" "}
                              Open website
                            </a>
                          )}
                          <button
                            type="button"
                            className="pl-popover-item text-danger-text"
                            onClick={() => setDeleteTarget(item)}
                          >
                            <Trash2 className="size-4" aria-hidden="true" />{" "}
                            Delete login
                          </button>
                        </ActionPopover>
                      </div>
                    </li>
                  );
                })}
              </ul>
            </>
          )}
        </section>
      </div>

      {(showCreateForm || selectedItemId) && (
        <CredentialFormPane
          key={
            selectedItemId ??
            (draftLogin ? `create:${draftLogin.url}` : "create")
          }
          isCreating={showCreateForm}
          editingItem={selectedItem}
          vaultCollections={vaultCollections}
          legacyCollections={legacyCollections}
          initialPassword={showCreateForm ? draftPassword : undefined}
          initialLogin={showCreateForm ? draftLogin : undefined}
          busy={busy}
          compromised={
            selectedItem ? compromisedIds.has(selectedItem.itemId) : false
          }
          weak={selectedItem ? weakIds.has(selectedItem.itemId) : false}
          reused={selectedItem ? reusedIds.has(selectedItem.itemId) : false}
          reusedOtherCount={
            selectedItem && selectedItem.plaintext.password
              ? items.filter(
                  (entry) =>
                    entry.itemId !== selectedItem.itemId &&
                    entry.plaintext.password ===
                      selectedItem.plaintext.password,
                ).length
              : 0
          }
          clipboardClearSeconds={clipboardClearSeconds}
          onSave={async (id, plaintext, editToken) => {
            const saved = await onSave(id, plaintext, editToken);
            if (saved) closePanel();
          }}
          onDelete={setDeleteTarget}
          onRestored={onRetry}
          {...(onAttachmentsChanged ? { onAttachmentsChanged } : {})}
          {...(onShareItem ? { onShareItem } : {})}
          {...(onOpenPasswordHealth
            ? {
                onOpenPasswordHealth: (filter) => {
                  selectItem(undefined);
                  onOpenPasswordHealth(filter);
                },
              }
            : {})}
          onClose={closePanel}
        />
      )}

      <ModalDialog
        open={bulkDeleteTargets !== null}
        dismissible={!deletingSelection}
        onClose={() => {
          if (!deletingSelection) setBulkDeleteTargets(null);
        }}
        title="Delete selected logins?"
        description={`Remove ${bulkDeleteTargets?.length ?? 0} selected ${(bulkDeleteTargets?.length ?? 0) === 1 ? "login" : "logins"} from your vault? This cannot be undone.`}
      >
        <div className="flex flex-wrap justify-end gap-2 pt-2">
          <Button
            variant="neutral"
            autoFocus
            disabled={deletingSelection}
            onClick={() => setBulkDeleteTargets(null)}
          >
            Cancel
          </Button>
          <Button
            variant="destructive"
            disabled={busy || deletingSelection}
            onClick={() => {
              if (!bulkDeleteTargets || deletingSelection) return;
              const targets = bulkDeleteTargets;
              setDeletingSelection(true);
              void (async () => {
                try {
                  for (const item of targets) {
                    if (!(await onDelete(item.itemId, item.editToken))) break;
                    setSelectedIds((previous) => {
                      const next = new Set(previous);
                      next.delete(item.itemId);
                      return next;
                    });
                  }
                } finally {
                  setDeletingSelection(false);
                  setBulkDeleteTargets(null);
                }
              })();
            }}
          >
            {deletingSelection ? "Deleting…" : "Delete selected logins"}
          </Button>
        </div>
      </ModalDialog>

      <ModalDialog
        open={deleteTarget !== null}
        onClose={() => setDeleteTarget(null)}
        title="Delete login?"
        description={
          deleteTarget
            ? `Remove "${deleteTarget.plaintext.title}" from your vault? This cannot be undone.`
            : undefined
        }
      >
        <div className="flex flex-wrap justify-end gap-2 pt-2">
          <Button
            variant="neutral"
            autoFocus
            onClick={() => setDeleteTarget(null)}
          >
            Cancel
          </Button>
          <Button
            variant="destructive"
            disabled={busy}
            onClick={() => {
              if (!deleteTarget) return;
              const { itemId, editToken } = deleteTarget;
              setDeleteTarget(null);
              if (selectedItem?.itemId === itemId) closePanel();
              void onDelete(itemId, editToken);
            }}
          >
            Delete login
          </Button>
        </div>
      </ModalDialog>
    </div>
  );
}
