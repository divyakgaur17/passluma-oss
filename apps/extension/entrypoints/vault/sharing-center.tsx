import { useActionToast } from "../../components/action-toast";
import { VaultDrawer, VaultDrawerError } from "./vault-drawer";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  Clock,
  Copy,
  Edit3,
  History,
  Inbox,
  Link2,
  Plus,
  RefreshCw,
  Send,
  ArrowRight,
  ShieldAlert,
  SlidersHorizontal,
  Trash2,
  UserCheck,
  XCircle,
} from "lucide-react";
import {
  getVaultRecordType,
  sharePermissionAllowsEdit,
  type SharePermission,
  type VaultItemPlaintext,
} from "@passluma/crypto";
import { browser } from "wxt/browser";
import {
  Badge,
  Button,
  Checkbox,
  EmptyState,
  Input,
  Label,
  ModalDialog,
  PageHeader,
  PasswordInput,
  Select,
  StatusBanner,
  Textarea,
  VaultSharingIcon,
  cn,
  PassLumaLoader,
  getSecureNoteColorHex,
} from "@passluma/ui";
import { ShareItemPicker } from "./share-item-picker";
import { copyWithAutoClear } from "../../lib/preferences";
import {
  requestVault,
  type DecryptedUniversalItem,
} from "../../lib/vault-messages";
import type {
  DecryptedIncomingShareView,
  DecryptedOutgoingShareView,
  RecipientLookupSummary,
  ShareHistoryEventView,
  SharingOverviewResult,
} from "../../lib/vault-sharing";
import {
  CopyRevealField,
  SafeMarkdownView,
  VaultItemIcon,
} from "./vault-shared";

const REVOCATION_WARNING_COPY =
  "Revoking access stops future access and edits, but cannot erase secrets a recipient has already viewed or copied.";

type SharingTab = "incoming" | "outgoing" | "contacts";
type ExpirationPreset = "never" | "24h" | "7d" | "30d" | "custom";

function formatSafetyCodeRows(safetyCode: string): string[] {
  const groups = safetyCode.trim().split(/\s+/).filter(Boolean);
  const rows: string[] = [];
  for (let i = 0; i < groups.length; i += 4) {
    rows.push(groups.slice(i, i + 4).join("  "));
  }
  return rows;
}

function formatDateTime(isoOrEpoch: string | number | undefined): string {
  if (isoOrEpoch === undefined) return "—";
  const date =
    typeof isoOrEpoch === "number"
      ? new Date(isoOrEpoch * 1000)
      : new Date(isoOrEpoch);
  if (Number.isNaN(date.getTime())) return "—";
  return date.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function computeExpiresAtSeconds(
  preset: ExpirationPreset,
  customDate: string,
): number | undefined | "invalid" {
  const nowSec = Math.floor(Date.now() / 1000);
  if (preset === "never") return undefined;
  if (preset === "24h") return nowSec + 24 * 3600;
  if (preset === "7d") return nowSec + 7 * 24 * 3600;
  if (preset === "30d") return nowSec + 30 * 24 * 3600;
  if (!customDate.trim()) return "invalid";
  const parsedMs = Date.parse(`${customDate.trim()}T23:59:59`);
  if (Number.isNaN(parsedMs)) return "invalid";
  const targetSec = Math.floor(parsedMs / 1000);
  if (targetSec <= nowSec + 60) return "invalid";
  return targetSec;
}

function formatHistoryEventLabel(
  eventType: ShareHistoryEventView["eventType"],
): string {
  switch (eventType) {
    case "invited":
      return "Invitation created";
    case "accepted":
      return "Invitation accepted";
    case "declined":
      return "Invitation declined";
    case "item_updated":
      return "Encrypted item updated";
    case "permission_updated":
      return "Access policy updated";
    case "key_rotated":
      return "Share key rotated";
    case "revoked":
      return "Access revoked";
  }
}

function ShareStatusBadge({
  status,
  expired,
}: {
  status: string;
  expired: boolean;
}) {
  if (status === "revoked") {
    return <Badge variant="danger">Revoked</Badge>;
  }
  if (status === "declined") {
    return <Badge variant="neutral">Declined</Badge>;
  }
  if (expired) {
    return <Badge variant="warning">Expired</Badge>;
  }
  if (status === "pending") {
    return <Badge variant="warning">Pending invite</Badge>;
  }
  return <Badge variant="success">Active</Badge>;
}

function SharedItemFieldsView({
  plaintext,
  clipboardClearSeconds,
}: {
  plaintext: VaultItemPlaintext;
  clipboardClearSeconds: number;
}) {
  const type = getVaultRecordType(plaintext);

  return (
    <div className="space-y-2.5">
      {plaintext.schema === 1 && (
        <>
          <CopyRevealField
            label="Username"
            value={plaintext.username}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.email && (
            <CopyRevealField
              label="Email"
              value={plaintext.email}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
          <CopyRevealField
            label="Password"
            value={plaintext.password}
            sensitive
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Website"
            value={plaintext.url}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.totp && (
            <CopyRevealField
              label="2FA Secret (TOTP)"
              value={plaintext.totp}
              sensitive
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "SECURE_NOTE" && (
        <div className="space-y-1">
          <p className="m-0 text-xs font-medium text-muted">Secure note</p>
          <SafeMarkdownView content={plaintext.notes} />
        </div>
      )}

      {plaintext.schema === 2 && plaintext.type === "WIFI_CREDENTIAL" && (
        <>
          <CopyRevealField
            label="Network SSID"
            value={plaintext.ssid}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Wi-Fi Password"
            value={plaintext.password}
            sensitive
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Security"
            value={plaintext.securityType}
            clipboardClearSeconds={clipboardClearSeconds}
          />
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "SSH_KEY" && (
        <>
          {plaintext.host && (
            <CopyRevealField
              label="Host"
              value={plaintext.host}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
          {plaintext.username && (
            <CopyRevealField
              label="Username"
              value={plaintext.username}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
          <CopyRevealField
            label="Public Key"
            value={plaintext.publicKey}
            multiline
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Private Key"
            value={plaintext.privateKey}
            sensitive
            multiline
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.passphrase && (
            <CopyRevealField
              label="Passphrase"
              value={plaintext.passphrase}
              sensitive
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "API_KEY" && (
        <>
          <CopyRevealField
            label="Service"
            value={plaintext.service}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="API Key"
            value={plaintext.apiKey}
            sensitive
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.apiSecret && (
            <CopyRevealField
              label="API Secret"
              value={plaintext.apiSecret}
              sensitive
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
          {plaintext.endpoint && (
            <CopyRevealField
              label="Endpoint"
              value={plaintext.endpoint}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "SOFTWARE_LICENSE" && (
        <>
          <CopyRevealField
            label="Product"
            value={plaintext.productName}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="License Key"
            value={plaintext.licenseKey}
            sensitive
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.registeredEmail && (
            <CopyRevealField
              label="Registered Email"
              value={plaintext.registeredEmail}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "PAYMENT_CARD" && (
        <>
          <CopyRevealField
            label="Cardholder Name"
            value={plaintext.cardholderName}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Card Number"
            value={plaintext.cardNumber}
            maskedDisplay={`•••• •••• •••• ${plaintext.cardNumber.slice(-4)}`}
            sensitive
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Expiration"
            value={`${String(plaintext.expirationMonth).padStart(2, "0")}/${plaintext.expirationYear}`}
            clipboardClearSeconds={clipboardClearSeconds}
          />
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "BANK_ACCOUNT" && (
        <>
          <CopyRevealField
            label="Bank Name"
            value={plaintext.bankName}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Account Holder"
            value={plaintext.accountHolderName}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Account Number"
            value={plaintext.accountNumber}
            sensitive
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.ifsc && (
            <CopyRevealField
              label="IFSC / Routing"
              value={plaintext.ifsc}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
          {plaintext.iban && (
            <CopyRevealField
              label="IBAN"
              value={plaintext.iban}
              sensitive
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "UPI_ACCOUNT" && (
        <>
          <CopyRevealField
            label="Account Name"
            value={plaintext.accountName}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="UPI ID"
            value={plaintext.upiId}
            clipboardClearSeconds={clipboardClearSeconds}
          />
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "PERSONAL_IDENTITY" && (
        <>
          <CopyRevealField
            label="Full Name"
            value={[
              plaintext.firstName,
              plaintext.middleName,
              plaintext.lastName,
            ]
              .filter(Boolean)
              .join(" ")}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.emails[0] && (
            <CopyRevealField
              label="Email"
              value={plaintext.emails.join(", ")}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
          {plaintext.phones[0] && (
            <CopyRevealField
              label="Phone"
              value={plaintext.phones.join(", ")}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "ADDRESS" && (
        <>
          {plaintext.recipientName && (
            <CopyRevealField
              label="Recipient"
              value={plaintext.recipientName}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
          <CopyRevealField
            label="Address"
            value={[
              plaintext.streetLine1,
              plaintext.streetLine2,
              [plaintext.city, plaintext.state, plaintext.postalCode]
                .filter(Boolean)
                .join(", "),
              plaintext.country,
            ]
              .filter(Boolean)
              .join("\n")}
            multiline
            clipboardClearSeconds={clipboardClearSeconds}
          />
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "PASSKEY" && (
        <>
          <CopyRevealField
            label="Website (RP ID)"
            value={plaintext.rpId}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.userName && (
            <CopyRevealField
              label="Account"
              value={plaintext.userName}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.schema === 2 && plaintext.type === "GOVERNMENT_ID" && (
        <>
          <CopyRevealField
            label="Holder Name"
            value={plaintext.holderName}
            clipboardClearSeconds={clipboardClearSeconds}
          />
          <CopyRevealField
            label="Document Number"
            value={plaintext.documentNumber}
            sensitive
            clipboardClearSeconds={clipboardClearSeconds}
          />
          {plaintext.expirationDate && (
            <CopyRevealField
              label="Expiration Date"
              value={plaintext.expirationDate}
              clipboardClearSeconds={clipboardClearSeconds}
            />
          )}
        </>
      )}

      {plaintext.custom.map((field, index) => (
        <CopyRevealField
          key={`${field.label}-${index}`}
          label={field.label || `Field ${index + 1}`}
          value={field.value}
          sensitive={Boolean(field.hidden)}
          clipboardClearSeconds={clipboardClearSeconds}
        />
      ))}

      {type !== "SECURE_NOTE" && plaintext.notes && (
        <CopyRevealField
          label="Notes"
          value={plaintext.notes}
          multiline
          clipboardClearSeconds={clipboardClearSeconds}
        />
      )}
    </div>
  );
}

export function SharingCenter({
  sessionId,
  vaultItems,
  clipboardClearSeconds,
  initialShareItemIds,
  onConsumeInitialShareItem,
  onPendingCountChange,
}: {
  sessionId?: string | undefined;
  vaultItems: readonly DecryptedUniversalItem[];
  clipboardClearSeconds: number;
  initialShareItemIds?: readonly string[] | undefined;
  onConsumeInitialShareItem?: () => void;
  onPendingCountChange?: (count: number) => void;
}) {
  const [overview, setOverview] = useState<
    SharingOverviewResult["sharingOverview"] | null
  >(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [tab, setTab] = useState<SharingTab>("incoming");
  const showError = useActionToast("error");
  const showNotice = useActionToast();
  const [showOwnSafetyCode, setShowOwnSafetyCode] = useState(false);
  const [confirmRotateIdentity, setConfirmRotateIdentity] = useState(false);
  const [rotatingIdentity, setRotatingIdentity] = useState(false);

  // Share creation modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [step, setStep] = useState<"items" | "recipient" | "review" | "link">("items");
  const [linkResult, setLinkResult] = useState<{ url: string; expiresAt: number; linkId?: string } | null>(null);
  const [linkCopied, setLinkCopied] = useState(false);
  const [linksOpen, setLinksOpen] = useState(false);
  const [activeLinks, setActiveLinks] = useState<{ linkId: string; expiresAt: number }[]>([]);
  const showLinkError = useActionToast("error");
  const [linksUnavailable, setLinksUnavailable] = useState(false);
  const [linksBusy, setLinksBusy] = useState(false);
  const [recipientEmail, setRecipientEmail] = useState("");
  const [lookingUpRecipient, setLookingUpRecipient] = useState(false);
  const [recipientLookup, setRecipientLookup] =
    useState<RecipientLookupSummary | null>(null);
  const [verifiedRecipientBox, setVerifiedRecipientBox] = useState(false);
  const [sharePermission, setSharePermission] =
    useState<SharePermission>("read");
  const [expirationPreset, setExpirationPreset] =
    useState<ExpirationPreset>("never");
  const [customExpirationDate, setCustomExpirationDate] = useState("");
  const [createError, setCreateError] = useState("");
  const [creatingShare, setCreatingShare] = useState(false);

  // Selected share detail / collaborative editor modal
  const [inspectedIncomingId, setInspectedIncomingId] = useState<string | null>(
    null,
  );
  const [inspectedOutgoingId, setInspectedOutgoingId] = useState<string | null>(
    null,
  );
  const [editingSharedPlaintext, setEditingSharedPlaintext] =
    useState<VaultItemPlaintext | null>(null);
  const [savingSharedEdit, setSavingSharedEdit] = useState(false);
  const showDetailError = useActionToast("error");

  // Manage access modal (owner)
  const [manageShare, setManageShare] =
    useState<DecryptedOutgoingShareView | null>(null);
  const [managePermission, setManagePermission] =
    useState<SharePermission>("read");
  const [manageExpirationPreset, setManageExpirationPreset] =
    useState<ExpirationPreset>("never");
  const [manageCustomDate, setManageCustomDate] = useState("");
  const [managingBusy, setManagingBusy] = useState(false);
  const showManageError = useActionToast("error");

  // Revoke confirmation modal
  const [confirmRevoke, setConfirmRevoke] = useState<{
    shareId: string;
    label: string;
    isIncomingLeave: boolean;
  } | null>(null);
  const [revokingBusy, setRevokingBusy] = useState(false);

  // Sharing history modal
  const [historyModal, setHistoryModal] = useState<{
    shareId: string;
    title: string;
    events: ShareHistoryEventView[];
    loading: boolean;
    error: string;
  } | null>(null);

  const activeVaultItems = useMemo(
    () =>
      vaultItems
        .filter(
          (entry) =>
            !entry.plaintext.trashedAt &&
            !(entry.plaintext.schema === 2 && entry.plaintext.type === "PASSKEY"),
        )
        .sort((a, b) =>
          (a.plaintext.title || "Untitled").localeCompare(
            b.plaintext.title || "Untitled",
          ),
        ),
    [vaultItems],
  );

  const vaultItemById = useMemo(
    () => new Map(activeVaultItems.map((item) => [item.itemId, item])),
    [activeVaultItems],
  );

  const pendingCountCbRef = useRef(onPendingCountChange);
  pendingCountCbRef.current = onPendingCountChange;
  const consumeInitialRef = useRef(onConsumeInitialShareItem);
  consumeInitialRef.current = onConsumeInitialShareItem;

  const loadOverview = useCallback(
    async (refresh = false) => {
      if (refresh) setRefreshing(true);
      else setLoading(true);

      try {
        const res = await requestVault({
          action: "sharing-overview",
          ...(sessionId ? { sessionId } : {}),
          refresh,
        });
        if ("error" in res) {
          showError(res.error);
          return;
        }
        if ("sharingOverview" in res) {
          setOverview(res.sharingOverview);
          const pending = res.sharingOverview.incoming.filter(
            (s) => s.status === "pending" && !s.expired,
          ).length;
          pendingCountCbRef.current?.(pending);
        }
      } catch {
        showError("Couldn’t load Sharing Center.");
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [sessionId, showError],
  );

  useEffect(() => {
    const onMsg = (msg: unknown) => {
      if (
        msg &&
        typeof msg === "object" &&
        (msg as { type?: unknown }).type === "passluma_shares_updated"
      ) {
        void loadOverview(true);
      }
    };
    browser.runtime?.onMessage?.addListener(onMsg);
    return () => {
      browser.runtime?.onMessage?.removeListener(onMsg);
    };
  }, [loadOverview]);

  useEffect(() => {
    void loadOverview(true);
  }, [loadOverview]);

  useEffect(() => {
    if (!initialShareItemIds?.length) return;
    const allowedIds = new Set(
      vaultItems
        .filter(
          ({ plaintext }) =>
            !plaintext.trashedAt &&
            (plaintext.schema === 1 ||
              (plaintext.schema === 2 && plaintext.type === "SECURE_NOTE")),
        )
        .map((item) => item.itemId),
    );
    const filtered = initialShareItemIds.filter((id) => allowedIds.has(id));
    if (filtered.length === 0) {
      consumeInitialRef.current?.();
      return;
    }
    setSelectedIds(filtered);
    setStep("recipient");
    setRecipientEmail("");
    setRecipientLookup(null);
    setVerifiedRecipientBox(false);
    setSharePermission("read");
    setExpirationPreset("never");
    setCustomExpirationDate("");
    setCreateError("");
    setCreateOpen(true);
    consumeInitialRef.current?.();
  }, [initialShareItemIds, vaultItems]);

  const pendingIncomingCount = useMemo(
    () =>
      overview?.incoming.filter((s) => s.status === "pending" && !s.expired)
        .length ?? 0,
    [overview],
  );

  const inspectedIncoming = useMemo(
    () =>
      inspectedIncomingId
        ? (overview?.incoming.find((s) => s.shareId === inspectedIncomingId) ??
          null)
        : null,
    [overview, inspectedIncomingId],
  );

  const inspectedOutgoing = useMemo(
    () =>
      inspectedOutgoingId
        ? (overview?.outgoing.find((s) => s.shareId === inspectedOutgoingId) ??
          null)
        : null,
    [overview, inspectedOutgoingId],
  );

  function openCreateDialog() {
    setSelectedIds([]);
    setStep("items");
    setRecipientEmail("");
    setRecipientLookup(null);
    setVerifiedRecipientBox(false);
    setSharePermission("read");
    setExpirationPreset("never");
    setCustomExpirationDate("");
    setCreateError("");
    setCreateOpen(true);
  }

  async function handleRotateIdentity() {
    setRotatingIdentity(true);

    try {
      const res = await requestVault({
        action: "sharing-rotate-identity",
        ...(sessionId ? { sessionId } : {}),
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      setConfirmRotateIdentity(false);
      showNotice(
        "Your sharing keys have been updated. Contacts will need to verify your new safety code.",
      );
      await loadOverview(true);
    } catch {
      showError("Couldn’t rotate sharing keys.");
    } finally {
      setRotatingIdentity(false);
    }
  }

  async function handleLookupRecipient() {
    if (!sessionId) {
      setCreateError(
        "Recipient lookup requires an active cloud session. Reconnect to the internet or sign in again.",
      );
      return;
    }
    const trimmed = recipientEmail.trim().toLowerCase();
    if (!trimmed || !trimmed.includes("@")) {
      setCreateError("Enter a valid PassLuma recipient email address.");
      return;
    }
    setLookingUpRecipient(true);
    setCreateError("");
    setRecipientLookup(null);
    setVerifiedRecipientBox(false);
    try {
      const res = await requestVault({
        action: "sharing-lookup-recipient",
        sessionId,
        email: trimmed,
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      if ("recipientLookup" in res) {
        setRecipientLookup(res.recipientLookup);
        setVerifiedRecipientBox(res.recipientLookup.pinStatus === "verified");
      }
    } catch {
      showError("Couldn’t verify recipient public key.");
    } finally {
      setLookingUpRecipient(false);
    }
  }

  async function createLink() {
    if (!sessionId || selectedIds.length !== 1 || !selectedIds[0]) return;
    setCreatingShare(true);
    setCreateError("");
    try {
      const res = await requestVault({action: "sharing-create-link", sessionId, itemId: selectedIds[0]});
      if ("sharingLink" in res) setLinkResult(res.sharingLink);
      else showError("error" in res ? res.error : "Unlock your vault and try again.");
    } catch {
      showError("Couldn’t create this link. Try again.");
    } finally {
      setCreatingShare(false);
    }
  }

  async function manageLinks(revokeId?: string) {
    if (!sessionId || linksBusy) return;
    setLinksOpen(true);
    setLinksBusy(true);
    setLinksUnavailable(false);

    try {
      if (revokeId) {
        const result = await requestVault({ action: "sharing-revoke-link", sessionId, linkId: revokeId });
        if (!("sharingLinkRevoked" in result)) {
          throw new Error("error" in result ? result.error : "Unlock your vault to revoke the link.");
        }
        setActiveLinks((links) => links.filter((link) => link.linkId !== revokeId));
        showNotice("Sharing link revoked.");
      }
      const result = await requestVault({ action: "sharing-list-links", sessionId });
      if (!("sharingLinks" in result)) {
        throw new Error("error" in result ? result.error : "Unlock your vault to view active links.");
      }
      setActiveLinks(result.sharingLinks);
    } catch (error) {
      setLinksUnavailable(true);
      showLinkError(
        error instanceof Error
          ? error.message
          : "Couldn’t manage sharing links.",
      );
    } finally {
      setLinksBusy(false);
    }
  }

  async function handleCreateShare() {
    if (!sessionId) {
      setCreateError("Sign in to Cloud Vault Sync to share items.");
      return;
    }
    if (
      !selectedIds.length ||
      selectedIds.some((id) => !vaultItemById.has(id))
    ) {
      setCreateError("Select a vault item to share.");
      return;
    }
    if (!recipientLookup) {
      setCreateError(
        "Look up and verify the recipient’s Safety Fingerprint before sharing.",
      );
      return;
    }
    if (recipientLookup.pinStatus !== "verified" && !verifiedRecipientBox) {
      setCreateError(
        "Confirm that you verified the recipient’s Safety Fingerprint.",
      );
      return;
    }
    const expiresAt = computeExpiresAtSeconds(
      expirationPreset,
      customExpirationDate,
    );
    if (expiresAt === "invalid") {
      setCreateError("Choose a future expiration date.");
      return;
    }

    setCreatingShare(true);
    setCreateError("");
    let sent = 0;
    try {
      for (const itemId of selectedIds) {
        const res = await requestVault({
          action: "sharing-create",
          sessionId,
          itemId,
          recipientEmail: recipientLookup.email,
          recipientBundle: recipientLookup.publicBundle,
          verifiedFingerprint: verifiedRecipientBox,
          permission: sharePermission,
          ...(expiresAt !== undefined ? { expiresAt } : {}),
        });
        if ("error" in res) {
          throw new Error(res.error);
        }
        sent += 1;
        setSelectedIds((ids) => ids.filter((id) => id !== itemId));
      }
      setCreateOpen(false);
      setTab("outgoing");
      showNotice(
        `${sent === 1 ? "Invitation" : `${sent} invitations`} sent to ${recipientLookup.email}.`,
      );
      await loadOverview(true);
    } catch (cause) {
      const message =
        cause instanceof Error
          ? cause.message
          : "Couldn’t send the invitation.";
      showError(
        sent
          ? `${sent} of ${selectedIds.length} invitations sent. ${message} Only remaining items are listed below.`
          : message,
      );
      if (sent) await loadOverview(true);
    } finally {
      setCreatingShare(false);
    }
  }

  async function handleRespond(
    share: DecryptedIncomingShareView,
    decision: "accept" | "decline",
  ) {
    if (!sessionId) return;

    try {
      const res = await requestVault({
        action: "sharing-respond",
        sessionId,
        shareId: share.shareId,
        decision,
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      showNotice(
        decision === "accept"
          ? `Accepted shared item from ${share.ownerEmail}.`
          : `Declined invitation from ${share.ownerEmail}.`,
      );
      await loadOverview(true);
    } catch {
      showError("Couldn’t respond to invitation.");
    }
  }

  async function handleSaveSharedEdit(shareId: string) {
    if (!sessionId || !editingSharedPlaintext) return;
    setSavingSharedEdit(true);

    try {
      const next: VaultItemPlaintext = {
        ...editingSharedPlaintext,
        updatedAt: new Date().toISOString(),
      };
      const res = await requestVault({
        action: "sharing-update-item",
        sessionId,
        shareId,
        plaintext: next,
      });
      if ("error" in res) {
        showDetailError(res.error);
        return;
      }
      setEditingSharedPlaintext(null);
      showNotice("Saved end-to-end encrypted changes to shared item.");
      await loadOverview(true);
    } catch {
      showDetailError("Couldn’t save shared item changes.");
    } finally {
      setSavingSharedEdit(false);
    }
  }

  async function handlePushLatestOwnerItem(share: DecryptedOutgoingShareView) {
    if (!sessionId || !share.sourceItemId) return;
    const localEntry = vaultItemById.get(share.sourceItemId);
    if (!localEntry) {
      showDetailError("Source item is no longer active in your vault.");
      return;
    }
    setSavingSharedEdit(true);

    try {
      const sanitized = structuredClone(localEntry.plaintext);
      delete sanitized.attachments;
      delete sanitized.collectionIds;
      if (sanitized.schema === 1) {
        delete sanitized.collections;
      }
      const res = await requestVault({
        action: "sharing-update-item",
        sessionId,
        shareId: share.shareId,
        plaintext: sanitized,
      });
      if ("error" in res) {
        showDetailError(res.error);
        return;
      }
      showNotice("Synced latest vault edits to shared package.");
      await loadOverview(true);
    } catch {
      showDetailError("Couldn’t sync vault item to share.");
    } finally {
      setSavingSharedEdit(false);
    }
  }

  function openManageAccessModal(share: DecryptedOutgoingShareView) {
    setManageShare(share);
    setManagePermission(share.permission);
    if (!share.expiresAt) {
      setManageExpirationPreset("never");
      setManageCustomDate("");
    } else {
      setManageExpirationPreset("custom");
      setManageCustomDate(
        new Date(share.expiresAt * 1000).toISOString().slice(0, 10),
      );
    }
  }

  async function handleSaveAccessPolicy() {
    if (!sessionId || !manageShare) return;
    const computedExpires = computeExpiresAtSeconds(
      manageExpirationPreset,
      manageCustomDate,
    );
    if (computedExpires === "invalid") {
      showManageError("Choose a valid future expiration date.");
      return;
    }
    setManagingBusy(true);

    try {
      const res = await requestVault({
        action: "sharing-update-access",
        sessionId,
        shareId: manageShare.shareId,
        recipientEmail: manageShare.recipientEmail,
        permission: managePermission,
        expiresAt: computedExpires ?? null,
      });
      if ("error" in res) {
        showManageError(res.error);
        return;
      }
      setManageShare(null);
      showNotice(`Updated access for ${manageShare.recipientEmail}.`);
      await loadOverview(true);
    } catch {
      showManageError("Couldn’t update share access.");
    } finally {
      setManagingBusy(false);
    }
  }

  async function handleConfirmRevoke() {
    if (!sessionId || !confirmRevoke) return;
    setRevokingBusy(true);

    try {
      const res = await requestVault({
        action: "sharing-revoke",
        sessionId,
        shareId: confirmRevoke.shareId,
      });
      if ("error" in res) {
        showError(res.error);
        return;
      }
      const msg = confirmRevoke.isIncomingLeave
        ? `Removed shared item from ${confirmRevoke.label}.`
        : `Revoked access for ${confirmRevoke.label}.`;
      setConfirmRevoke(null);
      setInspectedIncomingId(null);
      setInspectedOutgoingId(null);
      showNotice(msg);
      await loadOverview(true);
    } catch {
      showError("Couldn’t revoke shared access.");
    } finally {
      setRevokingBusy(false);
    }
  }

  async function openHistory(shareId: string, title: string) {
    if (!sessionId) return;
    setHistoryModal({
      shareId,
      title,
      events: [],
      loading: true,
      error: "",
    });
    try {
      const res = await requestVault({
        action: "sharing-history",
        sessionId,
        shareId,
      });
      if ("error" in res) {
        setHistoryModal((prev) =>
          prev ? { ...prev, loading: false, error: res.error } : null,
        );
        return;
      }
      if ("shareHistory" in res) {
        setHistoryModal((prev) =>
          prev
            ? { ...prev, loading: false, events: res.shareHistory.events }
            : null,
        );
      }
    } catch {
      setHistoryModal((prev) =>
        prev
          ? { ...prev, loading: false, error: "Couldn’t load sharing history." }
          : null,
      );
    }
  }

function formatExtensionSharePermission(permission: SharePermission): string {
  switch (permission) {
    case "full":
      return "Full access";
    case "edit":
      return "Can edit";
    case "autofill":
      return "Can autofill";
    default:
      return "Can view";
  }
}

  const activeInspectShare = inspectedIncoming ?? inspectedOutgoing;
  const activeInspectCanEdit = Boolean(
    activeInspectShare &&
    activeInspectShare.plaintext &&
    !activeInspectShare.expired &&
    activeInspectShare.status !== "revoked" &&
    activeInspectShare.status !== "declined" &&
    (inspectedOutgoing ||
      (inspectedIncoming &&
        inspectedIncoming.status === "accepted" &&
        sharePermissionAllowsEdit(inspectedIncoming.permission))),
  );

  const empty =
    overview &&
    !overview.incoming.length &&
    !overview.outgoing.length &&
    !overview.trustedPins.length;
  const linkItem = selectedIds.length === 1 ? vaultItemById.get(selectedIds[0] ?? "")?.plaintext : undefined;
  const linkEligible = linkItem && (linkItem.schema === 1 || linkItem.type === "SECURE_NOTE");
  const canShare = Boolean(sessionId && overview?.cloudAvailable && activeVaultItems.length);

  return (
    <div className="vault-page">
      <PageHeader title="Sharing Center">
        <div className="flex flex-wrap items-center gap-2">
          {sessionId && overview?.cloudAvailable && (
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => void manageLinks()}
            >
              Active links
            </Button>
          )}
          <Button
            type="button"
            variant="ghost"
            size="icon"
            aria-label="Refresh"
            title="Refresh"
            disabled={loading || refreshing}
            onClick={() => void loadOverview(true)}
          >
            <RefreshCw
              className={cn("size-4", refreshing && "animate-spin")}
              aria-hidden="true"
            />
          </Button>
          {overview && (
            <Button
              size="icon"
              variant="ghost"
              aria-label="Sharing settings"
              title="Sharing settings"
              onClick={() => setShowOwnSafetyCode(true)}
            >
              <SlidersHorizontal className="size-4" aria-hidden="true" />
            </Button>
          )}
          {!empty && overview && (
            <Button
              type="button"
              variant="primary"
              disabled={!canShare}
              onClick={() => openCreateDialog()}
            >
              <Plus aria-hidden="true" />
              <span>Share items</span>
            </Button>
          )}
        </div>
      </PageHeader>

      {linksOpen && (
        <ModalDialog
          open
          title="Active sharing links"
          onClose={() => { setLinksOpen(false); setActiveLinks([]); }}
          dismissible={!linksBusy}
          description="Revoking a link prevents its recipient from opening it. Any information already viewed can still be kept."
        >
          {linksBusy && (
            <p role="status" className="text-sm text-muted">
              Updating active links…
            </p>
          )}
          {!linksBusy && !linksUnavailable && !activeLinks.length && (
            <p className="text-sm text-muted">No active links.</p>
          )}
          <ul className="m-0 max-h-80 list-none overflow-auto p-0">
            {activeLinks.map(({ linkId, expiresAt }) => (
              <li key={linkId} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                <p className="m-0 text-sm">Link {linkId.slice(0, 8)} · Expires {formatDateTime(expiresAt)}</p>
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  aria-label={`Revoke link ${linkId.slice(0, 8)}`}
                  disabled={linksBusy}
                  onClick={() => void manageLinks(linkId)}
                >
                  Revoke link
                </Button>
              </li>
            ))}
          </ul>
        </ModalDialog>
      )}

      {overview && !overview.cloudAvailable && (
        <StatusBanner tone="warning">
          Sign in to cloud sync to share items with another PassLuma account.
        </StatusBanner>
      )}
      {overview?.cloudAvailable && !sessionId && (
        <StatusBanner tone="warning">
          Sharing requires an active cloud session. Reconnect to the internet or sign in again.
        </StatusBanner>
      )}

      {overview && (
        <ModalDialog
          open={showOwnSafetyCode}
          onClose={() => setShowOwnSafetyCode(false)}
          title="Sharing settings"
        >
          <div className="space-y-3">
            <h2 className="text-base font-medium">Your safety code</h2>
            <p className="text-sm text-muted">
              When someone shares with you for the first time, compare this code
              by phone or in another trusted conversation.
            </p>
            <code className="block text-sm">
              {overview.identity.fingerprintId}
            </code>
            <div className="rounded-md bg-elevated p-3 font-mono">
              {formatSafetyCodeRows(overview.identity.safetyCode).map((row) => (
                <div key={row}>{row}</div>
              ))}
            </div>
            <div className="flex flex-wrap justify-between gap-2">
              <Button
                variant="secondary"
                onClick={() =>
                  void copyWithAutoClear(
                    overview.identity.safetyCode,
                    clipboardClearSeconds,
                    false,
                  ).then(() => showNotice("Safety code copied."))
                }
              >
                <Copy className="size-4" />
                Copy code
              </Button>
              <Button
                variant="ghost"
                onClick={() => {
                  setShowOwnSafetyCode(false);
                  setConfirmRotateIdentity(true);
                }}
              >
                Rotate sharing keys
              </Button>
            </div>
          </div>
        </ModalDialog>
      )}

      {empty ? (
        <section className="flex flex-1 min-h-[min(64vh,40rem)] flex-col items-center justify-center rounded-lg border border-border bg-surface px-6 py-16 text-center">
          <VaultItemIcon
            type="LOGIN"
            size="lg"
            className="mb-5"
            icon={<VaultSharingIcon className="size-5" aria-hidden="true" />}
          />
          <h2 className="m-0 text-xl font-medium text-heading">
            Start sharing items
          </h2>
          <p className="mb-6 mt-2 max-w-xs text-sm text-muted">
            {activeVaultItems.length
              ? "Share a login or secure note with someone you trust."
              : "Add an item to your vault to start sharing."}
          </p>
          <Button
            variant="primary"
            disabled={!canShare}
            onClick={openCreateDialog}
          >
            Start sharing <ArrowRight className="size-4" aria-hidden="true" />
          </Button>
        </section>
      ) : overview ? (
        <>
          <div
            role="tablist"
            aria-label="Sharing Center views"
            className="flex flex-wrap items-center gap-4 border-b border-border"
          >
            <button
              type="button"
              role="tab"
              aria-selected={tab === "incoming"}
              onClick={() => setTab("incoming")}
              className={cn(
                "inline-flex items-center gap-2 border-b-2 px-1 py-3 text-sm font-medium cursor-pointer transition-colors",
                tab === "incoming"
                  ? "border-accent-text text-fg"
                  : "border-transparent text-muted hover:text-fg",
              )}
            >
              <span>Shared with me</span>
              {pendingIncomingCount > 0 && (
                <Badge variant="warning">{pendingIncomingCount} pending</Badge>
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "outgoing"}
              onClick={() => setTab("outgoing")}
              className={cn(
                "inline-flex items-center gap-2 border-b-2 px-1 py-3 text-sm font-medium cursor-pointer transition-colors",
                tab === "outgoing"
                  ? "border-accent-text text-fg"
                  : "border-transparent text-muted hover:text-fg",
              )}
            >
              <span>Shared by me</span>
              {overview && overview.outgoing.length > 0 && (
                <Badge variant="neutral">{overview.outgoing.length}</Badge>
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "contacts"}
              onClick={() => setTab("contacts")}
              className={cn(
                "inline-flex items-center gap-2 border-b-2 px-1 py-3 text-sm font-medium cursor-pointer transition-colors",
                tab === "contacts"
                  ? "border-accent-text text-fg"
                  : "border-transparent text-muted hover:text-fg",
              )}
            >
              <span>Verified contacts</span>
              {overview && overview.trustedPins.length > 0 && (
                <Badge variant="neutral">{overview.trustedPins.length}</Badge>
              )}
            </button>
          </div>

          {tab === "incoming" ? (
            !overview || overview.incoming.length === 0 ? (
              <EmptyState
                icon={Inbox}
                title="No items shared with you"
                description="Encrypted invitations and shared vault items from other PassLuma users will appear here."
              />
            ) : (
              <div className="vault-login-list">
                <ul className="m-0 list-none p-0">
                  {overview.incoming.map((share) => {
                    const title =
                      share.plaintext?.title ||
                      (share.status === "revoked"
                        ? "Revoked shared item"
                        : share.status === "declined"
                          ? "Declined invitation"
                          : "Encrypted shared item");
                    const itemType = share.plaintext
                      ? getVaultRecordType(share.plaintext)
                      : "LOGIN";
                    return (
                      <li
                        key={share.shareId}
                        className="vault-login-row px-6 py-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="flex min-w-0 items-center gap-3">
                            <VaultItemIcon
                              type={itemType}
                              title={title}
                              url={
                                share.plaintext?.schema === 1
                                  ? share.plaintext.url
                                  : undefined
                              }
                              innerBackground={
                                share.plaintext?.schema === 2 &&
                                share.plaintext.type === "SECURE_NOTE"
                                  ? getSecureNoteColorHex(share.plaintext.color)
                                  : undefined
                              }
                            />
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="vault-login-name truncate">
                                  {title}
                                </span>
                                <ShareStatusBadge
                                  status={share.status}
                                  expired={share.expired}
                                />
                                <Badge variant="neutral">
                                  {formatExtensionSharePermission(
                                    share.permission,
                                  )}
                                </Badge>
                              </div>
                              <p className="m-0 truncate text-[13px] text-muted">
                                From {share.ownerEmail}
                                {share.expiresAt
                                  ? ` · Expires ${formatDateTime(share.expiresAt)}`
                                  : ""}
                              </p>
                              {share.decryptionError && (
                                <p className="m-0 text-xs text-danger-text">
                                  {share.decryptionError}
                                </p>
                              )}
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {share.status === "pending" && !share.expired && (
                              <>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="primary"
                                  aria-label={`Accept shared item from ${share.ownerEmail}`}
                                  onClick={() =>
                                    void handleRespond(share, "accept")
                                  }
                                >
                                  <Check className="size-4" aria-hidden="true" />
                                  <span>Accept</span>
                                </Button>
                                <Button
                                  type="button"
                                  size="sm"
                                  variant="secondary"
                                  aria-label={`Decline shared item from ${share.ownerEmail}`}
                                  onClick={() =>
                                    void handleRespond(share, "decline")
                                  }
                                >
                                  <XCircle
                                    className="size-4"
                                    aria-hidden="true"
                                  />
                                  <span>Decline</span>
                                </Button>
                              </>
                            )}
                            {share.plaintext && !share.expired && (
                              <Button
                                type="button"
                                size="sm"
                                variant="secondary"
                                aria-label={`Open shared item ${title}`}
                                onClick={() => {
                                  setEditingSharedPlaintext(null);
                                  setInspectedOutgoingId(null);
                                  setInspectedIncomingId(share.shareId);
                                }}
                              >
                                <span>View</span>
                              </Button>
                            )}
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              aria-label={`Sharing history for ${title}`}
                              onClick={() =>
                                void openHistory(share.shareId, title)
                              }
                            >
                              <History className="size-4" aria-hidden="true" />
                            </Button>
                            {share.status === "accepted" && (
                              <Button
                                type="button"
                                size="icon"
                                variant="ghost"
                                aria-label={`Remove shared item from ${share.ownerEmail}`}
                                onClick={() =>
                                  setConfirmRevoke({
                                    shareId: share.shareId,
                                    label: share.ownerEmail,
                                    isIncomingLeave: true,
                                  })
                                }
                              >
                                <Trash2
                                  className="size-4 text-danger-text"
                                  aria-hidden="true"
                                />
                              </Button>
                            )}
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            )
          ) : tab === "outgoing" ? (
            !overview || overview.outgoing.length === 0 ? (
              <EmptyState
                icon={VaultSharingIcon}
                title="You haven’t shared any items yet"
                description="Share individual logins, notes, payment details, or IDs end-to-end encrypted with verified PassLuma contacts."
              >
                {canShare && (
                  <Button
                    type="button"
                    variant="primary"
                    onClick={() => openCreateDialog()}
                  >
                    <Plus aria-hidden="true" />
                    <span>Share an item</span>
                  </Button>
                )}
              </EmptyState>
            ) : (
              <div className="vault-login-list">
                <ul className="m-0 list-none p-0">
                  {overview.outgoing.map((share) => {
                    const sourceItem = share.sourceItemId
                      ? vaultItemById.get(share.sourceItemId)
                      : undefined;
                    const title =
                      share.plaintext?.title ||
                      sourceItem?.plaintext.title ||
                      "Shared vault item";
                    const itemType = share.plaintext
                      ? getVaultRecordType(share.plaintext)
                      : sourceItem
                        ? getVaultRecordType(sourceItem.plaintext)
                        : "LOGIN";
                    const active =
                      share.status !== "revoked" && share.status !== "declined";
                    return (
                      <li
                        key={share.shareId}
                        className="vault-login-row px-6 py-3"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-3">
                          <div className="flex min-w-0 items-center gap-3">
                            <VaultItemIcon
                              type={itemType}
                              title={title}
                              url={
                                share.plaintext?.schema === 1
                                  ? share.plaintext.url
                                  : undefined
                              }
                              innerBackground={
                                share.plaintext?.schema === 2 &&
                                share.plaintext.type === "SECURE_NOTE"
                                  ? getSecureNoteColorHex(share.plaintext.color)
                                  : undefined
                              }
                            />
                            <div className="min-w-0 space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="vault-login-name truncate">
                                  {title}
                                </span>
                                <ShareStatusBadge
                                  status={share.status}
                                  expired={share.expired}
                                />
                                <Badge variant="neutral">
                                  {formatExtensionSharePermission(
                                    share.permission,
                                  )}
                                </Badge>
                              </div>
                              <p className="m-0 truncate text-[13px] text-muted">
                                To {share.recipientEmail}
                                {share.expiresAt
                                  ? ` · Expires ${formatDateTime(share.expiresAt)}`
                                  : " · No expiration"}
                              </p>
                            </div>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {share.plaintext && active && !share.expired && (
                              <Button
                                type="button"
                                size="sm"
                                variant="secondary"
                                aria-label={`Inspect outgoing share for ${share.recipientEmail}`}
                                onClick={() => {
                                  setEditingSharedPlaintext(null);
                                  setInspectedIncomingId(null);
                                  setInspectedOutgoingId(share.shareId);
                                }}
                              >
                                <span>Inspect</span>
                              </Button>
                            )}
                            {active && (
                              <Button
                                type="button"
                                size="sm"
                                variant="secondary"
                                aria-label={`Manage access for ${share.recipientEmail}`}
                                onClick={() => openManageAccessModal(share)}
                              >
                                <SlidersHorizontal
                                  className="size-3.5"
                                  aria-hidden="true"
                                />
                                <span>Access</span>
                              </Button>
                            )}
                            <Button
                              type="button"
                              size="icon"
                              variant="ghost"
                              aria-label={`Sharing history for ${title}`}
                              onClick={() =>
                                void openHistory(share.shareId, title)
                              }
                            >
                              <History className="size-4" aria-hidden="true" />
                            </Button>
                            {active && (
                              <Button
                                type="button"
                                size="sm"
                                variant="destructive"
                                aria-label={`Revoke access for ${share.recipientEmail}`}
                                onClick={() =>
                                  setConfirmRevoke({
                                    shareId: share.shareId,
                                    label: share.recipientEmail,
                                    isIncomingLeave: false,
                                  })
                                }
                              >
                                <span>Revoke</span>
                              </Button>
                            )}
                          </div>
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </div>
            )
          ) : !overview || overview.trustedPins.length === 0 ? (
            <EmptyState
              icon={UserCheck}
              title="No verified contacts yet"
              description="People you verify while sharing will appear here."
            />
          ) : (
            <div className="vault-login-list">
              <ul className="m-0 list-none p-0">
                {overview.trustedPins.map((pin) => (
                  <li
                    key={pin.subject}
                    className="vault-login-row px-6 py-3.5"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <UserCheck
                            className="size-4 text-success-text"
                            aria-hidden="true"
                          />
                          <span className="vault-login-name">
                            {pin.email}
                          </span>
                          <Badge variant="success">Verified</Badge>
                        </div>
                        <p className="m-0 text-xs text-muted">
                          Fingerprint ID:{" "}
                          <code className="rounded bg-elevated px-1 py-0.5 font-mono text-xs text-fg">
                            {pin.fingerprintId}
                          </code>{" "}
                          · Verified {formatDateTime(pin.verifiedAt)}
                        </p>
                        <p className="m-0 font-mono text-xs text-muted">
                          {pin.safetyCode}
                        </p>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </>
      ) : loading ? (
        <PassLumaLoader
          size="sm"
          label="Loading shared items…"
          className="py-16"
        />
      ) : null}

      {createOpen && (
        <VaultDrawer
          icon={
            <VaultItemIcon
              type="LOGIN"
              size="lg"
              icon={<VaultSharingIcon className="size-5" aria-hidden="true" />}
            />
          }
          onClose={() => {
            if (!creatingShare && !lookingUpRecipient) {
              setCreateOpen(false);
              setLinkResult(null);
              setLinkCopied(false);
            }
          }}
          dismissible={!creatingShare && !lookingUpRecipient}
          title={
            step === "items"
              ? "Select items to share"
              : step === "recipient"
                ? "Who are you sharing with?"
                : step === "link"
                  ? linkResult
                    ? "Link created"
                    : "Share by link"
                  : "Review and share"
          }
          focusOnTitleChange
        >
          <section className="vault-login-form-body vault-drawer-body">
            {step === "items" ? (
              <ShareItemPicker
                items={activeVaultItems}
                selected={selectedIds}
                onChange={setSelectedIds}
              />
            ) : (
              <div className="space-y-4">
                <VaultDrawerError message={createError} />
                <div className="flex items-center justify-between gap-3 border-b border-border-subtle pb-4">
                  <div className="max-h-28 min-w-0 overflow-auto">
                    {selectedIds.map((id) => {
                      const item = vaultItemById.get(id)?.plaintext;
                      return (
                        <div className="flex items-center gap-3 py-1" key={id}>
                          {item && (
                            <VaultItemIcon
                              type={getVaultRecordType(item)}
                              title={item.title}
                              url={item.schema === 1 ? item.url : undefined}
                              innerBackground={
                                item.schema === 2 && item.type === "SECURE_NOTE"
                                  ? getSecureNoteColorHex(item.color)
                                  : undefined
                              }
                            />
                          )}
                          <span className="truncate">
                            {item?.title || "Untitled"}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                  <Button
                    variant="ghost"
                    size="sm"
                    disabled={
                      creatingShare || lookingUpRecipient || !!linkResult
                    }
                    onClick={() => setStep("items")}
                  >
                    Edit selection
                  </Button>
                </div>

                {step === "link" ? (
                  <div className="space-y-4">
                    <p className="text-sm text-muted">
                      {linkResult
                        ? "Send this link directly to the person you want to share with."
                        : "Anyone with this link can open the item once, without a PassLuma account. They can keep a copy of what they see."}
                    </p>
                    <div className="rounded-md border border-border-subtle p-3 text-sm">
                      {linkResult
                        ? `Expires ${formatDateTime(linkResult.expiresAt)}`
                        : "Expires in 24 hours"}{" "}
                      · 1 view
                    </div>
                    {!linkResult && (
                      <p className="text-sm text-muted">
                        {vaultItemById.get(selectedIds[0] ?? "")?.plaintext
                          .schema === 1
                          ? "Includes the login name, username, email, password, and website."
                          : "Includes the note title and text."}
                      </p>
                    )}
                    {linkResult && (
                      <Input
                        aria-label="Sharing link"
                        readOnly
                        value={linkResult.url}
                        onFocus={(e) => e.target.select()}
                      />
                    )}
                    {linkResult?.linkId && (
                      <p className="text-sm text-muted">
                        Link {linkResult.linkId.slice(0, 8)} · Manage it under
                        Active links.
                      </p>
                    )}
                  </div>
                ) : step === "recipient" ? (
                  <>
                    <div className="space-y-1.5">
                      <Label htmlFor="share-recipient-email">
                        Recipient email
                      </Label>
                      <div className="flex items-center gap-2">
                        <Input
                          id="share-recipient-email"
                          type="email"
                          autoCorrect="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          list="sharing-contacts"
                          placeholder="Enter their PassLuma email"
                          disabled={creatingShare || lookingUpRecipient}
                          value={recipientEmail}
                          onChange={(e) => {
                            setRecipientEmail(e.target.value);
                            if (recipientLookup) {
                              setRecipientLookup(null);
                              setVerifiedRecipientBox(false);
                            }
                          }}
                        />
                        <datalist id="sharing-contacts">
                          {overview?.trustedPins.map((pin) => (
                            <option key={pin.subject} value={pin.email} />
                          ))}
                        </datalist>
                        <Button
                          type="button"
                          variant="secondary"
                          disabled={
                            creatingShare ||
                            lookingUpRecipient ||
                            !recipientEmail.trim()
                          }
                          onClick={() => void handleLookupRecipient()}
                        >
                          {lookingUpRecipient ? "Checking…" : "Find recipient"}
                        </Button>
                      </div>
                    </div>

                    {recipientLookup && (
                      <div className="space-y-2.5 rounded-md border border-border-subtle bg-bg p-3">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-xs font-semibold text-heading">
                            {recipientLookup.email}
                          </span>
                          {recipientLookup.pinStatus === "verified" && (
                            <Badge variant="success">Verified</Badge>
                          )}
                          {recipientLookup.pinStatus === "unverified" && (
                            <Badge variant="warning">
                              First-time recipient
                            </Badge>
                          )}
                          {recipientLookup.pinStatus === "key_changed" && (
                            <Badge variant="danger">Key changed</Badge>
                          )}
                        </div>

                        {recipientLookup.pinStatus === "key_changed" && (
                          <StatusBanner tone="danger">
                            Security warning: {recipientLookup.email}’s public
                            key changed from{" "}
                            {recipientLookup.previousFingerprintId} to{" "}
                            {recipientLookup.fingerprintId}. Confirm their new
                            60-digit Safety Code out-of-band before sharing!
                          </StatusBanner>
                        )}

                        {recipientLookup.pinStatus !== "verified" && (
                          <>
                            <p className="m-0 text-xs text-muted">
                              Compare this safety code with your recipient by
                              phone or another trusted channel. Code ID:{" "}
                              <code className="rounded bg-elevated px-1 py-0.5 font-mono text-xs text-fg">
                                {recipientLookup.fingerprintId}
                              </code>
                            </p>
                            <div className="space-y-0.5 font-mono text-xs tracking-wider text-fg">
                              {formatSafetyCodeRows(
                                recipientLookup.safetyCode,
                              ).map((row, idx) => (
                                <div key={idx}>{row}</div>
                              ))}
                            </div>
                          </>
                        )}
                        {recipientLookup.pinStatus !== "verified" && (
                          <label className="mt-2 flex cursor-pointer items-start gap-2 text-xs text-fg">
                            <Checkbox
                              checked={verifiedRecipientBox}
                              disabled={creatingShare}
                              onChange={(e) =>
                                setVerifiedRecipientBox(e.target.checked)
                              }
                            />
                            <span>
                              {recipientLookup.pinStatus === "key_changed"
                                ? "I compared the new safety code with my recipient"
                                : "I compared the safety code with my recipient"}
                            </span>
                          </label>
                        )}
                      </div>
                    )}

                    <div className="border-t border-border-subtle pt-3">
                      <Button
                        variant="secondary"
                        disabled={
                          lookingUpRecipient ||
                          selectedIds.length !== 1 ||
                          !linkEligible
                        }
                        onClick={() => {
                          setCreateError("");
                          setLinkResult(null);
                          setLinkCopied(false);
                          setStep("link");
                        }}
                      >
                        <Link2 className="size-4" />
                        Share by link
                      </Button>
                      <p className="mt-2 text-xs text-muted">
                        Share one login or secure note with someone who doesn’t
                        use PassLuma.
                      </p>
                    </div>
                  </>
                ) : (
                  <>
                    <p className="text-sm">
                      Sharing with <strong>{recipientLookup?.email}</strong>
                    </p>
                    <div className="grid gap-3 sm:grid-cols-2">
                      <div className="space-y-1.5">
                        <Label htmlFor="share-permission-select">
                          Permission
                        </Label>
                        <Select
                          id="share-permission-select"
                          className="w-full"
                          disabled={creatingShare}
                          value={sharePermission}
                          onChange={(e) =>
                            setSharePermission(
                              e.target.value as SharePermission,
                            )
                          }
                        >
                          <option value="full">
                            Full access (can edit &amp; manage sharing)
                          </option>
                          <option value="edit">
                            Can edit (can view, use &amp; edit)
                          </option>
                          <option value="read">
                            Can view (can view &amp; copy)
                          </option>
                          <option value="autofill">
                            Can autofill (autofill without revealing)
                          </option>
                        </Select>
                      </div>

                      <div className="space-y-1.5">
                        <Label htmlFor="share-expiration-select">
                          Expiration
                        </Label>
                        <Select
                          id="share-expiration-select"
                          className="w-full"
                          disabled={creatingShare}
                          value={expirationPreset}
                          onChange={(e) =>
                            setExpirationPreset(
                              e.target.value as ExpirationPreset,
                            )
                          }
                        >
                          <option value="never">No expiration</option>
                          <option value="24h">24 hours</option>
                          <option value="7d">7 days</option>
                          <option value="30d">30 days</option>
                          <option value="custom">Custom date</option>
                        </Select>
                      </div>
                    </div>

                    {expirationPreset === "custom" && (
                      <div className="space-y-1.5">
                        <Label htmlFor="share-custom-date">
                          Expiration date
                        </Label>
                        <Input
                          id="share-custom-date"
                          type="date"
                          disabled={creatingShare}
                          value={customExpirationDate}
                          onChange={(e) =>
                            setCustomExpirationDate(e.target.value)
                          }
                        />
                      </div>
                    )}

                    <div className="flex items-start gap-2 rounded-md border border-border-subtle bg-elevated px-3 py-2.5 text-xs text-muted">
                      <AlertTriangle
                        className="mt-0.5 size-4 shrink-0 text-warning-text"
                        aria-hidden="true"
                      />
                      <span>{REVOCATION_WARNING_COPY}</span>
                    </div>
                  </>
                )}
              </div>
            )}
          </section>
          <footer className="vault-detail-footer">
            {step === "items" ? (
              <>
                <Button
                  type="button"
                  variant="neutral"
                  onClick={() => setCreateOpen(false)}
                >
                  Cancel
                </Button>
                <Button
                  variant="primary"
                  disabled={!selectedIds.length}
                  onClick={() => {
                    setCreateError("");
                    setStep("recipient");
                  }}
                >
                  Next
                </Button>
              </>
            ) : step === "link" ? (
              <>
                {linkResult ? (
                  <>
                    <Button
                      variant="secondary"
                      onClick={() => setCreateOpen(false)}
                    >
                      Done
                    </Button>
                    <Button
                      variant="primary"
                      onClick={async () => {
                        try {
                          await copyWithAutoClear(
                            linkResult.url,
                            clipboardClearSeconds,
                            true,
                          );
                          setLinkCopied(true);
                        } catch {
                          showError(
                            "Select the link and copy it manually.",
                          );
                        }
                      }}
                    >
                      {linkCopied ? "Copied" : "Copy link"}
                    </Button>
                  </>
                ) : (
                  <>
                    <Button
                      variant="secondary"
                      disabled={creatingShare}
                      onClick={() => setStep("recipient")}
                    >
                      Back
                    </Button>
                    <Button
                      variant="primary"
                      disabled={creatingShare || !sessionId}
                      onClick={() => void createLink()}
                    >
                      {creatingShare ? "Creating…" : "Generate link"}
                    </Button>
                  </>
                )}
              </>
            ) : step === "recipient" ? (
              <>
                <Button
                  variant="secondary"
                  disabled={lookingUpRecipient}
                  onClick={() => setStep("items")}
                >
                  Back
                </Button>
                <Button
                  variant="primary"
                  disabled={!recipientLookup || !verifiedRecipientBox}
                  onClick={() => setStep("review")}
                >
                  Next
                </Button>
              </>
            ) : (
              <>
                <Button
                  type="button"
                  variant="secondary"
                  disabled={creatingShare}
                  onClick={() => setStep("recipient")}
                >
                  Back
                </Button>
                <Button
                  type="button"
                  variant="primary"
                  disabled={
                    creatingShare ||
                    !recipientLookup ||
                    (recipientLookup.pinStatus !== "verified" &&
                      !verifiedRecipientBox)
                  }
                  onClick={() => void handleCreateShare()}
                >
                  <Send className="size-4" aria-hidden="true" />
                  <span>{creatingShare ? "Sending…" : "Share"}</span>
                </Button>
              </>
            )}
          </footer>
        </VaultDrawer>
      )}

      {/* Shared Item Detail & Collaborative Editor Modal */}
      <ModalDialog
        open={Boolean(activeInspectShare)}
        onClose={() => {
          if (savingSharedEdit) return;
          setInspectedIncomingId(null);
          setInspectedOutgoingId(null);
          setEditingSharedPlaintext(null);
        }}
        dismissible={!savingSharedEdit}
        title={activeInspectShare?.plaintext?.title || "Encrypted shared item"}
        description={
          inspectedIncoming
            ? `Shared by ${inspectedIncoming.ownerEmail} · ${formatExtensionSharePermission(inspectedIncoming.permission)}`
            : inspectedOutgoing
              ? `Shared with ${inspectedOutgoing.recipientEmail} · ${formatExtensionSharePermission(inspectedOutgoing.permission)}`
              : undefined
        }
        className="w-[min(36rem,calc(100vw-2rem))]"
      >
        {activeInspectShare?.plaintext && (
          <div className="space-y-4">
            {inspectedIncoming && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border-subtle bg-elevated px-3 py-2 text-xs text-muted">
                <span>
                  Sender Fingerprint:{" "}
                  <code className="font-mono text-fg">
                    {inspectedIncoming.ownerFingerprintId}
                  </code>
                </span>
                <Badge variant="accent">
                  Signed by {inspectedIncoming.authorRole}
                </Badge>
              </div>
            )}

            {!editingSharedPlaintext ? (
              <>
                <SharedItemFieldsView
                  plaintext={activeInspectShare.plaintext}
                  clipboardClearSeconds={clipboardClearSeconds}
                />

                <div className="flex flex-wrap items-center justify-between gap-2 pt-2">
                  <div className="flex flex-wrap items-center gap-2">
                    {activeInspectCanEdit && (
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        onClick={() =>
                          setEditingSharedPlaintext(
                            structuredClone(activeInspectShare.plaintext!),
                          )
                        }
                      >
                        <Edit3 className="size-3.5" aria-hidden="true" />
                        <span>Edit shared item</span>
                      </Button>
                    )}
                    {inspectedOutgoing?.sourceItemId &&
                      vaultItemById.has(inspectedOutgoing.sourceItemId) && (
                        <Button
                          type="button"
                          size="sm"
                          variant="secondary"
                          disabled={savingSharedEdit}
                          onClick={() =>
                            void handlePushLatestOwnerItem(inspectedOutgoing)
                          }
                        >
                          <RefreshCw className="size-3.5" aria-hidden="true" />
                          <span>Sync latest vault item</span>
                        </Button>
                      )}
                  </div>
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    onClick={() => {
                      setInspectedIncomingId(null);
                      setInspectedOutgoingId(null);
                    }}
                  >
                    Close
                  </Button>
                </div>
              </>
            ) : (
              <div className="space-y-3">
                <div className="space-y-1">
                  <Label htmlFor="shared-edit-title">Title</Label>
                  <Input
                    id="shared-edit-title"
                    disabled={savingSharedEdit}
                    value={editingSharedPlaintext.title}
                    onChange={(e) =>
                      setEditingSharedPlaintext({
                        ...editingSharedPlaintext,
                        title: e.target.value,
                      })
                    }
                  />
                </div>

                {editingSharedPlaintext.schema === 1 && (
                  <>
                    <div className="space-y-1">
                      <Label htmlFor="shared-edit-username">Username</Label>
                      <Input
                        id="shared-edit-username"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        disabled={savingSharedEdit}
                        value={editingSharedPlaintext.username}
                        onChange={(e) =>
                          setEditingSharedPlaintext({
                            ...editingSharedPlaintext,
                            username: e.target.value,
                          })
                        }
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="shared-edit-password">Password</Label>
                      <PasswordInput
                        id="shared-edit-password"
                        disabled={savingSharedEdit}
                        value={editingSharedPlaintext.password}
                        onChange={(e) =>
                          setEditingSharedPlaintext({
                            ...editingSharedPlaintext,
                            password: e.target.value,
                          })
                        }
                      />
                    </div>
                    <div className="space-y-1">
                      <Label htmlFor="shared-edit-url">Website</Label>
                      <Input
                        id="shared-edit-url"
                        autoCorrect="off"
                        autoCapitalize="none"
                        spellCheck={false}
                        disabled={savingSharedEdit}
                        value={editingSharedPlaintext.url}
                        onChange={(e) =>
                          setEditingSharedPlaintext({
                            ...editingSharedPlaintext,
                            url: e.target.value,
                          })
                        }
                      />
                    </div>
                  </>
                )}

                {editingSharedPlaintext.schema === 2 &&
                  editingSharedPlaintext.type === "API_KEY" && (
                    <div className="space-y-1">
                      <Label htmlFor="shared-edit-apikey">API Key</Label>
                      <PasswordInput
                        id="shared-edit-apikey"
                        disabled={savingSharedEdit}
                        value={editingSharedPlaintext.apiKey}
                        onChange={(e) =>
                          setEditingSharedPlaintext({
                            ...editingSharedPlaintext,
                            apiKey: e.target.value,
                          })
                        }
                      />
                    </div>
                  )}

                {editingSharedPlaintext.schema === 2 &&
                  editingSharedPlaintext.type === "WIFI_CREDENTIAL" && (
                    <div className="space-y-1">
                      <Label htmlFor="shared-edit-wifi-pwd">
                        Wi-Fi Password
                      </Label>
                      <PasswordInput
                        id="shared-edit-wifi-pwd"
                        disabled={savingSharedEdit}
                        value={editingSharedPlaintext.password}
                        onChange={(e) =>
                          setEditingSharedPlaintext({
                            ...editingSharedPlaintext,
                            password: e.target.value,
                          })
                        }
                      />
                    </div>
                  )}

                <div className="space-y-1">
                  <Label htmlFor="shared-edit-notes">Notes</Label>
                  <Textarea
                    id="shared-edit-notes"
                    rows={4}
                    disabled={savingSharedEdit}
                    value={editingSharedPlaintext.notes}
                    onChange={(e) =>
                      setEditingSharedPlaintext({
                        ...editingSharedPlaintext,
                        notes: e.target.value,
                      })
                    }
                  />
                </div>

                <div className="flex justify-end gap-2 pt-2">
                  <Button
                    type="button"
                    variant="secondary"
                    disabled={savingSharedEdit}
                    onClick={() => setEditingSharedPlaintext(null)}
                  >
                    Cancel
                  </Button>
                  <Button
                    type="button"
                    disabled={savingSharedEdit}
                    onClick={() =>
                      void handleSaveSharedEdit(activeInspectShare.shareId)
                    }
                  >
                    {savingSharedEdit
                      ? "Encrypting & signing…"
                      : "Save shared changes"}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </ModalDialog>

      {/* Manage Access & Key Rotation Modal */}
      <ModalDialog
        open={Boolean(manageShare)}
        onClose={() => {
          if (!managingBusy) setManageShare(null);
        }}
        dismissible={!managingBusy}
        title="Manage access"
        description={
          manageShare
            ? `Choose what ${manageShare.recipientEmail} can do with this item.`
            : undefined
        }
      >
        <div className="space-y-4">
          <div className="space-y-1.5">
            <Label htmlFor="manage-permission-select">Permission</Label>
            <Select
              id="manage-permission-select"
              className="w-full"
              disabled={managingBusy}
              value={managePermission}
              onChange={(e) =>
                setManagePermission(e.target.value as SharePermission)
              }
            >
              <option value="full">
                Full access (can edit &amp; manage sharing)
              </option>
              <option value="edit">
                Can edit (can view, use &amp; edit)
              </option>
              <option value="read">Can view (can view &amp; copy)</option>
              <option value="autofill">
                Can autofill (autofill without revealing)
              </option>
            </Select>
          </div>

          <div className="space-y-1.5">
            <Label htmlFor="manage-expiration-select">Expiration</Label>
            <Select
              id="manage-expiration-select"
              className="w-full"
              disabled={managingBusy}
              value={manageExpirationPreset}
              onChange={(e) =>
                setManageExpirationPreset(e.target.value as ExpirationPreset)
              }
            >
              <option value="never">No expiration</option>
              <option value="24h">24 hours from now</option>
              <option value="7d">7 days from now</option>
              <option value="30d">30 days from now</option>
              <option value="custom">Custom date</option>
            </Select>
          </div>

          {manageExpirationPreset === "custom" && (
            <div className="space-y-1.5">
              <Label htmlFor="manage-custom-date">Expiration date</Label>
              <Input
                id="manage-custom-date"
                type="date"
                disabled={managingBusy}
                value={manageCustomDate}
                onChange={(e) => setManageCustomDate(e.target.value)}
              />
            </div>
          )}

          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              disabled={managingBusy}
              onClick={() => setManageShare(null)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              disabled={managingBusy}
              onClick={() => void handleSaveAccessPolicy()}
            >
              {managingBusy ? "Saving…" : "Save changes"}
            </Button>
          </div>
        </div>
      </ModalDialog>

      {/* Revoke / Leave Share Confirmation Modal */}
      <ModalDialog
        open={Boolean(confirmRevoke)}
        onClose={() => {
          if (!revokingBusy) setConfirmRevoke(null);
        }}
        dismissible={!revokingBusy}
        title={
          confirmRevoke?.isIncomingLeave
            ? "Remove shared item?"
            : "Revoke shared access?"
        }
        description={
          confirmRevoke
            ? confirmRevoke.isIncomingLeave
              ? `You will lose access to this shared item from ${confirmRevoke.label}.`
              : `${confirmRevoke.label} will immediately lose access to fetch or decrypt future versions of this item.`
            : undefined
        }
      >
        <div className="space-y-4">
          <div className="flex items-start gap-2 rounded-md border border-border-subtle bg-elevated px-3 py-2.5 text-xs text-muted">
            <ShieldAlert
              className="mt-0.5 size-4 shrink-0 text-warning-text"
              aria-hidden="true"
            />
            <span>{REVOCATION_WARNING_COPY}</span>
          </div>

          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="secondary"
              autoFocus
              disabled={revokingBusy}
              onClick={() => setConfirmRevoke(null)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={revokingBusy}
              onClick={() => void handleConfirmRevoke()}
            >
              {revokingBusy
                ? "Revoking…"
                : confirmRevoke?.isIncomingLeave
                  ? "Remove item"
                  : "Revoke access"}
            </Button>
          </div>
        </div>
      </ModalDialog>

      {/* Rotate Sharing Identity Confirmation Modal */}
      <ModalDialog
        open={confirmRotateIdentity}
        onClose={() => {
          if (!rotatingIdentity) setConfirmRotateIdentity(false);
        }}
        dismissible={!rotatingIdentity}
        title="Rotate sharing key pair?"
        description="Your contacts will need to verify your new safety code before sharing with you again."
      >
        <div className="flex justify-end gap-2">
          <Button
            type="button"
            variant="secondary"
            autoFocus
            disabled={rotatingIdentity}
            onClick={() => setConfirmRotateIdentity(false)}
          >
            Cancel
          </Button>
          <Button
            type="button"
            disabled={rotatingIdentity}
            onClick={() => void handleRotateIdentity()}
          >
            {rotatingIdentity ? "Rotating…" : "Rotate keys"}
          </Button>
        </div>
      </ModalDialog>

      {/* Sharing History Modal */}
      <ModalDialog
        open={Boolean(historyModal)}
        onClose={() => setHistoryModal(null)}
        title="Sharing history"
        description={historyModal?.title}
      >
        {historyModal && (
          <div className="space-y-3">
            {historyModal.error && (
              <StatusBanner tone="danger">{historyModal.error}</StatusBanner>
            )}
            {historyModal.loading ? (
              <p className="m-0 text-sm text-muted">Loading audit events…</p>
            ) : historyModal.events.length === 0 ? (
              <p className="m-0 text-sm text-muted">No history recorded.</p>
            ) : (
              <ol className="m-0 max-h-72 list-none space-y-2 overflow-y-auto p-0">
                {historyModal.events.map((ev) => (
                  <li
                    key={ev.eventId}
                    className="rounded-md border border-border-subtle bg-bg px-3 py-2 text-xs"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-heading">
                        {formatHistoryEventLabel(ev.eventType)}
                      </span>
                      <Badge variant="neutral">
                        {ev.actorRole === "owner" ? "Owner" : "Recipient"}
                      </Badge>
                    </div>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-muted">
                      <Clock className="size-3" aria-hidden="true" />
                      <span>{formatDateTime(ev.occurredAt)}</span>
                      {ev.permission && (
                        <span>
                          ·{" "}
                          {ev.permission === "edit"
                            ? "Full rights"
                            : "Limited rights"}
                        </span>
                      )}
                      {ev.shareKeyVersion !== undefined && (
                        <span>· Key v{ev.shareKeyVersion}</span>
                      )}
                      {ev.itemRevision !== undefined && (
                        <span>· Rev {ev.itemRevision}</span>
                      )}
                    </div>
                  </li>
                ))}
              </ol>
            )}
            <div className="flex justify-end">
              <Button
                type="button"
                variant="secondary"
                onClick={() => setHistoryModal(null)}
              >
                Close
              </Button>
            </div>
          </div>
        )}
      </ModalDialog>
    </div>
  );
}
