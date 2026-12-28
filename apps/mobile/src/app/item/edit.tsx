import { Ionicons } from "@expo/vector-icons";
import {
  SECURE_NOTE_COLORS,
  WIFI_SECURITY_TYPES,
  sharePermissionAllowsEdit,
  type CredentialCustomField,
  type GovernmentIdDocumentType,
  type PersonalProfileType,
  type SecureNoteColor,
  type VaultItemPlaintext,
  type WifiSecurityType,
} from "@passluma/crypto";
import {
  DEFAULT_PASSWORD_OPTIONS,
  GOVERNMENT_ID_CATALOG,
  detectCardBrand,
  evaluatePasswordStrength,
  formatCardNumber,
  generatePassword,
  getGovernmentIdConfig,
  isValidLuhn,
  parseUrlInfo,
} from "@passluma/vault-core";
import { router, useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import {
  AttachFileActionSheet,
  AttachedFilesModal,
  type AttachSourceChoice,
} from "../../components/AttachedFilesModal";
import { CameraAttachmentModal } from "../../components/CameraAttachmentModal";
import {
  CollectionPickerModal,
  resolveItemCollectionLabels,
} from "../../components/CollectionPickerModal";
import type { PopoverAnchor } from "../../components/GlassPopoverMenu";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { formatSharePermissionLabel } from "../../components/PermissionLevelSheet";
import {
  pickPhoneFileForAttachment,
  pickPhonePhotoForAttachment,
  readCameraPhotoForAttachment,
} from "../../lib/attachments";
import { safeGoBack } from "../../lib/navigation";
import { useVault, type MobileIncomingShare } from "../../lib/vault-context";
import {
  EMAIL_TYPES,
  NAME_TITLES,
  NOTE_COLOR_META,
  PHONE_COUNTRY_CODES,
  PHONE_TYPES,
  entryTitle,
  extractShareIdFromEntryId,
  getCustomFieldValue,
  getPersonalSubtype,
  incomingShareToVaultEntry,
  isLoginItem,
  type PersonalSubtype,
} from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

type EditorKind =
  | "login"
  | "note"
  | "card"
  | "bank"
  | "upi"
  | "id"
  | "personal"
  | "address"
  | "wifi";

const VALID_KINDS = new Set<EditorKind>([
  "login",
  "note",
  "card",
  "bank",
  "upi",
  "id",
  "personal",
  "address",
  "wifi",
]);

const VALID_DOC_TYPES = new Set<GovernmentIdDocumentType>(
  GOVERNMENT_ID_CATALOG.map((d) => d.type),
);

const VALID_PERSONAL_SUBTYPES = new Set<PersonalSubtype>([
  "name",
  "email",
  "phone",
  "address",
  "company",
  "website",
]);

const MAX_NOTE_CHARS = 16384;

const STRENGTH_BAR = [
  { width: "20%", color: "#F06A6A", label: "Very weak password" },
  { width: "35%", color: "#F06A6A", label: "Weak password" },
  { width: "55%", color: "#E8A252", label: "Fair password" },
  { width: "78%", color: "#E8A252", label: "Good password" },
  { width: "100%", color: "#5CC98B", label: "Strong password" },
] as const;

const PERSONAL_MANAGED_CUSTOM_KEYS = new Set([
  "_subtype",
  "Title",
  "Place of birth",
  "Email type",
  "Country code",
  "Phone type",
]);

const ADDRESS_MANAGED_CUSTOM_KEYS = new Set([
  "Building",
  "Floor",
  "Door code",
]);

function isValidOptionalCalendarDate(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return true;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return false;
  const [y, m, d] = trimmed.split("-").map(Number) as [number, number, number];
  const check = new Date(Date.UTC(y, m - 1, d));
  return (
    check.getUTCFullYear() === y &&
    check.getUTCMonth() === m - 1 &&
    check.getUTCDate() === d
  );
}

function SharedItemEditView({ share }: { share: MobileIncomingShare }) {
  const theme = getMobileTheme(useColorScheme());
  const { revokeShareById } = useVault();
  const [deleting, setDeleting] = useState(false);

  const synthetic = useMemo(() => incomingShareToVaultEntry(share), [share]);
  const login = isLoginItem(synthetic.item) ? synthetic.item : null;
  const decrypted = Boolean(share.plaintext);
  const permissionLabel = formatSharePermissionLabel(share.permission);
  const itemName = entryTitle(synthetic.item);
  const usernameVal = login
    ? login.username || login.email || (decrypted ? "This field is empty" : "—")
    : "";
  const hasPassword = Boolean(login?.password);
  const websiteVal = login?.url || "";

  const handleDelete = () => {
    Alert.alert(
      "Delete shared login?",
      "You will lose access to this shared item.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: () => {
            setDeleting(true);
            void revokeShareById(share.shareId)
              .then(() => {
                router.replace("/(tabs)");
              })
              .catch((err) => {
                Alert.alert(
                  "Delete failed",
                  err instanceof Error
                    ? err.message
                    : "Could not remove this shared item.",
                );
              })
              .finally(() => setDeleting(false));
          },
        },
      ],
    );
  };

  return (
    <SafeAreaView
      edges={["top", "bottom"]}
      style={[sharedEditStyles.safe, { backgroundColor: theme.canvas }]}
    >
      <View
        style={[
          sharedEditStyles.header,
          { borderBottomColor: theme.cardBorder },
        ]}
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
          onPress={() => safeGoBack(`/item/share:${share.shareId}`)}
          style={sharedEditStyles.headerBtn}
        >
          <Ionicons name="arrow-back" size={24} color={theme.textPrimary} />
        </Pressable>
        <Text
          style={[sharedEditStyles.headerTitle, { color: theme.textPrimary }]}
        >
          Edit
        </Text>
        <View style={sharedEditStyles.headerBtn}>
          <Ionicons
            name="checkmark"
            size={24}
            color={theme.textMuted}
            style={{ opacity: 0.45 }}
          />
        </View>
      </View>

      <ScrollView
        contentContainerStyle={sharedEditStyles.content}
        showsVerticalScrollIndicator={false}
      >
        {/* permission notice banner */}
        <View
          style={[
            sharedEditStyles.noticeBanner,
            {
              backgroundColor: theme.dark ? "#262C32" : "#DCE1E6",
            },
          ]}
        >
          <Ionicons
            name="information-circle-outline"
            size={20}
            color={theme.textPrimary}
            style={{ marginTop: 1 }}
          />
          <View style={sharedEditStyles.noticeCol}>
            <Text
              style={[
                sharedEditStyles.noticeTitle,
                { color: theme.textPrimary },
              ]}
            >
              Your permission: &quot;{permissionLabel}&quot;
            </Text>
            <Text
              style={[
                sharedEditStyles.noticeBody,
                { color: theme.textMuted },
              ]}
            >
              You are not allowed to edit this item.
            </Text>
          </View>
        </View>

        {/* Locked read-only field cards */}
        <View
          style={[
            sharedEditStyles.fieldCard,
            {
              backgroundColor: theme.card,
              borderColor: theme.cardBorder,
            },
          ]}
        >
          <Text
            style={[
              sharedEditStyles.fieldLabel,
              { color: theme.textMuted },
            ]}
          >
            Item name
          </Text>
          <View
            style={[
              sharedEditStyles.lockedChip,
              { backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF" },
            ]}
          >
            <Ionicons
              name="lock-closed"
              size={14}
              color={theme.textMuted}
            />
            <Text
              numberOfLines={1}
              style={[
                sharedEditStyles.lockedValue,
                { color: theme.textPrimary },
              ]}
            >
              {itemName}
            </Text>
          </View>
        </View>

        {login ? (
          <>
            <View
              style={[
                sharedEditStyles.fieldCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                },
              ]}
            >
              <Text
                style={[
                  sharedEditStyles.fieldLabel,
                  { color: theme.textMuted },
                ]}
              >
                Username
              </Text>
              <View
                style={[
                  sharedEditStyles.lockedChip,
                  { backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF" },
                ]}
              >
                <Ionicons
                  name="lock-closed"
                  size={14}
                  color={theme.textMuted}
                />
                <Text
                  numberOfLines={1}
                  style={[
                    sharedEditStyles.lockedValue,
                    {
                      color:
                        usernameVal === "This field is empty"
                          ? theme.textMuted
                          : theme.textPrimary,
                    },
                  ]}
                >
                  {usernameVal}
                </Text>
              </View>
            </View>

            <View
              style={[
                sharedEditStyles.fieldCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                },
              ]}
            >
              <Text
                style={[
                  sharedEditStyles.fieldLabel,
                  { color: theme.textMuted },
                ]}
              >
                Password
              </Text>
              <View
                style={[
                  sharedEditStyles.lockedChip,
                  { backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF" },
                ]}
              >
                <Ionicons
                  name="lock-closed"
                  size={14}
                  color={theme.textMuted}
                />
                <Text
                  style={[
                    sharedEditStyles.lockedValue,
                    {
                      color:
                        hasPassword || !decrypted
                          ? theme.textPrimary
                          : theme.textMuted,
                    },
                  ]}
                >
                  {hasPassword || !decrypted
                    ? "••••••••••"
                    : "This field is empty"}
                </Text>
              </View>
            </View>

            {websiteVal ? (
              <View
                style={[
                  sharedEditStyles.fieldCard,
                  {
                    backgroundColor: theme.card,
                    borderColor: theme.cardBorder,
                  },
                ]}
              >
                <Text
                  style={[
                    sharedEditStyles.fieldLabel,
                    { color: theme.textMuted },
                  ]}
                >
                  Website
                </Text>
                <View
                  style={[
                    sharedEditStyles.lockedChip,
                    {
                      backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF",
                    },
                  ]}
                >
                  <Ionicons
                    name="lock-closed"
                    size={14}
                    color={theme.textMuted}
                  />
                  <Text
                    numberOfLines={1}
                    style={[
                      sharedEditStyles.lockedValue,
                      { color: theme.textPrimary },
                    ]}
                  >
                    {websiteVal}
                  </Text>
                </View>
              </View>
            ) : null}
          </>
        ) : null}

        <GroupedCard label="Organization">
          <View style={sharedEditStyles.orgRow}>
            <View style={sharedEditStyles.noticeCol}>
              <Text
                style={[
                  sharedEditStyles.fieldLabel,
                  { color: theme.textMuted },
                ]}
              >
                Collections
              </Text>
              <Text
                style={[
                  sharedEditStyles.orgValue,
                  { color: theme.textPrimary },
                ]}
              >
                Add a collection
              </Text>
            </View>
            <Ionicons
              name="arrow-forward"
              size={20}
              color={theme.textPrimary}
            />
          </View>
        </GroupedCard>

        <View style={sharedEditStyles.deleteWrap}>
          <Pressable
            accessibilityRole="button"
            disabled={deleting}
            onPress={handleDelete}
            style={({ pressed }) => [
              sharedEditStyles.deleteBtn,
              { opacity: deleting ? 0.6 : pressed ? 0.85 : 1 },
            ]}
          >
            <Text style={sharedEditStyles.deleteBtnText}>
              {login ? "DELETE LOGIN" : "DELETE ITEM"}
            </Text>
          </Pressable>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const sharedEditStyles = StyleSheet.create({
  safe: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 14,
    paddingVertical: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  headerBtn: {
    width: 36,
    height: 36,
    alignItems: "center",
    justifyContent: "center",
  },
  saveCircleBtn: {
    width: 38,
    height: 38,
    borderRadius: 19,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    flex: 1,
    fontSize: 20,
    fontWeight: "600",
    marginLeft: 12,
  },
  content: {
    paddingHorizontal: 16,
    paddingTop: 16,
    paddingBottom: 40,
    gap: 12,
  },
  noticeBanner: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 10,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 14,
    marginBottom: 4,
  },
  noticeCol: { flex: 1 },
  noticeTitle: { fontSize: 15, fontWeight: "600", marginBottom: 4 },
  noticeBody: { fontSize: 14, lineHeight: 20 },
  fieldCard: {
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 14,
    paddingVertical: 12,
    gap: 6,
  },
  fieldLabel: { fontSize: 13, fontWeight: "400" },
  editableInput: {
    fontSize: 16,
    paddingVertical: 4,
  },
  passwordRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  inlineIconBtn: {
    paddingHorizontal: 4,
    paddingVertical: 4,
  },
  notesInput: {
    minHeight: 72,
    textAlignVertical: "top",
  },
  lockedChip: {
    flexDirection: "row",
    alignItems: "center",
    alignSelf: "flex-start",
    maxWidth: "100%",
    gap: 6,
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 6,
  },
  lockedValue: { fontSize: 16, fontWeight: "400", flexShrink: 1 },
  orgRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  orgValue: { fontSize: 17, fontWeight: "400", marginTop: 2 },
  deleteWrap: {
    flexDirection: "row",
    justifyContent: "flex-end",
    marginTop: 12,
  },
  deleteBtn: {
    backgroundColor: "#D32F3F",
    paddingHorizontal: 20,
    paddingVertical: 13,
    borderRadius: 8,
  },
  deleteBtnText: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "700",
    letterSpacing: 0.4,
  },
});

export default function EditItemScreen() {
  const { id } = useLocalSearchParams<{ id?: string }>();
  const { incomingShares } = useVault();
  const shareId = id ? extractShareIdFromEntryId(id) : null;
  const incomingShare = shareId
    ? incomingShares.find(
        (s) => s.shareId === shareId && s.status === "accepted" && !s.expired,
      )
    : undefined;
  if (incomingShare) {
    const canEdit =
      sharePermissionAllowsEdit(incomingShare.permission) &&
      Boolean(incomingShare.plaintext);
    if (canEdit) {
      return <OwnedItemEditScreen sharedSource={incomingShare} />;
    }
    return <SharedItemEditView share={incomingShare} />;
  }
  return <OwnedItemEditScreen />;
}

function OwnedItemEditScreen({
  sharedSource,
}: {
  sharedSource?: MobileIncomingShare;
}) {
  const theme = getMobileTheme(useColorScheme());
  const {
    id,
    kind: kindParam,
    docType: docTypeParam,
    subtype: subtypeParam,
    label: labelParam,
  } = useLocalSearchParams<{
    id?: string;
    kind?: string;
    docType?: string;
    subtype?: string;
    label?: string;
  }>();
  const {
    authState,
    entries,
    collections,
    upsertEntry,
    softDeleteEntry,
    updateSharedItem,
    revokeShareById,
    uploadAttachment,
    downloadAndPreviewAttachment,
    renameItemAttachment,
    deleteItemAttachment,
  } = useVault();
  const [savingShared, setSavingShared] = useState(false);
  const [colorPickerVisible, setColorPickerVisible] = useState(false);
  const [attachmentBusy, setAttachmentBusy] = useState(false);
  const [attachSheetAnchor, setAttachSheetAnchor] =
    useState<PopoverAnchor | null>(null);
  const [attachSheetVisible, setAttachSheetVisible] = useState(false);
  const [attachedFilesVisible, setAttachedFilesVisible] = useState(false);
  const [cameraMode, setCameraMode] = useState<"photo" | "scan" | null>(null);
  const existing = useMemo(
    () =>
      sharedSource
        ? incomingShareToVaultEntry(sharedSource)
        : id
          ? entries.find((e) => e.id === id)
          : undefined,
    [entries, id, sharedSource],
  );
  const existingV2 =
    existing && !isLoginItem(existing.item) ? existing.item : undefined;

  const isUnsupportedExisting = Boolean(
    existingV2 &&
      existingV2.type !== "SECURE_NOTE" &&
      existingV2.type !== "PAYMENT_CARD" &&
      existingV2.type !== "BANK_ACCOUNT" &&
      existingV2.type !== "UPI_ACCOUNT" &&
      existingV2.type !== "GOVERNMENT_ID" &&
      existingV2.type !== "PERSONAL_IDENTITY" &&
      existingV2.type !== "ADDRESS" &&
      existingV2.type !== "WIFI_CREDENTIAL",
  );

  const requestedKind =
    kindParam && VALID_KINDS.has(kindParam as EditorKind)
      ? (kindParam as EditorKind)
      : undefined;

  const initialKind: EditorKind = existing
    ? isLoginItem(existing.item)
      ? "login"
      : existing.item.type === "SECURE_NOTE"
        ? "note"
        : existing.item.type === "PAYMENT_CARD"
          ? "card"
          : existing.item.type === "BANK_ACCOUNT"
            ? "bank"
            : existing.item.type === "UPI_ACCOUNT"
              ? "upi"
              : existing.item.type === "GOVERNMENT_ID"
                ? "id"
                : existing.item.type === "ADDRESS"
                  ? "address"
                  : existing.item.type === "WIFI_CREDENTIAL"
                    ? "wifi"
                    : "personal"
    : (requestedKind ?? "login");

  const initialPersonalSubtype: PersonalSubtype =
    existingV2?.type === "ADDRESS"
      ? "address"
      : existingV2?.type === "PERSONAL_IDENTITY"
        ? getPersonalSubtype(existingV2)
        : initialKind === "address"
          ? "address"
          : subtypeParam &&
              VALID_PERSONAL_SUBTYPES.has(subtypeParam as PersonalSubtype)
            ? (subtypeParam as PersonalSubtype)
            : "name";

  const initialDocType: GovernmentIdDocumentType =
    existingV2?.type === "GOVERNMENT_ID"
      ? existingV2.documentType
      : docTypeParam && VALID_DOC_TYPES.has(docTypeParam as GovernmentIdDocumentType)
        ? (docTypeParam as GovernmentIdDocumentType)
        : "passport";
  const initialDocConfig = getGovernmentIdConfig(initialDocType);

  const defaultExpYear = String(new Date().getFullYear() + 3);

  const [kind, setKind] = useState<EditorKind>(initialKind);
  const [personalSubtype, setPersonalSubtype] = useState<PersonalSubtype>(
    initialPersonalSubtype,
  );
  const [title, setTitle] = useState(existing?.item.title ?? "");
  const [favorite, setFavorite] = useState(existing?.item.favorite ?? false);
  const [notes, setNotes] = useState(existing?.item.notes ?? "");
  const [selectedCollectionIds, setSelectedCollectionIds] = useState<string[]>(
    existing?.item.collectionIds ?? [],
  );
  const [legacyCollections, setLegacyCollections] = useState<string[]>(
    existing && isLoginItem(existing.item)
      ? (existing.item.collections ?? [])
      : [],
  );
  const [collectionModalVisible, setCollectionModalVisible] = useState(false);
  const [linkedWebsitesModalVisible, setLinkedWebsitesModalVisible] =
    useState(false);
  const [newLinkedUrl, setNewLinkedUrl] = useState("");

  // Login fields
  const [email, setEmail] = useState(
    existing && isLoginItem(existing.item) ? (existing.item.email ?? "") : "",
  );
  const [username, setUsername] = useState(
    existing && isLoginItem(existing.item) ? existing.item.username : "",
  );
  const [alternateUsername, setAlternateUsername] = useState(
    existing && isLoginItem(existing.item)
      ? (existing.item.alternateUsername ?? "")
      : "",
  );
  const [password, setPassword] = useState(
    existing && isLoginItem(existing.item) ? existing.item.password : "",
  );
  const [passwordVisible, setPasswordVisible] = useState(false);
  const [totp, setTotp] = useState(
    existing && isLoginItem(existing.item) ? (existing.item.totp ?? "") : "",
  );
  const [totpVisible, setTotpVisible] = useState(false);
  const [url, setUrl] = useState(
    existing && isLoginItem(existing.item) ? existing.item.url : "",
  );
  const [additionalUrls, setAdditionalUrls] = useState<string[]>(
    existing && isLoginItem(existing.item)
      ? (existing.item.additionalUrls ?? [])
      : [],
  );
  const [loginCustomFields, setLoginCustomFields] = useState<
    Array<{ label: string; value: string; hidden: boolean }>
  >(() =>
    existing && isLoginItem(existing.item)
      ? existing.item.custom
          .filter((f) => !f.label.startsWith("_"))
          .map((f) => ({
            label: f.label,
            value: f.value,
            hidden: Boolean(f.hidden),
          }))
      : [],
  );
  const [autoLogin, setAutoLogin] = useState(
    () =>
      !existing?.item.custom.some(
        (f) => f.label === "_autoLogin" && f.value === "false",
      ),
  );
  const [subdomainOnly, setSubdomainOnly] = useState(() =>
    Boolean(
      existing?.item.custom.some(
        (f) => f.label === "_subdomainOnly" && f.value === "true",
      ),
    ),
  );

  // Secure Note fields
  const [noteColor, setNoteColor] = useState<SecureNoteColor>(
    existingV2?.type === "SECURE_NOTE" ? (existingV2.color ?? "gray") : "gray",
  );
  const [requireMasterPassword, setRequireMasterPassword] = useState(
    existingV2?.type === "SECURE_NOTE"
      ? Boolean(existingV2.requireMasterPassword)
      : false,
  );

  // Payment Card fields (INV-07: strictly NO CVV or ATM/UPI PIN)
  const [cardholderName, setCardholderName] = useState(
    existingV2?.type === "PAYMENT_CARD" ? existingV2.cardholderName : "",
  );
  const [cardNumber, setCardNumber] = useState(
    existingV2?.type === "PAYMENT_CARD"
      ? formatCardNumber(existingV2.cardNumber)
      : "",
  );
  const [cardNumberVisible, setCardNumberVisible] = useState(false);
  const [expMonth, setExpMonth] = useState(
    existingV2?.type === "PAYMENT_CARD"
      ? String(existingV2.expirationMonth).padStart(2, "0")
      : "01",
  );
  const [expYear, setExpYear] = useState(
    existingV2?.type === "PAYMENT_CARD"
      ? String(existingV2.expirationYear)
      : defaultExpYear,
  );

  // Bank Account fields
  const [accountHolderName, setAccountHolderName] = useState(
    existingV2?.type === "BANK_ACCOUNT" ? existingV2.accountHolderName : "",
  );
  const [bankName, setBankName] = useState(
    existingV2?.type === "BANK_ACCOUNT"
      ? existingV2.bankName
      : existingV2?.type === "UPI_ACCOUNT"
        ? (existingV2.bankName ?? "")
        : "",
  );
  const [accountNumber, setAccountNumber] = useState(
    existingV2?.type === "BANK_ACCOUNT" ? existingV2.accountNumber : "",
  );
  const [accountNumberVisible, setAccountNumberVisible] = useState(false);
  const [ifsc, setIfsc] = useState(
    existingV2?.type === "BANK_ACCOUNT" ? (existingV2.ifsc ?? "") : "",
  );
  const [swiftBic, setSwiftBic] = useState(
    existingV2?.type === "BANK_ACCOUNT" ? (existingV2.swiftBic ?? "") : "",
  );
  const [iban, setIban] = useState(
    existingV2?.type === "BANK_ACCOUNT" ? (existingV2.iban ?? "") : "",
  );
  const [branchDetails, setBranchDetails] = useState(
    existingV2?.type === "BANK_ACCOUNT" ? (existingV2.branchDetails ?? "") : "",
  );

  // UPI Account fields (INV-07: strictly NO UPI PIN)
  const [upiAccountName, setUpiAccountName] = useState(
    existingV2?.type === "UPI_ACCOUNT" ? existingV2.accountName : "",
  );
  const [upiId, setUpiId] = useState(
    existingV2?.type === "UPI_ACCOUNT" ? existingV2.upiId : "",
  );

  // Government ID fields (100% Chrome ids-workspace.tsx parity)
  const [docType, setDocType] = useState<GovernmentIdDocumentType>(initialDocType);
  const [customDocumentLabel, setCustomDocumentLabel] = useState(
    existingV2?.type === "GOVERNMENT_ID"
      ? (existingV2.customDocumentLabel ?? "")
      : "",
  );
  const [docNumber, setDocNumber] = useState(
    existingV2?.type === "GOVERNMENT_ID" ? existingV2.documentNumber : "",
  );
  const [docNumberVisible, setDocNumberVisible] = useState(false);
  const [holderName, setHolderName] = useState(
    existingV2?.type === "GOVERNMENT_ID" ? existingV2.holderName : "",
  );
  const [issueDate, setIssueDate] = useState(
    existingV2?.type === "GOVERNMENT_ID" ? (existingV2.issueDate ?? "") : "",
  );
  const [expirationDate, setExpirationDate] = useState(
    existingV2?.type === "GOVERNMENT_ID"
      ? (existingV2.expirationDate ?? "")
      : "",
  );
  const [idCountry, setIdCountry] = useState(
    existingV2?.type === "GOVERNMENT_ID"
      ? (existingV2.country ?? "")
      : (initialDocConfig.defaultCountry ?? ""),
  );
  const [issuingAuthority, setIssuingAuthority] = useState(
    existingV2?.type === "GOVERNMENT_ID"
      ? (existingV2.issuingAuthority ?? "")
      : (initialDocConfig.defaultAuthority ?? ""),
  );
  const [additionalInfo, setAdditionalInfo] = useState(
    existingV2?.type === "GOVERNMENT_ID"
      ? (existingV2.additionalInfo ?? "")
      : "",
  );

  // Personal Info fields (100% Chrome personal-info-workspace.tsx parity)
  const [nameTitle, setNameTitle] = useState(
    getCustomFieldValue(existingV2?.custom, "Title"),
  );
  const [firstName, setFirstName] = useState(
    existingV2?.type === "PERSONAL_IDENTITY" ? existingV2.firstName : "",
  );
  const [middleName, setMiddleName] = useState(
    existingV2?.type === "PERSONAL_IDENTITY"
      ? (existingV2.middleName ?? "")
      : "",
  );
  const [lastName, setLastName] = useState(
    existingV2?.type === "PERSONAL_IDENTITY" ? existingV2.lastName : "",
  );
  const [defaultUsername, setDefaultUsername] = useState(
    existingV2?.type === "PERSONAL_IDENTITY"
      ? (existingV2.displayName ?? "")
      : "",
  );
  const [dateOfBirth, setDateOfBirth] = useState(
    existingV2?.type === "PERSONAL_IDENTITY"
      ? (existingV2.dateOfBirth ?? "")
      : "",
  );
  const [placeOfBirth, setPlaceOfBirth] = useState(
    getCustomFieldValue(existingV2?.custom, "Place of birth"),
  );
  const [personalEmail, setPersonalEmail] = useState(
    existingV2?.type === "PERSONAL_IDENTITY"
      ? (existingV2.emails[0] ?? "")
      : "",
  );
  const [emailType, setEmailType] = useState(
    getCustomFieldValue(existingV2?.custom, "Email type") ||
      (existingV2?.type === "PERSONAL_IDENTITY" &&
      existingV2.profileType === "business"
        ? "Work"
        : "Personal"),
  );
  const [countryCode, setCountryCode] = useState(
    getCustomFieldValue(existingV2?.custom, "Country code") || "IN (+91)",
  );
  const [personalPhone, setPersonalPhone] = useState(
    existingV2?.type === "PERSONAL_IDENTITY"
      ? (existingV2.phones[0] ?? "")
      : "",
  );
  const [phoneType, setPhoneType] = useState(
    getCustomFieldValue(existingV2?.custom, "Phone type") || "Cell",
  );
  const [personalCompany, setPersonalCompany] = useState(
    existingV2?.type === "PERSONAL_IDENTITY" ? (existingV2.company ?? "") : "",
  );
  const [jobTitle, setJobTitle] = useState(
    existingV2?.type === "PERSONAL_IDENTITY" ? (existingV2.jobTitle ?? "") : "",
  );
  const [personalWebsite, setPersonalWebsite] = useState(
    existingV2?.type === "PERSONAL_IDENTITY" ? (existingV2.website ?? "") : "",
  );

  // Address fields
  const [streetLine1, setStreetLine1] = useState(
    existingV2?.type === "ADDRESS" ? existingV2.streetLine1 : "",
  );
  const [city, setCity] = useState(
    existingV2?.type === "ADDRESS" ? (existingV2.city ?? "") : "",
  );
  const [stateVal, setStateVal] = useState(
    existingV2?.type === "ADDRESS" ? (existingV2.state ?? "") : "",
  );
  const [postalCode, setPostalCode] = useState(
    existingV2?.type === "ADDRESS" ? (existingV2.postalCode ?? "") : "",
  );
  const [country, setCountry] = useState(
    existingV2?.type === "ADDRESS" ? (existingV2.country ?? "") : "",
  );
  const [recipientName, setRecipientName] = useState(
    existingV2?.type === "ADDRESS" ? (existingV2.recipientName ?? "") : "",
  );
  const [building, setBuilding] = useState(
    getCustomFieldValue(existingV2?.custom, "Building"),
  );
  const [floor, setFloor] = useState(
    getCustomFieldValue(existingV2?.custom, "Floor"),
  );
  const [apartment, setApartment] = useState(
    existingV2?.type === "ADDRESS" ? (existingV2.streetLine2 ?? "") : "",
  );
  const [doorCode, setDoorCode] = useState(
    getCustomFieldValue(existingV2?.custom, "Door code"),
  );
  const [addressPhone, setAddressPhone] = useState(
    existingV2?.type === "ADDRESS" ? (existingV2.phone ?? "") : "",
  );

  // Wi-Fi fields
  const [wifiSsid, setWifiSsid] = useState(
    existingV2?.type === "WIFI_CREDENTIAL" ? existingV2.ssid : "",
  );
  const [wifiPassword, setWifiPassword] = useState(
    existingV2?.type === "WIFI_CREDENTIAL" ? existingV2.password : "",
  );
  const [wifiSecurity, setWifiSecurity] = useState<WifiSecurityType>(
    existingV2?.type === "WIFI_CREDENTIAL" ? existingV2.securityType : "WPA2",
  );
  const [hiddenNetwork, setHiddenNetwork] = useState(
    existingV2?.type === "WIFI_CREDENTIAL"
      ? Boolean(existingV2.hiddenNetwork)
      : false,
  );
  const [routerUrl, setRouterUrl] = useState(
    existingV2?.type === "WIFI_CREDENTIAL" ? (existingV2.routerUrl ?? "") : "",
  );
  const [routerUsername, setRouterUsername] = useState(
    existingV2?.type === "WIFI_CREDENTIAL"
      ? (existingV2.routerUsername ?? "")
      : "",
  );
  const [routerPassword, setRouterPassword] = useState(
    existingV2?.type === "WIFI_CREDENTIAL"
      ? (existingV2.routerPassword ?? "")
      : "",
  );
  const [routerPasswordVisible, setRouterPasswordVisible] = useState(false);

  const docConfig = getGovernmentIdConfig(docType);
  const cardDigits = cardNumber.replace(/\D+/g, "");
  const detectedBrand = detectCardBrand(cardNumber);
  const luhnWarning =
    kind === "card" && cardDigits.length >= 13 && !isValidLuhn(cardDigits);

  const strength =
    kind === "login" && password.length > 0
      ? evaluatePasswordStrength(password, "credential", [username, email, title])
      : null;
  const bar = strength ? (STRENGTH_BAR[strength.score] ?? STRENGTH_BAR[2]) : null;

  // F-07: Clear sensitive local state immediately when vault locks
  useEffect(() => {
    if (authState !== "VAULT_UNLOCKED") {
      setPassword("");
      setTotp("");
      setCardNumber("");
      setAccountNumber("");
      setUpiId("");
      setDocNumber("");
      setWifiPassword("");
      setRouterPassword("");
      setDoorCode("");
      setNotes("");
      setPasswordVisible(false);
      setTotpVisible(false);
      setCardNumberVisible(false);
      setAccountNumberVisible(false);
      setDocNumberVisible(false);
      setRouterPasswordVisible(false);
    }
  }, [authState]);

  const handleSelectDocType = (nextType: GovernmentIdDocumentType) => {
    const prevCfg = getGovernmentIdConfig(docType);
    const nextCfg = getGovernmentIdConfig(nextType);
    setDocType(nextType);
    if (!idCountry.trim() || idCountry === (prevCfg.defaultCountry ?? "")) {
      setIdCountry(nextCfg.defaultCountry ?? "");
    }
    if (
      !issuingAuthority.trim() ||
      issuingAuthority === (prevCfg.defaultAuthority ?? "")
    ) {
      setIssuingAuthority(nextCfg.defaultAuthority ?? "");
    }
  };

  const activeSubtype: PersonalSubtype =
    kind === "address" ? "address" : personalSubtype;

  const resolvePersonalTitle = (): string => {
    if (title.trim()) return title.trim();
    switch (activeSubtype) {
      case "name":
        return [firstName.trim(), lastName.trim()].filter(Boolean).join(" ");
      case "email":
        return "Email";
      case "phone":
        return personalPhone.trim();
      case "company":
        return personalCompany.trim();
      case "website":
        return personalWebsite.trim();
      case "address":
        return streetLine1.trim();
    }
  };

  const existingAttachments =
    existing && !sharedSource ? (existing.item.attachments ?? []) : [];

  const handleAttachChoice = useCallback(
    async (choice: AttachSourceChoice) => {
      if (!existing || sharedSource) return;
      if (choice === "camera" || choice === "scan") {
        setCameraMode(choice === "camera" ? "photo" : "scan");
        return;
      }
      try {
        const picked =
          choice === "photo"
            ? await pickPhonePhotoForAttachment()
            : await pickPhoneFileForAttachment();
        if (!picked) return;
        setAttachmentBusy(true);
        try {
          await uploadAttachment(existing.id, picked);
        } finally {
          picked.bytes.fill(0);
        }
      } catch (err) {
        Alert.alert(
          "Upload failed",
          err instanceof Error ? err.message : "Could not attach file.",
        );
      } finally {
        setAttachmentBusy(false);
      }
    },
    [existing, sharedSource, uploadAttachment],
  );

  const handleCameraCaptured = useCallback(
    async (uri: string, mode: "photo" | "scan") => {
      setCameraMode(null);
      if (!existing || sharedSource) return;
      setAttachmentBusy(true);
      try {
        const picked = await readCameraPhotoForAttachment(uri, mode);
        try {
          await uploadAttachment(existing.id, picked);
        } finally {
          picked.bytes.fill(0);
        }
      } catch (err) {
        Alert.alert(
          "Upload failed",
          err instanceof Error ? err.message : "Could not attach photo.",
        );
      } finally {
        setAttachmentBusy(false);
      }
    },
    [existing, sharedSource, uploadAttachment],
  );

  const canSave = (() => {
    if (isUnsupportedExisting) return false;
    if (kind === "login") {
      return Boolean(
        title.trim() ||
          url.trim() ||
          email.trim() ||
          username.trim() ||
          password.length > 0,
      );
    }
    if (kind === "personal" || kind === "address") {
      switch (activeSubtype) {
        case "name":
          return Boolean(firstName.trim() && lastName.trim());
        case "email":
          return Boolean(personalEmail.trim());
        case "phone":
          return Boolean(personalPhone.trim());
        case "company":
          return Boolean(personalCompany.trim());
        case "website":
          return Boolean(personalWebsite.trim());
        case "address":
          return Boolean(streetLine1.trim());
      }
    }
    if (kind === "id") {
      return Boolean(title.trim() && holderName.trim() && docNumber.trim());
    }
    if (kind === "wifi") {
      return Boolean(title.trim() || wifiSsid.trim());
    }
    return title.trim().length > 0;
  })();

  const handleSave = () => {
    if (!canSave) return;

    // Validate card & date constraints upfront before encrypting
    if (kind === "card") {
      const monthNum = Number(expMonth);
      const yearNum = Number(expYear);
      if (cardDigits.length < 8 || cardDigits.length > 19) {
        Alert.alert(
          "Invalid card number",
          "Enter a valid card number (8–19 digits).",
        );
        return;
      }
      if (!Number.isSafeInteger(monthNum) || monthNum < 1 || monthNum > 12) {
        Alert.alert(
          "Invalid expiration month",
          "Enter a month between 01 and 12.",
        );
        return;
      }
      if (!Number.isSafeInteger(yearNum) || yearNum < 2000 || yearNum > 2150) {
        Alert.alert(
          "Invalid expiration year",
          "Enter a 4-digit year (e.g. 2029).",
        );
        return;
      }
    }

    if (kind === "id") {
      if (docConfig.showIssueDate && !isValidOptionalCalendarDate(issueDate)) {
        Alert.alert("Invalid issue date", "Use YYYY-MM-DD format (e.g. 2024-05-15).");
        return;
      }
      if (
        docConfig.showExpirationDate &&
        !isValidOptionalCalendarDate(expirationDate)
      ) {
        Alert.alert(
          "Invalid expiration date",
          "Use YYYY-MM-DD format (e.g. 2034-05-15).",
        );
        return;
      }
    }

    if (
      kind === "personal" &&
      activeSubtype === "name" &&
      !isValidOptionalCalendarDate(dateOfBirth)
    ) {
      Alert.alert(
        "Invalid date of birth",
        "Use YYYY-MM-DD format (e.g. 1995-08-21).",
      );
      return;
    }

    const now = Date.now();
    const iso = new Date(now).toISOString();
    const itemId =
      existing?.id ??
      (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `mob_${now.toString(36)}_${Math.random().toString(36).slice(2, 10)}`);

    const mergeLoginFlags = (custom: VaultItemPlaintext["custom"]) => {
      const base = custom.filter(
        (f) => f.label !== "_autoLogin" && f.label !== "_subdomainOnly",
      );
      if (!autoLogin) base.push({ label: "_autoLogin", value: "false" });
      if (subdomainOnly) base.push({ label: "_subdomainOnly", value: "true" });
      return base;
    };

    let item: VaultItemPlaintext;
    if (kind === "login") {
      const prev =
        existing && isLoginItem(existing.item) ? existing.item : undefined;
      const incompleteCustom = loginCustomFields.find(
        (f) => f.value.trim().length > 0 && f.label.trim().length === 0,
      );
      if (incompleteCustom) {
        Alert.alert(
          "Label required",
          "Enter a label for each custom field before saving.",
        );
        return;
      }
      const invalidCustomPrefix = loginCustomFields.find((f) =>
        f.label.trim().startsWith("_"),
      );
      if (invalidCustomPrefix) {
        Alert.alert(
          "Invalid label",
          "Custom field labels cannot start with an underscore.",
        );
        return;
      }
      const trimmedUrl = url.trim();
      const resolvedTitle =
        title.trim() ||
        parseUrlInfo(trimmedUrl).displayLabel ||
        email.trim() ||
        username.trim() ||
        "Untitled";
      const cleanAdditional = additionalUrls
        .map((u) => u.trim())
        .filter((u) => u.length > 0);
      const internalCustom = mergeLoginFlags(
        (prev?.custom ?? []).filter((f) => f.label.startsWith("_")),
      );
      const userCustom = loginCustomFields
        .filter((f) => f.label.trim().length > 0)
        .map((f) => ({
          label: f.label.trim(),
          value: f.value,
          hidden: Boolean(f.hidden),
        }));
      item = {
        ...prev,
        schema: 1,
        title: resolvedTitle,
        email: email.trim() || undefined,
        username: username.trim(),
        alternateUsername: alternateUsername.trim() || undefined,
        password,
        url: trimmedUrl,
        additionalUrls: cleanAdditional.length > 0 ? cleanAdditional : undefined,
        totp: totp.trim() || undefined,
        notes,
        favorite,
        collections:
          legacyCollections.length > 0 ? legacyCollections : undefined,
        collectionIds:
          selectedCollectionIds.length > 0 ? selectedCollectionIds : undefined,
        custom: [...internalCustom, ...userCustom].slice(0, 20),
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else if (kind === "note") {
      const prev = existingV2?.type === "SECURE_NOTE" ? existingV2 : undefined;
      item = {
        ...prev,
        schema: 2,
        type: "SECURE_NOTE",
        title: title.trim(),
        notes,
        color: noteColor,
        requireMasterPassword,
        favorite,
        ...(selectedCollectionIds.length > 0
          ? { collectionIds: selectedCollectionIds }
          : { collectionIds: undefined }),
        custom: prev?.custom ?? [],
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else if (kind === "card") {
      const prev = existingV2?.type === "PAYMENT_CARD" ? existingV2 : undefined;
      item = {
        ...prev,
        schema: 2,
        type: "PAYMENT_CARD",
        title: title.trim(),
        cardholderName: cardholderName.trim(),
        cardNumber: cardDigits,
        expirationMonth: Number(expMonth),
        expirationYear: Number(expYear),
        cardType: prev?.cardType ?? "credit",
        cardBrand: detectedBrand,
        notes,
        favorite,
        custom: prev?.custom ?? [],
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else if (kind === "bank") {
      const prev = existingV2?.type === "BANK_ACCOUNT" ? existingV2 : undefined;
      item = {
        ...prev,
        schema: 2,
        type: "BANK_ACCOUNT",
        title: title.trim(),
        accountHolderName: accountHolderName.trim() || title.trim(),
        bankName: bankName.trim(),
        accountNumber: accountNumber.trim(),
        accountType: prev?.accountType ?? "savings",
        ifsc: ifsc.trim() ? ifsc.trim().toUpperCase() : undefined,
        swiftBic: swiftBic.trim() ? swiftBic.trim().toUpperCase() : undefined,
        iban: iban.trim() ? iban.trim().toUpperCase() : undefined,
        branchDetails: branchDetails.trim() || undefined,
        notes,
        favorite,
        custom: prev?.custom ?? [],
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else if (kind === "upi") {
      const prev = existingV2?.type === "UPI_ACCOUNT" ? existingV2 : undefined;
      item = {
        ...prev,
        schema: 2,
        type: "UPI_ACCOUNT",
        title: title.trim(),
        accountName: upiAccountName.trim() || title.trim(),
        upiId: upiId.trim(),
        bankName: bankName.trim() || undefined,
        notes,
        favorite,
        custom: prev?.custom ?? [],
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else if (kind === "id") {
      const prev = existingV2?.type === "GOVERNMENT_ID" ? existingV2 : undefined;
      item = {
        ...prev,
        schema: 2,
        type: "GOVERNMENT_ID",
        title: title.trim(),
        documentType: prev?.documentType ?? docType,
        customDocumentLabel:
          (prev?.documentType ?? docType) === "custom" &&
          customDocumentLabel.trim()
            ? customDocumentLabel.trim()
            : undefined,
        holderName: holderName.trim(),
        documentNumber: docNumber.trim(),
        issuingAuthority: issuingAuthority.trim() || undefined,
        country: idCountry.trim() || undefined,
        issueDate:
          docConfig.showIssueDate && issueDate.trim()
            ? issueDate.trim()
            : undefined,
        expirationDate:
          docConfig.showExpirationDate && expirationDate.trim()
            ? expirationDate.trim()
            : undefined,
        additionalInfo: additionalInfo.trim() || undefined,
        notes,
        favorite,
        custom: prev?.custom ?? [],
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else if (kind === "address" || activeSubtype === "address") {
      const prev = existingV2?.type === "ADDRESS" ? existingV2 : undefined;
      const preservedCustom = (prev?.custom ?? []).filter(
        (f) => !ADDRESS_MANAGED_CUSTOM_KEYS.has(f.label),
      );
      const addressCustom: CredentialCustomField[] = [
        ...preservedCustom,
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
      item = {
        ...prev,
        schema: 2,
        type: "ADDRESS",
        title: resolvePersonalTitle(),
        addressType: prev?.addressType ?? "residential",
        recipientName: recipientName.trim() || undefined,
        streetLine1: streetLine1.trim(),
        streetLine2: apartment.trim() || undefined,
        city: city.trim() || undefined,
        state: stateVal.trim() || undefined,
        postalCode: postalCode.trim() || undefined,
        country: country.trim() || undefined,
        phone: addressPhone.trim() || undefined,
        notes,
        favorite,
        custom: addressCustom,
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else if (kind === "wifi") {
      const prev =
        existingV2?.type === "WIFI_CREDENTIAL" ? existingV2 : undefined;
      item = {
        ...prev,
        schema: 2,
        type: "WIFI_CREDENTIAL",
        title: title.trim() || wifiSsid.trim(),
        ssid: wifiSsid.trim() || title.trim(),
        password: wifiPassword,
        securityType: wifiSecurity,
        hiddenNetwork,
        routerUrl: routerUrl.trim() || undefined,
        routerUsername: routerUsername.trim() || undefined,
        routerPassword: routerPassword || undefined,
        notes,
        favorite,
        custom: prev?.custom ?? [],
        createdAt: prev?.createdAt ?? iso,
        updatedAt: iso,
      };
    } else {
      const prevPersonal =
        existingV2?.type === "PERSONAL_IDENTITY" ? existingV2 : undefined;
      const preservedCustom = (prevPersonal?.custom ?? []).filter(
        (f) => !PERSONAL_MANAGED_CUSTOM_KEYS.has(f.label),
      );
      const identityCustom: CredentialCustomField[] = [
        ...preservedCustom,
        { label: "_subtype", value: activeSubtype, hidden: false },
        ...(activeSubtype === "name" && nameTitle
          ? [{ label: "Title", value: nameTitle, hidden: false }]
          : []),
        ...(activeSubtype === "name" && placeOfBirth.trim()
          ? [
              {
                label: "Place of birth",
                value: placeOfBirth.trim(),
                hidden: false,
              },
            ]
          : []),
        ...(activeSubtype === "email"
          ? [{ label: "Email type", value: emailType, hidden: false }]
          : []),
        ...(activeSubtype === "phone"
          ? [
              { label: "Country code", value: countryCode, hidden: false },
              { label: "Phone type", value: phoneType, hidden: false },
            ]
          : []),
      ];

      const profileType: PersonalProfileType =
        activeSubtype === "company" ||
        (activeSubtype === "email" && emailType === "Work") ||
        (activeSubtype === "phone" && phoneType === "Work")
          ? "business"
          : "personal";

      item = {
        ...prevPersonal,
        schema: 2,
        type: "PERSONAL_IDENTITY",
        title: resolvePersonalTitle(),
        profileType,
        firstName: activeSubtype === "name" ? firstName.trim() : "",
        middleName:
          activeSubtype === "name" && middleName.trim()
            ? middleName.trim()
            : undefined,
        lastName: activeSubtype === "name" ? lastName.trim() : "",
        displayName:
          activeSubtype === "name" && defaultUsername.trim()
            ? defaultUsername.trim()
            : undefined,
        dateOfBirth:
          activeSubtype === "name" && dateOfBirth.trim()
            ? dateOfBirth.trim()
            : undefined,
        emails:
          activeSubtype === "email" && personalEmail.trim()
            ? [personalEmail.trim()]
            : [],
        phones:
          activeSubtype === "phone" && personalPhone.trim()
            ? [personalPhone.trim()]
            : [],
        company:
          activeSubtype === "company" && personalCompany.trim()
            ? personalCompany.trim()
            : undefined,
        jobTitle:
          activeSubtype === "company" && jobTitle.trim()
            ? jobTitle.trim()
            : undefined,
        website:
          activeSubtype === "website" && personalWebsite.trim()
            ? personalWebsite.trim()
            : undefined,
        notes,
        favorite,
        custom: identityCustom,
        createdAt: prevPersonal?.createdAt ?? iso,
        updatedAt: iso,
      };
    }

    if (selectedCollectionIds.length > 0) {
      item.collectionIds = selectedCollectionIds;
    } else {
      delete item.collectionIds;
    }

    if (sharedSource) {
      if (savingShared) return;
      setSavingShared(true);
      void updateSharedItem(sharedSource.shareId, item)
        .then(() => {
          safeGoBack(`/item/share:${sharedSource.shareId}`);
        })
        .catch((err) => {
          Alert.alert(
            "Save failed",
            err instanceof Error ? err.message : "Could not save changes.",
          );
        })
        .finally(() => setSavingShared(false));
      return;
    }

    upsertEntry({
      id: itemId,
      revision: (existing?.revision ?? 0) + 1,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
      lastUsedAt: existing?.lastUsedAt,
      item,
    });
    safeGoBack("/(tabs)");
  };

  const handleDelete = () => {
    if (!existing) return;
    if (sharedSource) {
      Alert.alert(
        "Delete shared login?",
        "You will lose access to this shared item.",
        [
          { text: "Cancel", style: "cancel" },
          {
            text: "Delete",
            style: "destructive",
            onPress: () => {
              void revokeShareById(sharedSource.shareId)
                .then(() => {
                  router.replace("/(tabs)");
                })
                .catch((err) => {
                  Alert.alert(
                    "Delete failed",
                    err instanceof Error
                      ? err.message
                      : "Could not remove this shared item.",
                  );
                });
            },
          },
        ],
      );
      return;
    }
    Alert.alert("Move to Trash?", "You can restore this item from Tools → Trash.", [
      { text: "Cancel", style: "cancel" },
      {
        text: "Delete",
        style: "destructive",
        onPress: () => {
          softDeleteEntry(existing.id);
          router.replace("/(tabs)");
        },
      },
    ]);
  };

  const assignedCollections = useMemo(
    () =>
      resolveItemCollectionLabels({
        collectionIds: selectedCollectionIds,
        legacyCollections,
        collections,
      }),
    [collections, legacyCollections, selectedCollectionIds],
  );

  const nonEmptyLinkedCount = useMemo(
    () => additionalUrls.filter((u) => u.trim().length > 0).length,
    [additionalUrls],
  );

  const chipInactiveBg = theme.dark ? "#262B31" : "#E9EEF2";
  const trackInactive = theme.dark ? "#3A3F45" : "#CBD5DF";

  const renderCollectionRows = () => (
    <>
      {assignedCollections.map((col) => (
        <View key={col.id ?? col.legacyName ?? col.title}>
          <View style={styles.collectionEditRow}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={`Remove ${col.title} collection`}
              onPress={() => {
                if (col.id) {
                  setSelectedCollectionIds((prev) =>
                    prev.filter((cid) => cid !== col.id),
                  );
                }
                if (col.legacyName) {
                  setLegacyCollections((prev) =>
                    prev.filter(
                      (name) =>
                        name.toLowerCase() !== col.legacyName?.toLowerCase(),
                    ),
                  );
                }
              }}
              hitSlop={8}
            >
              <Ionicons name="remove-circle" size={22} color="#F05862" />
            </Pressable>
            <View
              style={[
                styles.collectionEditPill,
                {
                  borderColor: theme.dark ? "#363C42" : "#D3DCE3",
                },
              ]}
            >
              <Text
                style={[
                  styles.collectionEditPillText,
                  { color: theme.textPrimary },
                ]}
              >
                {col.title}
              </Text>
            </View>
          </View>
          <CardDivider />
        </View>
      ))}
      <Pressable
        accessibilityRole="button"
        onPress={() => setCollectionModalVisible(true)}
        style={styles.addActionRow}
      >
        <Ionicons name="add-circle" size={22} color="#52D18A" />
        <Text
          style={{
            color: theme.accentBright,
            fontSize: 16,
            fontWeight: "400",
          }}
        >
          {assignedCollections.length > 0
            ? "Add another collection"
            : "Add a collection"}
        </Text>
      </Pressable>
    </>
  );

  const renderChipRow = <T extends string>(
    options: readonly T[],
    selected: T,
    onSelect: (val: T) => void,
    formatLabel?: (val: T) => string,
  ) => (
    <ScrollView
      horizontal
      showsHorizontalScrollIndicator={false}
      contentContainerStyle={styles.chipRow}
      style={styles.chipScroll}
    >
      {options.map((opt) => {
        const active = selected === opt;
        return (
          <Pressable
            key={opt || "__none__"}
            accessibilityRole="button"
            onPress={() => onSelect(opt)}
            style={[
              styles.chip,
              {
                backgroundColor: active ? theme.accentPrimary : chipInactiveBg,
              },
            ]}
          >
            <Text
              style={{
                color: active ? "#FFFFFF" : theme.textPrimary,
                fontSize: 13,
                fontWeight: "600",
              }}
            >
              {formatLabel ? formatLabel(opt) : opt}
            </Text>
          </Pressable>
        );
      })}
    </ScrollView>
  );

  const headerTitle = existing
    ? "Edit"
    : labelParam ||
      (kind === "id"
        ? `Add ${docConfig.label.toLowerCase()}`
        : kind === "note"
          ? "Add a secure note"
          : kind === "card"
            ? "Add a credit/debit card"
            : kind === "bank"
              ? "Add a bank account"
              : kind === "upi"
                ? "Add a UPI account"
                : kind === "wifi"
                  ? "Add Wi-Fi"
                  : kind === "address"
                    ? "Add an address"
                    : kind === "personal"
                      ? `Add ${activeSubtype}`
                      : "Add login");

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <KeyboardAvoidingView
        behavior={Platform.OS === "ios" ? "padding" : "height"}
        style={styles.flex}
      >
        <View style={styles.header}>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Cancel"
            onPress={() => safeGoBack("/(tabs)")}
          >
            <GlassSurface
              interactive
              style={styles.circleBtn}
              fallbackStyle={{
                backgroundColor: theme.card,
                borderWidth: 1,
                borderColor: theme.cardBorder,
              }}
            >
              <Ionicons name="close" size={22} color={theme.textPrimary} />
            </GlassSurface>
          </Pressable>
          <Text
            numberOfLines={1}
            style={[styles.headerTitle, { color: theme.textPrimary }]}
          >
            {headerTitle}
          </Text>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Save"
            disabled={!canSave || savingShared}
            onPress={handleSave}
            style={{ opacity: canSave && !savingShared ? 1 : 0.4 }}
          >
            <GlassSurface
              interactive={canSave}
              tintColor={theme.accentPrimary}
              style={styles.saveBtn}
              fallbackStyle={{ backgroundColor: theme.accentPrimary }}
            >
              <Ionicons name="checkmark" size={22} color="#FFFFFF" />
            </GlassSurface>
          </Pressable>
        </View>

        <ScrollView
          contentContainerStyle={styles.content}
          keyboardShouldPersistTaps="handled"
          showsVerticalScrollIndicator={false}
        >
          {!existing && !requestedKind ? (
            <ScrollView
              horizontal
              showsHorizontalScrollIndicator={false}
              contentContainerStyle={styles.kindRow}
              style={styles.kindScroll}
            >
              {(
                [
                  { k: "login", label: "Login" },
                  { k: "note", label: "Secure Note" },
                  { k: "card", label: "Card" },
                  { k: "bank", label: "Bank" },
                  { k: "upi", label: "UPI" },
                  { k: "personal", label: "Personal Info" },
                  { k: "id", label: "ID" },
                  { k: "wifi", label: "Wi-Fi" },
                ] as const
              ).map((item) => {
                const active =
                  kind === item.k ||
                  (item.k === "personal" && kind === "address");
                return (
                  <Pressable
                    key={item.k}
                    onPress={() => setKind(item.k)}
                    style={[
                      styles.kindPill,
                      {
                        backgroundColor: active
                          ? theme.accentPrimary
                          : chipInactiveBg,
                      },
                    ]}
                  >
                    <Text
                      style={{
                        color: active ? "#FFFFFF" : theme.textMuted,
                        fontWeight: "600",
                        fontSize: 13,
                      }}
                    >
                      {item.label}
                    </Text>
                  </Pressable>
                );
              })}
            </ScrollView>
          ) : null}

          {isUnsupportedExisting ? (
            <GroupedCard>
              <View style={styles.field}>
                <Text style={{ color: theme.textMuted, fontSize: 14 }}>
                  Editing this item type is not supported on mobile yet. Edit it
                  in the PassLuma browser extension.
                </Text>
              </View>
            </GroupedCard>
          ) : null}

          {/* ======================== LOGIN ======================== */}
          {kind === "login" ? (
            <>
              <GroupedCard label="Login details">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Email
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    keyboardType="email-address"
                    placeholder="Email address"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={email}
                    onChangeText={setEmail}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Username
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    placeholder="Username"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={username}
                    onChangeText={setUsername}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Alternate username
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    placeholder="Alternate username"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={alternateUsername}
                    onChangeText={setAlternateUsername}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <View style={styles.passwordHeader}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Password
                    </Text>
                    <Pressable
                      accessibilityRole="button"
                      onPress={() =>
                        setPassword(generatePassword(DEFAULT_PASSWORD_OPTIONS))
                      }
                    >
                      <Text
                        style={{
                          color: theme.accentBright,
                          fontSize: 12,
                          fontWeight: "600",
                        }}
                      >
                        Generate
                      </Text>
                    </Pressable>
                  </View>
                  <View style={styles.passwordRow}>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      placeholder="Enter password"
                      placeholderTextColor={theme.textMuted}
                      secureTextEntry={!passwordVisible}
                      style={[
                        styles.input,
                        styles.flex,
                        { color: theme.textPrimary },
                      ]}
                      value={password}
                      onChangeText={setPassword}
                    />
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={
                        passwordVisible ? "Hide password" : "Reveal password"
                      }
                      onPress={() => setPasswordVisible((v) => !v)}
                      style={styles.eyeBtn}
                    >
                      <Ionicons
                        name={passwordVisible ? "eye-off-outline" : "eye-outline"}
                        size={20}
                        color={theme.accentBright}
                      />
                    </Pressable>
                  </View>
                  {bar ? (
                    <View style={styles.strengthWrap}>
                      <View
                        style={[
                          styles.strengthTrack,
                          { backgroundColor: trackInactive },
                        ]}
                      >
                        <View
                          style={[
                            styles.strengthFill,
                            { width: bar.width, backgroundColor: bar.color },
                          ]}
                        />
                      </View>
                      <Text
                        style={{ color: bar.color, fontSize: 12, marginTop: 4 }}
                      >
                        {bar.label}
                      </Text>
                    </View>
                  ) : null}
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Authenticator setup key (2FA)
                  </Text>
                  <View style={styles.passwordRow}>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      secureTextEntry={!totpVisible}
                      placeholder="Add 2FA secret or otpauth:// URI"
                      placeholderTextColor={theme.textMuted}
                      style={[
                        styles.input,
                        styles.flex,
                        { color: theme.textPrimary },
                      ]}
                      value={totp}
                      onChangeText={setTotp}
                    />
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={
                        totpVisible ? "Hide 2FA key" : "Reveal 2FA key"
                      }
                      onPress={() => setTotpVisible((v) => !v)}
                      style={styles.eyeBtn}
                    >
                      <Ionicons
                        name={totpVisible ? "eye-off-outline" : "eye-outline"}
                        size={20}
                        color={theme.accentBright}
                      />
                    </Pressable>
                  </View>
                </View>
              </GroupedCard>

              <GroupedCard label="Website">
                <View style={styles.field}>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    keyboardType="url"
                    placeholder="https://example.com"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={url}
                    onChangeText={setUrl}
                  />
                </View>
                {nonEmptyLinkedCount > 0 ? (
                  <>
                    <CardDivider />
                    <Pressable
                      accessibilityRole="button"
                      onPress={() => setLinkedWebsitesModalVisible(true)}
                      style={({ pressed }) => [
                        styles.toggleRow,
                        pressed && { opacity: 0.7 },
                      ]}
                    >
                      <Text
                        style={[
                          styles.toggleLabel,
                          { color: theme.textPrimary },
                        ]}
                      >
                        {nonEmptyLinkedCount}{" "}
                        {nonEmptyLinkedCount === 1
                          ? "linked website"
                          : "linked websites"}
                      </Text>
                      <Ionicons
                        name="chevron-forward"
                        size={18}
                        color={theme.textMuted}
                      />
                    </Pressable>
                  </>
                ) : null}
                <CardDivider />
                <Pressable
                  accessibilityRole="button"
                  onPress={() => setLinkedWebsitesModalVisible(true)}
                  style={styles.addActionRow}
                >
                  <Ionicons name="add-circle" size={20} color="#4ADE80" />
                  <Text
                    style={{
                      color: theme.accentBright,
                      fontSize: 15,
                      fontWeight: "500",
                    }}
                  >
                    Add another website
                  </Text>
                </Pressable>
              </GroupedCard>

              <GroupedCard label="Custom fields">
                {loginCustomFields.map((field, idx) => (
                  <View key={idx}>
                    {idx > 0 ? <CardDivider /> : null}
                    <View style={styles.field}>
                      <View style={styles.passwordHeader}>
                        <Text style={[styles.label, { color: theme.textMuted }]}>
                          Field {idx + 1}
                        </Text>
                        <View style={styles.passwordRow}>
                          <Pressable
                            accessibilityRole="button"
                            accessibilityLabel={
                              field.hidden
                                ? "Unmask custom field value"
                                : "Mask custom field value"
                            }
                            onPress={() =>
                              setLoginCustomFields((prev) =>
                                prev.map((entry, i) =>
                                  i === idx
                                    ? { ...entry, hidden: !entry.hidden }
                                    : entry,
                                ),
                              )
                            }
                            style={{ marginRight: 12 }}
                          >
                            <Text
                              style={{
                                color: field.hidden
                                  ? theme.accentBright
                                  : theme.textMuted,
                                fontSize: 12,
                                fontWeight: "600",
                              }}
                            >
                              {field.hidden ? "Masked" : "Visible"}
                            </Text>
                          </Pressable>
                          <Pressable
                            accessibilityRole="button"
                            accessibilityLabel={`Remove custom field ${idx + 1}`}
                            onPress={() =>
                              setLoginCustomFields((prev) =>
                                prev.filter((_, i) => i !== idx),
                              )
                            }
                          >
                            <Ionicons
                              name="close-circle-outline"
                              size={20}
                              color={theme.textMuted}
                            />
                          </Pressable>
                        </View>
                      </View>
                      <TextInput
                        autoCapitalize="none"
                        autoCorrect={false}
                        maxLength={128}
                        placeholder="Label (e.g. Account ID or alias)"
                        placeholderTextColor={theme.textMuted}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={field.label}
                        onChangeText={(val) =>
                          setLoginCustomFields((prev) =>
                            prev.map((entry, i) =>
                              i === idx ? { ...entry, label: val } : entry,
                            ),
                          )
                        }
                      />
                      <TextInput
                        autoCapitalize="none"
                        autoCorrect={false}
                        maxLength={2048}
                        secureTextEntry={field.hidden}
                        placeholder="Value"
                        placeholderTextColor={theme.textMuted}
                        style={[
                          styles.input,
                          { color: theme.textPrimary, marginTop: 8 },
                        ]}
                        value={field.value}
                        onChangeText={(val) =>
                          setLoginCustomFields((prev) =>
                            prev.map((entry, i) =>
                              i === idx ? { ...entry, value: val } : entry,
                            ),
                          )
                        }
                      />
                    </View>
                  </View>
                ))}
                {loginCustomFields.length > 0 ? <CardDivider /> : null}
                <Pressable
                  accessibilityRole="button"
                  disabled={loginCustomFields.length >= 18}
                  onPress={() =>
                    setLoginCustomFields((prev) => [
                      ...prev,
                      { label: "", value: "", hidden: false },
                    ])
                  }
                  style={styles.addActionRow}
                >
                  <Ionicons name="add-circle" size={20} color="#4ADE80" />
                  <Text
                    style={{
                      color: theme.accentBright,
                      fontSize: 15,
                      fontWeight: "500",
                    }}
                  >
                    Add custom field
                  </Text>
                </Pressable>
              </GroupedCard>

              <GroupedCard label="Note">
                <View style={styles.field}>
                  <TextInput
                    multiline
                    numberOfLines={4}
                    maxLength={MAX_NOTE_CHARS}
                    placeholder="Add a note"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.notesInput, { color: theme.textPrimary }]}
                    value={notes}
                    onChangeText={setNotes}
                  />
                </View>
              </GroupedCard>

              <GroupedCard label="Item organization">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Item name
                  </Text>
                  <TextInput
                    placeholder="e.g. crunchyroll.com"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>
                <CardDivider />
                {renderCollectionRows()}
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Favorite
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={favorite}
                    onValueChange={setFavorite}
                  />
                </View>
              </GroupedCard>

              <GroupedCard label="Preferences">
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Auto-login
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={autoLogin}
                    onValueChange={setAutoLogin}
                  />
                </View>
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Subdomain Only
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={subdomainOnly}
                    onValueChange={setSubdomainOnly}
                  />
                </View>
              </GroupedCard>
            </>
          ) : null}

          {/* ======================== SECURE NOTE ======================== */}
          {kind === "note" ? (
            <>
              <GroupedCard>
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Title
                  </Text>
                  <TextInput
                    placeholder="Title"
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <TextInput
                    multiline
                    scrollEnabled={false}
                    maxLength={MAX_NOTE_CHARS}
                    placeholder="Note content"
                    placeholderTextColor={theme.textMuted}
                    style={[
                      styles.notesInput,
                      { minHeight: 110, color: theme.textPrimary },
                    ]}
                    value={notes}
                    onChangeText={setNotes}
                  />
                  {notes.length > MAX_NOTE_CHARS - 2000 ? (
                    <Text style={[styles.hint, { color: theme.textMuted }]}>
                      {notes.length.toLocaleString()} /{" "}
                      {MAX_NOTE_CHARS.toLocaleString()} characters
                    </Text>
                  ) : null}
                </View>
              </GroupedCard>

              <GroupedCard>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => setColorPickerVisible(true)}
                  style={({ pressed }) => [
                    styles.colorSelectRow,
                    pressed && { opacity: 0.7 },
                  ]}
                >
                  <View style={styles.toggleCol}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Color
                    </Text>
                    <View style={styles.colorSelectValueRow}>
                      <View
                        style={[
                          styles.colorSelectDot,
                          {
                            backgroundColor: (
                              NOTE_COLOR_META[noteColor] ?? NOTE_COLOR_META.gray
                            ).dot,
                          },
                        ]}
                      />
                      <Text
                        style={[
                          styles.toggleLabel,
                          { color: theme.textPrimary },
                        ]}
                      >
                        {(NOTE_COLOR_META[noteColor] ?? NOTE_COLOR_META.gray)
                          .label}
                      </Text>
                    </View>
                  </View>
                  <Ionicons
                    name="chevron-forward"
                    size={18}
                    color={theme.textMuted}
                  />
                </Pressable>
              </GroupedCard>

              <GroupedCard label="Item organization">
                {existingAttachments.length > 0 ? (
                  <View style={styles.field}>
                    <Text style={[styles.noteInfoText, { color: theme.textMuted }]}>
                      Secure Notes with attachments cannot be added to a Collection.
                    </Text>
                  </View>
                ) : (
                  renderCollectionRows()
                )}
              </GroupedCard>

              {existing && !sharedSource ? (
                <GroupedCard label="Attached files">
                  {existingAttachments.length > 0 ? (
                    <>
                      <Pressable
                        accessibilityRole="button"
                        disabled={attachmentBusy}
                        onPress={() => setAttachedFilesVisible(true)}
                        style={({ pressed }) => [
                          styles.colorSelectRow,
                          pressed && { opacity: 0.7 },
                        ]}
                      >
                        <Text
                          style={[
                            styles.toggleLabel,
                            styles.toggleCol,
                            { color: theme.textPrimary },
                          ]}
                        >
                          {existingAttachments.length}{" "}
                          {existingAttachments.length === 1
                            ? "file attached"
                            : "files attached"}
                        </Text>
                        <Ionicons
                          name="chevron-forward"
                          size={18}
                          color={theme.textMuted}
                        />
                      </Pressable>
                      <CardDivider />
                    </>
                  ) : null}
                  <Pressable
                    accessibilityRole="button"
                    disabled={attachmentBusy}
                    onPress={(e) => {
                      setAttachSheetAnchor({
                        x: e.nativeEvent.pageX,
                        y: e.nativeEvent.pageY,
                      });
                      setAttachSheetVisible(true);
                    }}
                    style={({ pressed }) => [
                      styles.colorSelectRow,
                      pressed && !attachmentBusy && { opacity: 0.7 },
                    ]}
                  >
                    <Text
                      style={[
                        styles.toggleLabel,
                        styles.toggleCol,
                        {
                          color: attachmentBusy
                            ? theme.textMuted
                            : theme.accentBright,
                        },
                      ]}
                    >
                      {existingAttachments.length > 0
                        ? "Attach another file"
                        : "Attach a file"}
                    </Text>
                    {attachmentBusy ? (
                      <ActivityIndicator size="small" color={theme.textMuted} />
                    ) : null}
                  </Pressable>
                </GroupedCard>
              ) : null}

              <View>
                <GroupedCard label="Preferences">
                  <View style={styles.toggleRow}>
                    <Text
                      style={[styles.toggleLabel, { color: theme.textPrimary }]}
                    >
                      Protect item
                    </Text>
                    <Switch
                      trackColor={{
                        false: trackInactive,
                        true: theme.accentBright,
                      }}
                      thumbColor="#FFFFFF"
                      value={requireMasterPassword}
                      onValueChange={setRequireMasterPassword}
                    />
                  </View>
                </GroupedCard>
                <Text style={[styles.prefFootnote, { color: theme.textMuted }]}>
                  Ask for authentication to unlock this item.
                </Text>
              </View>
            </>
          ) : null}

          {/* ======================== PAYMENT CARD ======================== */}
          {kind === "card" ? (
            <>
              <GroupedCard label="Card details">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Cardholder name
                  </Text>
                  <TextInput
                    placeholder="Name on card"
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={cardholderName}
                    onChangeText={setCardholderName}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <View style={styles.passwordHeader}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Card number
                    </Text>
                    {detectedBrand !== "Card" && cardDigits.length > 0 ? (
                      <Text
                        style={{
                          color: theme.accentBright,
                          fontSize: 12,
                          fontWeight: "600",
                        }}
                      >
                        {detectedBrand}
                      </Text>
                    ) : null}
                  </View>
                  <View style={styles.passwordRow}>
                    <TextInput
                      keyboardType="number-pad"
                      maxLength={25}
                      secureTextEntry={!cardNumberVisible}
                      placeholder="Card number"
                      placeholderTextColor={theme.textMuted}
                      style={[
                        styles.input,
                        styles.flex,
                        { color: theme.textPrimary },
                      ]}
                      value={cardNumber}
                      onChangeText={(val) => setCardNumber(formatCardNumber(val))}
                    />
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={
                        cardNumberVisible
                          ? "Hide card number"
                          : "Reveal card number"
                      }
                      onPress={() => setCardNumberVisible((v) => !v)}
                      style={styles.eyeBtn}
                    >
                      <Ionicons
                        name={
                          cardNumberVisible ? "eye-off-outline" : "eye-outline"
                        }
                        size={20}
                        color={theme.accentBright}
                      />
                    </Pressable>
                  </View>
                  {luhnWarning ? (
                    <Text style={[styles.hint, { color: "#E8A252" }]}>
                      Card number checksum looks unusual.
                    </Text>
                  ) : null}
                </View>
                <CardDivider />
                <View style={styles.splitRow}>
                  <View style={[styles.field, styles.flex]}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Expiration month
                    </Text>
                    <TextInput
                      keyboardType="number-pad"
                      maxLength={2}
                      placeholder="MM"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={expMonth}
                      onChangeText={(val) =>
                        setExpMonth(val.replace(/\D+/g, ""))
                      }
                    />
                  </View>
                  <View style={[styles.field, styles.flex]}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Expiration year
                    </Text>
                    <TextInput
                      keyboardType="number-pad"
                      maxLength={4}
                      placeholder="YYYY"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={expYear}
                      onChangeText={(val) =>
                        setExpYear(val.replace(/\D+/g, ""))
                      }
                    />
                  </View>
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Note
                  </Text>
                  <TextInput
                    multiline
                    numberOfLines={3}
                    maxLength={MAX_NOTE_CHARS}
                    placeholder="Add a note"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.notesInput, { color: theme.textPrimary }]}
                    value={notes}
                    onChangeText={setNotes}
                  />
                  <Text style={[styles.hint, { color: theme.textMuted }]}>
                    CVVs and PINs are not stored.
                  </Text>
                </View>
              </GroupedCard>

              <GroupedCard label="Item organization">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Item name
                  </Text>
                  <TextInput
                    placeholder="Card nickname"
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>
                <CardDivider />
                {renderCollectionRows()}
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Favorite
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={favorite}
                    onValueChange={setFavorite}
                  />
                </View>
              </GroupedCard>
            </>
          ) : null}

          {/* ======================== BANK ACCOUNT ======================== */}
          {kind === "bank" ? (
            <>
              <GroupedCard label="Bank details">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Account holder name
                  </Text>
                  <TextInput
                    placeholder="Full name"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={accountHolderName}
                    onChangeText={setAccountHolderName}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Bank name
                  </Text>
                  <TextInput
                    placeholder="Bank name"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={bankName}
                    onChangeText={setBankName}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Account number
                  </Text>
                  <View style={styles.passwordRow}>
                    <TextInput
                      keyboardType="number-pad"
                      secureTextEntry={!accountNumberVisible}
                      placeholder="Account number"
                      placeholderTextColor={theme.textMuted}
                      style={[
                        styles.input,
                        styles.flex,
                        { color: theme.textPrimary },
                      ]}
                      value={accountNumber}
                      onChangeText={setAccountNumber}
                    />
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={
                        accountNumberVisible
                          ? "Hide account number"
                          : "Reveal account number"
                      }
                      onPress={() => setAccountNumberVisible((v) => !v)}
                      style={styles.eyeBtn}
                    >
                      <Ionicons
                        name={
                          accountNumberVisible
                            ? "eye-off-outline"
                            : "eye-outline"
                        }
                        size={20}
                        color={theme.accentBright}
                      />
                    </Pressable>
                  </View>
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    IFSC
                  </Text>
                  <TextInput
                    autoCapitalize="characters"
                    autoCorrect={false}
                    placeholder="e.g. HDFC0000123"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={ifsc}
                    onChangeText={setIfsc}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    SWIFT / BIC
                  </Text>
                  <TextInput
                    autoCapitalize="characters"
                    autoCorrect={false}
                    placeholder="SWIFT / BIC"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={swiftBic}
                    onChangeText={setSwiftBic}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    IBAN
                  </Text>
                  <TextInput
                    autoCapitalize="characters"
                    autoCorrect={false}
                    placeholder="IBAN"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={iban}
                    onChangeText={setIban}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Branch details
                  </Text>
                  <TextInput
                    placeholder="Branch name or address"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={branchDetails}
                    onChangeText={setBranchDetails}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Note
                  </Text>
                  <TextInput
                    multiline
                    numberOfLines={3}
                    maxLength={MAX_NOTE_CHARS}
                    placeholder="Add a note"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.notesInput, { color: theme.textPrimary }]}
                    value={notes}
                    onChangeText={setNotes}
                  />
                  <Text style={[styles.hint, { color: theme.textMuted }]}>
                    PINs are not stored.
                  </Text>
                </View>
              </GroupedCard>

              <GroupedCard label="Item organization">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Title
                  </Text>
                  <TextInput
                    placeholder="Account nickname"
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>
                <CardDivider />
                {renderCollectionRows()}
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Favorite
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={favorite}
                    onValueChange={setFavorite}
                  />
                </View>
              </GroupedCard>
            </>
          ) : null}

          {/* ======================== UPI ACCOUNT ======================== */}
          {kind === "upi" ? (
            <>
              <GroupedCard label="UPI details">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Account name
                  </Text>
                  <TextInput
                    placeholder="Name on UPI account"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={upiAccountName}
                    onChangeText={setUpiAccountName}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    UPI ID
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    placeholder="name@bank"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={upiId}
                    onChangeText={setUpiId}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Bank name
                  </Text>
                  <TextInput
                    placeholder="Linked bank"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={bankName}
                    onChangeText={setBankName}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Note
                  </Text>
                  <TextInput
                    multiline
                    numberOfLines={3}
                    maxLength={MAX_NOTE_CHARS}
                    placeholder="Add a note"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.notesInput, { color: theme.textPrimary }]}
                    value={notes}
                    onChangeText={setNotes}
                  />
                  <Text style={[styles.hint, { color: theme.textMuted }]}>
                    UPI PINs are not stored.
                  </Text>
                </View>
              </GroupedCard>

              <GroupedCard label="Item organization">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Title
                  </Text>
                  <TextInput
                    placeholder="UPI nickname"
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>
                <CardDivider />
                {renderCollectionRows()}
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Favorite
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={favorite}
                    onValueChange={setFavorite}
                  />
                </View>
              </GroupedCard>
            </>
          ) : null}

          {/* ======================== GOVERNMENT ID ======================== */}
          {kind === "id" ? (
            <>
              {!existing && !docTypeParam ? (
                <GroupedCard label="Document type">
                  <View style={styles.field}>
                    {renderChipRow(
                      GOVERNMENT_ID_CATALOG.map((d) => d.type),
                      docType,
                      handleSelectDocType,
                      (t) => getGovernmentIdConfig(t).label,
                    )}
                  </View>
                </GroupedCard>
              ) : null}

              <GroupedCard label={`${docConfig.label} details`}>
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Title
                  </Text>
                  <TextInput
                    placeholder={`e.g. ${docConfig.label}`}
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>

                {docType === "custom" ? (
                  <>
                    <CardDivider />
                    <View style={styles.field}>
                      <Text style={[styles.label, { color: theme.textMuted }]}>
                        Custom document type
                      </Text>
                      <TextInput
                        placeholder="e.g. Student ID, Health card"
                        placeholderTextColor={theme.textMuted}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={customDocumentLabel}
                        onChangeText={setCustomDocumentLabel}
                      />
                    </View>
                  </>
                ) : null}

                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Holder name
                  </Text>
                  <TextInput
                    placeholder="Full legal name"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={holderName}
                    onChangeText={setHolderName}
                  />
                </View>

                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    {docConfig.numberLabel}
                  </Text>
                  <View style={styles.passwordRow}>
                    <TextInput
                      autoCapitalize="characters"
                      autoCorrect={false}
                      secureTextEntry={!docNumberVisible}
                      placeholder={docConfig.numberPlaceholder}
                      placeholderTextColor={theme.textMuted}
                      style={[
                        styles.input,
                        styles.flex,
                        { color: theme.textPrimary },
                      ]}
                      value={docNumber}
                      onChangeText={setDocNumber}
                    />
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={
                        docNumberVisible
                          ? `Hide ${docConfig.numberLabel.toLowerCase()}`
                          : `Reveal ${docConfig.numberLabel.toLowerCase()}`
                      }
                      onPress={() => setDocNumberVisible((v) => !v)}
                      style={styles.eyeBtn}
                    >
                      <Ionicons
                        name={
                          docNumberVisible ? "eye-off-outline" : "eye-outline"
                        }
                        size={20}
                        color={theme.accentBright}
                      />
                    </Pressable>
                  </View>
                  <Text style={[styles.hint, { color: theme.textMuted }]}>
                    {docConfig.numberHint}
                  </Text>
                </View>

                {docConfig.showIssueDate ? (
                  <>
                    <CardDivider />
                    <View style={styles.field}>
                      <Text style={[styles.label, { color: theme.textMuted }]}>
                        Issue date
                      </Text>
                      <TextInput
                        autoCapitalize="none"
                        autoCorrect={false}
                        placeholder="YYYY-MM-DD"
                        placeholderTextColor={theme.textMuted}
                        maxLength={10}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={issueDate}
                        onChangeText={setIssueDate}
                      />
                    </View>
                  </>
                ) : null}

                {docConfig.showExpirationDate ? (
                  <>
                    <CardDivider />
                    <View style={styles.field}>
                      <Text style={[styles.label, { color: theme.textMuted }]}>
                        Expiration date
                      </Text>
                      <TextInput
                        autoCapitalize="none"
                        autoCorrect={false}
                        placeholder="YYYY-MM-DD"
                        placeholderTextColor={theme.textMuted}
                        maxLength={10}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={expirationDate}
                        onChangeText={setExpirationDate}
                      />
                    </View>
                  </>
                ) : null}

                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Country
                  </Text>
                  <TextInput
                    placeholder="Country"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={idCountry}
                    onChangeText={setIdCountry}
                  />
                </View>

                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Issuing authority
                  </Text>
                  <TextInput
                    placeholder="Issuing authority"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={issuingAuthority}
                    onChangeText={setIssuingAuthority}
                  />
                </View>

                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    {docConfig.additionalInfoLabel}
                  </Text>
                  <TextInput
                    placeholder={docConfig.additionalInfoPlaceholder}
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={additionalInfo}
                    onChangeText={setAdditionalInfo}
                  />
                </View>
              </GroupedCard>

              <GroupedCard label="Item organization">
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Favorite
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={favorite}
                    onValueChange={setFavorite}
                  />
                </View>
              </GroupedCard>

              <GroupedCard label="Notes">
                <View style={styles.field}>
                  <TextInput
                    multiline
                    numberOfLines={3}
                    maxLength={MAX_NOTE_CHARS}
                    placeholder="Notes"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.notesInput, { color: theme.textPrimary }]}
                    value={notes}
                    onChangeText={setNotes}
                  />
                </View>
              </GroupedCard>
            </>
          ) : null}

          {/* ======================== PERSONAL INFO / ADDRESS ======================== */}
          {kind === "personal" || kind === "address" ? (
            <>
              {!existing && !subtypeParam && kind === "personal" ? (
                <GroupedCard label="Personal info type">
                  <View style={styles.field}>
                    {renderChipRow(
                      [
                        "name",
                        "email",
                        "phone",
                        "address",
                        "company",
                        "website",
                      ] as const,
                      activeSubtype,
                      (sub) => {
                        setPersonalSubtype(sub);
                        setKind(sub === "address" ? "address" : "personal");
                      },
                      (sub) =>
                        sub === "phone"
                          ? "Phone"
                          : sub.charAt(0).toUpperCase() + sub.slice(1),
                    )}
                  </View>
                </GroupedCard>
              ) : null}

              {activeSubtype === "name" ? (
                <GroupedCard label="Identity details">
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Title
                    </Text>
                    {renderChipRow(
                      NAME_TITLES,
                      nameTitle,
                      setNameTitle,
                      (t) => t || "None",
                    )}
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      First name
                    </Text>
                    <TextInput
                      placeholder="First name"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={firstName}
                      onChangeText={setFirstName}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Middle name
                    </Text>
                    <TextInput
                      placeholder="Middle name"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={middleName}
                      onChangeText={setMiddleName}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Last name
                    </Text>
                    <TextInput
                      placeholder="Last name"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={lastName}
                      onChangeText={setLastName}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Default username
                    </Text>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      placeholder="Default username"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={defaultUsername}
                      onChangeText={setDefaultUsername}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Date of birth
                    </Text>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      maxLength={10}
                      placeholder="YYYY-MM-DD"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={dateOfBirth}
                      onChangeText={setDateOfBirth}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Place of birth
                    </Text>
                    <TextInput
                      placeholder="City, Country"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={placeOfBirth}
                      onChangeText={setPlaceOfBirth}
                    />
                  </View>
                </GroupedCard>
              ) : null}

              {activeSubtype === "email" ? (
                <GroupedCard label="Email details">
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Email address
                    </Text>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      keyboardType="email-address"
                      placeholder="you@example.com"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={personalEmail}
                      onChangeText={setPersonalEmail}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Type
                    </Text>
                    {renderChipRow(EMAIL_TYPES, emailType, setEmailType)}
                  </View>
                </GroupedCard>
              ) : null}

              {activeSubtype === "phone" ? (
                <GroupedCard label="Phone details">
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Country code
                    </Text>
                    {renderChipRow(
                      PHONE_COUNTRY_CODES,
                      countryCode,
                      setCountryCode,
                    )}
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Phone number
                    </Text>
                    <TextInput
                      keyboardType="phone-pad"
                      placeholder="Phone number"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={personalPhone}
                      onChangeText={setPersonalPhone}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Type
                    </Text>
                    {renderChipRow(PHONE_TYPES, phoneType, setPhoneType)}
                  </View>
                </GroupedCard>
              ) : null}

              {activeSubtype === "address" ? (
                <GroupedCard label="Address details">
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Street name
                    </Text>
                    <TextInput
                      placeholder="Street name"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={streetLine1}
                      onChangeText={setStreetLine1}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      City
                    </Text>
                    <TextInput
                      placeholder="City"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={city}
                      onChangeText={setCity}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      State
                    </Text>
                    <TextInput
                      placeholder="State / Province"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={stateVal}
                      onChangeText={setStateVal}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      ZIP code
                    </Text>
                    <TextInput
                      autoCapitalize="characters"
                      placeholder="ZIP / Postal code"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={postalCode}
                      onChangeText={setPostalCode}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Country
                    </Text>
                    <TextInput
                      placeholder="Country"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={country}
                      onChangeText={setCountry}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Recipient
                    </Text>
                    <TextInput
                      placeholder="Full name"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={recipientName}
                      onChangeText={setRecipientName}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Building
                    </Text>
                    <TextInput
                      placeholder="Building"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={building}
                      onChangeText={setBuilding}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Floor
                    </Text>
                    <TextInput
                      placeholder="Floor"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={floor}
                      onChangeText={setFloor}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Apartment
                    </Text>
                    <TextInput
                      placeholder="Apartment / Suite"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={apartment}
                      onChangeText={setApartment}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Door code
                    </Text>
                    <TextInput
                      placeholder="Door code"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={doorCode}
                      onChangeText={setDoorCode}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Phone number
                    </Text>
                    <TextInput
                      keyboardType="phone-pad"
                      placeholder="Phone number"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={addressPhone}
                      onChangeText={setAddressPhone}
                    />
                  </View>
                </GroupedCard>
              ) : null}

              {activeSubtype === "company" ? (
                <GroupedCard label="Company details">
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Company name
                    </Text>
                    <TextInput
                      placeholder="Company name"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={personalCompany}
                      onChangeText={setPersonalCompany}
                    />
                  </View>
                  <CardDivider />
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Job title
                    </Text>
                    <TextInput
                      placeholder="Job title"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={jobTitle}
                      onChangeText={setJobTitle}
                    />
                  </View>
                </GroupedCard>
              ) : null}

              {activeSubtype === "website" ? (
                <GroupedCard label="Website details">
                  <View style={styles.field}>
                    <Text style={[styles.label, { color: theme.textMuted }]}>
                      Website URL
                    </Text>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      keyboardType="url"
                      placeholder="https://example.com"
                      placeholderTextColor={theme.textMuted}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={personalWebsite}
                      onChangeText={setPersonalWebsite}
                    />
                  </View>
                </GroupedCard>
              ) : null}

              <GroupedCard label="Item organization">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Item name
                  </Text>
                  <TextInput
                    placeholder="Optional label"
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>
                <CardDivider />
                {renderCollectionRows()}
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Favorite
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={favorite}
                    onValueChange={setFavorite}
                  />
                </View>
              </GroupedCard>
            </>
          ) : null}

          {/* ======================== WI-FI ======================== */}
          {kind === "wifi" ? (
            <>
              <GroupedCard label="Wi-Fi details">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Network name (SSID)
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    placeholder="Home Wi-Fi"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={wifiSsid}
                    onChangeText={setWifiSsid}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Wi-Fi password
                  </Text>
                  <View style={styles.passwordRow}>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      secureTextEntry={!passwordVisible}
                      placeholder="Password"
                      placeholderTextColor={theme.textMuted}
                      style={[
                        styles.input,
                        styles.flex,
                        { color: theme.textPrimary },
                      ]}
                      value={wifiPassword}
                      onChangeText={setWifiPassword}
                    />
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={
                        passwordVisible ? "Hide password" : "Reveal password"
                      }
                      onPress={() => setPasswordVisible((v) => !v)}
                      style={styles.eyeBtn}
                    >
                      <Ionicons
                        name={passwordVisible ? "eye-off-outline" : "eye-outline"}
                        size={20}
                        color={theme.accentBright}
                      />
                    </Pressable>
                  </View>
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Security type
                  </Text>
                  {renderChipRow(
                    WIFI_SECURITY_TYPES,
                    wifiSecurity,
                    setWifiSecurity,
                  )}
                </View>
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Hidden network
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={hiddenNetwork}
                    onValueChange={setHiddenNetwork}
                  />
                </View>
              </GroupedCard>

              <GroupedCard label="Router (optional)">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Router URL
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    keyboardType="url"
                    placeholder="http://192.168.1.1"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={routerUrl}
                    onChangeText={setRouterUrl}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Router username
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    placeholder="admin"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={routerUsername}
                    onChangeText={setRouterUsername}
                  />
                </View>
                <CardDivider />
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Router password
                  </Text>
                  <View style={styles.passwordRow}>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      secureTextEntry={!routerPasswordVisible}
                      placeholder="Router password"
                      placeholderTextColor={theme.textMuted}
                      style={[
                        styles.input,
                        styles.flex,
                        { color: theme.textPrimary },
                      ]}
                      value={routerPassword}
                      onChangeText={setRouterPassword}
                    />
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel={
                        routerPasswordVisible
                          ? "Hide router password"
                          : "Reveal router password"
                      }
                      onPress={() => setRouterPasswordVisible((v) => !v)}
                      style={styles.eyeBtn}
                    >
                      <Ionicons
                        name={
                          routerPasswordVisible
                            ? "eye-off-outline"
                            : "eye-outline"
                        }
                        size={20}
                        color={theme.accentBright}
                      />
                    </Pressable>
                  </View>
                </View>
              </GroupedCard>

              <GroupedCard label="Item organization">
                <View style={styles.field}>
                  <Text style={[styles.label, { color: theme.textMuted }]}>
                    Item name
                  </Text>
                  <TextInput
                    placeholder="Wi-Fi nickname"
                    placeholderTextColor={theme.textMuted}
                    maxLength={256}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={title}
                    onChangeText={setTitle}
                  />
                </View>
                <CardDivider />
                {renderCollectionRows()}
                <CardDivider />
                <View style={styles.toggleRow}>
                  <Text style={[styles.toggleLabel, { color: theme.textPrimary }]}>
                    Favorite
                  </Text>
                  <Switch
                    trackColor={{
                      false: trackInactive,
                      true: theme.accentPrimary,
                    }}
                    value={favorite}
                    onValueChange={setFavorite}
                  />
                </View>
              </GroupedCard>

              <GroupedCard label="Notes">
                <View style={styles.field}>
                  <TextInput
                    multiline
                    numberOfLines={3}
                    maxLength={MAX_NOTE_CHARS}
                    placeholder="Notes"
                    placeholderTextColor={theme.textMuted}
                    style={[styles.notesInput, { color: theme.textPrimary }]}
                    value={notes}
                    onChangeText={setNotes}
                  />
                </View>
              </GroupedCard>
            </>
          ) : null}

          {existing ? (
            <GroupedCard>
              <Pressable
                accessibilityRole="button"
                onPress={handleDelete}
                style={styles.deleteRow}
              >
                <Text style={[styles.deleteText, { color: theme.danger }]}>
                  Delete
                </Text>
              </Pressable>
            </GroupedCard>
          ) : null}
        </ScrollView>
      </KeyboardAvoidingView>

      <CollectionPickerModal
        visible={collectionModalVisible}
        selectedCollectionIds={selectedCollectionIds}
        legacyCollectionNames={legacyCollections}
        onClose={() => setCollectionModalVisible(false)}
        onChangeSelection={(nextIds, nextLegacy) => {
          setSelectedCollectionIds(nextIds);
          setLegacyCollections(nextLegacy);
        }}
      />

      <Modal
        visible={linkedWebsitesModalVisible}
        animationType="slide"
        presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
        onRequestClose={() => setLinkedWebsitesModalVisible(false)}
      >
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <View style={styles.header}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Close linked websites"
              onPress={() => setLinkedWebsitesModalVisible(false)}
            >
              <GlassSurface
                interactive
                style={styles.circleBtn}
                fallbackStyle={{
                  backgroundColor: theme.card,
                  borderWidth: 1,
                  borderColor: theme.cardBorder,
                }}
              >
                <Ionicons name="close" size={22} color={theme.textPrimary} />
              </GlassSurface>
            </Pressable>
            <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
              Linked websites
            </Text>
            <Pressable
              accessibilityRole="button"
              onPress={() => setLinkedWebsitesModalVisible(false)}
              style={{ minWidth: 40, alignItems: "flex-end" }}
            >
              <Text
                style={{
                  color: theme.accentBright,
                  fontSize: 16,
                  fontWeight: "600",
                }}
              >
                Done
              </Text>
            </Pressable>
          </View>
          <KeyboardAvoidingView
            behavior={Platform.OS === "ios" ? "padding" : undefined}
            style={styles.flex}
          >
            <ScrollView
              contentContainerStyle={styles.content}
              keyboardShouldPersistTaps="handled"
            >
              <GroupedCard label="Add website">
                <View style={[styles.field, styles.passwordRow]}>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    keyboardType="url"
                    placeholder="https://linked.example.com"
                    placeholderTextColor={theme.textMuted}
                    returnKeyType="done"
                    style={[
                      styles.input,
                      styles.flex,
                      { color: theme.textPrimary },
                    ]}
                    value={newLinkedUrl}
                    onChangeText={setNewLinkedUrl}
                    onSubmitEditing={() => {
                      const trimmed = newLinkedUrl.trim();
                      if (!trimmed) return;
                      if (additionalUrls.length >= 20) {
                        Alert.alert(
                          "Limit reached",
                          "Up to 20 linked websites are supported.",
                        );
                        return;
                      }
                      setAdditionalUrls((prev) => [...prev, trimmed]);
                      setNewLinkedUrl("");
                    }}
                  />
                  <Pressable
                    accessibilityRole="button"
                    accessibilityLabel="Add linked website"
                    disabled={!newLinkedUrl.trim()}
                    onPress={() => {
                      const trimmed = newLinkedUrl.trim();
                      if (!trimmed) return;
                      if (additionalUrls.length >= 20) {
                        Alert.alert(
                          "Limit reached",
                          "Up to 20 linked websites are supported.",
                        );
                        return;
                      }
                      setAdditionalUrls((prev) => [...prev, trimmed]);
                      setNewLinkedUrl("");
                    }}
                    style={[
                      styles.eyeBtn,
                      { opacity: newLinkedUrl.trim() ? 1 : 0.4 },
                    ]}
                  >
                    <Ionicons
                      name="add-circle"
                      size={24}
                      color={theme.accentBright}
                    />
                  </Pressable>
                </View>
              </GroupedCard>

              {additionalUrls.length > 0 ? (
                <GroupedCard
                  label={`${additionalUrls.length} linked ${
                    additionalUrls.length === 1 ? "website" : "websites"
                  }`}
                >
                  {additionalUrls.map((extra, idx) => (
                    <View key={idx}>
                      {idx > 0 ? <CardDivider /> : null}
                      <View style={[styles.field, styles.passwordRow]}>
                        <TextInput
                          autoCapitalize="none"
                          autoCorrect={false}
                          keyboardType="url"
                          placeholder="https://linked.example.com"
                          placeholderTextColor={theme.textMuted}
                          style={[
                            styles.input,
                            styles.flex,
                            { color: theme.textPrimary },
                          ]}
                          value={extra}
                          onChangeText={(val) =>
                            setAdditionalUrls((prev) =>
                              prev.map((u, i) => (i === idx ? val : u)),
                            )
                          }
                        />
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel="Remove linked website"
                          onPress={() =>
                            setAdditionalUrls((prev) =>
                              prev.filter((_, i) => i !== idx),
                            )
                          }
                          style={styles.eyeBtn}
                        >
                          <Ionicons
                            name="close-circle-outline"
                            size={20}
                            color={theme.textMuted}
                          />
                        </Pressable>
                      </View>
                    </View>
                  ))}
                </GroupedCard>
              ) : null}
            </ScrollView>
          </KeyboardAvoidingView>
        </SafeAreaView>
      </Modal>
      <Modal
        visible={colorPickerVisible}
        animationType="slide"
        presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
        onRequestClose={() => setColorPickerVisible(false)}
      >
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <View style={styles.header}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Close color picker"
              onPress={() => setColorPickerVisible(false)}
            >
              <GlassSurface
                interactive
                style={styles.circleBtn}
                fallbackStyle={{
                  backgroundColor: theme.card,
                  borderWidth: 1,
                  borderColor: theme.cardBorder,
                }}
              >
                <Ionicons name="close" size={22} color={theme.textPrimary} />
              </GlassSurface>
            </Pressable>
            <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
              Color
            </Text>
            <View style={styles.circleBtn} />
          </View>
          <ScrollView contentContainerStyle={styles.content}>
            <GroupedCard>
              {SECURE_NOTE_COLORS.map((c, idx) => {
                const meta = NOTE_COLOR_META[c];
                const active = noteColor === c;
                return (
                  <View key={c}>
                    {idx > 0 ? <CardDivider /> : null}
                    <Pressable
                      accessibilityRole="button"
                      onPress={() => {
                        setNoteColor(c);
                        setColorPickerVisible(false);
                      }}
                      style={({ pressed }) => [
                        styles.colorSelectRow,
                        pressed && { opacity: 0.7 },
                      ]}
                    >
                      <View style={styles.colorSelectValueRow}>
                        <View
                          style={[
                            styles.colorSelectDot,
                            { backgroundColor: meta.dot },
                          ]}
                        />
                        <Text
                          style={[
                            styles.toggleLabel,
                            { color: theme.textPrimary },
                          ]}
                        >
                          {meta.label}
                        </Text>
                      </View>
                      {active ? (
                        <Ionicons
                          name="checkmark"
                          size={20}
                          color={theme.accentBright}
                        />
                      ) : null}
                    </Pressable>
                  </View>
                );
              })}
            </GroupedCard>
          </ScrollView>
        </SafeAreaView>
      </Modal>

      <AttachFileActionSheet
        visible={attachSheetVisible}
        anchor={attachSheetAnchor}
        align="left"
        onClose={() => setAttachSheetVisible(false)}
        onSelect={(choice) => void handleAttachChoice(choice)}
      />

      <CameraAttachmentModal
        visible={cameraMode !== null}
        mode={cameraMode ?? "photo"}
        onClose={() => setCameraMode(null)}
        onCapture={(uri, mode) => void handleCameraCaptured(uri, mode)}
      />

      {existing && !sharedSource ? (
        <AttachedFilesModal
          visible={attachedFilesVisible}
          attachments={existingAttachments}
          busy={attachmentBusy}
          onClose={() => setAttachedFilesVisible(false)}
          onRequestAttach={(choice) => void handleAttachChoice(choice)}
          onOpenAttachment={(att) => downloadAndPreviewAttachment(att)}
          onRenameAttachment={(att, nextName) =>
            renameItemAttachment(existing.id, att.attachmentId, nextName)
          }
          onDeleteAttachment={(att) =>
            deleteItemAttachment(existing.id, att.attachmentId)
          }
        />
      ) : null}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  flex: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 10,
    gap: 12,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  saveBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: { fontSize: 17, fontWeight: "700", flex: 1, textAlign: "center" },
  content: { paddingHorizontal: 16, paddingBottom: 48 },
  kindScroll: { marginBottom: 14 },
  kindRow: { gap: 8 },
  kindPill: {
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 999,
  },
  chipScroll: { marginTop: 6 },
  chipRow: { gap: 8, paddingVertical: 2 },
  chip: {
    paddingHorizontal: 12,
    paddingVertical: 7,
    borderRadius: 999,
  },
  field: { paddingHorizontal: 16, paddingVertical: 12 },
  label: { fontSize: 12, marginBottom: 4 },
  hint: { fontSize: 12, marginTop: 6 },
  input: { fontSize: 16, paddingVertical: 2 },
  notesInput: { fontSize: 15, minHeight: 80, textAlignVertical: "top" },
  passwordHeader: {
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
  },
  passwordRow: { flexDirection: "row", alignItems: "center" },
  eyeBtn: { paddingLeft: 12, paddingVertical: 4 },
  strengthWrap: { marginTop: 8 },
  strengthTrack: {
    height: 3,
    borderRadius: 2,
    overflow: "hidden",
  },
  strengthFill: { height: 3, borderRadius: 2 },
  splitRow: { flexDirection: "row" },
  addActionRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  toggleRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 12,
    gap: 12,
  },
  toggleCol: { flex: 1 },
  toggleLabel: { fontSize: 16, fontWeight: "500" },
  toggleSub: { fontSize: 12, marginTop: 2 },
  colorRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
    marginTop: 6,
  },
  colorChip: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingHorizontal: 11,
    paddingVertical: 7,
    borderRadius: 999,
    borderWidth: 1.5,
  },
  colorDot: {
    width: 10,
    height: 10,
    borderRadius: 5,
  },
  deleteRow: { paddingHorizontal: 16, paddingVertical: 16 },
  deleteText: { fontSize: 16, fontWeight: "600" },
  collectionEditRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    paddingHorizontal: 16,
    paddingVertical: 12,
  },
  collectionEditPill: {
    paddingHorizontal: 14,
    paddingVertical: 6,
    borderRadius: 10,
    borderWidth: 1,
  },
  collectionEditPillText: {
    fontSize: 16,
    fontWeight: "400",
  },
  colorSelectRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  colorSelectValueRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    marginTop: 2,
  },
  colorSelectDot: {
    width: 12,
    height: 12,
    borderRadius: 6,
  },
  noteInfoText: {
    fontSize: 15,
    lineHeight: 21,
  },
  prefFootnote: {
    fontSize: 13,
    lineHeight: 18,
    marginTop: -6,
    marginBottom: 14,
    paddingHorizontal: 6,
  },
});
