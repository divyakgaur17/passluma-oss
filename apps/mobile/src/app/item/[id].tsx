import { Ionicons } from "@expo/vector-icons";
import {
  sharePermissionAllowsReveal,
  sharePermissionAllowsShare,
  type SharePermission,
  type ShareStatus,
} from "@passluma/crypto";
import {
  checkPasswordBreach,
  evaluatePasswordStrength,
  generateTotp,
  parseUrlInfo,
} from "@passluma/vault-core";
import { router, useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Image,
  Linking,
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
import passlumaLogo from "../../../assets/icon.png";
import { AnimatedDialogOverlay } from "../../components/AnimatedDialogOverlay";
import { AnimatedToast } from "../../components/AnimatedToast";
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
import {
  GlassPopoverMenu,
  type GlassPopoverMenuItem,
  type PopoverAnchor,
} from "../../components/GlassPopoverMenu";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ItemDetailBody } from "../../components/ItemDetailBody";
import {
  ALL_SHARE_CAPABILITIES,
  capabilitiesForPermission,
  defaultTierForPermission,
  formatSharePermissionLabel,
  PermissionLevelView,
  protocolPermissionForTier,
  type SharePermissionTier,
} from "../../components/PermissionLevelSheet";
import { ShareItemFlowModal } from "../../components/ShareItemFlowModal";
import { VaultItemIcon } from "../../components/VaultItemIcon";
import {
  pickPhoneFileForAttachment,
  pickPhonePhotoForAttachment,
  readCameraPhotoForAttachment,
} from "../../lib/attachments";
import { authenticateProtectedItem } from "../../lib/biometrics";
import { copySensitiveToClipboard } from "../../lib/clipboard";
import { safeGoBack } from "../../lib/navigation";
import {
  useVault,
  type MobileIncomingShare,
  type MobileOutgoingShare,
} from "../../lib/vault-context";
import {
  NOTE_COLOR_META,
  countPasswordReuse,
  entryTitle,
  extractShareIdFromEntryId,
  formatRelativeTime,
  incomingShareToVaultEntry,
  isLoginItem,
} from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

const STRENGTH_LABELS = [
  { text: "Very weak", color: "#D9434F", icon: "close-circle-outline" as const },
  { text: "Weak", color: "#D9434F", icon: "close-circle-outline" as const },
  { text: "Fair", color: "#E5A04C", icon: "alert-circle-outline" as const },
  { text: "Good", color: "#47D18C", icon: "checkmark-circle-outline" as const },
  { text: "Strong", color: "#47D18C", icon: "checkmark-circle-outline" as const },
];

type ShareMenuTarget =
  | { kind: "outgoing"; share: MobileOutgoingShare }
  | { kind: "incoming_owner"; share: MobileIncomingShare }
  | {
      kind: "co_participant";
      shareId: string;
      email: string;
      permission: SharePermission;
      status: ShareStatus;
    };

type SharePermissionTarget =
  | { kind: "outgoing"; share: MobileOutgoingShare }
  | { kind: "incoming_owner"; share: MobileIncomingShare };

export default function ItemDetailScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { id } = useLocalSearchParams<{ id: string }>();
  const {
    email: currentUserEmail,
    entries,
    collections,
    incomingShares,
    outgoingShares,
    markItemUsed,
    upsertEntry,
    verifyMasterPassword,
    uploadAttachment,
    downloadAndPreviewAttachment,
    renameItemAttachment,
    deleteItemAttachment,
    updateOutgoingSharePermission,
    resendOutgoingShareInvite,
    revokeShareById,
    revokeSharedOwnerAccess,
    updateSharedOwnerPermission,
  } = useVault();
  const [revealed, setRevealed] = useState(false);
  const [revealedCustom, setRevealedCustom] = useState<Record<number, boolean>>(
    {},
  );
  const [attachmentBusy, setAttachmentBusy] = useState(false);
  const [attachSheetAnchor, setAttachSheetAnchor] =
    useState<PopoverAnchor | null>(null);
  const [attachSheetVisible, setAttachSheetVisible] = useState(false);
  const [attachedFilesVisible, setAttachedFilesVisible] = useState(false);
  const [cameraMode, setCameraMode] = useState<"photo" | "scan" | null>(null);
  const [shareMenuAnchor, setShareMenuAnchor] = useState<PopoverAnchor | null>(
    null,
  );
  const [totp, setTotp] = useState<{ code: string; remainingSeconds: number } | null>(
    null,
  );
  const [noteUnlocked, setNoteUnlocked] = useState(false);
  const [biometricGateActive, setBiometricGateActive] = useState(false);
  const [biometricLabel, setBiometricLabel] = useState("Face ID");
  const [noteModalVisible, setNoteModalVisible] = useState(false);
  const [notePassword, setNotePassword] = useState("");
  const [savedBannerVisible, setSavedBannerVisible] = useState(false);
  const savedBannerTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const autoPromptedNoteIdRef = useRef<string | null>(null);
  const [collectionModalVisible, setCollectionModalVisible] = useState(false);
  const [linkedWebsitesVisible, setLinkedWebsitesVisible] = useState(false);
  const [showHeaderTitle, setShowHeaderTitle] = useState(false);
  const [shareFlowVisible, setShareFlowVisible] = useState(false);
  const [sharedAccessVisible, setSharedAccessVisible] = useState(false);
  const [shareMenuTarget, setShareMenuTarget] =
    useState<ShareMenuTarget | null>(null);
  const [sharePermissionTarget, setSharePermissionTarget] =
    useState<SharePermissionTarget | null>(null);
  const [sharePermissionTier, setSharePermissionTier] =
    useState<SharePermissionTier>("can_view");
  const [sharePermissionSaving, setSharePermissionSaving] = useState(false);
  const [shareBusyId, setShareBusyId] = useState<string | null>(null);
  const [passwordCompromised, setPasswordCompromised] = useState(false);

  useEffect(() => {
    return () => {
      if (savedBannerTimerRef.current) {
        clearTimeout(savedBannerTimerRef.current);
      }
    };
  }, []);

  const flashSavedBanner = useCallback(() => {
    setSavedBannerVisible(true);
    if (savedBannerTimerRef.current) {
      clearTimeout(savedBannerTimerRef.current);
    }
    savedBannerTimerRef.current = setTimeout(() => {
      setSavedBannerVisible(false);
    }, 2200);
  }, []);

  const incomingShareId = id ? extractShareIdFromEntryId(id) : null;
  const incomingShare = useMemo(
    () =>
      incomingShareId
        ? incomingShares.find(
            (s) =>
              s.shareId === incomingShareId &&
              s.status === "accepted" &&
              !s.expired,
          )
        : undefined,
    [incomingShareId, incomingShares],
  );
  const isIncomingShare = Boolean(incomingShare);
  const incomingDecrypted = Boolean(incomingShare?.plaintext);
  const incomingCanReveal = incomingShare
    ? sharePermissionAllowsReveal(incomingShare.permission)
    : true;
  const incomingCanShare = incomingShare
    ? sharePermissionAllowsShare(incomingShare.permission) && incomingDecrypted
    : false;
  const entry = useMemo(
    () =>
      incomingShare
        ? incomingShareToVaultEntry(incomingShare)
        : entries.find((e) => e.id === id),
    [entries, id, incomingShare],
  );
  const itemOutgoingShares = useMemo(() => {
    if (!entry) return [];
    const matchKey = isIncomingShare ? incomingShare?.shareId : entry.id;
    if (!matchKey) return [];
    return outgoingShares.filter(
      (s) =>
        s.sourceItemId === matchKey &&
        s.status !== "revoked" &&
        s.status !== "declined" &&
        !s.expired,
    );
  }, [entry, incomingShare, isIncomingShare, outgoingShares]);
  const incomingCoParticipants = useMemo(() => {
    if (!isIncomingShare || !incomingShare?.raw.coParticipants) return [];
    const outgoingEmails = new Set(
      itemOutgoingShares.map((s) => s.recipientEmail.toLowerCase()),
    );
    const ownerLower = incomingShare.ownerEmail.toLowerCase();
    const selfLower = currentUserEmail?.toLowerCase();
    return incomingShare.raw.coParticipants.filter((cp) => {
      const lower = cp.email.toLowerCase();
      return (
        lower !== ownerLower &&
        lower !== selfLower &&
        !outgoingEmails.has(lower)
      );
    });
  }, [currentUserEmail, incomingShare, isIncomingShare, itemOutgoingShares]);
  const totalSharedUsersCount = isIncomingShare
    ? 2 + incomingCoParticipants.length + itemOutgoingShares.length
    : itemOutgoingShares.length + 1;
  const assignedCollections = useMemo(
    () =>
      entry
        ? resolveItemCollectionLabels({
            collectionIds: entry.item.collectionIds,
            legacyCollections: isLoginItem(entry.item)
              ? entry.item.collections
              : undefined,
            collections,
          })
        : [],
    [collections, entry],
  );
  const loginTotpSecret =
    entry && isLoginItem(entry.item) ? entry.item.totp : undefined;
  const loginPassword =
    entry && isLoginItem(entry.item) ? entry.item.password : "";

  useEffect(() => {
    if (!loginPassword) {
      setPasswordCompromised(false);
      return;
    }
    const controller = new AbortController();
    void checkPasswordBreach(loginPassword, { signal: controller.signal })
      .then((res) => {
        if (!controller.signal.aborted) {
          setPasswordCompromised(res.breachCount > 0);
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setPasswordCompromised(false);
        }
      });
    return () => controller.abort();
  }, [loginPassword]);

  useEffect(() => {
    if (!loginTotpSecret) {
      setTotp(null);
      return;
    }
    let cancelled = false;
    const refresh = () => {
      void generateTotp(loginTotpSecret)
        .then((res) => {
          if (!cancelled) {
            setTotp(
              res
                ? {
                    code: res.code,
                    remainingSeconds: Math.max(
                      0,
                      Math.ceil((res.expiresAt - Date.now()) / 1000),
                    ),
                  }
                : null,
            );
          }
        })
        .catch(() => {
          if (!cancelled) setTotp(null);
        });
    };
    refresh();
    const timer = setInterval(refresh, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [loginTotpSecret]);

  const isProtectedSecureNote =
    Boolean(entry) &&
    entry!.item.schema === 2 &&
    entry!.item.type === "SECURE_NOTE" &&
    Boolean(entry!.item.requireMasterPassword);

  const triggerBiometricUnlock = useCallback(
    async (goBackOnCancel: boolean) => {
      setBiometricGateActive(true);
      const res = await authenticateProtectedItem("Unlock protected item");
      setBiometricLabel(res.label);
      if (res.status === "authenticated") {
        setNoteUnlocked(true);
        setBiometricGateActive(false);
        return;
      }
      setBiometricGateActive(false);
      if (res.status === "cancelled" && goBackOnCancel) {
        safeGoBack("/(tabs)");
      } else if (res.status === "unavailable") {
        setNoteModalVisible(true);
      }
    },
    [],
  );

  useEffect(() => {
    if (!entry || !isProtectedSecureNote || noteUnlocked) return;
    if (autoPromptedNoteIdRef.current === entry.id) return;
    autoPromptedNoteIdRef.current = entry.id;
    void triggerBiometricUnlock(true);
  }, [entry, isProtectedSecureNote, noteUnlocked, triggerBiometricUnlock]);

  const handleAttachChoice = useCallback(
    async (choice: AttachSourceChoice) => {
      if (!entry) return;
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
          await uploadAttachment(entry.id, picked);
          flashSavedBanner();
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
    [entry, flashSavedBanner, uploadAttachment],
  );

  const handleCameraCaptured = useCallback(
    async (uri: string, mode: "photo" | "scan") => {
      setCameraMode(null);
      if (!entry) return;
      setAttachmentBusy(true);
      try {
        const picked = await readCameraPhotoForAttachment(uri, mode);
        try {
          await uploadAttachment(entry.id, picked);
          flashSavedBanner();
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
    [entry, flashSavedBanner, uploadAttachment],
  );

  if (!entry) {
    return (
      <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
        <View style={styles.header}>
          <Pressable
            accessibilityRole="button"
            onPress={() => safeGoBack("/(tabs)")}
            style={[
              styles.circleBtn,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Ionicons name="chevron-back" size={22} color={theme.textPrimary} />
          </Pressable>
        </View>
        <View style={styles.missing}>
          <Text style={[styles.missingText, { color: theme.textMuted }]}>
            Item not found or vault is locked.
          </Text>
        </View>
      </SafeAreaView>
    );
  }

  const login = isLoginItem(entry.item) ? entry.item : null;
  const secureNote =
    entry.item.schema === 2 && entry.item.type === "SECURE_NOTE"
      ? entry.item
      : null;
  const strength = login
    ? evaluatePasswordStrength(login.password, "credential", [
        login.username,
        login.title,
      ])
    : null;
  const strengthMeta = strength
    ? (STRENGTH_LABELS[strength.score] ?? STRENGTH_LABELS[2])
    : null;
  const reuseCount = login ? countPasswordReuse(entries, login.password) : 0;

  const copySecret = (value: string, label: string) => {
    markItemUsed(entry.id);
    void copySensitiveToClipboard(value).then(() => {
      Alert.alert("Copied", `${label} copied (auto-clears in 30s).`);
    });
  };

  const isLockedNote = Boolean(
    secureNote && secureNote.requireMasterPassword && !noteUnlocked,
  );
  const noteAttachments = secureNote ? (secureNote.attachments ?? []) : [];
  const hasNoteAttachments = noteAttachments.length > 0;

  const isShareableItem =
    Boolean(login) || (Boolean(secureNote) && !isLockedNote);

  const handleToggleProtectNote = async (nextProtected: boolean) => {
    if (!secureNote || isIncomingShare) return;
    if (nextProtected) {
      // Keep the note unlocked for this viewing session; next open will require Face ID.
      setNoteUnlocked(true);
      autoPromptedNoteIdRef.current = entry.id;
    }
    const now = Date.now();
    await upsertEntry({
      ...entry,
      revision: entry.revision + 1,
      updatedAt: now,
      item: {
        ...secureNote,
        requireMasterPassword: nextProtected,
        updatedAt: new Date(now).toISOString(),
      },
    });
    flashSavedBanner();
  };

  if (isLockedNote && biometricGateActive) {
    return (
      <View
        style={[
          styles.biometricSplash,
          { backgroundColor: theme.canvas },
        ]}
      >
        <View style={styles.biometricBrandRow}>
          <Image
            source={passlumaLogo}
            style={styles.biometricLogo}
            resizeMode="contain"
          />
          <Text
            style={[
              styles.biometricWordmark,
              { color: theme.textPrimary },
            ]}
          >
            PASSLUMA
          </Text>
        </View>
      </View>
    );
  }

  const handleUpdateCollections = async (
    nextIds: string[],
    nextLegacy: string[],
  ) => {
    const now = Date.now();
    const nextItem = {
      ...entry.item,
      updatedAt: new Date(now).toISOString(),
    };
    if (nextIds.length > 0) {
      nextItem.collectionIds = nextIds;
    } else {
      delete nextItem.collectionIds;
    }
    if (isLoginItem(nextItem)) {
      if (nextLegacy.length > 0) {
        nextItem.collections = nextLegacy;
      } else {
        delete nextItem.collections;
      }
    }
    await upsertEntry({
      ...entry,
      revision: entry.revision + 1,
      updatedAt: now,
      item: nextItem,
    });
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <View style={styles.header}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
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
            <Ionicons name="chevron-back" size={22} color={theme.textPrimary} />
          </GlassSurface>
        </Pressable>

        <View style={styles.headerCenterSlot}>
          {savedBannerVisible ? (
            <AnimatedToast
              variant="header"
              icon="checkmark-circle-outline"
              message="Changes saved"
            />
          ) : showHeaderTitle ? (
            <Text
              numberOfLines={1}
              style={[styles.headerTitle, { color: theme.textPrimary }]}
            >
              {entryTitle(entry.item)}
            </Text>
          ) : null}
        </View>

        {!isLockedNote ? (
          <Pressable
            accessibilityRole="button"
            onPress={() =>
              router.push({ pathname: "/item/edit", params: { id: entry.id } })
            }
          >
            <GlassSurface
              interactive
              style={styles.pillEdit}
              fallbackStyle={{
                backgroundColor: theme.card,
                borderWidth: 1,
                borderColor: theme.cardBorder,
              }}
            >
              <Text style={[styles.pillEditText, { color: theme.textPrimary }]}>
                Edit
              </Text>
            </GlassSurface>
          </Pressable>
        ) : (
          <View style={styles.circleBtn} />
        )}
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
        scrollEventThrottle={16}
        onScroll={(e) => {
          const scrolledPastHero = e.nativeEvent.contentOffset.y > 76;
          if (scrolledPastHero !== showHeaderTitle) {
            setShowHeaderTitle(scrolledPastHero);
          }
        }}
      >
        <View style={styles.hero}>
          <VaultItemIcon item={entry.item} size="lg" />
          <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
            {entryTitle(entry.item)}
          </Text>
        </View>

        {login ? (
          (() => {
            const rawEmail = login.email?.trim() ?? "";
            const rawUser = login.username.trim();
            const rawAlt = login.alternateUsername?.trim() ?? "";
            const looksLikeEmail = (v: string) =>
              /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v);
            const emailVal =
              rawEmail || (looksLikeEmail(rawUser) ? rawUser : "");
            const usernameVal =
              emailVal && rawUser === emailVal ? "" : rawUser;
            const altVal =
              rawAlt && rawAlt !== emailVal && rawAlt !== usernameVal
                ? rawAlt
                : "";
            const hasPassword = login.password.length > 0;
            const visibleCustomFields = login.custom.filter(
              (field) =>
                !field.label.startsWith("_") &&
                (field.label.trim().length > 0 ||
                  field.value.trim().length > 0),
            );
            const identityRows: { label: string; value: string }[] = [];
            if (emailVal) identityRows.push({ label: "Email", value: emailVal });
            if (usernameVal)
              identityRows.push({ label: "Username", value: usernameVal });
            if (altVal)
              identityRows.push({
                label: "Alternate username",
                value: altVal,
              });

            return (
              <>
                <GroupedCard label="Details">
                  {identityRows.length > 0 ? (
                    identityRows.map((row, idx) => (
                      <View key={row.label}>
                        {idx > 0 ? <CardDivider /> : null}
                        <View style={styles.fieldRow}>
                          <View style={styles.fieldCol}>
                            <Text
                              style={[
                                styles.fieldLabel,
                                { color: theme.textMuted },
                              ]}
                            >
                              {row.label}
                            </Text>
                            <Text
                              style={[
                                styles.fieldValue,
                                { color: theme.textPrimary },
                              ]}
                            >
                              {row.value}
                            </Text>
                          </View>
                          <Pressable
                            accessibilityRole="button"
                            onPress={() => copySecret(row.value, row.label)}
                            style={styles.iconBtn}
                          >
                            <Ionicons
                              name="copy-outline"
                              size={20}
                              color={theme.accentBright}
                            />
                          </Pressable>
                        </View>
                      </View>
                    ))
                  ) : (
                    <View style={styles.fieldRow}>
                      <View style={styles.fieldCol}>
                        <Text
                          style={[styles.fieldLabel, { color: theme.textMuted }]}
                        >
                          Username
                        </Text>
                        <Text
                          style={[styles.fieldValue, { color: theme.textMuted }]}
                        >
                          {isIncomingShare && !incomingDecrypted
                            ? "—"
                            : "This field is empty"}
                        </Text>
                      </View>
                    </View>
                  )}
                  <CardDivider />
                  <View style={styles.fieldRow}>
                    <View style={styles.fieldCol}>
                      <Text
                        style={[styles.fieldLabel, { color: theme.textMuted }]}
                      >
                        Password
                      </Text>
                      <Text
                        style={[
                          styles.fieldValue,
                          {
                            color:
                              hasPassword ||
                              (isIncomingShare && !incomingDecrypted)
                                ? theme.textPrimary
                                : theme.textMuted,
                          },
                        ]}
                      >
                        {hasPassword
                          ? revealed && incomingCanReveal
                            ? login.password
                            : "••••••••••••"
                          : isIncomingShare && !incomingDecrypted
                            ? "••••••••••••"
                            : "This field is empty"}
                      </Text>
                    </View>
                    {hasPassword ? (
                      incomingCanReveal ? (
                        <>
                          <Pressable
                            accessibilityRole="button"
                            onPress={() => setRevealed((r) => !r)}
                            style={styles.iconBtn}
                          >
                            <Ionicons
                              name={
                                revealed ? "eye-off-outline" : "eye-outline"
                              }
                              size={20}
                              color={theme.accentBright}
                            />
                          </Pressable>
                          <Pressable
                            accessibilityRole="button"
                            onPress={() => copySecret(login.password, "Password")}
                            style={styles.iconBtn}
                          >
                            <Ionicons
                              name="copy-outline"
                              size={20}
                              color={theme.accentBright}
                            />
                          </Pressable>
                        </>
                      ) : (
                        <Pressable
                          accessibilityRole="button"
                          onPress={() =>
                            Alert.alert(
                              "Can autofill only",
                              "This shared login can be autofilled without revealing the password in plain text.",
                            )
                          }
                          style={styles.iconBtn}
                        >
                          <Ionicons
                            name="information-circle-outline"
                            size={20}
                            color={theme.textMuted}
                          />
                        </Pressable>
                      )
                    ) : null}
                  </View>
                  {totp ? (
                    <>
                      <CardDivider />
                      <View style={styles.fieldRow}>
                        <View style={styles.fieldCol}>
                          <Text
                            style={[
                              styles.fieldLabel,
                              { color: theme.textMuted },
                            ]}
                          >
                            2-factor authentication (TOTP) ·{" "}
                            {totp.remainingSeconds}s
                          </Text>
                          <Text
                            style={[
                              styles.fieldValue,
                              styles.totpCode,
                              { color: theme.accentBright },
                            ]}
                          >
                            {totp.code.slice(0, 3)} {totp.code.slice(3)}
                          </Text>
                        </View>
                        <Pressable
                          accessibilityRole="button"
                          onPress={() => copySecret(totp.code, "2FA code")}
                          style={styles.iconBtn}
                        >
                          <Ionicons
                            name="copy-outline"
                            size={20}
                            color={theme.accentBright}
                          />
                        </Pressable>
                      </View>
                    </>
                  ) : null}
                  {login.url ? (
                    <>
                      <CardDivider />
                      <View style={styles.fieldRow}>
                        <View style={styles.fieldCol}>
                          <Text
                            style={[
                              styles.fieldLabel,
                              { color: theme.textMuted },
                            ]}
                          >
                            Website
                          </Text>
                          <Text
                            numberOfLines={2}
                            style={[
                              styles.fieldValue,
                              { color: theme.textPrimary },
                            ]}
                          >
                            {login.url}
                          </Text>
                        </View>
                        <Pressable
                          accessibilityRole="button"
                          onPress={() => {
                            const safeHref = parseUrlInfo(login.url).safeHref;
                            if (safeHref) {
                              void Linking.openURL(safeHref);
                            } else {
                              Alert.alert(
                                "Invalid URL",
                                "Only HTTP(S) URLs can be opened.",
                              );
                            }
                          }}
                          style={styles.iconBtn}
                        >
                          <Ionicons
                            name="open-outline"
                            size={20}
                            color={theme.textMuted}
                          />
                        </Pressable>
                      </View>
                      {(login.additionalUrls?.length ?? 0) > 0 ? (
                        <>
                          <CardDivider />
                          <Pressable
                            accessibilityRole="button"
                            onPress={() => setLinkedWebsitesVisible(true)}
                            style={({ pressed }) => [
                              styles.fieldRow,
                              pressed && { opacity: 0.7 },
                            ]}
                          >
                            <Text
                              style={[
                                styles.fieldValue,
                                styles.fieldCol,
                                { color: theme.textPrimary },
                              ]}
                            >
                              {login.additionalUrls?.length}{" "}
                              {login.additionalUrls?.length === 1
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
                    </>
                  ) : null}
                </GroupedCard>

            {visibleCustomFields.length > 0 ? (
              <GroupedCard label="Custom fields">
                {visibleCustomFields.map((field, idx) => {
                  const isHidden = Boolean(field.hidden);
                  const isShown = Boolean(revealedCustom[idx]);
                  const fieldLabel = field.label.trim() || `Field ${idx + 1}`;
                  return (
                    <View key={`${fieldLabel}-${idx}`}>
                      {idx > 0 ? <CardDivider /> : null}
                      <View style={styles.fieldRow}>
                        <View style={styles.fieldCol}>
                          <Text
                            style={[
                              styles.fieldLabel,
                              { color: theme.textMuted },
                            ]}
                          >
                            {fieldLabel}
                          </Text>
                          <Text
                            style={[
                              styles.fieldValue,
                              {
                                color: field.value
                                  ? theme.textPrimary
                                  : theme.textMuted,
                              },
                            ]}
                          >
                            {field.value
                              ? isHidden && !isShown
                                ? "••••••••••••"
                                : field.value
                              : "This field is empty"}
                          </Text>
                        </View>
                        {field.value ? (
                          <>
                            {isHidden ? (
                              <Pressable
                                accessibilityRole="button"
                                accessibilityLabel={
                                  isShown
                                    ? `Hide ${fieldLabel}`
                                    : `Reveal ${fieldLabel}`
                                }
                                onPress={() =>
                                  setRevealedCustom((prev) => ({
                                    ...prev,
                                    [idx]: !prev[idx],
                                  }))
                                }
                                style={styles.iconBtn}
                              >
                                <Ionicons
                                  name={
                                    isShown ? "eye-off-outline" : "eye-outline"
                                  }
                                  size={20}
                                  color={theme.accentBright}
                                />
                              </Pressable>
                            ) : null}
                            <Pressable
                              accessibilityRole="button"
                              accessibilityLabel={`Copy ${fieldLabel}`}
                              onPress={() =>
                                copySecret(field.value, fieldLabel)
                              }
                              style={styles.iconBtn}
                            >
                              <Ionicons
                                name="copy-outline"
                                size={20}
                                color={theme.accentBright}
                              />
                            </Pressable>
                          </>
                        ) : null}
                      </View>
                    </View>
                  );
                })}
              </GroupedCard>
            ) : null}

            {login.password.length > 0 && strengthMeta ? (
              <GroupedCard label="Health">
                <View style={styles.metaRow}>
                  <Text
                    style={[styles.fieldLabel, { color: theme.textMuted }]}
                  >
                    Strength
                  </Text>
                  <View style={styles.strengthStatusRow}>
                    <Ionicons
                      name={strengthMeta.icon}
                      size={17}
                      color={strengthMeta.color}
                    />
                    <Text
                      style={[
                        styles.fieldValue,
                        { color: strengthMeta.color },
                      ]}
                    >
                      {strengthMeta.text}
                    </Text>
                  </View>
                </View>
                {reuseCount > 0 ? (
                  <>
                    <CardDivider />
                    <View style={styles.fieldRow}>
                      <Text
                        style={[
                          styles.fieldValue,
                          { color: theme.textPrimary },
                        ]}
                      >
                        Reused:{" "}
                        <Text style={{ color: theme.danger }}>
                          {reuseCount}
                        </Text>{" "}
                        {reuseCount === 1 ? "time" : "times"}
                      </Text>
                    </View>
                  </>
                ) : null}
                {passwordCompromised ? (
                  <>
                    <CardDivider />
                    <View style={styles.fieldRow}>
                      <Text
                        style={[styles.fieldValue, { color: theme.danger }]}
                      >
                        It has been compromised
                      </Text>
                    </View>
                  </>
                ) : null}
              </GroupedCard>
            ) : null}

            {login.notes.trim().length > 0 ? (
              <GroupedCard label="Note">
                <View style={styles.fieldRow}>
                  <Text
                    selectable
                    style={[styles.fieldValue, { color: theme.textPrimary }]}
                  >
                    {login.notes}
                  </Text>
                </View>
              </GroupedCard>
            ) : null}
              </>
            );
          })()
        ) : secureNote && isLockedNote ? (
          <GroupedCard>
            <View style={styles.lockedNoteBox}>
              <Ionicons
                name="lock-closed-outline"
                size={26}
                color={theme.accentBright}
              />
              <Text style={[styles.fieldValue, { color: theme.textPrimary }]}>
                Note is locked!
              </Text>
              <Pressable
                accessibilityRole="button"
                onPress={() => void triggerBiometricUnlock(false)}
                style={[
                  styles.unlockNoteBtn,
                  { backgroundColor: theme.accentPrimary },
                ]}
              >
                <Text style={styles.unlockNoteBtnText}>
                  Unlock with {biometricLabel}
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                onPress={() => setNoteModalVisible(true)}
                style={styles.unlockFallbackBtn}
              >
                <Text
                  style={[
                    styles.unlockFallbackText,
                    { color: theme.accentBright },
                  ]}
                >
                  Use Master Password
                </Text>
              </Pressable>
            </View>
          </GroupedCard>
        ) : secureNote ? (
          <>
            <GroupedCard>
              <View style={styles.fieldRow}>
                <View style={styles.fieldCol}>
                  <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                    Title
                  </Text>
                  <Text
                    selectable
                    style={[styles.fieldValue, { color: theme.textPrimary }]}
                  >
                    {entryTitle(secureNote)}
                  </Text>
                </View>
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel="Copy title"
                  onPress={() => copySecret(entryTitle(secureNote), "Title")}
                  style={styles.iconBtn}
                >
                  <Ionicons
                    name="copy-outline"
                    size={20}
                    color={theme.accentBright}
                  />
                </Pressable>
              </View>
              <CardDivider />
              <View style={styles.noteContentRow}>
                <View style={styles.fieldCol}>
                  <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                    Note content
                  </Text>
                  {secureNote.notes.trim().length > 0 ? (
                    <Text
                      selectable
                      style={[
                        styles.fieldValue,
                        styles.noteBodyText,
                        { color: theme.textPrimary },
                      ]}
                    >
                      {secureNote.notes}
                    </Text>
                  ) : (
                    <View style={styles.emptyNoteSpacer} />
                  )}
                </View>
                {secureNote.notes.trim().length > 0 ? (
                  <Pressable
                    accessibilityRole="button"
                    accessibilityLabel="Copy note content"
                    onPress={() => copySecret(secureNote.notes, "Note content")}
                    style={styles.iconBtn}
                  >
                    <Ionicons
                      name="copy-outline"
                      size={20}
                      color={theme.accentBright}
                    />
                  </Pressable>
                ) : null}
              </View>
            </GroupedCard>

            {(() => {
              const colorKey = secureNote.color ?? "gray";
              const colorMeta = NOTE_COLOR_META[colorKey] ?? NOTE_COLOR_META.gray;
              return (
                <GroupedCard>
                  <View style={styles.metaRow}>
                    <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                      Color
                    </Text>
                    <View style={styles.noteColorRow}>
                      <View
                        style={[
                          styles.noteColorDot,
                          { backgroundColor: colorMeta.dot },
                        ]}
                      />
                      <Text
                        style={[
                          styles.fieldValue,
                          { color: theme.textPrimary },
                        ]}
                      >
                        {colorMeta.label}
                      </Text>
                    </View>
                  </View>
                </GroupedCard>
              );
            })()}
          </>
        ) : (
          <ItemDetailBody item={entry.item} onCopy={copySecret} />
        )}

        <AnimatedDialogOverlay
          visible={noteModalVisible}
          onClose={() => {
            setNotePassword("");
            setNoteModalVisible(false);
          }}
        >
          <View
            style={[
              styles.modalCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text style={[styles.modalTitle, { color: theme.textPrimary }]}>
              Unlock secure note
            </Text>
            <TextInput
              autoFocus
              placeholder="Enter Master Password..."
              placeholderTextColor={theme.textMuted}
              secureTextEntry
              style={[
                styles.modalInput,
                {
                  color: theme.textPrimary,
                  borderColor: theme.accentPrimary,
                  backgroundColor: theme.canvas,
                },
              ]}
              value={notePassword}
              onChangeText={setNotePassword}
            />
            <View style={styles.modalActions}>
              <Pressable
                accessibilityRole="button"
                onPress={() => {
                  setNotePassword("");
                  setNoteModalVisible(false);
                }}
                style={styles.modalCancel}
              >
                <Text style={{ color: theme.textMuted, fontWeight: "600" }}>
                  Cancel
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={notePassword.length === 0}
                onPress={() => {
                  void verifyMasterPassword(notePassword).then((ok) => {
                    if (!ok) {
                      Alert.alert(
                        "Incorrect password",
                        "Master Password verification failed.",
                      );
                      return;
                    }
                    setNoteUnlocked(true);
                    setNotePassword("");
                    setNoteModalVisible(false);
                  });
                }}
                style={[
                  styles.modalConfirm,
                  {
                    backgroundColor: theme.accentPrimary,
                    opacity: notePassword.length > 0 ? 1 : 0.5,
                  },
                ]}
              >
                <Text style={{ color: "#FFFFFF", fontWeight: "600" }}>
                  Show Secure Note
                </Text>
              </Pressable>
            </View>
          </View>
        </AnimatedDialogOverlay>

        {isShareableItem || isIncomingShare ? (
          <>
            <GroupedCard label={secureNote ? "Item organization" : "Organization"}>
              {secureNote && hasNoteAttachments ? (
                <View style={styles.fieldRow}>
                  <Text style={[styles.disabledInfoText, { color: theme.textMuted }]}>
                    Secure Notes with attachments cannot be added to a Collection.
                  </Text>
                </View>
              ) : secureNote ? (
                <Pressable
                  accessibilityRole="button"
                  disabled={isIncomingShare}
                  onPress={() => setCollectionModalVisible(true)}
                  style={({ pressed }) => [
                    styles.fieldRow,
                    !isIncomingShare && pressed && { opacity: 0.7 },
                  ]}
                >
                  {assignedCollections.length > 0 && !isIncomingShare ? (
                    <View style={styles.collectionChipsInline}>
                      {assignedCollections.map((col) => (
                        <View
                          key={col.id ?? col.legacyName ?? col.title}
                          style={[
                            styles.collectionChip,
                            {
                              backgroundColor: "transparent",
                              borderColor: theme.dark ? "#363C42" : "#D3DCE3",
                            },
                          ]}
                        >
                          <Text
                            style={[
                              styles.collectionChipText,
                              { color: theme.textPrimary },
                            ]}
                          >
                            {col.title}
                          </Text>
                        </View>
                      ))}
                    </View>
                  ) : (
                    <Text
                      style={[
                        styles.actionLinkText,
                        { color: theme.accentBright },
                      ]}
                    >
                      Add a collection
                    </Text>
                  )}
                </Pressable>
              ) : (
                <Pressable
                  accessibilityRole="button"
                  disabled={isIncomingShare}
                  onPress={() => setCollectionModalVisible(true)}
                  style={({ pressed }) => [
                    styles.fieldRow,
                    !isIncomingShare && pressed && { opacity: 0.7 },
                  ]}
                >
                  <View style={styles.fieldCol}>
                    <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                      Collections
                    </Text>
                    {assignedCollections.length > 0 && !isIncomingShare ? (
                      <View style={styles.collectionChipsInline}>
                        {assignedCollections.map((col) => (
                          <View
                            key={col.id ?? col.legacyName ?? col.title}
                            style={[
                              styles.collectionChip,
                              {
                                backgroundColor: "transparent",
                                borderColor: theme.dark ? "#363C42" : "#D3DCE3",
                              },
                            ]}
                          >
                            <Text
                              style={[
                                styles.collectionChipText,
                                { color: theme.textPrimary },
                              ]}
                            >
                              {col.title}
                            </Text>
                          </View>
                        ))}
                      </View>
                    ) : (
                      <Text
                        style={[styles.fieldValue, { color: theme.textMuted }]}
                      >
                        No collection linked
                      </Text>
                    )}
                  </View>
                  <Ionicons name="add" size={24} color={theme.textMuted} />
                </Pressable>
              )}
            </GroupedCard>

            {secureNote && hasNoteAttachments ? (
              <GroupedCard label="Shared access">
                <View style={styles.fieldRow}>
                  <Text style={[styles.disabledInfoText, { color: theme.textMuted }]}>
                    Secure Notes with attachments cannot be shared.
                  </Text>
                </View>
              </GroupedCard>
            ) : (
              <>
                {isIncomingShare || itemOutgoingShares.length > 0 ? (
                  <GroupedCard label="Shared access">
                    <View style={styles.sharedAccessPermBox}>
                      <Text
                        style={[styles.fieldLabel, { color: theme.textMuted }]}
                      >
                        Your permission
                      </Text>
                      <Text
                        style={[styles.fieldValue, { color: theme.textPrimary }]}
                      >
                        {isIncomingShare && incomingShare
                          ? formatSharePermissionLabel(incomingShare.permission)
                          : "Full access"}
                      </Text>
                      <View style={styles.capRow}>
                        {(() => {
                          const activeSet =
                            isIncomingShare && incomingShare
                              ? capabilitiesForPermission(
                                  incomingShare.permission,
                                  Boolean(login),
                                )
                              : capabilitiesForPermission("full", Boolean(login));
                          return ALL_SHARE_CAPABILITIES.map((cap) => {
                            const active = activeSet.has(cap);
                            return (
                              <View
                                key={cap}
                                style={[
                                  styles.capPill,
                                  {
                                    backgroundColor: active
                                      ? theme.accentPrimary
                                      : theme.dark
                                        ? "#2A3036"
                                        : "#E6ECEF",
                                  },
                                ]}
                              >
                                <Text
                                  style={[
                                    styles.capPillText,
                                    {
                                      color: active ? "#FFFFFF" : theme.textMuted,
                                    },
                                  ]}
                                >
                                  {cap}
                                </Text>
                              </View>
                            );
                          });
                        })()}
                      </View>
                    </View>
                    <CardDivider />
                    <Pressable
                      accessibilityRole="button"
                      onPress={() => setSharedAccessVisible(true)}
                      style={({ pressed }) => [
                        styles.sharedWithCardRow,
                        pressed && { opacity: 0.7 },
                      ]}
                    >
                      <Text
                        style={[styles.fieldLabel, { color: theme.textMuted }]}
                      >
                        Shared with
                      </Text>
                      <Text
                        style={[styles.fieldValue, { color: theme.textPrimary }]}
                      >
                        Shared with {totalSharedUsersCount} users
                      </Text>
                      <View style={styles.viewAllRow}>
                        <Text
                          style={[
                            styles.viewAllText,
                            { color: theme.textPrimary },
                          ]}
                        >
                          View all
                        </Text>
                        <Ionicons
                          name="arrow-forward"
                          size={16}
                          color={theme.textPrimary}
                        />
                      </View>
                    </Pressable>
                  </GroupedCard>
                ) : null}

                {!isIncomingShare || incomingCanShare ? (
                  <GroupedCard>
                    <Pressable
                      accessibilityRole="button"
                      onPress={() => setShareFlowVisible(true)}
                      style={({ pressed }) => [
                        styles.fieldRow,
                        pressed && { opacity: 0.7 },
                      ]}
                    >
                      <Text
                        style={[
                          styles.actionLinkText,
                          { color: theme.accentBright },
                        ]}
                      >
                        {login ? "Share login" : "Share secure note"}
                      </Text>
                    </Pressable>
                  </GroupedCard>
                ) : null}
              </>
            )}
          </>
        ) : null}

        {!isIncomingShare &&
        entry.item.schema === 2 &&
        !isLockedNote &&
        entry.item.type !== "PASSKEY" &&
        entry.item.type !== "PERSONAL_IDENTITY" &&
        entry.item.type !== "ADDRESS" ? (
          <GroupedCard label="Attached files">
            {(entry.item.attachments?.length ?? 0) > 0 ? (
              <>
                <Pressable
                  accessibilityRole="button"
                  disabled={attachmentBusy}
                  onPress={() => setAttachedFilesVisible(true)}
                  style={({ pressed }) => [
                    styles.fieldRow,
                    pressed && { opacity: 0.7 },
                  ]}
                >
                  <Text
                    style={[
                      styles.fieldValue,
                      styles.fieldCol,
                      { color: theme.textPrimary },
                    ]}
                  >
                    {entry.item.attachments?.length}{" "}
                    {entry.item.attachments?.length === 1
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
                styles.fieldRow,
                pressed && !attachmentBusy && { opacity: 0.7 },
              ]}
            >
              <Text
                style={[
                  styles.actionLinkText,
                  styles.fieldCol,
                  {
                    color: attachmentBusy
                      ? theme.textMuted
                      : theme.accentBright,
                  },
                ]}
              >
                {(entry.item.attachments?.length ?? 0) > 0
                  ? "Attach another file"
                  : "Attach a file"}
              </Text>
              {attachmentBusy ? (
                <ActivityIndicator size="small" color={theme.textMuted} />
              ) : null}
            </Pressable>
          </GroupedCard>
        ) : null}

        {secureNote && !isLockedNote && !isIncomingShare ? (
          <View style={styles.preferencesSection}>
            <GroupedCard label="Preferences">
              <View style={styles.protectRow}>
                <Text
                  style={[styles.fieldValue, { color: theme.textPrimary }]}
                >
                  Protect item
                </Text>
                <Switch
                  trackColor={{
                    false: theme.dark ? "#3A3F45" : "#CBD5DF",
                    true: theme.accentBright,
                  }}
                  thumbColor="#FFFFFF"
                  value={Boolean(secureNote.requireMasterPassword)}
                  onValueChange={(val) => void handleToggleProtectNote(val)}
                />
              </View>
            </GroupedCard>
            <Text style={[styles.preferencesFootnote, { color: theme.textMuted }]}>
              Ask for authentication to unlock this item.
            </Text>
          </View>
        ) : null}

        <GroupedCard label={secureNote ? undefined : "History"}>
          <View style={styles.metaRow}>
            <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
              Created
            </Text>
            <Text style={[styles.fieldValue, { color: theme.textPrimary }]}>
              {formatRelativeTime(entry.createdAt)}
            </Text>
          </View>
          <CardDivider />
          <View style={styles.metaRow}>
            <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
              Last updated
            </Text>
            <Text style={[styles.fieldValue, { color: theme.textPrimary }]}>
              {formatRelativeTime(entry.updatedAt)}
            </Text>
          </View>
          <CardDivider />
          <View style={styles.metaRow}>
            <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
              Last used
            </Text>
            <Text style={[styles.fieldValue, { color: theme.textPrimary }]}>
              {formatRelativeTime(entry.lastUsedAt)}
            </Text>
          </View>
        </GroupedCard>
      </ScrollView>

      <CollectionPickerModal
        visible={collectionModalVisible}
        selectedCollectionIds={entry.item.collectionIds ?? []}
        legacyCollectionNames={login?.collections ?? []}
        onClose={() => setCollectionModalVisible(false)}
        onChangeSelection={handleUpdateCollections}
      />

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

      <AttachedFilesModal
        visible={attachedFilesVisible}
        attachments={entry.item.attachments ?? []}
        busy={attachmentBusy}
        onClose={() => setAttachedFilesVisible(false)}
        onRequestAttach={(choice) => void handleAttachChoice(choice)}
        onOpenAttachment={(att) => downloadAndPreviewAttachment(att)}
        onRenameAttachment={(att, nextName) =>
          renameItemAttachment(entry.id, att.attachmentId, nextName)
        }
        onDeleteAttachment={(att) =>
          deleteItemAttachment(entry.id, att.attachmentId)
        }
      />

      <ShareItemFlowModal
        visible={shareFlowVisible}
        initialEntry={entry}
        onClose={() => setShareFlowVisible(false)}
        onShared={(count) => {
          Alert.alert(
            "Shared securely",
            `Encrypted invite sent to ${count} ${count === 1 ? "person" : "people"}.`,
          );
        }}
      />

      {/* Per-item Sharing management modal (IMG_3374, IMG_3375) */}
      <Modal
        visible={sharedAccessVisible}
        animationType="slide"
        presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
        onRequestClose={() => setSharedAccessVisible(false)}
      >
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <View style={styles.header}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Back"
              onPress={() => setSharedAccessVisible(false)}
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
                <Ionicons
                  name="chevron-back"
                  size={22}
                  color={theme.textPrimary}
                />
              </GlassSurface>
            </Pressable>
            <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
              Sharing
            </Text>
            {!isIncomingShare || incomingCanShare ? (
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Add recipient"
                onPress={() => {
                  setSharedAccessVisible(false);
                  setTimeout(() => setShareFlowVisible(true), 250);
                }}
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
                  <Ionicons name="add" size={24} color={theme.textPrimary} />
                </GlassSurface>
              </Pressable>
            ) : (
              <View style={styles.circleBtn} />
            )}
          </View>

          <ScrollView contentContainerStyle={styles.content}>
            {isIncomingShare && incomingShare ? (
              <>
                <GroupedCard label="Individuals">
                  <View style={styles.sharedUserRow}>
                    <View
                      style={[
                        styles.sharedAvatar,
                        {
                          backgroundColor: theme.dark ? "#262B31" : "#E8EEF2",
                          borderColor: theme.cardBorder,
                        },
                      ]}
                    >
                      <Ionicons
                        name="person-circle-outline"
                        size={24}
                        color={theme.textMuted}
                      />
                    </View>
                    <View style={styles.fieldCol}>
                      <Text
                        numberOfLines={1}
                        style={[styles.fieldValue, { color: theme.textPrimary }]}
                      >
                        {incomingShare.ownerEmail}
                      </Text>
                      <Text
                        style={[styles.fieldLabel, { color: theme.textMuted }]}
                      >
                        Full access
                      </Text>
                    </View>
                    {incomingCanShare ? (
                      shareBusyId === `owner:${incomingShare.shareId}` ? (
                        <ActivityIndicator
                          size="small"
                          color={theme.accentBright}
                        />
                      ) : (
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel={`Manage access for ${incomingShare.ownerEmail}`}
                          onPress={(e) => {
                            setShareMenuAnchor({
                              x: e.nativeEvent.pageX,
                              y: e.nativeEvent.pageY,
                            });
                            setShareMenuTarget({
                              kind: "incoming_owner",
                              share: incomingShare,
                            });
                          }}
                          style={styles.iconBtn}
                          hitSlop={8}
                        >
                          <Ionicons
                            name="ellipsis-horizontal"
                            size={20}
                            color={theme.accentBright}
                          />
                        </Pressable>
                      )
                    ) : null}
                  </View>
                  <CardDivider />
                  <View style={styles.sharedUserRow}>
                    <View
                      style={[
                        styles.sharedAvatar,
                        {
                          backgroundColor: theme.dark ? "#262B31" : "#E8EEF2",
                          borderColor: theme.cardBorder,
                        },
                      ]}
                    >
                      <Ionicons
                        name="person-circle-outline"
                        size={24}
                        color={theme.textMuted}
                      />
                    </View>
                    <View style={styles.fieldCol}>
                      <View style={styles.youRow}>
                        <Text
                          numberOfLines={1}
                          style={[
                            styles.fieldValue,
                            { color: theme.textPrimary, flexShrink: 1 },
                          ]}
                        >
                          {currentUserEmail ?? "You"}
                        </Text>
                        <View
                          style={[
                            styles.youBadge,
                            {
                              backgroundColor: theme.dark ? "#2B3137" : "#E6ECEF",
                            },
                          ]}
                        >
                          <Text
                            style={[
                              styles.youBadgeText,
                              { color: theme.textMuted },
                            ]}
                          >
                            YOU
                          </Text>
                        </View>
                      </View>
                      <Text
                        style={[styles.fieldLabel, { color: theme.textMuted }]}
                      >
                        {formatSharePermissionLabel(incomingShare.permission)}
                      </Text>
                    </View>
                  </View>

                  {incomingCoParticipants.map((cp) => {
                    const isBusy = shareBusyId === cp.shareId;
                    return (
                      <View key={cp.shareId}>
                        <CardDivider />
                        <View style={styles.sharedUserRow}>
                          <View
                            style={[
                              styles.sharedAvatar,
                              {
                                backgroundColor: theme.dark
                                  ? "#262B31"
                                  : "#E8EEF2",
                                borderColor: theme.cardBorder,
                              },
                            ]}
                          >
                            <Ionicons
                              name="person-circle-outline"
                              size={24}
                              color={theme.textMuted}
                            />
                          </View>
                          <View style={styles.fieldCol}>
                            <Text
                              numberOfLines={1}
                              style={[
                                styles.fieldValue,
                                { color: theme.textPrimary },
                              ]}
                            >
                              {cp.email}
                            </Text>
                            {cp.status === "pending" ? (
                              <View style={styles.pendingRow}>
                                <Ionicons
                                  name="time-outline"
                                  size={14}
                                  color="#E58E35"
                                />
                                <Text style={styles.pendingLabel}>Pending</Text>
                              </View>
                            ) : (
                              <Text
                                style={[
                                  styles.fieldLabel,
                                  { color: theme.textMuted },
                                ]}
                              >
                                {formatSharePermissionLabel(cp.permission)}
                              </Text>
                            )}
                          </View>
                          {incomingCanShare ? (
                            isBusy ? (
                              <ActivityIndicator
                                size="small"
                                color={theme.accentBright}
                              />
                            ) : (
                              <Pressable
                                accessibilityRole="button"
                                accessibilityLabel={`Manage access for ${cp.email}`}
                                onPress={(e) => {
                                  setShareMenuAnchor({
                                    x: e.nativeEvent.pageX,
                                    y: e.nativeEvent.pageY,
                                  });
                                  setShareMenuTarget({
                                    kind: "co_participant",
                                    shareId: cp.shareId,
                                    email: cp.email,
                                    permission: cp.permission,
                                    status: cp.status,
                                  });
                                }}
                                style={styles.iconBtn}
                                hitSlop={8}
                              >
                                <Ionicons
                                  name="ellipsis-horizontal"
                                  size={20}
                                  color={theme.accentBright}
                                />
                              </Pressable>
                            )
                          ) : null}
                        </View>
                      </View>
                    );
                  })}

                  {itemOutgoingShares.map((share) => {
                    const isBusy = shareBusyId === share.shareId;
                    return (
                      <View key={share.shareId}>
                        <CardDivider />
                        <View style={styles.sharedUserRow}>
                          <View
                            style={[
                              styles.sharedAvatar,
                              {
                                backgroundColor: theme.dark
                                  ? "#262B31"
                                  : "#E8EEF2",
                                borderColor: theme.cardBorder,
                              },
                            ]}
                          >
                            <Ionicons
                              name="person-circle-outline"
                              size={24}
                              color={theme.textMuted}
                            />
                          </View>
                          <View style={styles.fieldCol}>
                            <Text
                              numberOfLines={1}
                              style={[
                                styles.fieldValue,
                                { color: theme.textPrimary },
                              ]}
                            >
                              {share.recipientEmail}
                            </Text>
                            {share.status === "pending" ? (
                              <View style={styles.pendingRow}>
                                <Ionicons
                                  name="time-outline"
                                  size={14}
                                  color="#E58E35"
                                />
                                <Text style={styles.pendingLabel}>
                                  {share.recipientSubject.startsWith("pending:")
                                    ? "Invited by email · Pending"
                                    : "Pending"}
                                </Text>
                              </View>
                            ) : (
                              <Text
                                style={[
                                  styles.fieldLabel,
                                  { color: theme.textMuted },
                                ]}
                              >
                                {formatSharePermissionLabel(share.permission)}
                              </Text>
                            )}
                          </View>
                          {isBusy ? (
                            <ActivityIndicator
                              size="small"
                              color={theme.accentBright}
                            />
                          ) : (
                            <Pressable
                              accessibilityRole="button"
                              accessibilityLabel={`Manage access for ${share.recipientEmail}`}
                              onPress={(e) => {
                                setShareMenuAnchor({
                                  x: e.nativeEvent.pageX,
                                  y: e.nativeEvent.pageY,
                                });
                                setShareMenuTarget({ kind: "outgoing", share });
                              }}
                              style={styles.iconBtn}
                              hitSlop={8}
                            >
                              <Ionicons
                                name="ellipsis-horizontal"
                                size={20}
                                color={theme.accentBright}
                              />
                            </Pressable>
                          )}
                        </View>
                      </View>
                    );
                  })}
                </GroupedCard>

                <GroupedCard>
                  <Pressable
                    accessibilityRole="button"
                    onPress={() => {
                      Alert.alert(
                        "Remove shared item?",
                        "You will lose access to this shared item.",
                        [
                          { text: "Cancel", style: "cancel" },
                          {
                            text: "Remove",
                            style: "destructive",
                            onPress: () => {
                              void revokeShareById(incomingShare.shareId)
                                .then(() => {
                                  setSharedAccessVisible(false);
                                  safeGoBack("/(tabs)");
                                })
                                .catch((err) =>
                                  Alert.alert(
                                    "Remove failed",
                                    err instanceof Error
                                      ? err.message
                                      : "Could not remove this shared item.",
                                  ),
                                );
                            },
                          },
                        ],
                      );
                    }}
                    style={({ pressed }) => [
                      styles.fieldRow,
                      pressed && { opacity: 0.7 },
                    ]}
                  >
                    <Text
                      style={[styles.actionLinkText, { color: theme.danger }]}
                    >
                      Remove shared item
                    </Text>
                  </Pressable>
                </GroupedCard>
              </>
            ) : (
            <GroupedCard label="Individuals">
              {/* Owner row (YOU) */}
              <View style={styles.sharedUserRow}>
                <View
                  style={[
                    styles.sharedAvatar,
                    {
                      backgroundColor: theme.dark ? "#262B31" : "#E8EEF2",
                      borderColor: theme.cardBorder,
                    },
                  ]}
                >
                  <Ionicons
                    name="person-circle-outline"
                    size={24}
                    color={theme.textMuted}
                  />
                </View>
                <View style={styles.fieldCol}>
                  <View style={styles.youRow}>
                    <Text
                      numberOfLines={1}
                      style={[
                        styles.fieldValue,
                        { color: theme.textPrimary, flexShrink: 1 },
                      ]}
                    >
                      {currentUserEmail ?? "You"}
                    </Text>
                    <View
                      style={[
                        styles.youBadge,
                        {
                          backgroundColor: theme.dark ? "#2B3137" : "#E6ECEF",
                        },
                      ]}
                    >
                      <Text
                        style={[styles.youBadgeText, { color: theme.textMuted }]}
                      >
                        YOU
                      </Text>
                    </View>
                  </View>
                  <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                    Full access
                  </Text>
                </View>
              </View>

              {itemOutgoingShares.map((share) => {
                const isBusy = shareBusyId === share.shareId;
                return (
                  <View key={share.shareId}>
                    <CardDivider />
                    <View style={styles.sharedUserRow}>
                      <View
                        style={[
                          styles.sharedAvatar,
                          {
                            backgroundColor: theme.dark ? "#262B31" : "#E8EEF2",
                            borderColor: theme.cardBorder,
                          },
                        ]}
                      >
                        <Ionicons
                          name="person-circle-outline"
                          size={24}
                          color={theme.textMuted}
                        />
                      </View>
                      <View style={styles.fieldCol}>
                        <Text
                          numberOfLines={1}
                          style={[
                            styles.fieldValue,
                            { color: theme.textPrimary },
                          ]}
                        >
                          {share.recipientEmail}
                        </Text>
                        {share.status === "pending" ? (
                          <View style={styles.pendingRow}>
                            <Ionicons
                              name="time-outline"
                              size={14}
                              color="#E58E35"
                            />
                            <Text style={styles.pendingLabel}>
                              {share.recipientSubject.startsWith("pending:")
                                ? "Invited by email · Pending"
                                : "Pending"}
                            </Text>
                          </View>
                        ) : (
                          <Text
                            style={[
                              styles.fieldLabel,
                              { color: theme.textMuted },
                            ]}
                          >
                            {formatSharePermissionLabel(share.permission)}
                          </Text>
                        )}
                      </View>
                      {isBusy ? (
                        <ActivityIndicator
                          size="small"
                          color={theme.accentBright}
                        />
                      ) : (
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel={`Manage access for ${share.recipientEmail}`}
                          onPress={(e) => {
                            setShareMenuAnchor({
                              x: e.nativeEvent.pageX,
                              y: e.nativeEvent.pageY,
                            });
                            setShareMenuTarget({ kind: "outgoing", share });
                          }}
                          style={styles.iconBtn}
                          hitSlop={8}
                        >
                          <Ionicons
                            name="ellipsis-horizontal"
                            size={20}
                            color={theme.accentBright}
                          />
                        </Pressable>
                      )}
                    </View>
                  </View>
                );
              })}
            </GroupedCard>
            )}
          </ScrollView>

          {/* Apple Liquid Glass anchored popover menu inside Shared access modal */}
          <GlassPopoverMenu
            visible={shareMenuTarget !== null}
            anchor={shareMenuAnchor}
            align="right"
            width={248}
            inlineOverlay
            onClose={() => setShareMenuTarget(null)}
            items={(() => {
              if (!shareMenuTarget) return [] as GlassPopoverMenuItem[];
              const target = shareMenuTarget;
              const menuItems: GlassPopoverMenuItem[] = [];
              if (
                target.kind === "outgoing" &&
                target.share.status === "pending"
              ) {
                menuItems.push({
                  key: "resend",
                  label: "Resend invite",
                  onPress: () => {
                    const shareItem = target.share;
                    setShareBusyId(shareItem.shareId);
                    void resendOutgoingShareInvite(shareItem)
                      .then(() =>
                        Alert.alert(
                          "Invite resent",
                          `A new PassLuma invitation email was sent to ${shareItem.recipientEmail}.`,
                        ),
                      )
                      .catch((err) =>
                        Alert.alert(
                          "Resend failed",
                          err instanceof Error ? err.message : "Try again.",
                        ),
                      )
                      .finally(() => setShareBusyId(null));
                  },
                });
              }
              if (
                target.kind === "outgoing" ||
                target.kind === "incoming_owner"
              ) {
                menuItems.push({
                  key: "update",
                  label: "Update permission",
                  onPress: () => {
                    if (target.kind === "outgoing") {
                      setSharePermissionTier(
                        defaultTierForPermission(target.share.permission),
                      );
                      setSharePermissionTarget({
                        kind: "outgoing",
                        share: target.share,
                      });
                    } else {
                      setSharePermissionTier("full_access");
                      setSharePermissionTarget({
                        kind: "incoming_owner",
                        share: target.share,
                      });
                    }
                  },
                });
              }
              menuItems.push({
                key: "revoke",
                label: "Revoke access",
                destructive: true,
                onPress: () => {
                  const targetEmail =
                    target.kind === "outgoing"
                      ? target.share.recipientEmail
                      : target.kind === "incoming_owner"
                        ? target.share.ownerEmail
                        : target.email;
                  Alert.alert(
                    "Revoke access?",
                    target.kind === "incoming_owner"
                      ? `${targetEmail} will lose access to this item immediately. You will keep a copy in your vault.`
                      : `${targetEmail} will lose access to this item immediately.`,
                    [
                      { text: "Cancel", style: "cancel" },
                      {
                        text: "Revoke access",
                        style: "destructive",
                        onPress: () => {
                          if (target.kind === "incoming_owner") {
                            const busyKey = `owner:${target.share.shareId}`;
                            setShareBusyId(busyKey);
                            void revokeSharedOwnerAccess(target.share)
                              .then((newItemId) => {
                                setSharedAccessVisible(false);
                                router.replace(`/item/${newItemId}`);
                              })
                              .catch((err) =>
                                Alert.alert(
                                  "Revoke failed",
                                  err instanceof Error
                                    ? err.message
                                    : "Try again.",
                                ),
                              )
                              .finally(() => setShareBusyId(null));
                            return;
                          }
                          const sid =
                            target.kind === "outgoing"
                              ? target.share.shareId
                              : target.shareId;
                          setShareBusyId(sid);
                          void revokeShareById(sid)
                            .catch((err) =>
                              Alert.alert(
                                "Revoke failed",
                                err instanceof Error
                                  ? err.message
                                  : "Try again.",
                              ),
                            )
                            .finally(() => setShareBusyId(null));
                        },
                      },
                    ],
                  );
                },
              });
              return menuItems;
            })()}
          />

          {sharePermissionTarget ? (
            <View style={styles.permissionOverlay}>
              <PermissionLevelView
                selectedTier={sharePermissionTier}
                onSelectTier={setSharePermissionTier}
                isLogin={Boolean(login)}
                leadingIcon="close"
                onLeadingPress={() => setSharePermissionTarget(null)}
                onConfirm={() => {
                  if (sharePermissionSaving) return;
                  const target = sharePermissionTarget;
                  const nextPerm =
                    protocolPermissionForTier(sharePermissionTier);
                  setSharePermissionSaving(true);
                  if (target.kind === "incoming_owner") {
                    void updateSharedOwnerPermission(target.share, nextPerm)
                      .then((nextEntryId) => {
                        setSharePermissionTarget(null);
                        if (!nextEntryId.startsWith("share:")) {
                          setSharedAccessVisible(false);
                          router.replace(`/item/${nextEntryId}`);
                        }
                      })
                      .catch((err) =>
                        Alert.alert(
                          "Update failed",
                          err instanceof Error ? err.message : "Try again.",
                        ),
                      )
                      .finally(() => setSharePermissionSaving(false));
                    return;
                  }
                  void updateOutgoingSharePermission(target.share, nextPerm)
                    .then(() => setSharePermissionTarget(null))
                    .catch((err) =>
                      Alert.alert(
                        "Update failed",
                        err instanceof Error ? err.message : "Try again.",
                      ),
                    )
                    .finally(() => setSharePermissionSaving(false));
                }}
                submitting={sharePermissionSaving}
              />
            </View>
          ) : null}
        </SafeAreaView>
      </Modal>

      {login ? (
        <Modal
          visible={linkedWebsitesVisible}
          animationType="slide"
          presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
          onRequestClose={() => setLinkedWebsitesVisible(false)}
        >
          <SafeAreaView
            edges={["top", "bottom"]}
            style={[styles.safe, { backgroundColor: theme.canvas }]}
          >
            <View style={styles.header}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Close"
                onPress={() => setLinkedWebsitesVisible(false)}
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
              <View style={styles.circleBtn} />
            </View>
            <ScrollView contentContainerStyle={styles.content}>
              <GroupedCard
                label={`${login.additionalUrls?.length ?? 0} linked ${
                  (login.additionalUrls?.length ?? 0) === 1
                    ? "website"
                    : "websites"
                }`}
              >
                {(login.additionalUrls ?? []).map((linkedUrl, idx) => (
                  <View key={`${linkedUrl}-${idx}`}>
                    {idx > 0 ? <CardDivider /> : null}
                    <View style={styles.fieldRow}>
                      <Text
                        numberOfLines={1}
                        style={[
                          styles.fieldValue,
                          styles.fieldCol,
                          { color: theme.textPrimary },
                        ]}
                      >
                        {linkedUrl}
                      </Text>
                      <Pressable
                        accessibilityRole="button"
                        accessibilityLabel={`Copy ${linkedUrl}`}
                        onPress={() => copySecret(linkedUrl, "Website")}
                        style={styles.iconBtn}
                      >
                        <Ionicons
                          name="copy-outline"
                          size={20}
                          color={theme.accentBright}
                        />
                      </Pressable>
                      <Pressable
                        accessibilityRole="button"
                        accessibilityLabel={`Open ${linkedUrl}`}
                        onPress={() => {
                          const safeHref = parseUrlInfo(linkedUrl).safeHref;
                          if (safeHref) {
                            void Linking.openURL(safeHref);
                          } else {
                            Alert.alert(
                              "Invalid URL",
                              "Only HTTP(S) URLs can be opened.",
                            );
                          }
                        }}
                        style={styles.iconBtn}
                      >
                        <Ionicons
                          name="open-outline"
                          size={20}
                          color={theme.accentBright}
                        />
                      </Pressable>
                    </View>
                  </View>
                ))}
              </GroupedCard>
            </ScrollView>
          </SafeAreaView>
        </Modal>
      ) : null}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 10,
    gap: 10,
  },
  headerCenterSlot: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    textAlign: "center",
    fontSize: 17,
    fontWeight: "700",
  },
  headerSpacer: { flex: 1 },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  pillEdit: {
    height: 38,
    paddingHorizontal: 18,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  pillEditText: { fontSize: 15, fontWeight: "600" },
  content: { paddingHorizontal: 16, paddingBottom: 40 },
  hero: { alignItems: "center", paddingVertical: 16, gap: 12 },
  heroTitle: { fontSize: 20, fontWeight: "700", textAlign: "center" },
  fieldRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  metaRow: {
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  fieldCol: { flex: 1 },
  fieldLabel: { fontSize: 13, fontWeight: "400", marginBottom: 4 },
  fieldValue: { fontSize: 17, fontWeight: "400" },
  iconBtn: { paddingLeft: 14, paddingVertical: 6 },
  totpCode: { fontSize: 20, fontWeight: "700", letterSpacing: 2 },
  lockedNoteBox: {
    padding: 20,
    alignItems: "center",
    gap: 10,
  },
  unlockNoteBtn: {
    marginTop: 4,
    paddingHorizontal: 18,
    paddingVertical: 10,
    borderRadius: 999,
  },
  unlockNoteBtnText: { color: "#FFFFFF", fontSize: 14, fontWeight: "600" },
  modalOverlay: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.68)",
    alignItems: "center",
    justifyContent: "center",
    padding: 20,
  },
  modalCard: {
    width: "100%",
    borderRadius: 16,
    borderWidth: 1,
    padding: 20,
    gap: 14,
  },
  modalTitle: { fontSize: 17, fontWeight: "700" },
  modalInput: {
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 12,
    fontSize: 15,
  },
  modalActions: {
    flexDirection: "row",
    justifyContent: "flex-end",
    alignItems: "center",
    gap: 12,
    marginTop: 4,
  },
  modalCancel: { paddingHorizontal: 12, paddingVertical: 10 },
  modalConfirm: {
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 999,
  },
  missing: { flex: 1, alignItems: "center", justifyContent: "center" },
  missingText: { fontSize: 15 },
  collectionChipsWrap: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  collectionChip: {
    paddingHorizontal: 14,
    paddingVertical: 6,
    borderRadius: 10,
    borderWidth: 1,
  },
  collectionChipText: {
    fontSize: 16,
    fontWeight: "400",
  },
  actionLinkText: {
    fontSize: 17,
    fontWeight: "400",
  },
  inlineOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    backgroundColor: "rgba(0,0,0,0.56)",
    alignItems: "center",
    justifyContent: "center",
    padding: 24,
    zIndex: 100,
  },
  sharedUserRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
    gap: 14,
  },
  sharedAvatar: {
    width: 44,
    height: 44,
    borderRadius: 13,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  youRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    marginBottom: 2,
  },
  youBadge: {
    paddingHorizontal: 7,
    paddingVertical: 2,
    borderRadius: 6,
  },
  youBadgeText: {
    fontSize: 11,
    fontWeight: "700",
    letterSpacing: 0.4,
  },
  pendingRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    marginTop: 2,
  },
  pendingLabel: {
    fontSize: 13,
    fontWeight: "600",
    color: "#E58E35",
  },
  sharePopover: {
    width: 248,
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    paddingVertical: 8,
    overflow: "hidden",
  },
  popoverRow: {
    paddingHorizontal: 22,
    paddingVertical: 14,
  },
  popoverText: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  permissionOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    zIndex: 120,
  },
  strengthStatusRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  collectionChipsInline: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
    marginTop: 4,
  },
  sharedAccessPermBox: {
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  capRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 6,
    marginTop: 10,
  },
  capPill: {
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 5,
  },
  capPillText: {
    fontSize: 11,
    fontWeight: "700",
    letterSpacing: 0.3,
  },
  sharedWithCardRow: {
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  viewAllRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    marginTop: 14,
  },
  viewAllText: {
    fontSize: 15,
    fontWeight: "600",
  },
  biometricSplash: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  biometricBrandRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
  },
  biometricLogo: {
    width: 34,
    height: 34,
    borderRadius: 9,
  },
  biometricWordmark: {
    fontSize: 22,
    fontWeight: "700",
    letterSpacing: 3,
  },
  savedToastPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
  },
  savedToastText: {
    fontSize: 14,
    fontWeight: "600",
  },
  noteContentRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  noteBodyText: {
    lineHeight: 23,
  },
  emptyNoteSpacer: {
    height: 18,
  },
  noteColorRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    marginTop: 2,
  },
  noteColorDot: {
    width: 12,
    height: 12,
    borderRadius: 6,
  },
  disabledInfoText: {
    fontSize: 15,
    lineHeight: 21,
  },
  preferencesSection: {
    marginBottom: 4,
  },
  protectRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 12,
  },
  preferencesFootnote: {
    fontSize: 13,
    lineHeight: 18,
    marginTop: -6,
    marginBottom: 14,
    paddingHorizontal: 6,
  },
  unlockFallbackBtn: {
    paddingVertical: 6,
  },
  unlockFallbackText: {
    fontSize: 14,
    fontWeight: "600",
  },
});
