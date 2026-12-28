import { Ionicons } from "@expo/vector-icons";
import * as Linking from "expo-linking";
import { router } from "expo-router";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  Animated,
  Modal,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { copySensitiveToClipboard } from "../lib/clipboard";
import { useVault } from "../lib/vault-context";
import {
  entrySubtitle,
  entryTitle,
  getCustomFieldValue,
  getPersonalSubtype,
  isLoginItem,
  type MobileVaultEntry,
} from "../lib/vault-helpers";
import { getMobileTheme } from "../theme/tokens";
import { CollectionPickerModal } from "./CollectionPickerModal";
import { ShareItemFlowModal } from "./ShareItemFlowModal";
import { VaultItemIcon } from "./VaultItemIcon";

type MenuAction =
  | {
      id: string;
      kind: "copy";
      label: string;
      copiedLabel: string;
      value: string;
    }
  | {
      id: string;
      kind: "open-url";
      label: string;
      url: string;
    };

function normalizeSafeUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  const candidate = /^https?:\/\//i.test(trimmed)
    ? trimmed
    : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

function buildContextActions(entry: MobileVaultEntry): MenuAction[] {
  const item = entry.item;
  const actions: MenuAction[] = [];

  if (isLoginItem(item)) {
    if (item.password) {
      actions.push({
        id: "copy-password",
        kind: "copy",
        label: "Copy password",
        copiedLabel: "Password copied",
        value: item.password,
      });
    }
    const userVal = item.username.trim() || item.email?.trim() || "";
    if (userVal) {
      actions.push({
        id: "copy-username",
        kind: "copy",
        label: "Copy username",
        copiedLabel: "Username copied",
        value: userVal,
      });
    }
    const safeUrl = normalizeSafeUrl(item.url);
    if (safeUrl) {
      actions.push({
        id: "open-website",
        kind: "open-url",
        label: "Open website",
        url: safeUrl,
      });
    }
    return actions;
  }

  switch (item.type) {
    case "SECURE_NOTE": {
      const title = entryTitle(item);
      if (title) {
        actions.push({
          id: "copy-title",
          kind: "copy",
          label: "Copy title",
          copiedLabel: "Title copied",
          value: title,
        });
      }
      break;
    }
    case "PASSKEY": {
      const user = item.userName.trim() || item.userDisplayName.trim();
      if (user) {
        actions.push({
          id: "copy-username",
          kind: "copy",
          label: "Copy username",
          copiedLabel: "Username copied",
          value: user,
        });
      }
      const safeUrl = normalizeSafeUrl(item.origin || item.rpId);
      if (safeUrl) {
        actions.push({
          id: "open-website",
          kind: "open-url",
          label: "Open website",
          url: safeUrl,
        });
      }
      break;
    }
    case "PAYMENT_CARD": {
      if (item.cardNumber.trim()) {
        actions.push({
          id: "copy-card-number",
          kind: "copy",
          label: "Copy card number",
          copiedLabel: "Card number copied",
          value: item.cardNumber.trim(),
        });
      }
      const cvv =
        getCustomFieldValue(item.custom, "Security code").trim() ||
        getCustomFieldValue(item.custom, "CVV").trim();
      if (cvv) {
        actions.push({
          id: "copy-security-code",
          kind: "copy",
          label: "Copy security code",
          copiedLabel: "Security code copied",
          value: cvv,
        });
      } else if (item.cardholderName.trim()) {
        actions.push({
          id: "copy-cardholder",
          kind: "copy",
          label: "Copy cardholder name",
          copiedLabel: "Cardholder name copied",
          value: item.cardholderName.trim(),
        });
      }
      break;
    }
    case "BANK_ACCOUNT": {
      if (item.accountNumber.trim()) {
        actions.push({
          id: "copy-account-number",
          kind: "copy",
          label: "Copy account number",
          copiedLabel: "Account number copied",
          value: item.accountNumber.trim(),
        });
      }
      if (item.ifsc?.trim()) {
        actions.push({
          id: "copy-ifsc",
          kind: "copy",
          label: "Copy IFSC",
          copiedLabel: "IFSC copied",
          value: item.ifsc.trim(),
        });
      } else if (item.iban?.trim()) {
        actions.push({
          id: "copy-iban",
          kind: "copy",
          label: "Copy IBAN",
          copiedLabel: "IBAN copied",
          value: item.iban.trim(),
        });
      } else if (item.swiftBic?.trim()) {
        actions.push({
          id: "copy-swift",
          kind: "copy",
          label: "Copy SWIFT / BIC",
          copiedLabel: "SWIFT / BIC copied",
          value: item.swiftBic.trim(),
        });
      }
      break;
    }
    case "UPI_ACCOUNT": {
      if (item.upiId.trim()) {
        actions.push({
          id: "copy-upi",
          kind: "copy",
          label: "Copy UPI ID",
          copiedLabel: "UPI ID copied",
          value: item.upiId.trim(),
        });
      }
      break;
    }
    case "ADDRESS": {
      const fullAddress = [item.streetLine1.trim(), item.streetLine2?.trim()]
        .filter(Boolean)
        .join(", ");
      if (fullAddress) {
        actions.push({
          id: "copy-address",
          kind: "copy",
          label: "Copy address",
          copiedLabel: "Address copied",
          value: fullAddress,
        });
      }
      if (item.postalCode?.trim()) {
        actions.push({
          id: "copy-zip",
          kind: "copy",
          label: "Copy ZIP code",
          copiedLabel: "ZIP code copied",
          value: item.postalCode.trim(),
        });
      }
      if (item.city?.trim()) {
        actions.push({
          id: "copy-city",
          kind: "copy",
          label: "Copy city",
          copiedLabel: "City copied",
          value: item.city.trim(),
        });
      }
      break;
    }
    case "PERSONAL_IDENTITY": {
      const subtype = getPersonalSubtype(item);
      if (subtype === "email") {
        if (item.emails[0]?.trim()) {
          actions.push({
            id: "copy-email",
            kind: "copy",
            label: "Copy email",
            copiedLabel: "Email copied",
            value: item.emails[0].trim(),
          });
        }
      } else if (subtype === "phone") {
        if (item.phones[0]?.trim()) {
          actions.push({
            id: "copy-phone",
            kind: "copy",
            label: "Copy phone number",
            copiedLabel: "Phone number copied",
            value: item.phones[0].trim(),
          });
        }
      } else if (subtype === "company") {
        if (item.company?.trim()) {
          actions.push({
            id: "copy-company",
            kind: "copy",
            label: "Copy company",
            copiedLabel: "Company copied",
            value: item.company.trim(),
          });
        }
        if (item.jobTitle?.trim()) {
          actions.push({
            id: "copy-job-title",
            kind: "copy",
            label: "Copy job title",
            copiedLabel: "Job title copied",
            value: item.jobTitle.trim(),
          });
        }
      } else if (subtype === "website") {
        if (item.website?.trim()) {
          actions.push({
            id: "copy-website",
            kind: "copy",
            label: "Copy website",
            copiedLabel: "Website copied",
            value: item.website.trim(),
          });
          const safeUrl = normalizeSafeUrl(item.website);
          if (safeUrl) {
            actions.push({
              id: "open-website",
              kind: "open-url",
              label: "Open website",
              url: safeUrl,
            });
          }
        }
      } else {
        if (item.firstName.trim()) {
          actions.push({
            id: "copy-first-name",
            kind: "copy",
            label: "Copy first name",
            copiedLabel: "First name copied",
            value: item.firstName.trim(),
          });
        }
        if (item.lastName.trim()) {
          actions.push({
            id: "copy-last-name",
            kind: "copy",
            label: "Copy last name",
            copiedLabel: "Last name copied",
            value: item.lastName.trim(),
          });
        }
        const username =
          getCustomFieldValue(item.custom, "Username").trim() ||
          item.displayName?.trim() ||
          "";
        if (username) {
          actions.push({
            id: "copy-username",
            kind: "copy",
            label: "Copy username",
            copiedLabel: "Username copied",
            value: username,
          });
        }
      }
      break;
    }
    case "GOVERNMENT_ID": {
      if (item.documentNumber.trim()) {
        actions.push({
          id: "copy-id-number",
          kind: "copy",
          label: "Copy number",
          copiedLabel: "ID number copied",
          value: item.documentNumber.trim(),
        });
      }
      if (item.holderName.trim()) {
        actions.push({
          id: "copy-full-name",
          kind: "copy",
          label: "Copy full name",
          copiedLabel: "Full name copied",
          value: item.holderName.trim(),
        });
      }
      break;
    }
    case "WIFI_CREDENTIAL": {
      if (item.password) {
        actions.push({
          id: "copy-wifi-password",
          kind: "copy",
          label: "Copy password",
          copiedLabel: "Wi-Fi password copied",
          value: item.password,
        });
      }
      if (item.ssid.trim()) {
        actions.push({
          id: "copy-ssid",
          kind: "copy",
          label: "Copy network name",
          copiedLabel: "Network name copied",
          value: item.ssid.trim(),
        });
      }
      break;
    }
    case "API_KEY": {
      if (item.apiKey) {
        actions.push({
          id: "copy-api-key",
          kind: "copy",
          label: "Copy API key",
          copiedLabel: "API key copied",
          value: item.apiKey,
        });
      }
      if (item.apiSecret) {
        actions.push({
          id: "copy-api-secret",
          kind: "copy",
          label: "Copy secret",
          copiedLabel: "API secret copied",
          value: item.apiSecret,
        });
      }
      break;
    }
    case "SSH_KEY": {
      if (item.publicKey) {
        actions.push({
          id: "copy-pub-key",
          kind: "copy",
          label: "Copy public key",
          copiedLabel: "Public key copied",
          value: item.publicKey,
        });
      }
      if (item.privateKey) {
        actions.push({
          id: "copy-priv-key",
          kind: "copy",
          label: "Copy private key",
          copiedLabel: "Private key copied",
          value: item.privateKey,
        });
      }
      break;
    }
    case "SOFTWARE_LICENSE": {
      if (item.licenseKey.trim()) {
        actions.push({
          id: "copy-license",
          kind: "copy",
          label: "Copy license key",
          copiedLabel: "License key copied",
          value: item.licenseKey.trim(),
        });
      }
      break;
    }
    default: {
      const title = entryTitle(item);
      if (title) {
        actions.push({
          id: "copy-title",
          kind: "copy",
          label: "Copy title",
          copiedLabel: "Title copied",
          value: title,
        });
      }
      break;
    }
  }

  return actions;
}

export function VaultItemContextMenu({
  entry,
  onClose,
  onToast,
}: {
  entry: MobileVaultEntry | null;
  onClose: () => void;
  onToast?: (message: string) => void;
}) {
  const theme = getMobileTheme(useColorScheme());
  const { entries, markItemUsed, softDeleteEntry, upsertEntry } = useVault();
  const [collectionEntry, setCollectionEntry] =
    useState<MobileVaultEntry | null>(null);
  const [shareEntry, setShareEntry] = useState<MobileVaultEntry | null>(null);
  const [cachedEntry, setCachedEntry] = useState<MobileVaultEntry | null>(entry);
  const [modalMounted, setModalMounted] = useState(Boolean(entry));
  const scaleAnim = useRef(new Animated.Value(0.9)).current;
  const opacityAnim = useRef(new Animated.Value(0)).current;

  useEffect(() => {
    if (entry) {
      setCachedEntry(entry);
      setModalMounted(true);
      scaleAnim.stopAnimation();
      opacityAnim.stopAnimation();
      scaleAnim.setValue(0.9);
      opacityAnim.setValue(0);
      Animated.parallel([
        Animated.timing(opacityAnim, {
          toValue: 1,
          duration: 160,
          useNativeDriver: true,
        }),
        Animated.spring(scaleAnim, {
          toValue: 1,
          damping: 22,
          stiffness: 360,
          mass: 0.7,
          useNativeDriver: true,
        }),
      ]).start();
    } else if (modalMounted) {
      scaleAnim.stopAnimation();
      opacityAnim.stopAnimation();
      Animated.parallel([
        Animated.timing(opacityAnim, {
          toValue: 0,
          duration: 130,
          useNativeDriver: true,
        }),
        Animated.timing(scaleAnim, {
          toValue: 0.92,
          duration: 130,
          useNativeDriver: true,
        }),
      ]).start(({ finished }) => {
        if (finished) {
          setModalMounted(false);
          setCachedEntry(null);
        }
      });
    }
  }, [entry, modalMounted, opacityAnim, scaleAnim]);

  const activeEntry = entry ?? cachedEntry;

  const actions = useMemo(
    () => (activeEntry ? buildContextActions(activeEntry) : []),
    [activeEntry],
  );

  const supportsShareAndCollection =
    entry !== null &&
    (isLoginItem(entry.item) ||
      (entry.item.schema === 2 && entry.item.type === "SECURE_NOTE"));

  const isLockedNote =
    entry !== null &&
    entry.item.schema === 2 &&
    entry.item.type === "SECURE_NOTE" &&
    Boolean(entry.item.requireMasterPassword);

  const handleEdit = () => {
    if (!entry) return;
    const id = entry.id;
    const locked = isLockedNote;
    onClose();
    if (locked) {
      router.push(`/item/${id}`);
    } else {
      router.push({ pathname: "/item/edit", params: { id } });
    }
  };

  const handleShare = () => {
    if (!entry) return;
    const target = entry;
    onClose();
    setShareEntry(target);
  };

  const handleOpenCollections = () => {
    if (!entry) return;
    const target = entry;
    onClose();
    setCollectionEntry(target);
  };

  const handleChangeCollections = async (
    nextIds: string[],
    nextLegacy: string[],
  ) => {
    if (!collectionEntry) return;
    const live =
      entries.find((e) => e.id === collectionEntry.id) ?? collectionEntry;
    const now = Date.now();
    const nextItem = {
      ...live.item,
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
    const updated: MobileVaultEntry = {
      ...live,
      revision: live.revision + 1,
      updatedAt: now,
      item: nextItem,
    };
    await upsertEntry(updated);
    setCollectionEntry(updated);
  };

  const handleAction = (action: MenuAction) => {
    if (!entry) return;
    markItemUsed(entry.id);
    onClose();
    if (action.kind === "copy") {
      void copySensitiveToClipboard(action.value);
      onToast?.(action.copiedLabel);
    } else {
      void Linking.openURL(action.url);
    }
  };

  const handleDelete = () => {
    if (!entry) return;
    const target = entry;
    const title = entryTitle(target.item);
    onClose();
    Alert.alert(
      "Delete item?",
      `Move "${title}" to Trash? You can restore it later from Tools → Trash.`,
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: () => {
            void softDeleteEntry(target.id).then(() => {
              onToast?.("Moved to Trash");
            });
          },
        },
      ],
    );
  };

  const liveCollectionEntry = collectionEntry
    ? (entries.find((e) => e.id === collectionEntry.id) ?? collectionEntry)
    : null;

  return (
    <>
      <Modal
        visible={modalMounted}
        transparent
        animationType="none"
        statusBarTranslucent
        onRequestClose={onClose}
      >
        <Animated.View style={[styles.backdrop, { opacity: opacityAnim }]}>
          <Pressable style={styles.backdropPress} onPress={onClose}>
            {activeEntry ? (
              <Animated.View
                style={[
                  styles.sheetStack,
                  {
                    opacity: opacityAnim,
                    transform: [{ scale: scaleAnim }],
                  },
                ]}
              >
                {/* Floating highlighted item preview card */}
                <Pressable
                  onPress={(e) => e.stopPropagation()}
                  style={[
                    styles.previewCard,
                    {
                      backgroundColor: theme.dark ? "#22262B" : "#FFFFFF",
                      borderColor: theme.cardBorder,
                    },
                  ]}
                >
                  <VaultItemIcon item={activeEntry.item} size="sm" />
                  <View style={styles.previewText}>
                    <Text
                      numberOfLines={1}
                      style={[
                        styles.previewTitle,
                        { color: theme.textPrimary },
                      ]}
                    >
                      {entryTitle(activeEntry.item)}
                    </Text>
                    {entrySubtitle(activeEntry.item) ? (
                      <Text
                        numberOfLines={1}
                        style={[styles.previewSub, { color: theme.textMuted }]}
                      >
                        {entrySubtitle(activeEntry.item)}
                      </Text>
                    ) : null}
                  </View>
                </Pressable>

              {/* floating context menu card */}
              <Pressable
                onPress={(e) => e.stopPropagation()}
                style={[
                  styles.menuCard,
                  {
                    backgroundColor: theme.dark ? "#1E2226" : "#FFFFFF",
                    borderColor: theme.cardBorder,
                  },
                ]}
              >
                {/* Top icon action strip */}
                <View style={styles.topStrip}>
                  {supportsShareAndCollection ? (
                    <>
                      <Pressable
                        accessibilityRole="button"
                        onPress={handleShare}
                        style={({ pressed }) => [
                          styles.topBtn,
                          pressed && { opacity: 0.65 },
                        ]}
                      >
                        <Ionicons
                          name="person-add-outline"
                          size={21}
                          color={theme.textPrimary}
                        />
                        <Text
                          style={[
                            styles.topBtnLabel,
                            { color: theme.textPrimary },
                          ]}
                        >
                          Share
                        </Text>
                      </Pressable>

                      <Pressable
                        accessibilityRole="button"
                        onPress={handleOpenCollections}
                        style={({ pressed }) => [
                          styles.topBtn,
                          pressed && { opacity: 0.65 },
                        ]}
                      >
                        <Ionicons
                          name="albums-outline"
                          size={21}
                          color={theme.textPrimary}
                        />
                        <Text
                          style={[
                            styles.topBtnLabel,
                            { color: theme.textPrimary },
                          ]}
                        >
                          Collection
                        </Text>
                      </Pressable>
                    </>
                  ) : null}

                  <Pressable
                    accessibilityRole="button"
                    onPress={handleEdit}
                    style={({ pressed }) => [
                      styles.topBtn,
                      pressed && { opacity: 0.65 },
                    ]}
                  >
                    <Ionicons
                      name="pencil-outline"
                      size={21}
                      color={theme.textPrimary}
                    />
                    <Text
                      style={[
                        styles.topBtnLabel,
                        { color: theme.textPrimary },
                      ]}
                    >
                      Edit
                    </Text>
                  </Pressable>
                </View>

                {actions.length > 0 ? (
                  <>
                    <View
                      style={[
                        styles.divider,
                        { backgroundColor: theme.divider },
                      ]}
                    />
                    <View style={styles.actionsSection}>
                      {actions.map((action) => (
                        <Pressable
                          key={action.id}
                          accessibilityRole="button"
                          onPress={() => handleAction(action)}
                          style={({ pressed }) => [
                            styles.actionRow,
                            pressed && {
                              backgroundColor: theme.dark
                                ? "rgba(255,255,255,0.06)"
                                : "rgba(0,0,0,0.04)",
                            },
                          ]}
                        >
                          <Ionicons
                            name={
                              action.kind === "open-url"
                                ? "open-outline"
                                : "copy-outline"
                            }
                            size={19}
                            color={theme.textPrimary}
                          />
                          <Text
                            style={[
                              styles.actionLabel,
                              { color: theme.textPrimary },
                            ]}
                          >
                            {action.label}
                          </Text>
                        </Pressable>
                      ))}
                    </View>
                  </>
                ) : null}

                <View
                  style={[styles.divider, { backgroundColor: theme.divider }]}
                />

                <Pressable
                  accessibilityRole="button"
                  onPress={handleDelete}
                  style={({ pressed }) => [
                    styles.actionRow,
                    styles.deleteRow,
                    pressed && {
                      backgroundColor: theme.dark
                        ? "rgba(240,106,106,0.10)"
                        : "rgba(217,56,56,0.07)",
                    },
                  ]}
                >
                  <Ionicons
                    name="trash-outline"
                    size={19}
                    color={theme.danger}
                  />
                  <Text style={[styles.actionLabel, { color: theme.danger }]}>
                    Delete
                  </Text>
                </Pressable>
              </Pressable>
            </Animated.View>
          ) : null}
          </Pressable>
        </Animated.View>
      </Modal>

      {/* Collection picker modal */}
      <CollectionPickerModal
        visible={Boolean(liveCollectionEntry)}
        selectedCollectionIds={liveCollectionEntry?.item.collectionIds ?? []}
        legacyCollectionNames={
          liveCollectionEntry && isLoginItem(liveCollectionEntry.item)
            ? (liveCollectionEntry.item.collections ?? [])
            : []
        }
        onClose={() => setCollectionEntry(null)}
        onChangeSelection={handleChangeCollections}
      />

      {/* Direct Account-to-Account Sharing modal */}
      <ShareItemFlowModal
        visible={Boolean(shareEntry)}
        initialEntry={shareEntry}
        onClose={() => setShareEntry(null)}
        onShared={(count) => {
          onToast?.(
            `Shared with ${count} ${count === 1 ? "person" : "people"}`,
          );
        }}
      />
    </>
  );
}

const styles = StyleSheet.create({
  backdrop: {
    flex: 1,
    backgroundColor: "rgba(0, 0, 0, 0.56)",
  },
  backdropPress: {
    flex: 1,
    justifyContent: "center",
    alignItems: "center",
    paddingHorizontal: 20,
  },
  sheetStack: {
    width: "100%",
    alignItems: "center",
    gap: 14,
  },
  previewCard: {
    width: "100%",
    flexDirection: "row",
    alignItems: "center",
    gap: 14,
    paddingHorizontal: 16,
    paddingVertical: 14,
    borderRadius: 18,
    borderWidth: 1,
    shadowColor: "#000000",
    shadowOpacity: 0.3,
    shadowRadius: 18,
    shadowOffset: { width: 0, height: 8 },
    elevation: 10,
  },
  previewText: {
    flex: 1,
    gap: 2,
  },
  previewTitle: {
    fontSize: 16,
    fontWeight: "600",
  },
  previewSub: {
    fontSize: 14,
  },
  menuCard: {
    width: 268,
    borderRadius: 24,
    borderWidth: 1,
    overflow: "hidden",
    shadowColor: "#000000",
    shadowOpacity: 0.35,
    shadowRadius: 22,
    shadowOffset: { width: 0, height: 10 },
    elevation: 12,
  },
  topStrip: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-evenly",
    paddingHorizontal: 12,
    paddingVertical: 14,
  },
  topBtn: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    gap: 5,
    paddingVertical: 2,
  },
  topBtnLabel: {
    fontSize: 12,
    fontWeight: "600",
  },
  divider: {
    height: StyleSheet.hairlineWidth,
    marginHorizontal: 16,
  },
  actionsSection: {
    paddingVertical: 4,
  },
  actionRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 14,
    paddingHorizontal: 20,
    paddingVertical: 14,
  },
  deleteRow: {
    paddingVertical: 15,
  },
  actionLabel: {
    fontSize: 16,
    fontWeight: "500",
  },
});
