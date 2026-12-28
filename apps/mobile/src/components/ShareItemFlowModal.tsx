import { Ionicons } from "@expo/vector-icons";
import {
  normalizeSharingEmail,
  type SharingPublicKeyBundleV1,
} from "@passluma/crypto";
import { useEffect, useMemo, useRef, useState, type ComponentRef } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { MobileApiError } from "../lib/api-client";
import { useVault } from "../lib/vault-context";
import {
  entrySubtitle,
  entryTitle,
  isLoginItem,
  type MobileVaultEntry,
} from "../lib/vault-helpers";
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";
import { CardDivider, GroupedCard } from "./GroupedCard";
import {
  PERMISSION_TIERS,
  PermissionLevelView,
  type SharePermissionTier,
} from "./PermissionLevelSheet";
import { VaultItemIcon } from "./VaultItemIcon";

export type { SharePermissionTier } from "./PermissionLevelSheet";

type CandidateRecipient = {
  email: string;
  publicBundle?: SharingPublicKeyBundleV1;
  mode: "direct" | "email_invite";
  selected: boolean;
};

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function ShareItemFlowModal({
  visible,
  initialEntry,
  onClose,
  onShared,
}: {
  visible: boolean;
  initialEntry?: MobileVaultEntry | null;
  onClose: () => void;
  onShared?: (recipientCount: number) => void;
}) {
  const theme = getMobileTheme(useColorScheme());
  const {
    apiClient,
    entries,
    outgoingShares,
    email: currentUserEmail,
    shareVaultItem,
  } = useVault();

  const shareableEntries = useMemo(
    () =>
      entries.filter(
        (e) =>
          !e.item.trashedAt &&
          (isLoginItem(e.item) ||
            (e.item.schema === 2 && e.item.type === "SECURE_NOTE")),
      ),
    [entries],
  );

  const [step, setStep] = useState<"item" | "recipients" | "permission">(
    initialEntry ? "recipients" : "item",
  );
  const [selectedEntry, setSelectedEntry] = useState<MobileVaultEntry | null>(
    initialEntry ?? null,
  );
  const [itemSearch, setItemSearch] = useState("");
  const [emailInput, setEmailInput] = useState("");
  const [recipients, setRecipients] = useState<CandidateRecipient[]>([]);
  const [lookingUp, setLookingUp] = useState(false);
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [permissionTier, setPermissionTier] =
    useState<SharePermissionTier>("can_view");
  const [submitting, setSubmitting] = useState(false);

  const emailInputRef = useRef<ComponentRef<typeof TextInput>>(null);

  useEffect(() => {
    if (!visible) return;
    setSelectedEntry(initialEntry ?? null);
    setStep(initialEntry ? "recipients" : "item");
    setItemSearch("");
    setEmailInput("");
    setLookupError(null);
    setPermissionTier("can_view");
    setSubmitting(false);

    // Seed known contacts from existing outgoing shares as unchecked quick-picks
    const seen = new Set<string>();
    const known: CandidateRecipient[] = [];
    for (const share of outgoingShares) {
      const normalized = share.recipientEmail.trim().toLowerCase();
      if (!normalized || seen.has(normalized)) continue;
      seen.add(normalized);
      known.push({
        email: normalized,
        mode: share.recipientSubject.startsWith("pending:")
          ? "email_invite"
          : "direct",
        selected: false,
      });
    }
    setRecipients(known);
  }, [initialEntry, outgoingShares, visible]);

  const filteredItems = useMemo(() => {
    const q = itemSearch.trim().toLowerCase();
    if (!q) return shareableEntries.slice(0, 40);
    return shareableEntries
      .filter(
        (e) =>
          entryTitle(e.item).toLowerCase().includes(q) ||
          entrySubtitle(e.item).toLowerCase().includes(q),
      )
      .slice(0, 40);
  }, [itemSearch, shareableEntries]);

  const trimmedEmail = emailInput.trim().toLowerCase();
  const isEmailValid = EMAIL_RE.test(trimmedEmail);
  const emailAlreadyListed = recipients.some((r) => r.email === trimmedEmail);
  const selectedRecipients = recipients.filter((r) => r.selected);

  const visibleRecipients = useMemo(() => {
    if (!trimmedEmail) return recipients;
    return recipients.filter((r) => r.email.includes(trimmedEmail));
  }, [recipients, trimmedEmail]);

  const resolveRecipient = async (
    targetEmail: string,
  ): Promise<
    | { mode: "direct"; publicBundle: SharingPublicKeyBundleV1 }
    | { mode: "email_invite" }
  > => {
    if (!apiClient) {
      throw new Error("Sign in online to share items.");
    }
    const normalized = normalizeSharingEmail(targetEmail);
    if (
      currentUserEmail &&
      normalized === currentUserEmail.trim().toLowerCase()
    ) {
      throw new Error("You cannot share an item with your own account.");
    }
    try {
      const res = await apiClient.lookupShareRecipient(normalized);
      return { mode: "direct", publicBundle: res.publicBundle };
    } catch (err) {
      if (
        err instanceof MobileApiError &&
        err.status === 404 &&
        err.code === "recipient_sharing_unavailable"
      ) {
        return { mode: "email_invite" };
      }
      throw err;
    }
  };

  const formatLookupError = (err: unknown): string => {
    if (err instanceof MobileApiError) {
      if (err.status === 429) {
        return "Too many recipient lookups. Wait a few minutes and try again.";
      }
      if (err.status === 401 || err.status === 403) {
        return "Your session needs to be refreshed before sharing. Sign in again and retry.";
      }
    }
    return err instanceof Error
      ? err.message
      : "Could not verify this recipient right now.";
  };

  const handleAddTypedEmail = async () => {
    if (!isEmailValid || lookingUp) return;
    setLookupError(null);
    setLookingUp(true);
    try {
      const resolved = await resolveRecipient(trimmedEmail);
      setRecipients((prev) => {
        const exists = prev.find((r) => r.email === trimmedEmail);
        const nextEntry: CandidateRecipient =
          resolved.mode === "direct"
            ? {
                email: trimmedEmail,
                publicBundle: resolved.publicBundle,
                mode: "direct",
                selected: true,
              }
            : {
                email: trimmedEmail,
                mode: "email_invite",
                selected: true,
              };
        if (exists) {
          return prev.map((r) => (r.email === trimmedEmail ? nextEntry : r));
        }
        return [nextEntry, ...prev];
      });
      setEmailInput("");
    } catch (err) {
      setLookupError(formatLookupError(err));
    } finally {
      setLookingUp(false);
    }
  };

  const handleToggleRecipient = async (rec: CandidateRecipient) => {
    if (rec.selected) {
      setRecipients((prev) =>
        prev.map((r) =>
          r.email === rec.email ? { ...r, selected: false } : r,
        ),
      );
      return;
    }
    if (rec.publicBundle || rec.mode === "email_invite") {
      setRecipients((prev) =>
        prev.map((r) =>
          r.email === rec.email ? { ...r, selected: true } : r,
        ),
      );
      return;
    }
    setLookupError(null);
    setLookingUp(true);
    try {
      const resolved = await resolveRecipient(rec.email);
      setRecipients((prev) =>
        prev.map((r) =>
          r.email === rec.email
            ? resolved.mode === "direct"
              ? {
                  ...r,
                  publicBundle: resolved.publicBundle,
                  mode: "direct",
                  selected: true,
                }
              : {
                  ...r,
                  mode: "email_invite",
                  selected: true,
                }
            : r,
        ),
      );
    } catch (err) {
      setLookupError(formatLookupError(err));
    } finally {
      setLookingUp(false);
    }
  };

  const handleConfirmShare = async () => {
    if (!selectedEntry || selectedRecipients.length === 0 || submitting) return;
    const tierMeta =
      PERMISSION_TIERS.find((t) => t.id === permissionTier) ??
      PERMISSION_TIERS[2];

    setSubmitting(true);
    try {
      const resolvedRecipients: {
        email: string;
        publicBundle?: SharingPublicKeyBundleV1;
      }[] = [];

      for (const rec of selectedRecipients) {
        if (rec.publicBundle) {
          resolvedRecipients.push({
            email: rec.email,
            publicBundle: rec.publicBundle,
          });
          continue;
        }
        const resolved = await resolveRecipient(rec.email);
        if (resolved.mode === "direct") {
          resolvedRecipients.push({
            email: rec.email,
            publicBundle: resolved.publicBundle,
          });
        } else {
          resolvedRecipients.push({ email: rec.email });
        }
      }

      await shareVaultItem({
        itemId: selectedEntry.id,
        recipients: resolvedRecipients,
        permission: tierMeta.protocolPermission,
      });

      onShared?.(resolvedRecipients.length);
      onClose();
    } catch (err) {
      Alert.alert(
        "Sharing failed",
        err instanceof Error ? err.message : "Could not share this item.",
      );
    } finally {
      setSubmitting(false);
    }
  };

  const isTargetLogin = selectedEntry ? isLoginItem(selectedEntry.item) : true;

  return (
    <Modal
      visible={visible}
      animationType="slide"
      presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
      onRequestClose={onClose}
    >
      <SafeAreaView
        edges={["top", "bottom"]}
        style={[styles.safe, { backgroundColor: theme.canvas }]}
      >
        {step === "item" ? (
          <>
            <View style={styles.header}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Close"
                onPress={onClose}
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
                Select item to share
              </Text>
              <View style={styles.headerSpacer} />
            </View>

            <View style={styles.searchWrap}>
              <View
                style={[
                  styles.outlinedBox,
                  {
                    backgroundColor: theme.card,
                    borderColor: theme.cardBorder,
                  },
                ]}
              >
                <Ionicons name="search" size={18} color={theme.textMuted} />
                <TextInput
                  placeholder="Search logins or secure notes"
                  placeholderTextColor={theme.textMuted}
                  style={[styles.searchInput, { color: theme.textPrimary }]}
                  value={itemSearch}
                  onChangeText={setItemSearch}
                />
                {itemSearch.length > 0 ? (
                  <Pressable onPress={() => setItemSearch("")}>
                    <Ionicons
                      name="close-circle"
                      size={18}
                      color={theme.textMuted}
                    />
                  </Pressable>
                ) : null}
              </View>
            </View>

            <ScrollView
              contentContainerStyle={styles.content}
              keyboardShouldPersistTaps="handled"
            >
              {filteredItems.length === 0 ? (
                <View style={styles.centerEmpty}>
                  <Ionicons
                    name="key-outline"
                    size={36}
                    color={theme.textMuted}
                  />
                  <Text
                    style={[styles.emptySub, { color: theme.textMuted }]}
                  >
                    No shareable logins or secure notes found.
                  </Text>
                </View>
              ) : (
                <GroupedCard>
                  {filteredItems.map((entry, idx) => (
                    <View key={entry.id}>
                      {idx > 0 ? <CardDivider /> : null}
                      <Pressable
                        accessibilityRole="button"
                        onPress={() => {
                          setSelectedEntry(entry);
                          setStep("recipients");
                        }}
                        style={({ pressed }) => [
                          styles.itemRow,
                          pressed && { opacity: 0.72 },
                        ]}
                      >
                        <VaultItemIcon item={entry.item} size="sm" />
                        <View style={styles.flex}>
                          <Text
                            numberOfLines={1}
                            style={[
                              styles.rowTitle,
                              { color: theme.textPrimary },
                            ]}
                          >
                            {entryTitle(entry.item)}
                          </Text>
                          {entrySubtitle(entry.item) ? (
                            <Text
                              numberOfLines={1}
                              style={[
                                styles.rowSub,
                                { color: theme.textMuted },
                              ]}
                            >
                              {entrySubtitle(entry.item)}
                            </Text>
                          ) : null}
                        </View>
                        <Ionicons
                          name="chevron-forward"
                          size={18}
                          color={theme.textMuted}
                        />
                      </Pressable>
                    </View>
                  ))}
                </GroupedCard>
              )}
            </ScrollView>
          </>
        ) : step === "recipients" ? (
          <>
            <View style={styles.header}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={initialEntry ? "Close" : "Back"}
                onPress={() => {
                  if (initialEntry) {
                    onClose();
                  } else {
                    setStep("item");
                  }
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
                  <Ionicons
                    name={initialEntry ? "close" : "chevron-back"}
                    size={22}
                    color={theme.textPrimary}
                  />
                </GlassSurface>
              </Pressable>

              <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
                Select who to share with
              </Text>

              {selectedRecipients.length > 0 ? (
                <Pressable
                  accessibilityRole="button"
                  onPress={() => setStep("permission")}
                >
                  <GlassSurface
                    interactive
                    style={styles.nextPill}
                    fallbackStyle={{
                      backgroundColor: theme.card,
                      borderWidth: 1,
                      borderColor: theme.cardBorder,
                    }}
                  >
                    <Text
                      style={[
                        styles.nextPillText,
                        { color: theme.textPrimary },
                      ]}
                    >
                      Next({selectedRecipients.length})
                    </Text>
                  </GlassSurface>
                </Pressable>
              ) : (
                <View style={styles.headerSpacer} />
              )}
            </View>

            <KeyboardAvoidingView
              behavior={Platform.OS === "ios" ? "padding" : undefined}
              style={styles.flex}
            >
              <View style={styles.emailBoxWrap}>
                <View
                  style={[
                    styles.emailInputCard,
                    {
                      backgroundColor: theme.card,
                      borderColor: theme.accentBright,
                    },
                  ]}
                >
                  <View style={styles.flex}>
                    <Text
                      style={[
                        styles.floatingLabel,
                        { color: theme.accentBright },
                      ]}
                    >
                      Email
                    </Text>
                    <TextInput
                      ref={emailInputRef}
                      autoFocus
                      autoCapitalize="none"
                      autoCorrect={false}
                      keyboardType="email-address"
                      textContentType="emailAddress"
                      returnKeyType="search"
                      placeholder="Recipient email address"
                      placeholderTextColor={theme.textMuted}
                      selectionColor={theme.accentBright}
                      style={[styles.emailInput, { color: theme.textPrimary }]}
                      value={emailInput}
                      onChangeText={(val) => {
                        setEmailInput(val);
                        if (lookupError) setLookupError(null);
                      }}
                      onSubmitEditing={() => void handleAddTypedEmail()}
                    />
                  </View>
                  {emailInput.length > 0 ? (
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel="Clear email"
                      onPress={() => {
                        setEmailInput("");
                        setLookupError(null);
                      }}
                      style={styles.clearBtn}
                    >
                      <Ionicons
                        name="close-circle"
                        size={20}
                        color={theme.textMuted}
                      />
                    </Pressable>
                  ) : null}
                </View>

                {lookupError ? (
                  <Text style={[styles.errorText, { color: theme.danger }]}>
                    {lookupError}
                  </Text>
                ) : null}
              </View>

              <ScrollView
                contentContainerStyle={styles.content}
                keyboardShouldPersistTaps="handled"
              >
                {/* Live inline "Add" row when a valid new email is typed */}
                {isEmailValid && !emailAlreadyListed ? (
                  <Pressable
                    accessibilityRole="button"
                    disabled={lookingUp}
                    onPress={() => void handleAddTypedEmail()}
                    style={({ pressed }) => [
                      styles.addRecipientRow,
                      {
                        borderBottomColor: theme.divider,
                        opacity: pressed ? 0.72 : 1,
                      },
                    ]}
                  >
                    <View
                      style={[
                        styles.avatarSquare,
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
                    <Text
                      numberOfLines={1}
                      style={[
                        styles.flex,
                        styles.recipientEmailText,
                        { color: theme.textPrimary },
                      ]}
                    >
                      {trimmedEmail}
                    </Text>
                    {lookingUp ? (
                      <ActivityIndicator
                        size="small"
                        color={theme.accentBright}
                      />
                    ) : (
                      <Text
                        style={[
                          styles.addBtnText,
                          { color: theme.textPrimary },
                        ]}
                      >
                        Add
                      </Text>
                    )}
                  </Pressable>
                ) : null}

                {/* Multi-select checklist of added & previously shared contacts */}
                {visibleRecipients.length > 0 ? (
                  <View style={styles.recipientList}>
                    {visibleRecipients.map((rec) => (
                      <Pressable
                        key={rec.email}
                        accessibilityRole="checkbox"
                        accessibilityState={{ checked: rec.selected }}
                        disabled={lookingUp}
                        onPress={() => void handleToggleRecipient(rec)}
                        style={({ pressed }) => [
                          styles.recipientRow,
                          {
                            borderBottomColor: theme.divider,
                            opacity: pressed ? 0.75 : 1,
                          },
                        ]}
                      >
                        <View
                          style={[
                            styles.checkCircle,
                            rec.selected
                              ? {
                                  backgroundColor: theme.accentBright,
                                  borderColor: theme.accentBright,
                                }
                              : {
                                  backgroundColor: "transparent",
                                  borderColor: theme.textMuted,
                                },
                          ]}
                        >
                          {rec.selected ? (
                            <Ionicons
                              name="checkmark"
                              size={16}
                              color="#0B1317"
                            />
                          ) : null}
                        </View>
                        <View
                          style={[
                            styles.avatarSquare,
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
                        <View style={styles.flex}>
                          <Text
                            numberOfLines={1}
                            style={[
                              styles.recipientEmailText,
                              { color: theme.textPrimary },
                            ]}
                          >
                            {rec.email}
                          </Text>
                        </View>
                      </Pressable>
                    ))}
                  </View>
                ) : !isEmailValid ? (
                  <View style={styles.centerEmpty}>
                    <View
                      style={[
                        styles.emptyPeopleTile,
                        {
                          backgroundColor: theme.dark
                            ? "#242A30"
                            : "#E8EEF2",
                        },
                      ]}
                    >
                      <Ionicons
                        name="people-outline"
                        size={34}
                        color={theme.textPrimary}
                      />
                    </View>
                    <Text style={[styles.emptySub, { color: theme.textMuted }]}>
                      Enter an email address to share securely with end-to-end
                      encryption. PassLuma automatically emails an invitation.
                    </Text>
                  </View>
                ) : null}
              </ScrollView>
            </KeyboardAvoidingView>
          </>
        ) : (
          <PermissionLevelView
            selectedTier={permissionTier}
            onSelectTier={setPermissionTier}
            isLogin={isTargetLogin}
            leadingIcon="back"
            onLeadingPress={() => setStep("recipients")}
            onConfirm={() => void handleConfirmShare()}
            submitting={submitting}
          />
        )}
      </SafeAreaView>
    </Modal>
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
    paddingVertical: 12,
    gap: 8,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  confirmCircleBtn: {
    width: 44,
    height: 44,
    borderRadius: 22,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    flex: 1,
    textAlign: "center",
    fontSize: 17,
    fontWeight: "600",
    letterSpacing: -0.2,
  },
  headerSpacer: { width: 44 },
  nextPill: {
    height: 38,
    paddingHorizontal: 16,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  nextPillText: {
    fontSize: 15,
    fontWeight: "600",
  },
  searchWrap: {
    paddingHorizontal: 16,
    paddingBottom: 12,
  },
  outlinedBox: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    borderRadius: 14,
    borderWidth: 1,
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  searchInput: {
    flex: 1,
    fontSize: 16,
    paddingVertical: 2,
  },
  emailBoxWrap: {
    paddingHorizontal: 16,
    paddingBottom: 12,
    gap: 8,
  },
  emailInputCard: {
    flexDirection: "row",
    alignItems: "center",
    borderRadius: 16,
    borderWidth: 1.5,
    paddingHorizontal: 16,
    paddingVertical: 10,
    gap: 10,
  },
  floatingLabel: {
    fontSize: 12,
    fontWeight: "600",
    marginBottom: 2,
  },
  emailInput: {
    fontSize: 17,
    paddingVertical: 2,
  },
  clearBtn: {
    padding: 4,
  },
  errorText: {
    fontSize: 13,
    paddingHorizontal: 4,
  },
  fallbackCard: {
    borderRadius: 16,
    borderWidth: 1,
    padding: 14,
    gap: 8,
  },
  fallbackTitle: {
    fontSize: 15,
    fontWeight: "600",
  },
  fallbackBody: {
    fontSize: 13,
    lineHeight: 19,
  },
  fallbackCta: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 8,
    height: 44,
    borderRadius: 999,
    marginTop: 4,
  },
  fallbackCtaText: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "600",
  },
  content: {
    paddingHorizontal: 16,
    paddingBottom: 40,
  },
  itemRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 12,
    gap: 12,
  },
  rowTitle: { fontSize: 16, fontWeight: "600" },
  rowSub: { fontSize: 13, marginTop: 2 },
  addRecipientRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingVertical: 14,
    gap: 14,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  recipientList: {
    marginTop: 4,
  },
  recipientRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingVertical: 14,
    gap: 14,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  checkCircle: {
    width: 26,
    height: 26,
    borderRadius: 13,
    borderWidth: 1.5,
    alignItems: "center",
    justifyContent: "center",
  },
  avatarSquare: {
    width: 42,
    height: 42,
    borderRadius: 13,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  recipientEmailText: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  recipientHint: {
    fontSize: 13,
    fontWeight: "400",
    lineHeight: 18,
    marginTop: 2,
  },
  emailInviteNotice: {
    flexDirection: "row",
    alignItems: "flex-start",
    padding: 16,
    gap: 12,
  },
  emailInviteIcon: {
    width: 40,
    height: 40,
    borderRadius: 12,
    alignItems: "center",
    justifyContent: "center",
  },
  emailInviteTitle: {
    fontSize: 16,
    fontWeight: "500",
    marginBottom: 4,
  },
  emailInviteBody: {
    fontSize: 14,
    lineHeight: 20,
  },
  readyHero: {
    padding: 20,
  },
  readyHeroIcon: {
    width: 56,
    height: 56,
    borderRadius: 16,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 18,
  },
  readyHeroTitle: {
    fontSize: 23,
    fontWeight: "500",
    letterSpacing: -0.3,
    lineHeight: 29,
    marginBottom: 8,
  },
  readyHeroBody: {
    fontSize: 16,
    fontWeight: "400",
    lineHeight: 23,
  },
  inviteActionCard: {
    padding: 16,
    gap: 10,
  },
  secondaryCta: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 8,
    height: 44,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
  },
  secondaryCtaText: {
    fontSize: 15,
    fontWeight: "500",
  },
  copyTextBtn: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 6,
    paddingVertical: 8,
  },
  copyTextLabel: {
    fontSize: 14,
    fontWeight: "500",
  },
  addBtnText: {
    fontSize: 16,
    fontWeight: "600",
    paddingHorizontal: 6,
  },
  centerEmpty: {
    alignItems: "center",
    paddingVertical: 64,
    paddingHorizontal: 28,
    gap: 14,
  },
  emptyPeopleTile: {
    width: 72,
    height: 72,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  emptySub: {
    fontSize: 14,
    textAlign: "center",
    lineHeight: 20,
  },
  permRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    paddingVertical: 16,
    paddingRight: 16,
    paddingLeft: 10,
    gap: 8,
  },
  permCheckSlot: {
    width: 28,
    alignItems: "center",
    paddingTop: 2,
  },
  permTitle: {
    fontSize: 17,
    fontWeight: "600",
    marginBottom: 4,
  },
  permDesc: {
    fontSize: 14,
    lineHeight: 20,
  },
  capBox: {
    padding: 16,
    gap: 10,
  },
  capHeading: {
    fontSize: 12,
    fontWeight: "600",
    letterSpacing: 0.7,
  },
  capSubhead: {
    fontSize: 16,
    fontWeight: "600",
  },
  capPillRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 8,
    marginTop: 2,
  },
  capPill: {
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 8,
  },
  capPillText: {
    fontSize: 12,
    fontWeight: "700",
    letterSpacing: 0.4,
  },
  helpLink: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 6,
    paddingVertical: 16,
  },
  helpLinkText: {
    fontSize: 15,
    fontWeight: "600",
  },
});
