import { Ionicons } from "@expo/vector-icons";
import { sharePermissionAllowsShare } from "@passluma/crypto";
import { router, useLocalSearchParams } from "expo-router";
import { useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import {
  GlassPopoverMenu,
  type GlassPopoverMenuItem,
  type PopoverAnchor,
} from "../../components/GlassPopoverMenu";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import {
  defaultTierForPermission,
  formatSharePermissionLabel,
  PermissionLevelView,
  protocolPermissionForTier,
  type SharePermissionTier,
} from "../../components/PermissionLevelSheet";
import { ShareItemFlowModal } from "../../components/ShareItemFlowModal";
import { VaultItemIcon } from "../../components/VaultItemIcon";
import { safeGoBack } from "../../lib/navigation";
import {
  useVault,
  type MobileIncomingShare,
  type MobileOutgoingShare,
} from "../../lib/vault-context";
import {
  entrySubtitle,
  entryTitle,
  incomingShareToVaultEntry,
  isLoginItem,
} from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

type PersonShareItem =
  | { kind: "outgoing"; share: MobileOutgoingShare }
  | { kind: "incoming"; share: MobileIncomingShare };

type PersonGroup = {
  email: string;
  items: PersonShareItem[];
};

export default function SharingCenterScreen() {
  const theme = getMobileTheme(useColorScheme());
  const params = useLocalSearchParams<{
    itemId?: string;
    shareId?: string;
    claim?: string;
  }>();
  const {
    entries,
    incomingShares,
    outgoingShares,
    sharesLoading,
    refreshShares,
    updateOutgoingSharePermission,
    resendOutgoingShareInvite,
    respondToIncomingShare,
    revokeShareById,
    revokeSharedOwnerAccess,
    updateSharedOwnerPermission,
  } = useVault();

  const [shareModalVisible, setShareModalVisible] = useState(false);
  const [selectedPersonEmail, setSelectedPersonEmail] = useState<string | null>(
    null,
  );
  const [menuShare, setMenuShare] = useState<PersonShareItem | null>(null);
  const [menuShareAnchor, setMenuShareAnchor] = useState<PopoverAnchor | null>(
    null,
  );
  const [permissionEditShare, setPermissionEditShare] =
    useState<PersonShareItem | null>(null);
  const [selectedEditTier, setSelectedEditTier] =
    useState<SharePermissionTier>("can_view");
  const [savingPermission, setSavingPermission] = useState(false);
  const [busyShareId, setBusyShareId] = useState<string | null>(null);
  const autoClaimedKeyRef = useRef<string | null>(null);

  const initialShareEntry = useMemo(
    () =>
      params.itemId
        ? (entries.find((e) => e.id === params.itemId) ?? null)
        : null,
    [entries, params.itemId],
  );

  useEffect(() => {
    void refreshShares();
  }, [refreshShares]);

  useEffect(() => {
    if (params.itemId && initialShareEntry) {
      setShareModalVisible(true);
    }
  }, [initialShareEntry, params.itemId]);

  useEffect(() => {
    if (!params.claim) return;
    const match = incomingShares.find(
      (s) =>
        (!params.shareId || s.shareId === params.shareId) &&
        s.status === "accepted" &&
        !s.expired &&
        !s.raw.recipientWrappedKey &&
        Boolean(s.raw.inviteWrappedKey),
    );
    if (!match) return;
    const claimKey = `${match.shareId}:${params.claim}`;
    if (autoClaimedKeyRef.current === claimKey) return;
    autoClaimedKeyRef.current = claimKey;
    setBusyShareId(match.shareId);
    void respondToIncomingShare(match.shareId, "accept", params.claim)
      .then(() => {
        router.push(`/item/share:${match.shareId}`);
      })
      .catch(() => undefined)
      .finally(() => setBusyShareId(null));
  }, [incomingShares, params.claim, params.shareId, respondToIncomingShare]);

  const activeOutgoing = useMemo(
    () =>
      outgoingShares.filter(
        (s) => s.status !== "revoked" && s.status !== "declined" && !s.expired,
      ),
    [outgoingShares],
  );

  const activeIncoming = useMemo(
    () =>
      incomingShares.filter(
        (s) => s.status !== "revoked" && s.status !== "declined" && !s.expired,
      ),
    [incomingShares],
  );

  const pendingIncoming = useMemo(
    () => activeIncoming.filter((s) => s.status === "pending"),
    [activeIncoming],
  );

  const acceptedIncoming = useMemo(
    () => activeIncoming.filter((s) => s.status === "accepted"),
    [activeIncoming],
  );

  // parity: unify both outgoing shares and accepted incoming shares
  // under a single person-centric `Individuals` list grouped by email.
  const people = useMemo<PersonGroup[]>(() => {
    const byEmail = new Map<string, PersonShareItem[]>();
    for (const share of activeOutgoing) {
      const key = share.recipientEmail.trim().toLowerCase();
      const bucket = byEmail.get(key) ?? [];
      bucket.push({ kind: "outgoing", share });
      byEmail.set(key, bucket);
    }
    for (const share of acceptedIncoming) {
      const key = share.ownerEmail.trim().toLowerCase();
      const bucket = byEmail.get(key) ?? [];
      bucket.push({ kind: "incoming", share });
      byEmail.set(key, bucket);
    }
    return [...byEmail.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([email, items]) => ({ email, items }));
  }, [acceptedIncoming, activeOutgoing]);

  const activePersonGroup = useMemo(
    () =>
      selectedPersonEmail
        ? (people.find((g) => g.email === selectedPersonEmail) ?? null)
        : null,
    [people, selectedPersonEmail],
  );

  const handleAcceptPending = (share: MobileIncomingShare) => {
    setBusyShareId(share.shareId);
    const claimForShare =
      params.claim && (!params.shareId || params.shareId === share.shareId)
        ? params.claim
        : undefined;
    void respondToIncomingShare(share.shareId, "accept", claimForShare)
      .catch((err) =>
        Alert.alert(
          "Accept failed",
          err instanceof Error ? err.message : "Could not accept this share.",
        ),
      )
      .finally(() => setBusyShareId(null));
  };

  const handleDeclinePending = (share: MobileIncomingShare) => {
    setBusyShareId(share.shareId);
    void respondToIncomingShare(share.shareId, "decline")
      .catch((err) =>
        Alert.alert(
          "Decline failed",
          err instanceof Error ? err.message : "Could not decline this share.",
        ),
      )
      .finally(() => setBusyShareId(null));
  };

  const handleResendInvite = (share: MobileOutgoingShare) => {
    setMenuShare(null);
    setBusyShareId(share.shareId);
    void resendOutgoingShareInvite(share)
      .then(() => {
        Alert.alert(
          "Invite resent",
          `A new PassLuma invitation email was sent to ${share.recipientEmail}.`,
        );
      })
      .catch((err) =>
        Alert.alert(
          "Resend failed",
          err instanceof Error ? err.message : "Could not resend invitation.",
        ),
      )
      .finally(() => setBusyShareId(null));
  };

  const handleOpenUpdatePermission = (item: PersonShareItem) => {
    setMenuShare(null);
    setSelectedEditTier(
      item.kind === "outgoing"
        ? defaultTierForPermission(item.share.permission)
        : "full_access",
    );
    setPermissionEditShare(item);
  };

  const handleConfirmUpdatePermission = async () => {
    if (!permissionEditShare || savingPermission) return;
    const nextPerm = protocolPermissionForTier(selectedEditTier);
    setSavingPermission(true);
    try {
      if (permissionEditShare.kind === "incoming") {
        await updateSharedOwnerPermission(permissionEditShare.share, nextPerm);
      } else {
        await updateOutgoingSharePermission(permissionEditShare.share, nextPerm);
      }
      setPermissionEditShare(null);
    } catch (err) {
      Alert.alert(
        "Update failed",
        err instanceof Error ? err.message : "Could not update permission.",
      );
    } finally {
      setSavingPermission(false);
    }
  };

  const handleRevokeShareItem = (item: PersonShareItem) => {
    setMenuShare(null);
    if (item.kind === "incoming") {
      Alert.alert(
        "Revoke access?",
        `${item.share.ownerEmail} will lose access to this item immediately. You will keep a copy in your vault.`,
        [
          { text: "Cancel", style: "cancel" },
          {
            text: "Revoke access",
            style: "destructive",
            onPress: () => {
              setBusyShareId(item.share.shareId);
              void revokeSharedOwnerAccess(item.share)
                .catch((err) =>
                  Alert.alert(
                    "Revoke failed",
                    err instanceof Error ? err.message : "Try again.",
                  ),
                )
                .finally(() => setBusyShareId(null));
            },
          },
        ],
      );
      return;
    }
    Alert.alert(
      "Revoke access?",
      `${item.share.recipientEmail} will lose access to this shared item immediately.`,
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Revoke access",
          style: "destructive",
          onPress: () => {
            setBusyShareId(item.share.shareId);
            void revokeShareById(item.share.shareId)
              .catch((err) =>
                Alert.alert(
                  "Revoke failed",
                  err instanceof Error ? err.message : "Try again.",
                ),
              )
              .finally(() => setBusyShareId(null));
          },
        },
      ],
    );
  };

  const getPersonItemSubtitle = (item: PersonShareItem): string => {
    const sub = item.share.plaintext ? entrySubtitle(item.share.plaintext) : "";
    if (item.kind === "outgoing") {
      const statusLabel =
        item.share.status === "pending"
          ? "Pending"
          : formatSharePermissionLabel(item.share.permission);
      return sub ? `${statusLabel} · ${sub}` : statusLabel;
    }
    const permLabel = formatSharePermissionLabel(item.share.permission);
    return sub ? `${permLabel} · ${sub}` : permLabel;
  };

  const handleOpenPersonShareItem = (item: PersonShareItem) => {
    setMenuShare(null);
    if (item.kind === "incoming") {
      setSelectedPersonEmail(null);
      router.push(`/item/share:${item.share.shareId}`);
      return;
    }
    if (
      item.share.sourceItemId &&
      entries.some((e) => e.id === item.share.sourceItemId)
    ) {
      setSelectedPersonEmail(null);
      router.push(`/item/${item.share.sourceItemId}`);
    }
  };

  const renderEmptyState = (subtitle: string) => (
    <View style={styles.emptyCentered}>
      <View
        style={[
          styles.emptyShieldTile,
          { backgroundColor: theme.dark ? "#262C32" : "#E8EEF2" },
        ]}
      >
        <Ionicons
          name="shield-outline"
          size={30}
          color={theme.textMuted}
        />
      </View>
      <Text style={[styles.emptyTitle, { color: theme.textPrimary }]}>
        No items shared yet
      </Text>
      <Text style={[styles.emptySub, { color: theme.textMuted }]}>
        {subtitle}
      </Text>
    </View>
  );

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <View style={[styles.header, { borderBottomColor: theme.cardBorder }]}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
          onPress={() => safeGoBack("/(tabs)/tools")}
        >
          <GlassSurface
            interactive
            style={styles.circleBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: StyleSheet.hairlineWidth,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons name="chevron-back" size={22} color={theme.textPrimary} />
          </GlassSurface>
        </Pressable>

        <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
          Sharing
        </Text>

        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Share an item"
          onPress={() => setShareModalVisible(true)}
        >
          <GlassSurface
            interactive
            style={styles.circleBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: StyleSheet.hairlineWidth,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons name="add" size={24} color={theme.textPrimary} />
          </GlassSurface>
        </Pressable>
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        {/* Pending incoming share invitation card(s) */}
        {pendingIncoming.length > 0 ? (
          <View style={styles.pendingStack}>
            {pendingIncoming.map((share) => {
              const title = share.plaintext
                ? entryTitle(share.plaintext)
                : share.itemLabel || "Shared item";
              const subtitle = share.plaintext
                ? entrySubtitle(share.plaintext)
                : formatSharePermissionLabel(share.permission);
              const isBusy = busyShareId === share.shareId;
              return (
                <View
                  key={share.shareId}
                  style={[
                    styles.pendingCard,
                    {
                      backgroundColor: theme.card,
                      borderColor: theme.cardBorder,
                    },
                  ]}
                >
                  <Text
                    style={[styles.sharedByLabel, { color: theme.textPrimary }]}
                  >
                    Shared by
                  </Text>
                  <Text
                    numberOfLines={1}
                    style={[styles.sharedByEmail, { color: theme.textMuted }]}
                  >
                    {share.ownerEmail}
                  </Text>

                  <View style={styles.pendingItemRow}>
                    {share.plaintext ? (
                      <VaultItemIcon item={share.plaintext} size="sm" />
                    ) : (
                      <View
                        style={[
                          styles.avatarTile,
                          {
                            backgroundColor: theme.accentSoft,
                            borderColor: theme.cardBorder,
                          },
                        ]}
                      >
                        <Ionicons
                          name="key-outline"
                          size={20}
                          color={theme.accentBright}
                        />
                      </View>
                    )}
                    <View style={styles.col}>
                      <Text
                        numberOfLines={1}
                        style={[
                          styles.pendingItemTitle,
                          { color: theme.textPrimary },
                        ]}
                      >
                        {title}
                      </Text>
                      {subtitle ? (
                        <Text
                          numberOfLines={1}
                          style={[
                            styles.pendingItemSub,
                            { color: theme.textMuted },
                          ]}
                        >
                          {subtitle}
                        </Text>
                      ) : null}
                    </View>
                  </View>

                  <View style={styles.pendingActionsRow}>
                    <Pressable
                      accessibilityRole="button"
                      disabled={isBusy}
                      onPress={() => handleDeclinePending(share)}
                      style={({ pressed }) => [
                        styles.declineBtn,
                        {
                          backgroundColor: theme.dark
                            ? "rgba(240,82,82,0.18)"
                            : "#F6D9DB",
                          opacity: isBusy ? 0.55 : pressed ? 0.8 : 1,
                        },
                      ]}
                    >
                      <Text
                        style={[
                          styles.declineBtnText,
                          { color: theme.dark ? "#FF8A8A" : "#8E292E" },
                        ]}
                      >
                        DECLINE
                      </Text>
                    </Pressable>

                    <Pressable
                      accessibilityRole="button"
                      disabled={isBusy}
                      onPress={() => handleAcceptPending(share)}
                      style={({ pressed }) => [
                        styles.acceptBtn,
                        {
                          backgroundColor: theme.accentPrimary,
                          opacity: isBusy ? 0.55 : pressed ? 0.85 : 1,
                        },
                      ]}
                    >
                      {isBusy ? (
                        <ActivityIndicator size="small" color="#FFFFFF" />
                      ) : (
                        <Text style={styles.acceptBtnText}>ACCEPT</Text>
                      )}
                    </Pressable>
                  </View>
                </View>
              );
            })}
          </View>
        ) : null}

        {sharesLoading && people.length === 0 && pendingIncoming.length === 0 ? (
          <View style={styles.loadingWrap}>
            <ActivityIndicator color={theme.accentBright} />
          </View>
        ) : null}

        {/* unified Individuals list (both outgoing & accepted incoming) */}
        {people.length > 0 ? (
          <GroupedCard label="Individuals">
            {people.map((group, idx) => (
              <View key={group.email}>
                {idx > 0 ? <CardDivider insetLeft={74} /> : null}
                <Pressable
                  accessibilityRole="button"
                  onPress={() => setSelectedPersonEmail(group.email)}
                  style={({ pressed }) => [
                    styles.personRow,
                    pressed && { opacity: 0.72 },
                  ]}
                >
                  <View
                    style={[
                      styles.avatarTile,
                      {
                        backgroundColor: theme.dark ? "#23282E" : "#EEF3F6",
                        borderColor: theme.dark ? "#343B42" : theme.cardBorder,
                      },
                    ]}
                  >
                    <Ionicons
                      name="person-circle-outline"
                      size={24}
                      color={theme.textMuted}
                    />
                  </View>
                  <View style={styles.col}>
                    <Text
                      numberOfLines={1}
                      style={[
                        styles.personEmail,
                        { color: theme.textPrimary },
                      ]}
                    >
                      {group.email}
                    </Text>
                    <Text
                      style={[styles.personCount, { color: theme.textMuted }]}
                    >
                      {group.items.length}{" "}
                      {group.items.length === 1
                        ? "item shared"
                        : "items shared"}
                    </Text>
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
        ) : null}

        {!sharesLoading && people.length === 0 && pendingIncoming.length === 0
          ? renderEmptyState("Share your first item")
          : null}
      </ScrollView>

      {/* Person drill-down modal matching iOS screenshot */}
      <Modal
        visible={Boolean(activePersonGroup)}
        animationType="slide"
        presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
        onRequestClose={() => {
          if (permissionEditShare) {
            setPermissionEditShare(null);
            return;
          }
          setMenuShare(null);
          setSelectedPersonEmail(null);
        }}
      >
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <View style={styles.personHeaderBar}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Back"
              onPress={() => {
                setMenuShare(null);
                setSelectedPersonEmail(null);
              }}
            >
              <GlassSurface
                interactive
                style={styles.circleBtn}
                fallbackStyle={{
                  backgroundColor: theme.card,
                  borderWidth: StyleSheet.hairlineWidth,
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
          </View>

          <ScrollView
            contentContainerStyle={styles.content}
            showsVerticalScrollIndicator={false}
          >
            <View style={styles.personHero}>
              <View
                style={[
                  styles.personHeroAvatar,
                  {
                    backgroundColor: theme.dark ? "#23282E" : "#EEF3F6",
                    borderColor: theme.dark ? "#343B42" : theme.cardBorder,
                  },
                ]}
              >
                <Ionicons
                  name="person-circle-outline"
                  size={30}
                  color={theme.textMuted}
                />
              </View>
              <Text
                numberOfLines={1}
                style={[styles.personHeroEmail, { color: theme.textPrimary }]}
              >
                {activePersonGroup?.email ?? ""}
              </Text>
            </View>

            <GroupedCard label="Items">
              {(activePersonGroup?.items ?? []).map((item, idx) => {
                const { share } = item;
                const synthetic =
                  item.kind === "incoming"
                    ? incomingShareToVaultEntry(item.share)
                    : null;
                const iconPlaintext =
                  share.plaintext ?? synthetic?.item ?? null;
                const title = share.plaintext
                  ? entryTitle(share.plaintext)
                  : share.itemLabel || "Shared item";
                const subtitle = getPersonItemSubtitle(item);
                const isBusy = busyShareId === share.shareId;
                return (
                  <View key={`${item.kind}:${share.shareId}`}>
                    {idx > 0 ? <CardDivider insetLeft={74} /> : null}
                    <Pressable
                      accessibilityRole="button"
                      onPress={() => handleOpenPersonShareItem(item)}
                      style={({ pressed }) => [
                        styles.shareRow,
                        pressed && { opacity: 0.72 },
                      ]}
                    >
                      {iconPlaintext ? (
                        <VaultItemIcon item={iconPlaintext} size="sm" />
                      ) : (
                        <View
                          style={[
                            styles.avatarTile,
                            {
                              backgroundColor: theme.accentSoft,
                              borderColor: theme.cardBorder,
                            },
                          ]}
                        >
                          <Ionicons
                            name="key-outline"
                            size={20}
                            color={theme.accentBright}
                          />
                        </View>
                      )}
                      <View style={styles.col}>
                        <View style={styles.itemTitleRow}>
                          <Text
                            numberOfLines={1}
                            style={[
                              styles.personEmail,
                              { color: theme.textPrimary, flexShrink: 1 },
                            ]}
                          >
                            {title}
                          </Text>
                          <Ionicons
                            name="people-outline"
                            size={15}
                            color={theme.textMuted}
                          />
                        </View>
                        <Text
                          numberOfLines={1}
                          style={[styles.shareSub, { color: theme.textMuted }]}
                        >
                          {subtitle}
                        </Text>
                      </View>
                      {item.kind === "outgoing" ||
                      (item.kind === "incoming" &&
                        sharePermissionAllowsShare(item.share.permission) &&
                        Boolean(item.share.plaintext)) ? (
                        isBusy ? (
                          <ActivityIndicator
                            size="small"
                            color={theme.accentBright}
                          />
                        ) : (
                          <Pressable
                            accessibilityRole="button"
                            accessibilityLabel={`Manage ${title}`}
                            onPress={(e) => {
                              e.stopPropagation();
                              setMenuShareAnchor({
                                x: e.nativeEvent.pageX,
                                y: e.nativeEvent.pageY,
                              });
                              setMenuShare(item);
                            }}
                            style={styles.moreBtn}
                          >
                            <Ionicons
                              name="ellipsis-horizontal"
                              size={20}
                              color={theme.accentBright}
                            />
                          </Pressable>
                        )
                      ) : null}
                    </Pressable>
                  </View>
                );
              })}
            </GroupedCard>
          </ScrollView>

          {/* Apple Liquid Glass anchored popover menu (no nested iOS Modal) */}
          <GlassPopoverMenu
            visible={menuShare !== null}
            anchor={menuShareAnchor}
            align="right"
            width={248}
            inlineOverlay
            onClose={() => setMenuShare(null)}
            items={(() => {
              if (!menuShare) return [] as GlassPopoverMenuItem[];
              const target = menuShare;
              const list: GlassPopoverMenuItem[] = [];
              if (
                target.kind === "outgoing" &&
                target.share.status === "pending"
              ) {
                list.push({
                  key: "resend",
                  label: "Resend invite",
                  onPress: () => handleResendInvite(target.share),
                });
              }
              list.push(
                {
                  key: "update",
                  label: "Update permission",
                  onPress: () => handleOpenUpdatePermission(target),
                },
                {
                  key: "revoke",
                  label: "Revoke access",
                  destructive: true,
                  onPress: () => handleRevokeShareItem(target),
                },
              );
              return list;
            })()}
          />

          {/* In-view "Select permission level" overlay (no nested iOS Modal) */}
          {permissionEditShare ? (
            <View style={styles.permissionOverlay}>
              <PermissionLevelView
                selectedTier={selectedEditTier}
                onSelectTier={setSelectedEditTier}
                isLogin={
                  permissionEditShare.share.plaintext
                    ? isLoginItem(permissionEditShare.share.plaintext)
                    : permissionEditShare.share.itemType !== "note"
                }
                leadingIcon="close"
                onLeadingPress={() => setPermissionEditShare(null)}
                onConfirm={() => void handleConfirmUpdatePermission()}
                submitting={savingPermission}
              />
            </View>
          ) : null}
        </SafeAreaView>
      </Modal>

      <ShareItemFlowModal
        visible={shareModalVisible}
        initialEntry={initialShareEntry}
        onClose={() => setShareModalVisible(false)}
        onShared={(count) => {
          Alert.alert(
            "Shared securely",
            `PassLuma sent an encrypted invitation to ${count} ${count === 1 ? "person" : "people"}.`,
          );
        }}
      />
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
    paddingTop: 8,
    paddingBottom: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  headerSpacer: { width: 40 },
  headerTitle: {
    flex: 1,
    textAlign: "center",
    fontSize: 17,
    fontWeight: "600",
    letterSpacing: -0.2,
    marginHorizontal: 8,
  },
  content: {
    paddingHorizontal: 16,
    paddingTop: 14,
    paddingBottom: 48,
  },
  pendingStack: {
    gap: 12,
    marginBottom: 16,
  },
  pendingCard: {
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 18,
  },
  sharedByLabel: {
    fontSize: 16,
    fontWeight: "500",
  },
  sharedByEmail: {
    fontSize: 14,
    fontWeight: "400",
    marginTop: 2,
  },
  pendingItemRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    marginTop: 14,
    marginBottom: 16,
  },
  pendingItemTitle: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  pendingItemSub: {
    fontSize: 14,
    fontWeight: "400",
    marginTop: 2,
  },
  pendingActionsRow: {
    flexDirection: "row",
    gap: 12,
  },
  declineBtn: {
    flex: 1,
    height: 44,
    borderRadius: 10,
    alignItems: "center",
    justifyContent: "center",
  },
  declineBtnText: {
    fontSize: 14,
    fontWeight: "600",
    letterSpacing: 0.4,
  },
  acceptBtn: {
    flex: 1,
    height: 44,
    borderRadius: 10,
    alignItems: "center",
    justifyContent: "center",
  },
  acceptBtnText: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "600",
    letterSpacing: 0.4,
  },
  personHeaderBar: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingTop: 8,
    paddingBottom: 6,
  },
  personHero: {
    alignItems: "center",
    marginTop: 4,
    marginBottom: 22,
  },
  personHeroAvatar: {
    width: 62,
    height: 62,
    borderRadius: 18,
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 14,
  },
  personHeroEmail: {
    fontSize: 20,
    fontWeight: "600",
    letterSpacing: -0.25,
    textAlign: "center",
  },
  itemTitleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  loadingWrap: {
    paddingVertical: 32,
    alignItems: "center",
  },
  emptyCentered: {
    paddingVertical: 64,
    alignItems: "center",
    gap: 10,
  },
  emptyShieldTile: {
    width: 64,
    height: 64,
    borderRadius: 18,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 6,
  },
  emptyTitle: {
    fontSize: 20,
    fontWeight: "500",
    letterSpacing: -0.2,
  },
  emptySub: {
    fontSize: 15,
    fontWeight: "400",
    textAlign: "center",
  },
  personRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
    gap: 14,
  },
  avatarTile: {
    width: 42,
    height: 42,
    borderRadius: 13,
    borderWidth: StyleSheet.hairlineWidth,
    alignItems: "center",
    justifyContent: "center",
  },
  col: { flex: 1 },
  personEmail: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  personCount: {
    fontSize: 14,
    fontWeight: "400",
    marginTop: 2,
  },
  shareRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
    gap: 12,
  },
  shareSub: {
    fontSize: 14,
    marginTop: 2,
  },
  permMeta: {
    fontSize: 13,
    marginTop: 3,
  },
  moreBtn: {
    padding: 8,
  },
  detailRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 18,
    paddingVertical: 15,
  },
  detailLabel: {
    fontSize: 13,
    fontWeight: "400",
    marginBottom: 4,
  },
  detailValue: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  sharedAccessBox: {
    paddingHorizontal: 18,
    paddingVertical: 16,
  },
  capRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 6,
    marginTop: 12,
  },
  capPill: {
    paddingHorizontal: 9,
    paddingVertical: 5,
    borderRadius: 6,
  },
  capPillText: {
    fontSize: 11,
    fontWeight: "700",
    letterSpacing: 0.4,
  },
  popoverBackdrop: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    zIndex: 100,
    backgroundColor: "rgba(0,0,0,0.28)",
    alignItems: "flex-end",
    paddingTop: 214,
    paddingRight: 22,
  },
  popoverCard: {
    width: 248,
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    paddingVertical: 8,
    shadowColor: "#000000",
    shadowOpacity: 0.32,
    shadowRadius: 18,
    shadowOffset: { width: 0, height: 10 },
    elevation: 12,
  },
  popoverRow: {
    paddingHorizontal: 22,
    paddingVertical: 14,
  },
  popoverRowText: {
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
});
