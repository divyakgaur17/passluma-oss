import { Ionicons } from "@expo/vector-icons";
import { router, useFocusEffect } from "expo-router";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AppState,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { VaultItemIcon } from "../../components/VaultItemIcon";
import {
  useMobileNotifications,
  type MobileNotificationItem,
} from "../../lib/mobile-notifications";
import {
  isAutofillServiceEnabled,
  isNotificationsEnabled,
  openAutofillSettings,
  requestNotificationsPermission,
} from "../../lib/native-autofill";
import { useVault } from "../../lib/vault-context";
import { entryTitle, isLoginItem } from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

type ChecklistStep = {
  id: string;
  title: string;
  subtitle: string;
  icon: keyof typeof Ionicons.glyphMap;
  completed: boolean;
  onPress: () => void;
};

export default function ForYouTab() {
  const theme = getMobileTheme(useColorScheme());
  const { entries, collections, incomingShares, vaultMeta, pinEnabled } =
    useVault();
  const {
    notifications,
    loading: notificationsLoading,
    getStartedDismissed,
    markRead,
    dismissGetStarted,
  } = useMobileNotifications();
  const [autofillEnabled, setAutofillEnabled] = useState(false);
  const [notificationsAllowed, setNotificationsAllowed] = useState(false);

  const refreshSystemStatus = useCallback(() => {
    void isAutofillServiceEnabled()
      .then(setAutofillEnabled)
      .catch(() => undefined);
    void isNotificationsEnabled()
      .then(setNotificationsAllowed)
      .catch(() => undefined);
  }, []);

  useFocusEffect(
    useCallback(() => {
      refreshSystemStatus();
    }, [refreshSystemStatus]),
  );

  useEffect(() => {
    const sub = AppState.addEventListener("change", (next) => {
      if (next === "active") {
        refreshSystemStatus();
      }
    });
    return () => sub.remove();
  }, [refreshSystemStatus]);

  const handleEnableNotifications = useCallback(() => {
    void requestNotificationsPermission().then((granted) => {
      if (granted) {
        setNotificationsAllowed(true);
      } else {
        refreshSystemStatus();
      }
    });
  }, [refreshSystemStatus]);

  const loginCount = useMemo(
    () => entries.filter((e) => !e.item.trashedAt && isLoginItem(e.item)).length,
    [entries],
  );

  const pendingIncomingShares = useMemo(
    () =>
      incomingShares.filter((s) => s.status === "pending" && !s.expired),
    [incomingShares],
  );

  const hasRecoveryKey = Boolean(vaultMeta?.recoveryEnvelope);
  const hasCollections = collections.length > 0;

  const steps = useMemo<ChecklistStep[]>(
    () => [
      {
        id: "account",
        title: "Create your PassLuma account",
        subtitle: "Your zero-knowledge vault is active.",
        icon: "person-circle-outline",
        completed: true,
        onPress: () => router.push("/settings/account-summary"),
      },
      {
        id: "logins",
        title: "Add your logins",
        subtitle: "Save your accounts in one encrypted vault.",
        icon: "key-outline",
        completed: loginCount > 0,
        onPress: () => router.push("/item/new"),
      },
      {
        id: "autofill",
        title: "Enable and try autofill",
        subtitle: "Log in effortlessly everywhere.",
        icon: "color-wand-outline",
        completed: autofillEnabled,
        onPress: () => {
          void openAutofillSettings();
        },
      },
      {
        id: "recovery",
        title: "Set up your Recovery Key",
        subtitle: "Keep an offline backup key for vault recovery.",
        icon: "shield-checkmark-outline",
        completed: Boolean(vaultMeta?.recoveryEnvelope),
        onPress: () => router.push("/settings/recovery"),
      },
    ],
    [autofillEnabled, loginCount, vaultMeta?.recoveryEnvelope],
  );

  const completedCount = steps.filter((s) => s.completed).length;
  const firstIncompleteId = steps.find((s) => !s.completed)?.id ?? null;

  const progressCopy =
    completedCount === steps.length
      ? "All 4 steps completed! You're all set."
      : completedCount === steps.length - 1
        ? `${completedCount} steps completed. You're almost there!`
        : `${completedCount} of ${steps.length} steps completed.`;

  const previewAlerts = notifications.slice(0, 3);

  const handleTapNotification = (alert: MobileNotificationItem) => {
    void markRead(alert.id);
    router.push(alert.route as never);
  };

  const exploreTiles = useMemo(() => {
    const all: {
      id: string;
      title: string;
      subtitle: string;
      icon: keyof typeof Ionicons.glyphMap;
      done: boolean;
      onPress: () => void;
    }[] = [
      {
        id: "autofill",
        title: "Enable and try autofill",
        subtitle: "Log in effortlessly everywhere.",
        icon: "color-wand-outline",
        done: autofillEnabled,
        onPress: () => router.push("/settings/autofill-setup"),
      },
      {
        id: "pin",
        title: "Set up PIN unlock",
        subtitle: "Add a PIN for extra protection.",
        icon: "keypad-outline",
        done: pinEnabled,
        onPress: () => router.push("/settings/security"),
      },
      {
        id: "notifications",
        title: "Allow notifications",
        subtitle: "Stay informed about security alerts.",
        icon: "notifications-outline",
        done: notificationsAllowed,
        onPress: handleEnableNotifications,
      },
      {
        id: "recovery",
        title: "Set up Recovery key",
        subtitle: "Keep a spare key for your vault.",
        icon: "key-outline",
        done: hasRecoveryKey,
        onPress: () => router.push("/settings/recovery"),
      },
      {
        id: "collections",
        title: "Organize with Collections",
        subtitle: "Group logins and notes easily.",
        icon: "library-outline",
        done: hasCollections,
        onPress: () => router.push("/tools/collections"),
      },
    ];
    return all.filter((tile) => !tile.done).slice(0, 2);
  }, [
    autofillEnabled,
    handleEnableNotifications,
    hasCollections,
    hasRecoveryKey,
    notificationsAllowed,
    pinEnabled,
  ]);

  const exploreRows = useMemo(() => {
    const rows: (typeof exploreTiles)[] = [];
    for (let i = 0; i < exploreTiles.length; i += 2) {
      rows.push(exploreTiles.slice(i, i + 2));
    }
    return rows;
  }, [exploreTiles]);

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <Text style={[styles.pageTitle, { color: theme.textPrimary }]}>
          For you
        </Text>

        {/* pending incoming share banner at top of For you */}
        {pendingIncomingShares.length > 0 ? (
          <GroupedCard>
            {pendingIncomingShares.slice(0, 2).map((share, idx) => {
              const label = share.plaintext
                ? entryTitle(share.plaintext)
                : share.itemLabel || "a shared item";
              const isLogin = share.plaintext
                ? isLoginItem(share.plaintext)
                : share.itemType !== "note";
              return (
                <View key={share.shareId}>
                  {idx > 0 ? <CardDivider insetLeft={72} /> : null}
                  <Pressable
                    accessibilityRole="button"
                    onPress={() =>
                      router.push({
                        pathname: "/tools/sharing",
                        params: { shareId: share.shareId },
                      })
                    }
                    style={({ pressed }) => [
                      styles.alertRow,
                      pressed && { opacity: 0.75 },
                    ]}
                  >
                    {share.plaintext ? (
                      <VaultItemIcon item={share.plaintext} size="sm" />
                    ) : (
                      <View
                        style={[
                          styles.alertBadge,
                          { backgroundColor: theme.accentSoft },
                        ]}
                      >
                        <Ionicons
                          name="key-outline"
                          size={20}
                          color={theme.accentBright}
                        />
                      </View>
                    )}
                    <View style={styles.alertCol}>
                      <Text
                        numberOfLines={1}
                        style={[
                          styles.alertTitle,
                          { color: theme.textPrimary },
                        ]}
                      >
                        {isLogin
                          ? "New login shared with you"
                          : "New item shared with you"}
                      </Text>
                      <Text
                        numberOfLines={2}
                        style={[styles.alertBody, { color: theme.textMuted }]}
                      >
                        Tap to accept &ldquo;{label}&rdquo;
                      </Text>
                    </View>
                    <View style={styles.unreadDot} />
                  </Pressable>
                </View>
              );
            })}
          </GroupedCard>
        ) : null}

        {/* Dismissible 4-step "Get started with PassLuma" card */}
        {!getStartedDismissed ? (
          <View
            style={[
              styles.getStartedCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <View style={styles.getStartedHeader}>
              <View style={styles.getStartedTitleCol}>
                <Text
                  style={[styles.getStartedTitle, { color: theme.textPrimary }]}
                >
                  Get started with PassLuma
                </Text>
                <Text
                  style={[styles.getStartedSub, { color: theme.textMuted }]}
                >
                  Complete these easy steps to secure your digital life.
                </Text>
              </View>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Dismiss getting started checklist"
                onPress={() => void dismissGetStarted()}
                style={[
                  styles.dismissBtn,
                  {
                    backgroundColor: theme.dark
                      ? "rgba(255,255,255,0.10)"
                      : "rgba(0,0,0,0.06)",
                  },
                ]}
              >
                <Ionicons name="close" size={16} color={theme.textMuted} />
              </Pressable>
            </View>

            {/* 4-segment progress bar */}
            <View style={styles.segmentRow}>
              {steps.map((step, idx) => (
                <View
                  key={step.id}
                  style={[
                    styles.segment,
                    {
                      backgroundColor:
                        idx < completedCount
                          ? theme.dark
                            ? "#129470"
                            : "#0E8565"
                          : theme.dark
                            ? "#2B3137"
                            : "#DCE3E8",
                    },
                  ]}
                />
              ))}
            </View>

            <Text style={[styles.progressLabel, { color: theme.textMuted }]}>
              {progressCopy}
            </Text>

            <View style={styles.stepList}>
              {steps.map((step) => {
                const highlighted = step.id === firstIncompleteId;
                if (highlighted) {
                  return (
                    <Pressable
                      key={step.id}
                      accessibilityRole="button"
                      onPress={step.onPress}
                      style={({ pressed }) => [
                        styles.stepHighlightCard,
                        {
                          backgroundColor: theme.dark ? "#252B31" : "#F3F8F9",
                          borderColor: theme.dark ? "#333B43" : "#D6E6EA",
                          opacity: pressed ? 0.85 : 1,
                        },
                      ]}
                    >
                      <View
                        style={[
                          styles.stepHighlightIcon,
                          { backgroundColor: theme.accentSoft },
                        ]}
                      >
                        <Ionicons
                          name={step.icon}
                          size={22}
                          color={theme.accentBright}
                        />
                      </View>
                      <View style={styles.stepHighlightCol}>
                        <Text
                          style={[
                            styles.stepHighlightTitle,
                            { color: theme.textPrimary },
                          ]}
                        >
                          {step.title}
                        </Text>
                        <Text
                          style={[
                            styles.stepHighlightSub,
                            { color: theme.textMuted },
                          ]}
                        >
                          {step.subtitle}
                        </Text>
                      </View>
                    </Pressable>
                  );
                }

                return (
                  <Pressable
                    key={step.id}
                    accessibilityRole="button"
                    onPress={step.onPress}
                    style={({ pressed }) => [
                      styles.stepCompactRow,
                      {
                        backgroundColor: theme.dark
                          ? "rgba(255,255,255,0.03)"
                          : "rgba(0,0,0,0.025)",
                        opacity: pressed ? 0.78 : 1,
                      },
                    ]}
                  >
                    <Text
                      style={[
                        styles.stepCompactTitle,
                        {
                          color: step.completed
                            ? theme.textMuted
                            : theme.textPrimary,
                        },
                      ]}
                    >
                      {step.title}
                    </Text>
                    {step.completed ? (
                      <Ionicons
                        name="checkmark"
                        size={20}
                        color={theme.dark ? "#22C58B" : "#158A63"}
                      />
                    ) : (
                      <Ionicons
                        name="chevron-forward"
                        size={17}
                        color={theme.textMuted}
                      />
                    )}
                  </Pressable>
                );
              })}
            </View>
          </View>
        ) : null}

        {/* Notifications preview section */}
        <Pressable
          accessibilityRole="button"
          onPress={() => router.push("/tools/notifications")}
          style={styles.sectionHeaderRow}
        >
          <Text style={[styles.sectionHeading, { color: theme.textPrimary }]}>
            Notifications
          </Text>
          <Ionicons
            name="chevron-forward"
            size={20}
            color={theme.textPrimary}
          />
        </Pressable>

        <GroupedCard>
          {previewAlerts.length === 0 ? (
            <View style={styles.emptyAlerts}>
              <View
                style={[
                  styles.alertBadge,
                  { backgroundColor: theme.accentSoft },
                ]}
              >
                <Ionicons
                  name={
                    notificationsLoading
                      ? "shield-outline"
                      : "checkmark-done-outline"
                  }
                  size={20}
                  color={theme.accentBright}
                />
              </View>
              <View style={styles.alertCol}>
                <Text
                  style={[styles.alertTitle, { color: theme.textPrimary }]}
                >
                  {notificationsLoading
                    ? "Checking security alerts…"
                    : "You're all caught up"}
                </Text>
                <Text style={[styles.alertBody, { color: theme.textMuted }]}>
                  Security and sharing notifications will appear here.
                </Text>
              </View>
            </View>
          ) : (
            previewAlerts.map((alert, idx) => {
              const isDanger = alert.severity === "danger";
              const isWarn = alert.severity === "warning";
              const badgeBg = !alert.read
                ? isDanger
                  ? theme.dark
                    ? "#442228"
                    : "#FDECEC"
                  : isWarn
                    ? theme.dark
                      ? "#3E301F"
                      : "#FEF3E2"
                    : theme.accentSoft
                : theme.dark
                  ? "#2B3036"
                  : "#EDF1F4";
              const iconColor = !alert.read
                ? isDanger
                  ? theme.danger
                  : isWarn
                    ? "#E58E35"
                    : theme.accentBright
                : theme.textMuted;
              const iconName: keyof typeof Ionicons.glyphMap =
                alert.category === "security"
                  ? isDanger
                    ? "alert-circle-outline"
                    : "shield-outline"
                  : "people-outline";

              return (
                <View key={alert.id}>
                  {idx > 0 ? <CardDivider insetLeft={72} /> : null}
                  <Pressable
                    accessibilityRole="button"
                    onPress={() => handleTapNotification(alert)}
                    style={({ pressed }) => [
                      styles.alertRow,
                      pressed && { opacity: 0.75 },
                    ]}
                  >
                    <View
                      style={[styles.alertBadge, { backgroundColor: badgeBg }]}
                    >
                      <Ionicons name={iconName} size={20} color={iconColor} />
                    </View>
                    <View style={styles.alertCol}>
                      <Text
                        numberOfLines={1}
                        style={[
                          styles.alertTitle,
                          { color: theme.textPrimary },
                        ]}
                      >
                        {alert.title}
                      </Text>
                      <Text
                        numberOfLines={2}
                        style={[styles.alertBody, { color: theme.textMuted }]}
                      >
                        {alert.body}
                      </Text>
                    </View>
                    {!alert.read ? <View style={styles.unreadDot} /> : null}
                  </Pressable>
                </View>
              );
            })
          )}
        </GroupedCard>

        {/* Explore PassLuma 2-column square tile grid (opens dedicated Explore PassLuma page) */}
        <Pressable
          accessibilityRole="button"
          onPress={() => router.push("/tools/explore")}
          style={styles.sectionHeaderRow}
        >
          <Text style={[styles.sectionHeading, { color: theme.textPrimary }]}>
            Explore PassLuma
          </Text>
          <Ionicons
            name="chevron-forward"
            size={20}
            color={theme.textPrimary}
          />
        </Pressable>

        {exploreTiles.length > 0 ? (
          <View style={styles.exploreGrid}>
            {exploreRows.map((row, rowIdx) => (
              <View key={rowIdx} style={styles.exploreRow}>
                {row.map((tile) => (
                  <Pressable
                    key={tile.id}
                    accessibilityRole="button"
                    onPress={tile.onPress}
                    style={({ pressed }) => [
                      styles.exploreTile,
                      {
                        backgroundColor: theme.card,
                        borderColor: theme.cardBorder,
                        opacity: pressed ? 0.82 : 1,
                      },
                    ]}
                  >
                    <View
                      style={[
                        styles.exploreIconBox,
                        {
                          backgroundColor: theme.dark
                            ? "#282E34"
                            : "#E9EEF2",
                        },
                      ]}
                    >
                      <Ionicons
                        name={tile.icon}
                        size={22}
                        color={theme.textPrimary}
                      />
                    </View>
                    <Text
                      style={[
                        styles.exploreTitle,
                        { color: theme.textPrimary },
                      ]}
                    >
                      {tile.title}
                    </Text>
                    <Text
                      style={[styles.exploreSub, { color: theme.textMuted }]}
                    >
                      {tile.subtitle}
                    </Text>
                  </Pressable>
                ))}
                {row.length === 1 ? <View style={styles.exploreSpacer} /> : null}
              </View>
            ))}
          </View>
        ) : null}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: {
    paddingHorizontal: 16,
    paddingTop: 14,
    paddingBottom: 112,
  },
  pageTitle: {
    fontSize: 32,
    fontWeight: "800",
    letterSpacing: -0.5,
    marginBottom: 18,
  },
  getStartedCard: {
    borderRadius: 20,
    borderWidth: 1,
    padding: 16,
    marginBottom: 22,
  },
  getStartedHeader: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 12,
  },
  getStartedTitleCol: {
    flex: 1,
    gap: 4,
  },
  getStartedTitle: {
    fontSize: 18,
    fontWeight: "700",
  },
  getStartedSub: {
    fontSize: 14,
    lineHeight: 20,
  },
  dismissBtn: {
    width: 30,
    height: 30,
    borderRadius: 15,
    alignItems: "center",
    justifyContent: "center",
  },
  segmentRow: {
    flexDirection: "row",
    gap: 5,
    marginTop: 14,
    marginBottom: 10,
  },
  segment: {
    flex: 1,
    height: 6,
    borderRadius: 3,
  },
  progressLabel: {
    fontSize: 13,
    fontWeight: "500",
    marginBottom: 12,
  },
  stepList: {
    gap: 8,
  },
  stepCompactRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 14,
    paddingVertical: 13,
    borderRadius: 12,
  },
  stepCompactTitle: {
    fontSize: 15,
    fontWeight: "500",
    flex: 1,
    marginRight: 8,
  },
  stepHighlightCard: {
    flexDirection: "row",
    alignItems: "center",
    gap: 14,
    paddingHorizontal: 14,
    paddingVertical: 14,
    borderRadius: 14,
    borderWidth: 1,
  },
  stepHighlightIcon: {
    width: 44,
    height: 44,
    borderRadius: 13,
    alignItems: "center",
    justifyContent: "center",
  },
  stepHighlightCol: {
    flex: 1,
    gap: 3,
  },
  stepHighlightTitle: {
    fontSize: 16,
    fontWeight: "700",
  },
  stepHighlightSub: {
    fontSize: 13,
    lineHeight: 18,
  },
  sectionHeaderRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 4,
    marginBottom: 12,
    marginTop: 6,
  },
  sectionHeading: {
    fontSize: 22,
    fontWeight: "500",
    letterSpacing: -0.25,
  },
  alertRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 15,
    gap: 14,
  },
  emptyAlerts: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 18,
    gap: 14,
  },
  alertBadge: {
    width: 44,
    height: 44,
    borderRadius: 14,
    alignItems: "center",
    justifyContent: "center",
  },
  alertCol: {
    flex: 1,
    gap: 3,
  },
  alertTitle: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  alertBody: {
    fontSize: 15,
    fontWeight: "400",
    lineHeight: 20,
  },
  unreadDot: {
    width: 8,
    height: 8,
    borderRadius: 4,
    backgroundColor: "#F05252",
  },
  exploreGrid: {
    gap: 12,
  },
  exploreRow: {
    flexDirection: "row",
    gap: 12,
  },
  exploreTile: {
    flex: 1,
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 16,
    paddingVertical: 22,
    alignItems: "center",
    gap: 8,
  },
  exploreIconBox: {
    width: 46,
    height: 46,
    borderRadius: 14,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 6,
  },
  exploreTitle: {
    fontSize: 16,
    fontWeight: "400",
    lineHeight: 22,
    textAlign: "center",
  },
  exploreSub: {
    fontSize: 14,
    fontWeight: "400",
    lineHeight: 20,
    textAlign: "center",
  },
  exploreSpacer: {
    flex: 1,
  },
});
