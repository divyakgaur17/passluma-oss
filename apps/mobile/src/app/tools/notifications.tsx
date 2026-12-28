import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useMemo, useState } from "react";
import {
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GlassSurface } from "../../components/GlassSurface";
import {
  formatNotificationDateGroup,
  useMobileNotifications,
  type MobileNotificationItem,
} from "../../lib/mobile-notifications";
import { safeGoBack } from "../../lib/navigation";
import { getMobileTheme } from "../../theme/tokens";

type FilterTab = "all" | "security";

export default function NotificationsScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { notifications, unreadCount, markRead, markAllRead } =
    useMobileNotifications();
  const [filter, setFilter] = useState<FilterTab>("all");

  const filtered = useMemo(
    () =>
      filter === "security"
        ? notifications.filter((n) => n.category === "security")
        : notifications,
    [filter, notifications],
  );

  const grouped = useMemo(() => {
    const groups: { dateLabel: string; items: MobileNotificationItem[] }[] = [];
    const map = new Map<string, MobileNotificationItem[]>();
    for (const item of filtered) {
      const label = formatNotificationDateGroup(item.timestampMs);
      let bucket = map.get(label);
      if (!bucket) {
        bucket = [];
        map.set(label, bucket);
        groups.push({ dateLabel: label, items: bucket });
      }
      bucket.push(item);
    }
    return groups;
  }, [filtered]);

  const handleOpen = (item: MobileNotificationItem) => {
    void markRead(item.id);
    router.push(item.route as never);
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
          onPress={() => safeGoBack("/(tabs)/for-you")}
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

        <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
          Notifications
        </Text>

        {unreadCount > 0 ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Mark all read"
            onPress={() => void markAllRead()}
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
                name="checkmark-done"
                size={20}
                color={theme.accentBright}
              />
            </GlassSurface>
          </Pressable>
        ) : (
          <View style={styles.spacer} />
        )}
      </View>

      {/* All / Security alerts segmented control */}
      <View style={styles.segmentWrap}>
        <View
          style={[
            styles.segmentBar,
            {
              backgroundColor: theme.dark ? "#262B31" : "#E6ECEF",
              borderColor: theme.cardBorder,
            },
          ]}
        >
          {(
            [
              { key: "all", label: "All" },
              { key: "security", label: "Security alerts" },
            ] as const
          ).map((tab) => {
            const active = filter === tab.key;
            return (
              <Pressable
                key={tab.key}
                accessibilityRole="tab"
                accessibilityState={{ selected: active }}
                onPress={() => setFilter(tab.key)}
                style={[
                  styles.segmentBtn,
                  active && {
                    backgroundColor: theme.dark ? "#171B1F" : "#FFFFFF",
                  },
                ]}
              >
                <Text
                  style={[
                    styles.segmentText,
                    {
                      color: active ? theme.textPrimary : theme.textMuted,
                      fontWeight: active ? "700" : "500",
                    },
                  ]}
                >
                  {tab.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        {grouped.length === 0 ? (
          <View style={styles.empty}>
            <Ionicons
              name="notifications-off-outline"
              size={38}
              color={theme.textMuted}
            />
            <Text style={[styles.emptyTitle, { color: theme.textPrimary }]}>
              No notifications
            </Text>
            <Text style={[styles.emptySub, { color: theme.textMuted }]}>
              {filter === "security"
                ? "No security alerts right now. Your vault looks healthy."
                : "You're all caught up on security and sharing alerts."}
            </Text>
          </View>
        ) : (
          grouped.map((group) => (
            <View key={group.dateLabel} style={styles.dateGroup}>
              <Text style={[styles.dateHeader, { color: theme.textMuted }]}>
                {group.dateLabel}
              </Text>
              <View style={styles.cardStack}>
                {group.items.map((alert) => {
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
                    <Pressable
                      key={alert.id}
                      accessibilityRole="button"
                      onPress={() => handleOpen(alert)}
                      style={({ pressed }) => [
                        styles.alertCard,
                        {
                          backgroundColor: theme.card,
                          borderColor: theme.cardBorder,
                          opacity: pressed ? 0.8 : 1,
                        },
                      ]}
                    >
                      <View
                        style={[
                          styles.alertBadge,
                          { backgroundColor: badgeBg },
                        ]}
                      >
                        <Ionicons name={iconName} size={21} color={iconColor} />
                      </View>
                      <View style={styles.alertCol}>
                        <Text
                          style={[
                            styles.alertTitle,
                            { color: theme.textPrimary },
                          ]}
                        >
                          {alert.title}
                        </Text>
                        <Text
                          style={[styles.alertBody, { color: theme.textMuted }]}
                        >
                          {alert.body}
                        </Text>
                      </View>
                      {!alert.read ? <View style={styles.unreadDot} /> : null}
                    </Pressable>
                  );
                })}
              </View>
            </View>
          ))
        )}
      </ScrollView>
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
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  spacer: { width: 40 },
  headerTitle: {
    fontSize: 17,
    fontWeight: "600",
    letterSpacing: -0.2,
  },
  segmentWrap: {
    paddingHorizontal: 16,
    paddingBottom: 12,
  },
  segmentBar: {
    flexDirection: "row",
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 3,
  },
  segmentBtn: {
    flex: 1,
    height: 36,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  segmentText: {
    fontSize: 14,
  },
  content: {
    paddingHorizontal: 16,
    paddingBottom: 48,
  },
  dateGroup: {
    marginBottom: 18,
  },
  dateHeader: {
    fontSize: 14,
    fontWeight: "400",
    marginBottom: 10,
    marginLeft: 14,
  },
  cardStack: {
    gap: 10,
  },
  alertCard: {
    flexDirection: "row",
    alignItems: "center",
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 16,
    paddingVertical: 16,
    gap: 14,
  },
  alertBadge: {
    width: 44,
    height: 44,
    borderRadius: 13,
    alignItems: "center",
    justifyContent: "center",
  },
  alertCol: {
    flex: 1,
    gap: 4,
  },
  alertTitle: {
    fontSize: 16,
    fontWeight: "600",
  },
  alertBody: {
    fontSize: 14,
    lineHeight: 20,
  },
  unreadDot: {
    width: 8,
    height: 8,
    borderRadius: 4,
    backgroundColor: "#F05252",
  },
  empty: {
    alignItems: "center",
    paddingVertical: 72,
    paddingHorizontal: 28,
    gap: 10,
  },
  emptyTitle: {
    fontSize: 18,
    fontWeight: "700",
  },
  emptySub: {
    fontSize: 14,
    textAlign: "center",
    lineHeight: 20,
  },
});
