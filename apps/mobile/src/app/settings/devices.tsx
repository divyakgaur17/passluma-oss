import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import type { AccountDevice } from "../../lib/api-client";
import { useVault } from "../../lib/vault-context";
import { formatRelativeTime } from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

const DAY_MS = 24 * 60 * 60 * 1000;
const MONTH_MS = 30 * DAY_MS;

function getDeviceIcon(
  device: AccountDevice,
  isCurrent: boolean,
): keyof typeof Ionicons.glyphMap {
  const lower = (device.label ?? "").toLowerCase();
  if (lower.includes("iphone") || lower.includes("ipad") || lower.includes("ios") || lower.includes("mac")) {
    return "logo-apple";
  }
  if (lower.includes("android") || lower.includes("asus") || lower.includes("pixel") || lower.includes("samsung")) {
    return "logo-android";
  }
  if (lower.includes("chrome") || lower.includes("firefox") || lower.includes("edge") || lower.includes("brave") || lower.includes("browser")) {
    return "globe-outline";
  }
  if (isCurrent) {
    return Platform.OS === "ios" ? "logo-apple" : "logo-android";
  }
  return "globe-outline";
}

function getDeviceTimestamp(device: AccountDevice): number {
  const raw = device.lastSeenAt ?? device.createdAt;
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) ? parsed : 0;
}

export default function ManageActivityScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { apiClient } = useVault();
  const [devices, setDevices] = useState<AccountDevice[]>([]);
  const [currentDeviceId, setCurrentDeviceId] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [editing, setEditing] = useState(false);

  useEffect(() => {
    if (!apiClient) {
      setLoading(false);
      return;
    }
    let active = true;
    void apiClient
      .listDevices()
      .then((res) => {
        if (!active) return;
        setDevices(res.devices.filter((d) => d.status !== "revoked"));
        setCurrentDeviceId(res.currentDeviceId);
      })
      .catch((err) => {
        if (!active) return;
        Alert.alert(
          "Could not load devices",
          err instanceof Error ? err.message : "Network error.",
        );
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [apiClient]);

  const sections = useMemo(() => {
    const now = Date.now();
    const sorted = [...devices].sort((a, b) => {
      if (a.deviceId === currentDeviceId) return -1;
      if (b.deviceId === currentDeviceId) return 1;
      return getDeviceTimestamp(b) - getDeviceTimestamp(a);
    });
    const last24h: AccountDevice[] = [];
    const lastMonth: AccountDevice[] = [];
    const earlier: AccountDevice[] = [];
    for (const dev of sorted) {
      const ts = getDeviceTimestamp(dev);
      const age = now - ts;
      if (dev.deviceId === currentDeviceId || age <= DAY_MS) {
        last24h.push(dev);
      } else if (age <= MONTH_MS) {
        lastMonth.push(dev);
      } else {
        earlier.push(dev);
      }
    }
    const groups: { label: string; items: AccountDevice[] }[] = [];
    if (last24h.length > 0) {
      groups.push({ label: "Active in the last 24 hours", items: last24h });
    }
    if (lastMonth.length > 0) {
      groups.push({ label: "Active in the last month", items: lastMonth });
    }
    if (earlier.length > 0) {
      groups.push({ label: "Earlier", items: earlier });
    }
    return groups;
  }, [currentDeviceId, devices]);

  const handleRevoke = (device: AccountDevice) => {
    if (device.deviceId === currentDeviceId) {
      Alert.alert(
        "Current device",
        "To log out from this device, use Log out from this device in Security settings.",
      );
      return;
    }
    Alert.alert(
      "Revoke device?",
      "This device will immediately lock and wipe its local vault cache on its next online request.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Revoke",
          style: "destructive",
          onPress: () => {
            if (!apiClient) return;
            const idemKey =
              typeof crypto.randomUUID === "function"
                ? crypto.randomUUID()
                : `rev_${Date.now().toString(36)}_${device.deviceId.slice(0, 8)}`;
            void apiClient
              .revokeDevice(device.deviceId, idemKey)
              .then(() => {
                setDevices((prev) =>
                  prev.filter((d) => d.deviceId !== device.deviceId),
                );
              })
              .catch((err) =>
                Alert.alert(
                  "Revoke failed",
                  err instanceof Error ? err.message : "Try again.",
                ),
              );
          },
        },
      ],
    );
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader
        title="Manage activity"
        right={
          <Pressable
            accessibilityRole="button"
            onPress={() => setEditing((v) => !v)}
          >
            <GlassSurface
              interactive
              style={styles.editPill}
              fallbackStyle={{
                backgroundColor: theme.card,
                borderWidth: 1,
                borderColor: theme.cardBorder,
              }}
            >
              <Text style={[styles.editPillText, { color: theme.textPrimary }]}>
                {editing ? "Done" : "Edit"}
              </Text>
            </GlassSurface>
          </Pressable>
        }
      />
      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <GroupedCard>
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push("/tools/add-device-qr")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.72 }]}
          >
            <View style={[styles.badge, { backgroundColor: theme.accentSoft }]}>
              <Ionicons
                name="qr-code-outline"
                size={20}
                color={theme.accentBright}
              />
            </View>
            <View style={styles.col}>
              <Text style={[styles.title, { color: theme.accentBright }]}>
                Add new device
              </Text>
              <Text style={[styles.sub, { color: theme.textMuted }]}>
                Approve a new mobile device by scanning its QR code
              </Text>
            </View>
            <Ionicons
              name="chevron-forward"
              size={18}
              color={theme.textMuted}
            />
          </Pressable>
        </GroupedCard>

        {loading ? (
          <View style={styles.loadingWrap}>
            <ActivityIndicator color={theme.accentBright} />
          </View>
        ) : sections.length === 0 ? (
          <GroupedCard label="Active in the last 24 hours">
            <View style={styles.row}>
              <Text style={[styles.sub, { color: theme.textMuted }]}>
                No active devices found.
              </Text>
            </View>
          </GroupedCard>
        ) : (
          sections.map((section) => (
            <GroupedCard key={section.label} label={section.label}>
              {section.items.map((device, idx) => {
                const isCurrent = device.deviceId === currentDeviceId;
                const ts = getDeviceTimestamp(device);
                return (
                  <View key={device.deviceId}>
                    {idx > 0 ? <CardDivider insetLeft={70} /> : null}
                    <View style={styles.row}>
                      <View
                        style={[
                          styles.badge,
                          { backgroundColor: theme.accentSoft },
                        ]}
                      >
                        <Ionicons
                          name={getDeviceIcon(device, isCurrent)}
                          size={20}
                          color={theme.accentBright}
                        />
                      </View>
                      <View style={styles.col}>
                        <Text
                          style={[styles.title, { color: theme.textPrimary }]}
                        >
                          {device.label ||
                            (isCurrent
                              ? Platform.OS === "ios"
                                ? "This iPhone"
                                : "This Android device"
                              : `Device ${device.deviceId.slice(0, 8)}`)}
                        </Text>
                        <Text style={[styles.sub, { color: theme.textMuted }]}>
                          {isCurrent
                            ? "Current device"
                            : `Last active ${formatRelativeTime(ts || undefined)}`}
                        </Text>
                      </View>
                      {editing && !isCurrent ? (
                        <Pressable
                          accessibilityRole="button"
                          onPress={() => handleRevoke(device)}
                          style={styles.revokeBtn}
                        >
                          <Text
                            style={{ color: theme.danger, fontWeight: "600" }}
                          >
                            Revoke
                          </Text>
                        </Pressable>
                      ) : null}
                    </View>
                  </View>
                );
              })}
            </GroupedCard>
          ))
        )}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 44 },
  loadingWrap: { padding: 32, alignItems: "center" },
  editPill: {
    paddingHorizontal: 16,
    height: 36,
    borderRadius: 18,
    alignItems: "center",
    justifyContent: "center",
  },
  editPillText: { fontSize: 15, fontWeight: "600" },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
    gap: 14,
  },
  badge: {
    width: 42,
    height: 42,
    borderRadius: 13,
    alignItems: "center",
    justifyContent: "center",
  },
  col: { flex: 1 },
  title: { fontSize: 17, fontWeight: "400", lineHeight: 22 },
  sub: { fontSize: 14, fontWeight: "400", lineHeight: 19, marginTop: 2 },
  revokeBtn: { paddingHorizontal: 8, paddingVertical: 6 },
});
