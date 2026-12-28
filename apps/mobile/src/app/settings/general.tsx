import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import {
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function GeneralSettingsScreen() {
  const theme = getMobileTheme(useColorScheme());
  const {
    clearClipboardAfter5Min,
    setClearClipboardAfter5Min,
    universalClipboard,
    setUniversalClipboard,
  } = useVault();

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="General" />
      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <GroupedCard>
          <View style={styles.hero}>
            <View
              style={[styles.heroIcon, { backgroundColor: theme.accentSoft }]}
            >
              <Ionicons
                name="options-outline"
                size={24}
                color={theme.accentBright}
              />
            </View>
            <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
              General
            </Text>
            <Text style={[styles.heroBody, { color: theme.textMuted }]}>
              Choose how PassLuma copies and shows your data, and export or
              restore your vault.
            </Text>
          </View>
        </GroupedCard>

        <GroupedCard label="Clipboard">
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Clear Clipboard after 5 minutes
            </Text>
            <Switch
              trackColor={{
                false: theme.dark ? "#3A3F45" : "#D2D7DC",
                true: theme.accentPrimary,
              }}
              value={clearClipboardAfter5Min}
              onValueChange={(v) => void setClearClipboardAfter5Min(v)}
            />
          </View>
          {Platform.OS === "ios" ? (
            <>
              <CardDivider />
              <View style={styles.row}>
                <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
                  Universal Clipboard
                </Text>
                <Switch
                  trackColor={{
                    false: theme.dark ? "#3A3F45" : "#D2D7DC",
                    true: theme.accentPrimary,
                  }}
                  value={universalClipboard}
                  onValueChange={(v) => void setUniversalClipboard(v)}
                />
              </View>
            </>
          ) : null}
        </GroupedCard>
        {Platform.OS === "ios" ? (
          <Text style={[styles.footnote, { color: theme.textMuted }]}>
            Universal Clipboard allows you to copy and paste across connected
            Apple devices. Disable to copy on this device only.
          </Text>
        ) : null}

        <GroupedCard>
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push("/tools/backup")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Restore your vault
            </Text>
          </Pressable>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          Restore your data from an encrypted PassLuma backup file.
        </Text>

        <GroupedCard>
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push("/settings/export-data")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Export data
            </Text>
            <Ionicons name="chevron-forward" size={18} color={theme.textMuted} />
          </Pressable>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          Back up or transfer your data
        </Text>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 44 },
  hero: { padding: 20 },
  heroIcon: {
    width: 56,
    height: 56,
    borderRadius: 16,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 20,
  },
  heroTitle: {
    fontSize: 24,
    fontWeight: "500",
    letterSpacing: -0.35,
    lineHeight: 30,
    marginBottom: 8,
  },
  heroBody: { fontSize: 16, fontWeight: "400", lineHeight: 23 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 15,
    minHeight: 54,
    gap: 12,
  },
  rowLabel: { flex: 1, fontSize: 17, fontWeight: "400", lineHeight: 22 },
  footnote: {
    fontSize: 14,
    fontWeight: "400",
    lineHeight: 20,
    paddingHorizontal: 14,
    marginTop: -8,
    marginBottom: 20,
  },
});
