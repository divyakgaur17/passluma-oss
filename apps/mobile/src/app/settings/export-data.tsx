import { Ionicons } from "@expo/vector-icons";
import { exportVaultCsvFiles } from "@passluma/vault-core";
import { router } from "expo-router";
import { useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { shareExportedFile } from "../../lib/export-helpers";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function ExportDataScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { entries } = useVault();
  const [busy, setBusy] = useState(false);

  const runCsvExport = async () => {
    setBusy(true);
    try {
      const activeItems = entries
        .filter((e) => !e.item.trashedAt)
        .map((e) => e.item);
      const files = exportVaultCsvFiles(activeItems);
      const sections: string[] = [];
      for (const [name, csv] of Object.entries(files)) {
        const lines = csv.trim().split("\n");
        if (lines.length > 1) {
          sections.push(`# ${name}\n${csv.trim()}`);
        }
      }
      const payload =
        sections.length > 0 ? sections.join("\n\n") : files["credentials.csv"];
      const date = new Date().toISOString().slice(0, 10);
      await shareExportedFile(`passluma-export-${date}.csv`, payload);
    } catch (err) {
      Alert.alert(
        "CSV export failed",
        err instanceof Error ? err.message : "Could not export CSV.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleCsvExport = () => {
    Alert.alert(
      "Export unencrypted CSV?",
      "CSV files are NOT encrypted and anyone who obtains the file can read your passwords. Delete the file once you finish transferring your data.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Export CSV",
          style: "destructive",
          onPress: () => {
            void runCsvExport();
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
      <ScreenHeader title="Export data" />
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
                name="download-outline"
                size={24}
                color={theme.accentBright}
              />
            </View>
            <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
              Export data
            </Text>
            <Text style={[styles.heroBody, { color: theme.textMuted }]}>
              Move your data to another password manager, or save a copy as a
              file. To back up your vault and restore it later, use an encrypted
              PassLuma backup file.
            </Text>
          </View>
        </GroupedCard>

        <GroupedCard label="Backup or transfer your data">
          <Pressable
            accessibilityRole="button"
            disabled={busy}
            onPress={() => router.push("/tools/backup")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Export encrypted backup
            </Text>
            <Ionicons name="chevron-forward" size={18} color={theme.textMuted} />
          </Pressable>
          <CardDivider />
          <Pressable
            accessibilityRole="button"
            disabled={busy}
            onPress={handleCsvExport}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Export data to CSV
            </Text>
            {busy ? (
              <ActivityIndicator size="small" color={theme.accentBright} />
            ) : null}
          </Pressable>
        </GroupedCard>

        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          CSV files aren&apos;t encrypted, and others can read them. Back up
          your PassLuma data to an encrypted PassLuma backup file.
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
  },
  rowLabel: { fontSize: 17, fontWeight: "400", lineHeight: 22 },
  footnote: {
    fontSize: 14,
    fontWeight: "400",
    lineHeight: 20,
    paddingHorizontal: 14,
    marginTop: -8,
  },
});
