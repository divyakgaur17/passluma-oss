import { useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import {
  createMobileEncryptedBackup,
  restoreMobileEncryptedBackup,
} from "../../lib/backup-helpers";
import { copySensitiveToClipboard } from "../../lib/clipboard";
import { shareExportedFile } from "../../lib/export-helpers";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function EncryptedBackupScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { entries, owner, vaultMeta, upsertEntry } = useVault();
  const activeOwner = owner ?? {
    issuer: "https://passluma.local",
    subject: "local-session",
  };
  const activeVaultId = vaultMeta?.vaultId ?? "vault_local_mobile";
  const activeKeyVersion = vaultMeta?.keyVersion ?? 1;
  const [exportPassword, setExportPassword] = useState("");
  const [importPassword, setImportPassword] = useState("");
  const [importJson, setImportJson] = useState("");
  const [busy, setBusy] = useState(false);

  const handleExport = async () => {
    setBusy(true);
    try {
      const serialized = await createMobileEncryptedBackup({
        owner: activeOwner,
        vaultId: activeVaultId,
        keyVersion: activeKeyVersion,
        backupPassword: exportPassword,
        entries,
      });
      const date = new Date().toISOString().slice(0, 10);
      await shareExportedFile(`passluma-backup-${date}.json`, serialized);
      setExportPassword("");
    } catch (err) {
      Alert.alert(
        "Export failed",
        err instanceof Error ? err.message : "Could not encrypt backup.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleCopyExport = async () => {
    setBusy(true);
    try {
      const serialized = await createMobileEncryptedBackup({
        owner: activeOwner,
        vaultId: activeVaultId,
        keyVersion: activeKeyVersion,
        backupPassword: exportPassword,
        entries,
      });
      await copySensitiveToClipboard(serialized, 60_000);
      setExportPassword("");
      Alert.alert("Copied", "Encrypted backup JSON copied (auto-clears in 60s).");
    } catch (err) {
      Alert.alert(
        "Export failed",
        err instanceof Error ? err.message : "Could not encrypt backup.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleImport = async () => {
    setBusy(true);
    try {
      const { entries: restored, itemCount } =
        await restoreMobileEncryptedBackup({
          owner: activeOwner,
          backupPassword: importPassword,
          serializedBackup: importJson.trim(),
        });
      for (const entry of restored) {
        await upsertEntry(entry);
      }
      setImportPassword("");
      setImportJson("");
      Alert.alert("Backup restored", `Imported ${itemCount} items into your vault.`);
    } catch (err) {
      Alert.alert(
        "Import failed",
        err instanceof Error ? err.message : "Invalid password or corrupted backup.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Encrypted backup" />
      <ScrollView contentContainerStyle={styles.content}>
        {busy ? (
          <View style={styles.busy}>
            <ActivityIndicator color={theme.accentBright} />
            <Text style={{ color: theme.textMuted, marginTop: 8 }}>
              Running Argon2id + AES-256-GCM...
            </Text>
          </View>
        ) : null}

        <GroupedCard label="Export encrypted backup">
          <View style={styles.field}>
            <Text style={[styles.hint, { color: theme.textMuted }]}>
              AES-256-GCM + Argon2id v19 with manifest digest (max 10 MiB /
              10,000 items). Requires password score 3/4+.
            </Text>
          </View>
          <CardDivider />
          <View style={styles.field}>
            <TextInput
              autoCapitalize="none"
              placeholder="Backup encryption password"
              placeholderTextColor={theme.textMuted}
              secureTextEntry
              style={[styles.input, { color: theme.textPrimary }]}
              value={exportPassword}
              onChangeText={setExportPassword}
            />
          </View>
          <CardDivider />
          <View style={styles.btnRow}>
            <Pressable
              accessibilityRole="button"
              disabled={busy || exportPassword.length === 0}
              onPress={() => void handleExport()}
              style={[styles.halfBtn, { opacity: exportPassword ? 1 : 0.4 }]}
            >
              <Text style={{ color: theme.accentBright, fontWeight: "700" }}>
                Share file
              </Text>
            </Pressable>
            <Pressable
              accessibilityRole="button"
              disabled={busy || exportPassword.length === 0}
              onPress={() => void handleCopyExport()}
              style={[styles.halfBtn, { opacity: exportPassword ? 1 : 0.4 }]}
            >
              <Text style={{ color: theme.accentBright, fontWeight: "700" }}>
                Copy JSON
              </Text>
            </Pressable>
          </View>
        </GroupedCard>

        <GroupedCard label="Restore from backup">
          <View style={styles.field}>
            <TextInput
              multiline
              placeholder="Paste encrypted backup JSON"
              placeholderTextColor={theme.textMuted}
              style={[styles.jsonInput, { color: theme.textPrimary }]}
              value={importJson}
              onChangeText={setImportJson}
            />
          </View>
          <CardDivider />
          <View style={styles.field}>
            <TextInput
              autoCapitalize="none"
              placeholder="Backup password"
              placeholderTextColor={theme.textMuted}
              secureTextEntry
              style={[styles.input, { color: theme.textPrimary }]}
              value={importPassword}
              onChangeText={setImportPassword}
            />
          </View>
          <CardDivider />
          <Pressable
            accessibilityRole="button"
            disabled={busy || !importJson.trim() || !importPassword}
            onPress={() => void handleImport()}
            style={[
              styles.actionRow,
              { opacity: importJson.trim() && importPassword ? 1 : 0.4 },
            ]}
          >
            <Text style={{ color: theme.accentBright, fontWeight: "700" }}>
              Decrypt & restore
            </Text>
          </Pressable>
        </GroupedCard>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 40 },
  busy: { alignItems: "center", paddingVertical: 16 },
  field: { paddingHorizontal: 16, paddingVertical: 12 },
  hint: { fontSize: 13, lineHeight: 19 },
  input: { fontSize: 15, paddingVertical: 4 },
  jsonInput: { fontSize: 13, minHeight: 80, textAlignVertical: "top" },
  btnRow: { flexDirection: "row" },
  halfBtn: { flex: 1, padding: 16, alignItems: "center" },
  actionRow: { padding: 16, alignItems: "center" },
});
