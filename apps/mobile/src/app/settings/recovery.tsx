import { Ionicons } from "@expo/vector-icons";
import { useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Linking,
  Modal,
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
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { copySensitiveToClipboard } from "../../lib/clipboard";
import {
  buildRecoveryKeyPdf,
  shareExportedFile,
} from "../../lib/export-helpers";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function RecoveryKeyScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { email, rotateRecoveryKey, vaultMeta } = useVault();
  const [generatedKey, setGeneratedKey] = useState<string | null>(null);
  const [promptOpen, setPromptOpen] = useState(false);
  const [masterPassword, setMasterPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [savingPdf, setSavingPdf] = useState(false);

  const hasRecovery = Boolean(vaultMeta?.recoveryEnvelope || generatedKey);

  const handleGenerateOrRotate = async () => {
    if (!masterPassword) {
      Alert.alert("Required", "Enter your Master Password to continue.");
      return;
    }
    setBusy(true);
    try {
      const formatted = await rotateRecoveryKey(masterPassword);
      setMasterPassword("");
      setPromptOpen(false);
      setGeneratedKey(formatted);
    } catch (err) {
      Alert.alert(
        "Could not generate key",
        err instanceof Error
          ? err.message
          : "Check your Master Password and internet connection.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleToggle = (next: boolean) => {
    if (next) {
      setMasterPassword("");
      setPromptOpen(true);
    } else {
      Alert.alert(
        "Rotate Recovery Key?",
        "Your Recovery Key protects your vault if you forget your Master Password. You can generate a fresh key at any time to replace the previous one.",
        [
          { text: "Keep enabled", style: "cancel" },
          {
            text: "Generate new key",
            onPress: () => {
              setMasterPassword("");
              setPromptOpen(true);
            },
          },
        ],
      );
    }
  };

  const handleSavePdf = async () => {
    if (!generatedKey) {
      Alert.alert(
        "Generate a fresh Recovery Key",
        "For zero-knowledge security, PassLuma does not store your existing Recovery Key in plaintext. Generate a new Recovery Key now to save a printable PDF.",
        [
          { text: "Cancel", style: "cancel" },
          {
            text: "Generate & save PDF",
            onPress: () => {
              setMasterPassword("");
              setPromptOpen(true);
            },
          },
        ],
      );
      return;
    }
    setSavingPdf(true);
    try {
      const pdfBytes = buildRecoveryKeyPdf(
        email ?? "PassLuma Account",
        generatedKey,
      );
      const date = new Date().toISOString().slice(0, 10);
      await shareExportedFile(`passluma-recovery-key-${date}.pdf`, pdfBytes);
    } catch (err) {
      Alert.alert(
        "Save PDF failed",
        err instanceof Error ? err.message : "Could not export PDF.",
      );
    } finally {
      setSavingPdf(false);
    }
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Recovery key" />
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
                name="key-outline"
                size={28}
                color={theme.accentBright}
              />
            </View>
            <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
              Recovery key
            </Text>
            <Text style={[styles.heroBody, { color: theme.textMuted }]}>
              Your recovery key is a spare key to your vault. Use this key to
              regain access if you lose your device or are locked out of your
              account.
            </Text>
            <Pressable
              accessibilityRole="link"
              onPress={() => void Linking.openURL("https://passluma.com/security")}
              style={({ pressed }) => [
                styles.learnMore,
                pressed && { opacity: 0.7 },
              ]}
            >
              <Text
                style={[styles.learnMoreText, { color: theme.accentBright }]}
              >
                Learn more
              </Text>
              <Ionicons
                name="open-outline"
                size={16}
                color={theme.accentBright}
              />
            </Pressable>
          </View>
        </GroupedCard>

        <GroupedCard>
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Recovery key
            </Text>
            <Switch
              trackColor={{
                false: theme.dark ? "#3A3F45" : "#D2D7DC",
                true: theme.accentPrimary,
              }}
              value={hasRecovery}
              onValueChange={handleToggle}
            />
          </View>
          <CardDivider />
          <Pressable
            accessibilityRole="button"
            disabled={savingPdf}
            onPress={() => void handleSavePdf()}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Save PDF
            </Text>
            {savingPdf ? (
              <ActivityIndicator size="small" color={theme.accentBright} />
            ) : null}
          </Pressable>
        </GroupedCard>

        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          Your recovery key lets you access your vault if you forget your Master
          Password.
        </Text>

        {generatedKey ? (
          <GroupedCard label="New recovery key (save now)">
            <View style={styles.keyWrap}>
              <Text
                selectable
                style={[styles.keyText, { color: theme.textPrimary }]}
              >
                {generatedKey}
              </Text>
              <View style={styles.keyActions}>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => {
                    void copySensitiveToClipboard(generatedKey);
                    Alert.alert("Copied", "Recovery key copied to clipboard.");
                  }}
                  style={[
                    styles.keyBtn,
                    { backgroundColor: theme.accentSoft },
                  ]}
                >
                  <Ionicons
                    name="copy-outline"
                    size={16}
                    color={theme.accentBright}
                  />
                  <Text
                    style={[styles.keyBtnText, { color: theme.accentBright }]}
                  >
                    Copy key
                  </Text>
                </Pressable>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => void handleSavePdf()}
                  style={[
                    styles.keyBtn,
                    { backgroundColor: theme.accentPrimary },
                  ]}
                >
                  <Ionicons name="document-outline" size={16} color="#FFFFFF" />
                  <Text style={[styles.keyBtnText, { color: "#FFFFFF" }]}>
                    Save PDF
                  </Text>
                </Pressable>
              </View>
            </View>
          </GroupedCard>
        ) : null}
      </ScrollView>

      <Modal
        visible={promptOpen}
        transparent
        animationType="fade"
        onRequestClose={() => setPromptOpen(false)}
      >
        <View style={styles.modalBackdrop}>
          <View
            style={[
              styles.modalCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text style={[styles.modalTitle, { color: theme.textPrimary }]}>
              {hasRecovery ? "Generate new recovery key" : "Enable recovery key"}
            </Text>
            <Text style={[styles.modalSub, { color: theme.textMuted }]}>
              Confirm your Master Password to wrap a new 256-bit Recovery Key
              and sync it to PassLuma.
            </Text>
            <TextInput
              autoFocus
              secureTextEntry
              autoCapitalize="none"
              autoCorrect={false}
              placeholder="Master Password"
              placeholderTextColor={theme.textMuted}
              style={[
                styles.modalInput,
                {
                  backgroundColor: theme.canvas,
                  borderColor: theme.cardBorder,
                  color: theme.textPrimary,
                },
              ]}
              value={masterPassword}
              onChangeText={setMasterPassword}
            />
            <View style={styles.modalActions}>
              <Pressable
                accessibilityRole="button"
                disabled={busy}
                onPress={() => setPromptOpen(false)}
                style={[
                  styles.modalBtn,
                  {
                    backgroundColor: theme.canvas,
                    borderColor: theme.cardBorder,
                    borderWidth: 1,
                  },
                ]}
              >
                <Text style={{ color: theme.textPrimary, fontWeight: "600" }}>
                  Cancel
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={busy}
                onPress={() => void handleGenerateOrRotate()}
                style={[
                  styles.modalBtn,
                  { backgroundColor: theme.accentPrimary },
                ]}
              >
                {busy ? (
                  <ActivityIndicator size="small" color="#FFFFFF" />
                ) : (
                  <Text style={{ color: "#FFFFFF", fontWeight: "600" }}>
                    Generate
                  </Text>
                )}
              </Pressable>
            </View>
          </View>
        </View>
      </Modal>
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
  heroBody: {
    fontSize: 16,
    fontWeight: "400",
    lineHeight: 23,
    marginBottom: 14,
  },
  learnMore: { flexDirection: "row", alignItems: "center", gap: 6 },
  learnMoreText: { fontSize: 16, fontWeight: "400" },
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
    marginBottom: 20,
  },
  keyWrap: { padding: 16, gap: 12 },
  keyText: { fontSize: 14, fontWeight: "700", letterSpacing: 1 },
  keyActions: { flexDirection: "row", gap: 10 },
  keyBtn: {
    flex: 1,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 6,
    height: 42,
    borderRadius: 10,
  },
  keyBtnText: { fontSize: 14, fontWeight: "600" },
  modalBackdrop: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.55)",
    justifyContent: "center",
    padding: 20,
  },
  modalCard: {
    borderRadius: 18,
    borderWidth: 1,
    padding: 18,
  },
  modalTitle: { fontSize: 18, fontWeight: "700", marginBottom: 8 },
  modalSub: { fontSize: 13, lineHeight: 18, marginBottom: 14 },
  modalInput: {
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
    fontSize: 15,
    marginBottom: 14,
  },
  modalActions: {
    flexDirection: "row",
    justifyContent: "flex-end",
    gap: 10,
  },
  modalBtn: {
    paddingHorizontal: 18,
    paddingVertical: 11,
    borderRadius: 12,
    minWidth: 90,
    alignItems: "center",
  },
});
