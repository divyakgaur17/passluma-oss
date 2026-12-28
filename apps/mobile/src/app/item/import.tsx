import { Ionicons } from "@expo/vector-icons";
import { parseCredentialCsv } from "@passluma/vault-core";
import { File } from "expo-file-system";
import { router } from "expo-router";
import { useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Image,
  Linking,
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
import passlumaLogo from "../../../assets/icon.png";
import { GlassSurface } from "../../components/GlassSurface";
import { restoreMobileEncryptedBackup } from "../../lib/backup-helpers";
import { safeGoBack } from "../../lib/navigation";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

type ImportStep = "choose" | "apple" | "other" | "backup";

export default function ImportDataScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { owner, upsertEntriesBatch } = useVault();
  const [step, setStep] = useState<ImportStep>("choose");
  const [busy, setBusy] = useState(false);

  // Encrypted backup passphrase modal state
  const [pendingBackupJson, setPendingBackupJson] = useState<string | null>(null);
  const [backupPassword, setBackupPassword] = useState("");
  const [backupError, setBackupError] = useState<string | null>(null);

  const badgeBg = theme.dark ? "#2A3136" : "#E8EEF2";
  const badgeIconColor = theme.dark ? "#D6DFE4" : "#243540";
  const wireframeBorder = theme.dark ? "#2F3940" : "#D3DDE3";
  const wireframeInner = theme.dark ? "#1B2125" : "#EEF3F6";

  const handleBackOrClose = () => {
    if (step === "choose") {
      safeGoBack("/(tabs)");
    } else {
      setStep("choose");
    }
  };

  const openApplePasswords = async () => {
    if (Platform.OS !== "ios") {
      Alert.alert(
        "iOS only",
        "Apple Passwords export is available on iPhone and iPad. Use PassLuma backup or CSV import below.",
      );
      return;
    }
    const candidates = ["passwords://", "App-Prefs:PASSWORDS"];
    for (const url of candidates) {
      try {
        const supported = await Linking.canOpenURL(url);
        if (supported) {
          await Linking.openURL(url);
          return;
        }
      } catch {
        // Try next candidate
      }
    }
    await Linking.openSettings().catch(() => undefined);
  };

  const importCsvText = async (csvText: string) => {
    const preview = parseCredentialCsv(csvText);
    if (preview.mappingError || preview.entries.length === 0) {
      Alert.alert(
        "Nothing to import",
        preview.mappingError ??
          "No valid login rows were found in that CSV file.",
      );
      return;
    }
    const now = Date.now();
    const iso = new Date(now).toISOString();
    const batch = preview.entries.map((row, idx) => {
      const id =
        typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `imp_${now.toString(36)}_${idx}_${Math.random().toString(36).slice(2, 8)}`;
      const isEmail = row.username.includes("@");
      return {
        id,
        revision: 1,
        createdAt: now,
        updatedAt: now,
        item: {
          schema: 1 as const,
          title: row.title || row.url || row.username || "Imported login",
          url: row.url,
          additionalUrls: row.additionalUrls,
          username: row.username,
          ...(row.email
            ? { email: row.email }
            : isEmail
              ? { email: row.username }
              : {}),
          password: row.password,
          totp: row.totp || undefined,
          notes: row.notes,
          favorite: false,
          custom: [],
          createdAt: iso,
          updatedAt: iso,
        },
      };
    });
    await upsertEntriesBatch(batch);
    const count = batch.length;
    Alert.alert(
      "Import complete",
      `Imported ${count} ${count === 1 ? "login" : "logins"} into PassLuma.`,
      [{ text: "Done", onPress: () => router.replace("/(tabs)") }],
    );
  };

  const handleBrowseFiles = async () => {
    setBusy(true);
    try {
      const picked = await File.pickFileAsync({ multipleFiles: false });
      if (picked.canceled || !picked.result) return;
      const text = await picked.result.text();
      const trimmed = text.trim();
      if (!trimmed) {
        Alert.alert("Empty file", "The selected file is empty.");
        return;
      }

      if (trimmed.startsWith("{")) {
        setPendingBackupJson(trimmed);
        setBackupPassword("");
        setBackupError(null);
        return;
      }

      await importCsvText(trimmed);
    } catch (err) {
      Alert.alert(
        "Import failed",
        err instanceof Error ? err.message : "Could not read the selected file.",
      );
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmEncryptedBackup = async () => {
    if (!pendingBackupJson || !owner || !backupPassword) return;
    setBusy(true);
    setBackupError(null);
    try {
      const { entries, itemCount } = await restoreMobileEncryptedBackup({
        owner,
        backupPassword,
        serializedBackup: pendingBackupJson,
      });
      await upsertEntriesBatch(entries);
      setPendingBackupJson(null);
      setBackupPassword("");
      Alert.alert(
        "Backup restored",
        `Imported ${itemCount} ${itemCount === 1 ? "item" : "items"} from your encrypted PassLuma backup.`,
        [{ text: "Done", onPress: () => router.replace("/(tabs)") }],
      );
    } catch (err) {
      setBackupError(
        err instanceof Error
          ? err.message
          : "Incorrect backup password or invalid PassLuma backup file.",
      );
    } finally {
      setBusy(false);
    }
  };

  const renderWireframeStep = (variant: "app" | "menu" | "choose", isApple: boolean) => (
    <View
      style={[
        styles.wireframe,
        { borderColor: wireframeBorder, backgroundColor: theme.card },
      ]}
    >
      {variant === "app" ? (
        <>
          <View style={styles.wireframeRow}>
            <Ionicons
              name={isApple ? "key" : "lock-closed"}
              size={11}
              color={isApple ? "#F5A623" : theme.textMuted}
            />
            <Text style={[styles.wireframeTiny, { color: theme.textPrimary }]}>
              {isApple ? "Passwords" : "Manager"}
            </Text>
          </View>
          <View
            style={[styles.wireframeBox, { backgroundColor: wireframeInner, borderColor: wireframeBorder }]}
          />
        </>
      ) : variant === "menu" ? (
        <View style={styles.wireframeMenuWrap}>
          <View
            style={[
              styles.wireframeDots,
              { backgroundColor: wireframeInner, borderColor: wireframeBorder },
            ]}
          >
            <Ionicons name="ellipsis-horizontal" size={12} color={theme.textMuted} />
          </View>
        </View>
      ) : (
        <View style={styles.wireframeList}>
          <View
            style={[
              styles.wireframeItemActive,
              { borderColor: wireframeBorder, backgroundColor: wireframeInner },
            ]}
          >
            <Ionicons name="checkmark-circle" size={10} color={theme.accentBright} />
            <Image
              source={passlumaLogo}
              style={styles.wireframeMiniLogo}
              resizeMode="contain"
            />
            <Text style={[styles.wireframeTiny, { color: theme.textPrimary }]}>
              PassLuma
            </Text>
          </View>
          {[0, 1].map((i) => (
            <View
              key={i}
              style={[
                styles.wireframeItemMuted,
                { borderColor: wireframeBorder },
              ]}
            >
              <Ionicons name="checkmark-circle" size={10} color={theme.accentBright} />
              <View style={[styles.wireframeBar, { backgroundColor: wireframeBorder }]} />
            </View>
          ))}
        </View>
      )}
    </View>
  );

  return (
    <SafeAreaView
      edges={["top", "bottom"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <View
        style={[
          styles.header,
          step !== "choose" && {
            borderBottomWidth: StyleSheet.hairlineWidth,
            borderBottomColor: theme.divider,
          },
        ]}
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={step === "choose" ? "Close" : "Back"}
          onPress={handleBackOrClose}
        >
          <GlassSurface
            interactive
            style={styles.navBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: 1,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons
              name={step === "choose" ? "close" : "chevron-back"}
              size={22}
              color={theme.textPrimary}
            />
          </GlassSurface>
        </Pressable>
        <View style={styles.headerSpacer} />
      </View>

      {step === "choose" ? (
        <ScrollView
          contentContainerStyle={styles.content}
          showsVerticalScrollIndicator={false}
        >
          <View style={[styles.heroIconBadge, { backgroundColor: theme.accentSoft }]}>
            <Ionicons name="share-outline" size={28} color={theme.accentBright} />
          </View>

          <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
            Where are you importing{"\n"}data from?
          </Text>

          <Pressable
            accessibilityRole="button"
            onPress={() => setStep("apple")}
            style={({ pressed }) => [
              styles.sourceCard,
              {
                backgroundColor: theme.card,
                borderColor: theme.cardBorder,
                opacity: pressed ? 0.78 : 1,
              },
            ]}
          >
            <View style={[styles.sourceIcon, { backgroundColor: badgeBg }]}>
              <Ionicons name="key-outline" size={20} color="#F5A623" />
            </View>
            <Text style={[styles.sourceTitle, { color: theme.textPrimary }]}>
              Passwords (Apple)
            </Text>
          </Pressable>

          <Pressable
            accessibilityRole="button"
            onPress={() => setStep("other")}
            style={({ pressed }) => [
              styles.sourceCard,
              {
                backgroundColor: theme.card,
                borderColor: theme.cardBorder,
                opacity: pressed ? 0.78 : 1,
              },
            ]}
          >
            <View style={[styles.sourceIcon, { backgroundColor: badgeBg }]}>
              <Ionicons name="globe-outline" size={20} color={badgeIconColor} />
            </View>
            <Text style={[styles.sourceTitle, { color: theme.textPrimary }]}>
              Other password managers
            </Text>
          </Pressable>

          <Pressable
            accessibilityRole="button"
            onPress={() => setStep("backup")}
            style={({ pressed }) => [
              styles.sourceCard,
              {
                backgroundColor: theme.card,
                borderColor: theme.cardBorder,
                opacity: pressed ? 0.78 : 1,
              },
            ]}
          >
            <View style={[styles.sourceIcon, { backgroundColor: badgeBg }]}>
              <Image
                source={passlumaLogo}
                style={styles.passlumaMini}
                resizeMode="contain"
              />
            </View>
            <Text style={[styles.sourceTitle, { color: theme.textPrimary }]}>
              PassLuma backup
            </Text>
          </Pressable>

          <View
            style={[
              styles.infoCard,
              {
                backgroundColor: theme.dark ? "#1E2428" : "#EBF1F5",
                borderColor: theme.cardBorder,
              },
            ]}
          >
            <Ionicons
              name="information-circle-outline"
              size={20}
              color={theme.textMuted}
              style={{ marginTop: 1 }}
            />
            <Text style={[styles.infoText, { color: theme.textMuted }]}>
              If your password manager only supports CSV export, you can import
              it via our browser extension or via PassLuma backup above.
            </Text>
          </View>
        </ScrollView>
      ) : null}

      {step === "apple" ? (
        <>
          <ScrollView
            contentContainerStyle={styles.content}
            showsVerticalScrollIndicator={false}
          >
            <Text style={[styles.stepHeroTitle, { color: theme.textPrimary }]}>
              Import your data from{"\n"}Passwords to PassLuma
            </Text>

            <View
              style={[
                styles.stepCard,
                { backgroundColor: theme.card, borderColor: theme.cardBorder },
              ]}
            >
              <View style={styles.stepLeft}>
                <View style={[styles.stepNum, { backgroundColor: badgeBg }]}>
                  <Text style={[styles.stepNumText, { color: theme.textPrimary }]}>
                    1
                  </Text>
                </View>
                <Text style={[styles.stepBody, { color: theme.textPrimary }]}>
                  Open the <Text style={styles.bold}>Passwords (Apple)</Text> app
                </Text>
              </View>
              {renderWireframeStep("app", true)}
            </View>

            <View
              style={[
                styles.stepCard,
                { backgroundColor: theme.card, borderColor: theme.cardBorder },
              ]}
            >
              <View style={styles.stepLeft}>
                <View style={[styles.stepNum, { backgroundColor: badgeBg }]}>
                  <Text style={[styles.stepNumText, { color: theme.textPrimary }]}>
                    2
                  </Text>
                </View>
                <Text style={[styles.stepBody, { color: theme.textPrimary }]}>
                  Tap <Text style={styles.bold}>Export Data to Another App</Text>
                </Text>
              </View>
              {renderWireframeStep("menu", true)}
            </View>

            <View
              style={[
                styles.stepCard,
                { backgroundColor: theme.card, borderColor: theme.cardBorder },
              ]}
            >
              <View style={styles.stepLeft}>
                <View style={[styles.stepNum, { backgroundColor: badgeBg }]}>
                  <Text style={[styles.stepNumText, { color: theme.textPrimary }]}>
                    3
                  </Text>
                </View>
                <Text style={[styles.stepBody, { color: theme.textPrimary }]}>
                  Choose <Text style={styles.bold}>PassLuma</Text> after
                  selecting the items to export
                </Text>
              </View>
              {renderWireframeStep("choose", true)}
            </View>
          </ScrollView>

          <View style={styles.footer}>
            <Pressable
              accessibilityRole="button"
              onPress={() => void openApplePasswords()}
              style={({ pressed }) => [
                styles.ctaBtn,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity: pressed ? 0.85 : 1,
                },
              ]}
            >
              <Text style={styles.ctaText}>Open Passwords (Apple)</Text>
              <Ionicons name="open-outline" size={18} color="#FFFFFF" />
            </Pressable>
          </View>
        </>
      ) : null}

      {step === "other" ? (
        <ScrollView
          contentContainerStyle={styles.content}
          showsVerticalScrollIndicator={false}
        >
          <Text style={[styles.stepHeroTitle, { color: theme.textPrimary }]}>
            Import your data from any{"\n"}password manager to{"\n"}PassLuma
          </Text>

          <View
            style={[
              styles.stepCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <View style={styles.stepLeft}>
              <View style={[styles.stepNum, { backgroundColor: badgeBg }]}>
                <Text style={[styles.stepNumText, { color: theme.textPrimary }]}>
                  1
                </Text>
              </View>
              <Text style={[styles.stepBody, { color: theme.textPrimary }]}>
                Open current Password Manager
              </Text>
            </View>
            {renderWireframeStep("app", false)}
          </View>

          <View
            style={[
              styles.stepCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <View style={styles.stepLeft}>
              <View style={[styles.stepNum, { backgroundColor: badgeBg }]}>
                <Text style={[styles.stepNumText, { color: theme.textPrimary }]}>
                  2
                </Text>
              </View>
              <Text style={[styles.stepBody, { color: theme.textPrimary }]}>
                Export your passwords
              </Text>
              <Pressable
                accessibilityRole="button"
                onPress={() => setStep("backup")}
                style={styles.inlineLink}
              >
                <Text style={[styles.linkText, { color: theme.accentBright }]}>
                  Get export instructions
                </Text>
                <Ionicons
                  name="open-outline"
                  size={15}
                  color={theme.accentBright}
                />
              </Pressable>
            </View>
            {renderWireframeStep("menu", false)}
          </View>

          <View
            style={[
              styles.stepCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <View style={styles.stepLeft}>
              <View style={[styles.stepNum, { backgroundColor: badgeBg }]}>
                <Text style={[styles.stepNumText, { color: theme.textPrimary }]}>
                  3
                </Text>
              </View>
              <Text style={[styles.stepBody, { color: theme.textPrimary }]}>
                Choose <Text style={styles.bold}>PassLuma</Text> after selecting
                the items to export
              </Text>
            </View>
            {renderWireframeStep("choose", false)}
          </View>

          <Text style={[styles.footnote, { color: theme.textMuted }]}>
            To automatically import, your current password manager must support
            the FIDO Credential Exchange Standard.
          </Text>
        </ScrollView>
      ) : null}

      {step === "backup" ? (
        <>
          <ScrollView
            contentContainerStyle={styles.content}
            showsVerticalScrollIndicator={false}
          >
            <View style={[styles.heroIconBadge, { backgroundColor: theme.accentSoft }]}>
              <Ionicons name="share-outline" size={28} color={theme.accentBright} />
            </View>

            <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
              Import from a PassLuma{"\n"}backup file
            </Text>

            <Text style={[styles.backupSub, { color: theme.textMuted }]}>
              Make sure your PassLuma backup (.json) or CSV file is saved on
              your device, so you can upload it.
            </Text>

            <Pressable
              accessibilityRole="button"
              onPress={() =>
                Alert.alert(
                  "Supported backup files",
                  "PassLuma supports encrypted PassLuma backups (.json) as well as CSV exports from Dashlane, Chrome, Apple Passwords, Bitwarden, 1Password, and LastPass.",
                )
              }
              style={styles.inlineLink}
            >
              <Text style={[styles.linkText, { color: theme.accentBright }]}>
                Learn more about backup files
              </Text>
              <Ionicons
                name="open-outline"
                size={15}
                color={theme.accentBright}
              />
            </Pressable>
          </ScrollView>

          <View style={styles.footer}>
            <Pressable
              accessibilityRole="button"
              disabled={busy}
              onPress={() => void handleBrowseFiles()}
              style={({ pressed }) => [
                styles.ctaBtn,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity: busy || pressed ? 0.8 : 1,
                },
              ]}
            >
              {busy ? (
                <ActivityIndicator color="#FFFFFF" />
              ) : (
                <Text style={styles.ctaText}>Browse files</Text>
              )}
            </Pressable>
          </View>
        </>
      ) : null}

      <Modal
        visible={pendingBackupJson !== null}
        transparent
        animationType="fade"
        onRequestClose={() => setPendingBackupJson(null)}
      >
        <View style={styles.modalBackdrop}>
          <View
            style={[
              styles.modalCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text style={[styles.modalTitle, { color: theme.textPrimary }]}>
              Enter backup password
            </Text>
            <Text style={[styles.modalSub, { color: theme.textMuted }]}>
              Enter the password you used when exporting this encrypted PassLuma
              backup.
            </Text>
            <TextInput
              autoFocus
              secureTextEntry
              autoCapitalize="none"
              autoCorrect={false}
              placeholder="Backup password"
              placeholderTextColor={theme.textMuted}
              value={backupPassword}
              onChangeText={setBackupPassword}
              style={[
                styles.modalInput,
                {
                  color: theme.textPrimary,
                  borderColor: theme.cardBorder,
                  backgroundColor: theme.canvas,
                },
              ]}
            />
            {backupError ? (
              <Text style={[styles.modalError, { color: theme.danger }]}>
                {backupError}
              </Text>
            ) : null}
            <View style={styles.modalActions}>
              <Pressable
                accessibilityRole="button"
                onPress={() => setPendingBackupJson(null)}
                style={styles.modalCancelBtn}
              >
                <Text style={{ color: theme.textMuted, fontWeight: "600" }}>
                  Cancel
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={busy || !backupPassword}
                onPress={() => void handleConfirmEncryptedBackup()}
                style={[
                  styles.modalConfirmBtn,
                  {
                    backgroundColor: theme.accentPrimary,
                    opacity: busy || !backupPassword ? 0.5 : 1,
                  },
                ]}
              >
                {busy ? (
                  <ActivityIndicator size="small" color="#FFFFFF" />
                ) : (
                  <Text style={{ color: "#FFFFFF", fontWeight: "600" }}>
                    Import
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
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingTop: 8,
    paddingBottom: 10,
  },
  navBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  headerSpacer: { width: 40 },
  content: {
    paddingHorizontal: 16,
    paddingTop: 12,
    paddingBottom: 28,
  },
  heroIconBadge: {
    width: 68,
    height: 68,
    borderRadius: 20,
    borderCurve: "continuous",
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 20,
  },
  heroTitle: {
    fontSize: 30,
    fontWeight: "700",
    lineHeight: 36,
    letterSpacing: -0.4,
    marginBottom: 22,
  },
  stepHeroTitle: {
    fontSize: 28,
    fontWeight: "700",
    lineHeight: 34,
    letterSpacing: -0.4,
    marginBottom: 20,
  },
  sourceCard: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 14,
    borderRadius: 16,
    borderCurve: "continuous",
    borderWidth: StyleSheet.hairlineWidth,
    marginBottom: 12,
    gap: 14,
  },
  sourceIcon: {
    width: 40,
    height: 40,
    borderRadius: 12,
    borderCurve: "continuous",
    alignItems: "center",
    justifyContent: "center",
  },
  passlumaMini: {
    width: 24,
    height: 24,
    borderRadius: 6,
  },
  sourceTitle: {
    fontSize: 16,
    fontWeight: "500",
  },
  infoCard: {
    flexDirection: "row",
    alignItems: "flex-start",
    paddingHorizontal: 14,
    paddingVertical: 14,
    borderRadius: 16,
    borderCurve: "continuous",
    borderWidth: StyleSheet.hairlineWidth,
    marginTop: 4,
    gap: 10,
  },
  infoText: {
    flex: 1,
    fontSize: 14,
    lineHeight: 20,
  },
  stepCard: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    padding: 16,
    borderRadius: 20,
    borderCurve: "continuous",
    borderWidth: StyleSheet.hairlineWidth,
    marginBottom: 14,
    gap: 12,
  },
  stepLeft: {
    flex: 1,
    gap: 12,
  },
  stepNum: {
    width: 36,
    height: 36,
    borderRadius: 11,
    borderCurve: "continuous",
    alignItems: "center",
    justifyContent: "center",
  },
  stepNumText: {
    fontSize: 16,
    fontWeight: "600",
  },
  stepBody: {
    fontSize: 15,
    lineHeight: 21,
  },
  bold: {
    fontWeight: "700",
  },
  inlineLink: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    marginTop: 4,
  },
  linkText: {
    fontSize: 15,
    fontWeight: "500",
  },
  wireframe: {
    width: 96,
    height: 86,
    borderTopLeftRadius: 16,
    borderTopRightRadius: 16,
    borderWidth: 1,
    borderBottomWidth: 1,
    padding: 8,
    justifyContent: "space-between",
  },
  wireframeRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 4,
  },
  wireframeTiny: {
    fontSize: 9,
    fontWeight: "600",
  },
  wireframeBox: {
    height: 46,
    borderRadius: 8,
    borderWidth: 1,
  },
  wireframeMenuWrap: {
    flex: 1,
    alignItems: "flex-end",
    justifyContent: "flex-start",
    paddingTop: 4,
  },
  wireframeDots: {
    width: 24,
    height: 24,
    borderRadius: 12,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  wireframeList: {
    gap: 5,
    justifyContent: "center",
    flex: 1,
  },
  wireframeItemActive: {
    flexDirection: "row",
    alignItems: "center",
    gap: 4,
    paddingHorizontal: 5,
    paddingVertical: 4,
    borderRadius: 6,
    borderWidth: 1,
  },
  wireframeMiniLogo: {
    width: 10,
    height: 10,
    borderRadius: 3,
  },
  wireframeItemMuted: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    paddingHorizontal: 5,
    paddingVertical: 4,
    borderRadius: 6,
    borderWidth: 1,
  },
  wireframeBar: {
    flex: 1,
    height: 5,
    borderRadius: 3,
  },
  footnote: {
    fontSize: 13,
    lineHeight: 19,
    marginTop: 4,
    paddingHorizontal: 4,
  },
  backupSub: {
    fontSize: 15,
    lineHeight: 22,
    marginBottom: 16,
  },
  footer: {
    paddingHorizontal: 16,
    paddingTop: 8,
    paddingBottom: 14,
  },
  ctaBtn: {
    height: 52,
    borderRadius: 999,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 8,
  },
  ctaText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
  modalBackdrop: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.55)",
    justifyContent: "center",
    paddingHorizontal: 24,
  },
  modalCard: {
    borderRadius: 18,
    borderWidth: 1,
    padding: 20,
    gap: 12,
  },
  modalTitle: {
    fontSize: 18,
    fontWeight: "700",
  },
  modalSub: {
    fontSize: 14,
    lineHeight: 20,
  },
  modalInput: {
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 12,
    fontSize: 16,
  },
  modalError: {
    fontSize: 13,
  },
  modalActions: {
    flexDirection: "row",
    justifyContent: "flex-end",
    gap: 12,
    marginTop: 4,
  },
  modalCancelBtn: {
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  modalConfirmBtn: {
    paddingHorizontal: 20,
    paddingVertical: 10,
    borderRadius: 999,
  },
});
