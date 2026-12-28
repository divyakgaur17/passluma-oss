import { Ionicons } from "@expo/vector-icons";
import { validateMasterPasswordStrength } from "@passluma/vault-core";
import { router } from "expo-router";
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
import { GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function ChangeMasterPasswordScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { changeMasterPassword } = useVault();
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [busy, setBusy] = useState(false);

  const handleSave = async () => {
    if (!currentPassword) {
      Alert.alert("Required", "Enter your current Master Password.");
      return;
    }
    const check = validateMasterPasswordStrength(newPassword);
    if (!check.ok) {
      Alert.alert("Password too weak", check.message);
      return;
    }
    if (newPassword !== confirmPassword) {
      Alert.alert("Mismatch", "New Master Passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await changeMasterPassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setConfirmPassword("");
      Alert.alert(
        "Master Password updated",
        "Your vault key envelope has been re-wrapped and synced to PassLuma.",
        [{ text: "OK", onPress: () => router.back() }],
      );
    } catch (err) {
      Alert.alert(
        "Update failed",
        err instanceof Error
          ? err.message
          : "Check your current Master Password and internet connection.",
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
      <ScreenHeader title="Change Master Password" />
      <ScrollView
        contentContainerStyle={styles.content}
        keyboardShouldPersistTaps="handled"
        showsVerticalScrollIndicator={false}
      >
        <GroupedCard>
          <View style={styles.hero}>
            <View
              style={[styles.heroIcon, { backgroundColor: theme.accentSoft }]}
            >
              <Ionicons
                name="shield-checkmark-outline"
                size={24}
                color={theme.accentBright}
              />
            </View>
            <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
              Change Master Password
            </Text>
            <Text style={[styles.heroBody, { color: theme.textMuted }]}>
              Re-wraps your cloud vault key envelope with Argon2id (64 MiB). Your
              encrypted vault records stay intact.
            </Text>
          </View>
        </GroupedCard>

        <GroupedCard>
          <View style={styles.form}>
            <TextInput
              secureTextEntry
              autoCapitalize="none"
              autoCorrect={false}
              placeholder="Current Master Password"
              placeholderTextColor={theme.textMuted}
              style={[
                styles.input,
                { color: theme.textPrimary, borderColor: theme.cardBorder },
              ]}
              value={currentPassword}
              onChangeText={setCurrentPassword}
            />
            <TextInput
              secureTextEntry
              autoCapitalize="none"
              autoCorrect={false}
              placeholder="New Master Password"
              placeholderTextColor={theme.textMuted}
              style={[
                styles.input,
                { color: theme.textPrimary, borderColor: theme.cardBorder },
              ]}
              value={newPassword}
              onChangeText={setNewPassword}
            />
            <TextInput
              secureTextEntry
              autoCapitalize="none"
              autoCorrect={false}
              placeholder="Confirm new Master Password"
              placeholderTextColor={theme.textMuted}
              style={[
                styles.input,
                { color: theme.textPrimary, borderColor: theme.cardBorder },
              ]}
              value={confirmPassword}
              onChangeText={setConfirmPassword}
            />
            <Pressable
              accessibilityRole="button"
              disabled={busy}
              onPress={() => void handleSave()}
              style={[
                styles.primaryBtn,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity: busy ? 0.6 : 1,
                },
              ]}
            >
              {busy ? (
                <ActivityIndicator color="#FFFFFF" />
              ) : (
                <Text style={styles.primaryBtnText}>
                  Update Master Password
                </Text>
              )}
            </Pressable>
          </View>
        </GroupedCard>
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
  form: { padding: 18, gap: 12 },
  input: {
    borderWidth: StyleSheet.hairlineWidth,
    borderRadius: 14,
    paddingHorizontal: 14,
    paddingVertical: 13,
    fontSize: 16,
  },
  primaryBtn: {
    height: 50,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    marginTop: 4,
  },
  primaryBtnText: { color: "#FFFFFF", fontSize: 16, fontWeight: "600" },
});
