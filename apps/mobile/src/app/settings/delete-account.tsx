import { router } from "expo-router";
import { useState } from "react";
import {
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
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function DeleteAccountScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { email, apiClient, handleDeviceRevoked } = useVault();
  const [confirmEmail, setConfirmEmail] = useState("");
  const [totpCode, setTotpCode] = useState("");

  const matches =
    email !== null &&
    confirmEmail.trim().toLowerCase() === email.trim().toLowerCase();

  const handleDelete = () => {
    if (!matches) return;
    Alert.alert(
      "Permanently delete account?",
      "All synced vault items across all key versions will be scheduled for permanent deletion and this device will be wiped immediately.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete account",
          style: "destructive",
          onPress: () => {
            void (async () => {
              try {
                if (apiClient) {
                  const idemKey =
                    typeof crypto.randomUUID === "function"
                      ? crypto.randomUUID()
                      : `del_${Date.now().toString(36)}`;
                  await apiClient.deleteAccount(
                    idemKey,
                    totpCode.trim() || undefined,
                  );
                }
                await handleDeviceRevoked();
                router.replace("/");
              } catch (err) {
                Alert.alert(
                  "Deletion failed",
                  err instanceof Error
                    ? err.message
                    : "Could not delete account. Re-authenticate and try again.",
                );
              }
            })();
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
      <ScreenHeader title="Delete account" />
      <ScrollView contentContainerStyle={styles.content}>
        <GroupedCard label="Danger zone">
          <View style={styles.field}>
            <Text style={[styles.hint, { color: theme.textMuted }]}>
              Export an encrypted backup before deleting. Once confirmed,
              PassLuma blocks all protected operations and purges this device.
            </Text>
          </View>
          <CardDivider />
          <View style={styles.field}>
            <TextInput
              autoCapitalize="none"
              keyboardType="email-address"
              placeholder={`Type ${email ?? "your email"} to confirm`}
              placeholderTextColor={theme.textMuted}
              style={[styles.input, { color: theme.textPrimary }]}
              value={confirmEmail}
              onChangeText={setConfirmEmail}
            />
          </View>
          <CardDivider />
          <View style={styles.field}>
            <TextInput
              keyboardType="number-pad"
              maxLength={6}
              placeholder="2FA code (if enrolled)"
              placeholderTextColor={theme.textMuted}
              style={[styles.input, { color: theme.textPrimary }]}
              value={totpCode}
              onChangeText={setTotpCode}
            />
          </View>
        </GroupedCard>

        <Pressable
          accessibilityRole="button"
          disabled={!matches}
          onPress={handleDelete}
          style={[
            styles.deleteBtn,
            { backgroundColor: theme.danger, opacity: matches ? 1 : 0.4 },
          ]}
        >
          <Text style={styles.deleteBtnText}>Delete my account</Text>
        </Pressable>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 44 },
  field: { paddingHorizontal: 18, paddingVertical: 15 },
  hint: { fontSize: 15, fontWeight: "400", lineHeight: 22 },
  input: { fontSize: 17, paddingVertical: 4 },
  deleteBtn: {
    height: 52,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    marginTop: 8,
  },
  deleteBtnText: { color: "#FFFFFF", fontSize: 16, fontWeight: "600" },
});
