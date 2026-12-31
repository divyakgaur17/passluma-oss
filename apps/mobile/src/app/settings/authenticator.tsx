import { Ionicons } from "@expo/vector-icons";
import { useEffect, useState } from "react";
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
import { copySensitiveToClipboard } from "../../lib/clipboard";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function AuthenticatorSettingsScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { apiClient } = useVault();
  const [enrolled, setEnrolled] = useState(false);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [secret, setSecret] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!apiClient) {
      setLoadingStatus(false);
      return;
    }
    let active = true;
    setLoadingStatus(true);
    void apiClient
      .listDevices()
      .then((res) => {
        if (active) {
          setEnrolled(res.authenticatorState === "enrolled");
        }
      })
      .catch(() => {
        // Keep default disabled state if status lookup fails offline.
      })
      .finally(() => {
        if (active) setLoadingStatus(false);
      });
    return () => {
      active = false;
    };
  }, [apiClient]);

  const startEnroll = async () => {
    if (!apiClient || busy) return;
    setBusy(true);
    try {
      const res = await apiClient.enrollAuthenticator();
      setSecret(res.secret);
      setCode("");
    } catch (err) {
      Alert.alert(
        "Enrollment failed",
        err instanceof Error ? err.message : "Could not start 2FA setup.",
      );
    } finally {
      setBusy(false);
    }
  };

  const confirmEnroll = async () => {
    if (!apiClient || busy || !/^\d{6}$/.test(code.trim())) {
      Alert.alert("Invalid code", "Enter the 6-digit code from your authenticator app.");
      return;
    }
    setBusy(true);
    try {
      await apiClient.confirmAuthenticator(code.trim());
      setEnrolled(true);
      setSecret(null);
      setCode("");
      Alert.alert("2FA enabled", "Two-factor authentication is now active on this account.");
    } catch (err) {
      Alert.alert(
        "Confirmation failed",
        err instanceof Error ? err.message : "Invalid code.",
      );
    } finally {
      setBusy(false);
    }
  };

  const disable2fa = async () => {
    if (!apiClient || busy || !/^\d{6}$/.test(code.trim())) {
      Alert.alert("Fresh code required", "Enter a fresh 6-digit code to disable 2FA.");
      return;
    }
    setBusy(true);
    try {
      const idemKey =
        typeof crypto.randomUUID === "function"
          ? crypto.randomUUID()
          : `dis2fa_${Date.now().toString(36)}`;
      await apiClient.disableAuthenticator(code.trim(), idemKey);
      setEnrolled(false);
      setCode("");
      Alert.alert("2FA disabled", "Two-factor authentication has been removed.");
    } catch (err) {
      Alert.alert(
        "Disable failed",
        err instanceof Error ? err.message : "Invalid code.",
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
      <ScreenHeader title="Two-factor auth" />
      <ScrollView contentContainerStyle={styles.content}>
        <GroupedCard label="Status">
          <View style={styles.row}>
            <Text style={[styles.label, { color: theme.textPrimary }]}>
              Authenticator app (TOTP)
            </Text>
            <Text
              style={{
                color: enrolled ? "#5CC98B" : theme.textMuted,
                fontWeight: "600",
              }}
            >
              {loadingStatus ? "Checking…" : enrolled ? "Enrolled" : "Disabled"}
            </Text>
          </View>
        </GroupedCard>

        {!loadingStatus && !enrolled && !secret ? (
          <Pressable
            accessibilityRole="button"
            onPress={() => void startEnroll()}
            style={[styles.primaryBtn, { backgroundColor: theme.accentPrimary }]}
          >
            <Text style={styles.primaryBtnText}>Set up authenticator</Text>
          </Pressable>
        ) : null}

        {secret ? (
          <GroupedCard label="Add secret key to authenticator">
            <View style={styles.row}>
              <Text style={[styles.secret, { color: theme.textPrimary }]}>
                {secret}
              </Text>
              <Pressable
                accessibilityRole="button"
                onPress={() =>
                  void copySensitiveToClipboard(secret, 60_000).then(() =>
                    Alert.alert("Copied", "Setup key copied (auto-clears in 60s)."),
                  )
                }
              >
                <Ionicons
                  name="copy-outline"
                  size={20}
                  color={theme.accentBright}
                />
              </Pressable>
            </View>
            <CardDivider />
            <View style={styles.field}>
              <TextInput
                keyboardType="number-pad"
                maxLength={6}
                placeholder="Enter 6-digit code to confirm"
                placeholderTextColor={theme.textMuted}
                style={[styles.input, { color: theme.textPrimary }]}
                value={code}
                onChangeText={setCode}
              />
            </View>
            <CardDivider />
            <Pressable
              accessibilityRole="button"
              onPress={() => void confirmEnroll()}
              style={styles.actionRow}
            >
              <Text style={{ color: theme.accentBright, fontWeight: "700" }}>
                Confirm enrollment
              </Text>
            </Pressable>
          </GroupedCard>
        ) : null}

        {enrolled ? (
          <GroupedCard label="Disable 2FA">
            <View style={styles.field}>
              <TextInput
                keyboardType="number-pad"
                maxLength={6}
                placeholder="Enter fresh 6-digit TOTP code"
                placeholderTextColor={theme.textMuted}
                style={[styles.input, { color: theme.textPrimary }]}
                value={code}
                onChangeText={setCode}
              />
            </View>
            <CardDivider />
            <Pressable
              accessibilityRole="button"
              onPress={() => void disable2fa()}
              style={styles.actionRow}
            >
              <Text style={{ color: theme.danger, fontWeight: "700" }}>
                Disable authenticator
              </Text>
            </Pressable>
          </GroupedCard>
        ) : null}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 44 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 15,
    minHeight: 54,
  },
  label: { fontSize: 17, fontWeight: "400", lineHeight: 22 },
  secret: { fontSize: 17, fontWeight: "600", letterSpacing: 1.5 },
  field: { paddingHorizontal: 18, paddingVertical: 14 },
  input: { fontSize: 17, paddingVertical: 4 },
  actionRow: { padding: 16, alignItems: "center" },
  primaryBtn: {
    height: 50,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryBtnText: { color: "#FFFFFF", fontSize: 16, fontWeight: "600" },
});
