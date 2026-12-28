import { Ionicons } from "@expo/vector-icons";
import { validateMasterPasswordStrength } from "@passluma/vault-core";
import { router } from "expo-router";
import { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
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
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { getBiometricCapability } from "../../lib/biometrics";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

type RecoveryMethod = "biometric" | "recovery-key";

/**
 * "Forgot your password?" recovery screen supporting both:
 * 1) Biometric recovery (Face ID / biometrics, when enabled on this device)
 * 2) 256-bit offline Recovery Key
 */
export default function RecoverAccountScreen() {
  const theme = getMobileTheme(useColorScheme());
  const {
    email,
    biometricsEnabled,
    biometricRecovery,
    recoverWithBiometrics,
    recoverWithRecoveryKey,
  } = useVault();

  const [bioAvailable, setBioAvailable] = useState(false);
  const [bioLabel, setBioLabel] = useState("Face ID");
  const [method, setMethod] = useState<RecoveryMethod>("recovery-key");
  const [recoveryKey, setRecoveryKey] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [revealed, setRevealed] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [busy, setBusy] = useState(false);

  const canUseBiometricRecovery =
    biometricsEnabled && biometricRecovery && bioAvailable;

  useEffect(() => {
    let active = true;
    void getBiometricCapability().then((cap) => {
      if (!active) return;
      setBioAvailable(cap.available);
      setBioLabel(cap.label);
      if (cap.available && biometricsEnabled && biometricRecovery) {
        setMethod("biometric");
      }
    });
    return () => {
      active = false;
    };
  }, [biometricRecovery, biometricsEnabled]);

  const isFaceId =
    bioLabel.toLowerCase().includes("face") || Platform.OS === "ios";
  const bioIconName: keyof typeof Ionicons.glyphMap = isFaceId
    ? "scan-outline"
    : "finger-print-outline";

  const canSubmit =
    method === "biometric"
      ? newPassword.length >= 10 && newPassword === confirmPassword && !busy
      : recoveryKey.trim().length >= 20 &&
        newPassword.length >= 10 &&
        newPassword === confirmPassword &&
        !busy;

  const handleRecover = async () => {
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
      if (method === "biometric") {
        await recoverWithBiometrics(newPassword);
      } else {
        await recoverWithRecoveryKey(
          recoveryKey.trim(),
          newPassword,
          totpCode.trim() || undefined,
        );
      }
      setRecoveryKey("");
      setNewPassword("");
      setConfirmPassword("");
      setTotpCode("");
      Alert.alert(
        "Master Password reset",
        "Your vault has been unlocked and your Master Password has been updated.",
      );
      router.replace("/(tabs)");
    } catch (err) {
      Alert.alert(
        "Recovery failed",
        err instanceof Error
          ? err.message
          : method === "biometric"
            ? "Could not verify with biometrics. Try your Recovery Key."
            : "Check your Recovery Key and internet connection.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <SafeAreaView
      edges={["top", "bottom"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <KeyboardAvoidingView
        behavior={Platform.OS === "ios" ? "padding" : "height"}
        style={styles.flex}
      >
        <ScreenHeader title="Reset Master Password" />
        <ScrollView
          contentContainerStyle={styles.content}
          keyboardShouldPersistTaps="handled"
        >
          {canUseBiometricRecovery ? (
            <View
              style={[
                styles.segmentWrap,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                },
              ]}
            >
              <Pressable
                accessibilityRole="tab"
                accessibilityState={{ selected: method === "biometric" }}
                onPress={() => setMethod("biometric")}
                style={[
                  styles.segmentBtn,
                  method === "biometric" && {
                    backgroundColor: theme.accentSoft,
                  },
                ]}
              >
                <Ionicons
                  name={bioIconName}
                  size={16}
                  color={
                    method === "biometric"
                      ? theme.accentBright
                      : theme.textMuted
                  }
                />
                <Text
                  style={[
                    styles.segmentText,
                    {
                      color:
                        method === "biometric"
                          ? theme.accentBright
                          : theme.textMuted,
                    },
                  ]}
                >
                  {bioLabel}
                </Text>
              </Pressable>

              <Pressable
                accessibilityRole="tab"
                accessibilityState={{ selected: method === "recovery-key" }}
                onPress={() => setMethod("recovery-key")}
                style={[
                  styles.segmentBtn,
                  method === "recovery-key" && {
                    backgroundColor: theme.accentSoft,
                  },
                ]}
              >
                <Ionicons
                  name="key-outline"
                  size={16}
                  color={
                    method === "recovery-key"
                      ? theme.accentBright
                      : theme.textMuted
                  }
                />
                <Text
                  style={[
                    styles.segmentText,
                    {
                      color:
                        method === "recovery-key"
                          ? theme.accentBright
                          : theme.textMuted,
                    },
                  ]}
                >
                  Recovery Key
                </Text>
              </Pressable>
            </View>
          ) : null}

          {method === "biometric" ? (
            <GroupedCard>
              <View style={styles.bioHero}>
                <View
                  style={[
                    styles.bioBadge,
                    { backgroundColor: theme.accentSoft },
                  ]}
                >
                  <Ionicons
                    name={bioIconName}
                    size={26}
                    color={theme.accentBright}
                  />
                </View>
                <Text
                  style={[styles.bioHeroTitle, { color: theme.textPrimary }]}
                >
                  Reset with {bioLabel}
                </Text>
                <Text style={[styles.bioHeroBody, { color: theme.textMuted }]}>
                  Choose a new Master Password for{" "}
                  <Text
                    style={{ color: theme.textPrimary, fontWeight: "600" }}
                  >
                    {email ?? "your PassLuma account"}
                  </Text>
                  , then verify your identity with {bioLabel}.
                </Text>
              </View>
            </GroupedCard>
          ) : (
            <>
              <Text style={[styles.intro, { color: theme.textMuted }]}>
                Enter your 256-bit offline Recovery Key for{" "}
                <Text style={{ color: theme.textPrimary, fontWeight: "600" }}>
                  {email ?? "your PassLuma account"}
                </Text>{" "}
                and choose a new Master Password.
              </Text>

              <GroupedCard label="Recovery Key">
                <View style={styles.field}>
                  <TextInput
                    autoCapitalize="characters"
                    autoCorrect={false}
                    multiline
                    placeholder="XXXX-XXXX-XXXX-..."
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={recoveryKey}
                    onChangeText={setRecoveryKey}
                  />
                </View>
              </GroupedCard>
            </>
          )}

          <GroupedCard label="New Master Password">
            <View style={styles.fieldRow}>
              <TextInput
                autoCapitalize="none"
                autoCorrect={false}
                placeholder="New Master Password (min 10 chars, 3/4)"
                placeholderTextColor={theme.textMuted}
                secureTextEntry={!revealed}
                style={[styles.input, styles.flex, { color: theme.textPrimary }]}
                value={newPassword}
                onChangeText={setNewPassword}
              />
              {newPassword.length > 0 ? (
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={
                    revealed ? "Hide password" : "Show password"
                  }
                  onPress={() => setRevealed((r) => !r)}
                  style={styles.eyeBtn}
                >
                  <Ionicons
                    name={revealed ? "eye-off-outline" : "eye-outline"}
                    size={20}
                    color={theme.accentBright}
                  />
                </Pressable>
              ) : null}
            </View>
            <CardDivider />
            <View style={styles.field}>
              <TextInput
                autoCapitalize="none"
                autoCorrect={false}
                placeholder="Confirm new Master Password"
                placeholderTextColor={theme.textMuted}
                secureTextEntry={!revealed}
                style={[styles.input, { color: theme.textPrimary }]}
                value={confirmPassword}
                onChangeText={setConfirmPassword}
              />
            </View>
          </GroupedCard>

          {method === "recovery-key" ? (
            <GroupedCard label="Account 2FA (only if enabled)">
              <View style={styles.field}>
                <TextInput
                  autoCapitalize="none"
                  keyboardType="number-pad"
                  placeholder="6-digit authenticator code (optional)"
                  placeholderTextColor={theme.textMuted}
                  style={[styles.input, { color: theme.textPrimary }]}
                  value={totpCode}
                  onChangeText={setTotpCode}
                />
              </View>
            </GroupedCard>
          ) : null}

          <Pressable
            accessibilityRole="button"
            disabled={!canSubmit}
            onPress={() => void handleRecover()}
            style={[
              styles.submitBtn,
              {
                backgroundColor: theme.accentPrimary,
                opacity: canSubmit ? 1 : 0.45,
              },
            ]}
          >
            {busy ? (
              <ActivityIndicator color="#FFFFFF" />
            ) : (
              <Text style={styles.submitText}>
                {method === "biometric"
                  ? `Verify with ${bioLabel} & reset`
                  : "Recover & reset password"}
              </Text>
            )}
          </Pressable>
        </ScrollView>
      </KeyboardAvoidingView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  flex: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 40 },
  segmentWrap: {
    flexDirection: "row",
    borderRadius: 14,
    borderWidth: 1,
    padding: 4,
    marginBottom: 18,
    gap: 4,
  },
  segmentBtn: {
    flex: 1,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 6,
    paddingVertical: 10,
    borderRadius: 10,
  },
  segmentText: { fontSize: 14, fontWeight: "600" },
  bioHero: { padding: 18 },
  bioBadge: {
    width: 48,
    height: 48,
    borderRadius: 14,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 14,
  },
  bioHeroTitle: { fontSize: 20, fontWeight: "700", marginBottom: 6 },
  bioHeroBody: { fontSize: 14, lineHeight: 20 },
  intro: { fontSize: 14, lineHeight: 20, marginBottom: 18 },
  field: { paddingHorizontal: 16, paddingVertical: 14 },
  fieldRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  eyeBtn: { paddingLeft: 10, paddingVertical: 2 },
  input: { fontSize: 15, paddingVertical: 2 },
  submitBtn: {
    height: 52,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    marginTop: 12,
  },
  submitText: { color: "#FFFFFF", fontSize: 16, fontWeight: "700" },
});
