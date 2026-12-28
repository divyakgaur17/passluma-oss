import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GlassSurface } from "../../components/GlassSurface";
import { safeGoBack } from "../../lib/navigation";
import { dismissTurnstileOverlay } from "../../lib/turnstile-bridge";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

const RESEND_COOLDOWN_SECONDS = 60;

export default function OtpVerifyScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { email, verifyEmailOtp } = useVault();
  const [code, setCode] = useState("");
  const [focused, setFocused] = useState(false);
  const [busy, setBusy] = useState(false);
  const [secondsLeft, setSecondsLeft] = useState(RESEND_COOLDOWN_SECONDS);
  const valid = /^\d{4,12}$/.test(code.trim());

  // Dismiss the full-screen Turnstile spinner overlay only after this screen
  // has mounted so the transition goes directly from Cloudflare -> OTP screen.
  useEffect(() => {
    const id = setTimeout(() => {
      dismissTurnstileOverlay();
    }, 120);
    return () => clearTimeout(id);
  }, []);

  useEffect(() => {
    if (secondsLeft <= 0) return;
    const id = setTimeout(() => {
      setSecondsLeft((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => clearTimeout(id);
  }, [secondsLeft]);

  const handleOpenHelp = () => {
    if (busy) return;
    router.push({
      pathname: "/(auth)/otp-help",
      params: { cooldownEnd: String(Date.now() + secondsLeft * 1000) },
    });
  };

  const handleVerify = async () => {
    if (!valid || busy) return;
    setBusy(true);
    try {
      await verifyEmailOtp(code);
      router.replace({
        pathname: "/(auth)/master-password",
        params: { freshLogin: "1" },
      });
    } catch (err) {
      Alert.alert(
        "Verification failed",
        err instanceof Error ? err.message : "Invalid or expired code.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
      <KeyboardAvoidingView
        behavior={Platform.OS === "ios" ? "padding" : "height"}
        style={styles.flex}
      >
        <View style={styles.header}>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Back"
            onPress={() => safeGoBack("/(auth)/email")}
          >
            <GlassSurface
              interactive
              style={styles.backBtn}
              fallbackStyle={{
                backgroundColor: theme.card,
                borderWidth: 1,
                borderColor: theme.cardBorder,
              }}
            >
              <Ionicons
                name="chevron-back"
                size={22}
                color={theme.textPrimary}
              />
            </GlassSurface>
          </Pressable>
        </View>

        <View style={styles.body}>
          <View
            style={[
              styles.iconBadge,
              {
                backgroundColor: theme.card,
                borderColor: theme.cardBorder,
              },
            ]}
          >
            <Ionicons
              name="mail-open-outline"
              size={24}
              color={theme.accentBright}
            />
          </View>

          <Text style={[styles.headline, { color: theme.textPrimary }]}>
            Now, let&apos;s verify your email
          </Text>
          <Text style={[styles.emailText, { color: theme.textMuted }]}>
            Enter the code sent to{" "}
            <Text style={[styles.emailBold, { color: theme.textPrimary }]}>
              {email ?? "your email"}
            </Text>
            . If you don&apos;t see it, check your spam folder.
          </Text>

          <View
            style={[
              styles.inputBox,
              {
                borderColor: focused ? theme.accentPrimary : theme.cardBorder,
                borderWidth: focused ? 1.5 : 1,
                backgroundColor: theme.card,
              },
            ]}
          >
            <Text
              style={[
                styles.inputLabel,
                { color: focused ? theme.accentBright : theme.textMuted },
              ]}
            >
              Verification code*
            </Text>
            <TextInput
              autoFocus
              autoComplete="one-time-code"
              keyboardType="number-pad"
              placeholder="Enter verification code"
              placeholderTextColor={theme.textMuted}
              style={[styles.input, { color: theme.textPrimary }]}
              textContentType="oneTimeCode"
              value={code}
              onBlur={() => setFocused(false)}
              onChangeText={setCode}
              onFocus={() => setFocused(true)}
              onSubmitEditing={() => void handleVerify()}
            />
          </View>

          <View style={styles.resendRow}>
            <Pressable
              accessibilityRole="button"
              disabled={busy}
              onPress={handleOpenHelp}
              style={({ pressed }) => [
                styles.resendBtn,
                { opacity: busy ? 0.5 : pressed ? 0.7 : 1 },
              ]}
            >
              <Text style={[styles.resendText, { color: theme.accentBright }]}>
                Didn&apos;t receive the code
              </Text>
              <Ionicons
                name="arrow-forward"
                size={15}
                color={theme.accentBright}
              />
            </Pressable>
          </View>
        </View>

        <View style={styles.footer}>
          <Pressable
            accessibilityRole="button"
            disabled={!valid || busy}
            onPress={() => void handleVerify()}
            style={({ pressed }) => [
              styles.nextBtn,
              {
                backgroundColor:
                  valid && !busy ? theme.accentPrimary : theme.card,
                opacity: valid && !busy ? (pressed ? 0.85 : 1) : 0.6,
              },
            ]}
          >
            {busy ? (
              <ActivityIndicator color="#FFFFFF" />
            ) : (
              <Text
                style={[
                  styles.nextBtnText,
                  { color: valid ? "#FFFFFF" : theme.textMuted },
                ]}
              >
                Next
              </Text>
            )}
          </Pressable>
        </View>
      </KeyboardAvoidingView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  flex: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  backBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  body: {
    flex: 1,
    paddingHorizontal: 20,
    paddingTop: 22,
  },
  iconBadge: {
    width: 52,
    height: 52,
    borderRadius: 14,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 18,
  },
  headline: {
    fontSize: 26,
    fontWeight: "700",
    letterSpacing: -0.3,
    marginBottom: 8,
  },
  emailText: {
    fontSize: 15,
    lineHeight: 22,
    marginBottom: 24,
  },
  emailBold: {
    fontWeight: "700",
  },
  inputBox: {
    borderWidth: 1.5,
    borderRadius: 14,
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  inputLabel: { fontSize: 12, fontWeight: "600", marginBottom: 4 },
  input: { fontSize: 16, letterSpacing: 0, paddingVertical: 4 },
  resendRow: {
    marginTop: 14,
    alignItems: "flex-end",
    minHeight: 28,
    justifyContent: "center",
  },
  resendBtn: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
    paddingVertical: 4,
  },
  resendText: { fontSize: 14, fontWeight: "600" },
  footer: { paddingHorizontal: 20, paddingBottom: 16 },
  nextBtn: {
    height: 52,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  nextBtnText: { fontSize: 16, fontWeight: "600" },
});
