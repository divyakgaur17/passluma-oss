import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useEffect, useRef, useState, type ComponentRef } from "react";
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

export default function EmailSignInScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { beginEmailSignIn, returnToWelcome } = useVault();
  const [email, setEmail] = useState("");
  const [focused, setFocused] = useState(false);
  const [busy, setBusy] = useState(false);
  const inputRef = useRef<ComponentRef<typeof TextInput>>(null);
  const valid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim());

  // Focus after mount so iOS commits textContentType="emailAddress" before opening QuickType bar.
  useEffect(() => {
    const id = setTimeout(() => {
      inputRef.current?.focus();
    }, 220);
    return () => clearTimeout(id);
  }, []);

  const handleNext = async () => {
    if (!valid || busy) return;
    setBusy(true);
    try {
      const nextStep = await beginEmailSignIn(email);
      if (nextStep === "VAULT_LOCKED") {
        dismissTurnstileOverlay();
        router.replace({
          pathname: "/(auth)/master-password",
          params: { freshLogin: "1" },
        });
      } else {
        // Keep the Turnstile overlay visible until OtpVerifyScreen paints so
        // the email screen never flashes back into view.
        router.push("/(auth)/otp");
      }
    } catch (err) {
      dismissTurnstileOverlay();
      Alert.alert(
        "Sign-in error",
        err instanceof Error ? err.message : "Could not send verification code.",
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
            onPress={() => {
              returnToWelcome();
              safeGoBack("/");
            }}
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
              name="mail-outline"
              size={24}
              color={theme.accentBright}
            />
          </View>

          <Text style={[styles.headline, { color: theme.textPrimary }]}>
            Let&apos;s start with your email...
          </Text>
          <Text style={[styles.subtitle, { color: theme.textMuted }]}>
            We don&apos;t need much to get the ball rolling.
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
            <View style={styles.inputCol}>
              <Text
                style={[
                  styles.inputLabel,
                  { color: focused ? theme.accentBright : theme.textMuted },
                ]}
              >
                Your email address
              </Text>
              <TextInput
                ref={inputRef}
                autoCapitalize="none"
                autoComplete="email"
                keyboardType="email-address"
                placeholder="Enter your email address"
                placeholderTextColor={theme.textMuted}
                returnKeyType="next"
                style={[styles.input, { color: theme.textPrimary }]}
                textContentType="emailAddress"
                value={email}
                onBlur={() => setFocused(false)}
                onChangeText={setEmail}
                onFocus={() => setFocused(true)}
                onSubmitEditing={() => void handleNext()}
              />
            </View>
            {email.length > 0 ? (
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Clear email"
                hitSlop={8}
                onPress={() => setEmail("")}
                style={({ pressed }) => [
                  styles.clearBtn,
                  pressed && { opacity: 0.65 },
                ]}
              >
                <Ionicons
                  name="close-circle"
                  size={20}
                  color={theme.dark ? "#C4CFD6" : theme.textMuted}
                />
              </Pressable>
            ) : null}
          </View>
        </View>

        <View style={styles.footer}>
          <Pressable
            accessibilityRole="button"
            disabled={!valid || busy}
            onPress={() => void handleNext()}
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
                Continue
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
    marginBottom: 6,
  },
  subtitle: {
    fontSize: 15,
    lineHeight: 21,
    marginBottom: 28,
  },
  inputBox: {
    flexDirection: "row",
    alignItems: "center",
    borderWidth: 1.5,
    borderRadius: 14,
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  inputCol: { flex: 1 },
  clearBtn: {
    paddingLeft: 10,
    paddingVertical: 4,
  },
  inputLabel: {
    fontSize: 12,
    fontWeight: "600",
    marginBottom: 4,
  },
  input: {
    fontSize: 16,
    paddingVertical: 4,
  },
  footer: {
    paddingHorizontal: 20,
    paddingBottom: 16,
  },
  nextBtn: {
    height: 52,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  nextBtnText: {
    fontSize: 16,
    fontWeight: "600",
  },
});
