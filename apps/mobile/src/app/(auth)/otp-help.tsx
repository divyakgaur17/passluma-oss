import { Ionicons } from "@expo/vector-icons";
import * as Linking from "expo-linking";
import { useLocalSearchParams } from "expo-router";
import { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider } from "../../components/GroupedCard";
import { safeGoBack } from "../../lib/navigation";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

const SUPPORT_URL = "https://passluma.com/support";

function formatCountdown(seconds: number): string {
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return `${mins}:${String(secs).padStart(2, "0")}`;
}

/**
 * "If you didn't receive a code" troubleshooting & resend screen.
 */
export default function OtpHelpScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { cooldownEnd } = useLocalSearchParams<{ cooldownEnd?: string }>();
  const { email, resendEmailOtp } = useVault();
  const [resending, setResending] = useState(false);

  const initialSeconds = (() => {
    const parsed = Number(cooldownEnd);
    if (!Number.isFinite(parsed)) return 0;
    return Math.max(0, Math.ceil((parsed - Date.now()) / 1000));
  })();
  const [secondsLeft, setSecondsLeft] = useState(initialSeconds);

  useEffect(() => {
    if (secondsLeft <= 0) return;
    const id = setTimeout(() => {
      setSecondsLeft((prev) => Math.max(0, prev - 1));
    }, 1000);
    return () => clearTimeout(id);
  }, [secondsLeft]);

  const handleResend = async () => {
    if (resending || secondsLeft > 0) return;
    setResending(true);
    try {
      await resendEmailOtp();
      Alert.alert(
        "Code sent",
        `We sent a new verification code to ${email ?? "your email"}.`,
        [{ text: "OK", onPress: () => safeGoBack("/(auth)/otp") }],
      );
    } catch (err) {
      Alert.alert(
        "Resend failed",
        err instanceof Error
          ? err.message
          : "Couldn’t resend verification code.",
      );
    } finally {
      setResending(false);
    }
  };

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
      <View style={styles.header}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
          onPress={() => safeGoBack("/(auth)/otp")}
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
            { backgroundColor: theme.accentSoft },
          ]}
        >
          <Ionicons
            name="mail-unread-outline"
            size={26}
            color={theme.accentBright}
          />
        </View>

        <Text style={[styles.headline, { color: theme.textPrimary }]}>
          If you didn&apos;t receive a code
        </Text>
        <Text style={[styles.subtitle, { color: theme.textMuted }]}>
          A few things that might help:
        </Text>

        <View
          style={[
            styles.card,
            {
              backgroundColor: theme.card,
              borderColor: theme.cardBorder,
            },
          ]}
        >
          <View style={styles.tipRow}>
            <Ionicons
              name="mail-outline"
              size={22}
              color={theme.textPrimary}
              style={styles.tipIcon}
            />
            <Text style={[styles.tipText, { color: theme.textMuted }]}>
              <Text style={[styles.tipBold, { color: theme.textPrimary }]}>
                Check spam or junk folders.
              </Text>{" "}
              Email filters sometimes redirect the verification code.
            </Text>
          </View>

          <CardDivider />

          <View style={styles.tipRow}>
            <Ionicons
              name="refresh-outline"
              size={22}
              color={theme.textPrimary}
              style={styles.tipIcon}
            />
            <Text style={[styles.tipText, { color: theme.textMuted }]}>
              Select{" "}
              <Text style={[styles.tipBold, { color: theme.textPrimary }]}>
                Resend code
              </Text>{" "}
              to get a new one. Wait a few seconds for the code to arrive.
            </Text>
          </View>
        </View>

        <Pressable
          accessibilityRole="link"
          onPress={() => void Linking.openURL(SUPPORT_URL)}
          style={({ pressed }) => [
            styles.helpLinkRow,
            pressed && { opacity: 0.7 },
          ]}
        >
          <Text style={[styles.helpLinkText, { color: theme.accentBright }]}>
            Get more help
          </Text>
          <Ionicons
            name="open-outline"
            size={16}
            color={theme.accentBright}
          />
        </Pressable>
      </View>

      <View style={styles.footer}>
        <Pressable
          accessibilityRole="button"
          disabled={resending || secondsLeft > 0}
          onPress={() => void handleResend()}
          style={({ pressed }) => [
            styles.resendBtn,
            {
              backgroundColor: theme.accentPrimary,
              opacity:
                resending || secondsLeft > 0 ? 0.55 : pressed ? 0.85 : 1,
            },
          ]}
        >
          {resending ? (
            <ActivityIndicator color="#FFFFFF" />
          ) : (
            <Text style={styles.resendBtnText}>
              {secondsLeft > 0
                ? `Resend code in ${formatCountdown(secondsLeft)}`
                : "Resend code"}
            </Text>
          )}
        </Pressable>
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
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
    width: 54,
    height: 54,
    borderRadius: 15,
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
    marginBottom: 20,
  },
  card: {
    borderRadius: 18,
    borderWidth: 1,
    overflow: "hidden",
  },
  tipRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    paddingHorizontal: 16,
    paddingVertical: 16,
    gap: 14,
  },
  tipIcon: {
    marginTop: 2,
  },
  tipText: {
    flex: 1,
    fontSize: 15,
    lineHeight: 22,
  },
  tipBold: {
    fontWeight: "700",
  },
  helpLinkRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    alignSelf: "flex-start",
    marginTop: 18,
    paddingVertical: 4,
  },
  helpLinkText: {
    fontSize: 15,
    fontWeight: "600",
  },
  footer: {
    paddingHorizontal: 20,
    paddingBottom: 20,
  },
  resendBtn: {
    height: 54,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  resendBtnText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
});
