import { router } from "expo-router";
import { useEffect } from "react";
import {
  Dimensions,
  Image,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import passlumaLogo from "../../assets/icon.png";
import { useVault } from "../lib/vault-context";
import { getMobileTheme } from "../theme/tokens";

const GRID_CELL = 36;

/**
 * Subtle square grid backdrop that softly fades out toward the bottom-right.
 */
function WelcomeGridBackdrop({ dark }: { dark: boolean }) {
  const { width, height } = Dimensions.get("window");
  const cols = Math.ceil(width / GRID_CELL) + 1;
  const rows = Math.ceil((height * 0.62) / GRID_CELL);
  const lineRgb = dark ? "145, 161, 172" : "19, 23, 27";

  return (
    <View pointerEvents="none" style={styles.gridOverlay}>
      {Array.from({ length: cols }, (_, i) => {
        const t = i / Math.max(1, cols - 1);
        const alpha = (dark ? 0.11 : 0.065) * Math.max(0.08, 1 - t * 0.85);
        return (
          <View
            key={`v-${i}`}
            style={[
              styles.gridVLine,
              {
                left: i * GRID_CELL,
                height: rows * GRID_CELL,
                backgroundColor: `rgba(${lineRgb}, ${alpha.toFixed(3)})`,
              },
            ]}
          />
        );
      })}
      {Array.from({ length: rows }, (_, i) => {
        const t = i / Math.max(1, rows - 1);
        const alpha = (dark ? 0.11 : 0.065) * Math.max(0, 1 - t);
        return (
          <View
            key={`h-${i}`}
            style={[
              styles.gridHLine,
              {
                top: i * GRID_CELL,
                backgroundColor: `rgba(${lineRgb}, ${alpha.toFixed(3)})`,
              },
            ]}
          />
        );
      })}
    </View>
  );
}

export default function WelcomeScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { authState, authReady } = useVault();

  useEffect(() => {
    if (!authReady) return;
    if (authState === "VAULT_LOCKED") {
      router.replace("/(auth)/master-password");
    } else if (authState === "VAULT_UNLOCKED") {
      router.replace("/(tabs)");
    }
  }, [authReady, authState]);

  if (!authReady || authState !== "UNAUTHENTICATED") {
    return (
      <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]} />
    );
  }

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
      <WelcomeGridBackdrop dark={theme.dark} />

      <View style={styles.content}>
        <View style={styles.brandRow}>
          <Image
            source={passlumaLogo}
            style={styles.logo}
            resizeMode="contain"
          />
          <Text style={[styles.wordmark, { color: theme.accentBright }]}>
            PASSLUMA
          </Text>
        </View>
        <Text style={[styles.headline, { color: theme.textPrimary }]}>
          Secure your{"\n"}digital life
        </Text>
      </View>

      <View style={styles.actions}>
        <Pressable
          accessibilityRole="button"
          onPress={() => router.push("/(auth)/onboarding")}
          style={({ pressed }) => [
            styles.primaryBtn,
            {
              backgroundColor: theme.accentPrimary,
              opacity: pressed ? 0.85 : 1,
            },
          ]}
        >
          <Text style={styles.primaryBtnText}>Get started</Text>
        </Pressable>

        <Pressable
          accessibilityRole="button"
          onPress={() =>
            router.push({
              pathname: "/(auth)/email",
              params: { mode: "login" },
            })
          }
          style={styles.secondaryBtn}
        >
          <Text style={[styles.secondaryBtnText, { color: theme.accentBright }]}>
            I already have an account
          </Text>
        </Pressable>
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: {
    flex: 1,
    paddingHorizontal: 24,
    paddingBottom: 24,
    justifyContent: "flex-end",
  },
  gridOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    overflow: "hidden",
  },
  gridVLine: {
    position: "absolute",
    top: 0,
    width: StyleSheet.hairlineWidth,
  },
  gridHLine: {
    position: "absolute",
    left: 0,
    right: 0,
    height: StyleSheet.hairlineWidth,
  },
  content: { marginBottom: 40 },
  brandRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    marginBottom: 16,
  },
  logo: {
    width: 32,
    height: 32,
    borderRadius: 8,
  },
  wordmark: {
    fontSize: 19,
    fontWeight: "800",
    letterSpacing: 1.5,
  },
  headline: {
    fontSize: 40,
    fontWeight: "700",
    lineHeight: 46,
    letterSpacing: -0.6,
  },
  actions: { gap: 16 },
  primaryBtn: {
    height: 54,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryBtnText: { color: "#FFFFFF", fontSize: 16, fontWeight: "600" },
  secondaryBtn: {
    height: 44,
    alignItems: "center",
    justifyContent: "center",
  },
  secondaryBtnText: { fontSize: 16, fontWeight: "500" },
});
