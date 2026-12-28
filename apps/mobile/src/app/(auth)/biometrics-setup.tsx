import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import * as SecureStore from "expo-secure-store";
import { useEffect, useRef, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Animated,
  AppState,
  Image,
  Platform,
  Pressable,
  StyleSheet,
  Switch,
  Text,
  View,
  useColorScheme,
} from "react-native";
import {
  SafeAreaView,
  useSafeAreaInsets,
} from "react-native-safe-area-context";
import passlumaLogo from "../../../assets/icon.png";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider } from "../../components/GroupedCard";
import { getBiometricCapability } from "../../lib/biometrics";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export const BIOMETRIC_PROMPTED_KEY = "passluma.biometricPrompted.v1";

/**
 * post-login/signup "Make PassLuma fast and easy" onboarding screen
 * with Face ID / Biometrics + Biometric recovery toggles and interactive "How it works" card.
 */
export default function BiometricsSetupScreen() {
  const theme = getMobileTheme(useColorScheme());
  const insets = useSafeAreaInsets();
  const {
    email,
    completeBiometricsOnboarding,
    clearPendingOnboardingPassword,
    markPendingAutofillPrompt,
  } = useVault();

  const [bioLabel, setBioLabel] = useState(
    Platform.OS === "ios" ? "Face ID" : "Biometrics",
  );
  const [faceIdOn, setFaceIdOn] = useState(true);
  const [recoveryOn, setRecoveryOn] = useState(true);
  const [showHowItWorks, setShowHowItWorks] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  const toastAnim = useRef(new Animated.Value(0)).current;
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    let active = true;
    void getBiometricCapability().then((cap) => {
      if (active && cap.available) {
        setBioLabel(cap.label);
      }
    });
    return () => {
      active = false;
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
      clearPendingOnboardingPassword();
    };
  }, [clearPendingOnboardingPassword]);

  const showTopToast = (message: string) => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    setToastMessage(message);
    toastAnim.setValue(0);
    Animated.timing(toastAnim, {
      toValue: 1,
      duration: 220,
      useNativeDriver: true,
    }).start();
    toastTimerRef.current = setTimeout(() => {
      Animated.timing(toastAnim, {
        toValue: 0,
        duration: 200,
        useNativeDriver: true,
      }).start(({ finished }) => {
        if (finished) setToastMessage(null);
      });
    }, 3200);
  };

  const switchTrack = {
    false: theme.dark ? "#3A3F45" : "#D2D7DC",
    true: theme.accentPrimary,
  };

  const isFaceId = bioLabel.toLowerCase().includes("face");

  const handleToggleFaceId = (next: boolean) => {
    setFaceIdOn(next);
    if (!next && recoveryOn) {
      setRecoveryOn(false);
      showTopToast(`Biometric recovery needs ${bioLabel} turned on to work.`);
    } else if (!next) {
      setRecoveryOn(false);
    }
  };

  const handleToggleRecovery = (next: boolean) => {
    setRecoveryOn(next);
    if (next) {
      setFaceIdOn(true);
    }
  };

  const waitForActiveAppState = (timeoutMs = 600): Promise<void> =>
    new Promise((resolve) => {
      if (AppState.currentState === "active") {
        resolve();
        return;
      }
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        sub.remove();
        resolve();
      };
      const sub = AppState.addEventListener("change", (next) => {
        if (next === "active") done();
      });
      const timer = setTimeout(done, timeoutMs);
    });

  const navigateToVault = async () => {
    // Always trigger autofill check upon completing biometrics onboarding if AutoFill isn't enabled yet.
    markPendingAutofillPrompt();
    // Wait briefly for Face ID system overlay to finish dismissing so iOS doesn't drop navigation.
    await waitForActiveAppState(600);
    router.replace("/(tabs)");
  };

  const handleContinue = async () => {
    if (busy) return;
    setBusy(true);
    try {
      await completeBiometricsOnboarding({
        enableBiometrics: faceIdOn,
        enableBiometricRecovery: faceIdOn && recoveryOn,
      });
      await SecureStore.setItemAsync(BIOMETRIC_PROMPTED_KEY, "1").catch(
        () => undefined,
      );
      await navigateToVault();
    } catch (err) {
      const msg = err instanceof Error ? err.message : "";
      if (msg === "BIOMETRIC_CANCELLED") {
        setBusy(false);
        return;
      }
      Alert.alert(
        `Couldn't enable ${bioLabel}`,
        msg || `Allow ${bioLabel} for PassLuma in Settings and try again.`,
      );
      setBusy(false);
    }
  };

  // Show clean brand + email backdrop while the native Face ID prompt is active
  if (busy && faceIdOn) {
    return (
      <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
        <View style={styles.authHeader}>
          <GlassSurface
            style={styles.backCircle}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: 1,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons
              name="chevron-back"
              size={22}
              color={theme.textMuted}
            />
          </GlassSurface>
        </View>
        <View style={styles.authBackdropBody}>
          <View style={styles.brandRow}>
            <Image
              source={passlumaLogo}
              style={styles.brandLogo}
              resizeMode="contain"
            />
            <Text style={[styles.brandWordmark, { color: theme.accentBright }]}>
              PASSLUMA
            </Text>
          </View>
          {email ? (
            <Text style={[styles.authEmail, { color: theme.textMuted }]}>
              {email}
            </Text>
          ) : null}
          <ActivityIndicator
            size="small"
            color={theme.accentBright}
            style={styles.authSpinner}
          />
        </View>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
      {toastMessage ? (
        <Animated.View
          pointerEvents="none"
          style={[
            styles.toastWrap,
            {
              top: insets.top + 8,
              opacity: toastAnim,
              transform: [
                {
                  translateY: toastAnim.interpolate({
                    inputRange: [0, 1],
                    outputRange: [-18, 0],
                  }),
                },
              ],
            },
          ]}
        >
          <View
            style={[
              styles.toastPill,
              {
                backgroundColor: theme.dark ? "#1E2226" : "#1F2933",
                borderColor: theme.dark ? "#2E353B" : "#323F4B",
              },
            ]}
          >
            <Ionicons
              name="information-circle-outline"
              size={20}
              color="#FFFFFF"
            />
            <Text style={styles.toastText}>{toastMessage}</Text>
          </View>
        </Animated.View>
      ) : null}

      <View style={styles.container}>
        <Text style={[styles.title, { color: theme.textPrimary }]}>
          Make PassLuma fast and easy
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
          {showHowItWorks ? (
            <View style={styles.howItWorksBody}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Back to options"
                onPress={() => setShowHowItWorks(false)}
                style={({ pressed }) => [
                  styles.howBackBtn,
                  pressed && { opacity: 0.65 },
                ]}
              >
                <Ionicons
                  name="chevron-back"
                  size={24}
                  color={theme.accentBright}
                />
              </Pressable>
              <Text style={[styles.howText, { color: theme.textPrimary }]}>
                If you turn on {bioLabel} or biometric recovery we&apos;ll
                encrypt your Master Password and store it on your device.
              </Text>
              <Text
                style={[
                  styles.howText,
                  styles.howNote,
                  { color: theme.textPrimary },
                ]}
              >
                <Text style={styles.howNoteBold}>Note:</Text> Biometric recovery
                needs {bioLabel} turned on to work.
              </Text>
            </View>
          ) : (
            <>
              <View style={styles.row}>
                <View style={styles.rowTextCol}>
                  <Text style={[styles.rowTitle, { color: theme.textPrimary }]}>
                    {bioLabel}
                  </Text>
                  <Text style={[styles.rowSub, { color: theme.textMuted }]}>
                    {isFaceId
                      ? "Unlock PassLuma with one look."
                      : "Unlock PassLuma with biometrics."}
                  </Text>
                </View>
                <Switch
                  trackColor={switchTrack}
                  value={faceIdOn}
                  onValueChange={handleToggleFaceId}
                />
              </View>

              <CardDivider />

              <View style={styles.row}>
                <View style={styles.rowTextCol}>
                  <Text style={[styles.rowTitle, { color: theme.textPrimary }]}>
                    Biometric recovery
                  </Text>
                  <Text style={[styles.rowSub, { color: theme.textMuted }]}>
                    In case you forget it.
                  </Text>
                </View>
                <Switch
                  trackColor={switchTrack}
                  value={recoveryOn}
                  onValueChange={handleToggleRecovery}
                />
              </View>

              <Pressable
                accessibilityRole="button"
                onPress={() => setShowHowItWorks(true)}
                style={({ pressed }) => [
                  styles.howLinkRow,
                  pressed && { opacity: 0.7 },
                ]}
              >
                <Text
                  style={[styles.howLinkText, { color: theme.accentBright }]}
                >
                  How it works
                </Text>
                <Ionicons
                  name="arrow-forward"
                  size={16}
                  color={theme.accentBright}
                />
              </Pressable>
            </>
          )}
        </View>

        <Pressable
          accessibilityRole="button"
          disabled={busy}
          onPress={() => void handleContinue()}
          style={({ pressed }) => [
            styles.continueBtn,
            {
              backgroundColor: theme.accentPrimary,
              opacity: busy ? 0.7 : pressed ? 0.85 : 1,
            },
          ]}
        >
          {busy ? (
            <ActivityIndicator color="#FFFFFF" />
          ) : (
            <Text style={styles.continueText}>Continue</Text>
          )}
        </Pressable>
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  container: {
    flex: 1,
    paddingHorizontal: 20,
    paddingTop: 40,
  },
  title: {
    fontSize: 26,
    fontWeight: "700",
    letterSpacing: -0.3,
    marginBottom: 22,
  },
  card: {
    borderRadius: 20,
    borderWidth: 1,
    overflow: "hidden",
    minHeight: 224,
  },
  row: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 18,
    gap: 12,
  },
  rowTextCol: { flex: 1, gap: 3 },
  rowTitle: { fontSize: 17, fontWeight: "600" },
  rowSub: { fontSize: 14, lineHeight: 19 },
  howLinkRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingHorizontal: 18,
    paddingTop: 8,
    paddingBottom: 18,
  },
  howLinkText: {
    fontSize: 15,
    fontWeight: "600",
  },
  howItWorksBody: {
    paddingHorizontal: 18,
    paddingTop: 16,
    paddingBottom: 22,
  },
  howBackBtn: {
    alignSelf: "flex-start",
    paddingVertical: 4,
    paddingRight: 12,
    marginBottom: 16,
    marginLeft: -6,
  },
  howText: {
    fontSize: 15,
    lineHeight: 22,
  },
  howNote: {
    marginTop: 16,
  },
  howNoteBold: {
    fontWeight: "700",
  },
  continueBtn: {
    height: 54,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    marginTop: 28,
  },
  continueText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
  authHeader: {
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  backCircle: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
    opacity: 0.45,
  },
  authBackdropBody: {
    flex: 1,
    alignItems: "center",
    paddingTop: 96,
  },
  brandRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    marginBottom: 10,
  },
  brandLogo: {
    width: 34,
    height: 34,
    borderRadius: 9,
  },
  brandWordmark: {
    fontSize: 22,
    fontWeight: "800",
    letterSpacing: 1.4,
  },
  authEmail: {
    fontSize: 15,
  },
  authSpinner: {
    marginTop: 28,
  },
  toastWrap: {
    position: "absolute",
    left: 20,
    right: 20,
    zIndex: 50,
    alignItems: "center",
  },
  toastPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    borderRadius: 16,
    borderWidth: 1,
    paddingHorizontal: 16,
    paddingVertical: 13,
    shadowColor: "#000000",
    shadowOpacity: 0.28,
    shadowRadius: 14,
    shadowOffset: { width: 0, height: 6 },
    elevation: 8,
  },
  toastText: {
    flex: 1,
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "600",
    lineHeight: 19,
  },
});
