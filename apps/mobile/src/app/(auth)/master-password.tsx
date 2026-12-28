import { Ionicons } from "@expo/vector-icons";
import { validateMasterPasswordStrength } from "@passluma/vault-core";
import { router, useLocalSearchParams } from "expo-router";
import * as SecureStore from "expo-secure-store";
import { useCallback, useEffect, useRef, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  AppState,
  Image,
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
import passlumaLogo from "../../../assets/icon.png";
import { GlassSurface } from "../../components/GlassSurface";
import { getBiometricCapability } from "../../lib/biometrics";
import { safeGoBack } from "../../lib/navigation";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";
import { BIOMETRIC_PROMPTED_KEY } from "./biometrics-setup";

function friendlyUnlockError(err: unknown, needsVaultSetup: boolean): string {
  const raw = err instanceof Error ? err.message : "";
  const lower = raw.toLowerCase();
  if (
    !raw ||
    lower.includes("cipher") ||
    lower.includes("authenticate") ||
    lower.includes("operationerror") ||
    lower.includes("decrypt") ||
    lower.includes("gcm") ||
    lower.includes("auth tag")
  ) {
    return needsVaultSetup
      ? "Could not set up your vault. Please try again."
      : "Incorrect Master Password. Please try again.";
  }
  return raw;
}

export default function MasterPasswordScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { manual, freshLogin } = useLocalSearchParams<{
    manual?: string;
    freshLogin?: string;
  }>();
  const {
    authState,
    email,
    needsVaultSetup,
    checkingVaultSetup,
    biometricsEnabled,
    pinEnabled,
    createVaultWithMasterPassword,
    unlockWithMasterPassword,
    unlockWithBiometric,
    unlockWithPin,
    clearPendingOnboardingPassword,
    markPendingAutofillPrompt,
    returnToWelcome,
    handleDeviceRevoked,
  } = useVault();
  const isFreshSignIn = freshLogin === "1" || needsVaultSetup;
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [usePinMode, setUsePinMode] = useState(false);
  const [pin, setPin] = useState("");
  const [revealed, setRevealed] = useState(false);
  const [primaryFocused, setPrimaryFocused] = useState(false);
  const [confirmFocused, setConfirmFocused] = useState(false);
  const [busy, setBusy] = useState(false);
  const [bioPrompting, setBioPrompting] = useState(false);
  const [bioLabel, setBioLabel] = useState<string | null>(null);
  const autoPromptedRef = useRef(false);

  useEffect(() => {
    if (!biometricsEnabled) return;
    void getBiometricCapability().then((cap) => {
      if (cap.available) setBioLabel(cap.label);
    });
  }, [biometricsEnabled]);

  const canSubmit = needsVaultSetup
    ? password.length > 0 && confirmPassword.length > 0 && !busy && !checkingVaultSetup
    : usePinMode
      ? pin.length === 6 && !busy && !checkingVaultSetup
      : password.length > 0 && !busy && !checkingVaultSetup;

  const isFaceId =
    bioLabel?.toLowerCase().includes("face") ?? Platform.OS === "ios";
  const bioIconName: keyof typeof Ionicons.glyphMap = isFaceId
    ? "scan-outline"
    : "finger-print-outline";

  const handleUnlock = async () => {
    if (!canSubmit) return;
    if (needsVaultSetup) {
      const check = validateMasterPasswordStrength(password);
      if (!check.ok) {
        Alert.alert("Password too weak", check.message);
        return;
      }
      if (password !== confirmPassword) {
        Alert.alert(
          "Passwords don’t match",
          "Re-enter your Master Password so both fields match.",
        );
        return;
      }
    }
    setBusy(true);
    try {
      const shouldPromptAutofill = needsVaultSetup || freshLogin === "1";
      const navigateToVault = () => {
        if (shouldPromptAutofill) {
          markPendingAutofillPrompt();
        }
        router.replace("/(tabs)");
      };

      if (needsVaultSetup) {
        await createVaultWithMasterPassword(password);
        setPassword("");
        setConfirmPassword("");
      } else if (usePinMode) {
        await unlockWithPin(pin);
        setPin("");
        navigateToVault();
        return;
      } else {
        await unlockWithMasterPassword(password);
        setPassword("");
      }

      if (shouldPromptAutofill) {
        markPendingAutofillPrompt();
      }

      if (!biometricsEnabled) {
        const [cap, alreadyPrompted] = await Promise.all([
          getBiometricCapability().catch(() => ({
            available: false,
            label: "Biometrics",
          })),
          SecureStore.getItemAsync(BIOMETRIC_PROMPTED_KEY).catch(() => null),
        ]);
        if (cap.available && !alreadyPrompted) {
          router.replace({
            pathname: "/(auth)/biometrics-setup",
            params: { promptAutofill: shouldPromptAutofill ? "1" : "0" },
          });
          return;
        }
      }
      clearPendingOnboardingPassword();
      navigateToVault();
    } catch (err) {
      if (usePinMode) setPin("");
      Alert.alert(
        needsVaultSetup ? "Vault setup failed" : "Incorrect password",
        friendlyUnlockError(err, needsVaultSetup),
      );
    } finally {
      setBusy(false);
    }
  };

  const handleBiometricUnlock = useCallback(
    async (silent = false) => {
      if (busy) return;
      setBusy(true);
      setBioPrompting(true);
      try {
        const ok = await unlockWithBiometric();
        if (!ok) {
          if (!silent) {
            Alert.alert(
              "Master Password required",
              "Biometric unlock was invalidated or cancelled. Enter your Master Password to unlock.",
            );
          }
          return;
        }
        router.replace("/(tabs)");
      } catch (err) {
        Alert.alert(
          "Unlock failed",
          err instanceof Error ? err.message : "Could not unlock vault.",
        );
      } finally {
        setBioPrompting(false);
        setBusy(false);
      }
    },
    [busy, unlockWithBiometric],
  );

  const handleLogOut = () => {
    Alert.alert(
      "Log out of PassLuma?",
      "You will need an email verification code to sign back in on this device.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Log out",
          style: "destructive",
          onPress: () => {
            setPassword("");
            setConfirmPassword("");
            setPin("");
            void handleDeviceRevoked().then(() => {
              router.replace("/");
            });
          },
        },
      ],
    );
  };

  useEffect(() => {
    if (
      !biometricsEnabled ||
      !bioLabel ||
      needsVaultSetup ||
      checkingVaultSetup ||
      authState !== "VAULT_LOCKED" ||
      manual === "1" ||
      autoPromptedRef.current
    ) {
      return;
    }
    const trigger = () => {
      if (autoPromptedRef.current || AppState.currentState !== "active") return;
      autoPromptedRef.current = true;
      void handleBiometricUnlock(true);
    };
    if (AppState.currentState === "active") {
      trigger();
      return;
    }
    const sub = AppState.addEventListener("change", trigger);
    return () => sub.remove();
  }, [
    authState,
    bioLabel,
    biometricsEnabled,
    checkingVaultSetup,
    handleBiometricUnlock,
    manual,
    needsVaultSetup,
  ]);

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
      <KeyboardAvoidingView
        behavior={Platform.OS === "ios" ? "padding" : "height"}
        style={styles.flex}
      >
        {/* header: `<` + `Next` during fresh sign-in; `Log out` + `Unlock` when locked */}
        <View style={styles.header}>
          {isFreshSignIn ? (
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Back"
              onPress={() => {
                setPassword("");
                setConfirmPassword("");
                returnToWelcome();
                safeGoBack("/(auth)/email");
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
          ) : (
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Log out"
              onPress={handleLogOut}
            >
              <GlassSurface
                interactive
                style={styles.pillBtn}
                fallbackStyle={{
                  backgroundColor: theme.card,
                  borderWidth: 1,
                  borderColor: theme.cardBorder,
                }}
              >
                <Text style={[styles.pillText, { color: theme.textPrimary }]}>
                  Log out
                </Text>
              </GlassSurface>
            </Pressable>
          )}

          {!bioPrompting ? (
            <Pressable
              accessibilityRole="button"
              disabled={!canSubmit}
              onPress={() => void handleUnlock()}
              style={{ opacity: canSubmit ? 1 : 0.45 }}
            >
              <GlassSurface
                interactive={canSubmit}
                style={styles.pillBtn}
                fallbackStyle={{
                  backgroundColor: theme.card,
                  borderWidth: 1,
                  borderColor: theme.cardBorder,
                }}
              >
                {busy ? (
                  <ActivityIndicator size="small" color={theme.accentBright} />
                ) : (
                  <Text
                    style={[
                      styles.pillText,
                      {
                        color: canSubmit ? theme.textPrimary : theme.textMuted,
                      },
                    ]}
                  >
                    {needsVaultSetup
                      ? "Create"
                      : isFreshSignIn
                        ? "Next"
                        : "Unlock"}
                  </Text>
                )}
              </GlassSurface>
            </Pressable>
          ) : (
            <View style={styles.headerSpacer} />
          )}
        </View>

        <View style={styles.body}>
          {/* Brand row: logo + PASSLUMA wordmark */}
          <View style={styles.brandRow}>
            <Image
              source={passlumaLogo}
              style={styles.brandLogo}
              resizeMode="contain"
            />
            <Text style={[styles.brand, { color: theme.accentBright }]}>
              PASSLUMA
            </Text>
          </View>
          <Text
            style={[
              styles.emailText,
              {
                color: theme.textMuted,
                marginBottom: needsVaultSetup ? 12 : 34,
              },
            ]}
          >
            {email ?? "Signed-in account"}
          </Text>

          {checkingVaultSetup ? (
            <View style={styles.bioLockedWrap}>
              <ActivityIndicator size="large" color={theme.accentBright} />
              <Text style={[styles.bioLockedText, { color: theme.textMuted }]}>
                Checking your vault…
              </Text>
            </View>
          ) : bioPrompting && bioLabel ? (
            <View style={styles.bioLockedWrap}>
              <Text style={[styles.bioLockedText, { color: theme.textMuted }]}>
                Locked with {bioLabel}
              </Text>
              <Ionicons
                name={bioIconName}
                size={52}
                color={theme.textMuted}
                style={styles.bioLockedIcon}
              />
            </View>
          ) : (
            <>
              {needsVaultSetup ? (
                <Text style={[styles.setupHint, { color: theme.textMuted }]}>
                  Create a Master Password (at least 10 characters) to encrypt
                  your new vault.
                </Text>
              ) : bioLabel ? (
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={`Unlock with ${bioLabel}`}
                  onPress={() => void handleBiometricUnlock(false)}
                  style={({ pressed }) => [
                    styles.bioIconTrigger,
                    pressed && { opacity: 0.65 },
                  ]}
                >
                  <Ionicons
                    name={bioIconName}
                    size={42}
                    color={theme.textPrimary}
                  />
                </Pressable>
              ) : null}

              <View
                style={[
                  styles.inputBox,
                  {
                    borderColor: primaryFocused
                      ? theme.accentPrimary
                      : theme.cardBorder,
                    borderWidth: primaryFocused ? 1.5 : 1,
                    backgroundColor: theme.card,
                  },
                ]}
              >
                {!needsVaultSetup && usePinMode ? (
                  <View style={styles.inputCol}>
                    <Text
                      style={[
                        styles.inputLabel,
                        {
                          color: primaryFocused
                            ? theme.accentBright
                            : theme.textMuted,
                        },
                      ]}
                    >
                      6-digit PIN
                    </Text>
                    <TextInput
                      autoFocus
                      editable={!busy}
                      keyboardType="number-pad"
                      maxLength={6}
                      placeholder="Enter 6-digit PIN"
                      placeholderTextColor={theme.textMuted}
                      returnKeyType="done"
                      secureTextEntry
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={pin}
                      onBlur={() => setPrimaryFocused(false)}
                      onChangeText={(v) =>
                        setPin(v.replace(/\D/g, "").slice(0, 6))
                      }
                      onFocus={() => setPrimaryFocused(true)}
                      onSubmitEditing={() => void handleUnlock()}
                    />
                  </View>
                ) : (
                  <>
                    <View style={styles.inputCol}>
                      <Text
                        style={[
                          styles.inputLabel,
                          {
                            color: primaryFocused
                              ? theme.accentBright
                              : theme.textMuted,
                          },
                        ]}
                      >
                        {needsVaultSetup
                          ? "New Master Password"
                          : "Master Password"}
                      </Text>
                      <TextInput
                        autoCapitalize="none"
                        autoCorrect={false}
                        autoFocus={!biometricsEnabled || manual === "1" || needsVaultSetup}
                        editable={!busy}
                        placeholder={
                          needsVaultSetup
                            ? "Create Master Password"
                            : "Enter Master Password"
                        }
                        placeholderTextColor={theme.textMuted}
                        returnKeyType={needsVaultSetup ? "next" : "done"}
                        secureTextEntry={!revealed}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={password}
                        onBlur={() => setPrimaryFocused(false)}
                        onChangeText={setPassword}
                        onFocus={() => setPrimaryFocused(true)}
                        onSubmitEditing={() => {
                          if (!needsVaultSetup) void handleUnlock();
                        }}
                      />
                    </View>
                    {password.length > 0 ? (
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
                          size={22}
                          color={theme.accentBright}
                        />
                      </Pressable>
                    ) : null}
                  </>
                )}
              </View>

              {needsVaultSetup ? (
                <View
                  style={[
                    styles.inputBox,
                    styles.confirmBox,
                    {
                      borderColor: confirmFocused
                        ? theme.accentPrimary
                        : theme.cardBorder,
                      borderWidth: confirmFocused ? 1.5 : 1,
                      backgroundColor: theme.card,
                    },
                  ]}
                >
                  <View style={styles.inputCol}>
                    <Text
                      style={[
                        styles.inputLabel,
                        {
                          color: confirmFocused
                            ? theme.accentBright
                            : theme.textMuted,
                        },
                      ]}
                    >
                      Confirm Master Password
                    </Text>
                    <TextInput
                      autoCapitalize="none"
                      autoCorrect={false}
                      editable={!busy}
                      placeholder="Re-enter Master Password"
                      placeholderTextColor={theme.textMuted}
                      returnKeyType="done"
                      secureTextEntry={!revealed}
                      style={[styles.input, { color: theme.textPrimary }]}
                      value={confirmPassword}
                      onBlur={() => setConfirmFocused(false)}
                      onChangeText={setConfirmPassword}
                      onFocus={() => setConfirmFocused(true)}
                      onSubmitEditing={() => void handleUnlock()}
                    />
                  </View>
                </View>
              ) : null}

              {!needsVaultSetup && pinEnabled ? (
                <Pressable
                  accessibilityRole="button"
                  onPress={() => {
                    setUsePinMode((m) => !m);
                    setPin("");
                  }}
                  style={styles.secondaryLinkBtn}
                >
                  <Text
                    style={[styles.forgotText, { color: theme.accentBright }]}
                  >
                    {usePinMode
                      ? "Use Master Password"
                      : "Unlock with 6-digit PIN"}
                  </Text>
                </Pressable>
              ) : null}

              {!needsVaultSetup ? (
                <Pressable
                  accessibilityRole="button"
                  onPress={() => router.push("/(auth)/recover")}
                  style={styles.forgotBtn}
                >
                  <Text style={[styles.forgotText, { color: theme.accentBright }]}>
                    Forgot your password?
                  </Text>
                </Pressable>
              ) : null}
            </>
          )}
        </View>
      </KeyboardAvoidingView>

      {busy && !bioPrompting ? (
        <View style={styles.hudOverlay} pointerEvents="auto">
          <View
            style={[
              styles.hudCard,
              {
                backgroundColor: theme.dark
                  ? "rgba(30, 34, 38, 0.94)"
                  : "rgba(255, 255, 255, 0.96)",
                borderColor: theme.cardBorder,
              },
            ]}
          >
            <ActivityIndicator size="large" color={theme.accentBright} />
          </View>
        </View>
      ) : null}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  flex: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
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
  pillBtn: {
    height: 40,
    paddingHorizontal: 20,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  pillText: { fontSize: 15, fontWeight: "600" },
  headerSpacer: { width: 84 },
  body: { flex: 1, paddingHorizontal: 20, paddingTop: 48 },
  brandRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 10,
    marginBottom: 10,
  },
  brandLogo: {
    width: 32,
    height: 32,
    borderRadius: 8,
  },
  brand: {
    fontSize: 22,
    fontWeight: "800",
    letterSpacing: 1.2,
  },
  emailText: {
    fontSize: 15,
    textAlign: "center",
    marginBottom: 34,
  },
  setupHint: {
    fontSize: 14,
    lineHeight: 20,
    textAlign: "center",
    marginBottom: 24,
    paddingHorizontal: 8,
  },
  confirmBox: {
    marginTop: 12,
  },
  bioLockedWrap: {
    alignItems: "center",
    paddingTop: 56,
    gap: 20,
  },
  bioLockedText: {
    fontSize: 16,
    fontWeight: "500",
  },
  bioLockedIcon: {
    opacity: 0.75,
  },
  bioIconTrigger: {
    alignSelf: "center",
    padding: 12,
    marginBottom: 34,
  },
  inputBox: {
    flexDirection: "row",
    alignItems: "center",
    borderWidth: 1.5,
    borderRadius: 16,
    paddingHorizontal: 16,
    paddingVertical: 12,
  },
  inputCol: { flex: 1 },
  inputLabel: { fontSize: 12, fontWeight: "600", marginBottom: 4 },
  input: { fontSize: 16, paddingVertical: 2 },
  eyeBtn: { paddingLeft: 12, paddingVertical: 6 },
  secondaryLinkBtn: {
    alignSelf: "center",
    marginTop: 20,
    paddingVertical: 6,
  },
  forgotBtn: {
    alignSelf: "center",
    marginTop: 28,
    paddingVertical: 8,
  },
  forgotText: { fontSize: 15, fontWeight: "600" },
  hudOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    backgroundColor: "rgba(0, 0, 0, 0.35)",
    alignItems: "center",
    justifyContent: "center",
    zIndex: 100,
  },
  hudCard: {
    width: 88,
    height: 88,
    borderRadius: 22,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
    shadowColor: "#000000",
    shadowOpacity: 0.25,
    shadowRadius: 16,
    shadowOffset: { width: 0, height: 6 },
    elevation: 10,
  },
});
