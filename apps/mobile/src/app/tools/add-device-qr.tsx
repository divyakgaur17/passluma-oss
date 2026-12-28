import { Ionicons } from "@expo/vector-icons";
import { CameraView, useCameraPermissions } from "expo-camera";
import * as LocalAuthentication from "expo-local-authentication";
import { useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Linking,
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
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { safeGoBack } from "../../lib/navigation";
import {
  isQrPairingExpired,
  parseQrPairingUri,
  type ParsedQrPairingPayload,
} from "../../lib/qr-pairing";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

type PairingStep = "intro" | "scan" | "confirm" | "success";

export default function AddDeviceQrScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { apiClient, verifyMasterPassword } = useVault();
  const { pairUri } = useLocalSearchParams<{ pairUri?: string }>();
  const [permission, requestPermission] = useCameraPermissions();

  const [step, setStep] = useState<PairingStep>("intro");
  const [scanned, setScanned] = useState<ParsedQrPairingPayload | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [approving, setApproving] = useState(false);
  const [needsPasswordAuth, setNeedsPasswordAuth] = useState(false);
  const [masterPassword, setMasterPassword] = useState("");
  const [passwordError, setPasswordError] = useState<string | null>(null);
  const [approvedDeviceLabel, setApprovedDeviceLabel] = useState<string | null>(
    null,
  );
  const [nowSec, setNowSec] = useState(() => Math.floor(Date.now() / 1000));

  useEffect(() => {
    if (!pairUri) return;
    const parsed = parseQrPairingUri(pairUri);
    if (!parsed) {
      Alert.alert(
        "Invalid QR code",
        "This QR code is not a valid PassLuma device pairing code.",
      );
      return;
    }
    if (isQrPairingExpired(parsed)) {
      Alert.alert(
        "QR code expired",
        "This pairing QR code has expired. Refresh the QR code on your new device and try again.",
      );
      return;
    }
    setScanned(parsed);
    setScanError(null);
    setStep("confirm");
  }, [pairUri]);

  useEffect(() => {
    if (step !== "confirm") {
      setMasterPassword("");
      setPasswordError(null);
      return;
    }
    let active = true;
    void Promise.all([
      LocalAuthentication.hasHardwareAsync(),
      LocalAuthentication.isEnrolledAsync(),
    ])
      .then(([hasHardware, isEnrolled]) => {
        if (active) setNeedsPasswordAuth(!(hasHardware && isEnrolled));
      })
      .catch(() => {
        if (active) setNeedsPasswordAuth(true);
      });
    const timer = setInterval(() => {
      setNowSec(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => {
      active = false;
      clearInterval(timer);
    };
  }, [step]);

  const handleOpenScanner = async () => {
    setScanError(null);
    if (!permission?.granted) {
      const res = await requestPermission();
      if (!res.granted) {
        Alert.alert(
          "Camera access required",
          "Allow camera access in Settings so PassLuma can scan your new device's QR code.",
          [
            { text: "Cancel", style: "cancel" },
            {
              text: "Open Settings",
              onPress: () => void Linking.openSettings(),
            },
          ],
        );
        return;
      }
    }
    setStep("scan");
  };

  const handleBarcodeScanned = useCallback(
    (result: { data?: string }) => {
      if (step !== "scan" || !result.data) return;
      const parsed = parseQrPairingUri(result.data);
      if (!parsed) {
        setScanError(
          "This QR code is not a valid PassLuma device pairing code.",
        );
        return;
      }
      if (isQrPairingExpired(parsed)) {
        setScanError(
          "This pairing QR code has expired. Refresh the QR code on your new device and try again.",
        );
        return;
      }
      setScanError(null);
      setScanned(parsed);
      setStep("confirm");
    },
    [step],
  );

  const handleApproveDevice = async () => {
    if (!scanned || approving) return;
    if (!apiClient) {
      Alert.alert("Offline", "Connect to the internet to approve this device.");
      return;
    }
    if (isQrPairingExpired(scanned)) {
      Alert.alert(
        "QR code expired",
        "Refresh the QR code on your new device and scan it again.",
      );
      setStep("scan");
      return;
    }

    setApproving(true);
    setPasswordError(null);
    try {
      // SEC-38: Require explicit local biometric/device authentication, or fall
      // back to Master Password verification when biometrics are unavailable.
      const hasHardware = await LocalAuthentication.hasHardwareAsync();
      const isEnrolled = await LocalAuthentication.isEnrolledAsync();
      if (hasHardware && isEnrolled) {
        const authRes = await LocalAuthentication.authenticateAsync({
          promptMessage: "Approve new PassLuma device",
          cancelLabel: "Cancel",
          fallbackLabel: "Use passcode",
        });
        if (!authRes.success) {
          setApproving(false);
          return;
        }
      } else {
        setNeedsPasswordAuth(true);
        if (!masterPassword) {
          setPasswordError(
            "Enter your Master Password to approve this device.",
          );
          setApproving(false);
          return;
        }
        const ok = await verifyMasterPassword(masterPassword);
        if (!ok) {
          setPasswordError("Incorrect Master Password.");
          setApproving(false);
          return;
        }
        setMasterPassword("");
      }

      const sessionRes = await apiClient.createDeviceSession();
      const confirmed = await apiClient.confirmQrDeviceApproval({
        session: sessionRes.session,
        pairing: scanned.pairing,
        challengeId: scanned.challengeId,
        nonce: scanned.nonce,
        candidatePubKeyThumbprint: scanned.candidatePubKeyThumbprint,
      });

      setApprovedDeviceLabel(
        confirmed.deviceLabel ?? scanned.deviceLabel ?? "New browser or device",
      );
      setStep("success");
    } catch (err) {
      Alert.alert(
        "Approval failed",
        err instanceof Error
          ? err.message
          : "Could not approve this device. Refresh the QR code and try again.",
      );
    } finally {
      setApproving(false);
    }
  };

  const remainingSec =
    scanned?.expiresAt !== undefined
      ? Math.max(0, scanned.expiresAt - nowSec)
      : null;

  return (
    <SafeAreaView
      edges={["top", "bottom"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <View style={styles.header}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={step === "intro" ? "Close" : "Back"}
          onPress={() => {
            if (step === "scan") {
              setStep("intro");
            } else if (step === "confirm") {
              setStep("scan");
            } else {
              safeGoBack("/settings/devices");
            }
          }}
        >
          <GlassSurface
            interactive
            style={styles.circleBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: 1,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons
              name={
                step === "intro" || step === "success"
                  ? "close"
                  : "chevron-back"
              }
              size={22}
              color={theme.textPrimary}
            />
          </GlassSurface>
        </Pressable>

        <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
          Add new device
        </Text>

        <View style={styles.spacer} />
      </View>

      {step === "intro" ? (
        <View style={styles.flex}>
          <ScrollView
            contentContainerStyle={styles.introContent}
            showsVerticalScrollIndicator={false}
          >
            <Text style={[styles.headline, { color: theme.textPrimary }]}>
              Log in on your new mobile device with a QR code
            </Text>

            <GroupedCard>
              <View style={styles.stepsBox}>
                <View style={styles.stepRow}>
                  <View
                    style={[
                      styles.stepBadge,
                      {
                        backgroundColor: theme.dark
                          ? "#2B3137"
                          : "#E6ECEF",
                      },
                    ]}
                  >
                    <Text
                      style={[
                        styles.stepBadgeText,
                        { color: theme.textPrimary },
                      ]}
                    >
                      1
                    </Text>
                  </View>
                  <Text style={[styles.stepText, { color: theme.textPrimary }]}>
                    Open PassLuma on your new device and start signing in to
                    display its pairing QR code
                  </Text>
                </View>

                <View style={styles.stepRow}>
                  <View
                    style={[
                      styles.stepBadge,
                      {
                        backgroundColor: theme.dark
                          ? "#2B3137"
                          : "#E6ECEF",
                      },
                    ]}
                  >
                    <Text
                      style={[
                        styles.stepBadgeText,
                        { color: theme.textPrimary },
                      ]}
                    >
                      2
                    </Text>
                  </View>
                  <Text style={[styles.stepText, { color: theme.textPrimary }]}>
                    Return here, then scan the QR code on your new device
                  </Text>
                </View>

                <View style={styles.stepRow}>
                  <View
                    style={[
                      styles.stepBadge,
                      {
                        backgroundColor: theme.dark
                          ? "#2B3137"
                          : "#E6ECEF",
                      },
                    ]}
                  >
                    <Text
                      style={[
                        styles.stepBadgeText,
                        { color: theme.textPrimary },
                      ]}
                    >
                      3
                    </Text>
                  </View>
                  <Text style={[styles.stepText, { color: theme.textPrimary }]}>
                    Follow the prompts on your new device to finish logging in
                  </Text>
                </View>
              </View>
            </GroupedCard>
          </ScrollView>

          <View style={styles.footer}>
            <Pressable
              accessibilityRole="button"
              onPress={() => void handleOpenScanner()}
              style={({ pressed }) => [
                styles.primaryPill,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity: pressed ? 0.85 : 1,
                },
              ]}
            >
              <Text style={styles.primaryPillText}>Scan QR code</Text>
            </Pressable>
          </View>
        </View>
      ) : null}

      {step === "scan" ? (
        <View style={styles.scannerContainer}>
          <View style={styles.cameraFrame}>
            <CameraView
              style={styles.camera}
              facing="back"
              barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
              onBarcodeScanned={handleBarcodeScanned}
            />
            <View pointerEvents="none" style={styles.reticleOverlay}>
              <View
                style={[
                  styles.reticleBox,
                  { borderColor: theme.accentBright },
                ]}
              />
            </View>
          </View>

          <View style={styles.scannerCaptionBox}>
            <Text style={[styles.scannerTitle, { color: theme.textPrimary }]}>
              Scan the QR code on your new device
            </Text>
            <Text style={[styles.scannerSub, { color: theme.textMuted }]}>
              Only PassLuma pairing codes (`passluma://pair`) are accepted.
            </Text>
            {scanError ? (
              <View
                style={[
                  styles.errorBanner,
                  {
                    backgroundColor: theme.dark
                      ? "rgba(240,106,106,0.14)"
                      : "rgba(217,56,56,0.10)",
                    borderColor: theme.danger,
                  },
                ]}
              >
                <Ionicons
                  name="alert-circle-outline"
                  size={18}
                  color={theme.danger}
                />
                <Text style={[styles.errorBannerText, { color: theme.danger }]}>
                  {scanError}
                </Text>
              </View>
            ) : null}
          </View>
        </View>
      ) : null}

      {step === "confirm" && scanned ? (
        <View style={styles.flex}>
          <ScrollView contentContainerStyle={styles.introContent}>
            <View style={styles.confirmHero}>
              <View
                style={[
                  styles.confirmIconTile,
                  { backgroundColor: theme.accentSoft },
                ]}
              >
                <Ionicons
                  name="phone-portrait-outline"
                  size={34}
                  color={theme.accentBright}
                />
              </View>
              <Text style={[styles.confirmTitle, { color: theme.textPrimary }]}>
                Approve this new device?
              </Text>
              <Text style={[styles.confirmSub, { color: theme.textMuted }]}>
                Verify that you initiated this sign-in before approving.
              </Text>
            </View>

            <GroupedCard label="Device details">
              <View style={styles.detailRow}>
                <Text style={[styles.detailLabel, { color: theme.textMuted }]}>
                  {scanned.deviceLabel
                    ? "Claimed device name (unverified)"
                    : "Device"}
                </Text>
                <Text
                  style={[styles.detailValue, { color: theme.textPrimary }]}
                >
                  {scanned.deviceLabel ?? "New browser or device"}
                </Text>
              </View>
              <CardDivider />
              <View style={styles.detailRow}>
                <Text style={[styles.detailLabel, { color: theme.textMuted }]}>
                  Public key fingerprint
                </Text>
                <Text
                  style={[
                    styles.detailValue,
                    styles.mono,
                    { color: theme.textPrimary },
                  ]}
                >
                  {scanned.candidatePubKeyThumbprint.slice(0, 12)}…
                  {scanned.candidatePubKeyThumbprint.slice(-6)}
                </Text>
              </View>
              {remainingSec !== null ? (
                <>
                  <CardDivider />
                  <View style={styles.detailRow}>
                    <Text
                      style={[styles.detailLabel, { color: theme.textMuted }]}
                    >
                      Expires in
                    </Text>
                    <Text
                      style={[
                        styles.detailValue,
                        {
                          color:
                            remainingSec <= 15
                              ? theme.danger
                              : theme.accentBright,
                        },
                      ]}
                    >
                      {remainingSec > 0 ? `${remainingSec}s` : "Expired"}
                    </Text>
                  </View>
                </>
              ) : null}
            </GroupedCard>

            {needsPasswordAuth ? (
              <GroupedCard label="Confirm with Master Password">
                <View style={styles.detailRow}>
                  <Text
                    style={[styles.detailLabel, { color: theme.textMuted }]}
                  >
                    Biometrics aren’t enrolled on this device. Enter your Master
                    Password to authorize pairing.
                  </Text>
                  <TextInput
                    secureTextEntry
                    autoCapitalize="none"
                    autoCorrect={false}
                    value={masterPassword}
                    onChangeText={(text) => {
                      setMasterPassword(text);
                      if (passwordError) setPasswordError(null);
                    }}
                    placeholder="Master Password"
                    placeholderTextColor={theme.textMuted}
                    style={[
                      styles.passwordInput,
                      {
                        color: theme.textPrimary,
                        borderColor: passwordError
                          ? theme.danger
                          : theme.cardBorder,
                        backgroundColor: theme.canvas,
                      },
                    ]}
                  />
                  {passwordError ? (
                    <Text
                      style={[styles.passwordError, { color: theme.danger }]}
                    >
                      {passwordError}
                    </Text>
                  ) : null}
                </View>
              </GroupedCard>
            ) : null}

            <View
              style={[
                styles.zkNote,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                },
              ]}
            >
              <Ionicons
                name="shield-checkmark-outline"
                size={20}
                color={theme.accentBright}
              />
              <Text style={[styles.zkNoteText, { color: theme.textMuted }]}>
                Zero-knowledge guarantee: your Master Password and vault keys
                are never sent through PassLuma servers. You will still enter
                your Master Password on the new device to decrypt your vault.
              </Text>
            </View>
          </ScrollView>

          <View style={styles.footer}>
            <Pressable
              accessibilityRole="button"
              disabled={approving || remainingSec === 0}
              onPress={() => void handleApproveDevice()}
              style={({ pressed }) => [
                styles.primaryPill,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity:
                    approving || remainingSec === 0
                      ? 0.5
                      : pressed
                        ? 0.85
                        : 1,
                },
              ]}
            >
              {approving ? (
                <ActivityIndicator color="#FFFFFF" />
              ) : (
                <Text style={styles.primaryPillText}>
                  {Platform.OS === "ios"
                    ? "Approve with Face ID"
                    : "Approve device"}
                </Text>
              )}
            </Pressable>
          </View>
        </View>
      ) : null}

      {step === "success" ? (
        <View style={styles.flex}>
          <View style={styles.successCenter}>
            <View
              style={[
                styles.successIconTile,
                {
                  backgroundColor: theme.dark
                    ? "rgba(52,199,123,0.16)"
                    : "rgba(29,154,97,0.12)",
                },
              ]}
            >
              <Ionicons
                name="checkmark-circle"
                size={46}
                color={theme.dark ? "#34C77B" : "#1D9A61"}
              />
            </View>
            <Text style={[styles.confirmTitle, { color: theme.textPrimary }]}>
              Device approved
            </Text>
            <Text style={[styles.confirmSub, { color: theme.textMuted }]}>
              {approvedDeviceLabel ?? "Your new device"} is now authorized.
              Return to your new device and enter your Master Password to finish
              unlocking your vault.
            </Text>
          </View>

          <View style={styles.footer}>
            <Pressable
              accessibilityRole="button"
              onPress={() => safeGoBack("/settings/devices")}
              style={({ pressed }) => [
                styles.primaryPill,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity: pressed ? 0.85 : 1,
                },
              ]}
            >
              <Text style={styles.primaryPillText}>Done</Text>
            </Pressable>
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
    paddingVertical: 12,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  spacer: { width: 40 },
  headerTitle: { fontSize: 17, fontWeight: "700" },
  introContent: {
    paddingHorizontal: 18,
    paddingTop: 14,
    paddingBottom: 28,
  },
  headline: {
    fontSize: 28,
    fontWeight: "700",
    lineHeight: 35,
    letterSpacing: -0.4,
    marginBottom: 24,
  },
  stepsBox: {
    padding: 18,
    gap: 22,
  },
  stepRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 14,
  },
  stepBadge: {
    width: 30,
    height: 30,
    borderRadius: 10,
    alignItems: "center",
    justifyContent: "center",
    marginTop: 2,
  },
  stepBadgeText: {
    fontSize: 14,
    fontWeight: "700",
  },
  stepText: {
    flex: 1,
    fontSize: 17,
    lineHeight: 24,
  },
  stepBold: {
    fontWeight: "700",
  },
  footer: {
    paddingHorizontal: 18,
    paddingBottom: 16,
    paddingTop: 8,
  },
  primaryPill: {
    height: 52,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryPillText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
  scannerContainer: {
    flex: 1,
    paddingHorizontal: 18,
    paddingTop: 12,
    gap: 20,
  },
  cameraFrame: {
    width: "100%",
    aspectRatio: 1,
    borderRadius: 24,
    overflow: "hidden",
    backgroundColor: "#000000",
  },
  camera: {
    flex: 1,
  },
  reticleOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    alignItems: "center",
    justifyContent: "center",
  },
  reticleBox: {
    width: 210,
    height: 210,
    borderRadius: 22,
    borderWidth: 2.5,
  },
  scannerCaptionBox: {
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 10,
  },
  scannerTitle: {
    fontSize: 18,
    fontWeight: "700",
    textAlign: "center",
  },
  scannerSub: {
    fontSize: 14,
    textAlign: "center",
    lineHeight: 20,
  },
  errorBanner: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 14,
    paddingVertical: 10,
    borderRadius: 12,
    borderWidth: 1,
    marginTop: 6,
  },
  errorBannerText: {
    flex: 1,
    fontSize: 13,
    fontWeight: "500",
  },
  confirmHero: {
    alignItems: "center",
    paddingVertical: 14,
    marginBottom: 16,
    gap: 8,
  },
  confirmIconTile: {
    width: 68,
    height: 68,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 4,
  },
  confirmTitle: {
    fontSize: 22,
    fontWeight: "700",
    textAlign: "center",
  },
  confirmSub: {
    fontSize: 14,
    lineHeight: 20,
    textAlign: "center",
    paddingHorizontal: 10,
  },
  detailRow: {
    paddingHorizontal: 16,
    paddingVertical: 14,
    gap: 4,
  },
  detailLabel: { fontSize: 12, fontWeight: "500" },
  detailValue: { fontSize: 16, fontWeight: "600" },
  passwordInput: {
    marginTop: 6,
    borderWidth: 1,
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
    fontSize: 15,
  },
  passwordError: {
    marginTop: 4,
    fontSize: 12,
    fontWeight: "500",
  },
  mono: { letterSpacing: 0.4 },
  zkNote: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 10,
    borderRadius: 14,
    borderWidth: 1,
    padding: 14,
  },
  zkNoteText: {
    flex: 1,
    fontSize: 13,
    lineHeight: 19,
  },
  successCenter: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 28,
    gap: 12,
  },
  successIconTile: {
    width: 82,
    height: 82,
    borderRadius: 26,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 4,
  },
});
