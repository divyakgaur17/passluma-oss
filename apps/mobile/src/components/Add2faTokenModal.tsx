import { Ionicons } from "@expo/vector-icons";
import type { CredentialRecordPlaintext } from "@passluma/crypto";
import { isValidTotpSetup, parseUrlInfo } from "@passluma/vault-core";
import {
  CameraView,
  scanFromURLAsync,
  useCameraPermissions,
} from "expo-camera";
import { File } from "expo-file-system";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Linking,
  Modal,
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
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";
import { VaultItemIcon } from "./VaultItemIcon";

type Step = "intro" | "manual" | "scan";

export type Add2faTokenModalProps = {
  visible: boolean;
  loginTitle: string;
  loginUrl: string;
  currentTotp: string;
  onClose: () => void;
  onSaveTotp: (totp: string) => void;
};

function resolveDomain(url: string, title: string): {
  label: string;
  openUrl: string | null;
} {
  const trimmedUrl = url.trim();
  if (trimmedUrl) {
    const parsed = parseUrlInfo(trimmedUrl);
    if (parsed.hostname) {
      const cleanHost = parsed.hostname.replace(/^www\./i, "");
      const openUrl = /^https?:\/\//i.test(trimmedUrl)
        ? trimmedUrl
        : `https://${parsed.hostname}`;
      return { label: cleanHost, openUrl };
    }
  }
  const cleanTitle = title.trim();
  return {
    label: cleanTitle || "this website",
    openUrl: null,
  };
}

export function Add2faTokenModal({
  visible,
  loginTitle,
  loginUrl,
  currentTotp,
  onClose,
  onSaveTotp,
}: Add2faTokenModalProps) {
  const colorScheme = useColorScheme();
  const isDark = colorScheme !== "light";
  const theme = getMobileTheme(colorScheme);
  const [permission, requestPermission] = useCameraPermissions();

  const [step, setStep] = useState<Step>("intro");
  const [setupCode, setSetupCode] = useState("");
  const [manualError, setManualError] = useState<string | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [uploadingImage, setUploadingImage] = useState(false);
  const scanLockedRef = useRef(false);

  const { label: domainLabel, openUrl } = useMemo(
    () => resolveDomain(loginUrl, loginTitle),
    [loginTitle, loginUrl],
  );

  const previewItem = useMemo<CredentialRecordPlaintext>(() => {
    const now = new Date().toISOString();
    return {
      schema: 1,
      title: loginTitle.trim() || domainLabel,
      url: loginUrl.trim(),
      username: "",
      password: "",
      notes: "",
      favorite: false,
      custom: [],
      createdAt: now,
      updatedAt: now,
    };
  }, [domainLabel, loginTitle, loginUrl]);

  useEffect(() => {
    if (!visible) {
      setStep("intro");
      setSetupCode("");
      setManualError(null);
      setScanError(null);
      setUploadingImage(false);
      scanLockedRef.current = false;
    } else {
      setSetupCode(currentTotp);
      setManualError(null);
      setScanError(null);
      scanLockedRef.current = false;
    }
  }, [currentTotp, visible]);

  const handleOpenWebsite = useCallback(() => {
    if (!openUrl) return;
    void Linking.openURL(openUrl).catch(() => {
      Alert.alert("Couldn't open website", `Visit ${domainLabel} in your browser to turn on 2FA.`);
    });
  }, [domainLabel, openUrl]);

  const handleOpenCamera = useCallback(async () => {
    setScanError(null);
    scanLockedRef.current = false;
    if (!permission?.granted) {
      const res = await requestPermission();
      if (!res.granted) {
        Alert.alert(
          "Camera access required",
          "Allow camera access in Settings to scan a 2FA QR code, or choose Enter setup code instead.",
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
  }, [permission?.granted, requestPermission]);

  const handleUploadQrScreenshot = useCallback(async () => {
    if (uploadingImage) return;
    setUploadingImage(true);
    try {
      const picked = await File.pickFileAsync({
        multipleFiles: false,
        mimeTypes: "image/*",
      });
      if (picked.canceled || !picked.result) {
        return;
      }
      const results = await scanFromURLAsync(picked.result.uri, ["qr"]);
      const matched = results.find(
        (r) => typeof r.data === "string" && isValidTotpSetup(r.data.trim()),
      );
      if (!matched?.data) {
        Alert.alert(
          "No 2FA QR code found",
          "We couldn't find a valid authenticator QR code in that image. Try another screenshot or tap Enter setup code.",
        );
        return;
      }
      onSaveTotp(matched.data.trim());
      onClose();
    } catch {
      Alert.alert(
        "Couldn't read screenshot",
        "Try selecting another image or enter the setup code manually.",
      );
    } finally {
      setUploadingImage(false);
    }
  }, [onClose, onSaveTotp, uploadingImage]);

  const handleBarcodeScanned = useCallback(
    (result: { data?: string }) => {
      if (step !== "scan" || scanLockedRef.current || !result.data) return;
      const trimmed = result.data.trim();
      if (!isValidTotpSetup(trimmed)) {
        setScanError("This QR code is not a valid 2FA setup token.");
        return;
      }
      scanLockedRef.current = true;
      setScanError(null);
      onSaveTotp(trimmed);
      onClose();
    },
    [onClose, onSaveTotp, step],
  );

  const handleSubmitManual = useCallback(() => {
    const trimmed = setupCode.trim();
    if (!trimmed) return;
    if (!isValidTotpSetup(trimmed)) {
      setManualError("Enter a valid setup code or otpauth:// authenticator key.");
      return;
    }
    setManualError(null);
    onSaveTotp(trimmed);
    onClose();
  }, [onClose, onSaveTotp, setupCode]);

  const handleRemoveExisting = useCallback(() => {
    Alert.alert(
      "Remove 2FA token?",
      `PassLuma will stop generating 2FA verification codes for ${domainLabel}.`,
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Remove",
          style: "destructive",
          onPress: () => {
            onSaveTotp("");
            onClose();
          },
        },
      ],
    );
  }, [domainLabel, onClose, onSaveTotp]);

  const secondaryStepBtnBg = isDark ? "#2A3036" : "#E5EAEE";
  const secondaryActionBg = isDark ? "#143138" : "#DDF0F3";
  const stepBadgeBg = isDark ? "#2B3137" : "#E5EAEE";

  return (
    <Modal
      visible={visible}
      animationType="slide"
      presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
      onRequestClose={() => {
        if (step !== "intro") {
          setStep("intro");
        } else {
          onClose();
        }
      }}
    >
      {step === "scan" ? (
        <View style={styles.scannerRoot}>
          <CameraView
            style={StyleSheet.absoluteFill}
            facing="back"
            barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
            onBarcodeScanned={handleBarcodeScanned}
          />
          <SafeAreaView edges={["top", "bottom"]} style={styles.scannerOverlay}>
            <View style={styles.topRow}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Back"
                onPress={() => {
                  setScanError(null);
                  setStep("intro");
                }}
              >
                <GlassSurface
                  interactive
                  style={styles.circleBtn}
                  fallbackStyle={{
                    backgroundColor: "rgba(19,23,27,0.72)",
                    borderWidth: 1,
                    borderColor: "rgba(255,255,255,0.16)",
                  }}
                >
                  <Ionicons name="chevron-back" size={22} color="#FFFFFF" />
                </GlassSurface>
              </Pressable>
            </View>

            <View style={styles.scannerCenter}>
              <View style={styles.reticle}>
                <View style={[styles.corner, styles.cornerTL]} />
                <View style={[styles.corner, styles.cornerTR]} />
                <View style={[styles.corner, styles.cornerBL]} />
                <View style={[styles.corner, styles.cornerBR]} />
              </View>
              <Text style={styles.scannerCaption}>Add 2FA token</Text>
              {scanError ? (
                <View style={styles.scanErrorPill}>
                  <Text style={styles.scanErrorText}>{scanError}</Text>
                </View>
              ) : null}
            </View>
          </SafeAreaView>
        </View>
      ) : (
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <View
            style={[
              styles.topRow,
              {
                borderBottomWidth: StyleSheet.hairlineWidth,
                borderBottomColor: theme.divider,
              },
            ]}
          >
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={step === "intro" ? "Close" : "Back"}
              onPress={() => {
                if (step === "manual") {
                  setManualError(null);
                  setStep("intro");
                } else {
                  onClose();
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
                  name={step === "intro" ? "close" : "chevron-back"}
                  size={22}
                  color={theme.textPrimary}
                />
              </GlassSurface>
            </Pressable>
          </View>

          {step === "intro" ? (
            <View style={styles.bodyWrap}>
              <ScrollView
                contentContainerStyle={styles.scrollContent}
                showsVerticalScrollIndicator={false}
              >
                <View style={styles.heroIconWrap}>
                  <VaultItemIcon item={previewItem} size="lg" />
                </View>

                <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
                  Add 2FA token
                </Text>
                <Text
                  style={[styles.heroSubtitle, { color: theme.textMuted }]}
                >
                  2-factor authentication (2FA) adds a second step when you sign
                  in to {domainLabel}.
                </Text>

                <View
                  style={[
                    styles.stepsCard,
                    {
                      backgroundColor: theme.card,
                      borderColor: theme.cardBorder,
                    },
                  ]}
                >
                  <Pressable
                    accessibilityRole={openUrl ? "link" : undefined}
                    disabled={!openUrl}
                    onPress={handleOpenWebsite}
                    style={({ pressed }) => [
                      styles.stepRow,
                      openUrl && pressed && { opacity: 0.72 },
                    ]}
                  >
                    <View
                      style={[
                        styles.stepNumBadge,
                        { backgroundColor: stepBadgeBg },
                      ]}
                    >
                      <Text
                        style={[
                          styles.stepNumText,
                          { color: theme.textMuted },
                        ]}
                      >
                        1
                      </Text>
                    </View>
                    <View style={styles.stepCopy}>
                      <Text
                        style={[styles.stepTitle, { color: theme.textPrimary }]}
                      >
                        Open {domainLabel}
                      </Text>
                      <Text
                        style={[
                          styles.stepDesc,
                          { color: theme.textMuted },
                        ]}
                      >
                        Go to the security settings and turn on 2FA.
                      </Text>
                    </View>
                    {openUrl ? (
                      <Ionicons
                        name="open-outline"
                        size={20}
                        color={theme.accentBright}
                        style={styles.stepActionIcon}
                      />
                    ) : null}
                  </Pressable>

                  <View style={[styles.stepRow, { marginTop: 18 }]}>
                    <View
                      style={[
                        styles.stepNumBadge,
                        { backgroundColor: stepBadgeBg },
                      ]}
                    >
                      <Text
                        style={[
                          styles.stepNumText,
                          { color: theme.textMuted },
                        ]}
                      >
                        2
                      </Text>
                    </View>
                    <View style={styles.stepCopy}>
                      <Text
                        style={[styles.stepTitle, { color: theme.textPrimary }]}
                      >
                        In PassLuma
                      </Text>
                      <Text
                        style={[
                          styles.stepDesc,
                          { color: theme.textMuted },
                        ]}
                      >
                        Add the token with the QR code or setup code from{" "}
                        {domainLabel}.
                      </Text>
                    </View>
                  </View>

                  <Pressable
                    accessibilityRole="button"
                    onPress={() => {
                      setManualError(null);
                      setStep("manual");
                    }}
                    style={({ pressed }) => [
                      styles.cardSecondaryBtn,
                      { backgroundColor: secondaryStepBtnBg },
                      pressed && { opacity: 0.8 },
                    ]}
                  >
                    <Text
                      style={[
                        styles.cardSecondaryBtnText,
                        { color: theme.textPrimary },
                      ]}
                    >
                      Enter setup code
                    </Text>
                  </Pressable>
                </View>

                {currentTotp.trim().length > 0 ? (
                  <Pressable
                    accessibilityRole="button"
                    onPress={handleRemoveExisting}
                    style={({ pressed }) => [
                      styles.removeBtn,
                      pressed && { opacity: 0.7 },
                    ]}
                  >
                    <Text style={[styles.removeBtnText, { color: theme.danger }]}>
                      Remove existing 2FA token
                    </Text>
                  </Pressable>
                ) : null}
              </ScrollView>

              <View style={styles.bottomActions}>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => void handleOpenCamera()}
                  style={({ pressed }) => [
                    styles.primaryPill,
                    { backgroundColor: theme.accentPrimary },
                    pressed && { opacity: 0.88 },
                  ]}
                >
                  <Text style={styles.primaryPillText}>Scan QR code</Text>
                </Pressable>

                <Pressable
                  accessibilityRole="button"
                  disabled={uploadingImage}
                  onPress={() => void handleUploadQrScreenshot()}
                  style={({ pressed }) => [
                    styles.secondaryPill,
                    { backgroundColor: secondaryActionBg },
                    pressed && { opacity: 0.82 },
                  ]}
                >
                  {uploadingImage ? (
                    <ActivityIndicator size="small" color={theme.accentBright} />
                  ) : (
                    <Text
                      style={[
                        styles.secondaryPillText,
                        { color: theme.accentBright },
                      ]}
                    >
                      Upload QR code screenshot
                    </Text>
                  )}
                </Pressable>
              </View>
            </View>
          ) : (
            <KeyboardAvoidingView
              behavior={Platform.OS === "ios" ? "padding" : undefined}
              style={styles.bodyWrap}
            >
              <ScrollView
                contentContainerStyle={styles.scrollContent}
                keyboardShouldPersistTaps="handled"
                showsVerticalScrollIndicator={false}
              >
                <View style={styles.heroIconWrap}>
                  <VaultItemIcon item={previewItem} size="lg" />
                </View>

                <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
                  Add 2FA token for {domainLabel}
                </Text>
                <Text
                  style={[styles.heroSubtitle, { color: theme.textMuted }]}
                >
                  Look for a link like “Can&apos;t scan the QR code?” on{" "}
                  {domainLabel}. The setup code may also be called a key or
                  authenticator key.
                </Text>

                <View
                  style={[
                    styles.setupInputBox,
                    {
                      backgroundColor: theme.card,
                      borderColor: manualError
                        ? theme.danger
                        : theme.accentBright,
                    },
                  ]}
                >
                  <Text
                    style={[
                      styles.setupInputLabel,
                      {
                        color: manualError ? theme.danger : theme.accentBright,
                      },
                    ]}
                  >
                    Setup code
                  </Text>
                  <TextInput
                    autoFocus
                    autoCapitalize="none"
                    autoCorrect={false}
                    placeholder="Setup code"
                    placeholderTextColor={theme.textMuted}
                    returnKeyType="done"
                    value={setupCode}
                    onChangeText={(text) => {
                      setSetupCode(text);
                      if (manualError) setManualError(null);
                    }}
                    onSubmitEditing={handleSubmitManual}
                    style={[
                      styles.setupInput,
                      { color: theme.textPrimary },
                    ]}
                  />
                </View>

                {manualError ? (
                  <Text style={[styles.errorText, { color: theme.danger }]}>
                    {manualError}
                  </Text>
                ) : null}

                <Pressable
                  accessibilityRole="button"
                  disabled={!setupCode.trim()}
                  onPress={handleSubmitManual}
                  style={({ pressed }) => [
                    styles.primaryPill,
                    {
                      marginTop: 18,
                      backgroundColor: setupCode.trim()
                        ? theme.accentPrimary
                        : secondaryActionBg,
                    },
                    pressed && setupCode.trim() && { opacity: 0.88 },
                  ]}
                >
                  <Text
                    style={[
                      styles.primaryPillText,
                      !setupCode.trim() && { color: theme.textMuted },
                    ]}
                  >
                    Add 2FA token
                  </Text>
                </Pressable>
              </ScrollView>
            </KeyboardAvoidingView>
          )}
        </SafeAreaView>
      )}
    </Modal>
  );
}

const styles = StyleSheet.create({
  safe: {
    flex: 1,
  },
  topRow: {
    flexDirection: "row",
    alignItems: "center",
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
  bodyWrap: {
    flex: 1,
  },
  scrollContent: {
    paddingHorizontal: 20,
    paddingTop: 22,
    paddingBottom: 24,
  },
  heroIconWrap: {
    marginBottom: 22,
  },
  heroTitle: {
    fontSize: 28,
    fontWeight: "600",
    letterSpacing: -0.4,
    lineHeight: 34,
  },
  heroSubtitle: {
    fontSize: 16,
    lineHeight: 23,
    marginTop: 10,
  },
  stepsCard: {
    marginTop: 24,
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 18,
  },
  stepRow: {
    flexDirection: "row",
    alignItems: "flex-start",
  },
  stepNumBadge: {
    width: 30,
    height: 30,
    borderRadius: 8,
    alignItems: "center",
    justifyContent: "center",
    marginTop: 2,
    marginRight: 14,
  },
  stepNumText: {
    fontSize: 13,
    fontWeight: "600",
  },
  stepCopy: {
    flex: 1,
  },
  stepTitle: {
    fontSize: 16,
    fontWeight: "500",
    lineHeight: 21,
  },
  stepDesc: {
    fontSize: 15,
    lineHeight: 21,
    marginTop: 2,
  },
  stepActionIcon: {
    marginLeft: 10,
    marginTop: 4,
  },
  cardSecondaryBtn: {
    marginTop: 22,
    height: 48,
    borderRadius: 24,
    alignItems: "center",
    justifyContent: "center",
  },
  cardSecondaryBtnText: {
    fontSize: 16,
    fontWeight: "500",
  },
  removeBtn: {
    marginTop: 18,
    alignItems: "center",
    paddingVertical: 10,
  },
  removeBtnText: {
    fontSize: 15,
    fontWeight: "500",
  },
  bottomActions: {
    paddingHorizontal: 20,
    paddingBottom: 14,
    paddingTop: 8,
    gap: 10,
  },
  primaryPill: {
    height: 52,
    borderRadius: 26,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryPillText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
  secondaryPill: {
    height: 52,
    borderRadius: 26,
    alignItems: "center",
    justifyContent: "center",
  },
  secondaryPillText: {
    fontSize: 16,
    fontWeight: "500",
  },
  setupInputBox: {
    marginTop: 24,
    borderRadius: 16,
    borderWidth: 1.5,
    paddingHorizontal: 16,
    paddingTop: 10,
    paddingBottom: 12,
  },
  setupInputLabel: {
    fontSize: 12.5,
    fontWeight: "500",
    marginBottom: 4,
  },
  setupInput: {
    fontSize: 17,
    paddingVertical: 2,
  },
  errorText: {
    fontSize: 13.5,
    marginTop: 8,
    paddingHorizontal: 4,
  },
  scannerRoot: {
    flex: 1,
    backgroundColor: "#000000",
  },
  scannerOverlay: {
    flex: 1,
  },
  scannerCenter: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingBottom: 60,
  },
  reticle: {
    width: 248,
    height: 248,
    position: "relative",
  },
  corner: {
    position: "absolute",
    width: 44,
    height: 44,
    borderColor: "#FFFFFF",
  },
  cornerTL: {
    top: 0,
    left: 0,
    borderTopWidth: 4,
    borderLeftWidth: 4,
    borderTopLeftRadius: 20,
  },
  cornerTR: {
    top: 0,
    right: 0,
    borderTopWidth: 4,
    borderRightWidth: 4,
    borderTopRightRadius: 20,
  },
  cornerBL: {
    bottom: 0,
    left: 0,
    borderBottomWidth: 4,
    borderLeftWidth: 4,
    borderBottomLeftRadius: 20,
  },
  cornerBR: {
    bottom: 0,
    right: 0,
    borderBottomWidth: 4,
    borderRightWidth: 4,
    borderBottomRightRadius: 20,
  },
  scannerCaption: {
    marginTop: 34,
    color: "#FFFFFF",
    fontSize: 20,
    fontWeight: "600",
    textShadowColor: "rgba(0,0,0,0.65)",
    textShadowOffset: { width: 0, height: 1 },
    textShadowRadius: 6,
  },
  scanErrorPill: {
    marginTop: 16,
    backgroundColor: "rgba(217,56,56,0.92)",
    paddingHorizontal: 16,
    paddingVertical: 8,
    borderRadius: 20,
  },
  scanErrorText: {
    color: "#FFFFFF",
    fontSize: 13.5,
    fontWeight: "500",
  },
});
