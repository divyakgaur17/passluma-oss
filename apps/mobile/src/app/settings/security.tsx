import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useEffect, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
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

const AUTO_LOCK_OPTIONS: { label: string; ms: number }[] = [
  { label: "1 minute", ms: 60_000 },
  { label: "5 minutes", ms: 5 * 60_000 },
  { label: "15 minutes", ms: 15 * 60_000 },
  { label: "Never", ms: -1 },
];

function formatTimeoutLabel(ms: number): string {
  const match = AUTO_LOCK_OPTIONS.find((o) => o.ms === ms);
  if (match) return match.label;
  if (ms === 0) return "Immediately";
  if (ms < 0) return "Never";
  const mins = Math.max(1, Math.round(ms / 60_000));
  return mins === 1 ? "1 minute" : `${mins} minutes`;
}

export default function SecuritySettingsScreen() {
  const theme = getMobileTheme(useColorScheme());
  const {
    biometricsEnabled,
    setBiometricsEnabled,
    pinEnabled,
    enablePin,
    disablePin,
    autoLockMs,
    setAutoLockMs,
    lockOnExit,
    setLockOnExit,
    showRichIcons,
    setShowRichIcons,
    biometricRecovery,
    setBiometricRecovery,
    vaultMeta,
    handleDeviceRevoked,
  } = useVault();

  const [bioAvailable, setBioAvailable] = useState(false);
  const [bioLabel, setBioLabel] = useState("Face ID");
  const [timeoutModalOpen, setTimeoutModalOpen] = useState(false);
  const [pinModalOpen, setPinModalOpen] = useState(false);
  const [pinInput, setPinInput] = useState("");
  const [pinConfirm, setPinConfirm] = useState("");
  const [upsellRecoveryOpen, setUpsellRecoveryOpen] = useState(false);
  const [disableBothOpen, setDisableBothOpen] = useState(false);
  const [recoveryPwOpen, setRecoveryPwOpen] = useState(false);
  const [recoveryPwInput, setRecoveryPwInput] = useState("");
  const [recoveryPwRevealed, setRecoveryPwRevealed] = useState(false);
  const [recoveryPwError, setRecoveryPwError] = useState<string | null>(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);

  const hasRecoveryKey = Boolean(vaultMeta?.recoveryEnvelope);
  const switchTrack = {
    false: theme.dark ? "#3A3F45" : "#D2D7DC",
    true: theme.accentPrimary,
  };

  useEffect(() => {
    void getBiometricCapability().then((cap) => {
      setBioAvailable(cap.available);
      setBioLabel(cap.label);
    });
  }, []);

  const toggleBiometrics = async (next: boolean) => {
    if (!next && biometricRecovery) {
      setDisableBothOpen(true);
      return;
    }
    try {
      await setBiometricsEnabled(next);
      if (next && !biometricRecovery) {
        setUpsellRecoveryOpen(true);
      }
    } catch (err) {
      if (err instanceof Error && err.message === "BIOMETRIC_CANCELLED") {
        return;
      }
      Alert.alert(
        `${bioLabel} unavailable`,
        err instanceof Error
          ? err.message
          : "Could not update hardware biometric key on this device.",
      );
    }
  };

  const handleConfirmDisableBoth = async () => {
    setDisableBothOpen(false);
    try {
      await setBiometricsEnabled(false);
    } catch (err) {
      Alert.alert(
        `${bioLabel} error`,
        err instanceof Error ? err.message : "Could not disable biometrics.",
      );
    }
  };

  const openRecoveryPasswordPrompt = () => {
    setRecoveryPwInput("");
    setRecoveryPwRevealed(false);
    setRecoveryPwError(null);
    setRecoveryPwOpen(true);
  };

  const toggleBiometricRecovery = async (next: boolean) => {
    if (next && !bioAvailable) {
      Alert.alert(
        `${bioLabel} unavailable`,
        "Enroll biometrics in your device settings first.",
      );
      return;
    }
    if (next) {
      openRecoveryPasswordPrompt();
      return;
    }
    try {
      await setBiometricRecovery(false);
    } catch (err) {
      Alert.alert(
        "Biometric recovery",
        err instanceof Error
          ? err.message
          : "Could not disable biometric recovery.",
      );
    }
  };

  const handleConfirmEnableRecovery = async () => {
    if (!recoveryPwInput.trim() || recoveryBusy) return;
    setRecoveryBusy(true);
    setRecoveryPwError(null);
    try {
      await setBiometricRecovery(true, recoveryPwInput);
      setRecoveryPwInput("");
      setRecoveryPwOpen(false);
    } catch (err) {
      if (err instanceof Error && err.message === "BIOMETRIC_CANCELLED") {
        setRecoveryPwOpen(false);
        return;
      }
      setRecoveryPwError(
        err instanceof Error
          ? err.message
          : "Could not enable biometric recovery.",
      );
    } finally {
      setRecoveryBusy(false);
    }
  };

  const togglePin = async (next: boolean) => {
    if (next) {
      setPinInput("");
      setPinConfirm("");
      setPinModalOpen(true);
    } else {
      await disablePin();
    }
  };

  const handleSavePin = async () => {
    if (pinInput.length !== 6) {
      Alert.alert("Invalid PIN", "Enter a 6-digit numeric PIN.");
      return;
    }
    if (pinInput !== pinConfirm) {
      Alert.alert("Mismatch", "PINs do not match.");
      return;
    }
    try {
      await enablePin(pinInput);
      setPinInput("");
      setPinConfirm("");
      setPinModalOpen(false);
    } catch (err) {
      Alert.alert(
        "PIN setup failed",
        err instanceof Error ? err.message : "Could not enable PIN unlock.",
      );
    }
  };

  const handleLogoutDevice = () => {
    Alert.alert(
      "Log out from this device?",
      "This removes the encrypted vault cache, biometric unlock key, and device keys from this device. Your cloud vault remains safe.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Log out",
          style: "destructive",
          onPress: () => {
            void handleDeviceRevoked().then(() => router.replace("/"));
          },
        },
      ],
    );
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Security" />
      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <GroupedCard>
          <View style={styles.hero}>
            <View
              style={[styles.heroIcon, { backgroundColor: theme.accentSoft }]}
            >
              <Ionicons
                name="lock-open-outline"
                size={24}
                color={theme.accentBright}
              />
            </View>
            <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
              Security
            </Text>
            <Text style={[styles.heroBody, { color: theme.textMuted }]}>
              Choose how you unlock PassLuma and when it locks, set up account
              recovery, and manage the devices connected to your account.
            </Text>
          </View>
        </GroupedCard>

        <GroupedCard>
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Use {bioLabel}
            </Text>
            <Switch
              disabled={!bioAvailable}
              trackColor={switchTrack}
              value={biometricsEnabled}
              onValueChange={(v) => void toggleBiometrics(v)}
            />
          </View>
          <CardDivider />
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Use PIN
            </Text>
            <Switch
              trackColor={switchTrack}
              value={pinEnabled}
              onValueChange={(v) => void togglePin(v)}
            />
          </View>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          Unlock PassLuma with {bioLabel} or a PIN. We&apos;ll occasionally ask
          you to log in with your Master Password for security reasons.
        </Text>

        <GroupedCard>
          <Pressable
            accessibilityRole="button"
            onPress={() => setTimeoutModalOpen(true)}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Auto-lock timeout
            </Text>
            <View style={styles.pickerVal}>
              <Text
                style={[styles.pickerText, { color: theme.accentBright }]}
              >
                {formatTimeoutLabel(autoLockMs)}
              </Text>
              <Ionicons
                name="chevron-expand-outline"
                size={16}
                color={theme.accentBright}
              />
            </View>
          </Pressable>
          <CardDivider />
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Lock on exit
            </Text>
            <Switch
              trackColor={switchTrack}
              value={lockOnExit}
              onValueChange={(v) => void setLockOnExit(v)}
            />
          </View>
        </GroupedCard>

        <GroupedCard>
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Show rich icons
            </Text>
            <Switch
              trackColor={switchTrack}
              value={showRichIcons}
              onValueChange={(v) => void setShowRichIcons(v)}
            />
          </View>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          PassLuma will download and display rich icons on your logins via
          icons.passluma.com (public domains only).
        </Text>

        <GroupedCard label="Account">
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push("/settings/recovery")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Recovery key
            </Text>
            <View style={styles.rightMeta}>
              <Text style={[styles.metaValue, { color: theme.textMuted }]}>
                {hasRecoveryKey ? "On" : "Off"}
              </Text>
              <Ionicons
                name="chevron-forward"
                size={18}
                color={theme.textMuted}
              />
            </View>
          </Pressable>
          <CardDivider />
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Biometric recovery
            </Text>
            <Switch
              disabled={!bioAvailable}
              trackColor={switchTrack}
              value={biometricRecovery}
              onValueChange={(v) => void toggleBiometricRecovery(v)}
            />
          </View>
          <CardDivider />
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push("/settings/change-password")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Change Master Password
            </Text>
          </Pressable>
          <CardDivider />
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push("/settings/devices")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Manage activity
            </Text>
            <Ionicons
              name="chevron-forward"
              size={18}
              color={theme.textMuted}
            />
          </Pressable>
          <CardDivider />
          <Pressable
            accessibilityRole="button"
            onPress={() => router.push("/settings/authenticator")}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Two-factor authentication
            </Text>
            <Ionicons
              name="chevron-forward"
              size={18}
              color={theme.textMuted}
            />
          </Pressable>
          <CardDivider />
          <Pressable
            accessibilityRole="button"
            onPress={handleLogoutDevice}
            style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
          >
            <Text style={[styles.rowLabel, { color: theme.danger }]}>
              Log out from this device
            </Text>
          </Pressable>
        </GroupedCard>

        <GroupedCard label="Cryptography">
          <View style={styles.row}>
            <Text style={[styles.rowLabel, { color: theme.textPrimary }]}>
              Key derivation function
            </Text>
            <Text style={[styles.metaValue, { color: theme.textMuted }]}>
              Argon2id
            </Text>
          </View>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          PassLuma derives your vault encryption key locally using Argon2id (64
          MiB, t=3, p=1).
        </Text>
      </ScrollView>

      <Modal
        visible={timeoutModalOpen}
        transparent
        animationType="fade"
        onRequestClose={() => setTimeoutModalOpen(false)}
      >
        <Pressable
          style={styles.modalBackdrop}
          onPress={() => setTimeoutModalOpen(false)}
        >
          <View
            style={[
              styles.modalCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text style={[styles.modalTitle, { color: theme.textPrimary }]}>
              Auto-lock timeout
            </Text>
            {AUTO_LOCK_OPTIONS.map((opt, idx) => {
              const selected = autoLockMs === opt.ms;
              return (
                <View key={opt.label}>
                  {idx > 0 ? <CardDivider /> : null}
                  <Pressable
                    accessibilityRole="button"
                    onPress={() => {
                      void setAutoLockMs(opt.ms);
                      setTimeoutModalOpen(false);
                    }}
                    style={styles.optionRow}
                  >
                    <Text
                      style={[
                        styles.rowLabel,
                        {
                          color: selected
                            ? theme.accentBright
                            : theme.textPrimary,
                        },
                      ]}
                    >
                      {opt.label}
                    </Text>
                    {selected ? (
                      <Ionicons
                        name="checkmark"
                        size={20}
                        color={theme.accentBright}
                      />
                    ) : null}
                  </Pressable>
                </View>
              );
            })}
          </View>
        </Pressable>
      </Modal>

      <Modal
        visible={pinModalOpen}
        transparent
        animationType="fade"
        onRequestClose={() => setPinModalOpen(false)}
      >
        <View style={styles.modalBackdrop}>
          <View
            style={[
              styles.modalCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text style={[styles.modalTitle, { color: theme.textPrimary }]}>
              Set 6-digit PIN
            </Text>
            <Text style={[styles.modalSub, { color: theme.textMuted }]}>
              Your vault key is encrypted locally with PBKDF2-SHA256. 5 wrong
              attempts wipe the PIN.
            </Text>
            <TextInput
              autoFocus
              keyboardType="number-pad"
              maxLength={6}
              secureTextEntry
              placeholder="Enter 6-digit PIN"
              placeholderTextColor={theme.textMuted}
              style={[
                styles.modalInput,
                {
                  backgroundColor: theme.canvas,
                  borderColor: theme.cardBorder,
                  color: theme.textPrimary,
                },
              ]}
              value={pinInput}
              onChangeText={(t) => setPinInput(t.replace(/\D/g, "").slice(0, 6))}
            />
            <TextInput
              keyboardType="number-pad"
              maxLength={6}
              secureTextEntry
              placeholder="Confirm 6-digit PIN"
              placeholderTextColor={theme.textMuted}
              style={[
                styles.modalInput,
                {
                  backgroundColor: theme.canvas,
                  borderColor: theme.cardBorder,
                  color: theme.textPrimary,
                },
              ]}
              value={pinConfirm}
              onChangeText={(t) =>
                setPinConfirm(t.replace(/\D/g, "").slice(0, 6))
              }
            />
            <View style={styles.modalActions}>
              <Pressable
                accessibilityRole="button"
                onPress={() => setPinModalOpen(false)}
                style={[
                  styles.modalBtn,
                  {
                    backgroundColor: theme.canvas,
                    borderColor: theme.cardBorder,
                    borderWidth: 1,
                  },
                ]}
              >
                <Text style={{ color: theme.textPrimary, fontWeight: "600" }}>
                  Cancel
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                onPress={() => void handleSavePin()}
                style={[
                  styles.modalBtn,
                  { backgroundColor: theme.accentPrimary },
                ]}
              >
                <Text style={{ color: "#FFFFFF", fontWeight: "600" }}>
                  Save PIN
                </Text>
              </Pressable>
            </View>
          </View>
        </View>
      </Modal>
      <Modal
        visible={upsellRecoveryOpen}
        transparent
        animationType="fade"
        onRequestClose={() => setUpsellRecoveryOpen(false)}
      >
        <View style={styles.modalBackdrop}>
          <View
            style={[
              styles.dashDialogCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text style={[styles.dashDialogTitle, { color: theme.textPrimary }]}>
              Also turn on biometric recovery?
            </Text>
            <Text style={[styles.dashDialogBody, { color: theme.textMuted }]}>
              This lets you reset your Master Password if you ever forget it.
            </Text>
            <View style={styles.dashDialogActions}>
              <Pressable
                accessibilityRole="button"
                onPress={() => setUpsellRecoveryOpen(false)}
                style={({ pressed }) => [
                  styles.dashPillBtn,
                  {
                    backgroundColor: theme.dark ? "#2C3136" : "#E8ECEF",
                    opacity: pressed ? 0.8 : 1,
                  },
                ]}
              >
                <Text
                  style={[
                    styles.dashPillBtnText,
                    { color: theme.textPrimary },
                  ]}
                >
                  Cancel
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                onPress={() => {
                  setUpsellRecoveryOpen(false);
                  openRecoveryPasswordPrompt();
                }}
                style={({ pressed }) => [
                  styles.dashPillBtn,
                  {
                    backgroundColor: theme.accentPrimary,
                    opacity: pressed ? 0.85 : 1,
                  },
                ]}
              >
                <Text style={[styles.dashPillBtnText, { color: "#FFFFFF" }]}>
                  Enable
                </Text>
              </Pressable>
            </View>
          </View>
        </View>
      </Modal>

      <Modal
        visible={recoveryPwOpen}
        transparent
        animationType="fade"
        onRequestClose={() => {
          if (!recoveryBusy) setRecoveryPwOpen(false);
        }}
      >
        <KeyboardAvoidingView
          behavior={Platform.OS === "ios" ? "padding" : "height"}
          style={styles.modalBackdrop}
        >
          <View
            style={[
              styles.dashDialogCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text style={[styles.dashDialogTitle, { color: theme.textPrimary }]}>
              Enter your current Master Password to enable
            </Text>
            <Text style={[styles.dashDialogBody, { color: theme.textMuted }]}>
              This feature lets you reset your Master Password if you forget it.
            </Text>
            <View
              style={[
                styles.dashInputWrap,
                {
                  backgroundColor: theme.canvas,
                  borderColor: recoveryPwError
                    ? theme.danger
                    : theme.accentPrimary,
                },
              ]}
            >
              <TextInput
                autoCapitalize="none"
                autoCorrect={false}
                autoFocus
                placeholder="Enter Master Password"
                placeholderTextColor={theme.textMuted}
                returnKeyType="done"
                secureTextEntry={!recoveryPwRevealed}
                style={[styles.dashInput, { color: theme.textPrimary }]}
                value={recoveryPwInput}
                onChangeText={(text) => {
                  setRecoveryPwInput(text);
                  if (recoveryPwError) setRecoveryPwError(null);
                }}
                onSubmitEditing={() => void handleConfirmEnableRecovery()}
              />
              {recoveryPwInput.length > 0 ? (
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={
                    recoveryPwRevealed ? "Hide password" : "Show password"
                  }
                  onPress={() => setRecoveryPwRevealed((v) => !v)}
                  style={styles.dashEyeBtn}
                >
                  <Ionicons
                    name={
                      recoveryPwRevealed ? "eye-off-outline" : "eye-outline"
                    }
                    size={20}
                    color={theme.accentBright}
                  />
                </Pressable>
              ) : null}
            </View>
            {recoveryPwError ? (
              <Text style={[styles.dashErrorText, { color: theme.danger }]}>
                {recoveryPwError}
              </Text>
            ) : null}
            <View style={styles.dashDialogActions}>
              <Pressable
                accessibilityRole="button"
                disabled={recoveryBusy}
                onPress={() => setRecoveryPwOpen(false)}
                style={({ pressed }) => [
                  styles.dashPillBtn,
                  {
                    backgroundColor: theme.dark ? "#2C3136" : "#E8ECEF",
                    opacity: pressed || recoveryBusy ? 0.7 : 1,
                  },
                ]}
              >
                <Text
                  style={[
                    styles.dashPillBtnText,
                    { color: theme.textPrimary },
                  ]}
                >
                  Cancel
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={!recoveryPwInput.trim() || recoveryBusy}
                onPress={() => void handleConfirmEnableRecovery()}
                style={({ pressed }) => [
                  styles.dashPillBtn,
                  {
                    backgroundColor: theme.accentPrimary,
                    opacity:
                      !recoveryPwInput.trim() || recoveryBusy
                        ? 0.45
                        : pressed
                          ? 0.85
                          : 1,
                  },
                ]}
              >
                {recoveryBusy ? (
                  <ActivityIndicator size="small" color="#FFFFFF" />
                ) : (
                  <Text style={[styles.dashPillBtnText, { color: "#FFFFFF" }]}>
                    OK
                  </Text>
                )}
              </Pressable>
            </View>
          </View>
        </KeyboardAvoidingView>
      </Modal>

      <Modal
        visible={disableBothOpen}
        transparent
        animationType="fade"
        onRequestClose={() => setDisableBothOpen(false)}
      >
        <View style={styles.modalBackdrop}>
          <View
            style={[
              styles.dashDialogCard,
              { backgroundColor: theme.card, borderColor: theme.cardBorder },
            ]}
          >
            <Text
              style={[
                styles.dashDialogBodyStrong,
                { color: theme.textPrimary },
              ]}
            >
              {bioLabel} needs to be turned on to use biometric recovery.
            </Text>
            <View style={styles.dashDialogActions}>
              <Pressable
                accessibilityRole="button"
                onPress={() => setDisableBothOpen(false)}
                style={({ pressed }) => [
                  styles.dashPillBtn,
                  {
                    backgroundColor: theme.dark ? "#2C3136" : "#E8ECEF",
                    opacity: pressed ? 0.8 : 1,
                  },
                ]}
              >
                <Text
                  style={[
                    styles.dashPillBtnText,
                    { color: theme.textPrimary },
                  ]}
                >
                  Keep enabled
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                onPress={() => void handleConfirmDisableBoth()}
                style={({ pressed }) => [
                  styles.dashPillBtn,
                  {
                    backgroundColor: theme.dark ? "#2C3136" : "#FDECEC",
                    opacity: pressed ? 0.8 : 1,
                  },
                ]}
              >
                <Text style={[styles.dashPillBtnText, { color: theme.danger }]}>
                  Disable both
                </Text>
              </Pressable>
            </View>
          </View>
        </View>
      </Modal>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 44 },
  hero: { padding: 20 },
  heroIcon: {
    width: 56,
    height: 56,
    borderRadius: 16,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 20,
  },
  heroTitle: {
    fontSize: 24,
    fontWeight: "500",
    letterSpacing: -0.35,
    lineHeight: 30,
    marginBottom: 8,
  },
  heroBody: { fontSize: 16, fontWeight: "400", lineHeight: 23 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 15,
    minHeight: 54,
    gap: 12,
  },
  rowLabel: { flex: 1, fontSize: 17, fontWeight: "400", lineHeight: 22 },
  rightMeta: { flexDirection: "row", alignItems: "center", gap: 6 },
  metaValue: { fontSize: 16, fontWeight: "400" },
  pickerVal: { flexDirection: "row", alignItems: "center", gap: 4 },
  pickerText: { fontSize: 16, fontWeight: "400" },
  footnote: {
    fontSize: 14,
    fontWeight: "400",
    lineHeight: 20,
    paddingHorizontal: 14,
    marginTop: -8,
    marginBottom: 20,
  },
  modalBackdrop: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.55)",
    justifyContent: "center",
    padding: 20,
  },
  modalCard: {
    borderRadius: 18,
    borderWidth: 1,
    padding: 18,
  },
  modalTitle: { fontSize: 18, fontWeight: "700", marginBottom: 10 },
  modalSub: { fontSize: 13, lineHeight: 18, marginBottom: 14 },
  optionRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingVertical: 14,
  },
  modalInput: {
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
    fontSize: 16,
    marginBottom: 10,
  },
  modalActions: {
    flexDirection: "row",
    justifyContent: "flex-end",
    gap: 10,
    marginTop: 6,
  },
  modalBtn: {
    paddingHorizontal: 18,
    paddingVertical: 11,
    borderRadius: 12,
  },
  dashDialogCard: {
    borderRadius: 28,
    borderWidth: 1,
    paddingHorizontal: 22,
    paddingTop: 22,
    paddingBottom: 18,
  },
  dashDialogTitle: {
    fontSize: 18,
    fontWeight: "700",
    lineHeight: 24,
    marginBottom: 8,
  },
  dashDialogBody: {
    fontSize: 15,
    lineHeight: 21,
    marginBottom: 18,
  },
  dashDialogBodyStrong: {
    fontSize: 16,
    fontWeight: "600",
    lineHeight: 23,
    marginBottom: 20,
  },
  dashInputWrap: {
    flexDirection: "row",
    alignItems: "center",
    borderWidth: 1.5,
    borderRadius: 14,
    paddingHorizontal: 14,
    paddingVertical: 10,
    marginBottom: 12,
  },
  dashInput: {
    flex: 1,
    fontSize: 16,
    paddingVertical: 2,
  },
  dashEyeBtn: {
    paddingLeft: 10,
    paddingVertical: 2,
  },
  dashErrorText: {
    fontSize: 13,
    fontWeight: "500",
    marginTop: -4,
    marginBottom: 12,
  },
  dashDialogActions: {
    flexDirection: "row",
    gap: 12,
    marginTop: 4,
  },
  dashPillBtn: {
    flex: 1,
    height: 46,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 14,
  },
  dashPillBtnText: {
    fontSize: 15,
    fontWeight: "600",
  },
});
