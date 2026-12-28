import { Ionicons } from "@expo/vector-icons";
import { useState } from "react";
import {
  Alert,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

export default function AccountSummaryScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { email, receiveEmails, setReceiveEmails } = useVault();
  const [savingEmailPref, setSavingEmailPref] = useState(false);
  const displayEmail = email ?? "Not signed in";

  const handleToggleEmails = async (next: boolean) => {
    if (savingEmailPref) return;
    setSavingEmailPref(true);
    try {
      await setReceiveEmails(next);
    } catch (err) {
      Alert.alert(
        "Could not update preference",
        err instanceof Error
          ? err.message
          : "Check your internet connection and try again.",
      );
    } finally {
      setSavingEmailPref(false);
    }
  };

  const handleEditEmail = (kind: "login" | "contact") => {
    const title = kind === "login" ? "Change login email" : "Change contact email";
    const body =
      kind === "login"
        ? "Changing your login email requires verifying access to the new address across all your devices. Contact PassLuma support to request a verified email update."
        : "Verification codes are sent to your verified account email. Contact PassLuma support if you need to update your verification address.";
    Alert.alert(title, body, [
      { text: "Close", style: "cancel" },
      {
        text: "Contact support",
        onPress: () => {
          void Linking.openURL("https://passluma.com/support");
        },
      },
    ]);
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Account summary" />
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
                name="person-outline"
                size={24}
                color={theme.accentBright}
              />
            </View>
            <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
              Account summary
            </Text>
            <Text style={[styles.heroBody, { color: theme.textMuted }]}>
              Your login email is how you access PassLuma. Your contact email is
              where we send verification codes. You can also choose whether to
              get tips and offers and manage your data and privacy here.
            </Text>
          </View>
        </GroupedCard>

        <GroupedCard label="Login">
          <View style={styles.emailRow}>
            <View style={styles.emailCol}>
              <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                Login email
              </Text>
              <Text style={[styles.fieldValue, { color: theme.textPrimary }]}>
                {displayEmail}
              </Text>
            </View>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Edit login email"
              onPress={() => handleEditEmail("login")}
              style={({ pressed }) => [
                styles.iconBtn,
                pressed && { opacity: 0.65 },
              ]}
            >
              <Ionicons
                name="pencil-outline"
                size={20}
                color={theme.accentBright}
              />
            </Pressable>
          </View>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          This email address will be used to log in to your account on all your
          devices. You will need access to the new email address in order to
          confirm the change.
        </Text>

        <GroupedCard label="Account verification">
          <View style={styles.emailRow}>
            <View style={styles.emailCol}>
              <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                Contact email
              </Text>
              <Text style={[styles.fieldValue, { color: theme.textPrimary }]}>
                {displayEmail}
              </Text>
            </View>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Edit contact email"
              onPress={() => handleEditEmail("contact")}
              style={({ pressed }) => [
                styles.iconBtn,
                pressed && { opacity: 0.65 },
              ]}
            >
              <Ionicons
                name="pencil-outline"
                size={20}
                color={theme.accentBright}
              />
            </Pressable>
          </View>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          Verification codes will be sent to this email address to verify your
          identity.
        </Text>

        <GroupedCard label="Email preferences">
          <View style={styles.switchRow}>
            <Text style={[styles.switchLabel, { color: theme.textPrimary }]}>
              Receive emails from PassLuma
            </Text>
            <Switch
              disabled={savingEmailPref}
              trackColor={{
                false: theme.dark ? "#3A3F45" : "#D2D7DC",
                true: theme.accentPrimary,
              }}
              value={receiveEmails}
              onValueChange={(v) => void handleToggleEmails(v)}
            />
          </View>
        </GroupedCard>
        <Text style={[styles.footnote, { color: theme.textMuted }]}>
          I&apos;d like to receive emails with tips and special offers from
          PassLuma.
        </Text>
      </ScrollView>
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
  emailRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 18,
    paddingVertical: 15,
    gap: 12,
  },
  emailCol: { flex: 1 },
  fieldLabel: { fontSize: 13, fontWeight: "400", marginBottom: 4 },
  fieldValue: { fontSize: 17, fontWeight: "400", lineHeight: 22 },
  iconBtn: { padding: 6 },
  switchRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 15,
    minHeight: 54,
    gap: 12,
  },
  switchLabel: { flex: 1, fontSize: 17, fontWeight: "400", lineHeight: 22 },
  footnote: {
    fontSize: 14,
    fontWeight: "400",
    lineHeight: 20,
    paddingHorizontal: 14,
    marginTop: -8,
    marginBottom: 20,
  },
});
