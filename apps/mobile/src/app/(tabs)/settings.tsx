import { Ionicons } from "@expo/vector-icons";
import Constants from "expo-constants";
import { router } from "expo-router";
import {
  Alert,
  Linking,
  Pressable,
  ScrollView,
  Share,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

function SettingsRow({
  label,
  onPress,
  destructive = false,
  showChevron = true,
}: {
  label: string;
  onPress: () => void;
  destructive?: boolean;
  showChevron?: boolean;
}) {
  const theme = getMobileTheme(useColorScheme());
  return (
    <Pressable
      accessibilityRole="button"
      onPress={onPress}
      style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
    >
      <Text
        style={[
          styles.rowLabel,
          { color: destructive ? theme.danger : theme.textPrimary },
        ]}
      >
        {label}
      </Text>
      {showChevron ? (
        <Ionicons name="chevron-forward" size={18} color={theme.textMuted} />
      ) : null}
    </Pressable>
  );
}

export default function SettingsTab() {
  const theme = getMobileTheme(useColorScheme());
  const { email, lockVault } = useVault();
  const appVersion = Constants.expoConfig?.version ?? "1.0.1";

  const handleLock = () => {
    lockVault();
    router.replace({
      pathname: "/(auth)/master-password",
      params: { manual: "1" },
    });
  };

  const handleInvite = async () => {
    try {
      await Share.share({
        message:
          "Keep your passwords, passkeys, and notes encrypted end-to-end with PassLuma: https://passluma.com",
        url: "https://passluma.com",
      });
    } catch {
      // User dismissed share sheet
    }
  };

  const handleRate = () => {
    Alert.alert(
      "Rate PassLuma",
      "Thank you for testing PassLuma! Store review links will open directly once PassLuma is live on the App Store and Google Play.",
      [
        { text: "Close", style: "cancel" },
        {
          text: "Send feedback",
          onPress: () => {
            void Linking.openURL("https://passluma.com/support");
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
      <View
        style={[
          styles.headerBar,
          { borderBottomColor: theme.cardBorder },
        ]}
      >
        <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
          Settings
        </Text>
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <GroupedCard>
          <SettingsRow
            label="Account summary"
            onPress={() => router.push("/settings/account-summary")}
          />
          <CardDivider />
          <SettingsRow
            label="General"
            onPress={() => router.push("/settings/general")}
          />
          <CardDivider />
          <SettingsRow
            label="Security"
            onPress={() => router.push("/settings/security")}
          />
          <CardDivider />
          <SettingsRow
            label="Help"
            onPress={() => router.push("/settings/help")}
          />
          <CardDivider />
          <SettingsRow
            label="Autofill"
            onPress={() => router.push("/settings/autofill-setup")}
          />
        </GroupedCard>

        <GroupedCard>
          <SettingsRow
            label="Invite friends"
            showChevron={false}
            onPress={() => void handleInvite()}
          />
          <CardDivider />
          <SettingsRow
            label="Rate PassLuma"
            showChevron={false}
            onPress={handleRate}
          />
        </GroupedCard>

        <GroupedCard>
          <SettingsRow
            label="Lock app"
            showChevron={false}
            onPress={handleLock}
          />
        </GroupedCard>

        <View style={styles.footerMeta}>
          <Text style={[styles.footerText, { color: theme.textMuted }]}>
            {email ?? "PassLuma Account"}
          </Text>
          <Text style={[styles.footerText, { color: theme.textMuted }]}>
            PassLuma v{appVersion}
          </Text>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  headerBar: {
    alignItems: "center",
    justifyContent: "center",
    paddingTop: 10,
    paddingBottom: 14,
    paddingHorizontal: 16,
    borderBottomWidth: StyleSheet.hairlineWidth,
    marginBottom: 12,
  },
  headerTitle: { fontSize: 17, fontWeight: "600", letterSpacing: -0.2 },
  content: { paddingHorizontal: 16, paddingTop: 2, paddingBottom: 110 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 18,
    paddingVertical: 16,
    minHeight: 54,
  },
  rowLabel: { fontSize: 17, fontWeight: "400", lineHeight: 22 },
  footerMeta: {
    paddingHorizontal: 14,
    marginTop: -4,
    gap: 3,
  },
  footerText: { fontSize: 14, fontWeight: "400" },
});
