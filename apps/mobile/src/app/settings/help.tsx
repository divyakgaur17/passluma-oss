import { router } from "expo-router";
import {
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { getMobileTheme } from "../../theme/tokens";

function HelpRow({
  label,
  onPress,
  destructive = false,
}: {
  label: string;
  onPress: () => void;
  destructive?: boolean;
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
    </Pressable>
  );
}

export default function HelpSettingsScreen() {
  const theme = getMobileTheme(useColorScheme());

  const openUrl = (url: string) => {
    void Linking.openURL(url);
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Help" />
      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <GroupedCard label="Help Center">
          <HelpRow
            label="How-to Guide"
            onPress={() => openUrl("https://passluma.com/support")}
          />
          <CardDivider />
          <HelpRow
            label="Troubleshooting"
            onPress={() => openUrl("https://passluma.com/support#troubleshooting")}
          />
        </GroupedCard>

        <GroupedCard label="Legal">
          <HelpRow
            label="Privacy Policy"
            onPress={() => openUrl("https://passluma.com/privacy")}
          />
          <CardDivider />
          <HelpRow
            label="PassLuma Terms of Service"
            onPress={() => openUrl("https://passluma.com/privacy#terms")}
          />
        </GroupedCard>

        <GroupedCard label="Account">
          <HelpRow
            label="Delete my account"
            destructive
            onPress={() => router.push("/settings/delete-account")}
          />
        </GroupedCard>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 44 },
  row: {
    paddingHorizontal: 18,
    paddingVertical: 16,
    minHeight: 54,
    justifyContent: "center",
  },
  rowLabel: { fontSize: 17, fontWeight: "400", lineHeight: 22 },
});
