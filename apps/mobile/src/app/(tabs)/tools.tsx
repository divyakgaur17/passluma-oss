import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { Pressable, ScrollView, StyleSheet, Text, View, useColorScheme } from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { getMobileTheme } from "../../theme/tokens";

type ToolTile = {
  id: string;
  label: string;
  icon: keyof typeof Ionicons.glyphMap;
  route:
    | "/tools/health"
    | "/tools/generator"
    | "/tools/authenticator"
    | "/tools/sharing"
    | "/tools/collections"
    | "/tools/add-device-qr"
    | "/tools/trash";
};

const PASSLUMA_TOOLS: ToolTile[] = [
  {
    id: "health",
    label: "Password\nHealth",
    icon: "pulse-outline",
    route: "/tools/health",
  },
  {
    id: "generator",
    label: "Password\nGenerator",
    icon: "key-outline",
    route: "/tools/generator",
  },
  {
    id: "authenticator",
    label: "Authenticator",
    icon: "shield-checkmark-outline",
    route: "/tools/authenticator",
  },
  {
    id: "sharing",
    label: "Sharing",
    icon: "people-outline",
    route: "/tools/sharing",
  },
  {
    id: "collections",
    label: "Collections",
    icon: "library-outline",
    route: "/tools/collections",
  },
  {
    id: "add-device",
    label: "Add new\ndevice",
    icon: "qr-code-outline",
    route: "/tools/add-device-qr",
  },
  {
    id: "trash",
    label: "Trash",
    icon: "trash-outline",
    route: "/tools/trash",
  },
];

export default function ToolsTab() {
  const theme = getMobileTheme(useColorScheme());

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <Text style={[styles.title, { color: theme.textPrimary }]}>Tools</Text>

        <View style={styles.grid}>
          {PASSLUMA_TOOLS.map((tool) => (
            <Pressable
              key={tool.id}
              accessibilityRole="button"
              onPress={() => router.push(tool.route)}
              style={({ pressed }) => [
                styles.tile,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                  opacity: pressed ? 0.78 : 1,
                },
              ]}
            >
              <View
                style={[styles.iconBadge, { backgroundColor: theme.accentSoft }]}
              >
                <Ionicons
                  name={tool.icon}
                  size={21}
                  color={theme.accentBright}
                />
              </View>
              <Text style={[styles.tileLabel, { color: theme.textPrimary }]}>
                {tool.label}
              </Text>
            </Pressable>
          ))}
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingTop: 14, paddingBottom: 112 },
  title: {
    fontSize: 32,
    fontWeight: "800",
    letterSpacing: -0.5,
    marginBottom: 18,
  },
  grid: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 12,
  },
  tile: {
    width: "48%",
    minHeight: 132,
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 18,
    justifyContent: "space-between",
  },
  iconBadge: {
    width: 44,
    height: 44,
    borderRadius: 14,
    alignItems: "center",
    justifyContent: "center",
  },
  tileLabel: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
});
