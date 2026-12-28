import { Ionicons } from "@expo/vector-icons";
import type { ReactNode } from "react";
import { Pressable, StyleSheet, Text, View, useColorScheme } from "react-native";
import { safeGoBack } from "../lib/navigation";
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";

export function ScreenHeader({
  title,
  right,
}: {
  title: string;
  right?: ReactNode;
}) {
  const theme = getMobileTheme(useColorScheme());
  return (
    <View
      style={[
        styles.header,
        { borderBottomColor: theme.cardBorder },
      ]}
    >
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Back"
        onPress={() => safeGoBack("/(tabs)")}
      >
        <GlassSurface
          interactive
          style={styles.circleBtn}
          fallbackStyle={{
            backgroundColor: theme.card,
            borderWidth: StyleSheet.hairlineWidth,
            borderColor: theme.cardBorder,
          }}
        >
          <Ionicons name="chevron-back" size={22} color={theme.textPrimary} />
        </GlassSurface>
      </Pressable>
      <Text
        numberOfLines={1}
        style={[styles.title, { color: theme.textPrimary }]}
      >
        {title}
      </Text>
      <View style={styles.right}>{right}</View>
    </View>
  );
}

const styles = StyleSheet.create({
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingTop: 8,
    paddingBottom: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
    marginBottom: 12,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  title: {
    flex: 1,
    textAlign: "center",
    fontSize: 17,
    fontWeight: "600",
    letterSpacing: -0.2,
    marginHorizontal: 8,
  },
  right: { minWidth: 40, alignItems: "flex-end" },
});
