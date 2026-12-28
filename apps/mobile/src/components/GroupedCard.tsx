import type { ReactNode } from "react";
import { StyleSheet, Text, View, useColorScheme } from "react-native";
import { getMobileTheme } from "../theme/tokens";

export function GroupedCard({
  label,
  children,
}: {
  label?: string;
  children: ReactNode;
}) {
  const theme = getMobileTheme(useColorScheme());
  return (
    <View style={styles.wrapper}>
      {label ? (
        <Text style={[styles.label, { color: theme.textMuted }]}>{label}</Text>
      ) : null}
      <View
        style={[
          styles.card,
          { backgroundColor: theme.card, borderColor: theme.cardBorder },
        ]}
      >
        {children}
      </View>
    </View>
  );
}

export function CardDivider({
  insetLeft = 18,
  insetRight = 18,
}: {
  insetLeft?: number;
  insetRight?: number;
} = {}) {
  const theme = getMobileTheme(useColorScheme());
  return (
    <View
      style={[
        styles.divider,
        {
          backgroundColor: theme.divider,
          marginLeft: insetLeft,
          marginRight: insetRight,
        },
      ]}
    />
  );
}

const styles = StyleSheet.create({
  wrapper: {
    marginBottom: 18,
  },
  label: {
    fontSize: 14,
    fontWeight: "400",
    marginBottom: 8,
    marginLeft: 14,
  },
  card: {
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    overflow: "hidden",
  },
  divider: {
    height: StyleSheet.hairlineWidth,
  },
});
