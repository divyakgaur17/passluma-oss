import { Ionicons } from "@expo/vector-icons";
import { router, useFocusEffect } from "expo-router";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AppState,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { ScreenHeader } from "../../components/ScreenHeader";
import {
  isAutofillServiceEnabled,
  isNotificationsEnabled,
  requestNotificationsPermission,
} from "../../lib/native-autofill";
import { useVault } from "../../lib/vault-context";
import { getMobileTheme } from "../../theme/tokens";

type ExploreOption = {
  id: string;
  title: string;
  subtitle: string;
  icon: keyof typeof Ionicons.glyphMap;
  completed: boolean;
  onPress: () => void;
};

export default function ExplorePassLumaScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { collections, vaultMeta, pinEnabled } = useVault();
  const [autofillEnabled, setAutofillEnabled] = useState(false);
  const [notificationsAllowed, setNotificationsAllowed] = useState(false);

  const refreshSystemStatus = useCallback(() => {
    void isAutofillServiceEnabled()
      .then(setAutofillEnabled)
      .catch(() => undefined);
    void isNotificationsEnabled()
      .then(setNotificationsAllowed)
      .catch(() => undefined);
  }, []);

  useFocusEffect(
    useCallback(() => {
      refreshSystemStatus();
    }, [refreshSystemStatus]),
  );

  useEffect(() => {
    const sub = AppState.addEventListener("change", (next) => {
      if (next === "active") refreshSystemStatus();
    });
    return () => sub.remove();
  }, [refreshSystemStatus]);

  const handleEnableNotifications = useCallback(() => {
    void requestNotificationsPermission().then((granted) => {
      if (granted) {
        setNotificationsAllowed(true);
      } else {
        refreshSystemStatus();
      }
    });
  }, [refreshSystemStatus]);

  const hasRecoveryKey = Boolean(vaultMeta?.recoveryEnvelope);
  const hasCollections = collections.length > 0;

  const options = useMemo<ExploreOption[]>(
    () => [
      {
        id: "autofill",
        title: "Enable and try autofill",
        subtitle: "Log in effortlessly everywhere.",
        icon: "color-wand-outline",
        completed: autofillEnabled,
        onPress: () => router.push("/settings/autofill-setup"),
      },
      {
        id: "pin",
        title: "Set up PIN unlock",
        subtitle: "Add a PIN for extra protection.",
        icon: "keypad-outline",
        completed: pinEnabled,
        onPress: () => router.push("/settings/security"),
      },
      {
        id: "notifications",
        title: "Allow notifications",
        subtitle:
          "Get alerted right away about compromised passwords and shared items.",
        icon: "notifications-outline",
        completed: notificationsAllowed,
        onPress: handleEnableNotifications,
      },
      {
        id: "recovery",
        title: "Set up Recovery key",
        subtitle:
          "Keep a spare key to regain access if you lose your device or forget your Master Password.",
        icon: "key-outline",
        completed: hasRecoveryKey,
        onPress: () => router.push("/settings/recovery"),
      },
      {
        id: "collections",
        title: "Organize with Collections",
        subtitle:
          "Group logins and Secure Notes into collections to find them anywhere.",
        icon: "library-outline",
        completed: hasCollections,
        onPress: () => router.push("/tools/collections"),
      },
    ],
    [
      autofillEnabled,
      handleEnableNotifications,
      hasCollections,
      hasRecoveryKey,
      notificationsAllowed,
      pinEnabled,
    ],
  );

  const pendingOptions = useMemo(
    () => options.filter((o) => !o.completed),
    [options],
  );
  const completedOptions = useMemo(
    () => options.filter((o) => o.completed),
    [options],
  );

  const iconTileBg = theme.dark ? "#282E34" : "#E9EEF2";

  const renderCard = (item: ExploreOption, showCheck: boolean) => (
    <Pressable
      key={item.id}
      accessibilityRole="button"
      onPress={item.onPress}
      style={({ pressed }) => [
        styles.card,
        {
          backgroundColor: theme.card,
          borderColor: theme.cardBorder,
          opacity: pressed ? 0.8 : 1,
        },
      ]}
    >
      <View style={[styles.iconBox, { backgroundColor: iconTileBg }]}>
        <Ionicons
          name={item.icon}
          size={22}
          color={showCheck ? theme.textMuted : theme.textPrimary}
        />
      </View>
      <View style={styles.textCol}>
        <Text
          style={[
            styles.cardTitle,
            { color: showCheck ? theme.textMuted : theme.textPrimary },
          ]}
        >
          {item.title}
        </Text>
        <Text style={[styles.cardSub, { color: theme.textMuted }]}>
          {item.subtitle}
        </Text>
      </View>
      {showCheck ? (
        <Ionicons
          name="checkmark-circle"
          size={20}
          color={theme.dark ? "#22C58B" : "#158A63"}
        />
      ) : null}
    </Pressable>
  );

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Explore PassLuma" />
      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <View style={styles.stack}>
          {pendingOptions.map((item) => renderCard(item, false))}
        </View>

        {completedOptions.length > 0 ? (
          <View style={styles.completedSection}>
            <Text style={[styles.sectionLabel, { color: theme.textMuted }]}>
              Completed
            </Text>
            <View style={styles.stack}>
              {completedOptions.map((item) => renderCard(item, true))}
            </View>
          </View>
        ) : null}
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: {
    paddingHorizontal: 16,
    paddingTop: 4,
    paddingBottom: 48,
  },
  stack: {
    gap: 12,
  },
  card: {
    flexDirection: "row",
    alignItems: "center",
    borderRadius: 20,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 18,
    paddingVertical: 18,
    gap: 16,
  },
  iconBox: {
    width: 48,
    height: 48,
    borderRadius: 14,
    alignItems: "center",
    justifyContent: "center",
  },
  textCol: {
    flex: 1,
  },
  cardTitle: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  cardSub: {
    fontSize: 15,
    fontWeight: "400",
    lineHeight: 21,
    marginTop: 3,
  },
  completedSection: {
    marginTop: 24,
  },
  sectionLabel: {
    fontSize: 14,
    fontWeight: "400",
    marginBottom: 10,
    marginLeft: 14,
  },
});
