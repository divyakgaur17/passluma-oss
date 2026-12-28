import { Ionicons } from "@expo/vector-icons";
import { Tabs, router } from "expo-router";
import {
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import {
  GlassSurface,
  supportsIosLiquidGlass,
} from "../../components/GlassSurface";
import { useMobileNotifications } from "../../lib/mobile-notifications";
import { getMobileTheme } from "../../theme/tokens";

type FloatingTabBarProps = {
  state: {
    index: number;
    routes: { key: string; name: string }[];
  };
  descriptors: Record<string, { options?: { title?: string } }>;
};

const TAB_ROUTES: Record<string, "/(tabs)" | "/(tabs)/for-you" | "/(tabs)/tools" | "/(tabs)/settings"> = {
  index: "/(tabs)",
  "for-you": "/(tabs)/for-you",
  tools: "/(tabs)/tools",
  settings: "/(tabs)/settings",
};

const TAB_ICONS: Record<
  string,
  {
    active: keyof typeof Ionicons.glyphMap;
    inactive: keyof typeof Ionicons.glyphMap;
    label: string;
  }
> = {
  index: { active: "home", inactive: "home-outline", label: "Vault" },
  "for-you": {
    active: "person-circle",
    inactive: "person-circle-outline",
    label: "For you",
  },
  tools: { active: "build", inactive: "build-outline", label: "Tools" },
  settings: {
    active: "settings",
    inactive: "settings-outline",
    label: "Settings",
  },
};

function FloatingGlassTabBar({ state, descriptors }: FloatingTabBarProps) {
  const theme = getMobileTheme(useColorScheme());
  const insets = useSafeAreaInsets();
  const bottomOffset = Math.max(12, insets.bottom);
  const isGlass = supportsIosLiquidGlass();
  const { unreadCount } = useMobileNotifications();

  return (
    <View
      pointerEvents="box-none"
      style={[styles.barWrap, { bottom: bottomOffset }]}
    >
      <GlassSurface
        interactive
        glassStyle="regular"
        style={styles.pillBar}
        fallbackStyle={[
          styles.pillBarFallback,
          {
            backgroundColor: theme.tabBarBg,
            borderColor: theme.cardBorder,
          },
        ]}
      >
        {state.routes.map((route, index) => {
          const descriptor = descriptors[route.key];
          const focused = state.index === index;
          const meta = TAB_ICONS[route.name] ?? {
            active: "ellipse",
            inactive: "ellipse-outline",
            label: descriptor?.options?.title ?? route.name,
          };

          const onPress = () => {
            if (focused) return;
            const target = TAB_ROUTES[route.name];
            if (target) {
              router.navigate(target);
            }
          };

          return (
            <Pressable
              key={route.key}
              accessibilityRole="tab"
              accessibilityState={{ selected: focused }}
              accessibilityLabel={meta.label}
              onPress={onPress}
              style={[
                styles.tabItem,
                focused && {
                  backgroundColor: isGlass
                    ? theme.dark
                      ? "rgba(255,255,255,0.12)"
                      : "rgba(19,23,27,0.08)"
                    : theme.tabBarActiveBg,
                },
              ]}
            >
              <View style={styles.iconBox}>
                <Ionicons
                  name={focused ? meta.active : meta.inactive}
                  size={21}
                  color={focused ? theme.accentBright : theme.textPrimary}
                />
                {route.name === "for-you" && unreadCount > 0 ? (
                  <View style={styles.badge}>
                    <Text style={styles.badgeText}>
                      {unreadCount > 99 ? "99+" : String(unreadCount)}
                    </Text>
                  </View>
                ) : null}
              </View>
              <Text
                numberOfLines={1}
                style={[
                  styles.tabLabel,
                  { color: focused ? theme.accentBright : theme.textPrimary },
                ]}
              >
                {meta.label}
              </Text>
            </Pressable>
          );
        })}
      </GlassSurface>
    </View>
  );
}

export default function TabsLayout() {
  const theme = getMobileTheme(useColorScheme());

  return (
    <Tabs
      tabBar={(props) => (
        <FloatingGlassTabBar
          {...(props as unknown as FloatingTabBarProps)}
        />
      )}
      screenOptions={{
        headerShown: false,
        sceneStyle: { backgroundColor: theme.canvas },
      }}
    >
      <Tabs.Screen name="index" options={{ title: "Vault" }} />
      <Tabs.Screen name="for-you" options={{ title: "For you" }} />
      <Tabs.Screen name="tools" options={{ title: "Tools" }} />
      <Tabs.Screen name="settings" options={{ title: "Settings" }} />
    </Tabs>
  );
}

const styles = StyleSheet.create({
  barWrap: {
    position: "absolute",
    left: 16,
    right: 16,
  },
  pillBar: {
    flexDirection: "row",
    alignItems: "center",
    height: 64,
    borderRadius: 999,
    paddingHorizontal: 6,
    paddingVertical: 6,
    gap: 4,
  },
  pillBarFallback: {
    borderWidth: 1,
    shadowColor: "#000000",
    shadowOpacity: 0.14,
    shadowRadius: 16,
    shadowOffset: { width: 0, height: 6 },
    elevation: 6,
  },
  tabItem: {
    flex: 1,
    height: "100%",
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    gap: 2,
  },
  tabLabel: {
    fontSize: 11,
    fontWeight: "600",
  },
  iconBox: {
    position: "relative",
    width: 28,
    height: 22,
    alignItems: "center",
    justifyContent: "center",
  },
  badge: {
    position: "absolute",
    top: -6,
    right: -12,
    minWidth: 18,
    height: 18,
    borderRadius: 9,
    paddingHorizontal: 5,
    backgroundColor: "#E53935",
    alignItems: "center",
    justifyContent: "center",
  },
  badgeText: {
    color: "#FFFFFF",
    fontSize: 11,
    fontWeight: "700",
  },
});
