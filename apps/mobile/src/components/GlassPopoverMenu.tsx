import { Ionicons } from "@expo/vector-icons";
import { useEffect, useRef, useState } from "react";
import {
  AccessibilityInfo,
  Animated,
  Easing,
  Modal,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
  useWindowDimensions,
} from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";

export type PopoverAnchor = {
  x: number;
  y: number;
};

export type GlassPopoverMenuItem = {
  key: string;
  label: string;
  icon?: keyof typeof Ionicons.glyphMap;
  destructive?: boolean;
  disabled?: boolean;
  onPress: () => void;
};

type Props = {
  visible: boolean;
  items: readonly GlassPopoverMenuItem[];
  anchor?: PopoverAnchor | null;
  align?: "right" | "left" | "center";
  width?: number;
  inlineOverlay?: boolean;
  onClose: () => void;
};

/**
 * Apple iOS 26 Liquid Glass anchored popover menu matching the `...` menus:
 * - Positions directly near the tapped `...` button (auto-flipping upward near bottom edge)
 * - Uses native `GlassSurface` (`UIGlassEffect`) with specular hairline border
 * - Smooth GPU-accelerated spring entrance and fade+scale exit before unmounting
 */
export function GlassPopoverMenu({
  visible,
  items,
  anchor,
  align = "right",
  width = 248,
  inlineOverlay = false,
  onClose,
}: Props) {
  const theme = getMobileTheme(useColorScheme());
  const { width: winW, height: winH } = useWindowDimensions();
  const insets = useSafeAreaInsets();
  const [mounted, setMounted] = useState(visible);
  const [cachedItems, setCachedItems] = useState(items);
  const [cachedAnchor, setCachedAnchor] = useState(anchor);
  const reduceMotionRef = useRef(false);

  const progress = useRef(new Animated.Value(0)).current;

  useEffect(() => {
    void AccessibilityInfo.isReduceMotionEnabled()
      .then((val) => {
        reduceMotionRef.current = val;
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (visible) {
      setCachedItems(items);
      setCachedAnchor(anchor);
      setMounted(true);
      progress.stopAnimation();
      if (reduceMotionRef.current) {
        progress.setValue(1);
        return;
      }
      progress.setValue(0);
      Animated.spring(progress, {
        toValue: 1,
        damping: 22,
        stiffness: 380,
        mass: 0.68,
        useNativeDriver: true,
      }).start();
    } else if (mounted) {
      progress.stopAnimation();
      if (reduceMotionRef.current) {
        progress.setValue(0);
        setMounted(false);
        return;
      }
      Animated.timing(progress, {
        toValue: 0,
        duration: 135,
        easing: Easing.out(Easing.quad),
        useNativeDriver: true,
      }).start(({ finished }) => {
        if (finished) {
          setMounted(false);
        }
      });
    }
  }, [visible, items, anchor, mounted, progress]);

  if (!mounted) return null;

  const activeItems = visible ? items : cachedItems;
  const activeAnchor = visible ? anchor : cachedAnchor;
  const estHeight = activeItems.length * 52 + 20;
  const minTop = insets.top + 12;
  const maxBottom = winH - Math.max(insets.bottom, 16) - 16;

  let top = Math.max(minTop, (winH - estHeight) / 2);
  let flippedUp = false;
  if (activeAnchor) {
    const preferredTop = activeAnchor.y - 10;
    if (preferredTop + estHeight > maxBottom) {
      flippedUp = true;
      top = Math.max(minTop, activeAnchor.y - estHeight + 16);
    } else {
      top = Math.max(minTop, preferredTop);
    }
  }

  let left = Math.max(16, (winW - width) / 2);
  if (align === "right") {
    const targetRight = activeAnchor
      ? Math.min(winW - 14, Math.max(width + 16, activeAnchor.x + 22))
      : winW - 16;
    left = Math.max(16, Math.min(winW - width - 16, targetRight - width));
  } else if (align === "left") {
    left = activeAnchor
      ? Math.max(16, Math.min(winW - width - 16, activeAnchor.x - 20))
      : 16;
  }

  const backdropOpacity = progress.interpolate({
    inputRange: [0, 1],
    outputRange: [0, 1],
  });
  const cardScale = progress.interpolate({
    inputRange: [0, 1],
    outputRange: [0.84, 1],
  });
  const cardTranslateY = progress.interpolate({
    inputRange: [0, 1],
    outputRange: [flippedUp ? 10 : -10, 0],
  });

  const body = (
    <View style={styles.fill} pointerEvents="box-none">
      <Animated.View
        style={[
          styles.backdrop,
          {
            opacity: backdropOpacity,
            backgroundColor: theme.dark
              ? "rgba(0, 0, 0, 0.28)"
              : "rgba(0, 0, 0, 0.14)",
          },
        ]}
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Dismiss menu"
          style={styles.fill}
          onPress={onClose}
        />
      </Animated.View>

      <Animated.View
        style={[
          styles.menuAnchor,
          {
            top,
            left,
            width,
            opacity: progress,
            transform: [{ translateY: cardTranslateY }, { scale: cardScale }],
          },
        ]}
      >
        <GlassSurface
          interactive
          glassStyle="regular"
          style={[
            styles.glassCard,
            {
              borderColor: theme.dark
                ? "rgba(255, 255, 255, 0.14)"
                : "rgba(0, 0, 0, 0.08)",
            },
          ]}
          fallbackStyle={{
            backgroundColor: theme.dark
              ? "rgba(28, 32, 37, 0.96)"
              : "rgba(255, 255, 255, 0.97)",
          }}
        >
          {activeItems.map((item) => (
            <Pressable
              key={item.key}
              accessibilityRole="button"
              disabled={item.disabled}
              onPress={() => {
                onClose();
                item.onPress();
              }}
              style={({ pressed }) => [
                styles.row,
                pressed && {
                  backgroundColor: theme.dark
                    ? "rgba(255, 255, 255, 0.08)"
                    : "rgba(0, 0, 0, 0.05)",
                },
                item.disabled && { opacity: 0.45 },
              ]}
            >
              {item.icon ? (
                <Ionicons
                  name={item.icon}
                  size={20}
                  color={item.destructive ? theme.danger : theme.textPrimary}
                  style={styles.rowIcon}
                />
              ) : null}
              <Text
                numberOfLines={1}
                style={[
                  styles.rowText,
                  {
                    color: item.destructive ? theme.danger : theme.textPrimary,
                  },
                ]}
              >
                {item.label}
              </Text>
            </Pressable>
          ))}
        </GlassSurface>
      </Animated.View>
    </View>
  );

  if (inlineOverlay) {
    return (
      <View style={styles.inlineAbsolute} pointerEvents="box-none">
        {body}
      </View>
    );
  }

  return (
    <Modal
      visible={mounted}
      transparent
      animationType="none"
      statusBarTranslucent
      onRequestClose={onClose}
    >
      {body}
    </Modal>
  );
}

const styles = StyleSheet.create({
  fill: {
    flex: 1,
  },
  inlineAbsolute: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    zIndex: 120,
  },
  backdrop: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
  },
  menuAnchor: {
    position: "absolute",
    shadowColor: "#000000",
    shadowOpacity: 0.34,
    shadowRadius: 24,
    shadowOffset: { width: 0, height: 12 },
    elevation: 16,
  },
  glassCard: {
    borderRadius: 28,
    borderCurve: "continuous",
    borderWidth: StyleSheet.hairlineWidth,
    paddingVertical: 10,
    overflow: "hidden",
  },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 22,
    paddingVertical: 14,
  },
  rowIcon: {
    marginRight: 14,
  },
  rowText: {
    fontSize: 17,
    fontWeight: "500",
    lineHeight: 22,
    flexShrink: 1,
  },
});
