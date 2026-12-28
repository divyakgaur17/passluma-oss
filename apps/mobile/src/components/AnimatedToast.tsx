import { Ionicons } from "@expo/vector-icons";
import { useEffect, useRef, useState } from "react";
import {
  AccessibilityInfo,
  Animated,
  Easing,
  StyleSheet,
  Text,
  useColorScheme,
} from "react-native";
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";

type Props = {
  message: string | null;
  icon?: keyof typeof Ionicons.glyphMap;
  iconColor?: string;
  variant?: "bottom" | "header";
  bottomOffset?: number;
};

/**
 * Smooth spring-in, fade-out toast pill for status confirmations
 * ("Changes saved", "Password copied", etc.).
 */
export function AnimatedToast({
  message,
  icon = "checkmark-circle",
  iconColor,
  variant = "bottom",
  bottomOffset = 28,
}: Props) {
  const theme = getMobileTheme(useColorScheme());
  const [mounted, setMounted] = useState(Boolean(message));
  const [displayText, setDisplayText] = useState(message ?? "");
  const progress = useRef(new Animated.Value(0)).current;
  const reduceMotionRef = useRef(false);

  useEffect(() => {
    void AccessibilityInfo.isReduceMotionEnabled()
      .then((val) => {
        reduceMotionRef.current = val;
      })
      .catch(() => undefined);
  }, []);

  useEffect(() => {
    if (message) {
      setDisplayText(message);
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
        stiffness: 360,
        mass: 0.7,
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
        duration: 150,
        easing: Easing.out(Easing.quad),
        useNativeDriver: true,
      }).start(({ finished }) => {
        if (finished) setMounted(false);
      });
    }
  }, [message, mounted, progress]);

  if (!mounted || !displayText) return null;

  const translateY = progress.interpolate({
    inputRange: [0, 1],
    outputRange: [variant === "header" ? -8 : 14, 0],
  });
  const scale = progress.interpolate({
    inputRange: [0, 1],
    outputRange: [0.92, 1],
  });

  const resolvedIconColor =
    iconColor ?? (variant === "header" ? theme.textPrimary : "#4ADE80");

  return (
    <Animated.View
      pointerEvents="none"
      style={[
        variant === "bottom"
          ? [styles.bottomWrap, { bottom: bottomOffset }]
          : styles.headerWrap,
        {
          opacity: progress,
          transform: [{ translateY }, { scale }],
        },
      ]}
    >
      <GlassSurface
        glassStyle="regular"
        style={[
          styles.pill,
          {
            borderColor: theme.dark
              ? "rgba(255,255,255,0.14)"
              : "rgba(0,0,0,0.08)",
          },
        ]}
        fallbackStyle={{
          backgroundColor: theme.dark ? "#22272D" : "#1C242B",
        }}
      >
        <Ionicons name={icon} size={17} color={resolvedIconColor} />
        <Text
          numberOfLines={1}
          style={[
            styles.text,
            {
              color:
                variant === "header"
                  ? theme.textPrimary
                  : theme.dark
                    ? "#F0F2F3"
                    : theme.textPrimary,
            },
          ]}
        >
          {displayText}
        </Text>
      </GlassSurface>
    </Animated.View>
  );
}

const styles = StyleSheet.create({
  bottomWrap: {
    position: "absolute",
    left: 16,
    right: 16,
    alignItems: "center",
    zIndex: 80,
  },
  headerWrap: {
    alignItems: "center",
    justifyContent: "center",
  },
  pill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 16,
    paddingVertical: 9,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
    shadowColor: "#000000",
    shadowOpacity: 0.24,
    shadowRadius: 14,
    shadowOffset: { width: 0, height: 6 },
    elevation: 8,
  },
  text: {
    fontSize: 14,
    fontWeight: "600",
  },
});
