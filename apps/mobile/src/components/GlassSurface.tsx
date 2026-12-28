import {
  GlassView,
  isLiquidGlassAvailable,
  type GlassStyle,
} from "expo-glass-effect";
import type { ReactNode } from "react";
import {
  Platform,
  View,
  type ColorValue,
  type StyleProp,
  type ViewStyle,
} from "react-native";

let cachedAvailable: boolean | null = null;

export function supportsIosLiquidGlass(): boolean {
  if (Platform.OS !== "ios") return false;
  if (cachedAvailable === null) {
    try {
      cachedAvailable = isLiquidGlassAvailable();
    } catch {
      cachedAvailable = false;
    }
  }
  return cachedAvailable;
}

type Props = {
  children?: ReactNode;
  style?: StyleProp<ViewStyle>;
  fallbackStyle?: StyleProp<ViewStyle>;
  glassStyle?: GlassStyle;
  interactive?: boolean;
  tintColor?: ColorValue;
};

/**
 * Renders native iOS 26 Liquid Glass (`UIGlassEffect`) via `expo-glass-effect`
 * on supported iOS devices, with a clean solid/bordered fallback on Android & older iOS.
 */
export function GlassSurface({
  children,
  style,
  fallbackStyle,
  glassStyle = "regular",
  interactive = false,
  tintColor,
}: Props) {
  if (supportsIosLiquidGlass()) {
    return (
      <GlassView
        glassEffectStyle={glassStyle}
        isInteractive={interactive}
        tintColor={tintColor}
        style={style}
      >
        {children}
      </GlassView>
    );
  }
  return <View style={[fallbackStyle, style]}>{children}</View>;
}
