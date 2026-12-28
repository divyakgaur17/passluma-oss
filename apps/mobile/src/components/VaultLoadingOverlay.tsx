import { useEffect, useRef, useState } from "react";
import {
  ActivityIndicator,
  Animated,
  Image,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import passlumaLogo from "../../assets/icon.png";
import { getMobileTheme } from "../theme/tokens";

const SETUP_MESSAGES = [
  "Securing your connection...",
  "Setting up your encrypted vault...",
  "Preparing your local database...",
  "Unlocking your items privately on this device...",
  "Almost ready...",
];

export function VaultLoadingOverlay({ visible }: { visible: boolean }) {
  const theme = getMobileTheme(useColorScheme());
  const [step, setStep] = useState(0);
  const fade = useRef(new Animated.Value(1)).current;

  useEffect(() => {
    if (!visible) {
      setStep(0);
      return;
    }
    const timer = setInterval(() => {
      Animated.timing(fade, {
        toValue: 0,
        duration: 220,
        useNativeDriver: true,
      }).start(() => {
        setStep((prev) =>
          prev < SETUP_MESSAGES.length - 1 ? prev + 1 : SETUP_MESSAGES.length - 1,
        );
        Animated.timing(fade, {
          toValue: 1,
          duration: 260,
          useNativeDriver: true,
        }).start();
      });
    }, 2600);
    return () => clearInterval(timer);
  }, [visible, fade]);

  if (!visible) return null;

  return (
    <View
      pointerEvents="auto"
      style={[styles.overlay, { backgroundColor: theme.canvas }]}
    >
      <View style={styles.container}>
        <Image
          source={passlumaLogo}
          style={styles.logoImage}
          resizeMode="contain"
        />

        <ActivityIndicator
          size="large"
          color={theme.accentBright}
          style={styles.spinner}
        />

        <Animated.Text
          style={[
            styles.message,
            { color: theme.textPrimary, opacity: fade },
          ]}
        >
          {SETUP_MESSAGES[step]}
        </Animated.Text>

        <Text style={[styles.sub, { color: theme.textMuted }]}>
          Everything stays end-to-end encrypted.{"\n"}Only you hold the key.
        </Text>
      </View>
    </View>
  );
}

const styles = StyleSheet.create({
  overlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    zIndex: 999,
    elevation: 20,
  },
  container: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 32,
  },
  logoImage: {
    width: 92,
    height: 92,
    borderRadius: 24,
    marginBottom: 32,
  },
  spinner: {
    marginBottom: 22,
  },
  message: {
    fontSize: 16,
    fontWeight: "600",
    textAlign: "center",
    minHeight: 24,
    marginBottom: 10,
  },
  sub: {
    fontSize: 13,
    textAlign: "center",
    lineHeight: 19,
  },
});
