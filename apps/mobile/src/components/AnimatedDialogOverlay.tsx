import { useEffect, useRef, useState, type ReactNode } from "react";
import {
  AccessibilityInfo,
  Animated,
  Easing,
  Modal,
  Pressable,
  StyleSheet,
  View,
} from "react-native";

type Props = {
  visible: boolean;
  inlineOverlay?: boolean;
  onClose: () => void;
  children: ReactNode;
};

/**
 * Smooth spring-scale dialog backdrop & container for inline/modal prompts
 * (Rename file, Master Password unlock, etc.).
 */
export function AnimatedDialogOverlay({
  visible,
  inlineOverlay = false,
  onClose,
  children,
}: Props) {
  const [mounted, setMounted] = useState(visible);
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
    if (visible) {
      setMounted(true);
      progress.stopAnimation();
      if (reduceMotionRef.current) {
        progress.setValue(1);
        return;
      }
      progress.setValue(0);
      Animated.spring(progress, {
        toValue: 1,
        damping: 24,
        stiffness: 360,
        mass: 0.72,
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
        if (finished) setMounted(false);
      });
    }
  }, [visible, mounted, progress]);

  if (!mounted) return null;

  const scale = progress.interpolate({
    inputRange: [0, 1],
    outputRange: [0.92, 1],
  });

  const body = (
    <Animated.View style={[styles.backdrop, { opacity: progress }]}>
      <Pressable style={styles.backdropPress} onPress={onClose}>
        <Animated.View
          style={[styles.cardWrap, { transform: [{ scale }] }]}
        >
          <Pressable onPress={() => undefined}>{children}</Pressable>
        </Animated.View>
      </Pressable>
    </Animated.View>
  );

  if (inlineOverlay) {
    return <View style={styles.inlineAbsolute}>{body}</View>;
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
  inlineAbsolute: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    zIndex: 130,
  },
  backdrop: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.58)",
  },
  backdropPress: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 24,
  },
  cardWrap: {
    width: "100%",
    maxWidth: 350,
  },
});
