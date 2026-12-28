import { Ionicons, MaterialCommunityIcons } from "@expo/vector-icons";
import {
  DEFAULT_PASSWORD_OPTIONS,
  evaluatePasswordStrength,
  generatePassword,
  getCharacterSets,
  type PasswordGeneratorOptions,
} from "@passluma/vault-core";
import { Stack } from "expo-router";
import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AccessibilityInfo,
  Alert,
  Animated,
  Easing,
  Modal,
  PanResponder,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { AnimatedToast } from "../../components/AnimatedToast";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { copySensitiveToClipboard } from "../../lib/clipboard";
import { safeGoBack } from "../../lib/navigation";
import {
  appendPasswordHistory,
  clearPasswordHistory,
  loadPasswordHistory,
  type StoredPasswordHistoryEntry,
} from "../../lib/secure-storage";
import { formatRelativeTime } from "../../lib/vault-helpers";
import { getMobileTheme, type MobileTheme } from "../../theme/tokens";

const MIN_LEN = 4;
const MAX_LEN = 40;
const THUMB_WIDTH = 36;
const THUMB_HEIGHT = 24;
const TRACK_HEIGHT = 6;
const SLIDER_HEIGHT = 44;

const SCRAMBLE_UPPER = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const SCRAMBLE_LOWER = "abcdefghijkmnpqrstuvwxyz";
const SCRAMBLE_DIGITS = "23456789";
const SCRAMBLE_SYMBOLS = "!@#$%^&*()-_=+[]{}:,.?";

type AnimatedCharFrame = {
  char: string;
  locked: boolean;
};

type AnimationMode = "drag" | "refresh" | "option";

function getCharPalette(theme: MobileTheme) {
  return {
    letter: theme.textPrimary,
    letterDim: theme.dark ? "rgba(240,242,243,0.42)" : "rgba(19,23,27,0.38)",
    digit: theme.dark ? "#38A3F1" : "#0A7ACA",
    digitDim: theme.dark ? "rgba(56,163,241,0.45)" : "rgba(10,122,202,0.42)",
    symbol: theme.dark ? "#F59E0B" : "#C96A0A",
    symbolDim: theme.dark ? "rgba(245,158,11,0.45)" : "rgba(201,106,10,0.42)",
  };
}

function getCharColor(ch: string, palette: ReturnType<typeof getCharPalette>, locked: boolean) {
  if (ch >= "0" && ch <= "9") return locked ? palette.digit : palette.digitDim;
  if ((ch >= "A" && ch <= "Z") || (ch >= "a" && ch <= "z")) {
    return locked ? palette.letter : palette.letterDim;
  }
  return locked ? palette.symbol : palette.symbolDim;
}

/**
 * Deterministic visual-only PRNG (Mulberry32) for transient cipher-decode animation frames.
 * Real passwords always come exclusively from `@passluma/vault-core`'s CSPRNG `generatePassword`.
 */
function nextVisualIndex(state: { seed: number }, max: number): number {
  state.seed = (state.seed + 0x6d2b79f5) | 0;
  let t = Math.imul(state.seed ^ (state.seed >>> 15), 1 | state.seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  const unsigned = (t ^ (t >>> 14)) >>> 0;
  return unsigned % max;
}

function pickClassMatchedGlyph(
  targetChar: string,
  combinedCharset: string,
  opts: PasswordGeneratorOptions,
  state: { seed: number },
): string {
  if (targetChar >= "0" && targetChar <= "9" && opts.numbers) {
    const pool = opts.excludeAmbiguous ? SCRAMBLE_DIGITS : "0123456789";
    return pool[nextVisualIndex(state, pool.length)]!;
  }
  if (targetChar >= "A" && targetChar <= "Z" && opts.uppercase) {
    const pool = opts.excludeAmbiguous
      ? SCRAMBLE_UPPER
      : "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    return pool[nextVisualIndex(state, pool.length)]!;
  }
  if (targetChar >= "a" && targetChar <= "z" && opts.lowercase) {
    const pool = opts.excludeAmbiguous
      ? SCRAMBLE_LOWER
      : "abcdefghijklmnopqrstuvwxyz";
    return pool[nextVisualIndex(state, pool.length)]!;
  }
  if (opts.symbols) {
    return SCRAMBLE_SYMBOLS[nextVisualIndex(state, SCRAMBLE_SYMBOLS.length)]!;
  }
  return combinedCharset[nextVisualIndex(state, combinedCharset.length)] ?? targetChar;
}

function ColorCodedPassword({
  password,
  frames,
  theme,
  fontSize = 20,
  maxLines,
}: {
  password: string;
  frames?: AnimatedCharFrame[] | null;
  theme: MobileTheme;
  fontSize?: number;
  maxLines?: number;
}) {
  const palette = getCharPalette(theme);
  const items: AnimatedCharFrame[] = frames
    ? frames
    : Array.from(password).map((char) => ({ char, locked: true }));

  return (
    <Text
      selectable
      numberOfLines={maxLines}
      adjustsFontSizeToFit={Boolean(maxLines)}
      minimumFontScale={0.76}
      style={[
        styles.passwordText,
        {
          fontSize,
          lineHeight: Math.round(fontSize * 1.38),
          color: palette.letter,
        },
      ]}
    >
      {items.map((item, idx) => (
        <Text
          key={idx}
          style={{ color: getCharColor(item.char, palette, item.locked) }}
        >
          {item.char}
        </Text>
      ))}
    </Text>
  );
}

function getStrengthPresentation(score: number, dark: boolean) {
  switch (score) {
    case 4:
      return {
        label: "Very strong password",
        color: dark ? "#2BB673" : "#1D9A61",
        pct: 1,
      };
    case 3:
      return {
        label: "Strong password",
        color: dark ? "#4ADE80" : "#2E8B57",
        pct: 0.78,
      };
    case 2:
      return {
        label: "Fair password",
        color: dark ? "#E8A252" : "#C4731E",
        pct: 0.55,
      };
    case 1:
      return {
        label: "Weak password",
        color: dark ? "#F06A6A" : "#D93838",
        pct: 0.32,
      };
    default:
      return {
        label: "Very weak password",
        color: dark ? "#F06A6A" : "#D93838",
        pct: 0.16,
      };
  }
}

function LengthSlider({
  value,
  min,
  max,
  theme,
  reduceMotion,
  onChange,
  onSlidingChange,
}: {
  value: number;
  min: number;
  max: number;
  theme: MobileTheme;
  reduceMotion: boolean;
  onChange: (next: number) => void;
  onSlidingChange: (sliding: boolean) => void;
}) {
  const [trackWidth, setTrackWidth] = useState(0);
  const trackWidthRef = useRef(0);
  const onChangeRef = useRef(onChange);
  const onSlidingChangeRef = useRef(onSlidingChange);
  const reduceMotionRef = useRef(reduceMotion);
  const lastValRef = useRef(value);
  const isDraggingRef = useRef(false);
  const isSettlingRef = useRef(false);
  const gestureStartXRef = useRef(0);
  const thumbX = useRef(new Animated.Value(0)).current;
  const fillX = useRef(new Animated.Value(0)).current;
  const thumbScale = useRef(new Animated.Value(1)).current;

  onChangeRef.current = onChange;
  onSlidingChangeRef.current = onSlidingChange;
  reduceMotionRef.current = reduceMotion;

  const valueToX = useCallback(
    (val: number, width: number) => {
      const usable = Math.max(1, width - THUMB_WIDTH);
      const ratio = Math.min(1, Math.max(0, (val - min) / (max - min)));
      return ratio * usable;
    },
    [max, min],
  );

  const xToFillOffset = useCallback(
    (x: number, width: number) => x + THUMB_WIDTH / 2 - width,
    [],
  );

  const xToValue = useCallback(
    (x: number, width: number) => {
      const usable = Math.max(1, width - THUMB_WIDTH);
      const ratio = Math.min(1, Math.max(0, x / usable));
      return Math.round(min + ratio * (max - min));
    },
    [max, min],
  );

  const animateThumbScale = useCallback(
    (toValue: number) => {
      if (reduceMotionRef.current) {
        thumbScale.setValue(toValue);
        return;
      }
      Animated.spring(thumbScale, {
        toValue,
        damping: 18,
        stiffness: 340,
        mass: 0.6,
        useNativeDriver: true,
      }).start();
    },
    [thumbScale],
  );

  const settleThumbToValue = useCallback(
    (targetVal: number) => {
      const width = trackWidthRef.current;
      if (width <= 0) return;
      const targetX = valueToX(targetVal, width);
      const targetFill = xToFillOffset(targetX, width);
      if (reduceMotionRef.current) {
        isSettlingRef.current = false;
        thumbX.setValue(targetX);
        fillX.setValue(targetFill);
        return;
      }
      isSettlingRef.current = true;
      Animated.parallel([
        Animated.spring(thumbX, {
          toValue: targetX,
          damping: 24,
          stiffness: 380,
          mass: 0.65,
          useNativeDriver: true,
        }),
        Animated.spring(fillX, {
          toValue: targetFill,
          damping: 24,
          stiffness: 380,
          mass: 0.65,
          useNativeDriver: true,
        }),
      ]).start(() => {
        isSettlingRef.current = false;
      });
    },
    [fillX, thumbX, valueToX, xToFillOffset],
  );

  useEffect(() => {
    lastValRef.current = value;
    if (
      !isDraggingRef.current &&
      !isSettlingRef.current &&
      trackWidthRef.current > 0
    ) {
      const x = valueToX(value, trackWidthRef.current);
      thumbX.setValue(x);
      fillX.setValue(xToFillOffset(x, trackWidthRef.current));
    }
  }, [fillX, thumbX, value, valueToX, xToFillOffset]);

  const finishGesture = useCallback(() => {
    isDraggingRef.current = false;
    onSlidingChangeRef.current(false);
    animateThumbScale(1);
    settleThumbToValue(lastValRef.current);
  }, [animateThumbScale, settleThumbToValue]);

  const panResponder = useMemo(
    () =>
      PanResponder.create({
        onStartShouldSetPanResponder: () => true,
        onStartShouldSetPanResponderCapture: () => true,
        onMoveShouldSetPanResponder: () => true,
        onMoveShouldSetPanResponderCapture: () => true,
        onPanResponderTerminationRequest: () => false,
        onShouldBlockNativeResponder: () => true,
        onPanResponderGrant: (evt) => {
          const width = trackWidthRef.current;
          if (width <= 0) return;
          isDraggingRef.current = true;
          isSettlingRef.current = false;
          onSlidingChangeRef.current(true);
          animateThumbScale(1.16);
          thumbX.stopAnimation();
          fillX.stopAnimation();

          const usable = Math.max(1, width - THUMB_WIDTH);
          const x = Math.max(
            0,
            Math.min(usable, evt.nativeEvent.locationX - THUMB_WIDTH / 2),
          );
          gestureStartXRef.current = x;
          thumbX.setValue(x);
          fillX.setValue(xToFillOffset(x, width));

          const next = xToValue(x, width);
          if (next !== lastValRef.current) {
            lastValRef.current = next;
            onChangeRef.current(next);
          }
        },
        onPanResponderMove: (_evt, gestureState) => {
          const width = trackWidthRef.current;
          if (width <= 0) return;
          const usable = Math.max(1, width - THUMB_WIDTH);
          const nextX = Math.max(
            0,
            Math.min(usable, gestureStartXRef.current + gestureState.dx),
          );
          thumbX.setValue(nextX);
          fillX.setValue(xToFillOffset(nextX, width));

          const next = xToValue(nextX, width);
          if (next !== lastValRef.current) {
            lastValRef.current = next;
            onChangeRef.current(next);
          }
        },
        onPanResponderRelease: finishGesture,
        onPanResponderTerminate: finishGesture,
      }),
    [animateThumbScale, fillX, finishGesture, thumbX, xToFillOffset, xToValue],
  );

  return (
    <View
      collapsable={false}
      accessibilityRole="adjustable"
      accessibilityLabel="Password length"
      accessibilityValue={{ min, max, now: value }}
      style={styles.sliderWrap}
      onLayout={(e) => {
        const w = e.nativeEvent.layout.width;
        if (w <= 0) return;
        trackWidthRef.current = w;
        if (!isDraggingRef.current) {
          const x = valueToX(lastValRef.current, w);
          thumbX.setValue(x);
          fillX.setValue(xToFillOffset(x, w));
        }
        if (w !== trackWidth) setTrackWidth(w);
      }}
      {...panResponder.panHandlers}
    >
      <View
        pointerEvents="none"
        style={[
          styles.sliderTrack,
          { backgroundColor: theme.dark ? "#343A40" : "#D6DCE2" },
        ]}
      >
        {trackWidth > 0 ? (
          <Animated.View
            style={[
              styles.sliderFill,
              {
                backgroundColor: theme.accentBright,
                transform: [{ translateX: fillX }],
              },
            ]}
          />
        ) : null}
      </View>
      {trackWidth > 0 ? (
        <Animated.View
          pointerEvents="none"
          style={[
            styles.sliderThumb,
            {
              backgroundColor: "#FFFFFF",
              borderColor: theme.dark ? "rgba(0,0,0,0.18)" : "rgba(0,0,0,0.12)",
              transform: [{ translateX: thumbX }, { scale: thumbScale }],
            },
          ]}
        />
      ) : null}
    </View>
  );
}

function StrengthBar({
  pct,
  color,
  trackColor,
  reduceMotion,
}: {
  pct: number;
  color: string;
  trackColor: string;
  reduceMotion: boolean;
}) {
  const [barWidth, setBarWidth] = useState(0);
  const strengthX = useRef(new Animated.Value(0)).current;
  const initializedRef = useRef(false);

  useEffect(() => {
    if (barWidth <= 0) return;
    const targetX = -(1 - pct) * barWidth;
    if (!initializedRef.current || reduceMotion) {
      initializedRef.current = true;
      strengthX.setValue(targetX);
      return;
    }
    Animated.timing(strengthX, {
      toValue: targetX,
      duration: 240,
      easing: Easing.out(Easing.cubic),
      useNativeDriver: true,
    }).start();
  }, [barWidth, pct, reduceMotion, strengthX]);

  return (
    <View
      style={[styles.strengthTrack, { backgroundColor: trackColor }]}
      onLayout={(e) => {
        const w = e.nativeEvent.layout.width;
        if (w > 0 && w !== barWidth) {
          if (!initializedRef.current) {
            strengthX.setValue(-(1 - pct) * w);
            initializedRef.current = true;
          }
          setBarWidth(w);
        }
      }}
    >
      {barWidth > 0 ? (
        <Animated.View
          style={[
            styles.strengthFill,
            {
              backgroundColor: color,
              transform: [{ translateX: strengthX }],
            },
          ]}
        />
      ) : null}
    </View>
  );
}

const OptionsCard = memo(function OptionsCard({
  numbers,
  uppercase,
  lowercase,
  symbols,
  excludeAmbiguous,
  theme,
  onToggleOption,
}: {
  numbers: boolean;
  uppercase: boolean;
  lowercase: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
  theme: MobileTheme;
  onToggleOption: (patch: Partial<PasswordGeneratorOptions>) => void;
}) {
  const palette = getCharPalette(theme);
  const trackInactive = theme.dark ? "#3A3F45" : "#CBD5DF";
  const lettersEnabled = uppercase || lowercase;
  const includeSimilar = !excludeAmbiguous;

  return (
    <GroupedCard label="Options">
      <View style={styles.optionRow}>
        <Text style={[styles.optionLabel, { color: theme.textPrimary }]}>
          Digits (e.g. <Text style={{ color: palette.digit }}>345</Text>)
        </Text>
        <Switch
          trackColor={{ false: trackInactive, true: theme.accentBright }}
          thumbColor="#FFFFFF"
          value={numbers}
          onValueChange={(val) => {
            if (!val && !uppercase && !lowercase && !symbols) return;
            onToggleOption({ numbers: val });
          }}
        />
      </View>
      <CardDivider />

      <View style={styles.optionRow}>
        <Text style={[styles.optionLabel, { color: theme.textPrimary }]}>
          Letters (e.g. Aa)
        </Text>
        <Switch
          trackColor={{ false: trackInactive, true: theme.accentBright }}
          thumbColor="#FFFFFF"
          value={lettersEnabled}
          onValueChange={(val) => {
            if (!val && !numbers && !symbols) return;
            onToggleOption({ uppercase: val, lowercase: val });
          }}
        />
      </View>
      <CardDivider />

      <View style={styles.optionRow}>
        <Text style={[styles.optionLabel, { color: theme.textPrimary }]}>
          Symbols (e.g. <Text style={{ color: palette.symbol }}>@$#</Text>)
        </Text>
        <Switch
          trackColor={{ false: trackInactive, true: theme.accentBright }}
          thumbColor="#FFFFFF"
          value={symbols}
          onValueChange={(val) => {
            if (!val && !uppercase && !lowercase && !numbers) return;
            onToggleOption({ symbols: val });
          }}
        />
      </View>
      <CardDivider />

      <View style={styles.optionRow}>
        <Text style={[styles.optionLabel, { color: theme.textPrimary }]}>
          Similar characters (e.g. <Text style={{ color: palette.digit }}>1</Text>l
          <Text style={{ color: palette.symbol }}>|</Text> O
          <Text style={{ color: palette.digit }}>0</Text> Z
          <Text style={{ color: palette.digit }}>2</Text>)
        </Text>
        <Switch
          trackColor={{ false: trackInactive, true: theme.accentBright }}
          thumbColor="#FFFFFF"
          value={includeSimilar}
          onValueChange={(val) =>
            onToggleOption({ excludeAmbiguous: !val })
          }
        />
      </View>
    </GroupedCard>
  );
});

export default function PasswordGeneratorScreen() {
  const theme = getMobileTheme(useColorScheme());
  const [reduceMotion, setReduceMotion] = useState(false);
  const [isSliding, setIsSliding] = useState(false);

  const [opts, setOpts] = useState<PasswordGeneratorOptions>({
    ...DEFAULT_PASSWORD_OPTIONS,
    length: 16,
    excludeAmbiguous: true,
  });
  const [value, setValue] = useState(() =>
    generatePassword({
      ...DEFAULT_PASSWORD_OPTIONS,
      length: 16,
      excludeAmbiguous: true,
    }),
  );
  const [animatedFrames, setAnimatedFrames] = useState<AnimatedCharFrame[] | null>(
    null,
  );
  const [history, setHistory] = useState<StoredPasswordHistoryEntry[]>([]);
  const [historyVisible, setHistoryVisible] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const optsRef = useRef(opts);
  const valueRef = useRef(value);
  const reduceMotionRef = useRef(reduceMotion);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const animTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const animRunRef = useRef(0);
  const visualSeedRef = useRef({ seed: 0x51a7c3 });
  const spinTurnsRef = useRef(0);

  const refreshSpin = useRef(new Animated.Value(0)).current;
  const passwordOpacity = useRef(new Animated.Value(1)).current;
  const passwordTranslateY = useRef(new Animated.Value(0)).current;
  const passwordScale = useRef(new Animated.Value(1)).current;

  optsRef.current = opts;
  valueRef.current = value;
  reduceMotionRef.current = reduceMotion;

  useEffect(() => {
    void AccessibilityInfo.isReduceMotionEnabled()
      .then(setReduceMotion)
      .catch(() => undefined);
    const sub = AccessibilityInfo.addEventListener(
      "reduceMotionChanged",
      setReduceMotion,
    );
    void loadPasswordHistory().then(setHistory);
    return () => {
      sub.remove();
      animRunRef.current += 1;
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
      if (animTimerRef.current) clearTimeout(animTimerRef.current);
    };
  }, []);

  const showToast = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToast(null), 2400);
  }, []);

  const recordInHistory = useCallback((pw: string) => {
    void appendPasswordHistory(pw).then(setHistory).catch(() => undefined);
  }, []);

  const playPasswordAnimation = useCallback(
    (
      targetPassword: string,
      nextOpts: PasswordGeneratorOptions,
      mode: AnimationMode,
      lengthDelta: number,
    ) => {
      const runId = ++animRunRef.current;
      if (animTimerRef.current) {
        clearTimeout(animTimerRef.current);
        animTimerRef.current = null;
      }

      if (reduceMotionRef.current) {
        setAnimatedFrames(null);
        passwordOpacity.setValue(1);
        passwordTranslateY.setValue(0);
        passwordScale.setValue(1);
        return;
      }

      const targetChars = Array.from(targetPassword);
      const charset = getCharacterSets(nextOpts).join("") || targetPassword;
      const durationMs = mode === "refresh" ? 290 : mode === "option" ? 230 : 145;
      const stepMs = 28;
      const startTime = Date.now();

      // Subtle GPU-accelerated container motion that follows the action
      passwordOpacity.stopAnimation();
      passwordTranslateY.stopAnimation();
      passwordScale.stopAnimation();

      if (mode === "drag") {
        const yOffset = lengthDelta > 0 ? 3 : lengthDelta < 0 ? -3 : 0;
        passwordTranslateY.setValue(yOffset);
        passwordOpacity.setValue(0.84);
        Animated.parallel([
          Animated.timing(passwordTranslateY, {
            toValue: 0,
            duration: 165,
            easing: Easing.out(Easing.cubic),
            useNativeDriver: true,
          }),
          Animated.timing(passwordOpacity, {
            toValue: 1,
            duration: 145,
            easing: Easing.out(Easing.quad),
            useNativeDriver: true,
          }),
        ]).start();
      } else {
        passwordScale.setValue(0.975);
        passwordOpacity.setValue(0.76);
        passwordTranslateY.setValue(4);
        Animated.parallel([
          Animated.timing(passwordScale, {
            toValue: 1,
            duration: 240,
            easing: Easing.out(Easing.cubic),
            useNativeDriver: true,
          }),
          Animated.timing(passwordOpacity, {
            toValue: 1,
            duration: 200,
            easing: Easing.out(Easing.quad),
            useNativeDriver: true,
          }),
          Animated.timing(passwordTranslateY, {
            toValue: 0,
            duration: 220,
            easing: Easing.out(Easing.cubic),
            useNativeDriver: true,
          }),
        ]).start();
      }

      const tick = () => {
        if (animRunRef.current !== runId) return;
        const elapsed = Date.now() - startTime;
        const progress = Math.min(1, elapsed / durationMs);

        if (progress >= 1) {
          setAnimatedFrames(null);
          animTimerRef.current = null;
          return;
        }

        const count = targetChars.length;
        const nextFrames: AnimatedCharFrame[] = targetChars.map((ch, idx) => {
          const pos = count > 1 ? idx / (count - 1) : 0;
          const lockThreshold =
            mode === "drag" ? 0.14 + pos * 0.68 : 0.18 + pos * 0.72;
          if (progress >= lockThreshold) {
            return { char: ch, locked: true };
          }
          return {
            char: pickClassMatchedGlyph(
              ch,
              charset,
              nextOpts,
              visualSeedRef.current,
            ),
            locked: false,
          };
        });

        setAnimatedFrames(nextFrames);
        animTimerRef.current = setTimeout(tick, stepMs);
      };

      tick();
    },
    [passwordOpacity, passwordScale, passwordTranslateY],
  );

  const regenerate = useCallback(
    (
      next: PasswordGeneratorOptions,
      mode: AnimationMode,
      savePrevious = false,
    ) => {
      const prevPassword = valueRef.current;
      const prevLength = optsRef.current.length;
      if (savePrevious && prevPassword) {
        recordInHistory(prevPassword);
      }
      const nextPassword = generatePassword(next);
      optsRef.current = next;
      valueRef.current = nextPassword;
      setOpts(next);
      setValue(nextPassword);
      playPasswordAnimation(
        nextPassword,
        next,
        mode,
        next.length - prevLength,
      );
    },
    [playPasswordAnimation, recordInHistory],
  );

  const handleLengthChange = useCallback(
    (nextLen: number) => {
      const current = optsRef.current;
      if (current.length === nextLen) return;
      regenerate({ ...current, length: nextLen }, "drag");
    },
    [regenerate],
  );

  const handleToggleOption = useCallback(
    (patch: Partial<PasswordGeneratorOptions>) => {
      const next = { ...optsRef.current, ...patch };
      if (!next.uppercase && !next.lowercase && !next.numbers && !next.symbols) {
        return;
      }
      regenerate(next, "option");
    },
    [regenerate],
  );

  const handleRefresh = useCallback(() => {
    if (!reduceMotionRef.current) {
      spinTurnsRef.current += 1;
      Animated.timing(refreshSpin, {
        toValue: spinTurnsRef.current,
        duration: 380,
        easing: Easing.out(Easing.cubic),
        useNativeDriver: true,
      }).start();
    }
    regenerate(optsRef.current, "refresh", true);
  }, [refreshSpin, regenerate]);

  const strength = useMemo(
    () => evaluatePasswordStrength(value, "credential"),
    [value],
  );
  const strengthMeta = getStrengthPresentation(strength.score, theme.dark);

  const refreshRotate = useMemo(
    () =>
      refreshSpin.interpolate({
        inputRange: [0, 1],
        outputRange: ["0deg", "360deg"],
      }),
    [refreshSpin],
  );

  const handleCopy = (pw: string, fromHistory = false) => {
    if (!fromHistory) {
      recordInHistory(pw);
    }
    void copySensitiveToClipboard(pw).then(() => {
      showToast("Password copied (clears in 30s)");
    });
  };

  const handleClearHistory = () => {
    Alert.alert(
      "Clear password history?",
      "Remove all recently generated passwords from this device?",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Clear",
          style: "destructive",
          onPress: () => {
            void clearPasswordHistory().then(() => {
              setHistory([]);
            });
          },
        },
      ],
    );
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <Stack.Screen options={{ fullScreenGestureEnabled: false }} />
      <View style={styles.header}>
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
              borderWidth: 1,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons name="chevron-back" size={22} color={theme.textPrimary} />
          </GlassSurface>
        </Pressable>

        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Password history"
          onPress={() => {
            void loadPasswordHistory().then(setHistory);
            setHistoryVisible(true);
          }}
        >
          <GlassSurface
            interactive
            style={styles.circleBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: 1,
              borderColor: theme.cardBorder,
            }}
          >
            <MaterialCommunityIcons
              name="history"
              size={22}
              color={theme.textPrimary}
            />
          </GlassSurface>
        </Pressable>
      </View>

      <ScrollView
        scrollEnabled={!isSliding}
        alwaysBounceHorizontal={false}
        directionalLockEnabled
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
        showsHorizontalScrollIndicator={false}
      >
        <Text style={[styles.pageTitle, { color: theme.textPrimary }]}>
          Generator
        </Text>

        <GroupedCard>
          <View style={styles.previewBox}>
            <View style={styles.passwordRow}>
              <Animated.View
                style={[
                  styles.passwordWrap,
                  {
                    opacity: passwordOpacity,
                    transform: [
                      { translateY: passwordTranslateY },
                      { scale: passwordScale },
                    ],
                  },
                ]}
              >
                <ColorCodedPassword
                  password={value}
                  frames={animatedFrames}
                  theme={theme}
                  fontSize={20}
                  maxLines={2}
                />
              </Animated.View>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Generate new password"
                onPress={handleRefresh}
                style={({ pressed }) => [
                  styles.refreshBtn,
                  pressed && { opacity: 0.65 },
                ]}
              >
                <Animated.View
                  style={{ transform: [{ rotate: refreshRotate }] }}
                >
                  <Ionicons
                    name="sync"
                    size={23}
                    color={theme.accentBright}
                  />
                </Animated.View>
              </Pressable>
            </View>

            <View style={styles.strengthBlock}>
              <StrengthBar
                pct={strengthMeta.pct}
                color={strengthMeta.color}
                trackColor={theme.divider}
                reduceMotion={reduceMotion}
              />
              <Text
                style={[styles.strengthLabel, { color: strengthMeta.color }]}
              >
                {strengthMeta.label}
              </Text>
            </View>

            <Pressable
              accessibilityRole="button"
              onPress={() => handleCopy(value)}
              style={({ pressed }) => [
                styles.copyCta,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity: pressed ? 0.85 : 1,
                },
              ]}
            >
              <Text style={styles.copyCtaText}>Copy this password</Text>
            </Pressable>
          </View>
        </GroupedCard>

        <GroupedCard label={`Length: ${opts.length}`}>
          <View style={styles.sliderRow}>
            <Text style={[styles.boundText, { color: theme.textPrimary }]}>
              {MIN_LEN}
            </Text>
            <LengthSlider
              value={Math.min(MAX_LEN, Math.max(MIN_LEN, opts.length))}
              min={MIN_LEN}
              max={MAX_LEN}
              theme={theme}
              reduceMotion={reduceMotion}
              onChange={handleLengthChange}
              onSlidingChange={setIsSliding}
            />
            <Text style={[styles.boundText, { color: theme.textPrimary }]}>
              {MAX_LEN}
            </Text>
          </View>
        </GroupedCard>

        <OptionsCard
          numbers={opts.numbers}
          uppercase={opts.uppercase}
          lowercase={opts.lowercase}
          symbols={opts.symbols}
          excludeAmbiguous={opts.excludeAmbiguous}
          theme={theme}
          onToggleOption={handleToggleOption}
        />
      </ScrollView>

      <AnimatedToast message={toast} />

      <Modal
        visible={historyVisible}
        animationType="slide"
        presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
        onRequestClose={() => setHistoryVisible(false)}
      >
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <View style={styles.modalHeader}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Close password history"
              onPress={() => setHistoryVisible(false)}
            >
              <GlassSurface
                interactive
                style={styles.circleBtn}
                fallbackStyle={{
                  backgroundColor: theme.card,
                  borderWidth: 1,
                  borderColor: theme.cardBorder,
                }}
              >
                <Ionicons name="close" size={22} color={theme.textPrimary} />
              </GlassSurface>
            </Pressable>

            <Text style={[styles.modalTitle, { color: theme.textPrimary }]}>
              Password History
            </Text>

            {history.length > 0 ? (
              <Pressable
                accessibilityRole="button"
                onPress={handleClearHistory}
                style={styles.clearAction}
              >
                <Text style={[styles.clearActionText, { color: theme.danger }]}>
                  Clear
                </Text>
              </Pressable>
            ) : (
              <View style={styles.clearAction} />
            )}
          </View>

          <ScrollView contentContainerStyle={styles.content}>
            {history.length === 0 ? (
              <View style={styles.emptyHistory}>
                <MaterialCommunityIcons
                  name="history"
                  size={40}
                  color={theme.textMuted}
                />
                <Text
                  style={[styles.emptyHistoryTitle, { color: theme.textPrimary }]}
                >
                  No password history yet
                </Text>
                <Text
                  style={[styles.emptyHistorySub, { color: theme.textMuted }]}
                >
                  Passwords you copy or refresh appear here (stored locally on
                  this device).
                </Text>
              </View>
            ) : (
              <GroupedCard
                label={`${history.length} recent ${
                  history.length === 1 ? "password" : "passwords"
                }`}
              >
                {history.map((entry, idx) => (
                  <View key={entry.id}>
                    {idx > 0 ? <CardDivider /> : null}
                    <View style={styles.historyRow}>
                      <View style={styles.historyCol}>
                        <ColorCodedPassword
                          password={entry.password}
                          theme={theme}
                          fontSize={16}
                        />
                        <Text
                          style={[
                            styles.historyTime,
                            { color: theme.textMuted },
                          ]}
                        >
                          {formatRelativeTime(entry.createdAt)}
                        </Text>
                      </View>
                      <Pressable
                        accessibilityRole="button"
                        accessibilityLabel="Copy password from history"
                        onPress={() => handleCopy(entry.password, true)}
                        style={styles.historyCopyBtn}
                      >
                        <Ionicons
                          name="copy-outline"
                          size={20}
                          color={theme.accentBright}
                        />
                      </Pressable>
                    </View>
                  </View>
                ))}
              </GroupedCard>
            )}
          </ScrollView>
        </SafeAreaView>
      </Modal>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  pageTitle: {
    fontSize: 30,
    fontWeight: "800",
    letterSpacing: -0.4,
    marginBottom: 16,
    marginTop: 2,
  },
  content: {
    paddingHorizontal: 16,
    paddingBottom: 48,
  },
  previewBox: {
    padding: 18,
    gap: 16,
  },
  passwordRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    height: 76,
  },
  passwordWrap: {
    flex: 1,
    justifyContent: "center",
  },
  passwordText: {
    fontWeight: "600",
    letterSpacing: 0.4,
    fontVariant: ["tabular-nums"],
  },
  refreshBtn: {
    width: 38,
    height: 38,
    borderRadius: 19,
    alignItems: "center",
    justifyContent: "center",
  },
  strengthBlock: {
    gap: 8,
  },
  strengthTrack: {
    height: 4,
    borderRadius: 2,
    overflow: "hidden",
  },
  strengthFill: {
    width: "100%",
    height: 4,
    borderRadius: 2,
  },
  strengthLabel: {
    fontSize: 14,
    fontWeight: "500",
  },
  copyCta: {
    height: 50,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    marginTop: 2,
  },
  copyCtaText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
  sliderRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 10,
    gap: 14,
  },
  boundText: {
    fontSize: 16,
    fontWeight: "500",
    minWidth: 24,
    textAlign: "center",
    fontVariant: ["tabular-nums"],
  },
  sliderWrap: {
    flex: 1,
    height: SLIDER_HEIGHT,
    justifyContent: "center",
  },
  sliderTrack: {
    height: TRACK_HEIGHT,
    borderRadius: TRACK_HEIGHT / 2,
    overflow: "hidden",
  },
  sliderFill: {
    width: "100%",
    height: TRACK_HEIGHT,
    borderRadius: TRACK_HEIGHT / 2,
  },
  sliderThumb: {
    position: "absolute",
    left: 0,
    width: THUMB_WIDTH,
    height: THUMB_HEIGHT,
    borderRadius: THUMB_HEIGHT / 2,
    borderWidth: 1,
    shadowColor: "#000000",
    shadowOpacity: 0.24,
    shadowRadius: 4,
    shadowOffset: { width: 0, height: 2 },
    elevation: 4,
  },
  optionRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 13,
    gap: 12,
  },
  optionLabel: {
    flex: 1,
    fontSize: 16,
    fontWeight: "500",
  },
  toastPill: {
    position: "absolute",
    bottom: 28,
    alignSelf: "center",
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 999,
    borderWidth: 1,
  },
  toastText: {
    color: "#F0F2F3",
    fontSize: 14,
    fontWeight: "600",
  },
  modalHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 12,
  },
  modalTitle: {
    fontSize: 17,
    fontWeight: "700",
  },
  clearAction: {
    minWidth: 48,
    alignItems: "flex-end",
    paddingVertical: 6,
  },
  clearActionText: {
    fontSize: 15,
    fontWeight: "600",
  },
  emptyHistory: {
    alignItems: "center",
    paddingVertical: 64,
    paddingHorizontal: 28,
    gap: 10,
  },
  emptyHistoryTitle: {
    fontSize: 17,
    fontWeight: "700",
    marginTop: 4,
  },
  emptyHistorySub: {
    fontSize: 14,
    textAlign: "center",
    lineHeight: 20,
  },
  historyRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 13,
    gap: 12,
  },
  historyCol: {
    flex: 1,
    gap: 4,
  },
  historyTime: {
    fontSize: 12,
  },
  historyCopyBtn: {
    padding: 8,
  },
});
