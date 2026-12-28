import { Ionicons } from "@expo/vector-icons";
import { useEffect, useRef, useState } from "react";
import {
  Animated,
  AppState,
  Easing,
  FlatList,
  Image,
  Modal,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
  useWindowDimensions,
  type NativeScrollEvent,
  type NativeSyntheticEvent,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import passlumaLogo from "../../assets/icon.png";
import { isAutofillServiceEnabled, openAutofillSettings } from "../lib/native-autofill";
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";

type SlideItem = {
  id: "autofill" | "generator" | "sync";
  title: string;
  body: string;
};

const SLIDES: SlideItem[] = [
  {
    id: "autofill",
    title: "Log in to your accounts\nin a fraction of the time",
    body: "Turn on PassLuma autofill to start logging into websites and apps with just a tap.",
  },
  {
    id: "generator",
    title: "Generate unique\npasswords in a few\ntaps",
    body: "Use the password generator to create and save a unique password for any login.",
  },
  {
    id: "sync",
    title: "Sync your information\nacross all your devices",
    body: "Autofill your info on any device logged in to your PassLuma account.",
  },
];

const SYNC_ROWS = [
  { color: "#E1251B", label: "A", fg: "#FFFFFF" },
  { color: "#1DA1F2", label: "X", fg: "#FFFFFF" },
  { color: "#FF5A5F", label: "H", fg: "#FFFFFF" },
  { color: "#E9ECEF", label: "a", fg: "#1C242B" },
] as const;

function SlideAutofillIllustration({
  accent,
  active,
}: {
  accent: string;
  active: boolean;
}) {
  const chipTranslateY = useRef(new Animated.Value(28)).current;
  const chipOpacity = useRef(new Animated.Value(0)).current;
  const tapScale = useRef(new Animated.Value(0.6)).current;
  const tapOpacity = useRef(new Animated.Value(0)).current;
  const dotsOpacity = useRef(new Animated.Value(0)).current;
  const checkScale = useRef(new Animated.Value(0.5)).current;
  const checkOpacity = useRef(new Animated.Value(0)).current;

  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    let currentAnim: Animated.CompositeAnimation | null = null;

    const resetValues = () => {
      chipTranslateY.setValue(28);
      chipOpacity.setValue(0);
      tapScale.setValue(0.6);
      tapOpacity.setValue(0);
      dotsOpacity.setValue(0);
      checkScale.setValue(0.5);
      checkOpacity.setValue(0);
    };

    const runLoop = () => {
      if (cancelled) return;
      resetValues();
      currentAnim = Animated.sequence([
        Animated.delay(350),
        // 1. Autofill suggestion chip slides up
        Animated.parallel([
          Animated.timing(chipOpacity, {
            toValue: 1,
            duration: 320,
            easing: Easing.out(Easing.cubic),
            useNativeDriver: true,
          }),
          Animated.timing(chipTranslateY, {
            toValue: 0,
            duration: 320,
            easing: Easing.out(Easing.cubic),
            useNativeDriver: true,
          }),
        ]),
        Animated.delay(450),
        // 2. Tap ripple pulses on the PassLuma suggestion chip
        Animated.parallel([
          Animated.timing(tapOpacity, {
            toValue: 0.9,
            duration: 180,
            useNativeDriver: true,
          }),
          Animated.timing(tapScale, {
            toValue: 1.15,
            duration: 240,
            easing: Easing.out(Easing.quad),
            useNativeDriver: true,
          }),
        ]),
        Animated.timing(tapOpacity, {
          toValue: 0,
          duration: 180,
          useNativeDriver: true,
        }),
        // 3. Password dots fill in
        Animated.timing(dotsOpacity, {
          toValue: 1,
          duration: 260,
          useNativeDriver: true,
        }),
        Animated.delay(300),
        // 4. Success checkmark badge pops in
        Animated.parallel([
          Animated.timing(checkOpacity, {
            toValue: 1,
            duration: 240,
            useNativeDriver: true,
          }),
          Animated.spring(checkScale, {
            toValue: 1,
            friction: 6,
            tension: 110,
            useNativeDriver: true,
          }),
        ]),
        Animated.delay(1450),
        // 5. Fade out cleanly before repeating
        Animated.parallel([
          Animated.timing(checkOpacity, {
            toValue: 0,
            duration: 250,
            useNativeDriver: true,
          }),
          Animated.timing(chipOpacity, {
            toValue: 0,
            duration: 250,
            useNativeDriver: true,
          }),
          Animated.timing(dotsOpacity, {
            toValue: 0,
            duration: 250,
            useNativeDriver: true,
          }),
        ]),
      ]);
      currentAnim.start(({ finished }) => {
        if (finished && !cancelled) {
          runLoop();
        }
      });
    };

    runLoop();
    return () => {
      cancelled = true;
      currentAnim?.stop();
    };
  }, [
    active,
    checkOpacity,
    checkScale,
    chipOpacity,
    chipTranslateY,
    dotsOpacity,
    tapOpacity,
    tapScale,
  ]);

  return (
    <View style={styles.artStage}>
      <View style={styles.phoneClipFrame}>
        <View style={styles.phoneScreenClip}>
          <View style={styles.browserTopBar} />
          <View style={styles.autofillFields}>
            <View style={styles.fakeInputRow}>
              <View style={styles.fakeInputLineShort} />
            </View>
            <View style={styles.fakeInputRow}>
              <Animated.View
                style={[styles.fakeDotsRow, { opacity: dotsOpacity }]}
              >
                {[0, 1, 2, 3, 4, 5, 6, 7].map((i) => (
                  <View key={i} style={styles.fakeDot} />
                ))}
              </Animated.View>
            </View>
            <Animated.View
              style={[
                styles.autofillChip,
                {
                  borderColor: accent,
                  opacity: chipOpacity,
                  transform: [{ translateY: chipTranslateY }],
                },
              ]}
            >
              <Image
                source={passlumaLogo}
                style={styles.miniLogo}
                resizeMode="contain"
              />
              <View style={styles.autofillChipLines}>
                <View style={styles.chipLinePrimary} />
                <View style={styles.chipLineSecondary} />
              </View>
              <Ionicons name="key-outline" size={14} color={accent} />
              <Animated.View
                pointerEvents="none"
                style={[
                  styles.tapPulseRing,
                  {
                    borderColor: accent,
                    opacity: tapOpacity,
                    transform: [{ scale: tapScale }],
                  },
                ]}
              />
            </Animated.View>
          </View>

          <Animated.View
            pointerEvents="none"
            style={[
              styles.successOverlay,
              {
                opacity: checkOpacity,
                transform: [{ scale: checkScale }],
              },
            ]}
          >
            <View style={[styles.successBadge, { backgroundColor: accent }]}>
              <Ionicons name="checkmark" size={26} color="#FFFFFF" />
            </View>
          </Animated.View>
        </View>
      </View>
    </View>
  );
}

function SlideGeneratorIllustration({ accent }: { accent: string }) {
  return (
    <View style={styles.artStage}>
      <View style={styles.genPhoneWrap}>
        <View style={styles.genPhoneFrame}>
          <View style={styles.genNotch} />
          <View style={styles.genScreen}>
            <View style={styles.brandMiniRow}>
              <Image
                source={passlumaLogo}
                style={styles.brandMiniLogo}
                resizeMode="contain"
              />
              <Text style={[styles.brandMiniText, { color: accent }]}>
                PASSLUMA
              </Text>
            </View>

            <View style={styles.genCard}>
              <View style={styles.genPasswordRow}>
                <Text style={styles.genPasswordText}>
                  t
                  <Text style={styles.genSymbol}>!</Text>
                  <Text style={styles.genDigit}>5</Text>
                  kPQRMLLK
                </Text>
                <Ionicons name="refresh" size={15} color="#34404A" />
              </View>

              <View style={styles.strengthTrack}>
                <View
                  style={[styles.strengthFill, { backgroundColor: accent }]}
                />
              </View>

              <View
                style={[styles.genFakeBtn, { backgroundColor: accent }]}
              />
            </View>
          </View>
        </View>
        <View style={styles.phoneBaseLine} />
      </View>
    </View>
  );
}

function SlideSyncIllustration({ accent }: { accent: string }) {
  return (
    <View style={styles.artStage}>
      <View style={styles.syncComposite}>
        {/* Laptop */}
        <View style={styles.laptopWrap}>
          <View style={styles.laptopBezel}>
            <View style={styles.laptopScreen}>
              <View style={styles.laptopBrandRow}>
                <Image
                  source={passlumaLogo}
                  style={styles.tinyLogo}
                  resizeMode="contain"
                />
                <Text style={[styles.tinyBrandText, { color: accent }]}>
                  PASSLUMA
                </Text>
              </View>
              <View style={styles.syncRowsWrap}>
                {SYNC_ROWS.map((row, idx) => (
                  <View key={idx} style={styles.syncRow}>
                    <View
                      style={[
                        styles.syncBadge,
                        { backgroundColor: row.color },
                      ]}
                    >
                      <Text style={[styles.syncBadgeText, { color: row.fg }]}>
                        {row.label}
                      </Text>
                    </View>
                    <View style={styles.syncLines}>
                      <View style={styles.syncLineTop} />
                      <View style={styles.syncLineBottom} />
                    </View>
                  </View>
                ))}
              </View>
            </View>
          </View>
          <View style={styles.laptopBase} />
        </View>

        {/* Overlapping Phone */}
        <View style={styles.syncPhoneBezel}>
          <View style={styles.syncPhoneScreen}>
            <Image
              source={passlumaLogo}
              style={styles.phoneCenterLogo}
              resizeMode="contain"
            />
            <View style={styles.phoneSyncRows}>
              {SYNC_ROWS.map((row, idx) => (
                <View key={idx} style={styles.phoneSyncRow}>
                  <View
                    style={[
                      styles.phoneSyncBadge,
                      { backgroundColor: row.color },
                    ]}
                  />
                  <View style={styles.phoneSyncLines}>
                    <View style={styles.phoneLineTop} />
                    <View style={styles.phoneLineBottom} />
                  </View>
                </View>
              ))}
            </View>
          </View>
          <View style={styles.syncPhoneHomeDot} />
        </View>
      </View>
    </View>
  );
}

export function AutofillOnboardingModal({
  visible,
  onClose,
  onEnabled,
  onSetupPress,
}: {
  visible: boolean;
  onClose: () => void;
  onEnabled?: () => void;
  onSetupPress?: () => void;
}) {
  const theme = getMobileTheme(useColorScheme());
  const { width } = useWindowDimensions();
  const [activeIndex, setActiveIndex] = useState(0);
  const flatListRef = useRef<FlatList<SlideItem>>(null);

  useEffect(() => {
    if (!visible) {
      setActiveIndex(0);
      return;
    }
    const sub = AppState.addEventListener("change", (next) => {
      if (next === "active") {
        void isAutofillServiceEnabled().then((enabled) => {
          if (enabled) {
            onEnabled?.();
            onClose();
          }
        });
      }
    });
    return () => sub.remove();
  }, [visible, onClose, onEnabled]);

  const handleMomentumEnd = (e: NativeSyntheticEvent<NativeScrollEvent>) => {
    if (!width) return;
    const idx = Math.round(e.nativeEvent.contentOffset.x / width);
    setActiveIndex(Math.max(0, Math.min(SLIDES.length - 1, idx)));
  };

  const handleDotPress = (idx: number) => {
    setActiveIndex(idx);
    flatListRef.current?.scrollToIndex({ index: idx, animated: true });
  };

  const handleSetUp = () => {
    if (onSetupPress) {
      onSetupPress();
      return;
    }
    void openAutofillSettings();
  };

  return (
    <Modal
      visible={visible}
      animationType="slide"
      presentationStyle="pageSheet"
      onRequestClose={onClose}
    >
      <SafeAreaView
        edges={["top", "bottom"]}
        style={[styles.safe, { backgroundColor: theme.canvas }]}
      >
        <View style={styles.topRow}>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Close autofill setup"
            onPress={onClose}
          >
            <GlassSurface
              interactive
              style={styles.closeBtn}
              fallbackStyle={{
                backgroundColor: theme.card,
                borderWidth: 1,
                borderColor: theme.cardBorder,
              }}
            >
              <Ionicons name="close" size={22} color={theme.textPrimary} />
            </GlassSurface>
          </Pressable>
        </View>

        <View style={styles.carouselWrap}>
          <FlatList
            ref={flatListRef}
            data={SLIDES}
            keyExtractor={(item) => item.id}
            horizontal
            pagingEnabled
            bounces={false}
            showsHorizontalScrollIndicator={false}
            onMomentumScrollEnd={handleMomentumEnd}
            getItemLayout={(_data, index) => ({
              length: width,
              offset: width * index,
              index,
            })}
            renderItem={({ item }) => (
              <View style={[styles.slide, { width }]}>
                {item.id === "autofill" ? (
                  <SlideAutofillIllustration
                    accent={theme.accentPrimary}
                    active={visible && activeIndex === 0}
                  />
                ) : item.id === "generator" ? (
                  <SlideGeneratorIllustration accent={theme.accentPrimary} />
                ) : (
                  <SlideSyncIllustration accent={theme.accentPrimary} />
                )}

                <Text style={[styles.title, { color: theme.textPrimary }]}>
                  {item.title}
                </Text>
                <Text
                  style={[
                    styles.subtitle,
                    { color: theme.dark ? "#D6DCE0" : theme.textMuted },
                  ]}
                >
                  {item.body}
                </Text>
              </View>
            )}
          />
        </View>

        <View style={styles.footer}>
          <View
            accessibilityRole="tablist"
            style={styles.dotsRow}
          >
            {SLIDES.map((slide, idx) => {
              const active = idx === activeIndex;
              return (
                <Pressable
                  key={slide.id}
                  accessibilityRole="tab"
                  accessibilityLabel={`Slide ${idx + 1} of ${SLIDES.length}`}
                  accessibilityState={{ selected: active }}
                  hitSlop={8}
                  onPress={() => handleDotPress(idx)}
                  style={[
                    styles.dot,
                    {
                      backgroundColor: active
                        ? theme.accentBright
                        : theme.dark
                          ? "#26333C"
                          : "#CBD4DA",
                    },
                  ]}
                />
              );
            })}
          </View>

          <Pressable
            accessibilityRole="button"
            onPress={handleSetUp}
            style={({ pressed }) => [
              styles.ctaBtn,
              { backgroundColor: theme.accentPrimary },
              pressed && { opacity: 0.88 },
            ]}
          >
            <Text style={styles.ctaText}>Set up autofill</Text>
          </Pressable>
        </View>
      </SafeAreaView>
    </Modal>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  topRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 18,
    paddingTop: 12,
    paddingBottom: 6,
  },
  closeBtn: {
    width: 44,
    height: 44,
    borderRadius: 22,
    alignItems: "center",
    justifyContent: "center",
  },
  carouselWrap: {
    flex: 1,
  },
  slide: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 28,
    paddingBottom: 20,
  },
  artStage: {
    width: "100%",
    height: 210,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 34,
  },
  // Slide 1: clipped top-entering phone autofill illustration
  phoneClipFrame: {
    width: 190,
    height: 188,
    borderBottomLeftRadius: 28,
    borderBottomRightRadius: 28,
    borderLeftWidth: 8,
    borderRightWidth: 8,
    borderBottomWidth: 8,
    borderColor: "#D6E2E8",
    backgroundColor: "#FFFFFF",
    overflow: "hidden",
  },
  phoneScreenClip: {
    flex: 1,
    backgroundColor: "#FFFFFF",
    paddingHorizontal: 14,
    paddingBottom: 14,
  },
  browserTopBar: {
    height: 34,
    borderBottomLeftRadius: 10,
    borderBottomRightRadius: 10,
    backgroundColor: "#F2F4F6",
    marginBottom: 18,
  },
  autofillFields: {
    gap: 10,
  },
  fakeInputRow: {
    height: 24,
    borderRadius: 6,
    backgroundColor: "#F2F5F7",
    justifyContent: "center",
    paddingHorizontal: 10,
  },
  fakeInputLineShort: {
    width: 78,
    height: 6,
    borderRadius: 3,
    backgroundColor: "#CFD9DF",
  },
  fakeDotsRow: {
    flexDirection: "row",
    gap: 4,
  },
  fakeDot: {
    width: 5,
    height: 5,
    borderRadius: 2.5,
    backgroundColor: "#788B97",
  },
  autofillChip: {
    marginTop: 4,
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    borderRadius: 10,
    borderWidth: 1.5,
    backgroundColor: "#F4FAFB",
  },
  miniLogo: {
    width: 18,
    height: 18,
    borderRadius: 4,
  },
  autofillChipLines: {
    flex: 1,
    gap: 4,
  },
  chipLinePrimary: {
    width: 68,
    height: 6,
    borderRadius: 3,
    backgroundColor: "#24313B",
  },
  chipLineSecondary: {
    width: 48,
    height: 5,
    borderRadius: 2.5,
    backgroundColor: "#9BAAB4",
  },
  tapPulseRing: {
    position: "absolute",
    right: 6,
    width: 24,
    height: 24,
    borderRadius: 12,
    borderWidth: 2,
  },
  successOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    backgroundColor: "rgba(14, 107, 123, 0.16)",
    alignItems: "center",
    justifyContent: "center",
  },
  successBadge: {
    width: 48,
    height: 48,
    borderRadius: 24,
    alignItems: "center",
    justifyContent: "center",
    shadowColor: "#000000",
    shadowOpacity: 0.2,
    shadowRadius: 8,
    shadowOffset: { width: 0, height: 3 },
  },

  // Slide 2: phone password generator illustration
  genPhoneWrap: {
    alignItems: "center",
  },
  genPhoneFrame: {
    width: 184,
    height: 196,
    borderTopLeftRadius: 26,
    borderTopRightRadius: 26,
    borderTopWidth: 8,
    borderLeftWidth: 8,
    borderRightWidth: 8,
    borderColor: "#D6E2E8",
    backgroundColor: "#FFFFFF",
    overflow: "hidden",
    alignItems: "center",
  },
  genNotch: {
    width: 72,
    height: 12,
    borderBottomLeftRadius: 8,
    borderBottomRightRadius: 8,
    backgroundColor: "#D6E2E8",
  },
  genScreen: {
    flex: 1,
    width: "100%",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingTop: 14,
  },
  brandMiniRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    marginBottom: 14,
  },
  brandMiniLogo: {
    width: 16,
    height: 16,
    borderRadius: 4,
  },
  brandMiniText: {
    fontSize: 11,
    fontWeight: "800",
    letterSpacing: 0.9,
  },
  genCard: {
    width: "100%",
    borderRadius: 12,
    backgroundColor: "#F4F6F8",
    padding: 12,
    gap: 12,
  },
  genPasswordRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
  },
  genPasswordText: {
    fontSize: 12,
    fontWeight: "600",
    color: "#1F2933",
    letterSpacing: 0.3,
  },
  genSymbol: {
    color: "#E67E22",
    fontWeight: "700",
  },
  genDigit: {
    color: "#1E88E5",
    fontWeight: "700",
  },
  strengthTrack: {
    height: 4,
    borderRadius: 2,
    backgroundColor: "#DDE4E8",
    overflow: "hidden",
  },
  strengthFill: {
    width: "76%",
    height: "100%",
    borderRadius: 2,
  },
  genFakeBtn: {
    height: 22,
    borderRadius: 6,
    width: "100%",
  },
  phoneBaseLine: {
    width: 226,
    height: 4,
    borderRadius: 2,
    backgroundColor: "#D6E2E8",
  },

  // Slide 3: laptop + phone synced vault illustration
  syncComposite: {
    width: 278,
    height: 196,
    position: "relative",
    justifyContent: "center",
  },
  laptopWrap: {
    width: 236,
    alignItems: "center",
  },
  laptopBezel: {
    width: 214,
    height: 150,
    borderTopLeftRadius: 14,
    borderTopRightRadius: 14,
    borderWidth: 8,
    borderBottomWidth: 0,
    borderColor: "#D6E2E8",
    backgroundColor: "#FFFFFF",
    overflow: "hidden",
  },
  laptopScreen: {
    flex: 1,
    paddingHorizontal: 14,
    paddingTop: 12,
    gap: 10,
  },
  laptopBrandRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
  },
  tinyLogo: {
    width: 13,
    height: 13,
    borderRadius: 3,
  },
  tinyBrandText: {
    fontSize: 9,
    fontWeight: "800",
    letterSpacing: 0.8,
  },
  syncRowsWrap: {
    gap: 6,
  },
  syncRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
  },
  syncBadge: {
    width: 28,
    height: 16,
    borderRadius: 3,
    alignItems: "center",
    justifyContent: "center",
  },
  syncBadgeText: {
    fontSize: 9,
    fontWeight: "800",
  },
  syncLines: {
    flex: 1,
    gap: 3,
  },
  syncLineTop: {
    width: "55%",
    height: 4,
    borderRadius: 2,
    backgroundColor: "#DCE4E8",
  },
  syncLineBottom: {
    width: "85%",
    height: 3.5,
    borderRadius: 2,
    backgroundColor: "#EBF0F3",
  },
  laptopBase: {
    width: 236,
    height: 8,
    borderRadius: 4,
    backgroundColor: "#D6E2E8",
  },
  syncPhoneBezel: {
    position: "absolute",
    right: 6,
    bottom: 6,
    width: 82,
    height: 134,
    borderRadius: 14,
    borderWidth: 6,
    borderColor: "#D6E2E8",
    backgroundColor: "#D6E2E8",
    overflow: "hidden",
  },
  syncPhoneScreen: {
    flex: 1,
    borderRadius: 8,
    backgroundColor: "#FFFFFF",
    alignItems: "center",
    paddingTop: 10,
    paddingHorizontal: 7,
    gap: 9,
  },
  phoneCenterLogo: {
    width: 14,
    height: 14,
    borderRadius: 3,
  },
  phoneSyncRows: {
    width: "100%",
    gap: 5,
  },
  phoneSyncRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 5,
  },
  phoneSyncBadge: {
    width: 15,
    height: 10,
    borderRadius: 2,
  },
  phoneSyncLines: {
    flex: 1,
    gap: 2.5,
  },
  phoneLineTop: {
    width: "65%",
    height: 3,
    borderRadius: 1.5,
    backgroundColor: "#DCE4E8",
  },
  phoneLineBottom: {
    width: "92%",
    height: 2.5,
    borderRadius: 1.5,
    backgroundColor: "#EBF0F3",
  },
  syncPhoneHomeDot: {
    width: 8,
    height: 8,
    borderRadius: 4,
    backgroundColor: "#B7C7D0",
    alignSelf: "center",
    marginTop: 5,
    marginBottom: 2,
  },

  // Copy & Footer
  title: {
    fontSize: 30,
    fontWeight: "600",
    lineHeight: 37,
    textAlign: "center",
    letterSpacing: -0.3,
    marginBottom: 16,
  },
  subtitle: {
    fontSize: 18,
    fontWeight: "400",
    lineHeight: 26,
    textAlign: "center",
  },
  footer: {
    paddingHorizontal: 20,
    paddingBottom: 18,
    paddingTop: 8,
    gap: 24,
  },
  dotsRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 10,
  },
  dot: {
    width: 7,
    height: 7,
    borderRadius: 3.5,
  },
  ctaBtn: {
    height: 54,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 24,
  },
  ctaText: {
    color: "#FFFFFF",
    fontSize: 17,
    fontWeight: "600",
  },
});
