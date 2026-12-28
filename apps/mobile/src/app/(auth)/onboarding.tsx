import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useRef, useState } from "react";
import {
  FlatList,
  Image,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
  useWindowDimensions,
  type ImageSourcePropType,
  type NativeScrollEvent,
  type NativeSyntheticEvent,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import slide1Dark from "../../../assets/onboarding/slide-1-encrypted-dark.png";
import slide1Light from "../../../assets/onboarding/slide-1-encrypted-light.png";
import slide2Dark from "../../../assets/onboarding/slide-2-autofill-dark.png";
import slide2Light from "../../../assets/onboarding/slide-2-autofill-light.png";
import slide3Dark from "../../../assets/onboarding/slide-3-health-dark.png";
import slide3Light from "../../../assets/onboarding/slide-3-health-light.png";
import { GlassSurface } from "../../components/GlassSurface";
import { safeGoBack } from "../../lib/navigation";
import { getMobileTheme } from "../../theme/tokens";

type IntroSlide = {
  id: "encrypted" | "autofill" | "health";
  darkImage: ImageSourcePropType;
  lightImage: ImageSourcePropType;
  title: string;
  parts: { text: string; bold?: boolean }[];
};

const INTRO_SLIDES: IntroSlide[] = [
  {
    id: "encrypted",
    darkImage: slide1Dark,
    lightImage: slide1Light,
    title: "Keep every secret\nencrypted",
    parts: [
      { text: "PassLuma protects your " },
      { text: "passwords, passkeys, and 2FA codes", bold: true },
      { text: " locally with zero-knowledge " },
      { text: "Argon2id + AES-256", bold: true },
      { text: " encryption." },
    ],
  },
  {
    id: "autofill",
    darkImage: slide2Dark,
    lightImage: slide2Light,
    title: "Log in everywhere\nin a tap",
    parts: [
      { text: "Autofill logins, " },
      { text: "passkeys", bold: true },
      { text: ", and " },
      { text: "one-time codes", bold: true },
      { text: " seamlessly across Safari, your apps, and Chrome." },
    ],
  },
  {
    id: "health",
    darkImage: slide3Dark,
    lightImage: slide3Light,
    title: "Stay ahead of\nweak passwords",
    parts: [
      { text: "Spot " },
      { text: "weak or reused passwords", bold: true },
      { text: " with Password Health, generate " },
      { text: "strong credentials", bold: true },
      { text: ", and sync privately across devices." },
    ],
  },
];

export default function PreAuthOnboardingScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { width } = useWindowDimensions();
  const [activeIndex, setActiveIndex] = useState(0);
  const flatListRef = useRef<FlatList<IntroSlide>>(null);
  const artSize = Math.min(width - 32, 336);

  const goToEmailSignup = () => {
    router.replace({
      pathname: "/(auth)/email",
      params: { mode: "signup" },
    });
  };

  const handleMomentumEnd = (e: NativeSyntheticEvent<NativeScrollEvent>) => {
    if (!width) return;
    const idx = Math.round(e.nativeEvent.contentOffset.x / width);
    setActiveIndex(Math.max(0, Math.min(INTRO_SLIDES.length - 1, idx)));
  };

  const handleNext = () => {
    if (activeIndex < INTRO_SLIDES.length - 1) {
      const nextIdx = activeIndex + 1;
      setActiveIndex(nextIdx);
      flatListRef.current?.scrollToIndex({ index: nextIdx, animated: true });
    } else {
      goToEmailSignup();
    }
  };

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
      <View style={styles.header}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Close"
          onPress={() => safeGoBack("/")}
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

        {activeIndex < INTRO_SLIDES.length - 1 ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Skip"
            onPress={goToEmailSignup}
          >
            <GlassSurface
              interactive
              style={styles.skipPill}
              fallbackStyle={{
                backgroundColor: theme.card,
                borderWidth: 1,
                borderColor: theme.cardBorder,
              }}
            >
              <Text style={[styles.skipText, { color: theme.textPrimary }]}>
                Skip
              </Text>
            </GlassSurface>
          </Pressable>
        ) : (
          <View style={styles.skipSpacer} />
        )}
      </View>

      <View style={styles.carouselWrap}>
        <FlatList
          ref={flatListRef}
          data={INTRO_SLIDES}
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
              <View style={styles.artStage}>
                <Image
                  source={theme.dark ? item.darkImage : item.lightImage}
                  style={{ width: artSize, height: artSize }}
                  resizeMode="contain"
                />
              </View>
              <View style={styles.copyWrap}>
                <Text style={[styles.title, { color: theme.textPrimary }]}>
                  {item.title}
                </Text>
                <Text style={[styles.body, { color: theme.textMuted }]}>
                  {item.parts.map((part, i) => (
                    <Text
                      key={i}
                      style={
                        part.bold
                          ? [styles.bodyBold, { color: theme.textPrimary }]
                          : undefined
                      }
                    >
                      {part.text}
                    </Text>
                  ))}
                </Text>
              </View>
            </View>
          )}
        />
      </View>

      <View style={styles.footer}>
        <View accessibilityRole="tablist" style={styles.dotsRow}>
          {INTRO_SLIDES.map((slide, idx) => {
            const active = idx === activeIndex;
            return (
              <Pressable
                key={slide.id}
                accessibilityRole="tab"
                accessibilityLabel={`Slide ${idx + 1} of ${INTRO_SLIDES.length}`}
                accessibilityState={{ selected: active }}
                hitSlop={8}
                onPress={() => {
                  setActiveIndex(idx);
                  flatListRef.current?.scrollToIndex({
                    index: idx,
                    animated: true,
                  });
                }}
                style={[
                  styles.dot,
                  {
                    backgroundColor: active
                      ? theme.accentBright
                      : theme.dark
                        ? "#2A363E"
                        : "#CBD4DA",
                  },
                ]}
              />
            );
          })}
        </View>

        <Pressable
          accessibilityRole="button"
          onPress={handleNext}
          style={({ pressed }) => [
            styles.nextBtn,
            {
              backgroundColor: theme.accentPrimary,
              opacity: pressed ? 0.86 : 1,
            },
          ]}
        >
          <Text style={styles.nextText}>
            {activeIndex === INTRO_SLIDES.length - 1 ? "Get started" : "Next"}
          </Text>
        </Pressable>
      </View>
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
  closeBtn: {
    width: 42,
    height: 42,
    borderRadius: 21,
    alignItems: "center",
    justifyContent: "center",
  },
  skipPill: {
    height: 38,
    paddingHorizontal: 18,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  skipText: {
    fontSize: 15,
    fontWeight: "600",
  },
  skipSpacer: {
    width: 42,
    height: 38,
  },
  carouselWrap: { flex: 1 },
  slide: {
    flex: 1,
    paddingHorizontal: 24,
    justifyContent: "flex-end",
    paddingBottom: 24,
  },
  artStage: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    minHeight: 240,
  },
  copyWrap: {
    paddingTop: 8,
  },
  title: {
    fontSize: 32,
    fontWeight: "700",
    lineHeight: 38,
    letterSpacing: -0.5,
    marginBottom: 12,
  },
  body: {
    fontSize: 16,
    lineHeight: 23,
  },
  bodyBold: {
    fontWeight: "700",
  },
  footer: {
    paddingHorizontal: 20,
    paddingBottom: 20,
    paddingTop: 8,
    gap: 20,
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
  nextBtn: {
    height: 54,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  nextText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
});
