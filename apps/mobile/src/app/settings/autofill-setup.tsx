import { Ionicons } from "@expo/vector-icons";
import { useCallback, useEffect, useState } from "react";
import {
  AppState,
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
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import {
  getBrowserAutofillStatuses,
  isAutofillServiceEnabled,
  openAutofillSettings,
  openBrowserAutofillSettings,
  type BrowserAutofillStatus,
} from "../../lib/native-autofill";
import { safeGoBack } from "../../lib/navigation";
import { getMobileTheme } from "../../theme/tokens";

export default function AutofillSetupScreen() {
  const theme = getMobileTheme(useColorScheme());
  const [serviceEnabled, setServiceEnabled] = useState(false);
  const [browsers, setBrowsers] = useState<BrowserAutofillStatus[]>([]);
  const [step, setStep] = useState<"service" | "browsers">("service");

  const refreshStatus = useCallback(async () => {
    if (Platform.OS === "ios") {
      const enabled = await isAutofillServiceEnabled();
      setServiceEnabled(enabled);
      return;
    }
    if (Platform.OS !== "android") return;
    const [enabled, browserList] = await Promise.all([
      isAutofillServiceEnabled(),
      getBrowserAutofillStatuses(),
    ]);
    setServiceEnabled(enabled);
    setBrowsers(browserList);
    if (enabled && browserList.length > 0) {
      setStep("browsers");
    }
  }, []);

  useEffect(() => {
    void refreshStatus();
    const sub = AppState.addEventListener("change", (next) => {
      if (next === "active") {
        void refreshStatus();
      }
    });
    return () => sub.remove();
  }, [refreshStatus]);

  if (Platform.OS !== "android") {
    return (
      <SafeAreaView
        edges={["top", "bottom"]}
        style={[styles.safe, { backgroundColor: theme.canvas }]}
      >
        <ScreenHeader title="Autofill" />
        <View style={styles.body}>
          <View style={[styles.iconBadge, { backgroundColor: theme.accentPrimary }]}>
            <Ionicons name="color-wand-outline" size={30} color="#FFFFFF" />
          </View>
          <Text style={[styles.heading, { color: theme.textPrimary }]}>
            Activate PassLuma Autofill
          </Text>
          <Text style={[styles.subtext, { color: theme.textMuted }]}>
            Open AutoFill &amp; Passwords, turn on AutoFill Passwords and
            Passkeys, and select PassLuma.
          </Text>
          {serviceEnabled ? (
            <View
              style={[
                styles.statusChip,
                {
                  backgroundColor: theme.accentSoft,
                  borderColor: theme.accentPrimary,
                },
              ]}
            >
              <Ionicons
                name="checkmark-circle"
                size={18}
                color={theme.accentBright}
              />
              <Text style={{ color: theme.accentBright, fontWeight: "600" }}>
                PassLuma Autofill is active
              </Text>
            </View>
          ) : null}
        </View>
        <View style={styles.footer}>
          <Pressable
            accessibilityRole="button"
            onPress={() => void openAutofillSettings()}
            style={[styles.primaryBtn, { backgroundColor: theme.accentPrimary }]}
          >
            <Text style={styles.primaryBtnText}>
              {serviceEnabled ? "Manage AutoFill & Passwords" : "Set up autofill"}
            </Text>
          </Pressable>
        </View>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView
      edges={["top", "bottom"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Autofill" />

      {step === "service" ? (
        <>
          <View style={styles.body}>
            <View
              style={[
                styles.iconBadge,
                { backgroundColor: theme.accentPrimary },
              ]}
            >
              <Ionicons name="color-wand-outline" size={30} color="#FFFFFF" />
            </View>
            <Text style={[styles.heading, { color: theme.textPrimary }]}>
              Activate PassLuma Autofill
            </Text>
            <Text style={[styles.subtext, { color: theme.textMuted }]}>
              Log in to your accounts with a tap — it’s that easy!
            </Text>
            {serviceEnabled ? (
              <View
                style={[
                  styles.statusChip,
                  { backgroundColor: theme.accentSoft, borderColor: theme.accentPrimary },
                ]}
              >
                <Ionicons
                  name="checkmark-circle"
                  size={18}
                  color={theme.accentBright}
                />
                <Text style={{ color: theme.accentBright, fontWeight: "600" }}>
                  PassLuma Autofill is active
                </Text>
              </View>
            ) : null}
          </View>

          <View style={styles.footerRow}>
            <Pressable
              accessibilityRole="button"
              onPress={() => safeGoBack("/(tabs)")}
              style={[
                styles.secondaryBtn,
                { backgroundColor: theme.card, borderColor: theme.cardBorder },
              ]}
            >
              <Text style={[styles.secondaryBtnText, { color: theme.textPrimary }]}>
                Skip
              </Text>
            </Pressable>
            <Pressable
              accessibilityRole="button"
              onPress={() => {
                if (serviceEnabled && browsers.length > 0) {
                  setStep("browsers");
                } else {
                  void openAutofillSettings();
                }
              }}
              style={[
                styles.primaryBtn,
                styles.flexBtn,
                { backgroundColor: theme.accentPrimary },
              ]}
            >
              <Text style={styles.primaryBtnText}>
                {serviceEnabled ? "Set up browsers" : "Activate Autofill"}
              </Text>
            </Pressable>
          </View>
        </>
      ) : (
        <>
          <ScrollView
            contentContainerStyle={styles.scrollBody}
            showsVerticalScrollIndicator={false}
          >
            <View
              style={[
                styles.iconBadge,
                { backgroundColor: theme.accentPrimary },
              ]}
            >
              <Ionicons name="color-wand-outline" size={30} color="#FFFFFF" />
            </View>
            <Text style={[styles.heading, { color: theme.textPrimary }]}>
              Activate PassLuma autofill for your browsers
            </Text>
            <Text style={[styles.subtext, { color: theme.textMuted }]}>
              Turn on each browser where you want PassLuma to autofill for you.
              Then select “Autofill using another service.” PassLuma will still
              work in apps and other browsers that don’t require the extra
              autofill setting.
            </Text>

            <View style={styles.browserListWrap}>
              <GroupedCard>
                {browsers.length === 0 ? (
                  <View style={styles.browserRow}>
                    <Text style={{ color: theme.textMuted, fontSize: 14 }}>
                      No browsers requiring extra setup were detected.
                    </Text>
                  </View>
                ) : (
                  browsers.map((browser, idx) => (
                    <View key={browser.packageName}>
                      {idx > 0 ? <CardDivider /> : null}
                      <Pressable
                        accessibilityRole="button"
                        onPress={() =>
                          void openBrowserAutofillSettings(browser.packageName)
                        }
                        style={styles.browserRow}
                      >
                        <View
                          style={[
                            styles.browserIcon,
                            { backgroundColor: theme.accentSoft },
                          ]}
                        >
                          <Ionicons
                            name="globe-outline"
                            size={20}
                            color={theme.accentBright}
                          />
                        </View>
                        <View style={styles.browserInfo}>
                          <Text
                            style={[
                              styles.browserTitle,
                              { color: theme.textPrimary },
                            ]}
                          >
                            {browser.label}
                          </Text>
                          <Text
                            style={[
                              styles.browserSub,
                              {
                                color: browser.thirdPartyEnabled
                                  ? theme.accentBright
                                  : theme.textMuted,
                              },
                            ]}
                          >
                            {browser.thirdPartyEnabled
                              ? "Activated"
                              : "Tap to enable in browser settings"}
                          </Text>
                        </View>
                        <Switch
                          trackColor={{
                            false: "#3A3F45",
                            true: theme.accentPrimary,
                          }}
                          value={browser.thirdPartyEnabled}
                          onValueChange={() =>
                            void openBrowserAutofillSettings(browser.packageName)
                          }
                        />
                      </Pressable>
                    </View>
                  ))
                )}
              </GroupedCard>

              <Pressable
                accessibilityRole="button"
                onPress={() => void openAutofillSettings()}
                style={styles.systemLink}
              >
                <Text style={{ color: theme.accentBright, fontSize: 14, fontWeight: "600" }}>
                  {serviceEnabled
                    ? "Android Autofill service: PassLuma (Change)"
                    : "Choose PassLuma in Android Autofill settings"}
                </Text>
              </Pressable>
            </View>
          </ScrollView>

          <View style={styles.footer}>
            <Pressable
              accessibilityRole="button"
              onPress={() => safeGoBack("/(tabs)")}
              style={[
                styles.primaryBtn,
                { backgroundColor: theme.accentPrimary },
              ]}
            >
              <Text style={styles.primaryBtnText}>Done</Text>
            </Pressable>
          </View>
        </>
      )}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  body: {
    flex: 1,
    justifyContent: "center",
    paddingHorizontal: 24,
  },
  scrollBody: {
    paddingHorizontal: 20,
    paddingTop: 32,
    paddingBottom: 24,
  },
  iconBadge: {
    width: 60,
    height: 60,
    borderRadius: 18,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 20,
  },
  heading: {
    fontSize: 26,
    fontWeight: "700",
    lineHeight: 32,
    marginBottom: 10,
  },
  subtext: {
    fontSize: 15,
    lineHeight: 22,
  },
  statusChip: {
    flexDirection: "row",
    alignItems: "center",
    alignSelf: "flex-start",
    gap: 8,
    marginTop: 20,
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 999,
    borderWidth: 1,
  },
  browserListWrap: { marginTop: 24 },
  browserRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 14,
    gap: 12,
  },
  browserIcon: {
    width: 38,
    height: 38,
    borderRadius: 19,
    alignItems: "center",
    justifyContent: "center",
  },
  browserInfo: { flex: 1 },
  browserTitle: { fontSize: 16, fontWeight: "600" },
  browserSub: { fontSize: 13, marginTop: 2 },
  systemLink: {
    alignItems: "center",
    paddingVertical: 12,
  },
  footer: {
    paddingHorizontal: 20,
    paddingBottom: 16,
    paddingTop: 8,
  },
  footerRow: {
    flexDirection: "row",
    gap: 12,
    paddingHorizontal: 20,
    paddingBottom: 16,
    paddingTop: 8,
  },
  flexBtn: { flex: 1 },
  primaryBtn: {
    height: 50,
    borderRadius: 12,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 20,
  },
  primaryBtnText: {
    color: "#FFFFFF",
    fontSize: 15,
    fontWeight: "700",
  },
  secondaryBtn: {
    height: 50,
    borderRadius: 12,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 22,
  },
  secondaryBtnText: {
    fontSize: 15,
    fontWeight: "600",
  },
});
