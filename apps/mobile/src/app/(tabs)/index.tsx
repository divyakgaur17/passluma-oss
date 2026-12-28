import { Ionicons } from "@expo/vector-icons";
import { router, useLocalSearchParams } from "expo-router";
import { useCallback, useDeferredValue, useEffect, useMemo, useRef, useState, type ComponentRef } from "react";
import {
  AppState,
  Platform,
  Pressable,
  ScrollView,
  SectionList,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView, useSafeAreaInsets } from "react-native-safe-area-context";
import { AnimatedToast } from "../../components/AnimatedToast";
import { AutofillOnboardingModal } from "../../components/AutofillOnboardingModal";
import { GlassSurface } from "../../components/GlassSurface";
import { VaultItemContextMenu } from "../../components/VaultItemContextMenu";
import { VaultItemIcon } from "../../components/VaultItemIcon";
import { VaultLoadingOverlay } from "../../components/VaultLoadingOverlay";
import {
  getBrowserAutofillStatuses,
  isAutofillServiceEnabled,
  openAutofillSettings,
} from "../../lib/native-autofill";
import { useVault } from "../../lib/vault-context";
import {
  buildVaultSections,
  entrySubtitle,
  entryTitle,
  filterVaultEntries,
  incomingShareToVaultEntry,
  isSharedEntryId,
  type MobileVaultEntry,
  type MobileVaultFilter,
} from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

const CATEGORY_PILLS: { key: MobileVaultFilter; label: string }[] = [
  { key: "all", label: "All Items" },
  { key: "logins", label: "Logins" },
  { key: "passkeys", label: "Passkeys" },
  { key: "payments", label: "Payments" },
  { key: "notes", label: "Secure Notes" },
  { key: "personal", label: "Personal Info" },
  { key: "ids", label: "IDs" },
];

type EmptyCategorySpec = {
  icon: keyof typeof Ionicons.glyphMap;
  title: string;
  body: string;
  ctaLabel?: string;
  onPressCta?: () => void;
};

const EMPTY_CATEGORY_COPY: Record<
  Exclude<MobileVaultFilter, "all">,
  EmptyCategorySpec
> = {
  logins: {
    icon: "key-outline",
    title: "Save your logins",
    body: "Store your usernames and passwords to autofill them across your devices.",
    ctaLabel: "Add Login",
    onPressCta: () =>
      router.push({
        pathname: "/item/edit",
        params: { kind: "login", label: "Add login" },
      }),
  },
  passkeys: {
    icon: "finger-print-outline",
    title: "Go passwordless with passkeys",
    body: "Passkeys you save on apps and websites will appear here for fast, secure sign-in.",
  },
  payments: {
    icon: "card-outline",
    title: "Save payment methods",
    body: "Store your cards, bank accounts, and UPI details for quick and safe access.",
    ctaLabel: "Add Payment",
    onPressCta: () =>
      router.push({ pathname: "/item/new", params: { category: "payments" } }),
  },
  notes: {
    icon: "document-text-outline",
    title: "Secure your notes",
    body: "Store sensitive information and securely share them with others who use PassLuma.",
    ctaLabel: "Add Secure Note",
    onPressCta: () =>
      router.push({
        pathname: "/item/edit",
        params: { kind: "note", label: "Add Secure Note" },
      }),
  },
  personal: {
    icon: "person-outline",
    title: "Keep personal info handy",
    body: "Save your contact details, addresses, and company info to fill forms faster.",
    ctaLabel: "Add Personal Info",
    onPressCta: () =>
      router.push({ pathname: "/item/new", params: { category: "personal" } }),
  },
  ids: {
    icon: "id-card-outline",
    title: "Store IDs securely",
    body: "Store your important identification documents here for easy and safe access.",
    ctaLabel: "Add ID",
    onPressCta: () =>
      router.push({ pathname: "/item/new", params: { category: "ids" } }),
  },
};

type SectionData = {
  title: string;
  data: MobileVaultEntry[];
};

export default function VaultTab() {
  const theme = getMobileTheme(useColorScheme());
  const insets = useSafeAreaInsets();
  const { promptAutofill } = useLocalSearchParams<{ promptAutofill?: string }>();
  const {
    entries,
    incomingShares,
    outgoingShares,
    initialSyncDone,
    syncing,
    syncError,
    syncNow,
    pendingAutofillPrompt,
    consumePendingAutofillPrompt,
  } = useVault();
  const [filter, setFilter] = useState<MobileVaultFilter>("all");
  const [query, setQuery] = useState("");
  const deferredQuery = useDeferredValue(query);
  const [autofillChecked, setAutofillChecked] = useState(false);
  const [autofillServiceEnabled, setAutofillServiceEnabled] = useState(true);
  const [androidBrowserNeedsSetup, setAndroidBrowserNeedsSetup] = useState(false);
  const [onboardingOpen, setOnboardingOpen] = useState(false);
  const [contextEntry, setContextEntry] = useState<MobileVaultEntry | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const autoPromptedOnboardingRef = useRef(false);
  const listRef = useRef<ComponentRef<typeof SectionList<MobileVaultEntry, SectionData>>>(null);
  const scrubberRef = useRef<ComponentRef<typeof View>>(null);
  const scrubberMetricsRef = useRef({ top: 0, height: 0 });
  const lastScrubSectionRef = useRef<number | null>(null);

  const acceptedIncomingEntries = useMemo<MobileVaultEntry[]>(
    () =>
      incomingShares
        .filter((s) => s.status === "accepted" && !s.expired)
        .map((s) => incomingShareToVaultEntry(s)),
    [incomingShares],
  );

  const combinedEntries = useMemo<MobileVaultEntry[]>(
    () =>
      acceptedIncomingEntries.length > 0
        ? [...entries, ...acceptedIncomingEntries]
        : entries,
    [acceptedIncomingEntries, entries],
  );
  const vaultLoadingVisible =
    syncing && !initialSyncDone && combinedEntries.length === 0;

  const showToast = useCallback((message: string) => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    setToastMsg(message);
    toastTimerRef.current = setTimeout(() => {
      setToastMsg(null);
    }, 2000);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    };
  }, []);

  const checkAutofillStatus = useCallback(async () => {
    if (Platform.OS === "ios") {
      const enabled = await isAutofillServiceEnabled();
      setAutofillServiceEnabled(enabled);
      setAndroidBrowserNeedsSetup(false);
      setAutofillChecked(true);
      return;
    }
    if (Platform.OS === "android") {
      const [enabled, browsers] = await Promise.all([
        isAutofillServiceEnabled(),
        getBrowserAutofillStatuses(),
      ]);
      const browserNeedsSetup = browsers.some((b) => !b.thirdPartyEnabled);
      setAutofillServiceEnabled(enabled);
      setAndroidBrowserNeedsSetup(browserNeedsSetup);
      setAutofillChecked(true);
    }
  }, []);

  useEffect(() => {
    void checkAutofillStatus();
    const sub = AppState.addEventListener("change", (next) => {
      if (next === "active") {
        void checkAutofillStatus();
      }
    });
    return () => sub.remove();
  }, [checkAutofillStatus]);

  useEffect(() => {
    if (pendingAutofillPrompt) {
      autoPromptedOnboardingRef.current = false;
    }
  }, [pendingAutofillPrompt]);

  useEffect(() => {
    const wantsPrompt = pendingAutofillPrompt || promptAutofill === "1";
    if (!wantsPrompt || !autofillChecked) {
      return;
    }
    if (autofillServiceEnabled) {
      consumePendingAutofillPrompt();
      return;
    }
    if (vaultLoadingVisible || autoPromptedOnboardingRef.current) {
      return;
    }
    let timer: ReturnType<typeof setTimeout> | null = null;
    const frameId = requestAnimationFrame(() => {
      timer = setTimeout(() => {
        autoPromptedOnboardingRef.current = true;
        consumePendingAutofillPrompt();
        setOnboardingOpen(true);
      }, 500);
    });
    return () => {
      cancelAnimationFrame(frameId);
      if (timer) clearTimeout(timer);
    };
  }, [
    pendingAutofillPrompt,
    promptAutofill,
    autofillChecked,
    autofillServiceEnabled,
    vaultLoadingVisible,
    consumePendingAutofillPrompt,
  ]);

  const showFloatingAutofillBanner =
    autofillChecked && (!autofillServiceEnabled || androidBrowserNeedsSetup);

  const handleManageAutofill = useCallback(() => {
    if (Platform.OS === "android" && autofillServiceEnabled && androidBrowserNeedsSetup) {
      router.push("/settings/autofill-setup");
      return;
    }
    void openAutofillSettings();
  }, [autofillServiceEnabled, androidBrowserNeedsSetup]);

  const sharedEntryIds = useMemo(() => {
    const set = new Set<string>();
    for (const s of incomingShares) {
      if (s.status === "accepted" && !s.expired) {
        set.add(`share:${s.shareId}`);
      }
    }
    for (const s of outgoingShares) {
      if (
        s.sourceItemId &&
        s.status !== "revoked" &&
        s.status !== "declined" &&
        !s.expired
      ) {
        set.add(s.sourceItemId);
      }
    }
    return set;
  }, [incomingShares, outgoingShares]);

  const filtered = useMemo(
    () => filterVaultEntries(combinedEntries, filter, deferredQuery),
    [combinedEntries, filter, deferredQuery],
  );
  const sections = useMemo<SectionData[]>(
    () =>
      buildVaultSections(filtered, filter).map((s) => ({
        title: s.title,
        data: s.entries,
      })),
    [filtered, filter],
  );
  const alphaLetters = useMemo(
    () =>
      sections
        .map((s, idx) => ({ title: s.title, idx }))
        .filter((s) => s.title === "#" || /^[A-Z]$/.test(s.title)),
    [sections],
  );

  const scrubToPageY = useCallback(
    (pageY: number, animated: boolean) => {
      const { top, height } = scrubberMetricsRef.current;
      if (!height || alphaLetters.length === 0) return;
      const ratio = (pageY - top) / height;
      const letterIndex = Math.max(
        0,
        Math.min(alphaLetters.length - 1, Math.floor(ratio * alphaLetters.length)),
      );
      const target = alphaLetters[letterIndex];
      if (!target || lastScrubSectionRef.current === target.idx) return;
      lastScrubSectionRef.current = target.idx;
      listRef.current?.scrollToLocation({
        sectionIndex: target.idx,
        itemIndex: 0,
        animated,
        viewOffset: 0,
      });
    },
    [alphaLetters],
  );

  const measureScrubber = useCallback(() => {
    scrubberRef.current?.measureInWindow((_x, y, _w, h) => {
      if (h > 0) scrubberMetricsRef.current = { top: y, height: h };
    });
  }, []);

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <VaultLoadingOverlay visible={vaultLoadingVisible} />
      <View style={styles.topBar}>
        <View style={styles.topBarSpacer} />
        <Text style={[styles.topTitle, { color: theme.textPrimary }]}>
          Vault
        </Text>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Add item"
          onPress={() => router.push("/item/new")}
        >
          <GlassSurface
            interactive
            tintColor={theme.accentPrimary}
            style={styles.addFab}
            fallbackStyle={{ backgroundColor: theme.accentPrimary }}
          >
            <Ionicons name="add" size={24} color="#FFFFFF" />
          </GlassSurface>
        </Pressable>
      </View>

      <GlassSurface
        style={styles.searchBar}
        fallbackStyle={{
          backgroundColor: theme.card,
          borderWidth: 1,
          borderColor: theme.cardBorder,
        }}
      >
        <Ionicons name="search" size={18} color={theme.textMuted} />
        <TextInput
          placeholder="Search in your vault"
          placeholderTextColor={theme.textMuted}
          style={[styles.searchInput, { color: theme.textPrimary }]}
          value={query}
          onChangeText={setQuery}
        />
        {query.length > 0 ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Clear search"
            onPress={() => setQuery("")}
          >
            <Ionicons name="close-circle" size={18} color={theme.textMuted} />
          </Pressable>
        ) : null}
      </GlassSurface>

      <ScrollView
        horizontal
        showsHorizontalScrollIndicator={false}
        contentContainerStyle={styles.pillRow}
        style={styles.pillScroll}
      >
        {CATEGORY_PILLS.map((pill) => {
          const active = pill.key === filter;
          return (
            <Pressable
              key={pill.key}
              accessibilityRole="tab"
              accessibilityState={{ selected: active }}
              onPress={() => setFilter(pill.key)}
              style={[
                styles.pill,
                active && {
                  backgroundColor: theme.dark ? "#2B3137" : "#DCE5EA",
                },
              ]}
            >
              <Text
                style={[
                  styles.pillText,
                  { color: active ? theme.textPrimary : theme.textMuted },
                ]}
              >
                {pill.label}
              </Text>
            </Pressable>
          );
        })}
      </ScrollView>

      <View style={styles.listWrapper}>
        <SectionList<MobileVaultEntry, SectionData>
          ref={listRef}
          sections={sections}
          keyExtractor={(item) => item.id}
          stickySectionHeadersEnabled={false}
          initialNumToRender={20}
          maxToRenderPerBatch={20}
          windowSize={7}
          removeClippedSubviews
          contentContainerStyle={[
            styles.listContent,
            sections.length === 0 && styles.listContentEmpty,
            showFloatingAutofillBanner && styles.listContentWithBanner,
          ]}
          showsVerticalScrollIndicator={false}
          onScrollToIndexFailed={(info) => {
            const target = lastScrubSectionRef.current;
            const approxOffset = Math.max(0, info.averageItemLength * info.index);
            listRef.current
              ?.getScrollResponder()
              ?.scrollTo({ y: approxOffset, animated: false });
            if (target !== null) {
              setTimeout(() => {
                if (lastScrubSectionRef.current !== target) return;
                listRef.current?.scrollToLocation({
                  sectionIndex: Math.min(target, sections.length - 1),
                  itemIndex: 0,
                  animated: false,
                  viewOffset: 0,
                });
              }, 60);
            }
          }}
          onScrollEndDrag={(e) => {
            if (e.nativeEvent.contentOffset.y < -55) {
              void syncNow();
            }
          }}
          renderSectionHeader={({ section }) => (
            <Text style={[styles.sectionLabel, { color: theme.textMuted }]}>
              {section.title}
            </Text>
          )}
          renderItem={({ item: entry, index, section }) => {
            const isFirst = index === 0;
            const isLast = index === section.data.length - 1;
            return (
              <View
                style={[
                  styles.cardRowWrap,
                  {
                    backgroundColor: theme.card,
                    borderColor: theme.cardBorder,
                  },
                  isFirst && styles.cardFirst,
                  isLast && styles.cardLast,
                ]}
              >
                {!isFirst ? (
                  <View
                    style={[styles.divider, { backgroundColor: theme.divider }]}
                  />
                ) : null}
                <Pressable
                  accessibilityRole="button"
                  delayLongPress={260}
                  onLongPress={() => {
                    if (!isSharedEntryId(entry.id)) {
                      setContextEntry(entry);
                    }
                  }}
                  onPress={() => router.push(`/item/${entry.id}`)}
                  style={({ pressed }) => [
                    styles.row,
                    pressed && { opacity: 0.7 },
                  ]}
                >
                  <VaultItemIcon item={entry.item} size="sm" />
                  <View style={styles.rowText}>
                    <View style={styles.rowTitleRow}>
                      <Text
                        numberOfLines={1}
                        style={[
                          styles.rowTitle,
                          { color: theme.textPrimary, flexShrink: 1 },
                        ]}
                      >
                        {entryTitle(entry.item)}
                      </Text>
                      {sharedEntryIds.has(entry.id) ? (
                        <Ionicons
                          name="people-outline"
                          size={15}
                          color={theme.textMuted}
                          style={styles.sharedBadgeIcon}
                        />
                      ) : null}
                    </View>
                    <Text
                      numberOfLines={1}
                      style={[styles.rowSub, { color: theme.textMuted }]}
                    >
                      {entrySubtitle(entry.item)}
                    </Text>
                  </View>
                </Pressable>
              </View>
            );
          }}
          ListEmptyComponent={
            vaultLoadingVisible ? undefined : (() => {
              const isSearching = query.trim().length > 0;
              const isSyncFailure =
                !isSearching &&
                filter === "all" &&
                Boolean(syncError) &&
                entries.length === 0;
              const spec: EmptyCategorySpec = isSearching
                ? {
                    icon: "search-outline",
                    title: "No matching items",
                    body: "Try a different search term or category.",
                  }
                : filter !== "all"
                  ? EMPTY_CATEGORY_COPY[filter]
                  : isSyncFailure
                    ? {
                        icon: "cloud-offline-outline",
                        title: "Couldn’t sync your vault",
                        body: "Check your connection and try again.",
                        ctaLabel: "Try again",
                        onPressCta: () => void syncNow(),
                      }
                    : {
                        icon: "shield-checkmark-outline",
                        title: "Your vault is empty",
                        body: "Store your logins, notes, payment methods, and IDs safely in one place.",
                        ctaLabel: "Add item",
                        onPressCta: () => router.push("/item/new"),
                      };

              return (
                <View style={styles.emptyStateWrap}>
                  <View
                    style={[
                      styles.emptyIconTile,
                      {
                        backgroundColor: theme.dark ? "#262B31" : "#E6ECEF",
                      },
                    ]}
                  >
                    <Ionicons
                      name={spec.icon}
                      size={28}
                      color={theme.textPrimary}
                    />
                  </View>
                  <Text
                    style={[styles.emptyTitle, { color: theme.textPrimary }]}
                  >
                    {spec.title}
                  </Text>
                  <Text style={[styles.emptyBody, { color: theme.textMuted }]}>
                    {spec.body}
                  </Text>
                  {spec.ctaLabel && spec.onPressCta ? (
                    <Pressable
                      accessibilityRole="button"
                      onPress={spec.onPressCta}
                      style={({ pressed }) => [
                        styles.emptyCtaBtn,
                        {
                          backgroundColor: theme.accentPrimary,
                          opacity: pressed ? 0.85 : 1,
                        },
                      ]}
                    >
                      <Text style={styles.emptyCtaText}>{spec.ctaLabel}</Text>
                    </Pressable>
                  ) : null}
                </View>
              );
            })()
          }
        />

        {alphaLetters.length > 1 ? (
          <View style={styles.scrubber} pointerEvents="box-none">
            <View
              ref={scrubberRef}
              style={styles.scrubberTrack}
              pointerEvents="box-only"
              onLayout={measureScrubber}
              onStartShouldSetResponder={() => true}
              onMoveShouldSetResponder={() => true}
              onResponderTerminationRequest={() => false}
              onResponderGrant={(e) => {
                lastScrubSectionRef.current = null;
                const { pageY } = e.nativeEvent;
                scrubberRef.current?.measureInWindow((_x, y, _w, h) => {
                  if (h > 0) scrubberMetricsRef.current = { top: y, height: h };
                  scrubToPageY(pageY, false);
                });
              }}
              onResponderMove={(e) => {
                scrubToPageY(e.nativeEvent.pageY, false);
              }}
              onResponderRelease={() => {
                lastScrubSectionRef.current = null;
              }}
              onResponderTerminate={() => {
                lastScrubSectionRef.current = null;
              }}
            >
              {alphaLetters.map(({ title }) => (
                <View key={title} style={styles.scrubberBtn}>
                  <Text
                    style={[styles.scrubberText, { color: theme.accentBright }]}
                  >
                    {title}
                  </Text>
                </View>
              ))}
            </View>
          </View>
        ) : null}
        {showFloatingAutofillBanner ? (
          <View
            pointerEvents="box-none"
            style={[
              styles.floatingBannerWrap,
              { bottom: Math.max(12, insets.bottom) + 74 },
            ]}
          >
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Log in faster with autofill. Manage"
              onPress={handleManageAutofill}
              style={({ pressed }) => [pressed && { opacity: 0.9 }]}
            >
              <GlassSurface
                interactive
                tintColor={
                  theme.dark
                    ? "rgba(14, 107, 123, 0.45)"
                    : "rgba(225, 243, 246, 0.92)"
                }
                style={[
                  styles.floatingBannerPill,
                  {
                    borderColor: theme.dark
                      ? "rgba(43, 184, 206, 0.45)"
                      : theme.accentPrimary,
                  },
                ]}
                fallbackStyle={{
                  backgroundColor: theme.dark ? "#0D343D" : "#E1F3F6",
                }}
              >
                <View style={styles.floatingBannerLeft}>
                  <Ionicons
                    name="color-wand-outline"
                    size={18}
                    color={theme.dark ? "#FFFFFF" : theme.accentPrimary}
                  />
                  <Text
                    numberOfLines={1}
                    style={[
                      styles.floatingBannerText,
                      { color: theme.dark ? "#FFFFFF" : theme.textPrimary },
                    ]}
                  >
                    Log in faster with autofill
                  </Text>
                </View>
                <Text
                  style={[
                    styles.floatingBannerAction,
                    { color: theme.dark ? "#FFFFFF" : theme.accentPrimary },
                  ]}
                >
                  Manage
                </Text>
              </GlassSurface>
            </Pressable>
          </View>
        ) : null}
      </View>

      <VaultItemContextMenu
        entry={contextEntry}
        onClose={() => setContextEntry(null)}
        onToast={showToast}
      />

      <AnimatedToast
        message={toastMsg}
        iconColor={theme.accentBright}
        bottomOffset={
          Math.max(12, insets.bottom) +
          (showFloatingAutofillBanner ? 136 : 82)
        }
      />

      <AutofillOnboardingModal
        visible={onboardingOpen}
        onClose={() => setOnboardingOpen(false)}
        onEnabled={() => {
          void checkAutofillStatus();
        }}
        onSetupPress={() => {
          if (Platform.OS === "android" && autofillServiceEnabled) {
            setOnboardingOpen(false);
            router.push("/settings/autofill-setup");
            return;
          }
          void openAutofillSettings();
        }}
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  topBar: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingTop: 4,
    paddingBottom: 10,
  },
  topBarSpacer: { width: 40 },
  topTitle: { fontSize: 17, fontWeight: "600", letterSpacing: -0.2 },
  addFab: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  searchBar: {
    flexDirection: "row",
    alignItems: "center",
    marginHorizontal: 16,
    paddingHorizontal: 14,
    height: 44,
    borderRadius: 999,
    gap: 10,
  },
  searchInput: { flex: 1, fontSize: 16, letterSpacing: 0 },
  pillScroll: { maxHeight: 48, marginTop: 12 },
  pillRow: { paddingHorizontal: 16, gap: 6, alignItems: "center" },
  pill: {
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 999,
  },
  pillText: { fontSize: 14, fontWeight: "500" },
  listWrapper: { flex: 1, position: "relative" },
  listContent: {
    paddingLeft: 16,
    paddingRight: 24,
    paddingTop: 10,
    paddingBottom: 110,
  },
  listContentEmpty: {
    flexGrow: 1,
    paddingRight: 16,
    justifyContent: "center",
  },
  listContentWithBanner: {
    paddingBottom: 174,
  },
  sectionLabel: {
    fontSize: 14,
    fontWeight: "400",
    marginTop: 14,
    marginBottom: 8,
    marginLeft: 14,
  },
  cardRowWrap: {
    borderLeftWidth: StyleSheet.hairlineWidth,
    borderRightWidth: StyleSheet.hairlineWidth,
  },
  cardFirst: {
    borderTopWidth: StyleSheet.hairlineWidth,
    borderTopLeftRadius: 20,
    borderTopRightRadius: 20,
    overflow: "hidden",
  },
  cardLast: {
    borderBottomWidth: StyleSheet.hairlineWidth,
    borderBottomLeftRadius: 20,
    borderBottomRightRadius: 20,
    overflow: "hidden",
  },
  divider: {
    height: StyleSheet.hairlineWidth,
    marginLeft: 70,
    marginRight: 16,
  },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 13,
    gap: 14,
  },
  rowText: { flex: 1 },
  rowTitleRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    marginBottom: 2,
  },
  rowTitle: { fontSize: 17, fontWeight: "400", lineHeight: 22 },
  sharedBadgeIcon: { marginTop: 1 },
  rowSub: { fontSize: 14, fontWeight: "400", lineHeight: 19 },
  toastWrap: {
    position: "absolute",
    left: 0,
    right: 0,
    alignItems: "center",
    zIndex: 40,
  },
  toastPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 999,
    borderWidth: 1,
    shadowColor: "#000000",
    shadowOpacity: 0.25,
    shadowRadius: 12,
    shadowOffset: { width: 0, height: 4 },
    elevation: 6,
  },
  toastText: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "600",
  },
  scrubber: {
    position: "absolute",
    right: 0,
    top: 24,
    bottom: 110,
    width: 28,
    zIndex: 10,
    justifyContent: "center",
    alignItems: "center",
  },
  scrubberTrack: {
    width: 28,
    paddingVertical: 6,
    alignItems: "center",
  },
  scrubberBtn: { paddingHorizontal: 4, paddingVertical: 1.5 },
  scrubberText: { fontSize: 10, fontWeight: "700" },
  emptyStateWrap: {
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 28,
    paddingBottom: 40,
  },
  emptyIconTile: {
    width: 64,
    height: 64,
    borderRadius: 18,
    borderCurve: "continuous",
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 20,
  },
  emptyTitle: {
    fontSize: 22,
    fontWeight: "600",
    textAlign: "center",
    marginBottom: 10,
  },
  emptyBody: {
    fontSize: 15,
    textAlign: "center",
    lineHeight: 22,
    maxWidth: 300,
  },
  emptyCtaBtn: {
    marginTop: 26,
    paddingHorizontal: 28,
    paddingVertical: 14,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  emptyCtaText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
  floatingBannerWrap: {
    position: "absolute",
    left: 16,
    right: 16,
    zIndex: 20,
  },
  floatingBannerPill: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    height: 50,
    borderRadius: 999,
    borderWidth: 1,
    paddingHorizontal: 18,
    gap: 12,
  },
  floatingBannerLeft: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    flex: 1,
  },
  floatingBannerText: {
    fontSize: 15,
    fontWeight: "600",
    flexShrink: 1,
  },
  floatingBannerAction: {
    fontSize: 15,
    fontWeight: "600",
  },
});
