import { Ionicons } from "@expo/vector-icons";
import { analyzePasswordHealth, parseUrlInfo } from "@passluma/vault-core";
import { router } from "expo-router";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  FlatList,
  Linking,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { AnimatedToast } from "../../components/AnimatedToast";
import {
  GlassPopoverMenu,
  type GlassPopoverMenuItem,
  type PopoverAnchor,
} from "../../components/GlassPopoverMenu";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { VaultItemIcon } from "../../components/VaultItemIcon";
import { useVaultBreachCounts } from "../../lib/breach-cache";
import { copySensitiveToClipboard } from "../../lib/clipboard";
import { safeGoBack } from "../../lib/navigation";
import { useVault } from "../../lib/vault-context";
import {
  entrySubtitle,
  entryTitle,
  isLoginItem,
  type MobileVaultEntry,
} from "../../lib/vault-helpers";
import { getMobileTheme, type MobileTheme } from "../../theme/tokens";

type HealthFilterCategory = "all" | "compromised" | "reused" | "weak";

const ARC_START_DEG = 135;
const ARC_SWEEP_DEG = 270;
const GAUGE_SIZE = 216;
const GAUGE_STROKE = 17;
const GAUGE_MID_RADIUS = (GAUGE_SIZE - GAUGE_STROKE) / 2;

function getEndcapPosition(angleDeg: number) {
  const center = GAUGE_SIZE / 2;
  const rad = (angleDeg * Math.PI) / 180;
  return {
    left: center + GAUGE_MID_RADIUS * Math.cos(rad) - GAUGE_STROKE / 2,
    top: center + GAUGE_MID_RADIUS * Math.sin(rad) - GAUGE_STROKE / 2,
  };
}

/**
 * Renders a razor-sharp continuous circular arc segment (0° < sweepDeg <= 180°)
 * starting clockwise from `startDeg` (standard screen degrees: 0°=right, 90°=down)
 * using two nested native half-plane clips and a single Retina CALayer border ring.
 */
function ClippedHalfArc({
  startDeg,
  sweepDeg,
  color,
}: {
  startDeg: number;
  sweepDeg: number;
  color: string;
}) {
  if (sweepDeg <= 0) return null;
  const clamped = Math.min(180, sweepDeg);
  return (
    <View
      pointerEvents="none"
      style={[
        styles.arcFullLayer,
        { transform: [{ rotate: `${startDeg}deg` }] },
      ]}
    >
      {/* Bottom half clip window: angles [0°, 180°] */}
      <View style={styles.bottomHalfClip}>
        <View
          style={[
            styles.shiftedFullLayer,
            { transform: [{ rotate: `${clamped}deg` }] },
          ]}
        >
          {/* Top half ring initially covers [-180°, 0°]; rotated clockwise by `clamped`
              gives [-180° + clamped, clamped], intersecting [0°, 180°] = [0°, clamped]. */}
          <View style={styles.topHalfClip}>
            <View
              style={[
                styles.ringCircle,
                { borderColor: color },
              ]}
            />
          </View>
        </View>
      </View>
    </View>
  );
}

function SmoothArc({
  sweepDeg,
  color,
}: {
  sweepDeg: number;
  color: string;
}) {
  const clamped = Math.max(0, Math.min(ARC_SWEEP_DEG, sweepDeg));
  if (clamped <= 0) return null;

  const firstHalf = Math.min(180, clamped);
  const secondHalf = clamped > 180 ? clamped - 180 : 0;
  const startCap = getEndcapPosition(ARC_START_DEG);
  const endCap = getEndcapPosition(ARC_START_DEG + clamped);

  return (
    <View pointerEvents="none" style={styles.arcFullLayer}>
      <ClippedHalfArc
        startDeg={ARC_START_DEG}
        sweepDeg={firstHalf}
        color={color}
      />
      {secondHalf > 0 ? (
        <ClippedHalfArc
          startDeg={ARC_START_DEG + 179.5}
          sweepDeg={Math.min(180, secondHalf + 0.5)}
          color={color}
        />
      ) : null}
      <View
        style={[
          styles.arcEndcap,
          { left: startCap.left, top: startCap.top, backgroundColor: color },
        ]}
      />
      <View
        style={[
          styles.arcEndcap,
          { left: endCap.left, top: endCap.top, backgroundColor: color },
        ]}
      />
    </View>
  );
}

function PasswordHealthGauge({
  score,
  hasLogins,
  color,
  trackColor,
  theme,
}: {
  score: number;
  hasLogins: boolean;
  color: string;
  trackColor: string;
  theme: MobileTheme;
}) {
  const clampedScore = Math.max(0, Math.min(100, score));
  const activeSweep = hasLogins ? (clampedScore / 100) * ARC_SWEEP_DEG : 0;

  return (
    <View style={styles.gaugeWrap}>
      <View style={{ width: GAUGE_SIZE, height: GAUGE_SIZE }}>
        <SmoothArc sweepDeg={ARC_SWEEP_DEG} color={trackColor} />
        {activeSweep > 0 ? (
          <SmoothArc sweepDeg={activeSweep} color={color} />
        ) : null}
        <View style={styles.gaugeCenter}>
          <Text
            style={[
              styles.gaugeScore,
              { color: hasLogins ? color : theme.textMuted },
            ]}
          >
            {hasLogins ? clampedScore : "—"}
          </Text>
          <Text style={[styles.gaugeSub, { color: theme.textMuted }]}>
            OUT OF 100
          </Text>
        </View>
      </View>
    </View>
  );
}

export default function PasswordHealthScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { entries, markItemUsed } = useVault();

  const loginEntries = useMemo(
    () => entries.filter((e) => !e.item.trashedAt && isLoginItem(e.item)),
    [entries],
  );

  const logins = useMemo(
    () =>
      loginEntries.map((e) => ({
        itemId: e.id,
        revision: e.revision,
        plaintext: e.item as Extract<typeof e.item, { schema: 1 }>,
      })),
    [loginEntries],
  );

  const entryById = useMemo(
    () => new Map(loginEntries.map((e) => [e.id, e])),
    [loginEntries],
  );

  const {
    compromisedByItemId: compromisedBreachCounts,
    checking: checkingBreaches,
    hasChecked: breachesChecked,
  } = useVaultBreachCounts();
  const [activeFilter, setActiveFilter] = useState<HealthFilterCategory | null>(
    null,
  );
  const [menuEntry, setMenuEntry] = useState<MobileVaultEntry | null>(null);
  const [menuAnchor, setMenuAnchor] = useState<PopoverAnchor | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const toastTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const showToast = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    toastTimerRef.current = setTimeout(() => setToast(null), 2200);
  }, []);

  useEffect(() => {
    return () => {
      if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    };
  }, []);

  const report = useMemo(
    () =>
      analyzePasswordHealth(logins, {
        compromisedBreachCounts,
      }),
    [logins, compromisedBreachCounts],
  );

  const compromisedEntries = useMemo(
    () =>
      report.compromisedItemIds
        .map((id) => entryById.get(id))
        .filter((e): e is MobileVaultEntry => Boolean(e)),
    [entryById, report.compromisedItemIds],
  );

  const reusedEntries = useMemo(
    () =>
      report.reusedItemIds
        .map((id) => entryById.get(id))
        .filter((e): e is MobileVaultEntry => Boolean(e)),
    [entryById, report.reusedItemIds],
  );

  const weakEntries = useMemo(
    () =>
      report.weakItems
        .map((item) => entryById.get(item.itemId))
        .filter((e): e is MobileVaultEntry => Boolean(e)),
    [entryById, report.weakItems],
  );

  const scoreColors = useMemo(() => {
    if (report.score >= 80) {
      return {
        fg: theme.dark ? "#34C77B" : "#1D9A61",
        track: theme.dark ? "#1E3B30" : "#CFE9DA",
      };
    }
    if (report.score >= 50) {
      return {
        fg: theme.dark ? "#C87A45" : "#C9732B",
        track: theme.dark ? "#4F3323" : "#EFD9C8",
      };
    }
    return {
      fg: theme.dark ? "#E85D63" : "#D93838",
      track: theme.dark ? "#4B262B" : "#F3CFD1",
    };
  }, [report.score, theme.dark]);

  const amberColor = theme.dark ? "#E58E35" : "#C4731E";
  const redColor = theme.dark ? "#E85D63" : "#D93838";

  const filteredModalData = useMemo(() => {
    switch (activeFilter) {
      case "all":
        return { title: "All passwords", items: loginEntries };
      case "compromised":
        return { title: "Compromised", items: compromisedEntries };
      case "reused":
        return { title: "Reused", items: reusedEntries };
      case "weak":
        return { title: "Weak", items: weakEntries };
      default:
        return null;
    }
  }, [
    activeFilter,
    compromisedEntries,
    loginEntries,
    reusedEntries,
    weakEntries,
  ]);

  const renderLoginRow = (
    entry: MobileVaultEntry,
    idx: number,
    closeFilterFirst = false,
  ) => {
    const subtitle = entrySubtitle(entry.item);
    return (
      <View key={entry.id}>
        {idx > 0 ? <CardDivider /> : null}
        <Pressable
          accessibilityRole="button"
          onPress={() => {
            if (closeFilterFirst) {
              navigateFromOverlay(`/item/${entry.id}`);
            } else {
              router.push(`/item/${entry.id}`);
            }
          }}
          style={({ pressed }) => [styles.itemRow, pressed && { opacity: 0.72 }]}
        >
          <VaultItemIcon item={entry.item} size="sm" />
          <View style={styles.itemCol}>
            <Text
              numberOfLines={1}
              style={[styles.itemTitle, { color: theme.textPrimary }]}
            >
              {entryTitle(entry.item)}
            </Text>
            {subtitle ? (
              <Text
                numberOfLines={1}
                style={[styles.itemSub, { color: theme.textMuted }]}
              >
                {subtitle}
              </Text>
            ) : null}
          </View>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={`Actions for ${entryTitle(entry.item)}`}
            onPress={(e) => {
              setMenuAnchor({
                x: e.nativeEvent.pageX,
                y: e.nativeEvent.pageY,
              });
              setMenuEntry(entry);
            }}
            style={styles.moreBtn}
            hitSlop={8}
          >
            <Ionicons
              name="ellipsis-horizontal"
              size={20}
              color={theme.accentBright}
            />
          </Pressable>
        </Pressable>
      </View>
    );
  };

  const renderCategorySection = (
    title: string,
    category: HealthFilterCategory,
    items: MobileVaultEntry[],
  ) => {
    if (items.length === 0) return null;
    const preview = items.slice(0, 3);
    return (
      <View key={category} style={styles.sectionBlock}>
        <View style={styles.sectionHeader}>
          <Text style={[styles.sectionTitle, { color: theme.textPrimary }]}>
            {title}
          </Text>
          <Pressable
            accessibilityRole="button"
            onPress={() => setActiveFilter(category)}
            hitSlop={6}
          >
            <Text style={[styles.seeAllText, { color: theme.accentBright }]}>
              See all ({items.length})
            </Text>
          </Pressable>
        </View>
        <GroupedCard>
          {preview.map((entry, idx) => renderLoginRow(entry, idx))}
        </GroupedCard>
      </View>
    );
  };

  const menuLogin = menuEntry && isLoginItem(menuEntry.item) ? menuEntry.item : null;
  const menuUsername =
    menuLogin?.username.trim() || menuLogin?.email?.trim() || "";
  const menuSafeUrl = menuLogin?.url ? parseUrlInfo(menuLogin.url).safeHref : null;

  const navigateFromOverlay = (
    target: string | { pathname: "/item/edit"; params: { id: string } },
  ) => {
    const wasInModal = Boolean(activeFilter);
    setMenuEntry(null);
    if (wasInModal) {
      setActiveFilter(null);
      setTimeout(() => {
        router.push(target as never);
      }, 160);
    } else {
      router.push(target as never);
    }
  };

  const renderQuickActionOverlay = () => {
    const items: GlassPopoverMenuItem[] = [];
    if (menuEntry) {
      items.push(
        {
          key: "view",
          label: "View login",
          icon: "eye-outline",
          onPress: () => navigateFromOverlay(`/item/${menuEntry.id}`),
        },
        {
          key: "edit",
          label: "Edit login",
          icon: "pencil-outline",
          onPress: () =>
            navigateFromOverlay({
              pathname: "/item/edit",
              params: { id: menuEntry.id },
            }),
        },
      );
      if (menuUsername) {
        items.push({
          key: "copy",
          label: "Copy username",
          icon: "copy-outline",
          onPress: () => {
            const id = menuEntry.id;
            markItemUsed(id);
            void copySensitiveToClipboard(menuUsername).then(() =>
              showToast("Username copied"),
            );
          },
        });
      }
      if (menuSafeUrl) {
        items.push({
          key: "open",
          label: "Open website",
          icon: "open-outline",
          onPress: () => {
            void Linking.openURL(menuSafeUrl).catch(() =>
              Alert.alert("Could not open website"),
            );
          },
        });
      }
    }
    return (
      <GlassPopoverMenu
        visible={menuEntry !== null}
        anchor={menuAnchor}
        align="right"
        width={236}
        inlineOverlay
        onClose={() => setMenuEntry(null)}
        items={items}
      />
    );
  };

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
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
        <Text style={[styles.title, { color: theme.textPrimary }]}>
          Password Health
        </Text>
        <View style={styles.spacer} />
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <PasswordHealthGauge
          score={report.score}
          hasLogins={report.totalCredentials > 0}
          color={scoreColors.fg}
          trackColor={scoreColors.track}
          theme={theme}
        />

        {/* 2x2 Tappable Metric Cards */}
        <View style={styles.metricGrid}>
          <View style={styles.metricRow}>
            <Pressable
              accessibilityRole="button"
              onPress={() => setActiveFilter("all")}
              style={({ pressed }) => [
                styles.metricCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                  opacity: pressed ? 0.8 : 1,
                },
              ]}
            >
              <Text
                style={[styles.metricValue, { color: theme.accentBright }]}
              >
                {report.totalCredentials}
              </Text>
              <Text style={[styles.metricLabel, { color: theme.textMuted }]}>
                Total passwords
              </Text>
            </Pressable>

            <Pressable
              accessibilityRole="button"
              onPress={() => setActiveFilter("compromised")}
              style={({ pressed }) => [
                styles.metricCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                  opacity: pressed ? 0.8 : 1,
                },
              ]}
            >
              <Text style={[styles.metricValue, { color: redColor }]}>
                {checkingBreaches && !breachesChecked
                  ? "…"
                  : compromisedEntries.length}
              </Text>
              <Text style={[styles.metricLabel, { color: theme.textMuted }]}>
                Compromised
              </Text>
            </Pressable>
          </View>

          <View style={styles.metricRow}>
            <Pressable
              accessibilityRole="button"
              onPress={() => setActiveFilter("reused")}
              style={({ pressed }) => [
                styles.metricCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                  opacity: pressed ? 0.8 : 1,
                },
              ]}
            >
              <Text style={[styles.metricValue, { color: amberColor }]}>
                {reusedEntries.length}
              </Text>
              <Text style={[styles.metricLabel, { color: theme.textMuted }]}>
                Reused
              </Text>
            </Pressable>

            <Pressable
              accessibilityRole="button"
              onPress={() => setActiveFilter("weak")}
              style={({ pressed }) => [
                styles.metricCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                  opacity: pressed ? 0.8 : 1,
                },
              ]}
            >
              <Text style={[styles.metricValue, { color: amberColor }]}>
                {weakEntries.length}
              </Text>
              <Text style={[styles.metricLabel, { color: theme.textMuted }]}>
                Weak
              </Text>
            </Pressable>
          </View>
        </View>

        {renderCategorySection("Compromised", "compromised", compromisedEntries)}
        {renderCategorySection("Reused", "reused", reusedEntries)}
        {renderCategorySection("Weak", "weak", weakEntries)}

        {report.totalCredentials > 0 &&
        compromisedEntries.length === 0 &&
        reusedEntries.length === 0 &&
        weakEntries.length === 0 ? (
          <GroupedCard>
            <View style={styles.allGoodCard}>
              <Ionicons
                name="shield-checkmark-outline"
                size={32}
                color="#34C77B"
              />
              <Text
                style={[styles.allGoodTitle, { color: theme.textPrimary }]}
              >
                Your passwords look great
              </Text>
              <Text style={[styles.allGoodSub, { color: theme.textMuted }]}>
                No compromised, reused, or weak passwords detected across your{" "}
                {report.totalCredentials} logins.
              </Text>
            </View>
          </GroupedCard>
        ) : null}
      </ScrollView>

      {/* Filtered Category Full List Modal */}
      <Modal
        visible={Boolean(filteredModalData)}
        animationType="slide"
        presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
        onRequestClose={() => {
          setMenuEntry(null);
          setActiveFilter(null);
        }}
      >
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <View style={styles.header}>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Close list"
              onPress={() => {
                setMenuEntry(null);
                setActiveFilter(null);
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
                <Ionicons name="close" size={22} color={theme.textPrimary} />
              </GlassSurface>
            </Pressable>
            <Text style={[styles.title, { color: theme.textPrimary }]}>
              {filteredModalData
                ? `${filteredModalData.title} (${filteredModalData.items.length})`
                : ""}
            </Text>
            <View style={styles.spacer} />
          </View>
          {filteredModalData && filteredModalData.items.length > 0 ? (
            <FlatList
              data={filteredModalData.items}
              keyExtractor={(entry) => entry.id}
              contentContainerStyle={styles.content}
              initialNumToRender={18}
              maxToRenderPerBatch={18}
              windowSize={7}
              removeClippedSubviews
              renderItem={({ item: entry, index: idx }) => {
                const isFirst = idx === 0;
                const isLast = idx === filteredModalData.items.length - 1;
                return (
                  <View
                    style={{
                      backgroundColor: theme.card,
                      borderLeftWidth: 1,
                      borderRightWidth: 1,
                      borderTopWidth: isFirst ? 1 : 0,
                      borderBottomWidth: isLast ? 1 : 0,
                      borderColor: theme.cardBorder,
                      borderTopLeftRadius: isFirst ? 18 : 0,
                      borderTopRightRadius: isFirst ? 18 : 0,
                      borderBottomLeftRadius: isLast ? 18 : 0,
                      borderBottomRightRadius: isLast ? 18 : 0,
                      overflow: "hidden",
                    }}
                  >
                    {renderLoginRow(entry, idx, true)}
                  </View>
                );
              }}
            />
          ) : (
            <ScrollView contentContainerStyle={styles.content}>
              <View style={styles.allGoodCard}>
                <Text style={[styles.allGoodSub, { color: theme.textMuted }]}>
                  No logins in this category.
                </Text>
              </View>
            </ScrollView>
          )}
          {filteredModalData ? renderQuickActionOverlay() : null}
        </SafeAreaView>
      </Modal>

      {/* Inline quick-action overlay for main Password Health screen (never nested Modal) */}
      {!filteredModalData ? renderQuickActionOverlay() : null}

      <AnimatedToast message={toast} />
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
  spacer: { width: 40 },
  title: { fontSize: 17, fontWeight: "700" },
  content: { paddingHorizontal: 16, paddingBottom: 48 },
  gaugeWrap: {
    alignItems: "center",
    justifyContent: "center",
    marginTop: 10,
    marginBottom: 22,
  },
  arcFullLayer: {
    position: "absolute",
    top: 0,
    left: 0,
    width: GAUGE_SIZE,
    height: GAUGE_SIZE,
  },
  bottomHalfClip: {
    position: "absolute",
    top: GAUGE_SIZE / 2,
    left: 0,
    width: GAUGE_SIZE,
    height: GAUGE_SIZE / 2,
    overflow: "hidden",
  },
  shiftedFullLayer: {
    position: "absolute",
    top: -GAUGE_SIZE / 2,
    left: 0,
    width: GAUGE_SIZE,
    height: GAUGE_SIZE,
  },
  topHalfClip: {
    position: "absolute",
    top: 0,
    left: 0,
    width: GAUGE_SIZE,
    height: GAUGE_SIZE / 2,
    overflow: "hidden",
  },
  ringCircle: {
    width: GAUGE_SIZE,
    height: GAUGE_SIZE,
    borderRadius: GAUGE_SIZE / 2,
    borderWidth: GAUGE_STROKE,
  },
  arcEndcap: {
    position: "absolute",
    width: GAUGE_STROKE,
    height: GAUGE_STROKE,
    borderRadius: GAUGE_STROKE / 2,
  },
  gaugeCenter: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    alignItems: "center",
    justifyContent: "center",
  },
  gaugeScore: {
    fontSize: 54,
    fontWeight: "600",
    lineHeight: 60,
  },
  gaugeSub: {
    fontSize: 13,
    fontWeight: "500",
    letterSpacing: 0.8,
    marginTop: 2,
  },
  metricGrid: {
    gap: 12,
    marginBottom: 24,
  },
  metricRow: {
    flexDirection: "row",
    gap: 12,
  },
  metricCard: {
    flex: 1,
    borderRadius: 18,
    borderWidth: 1,
    paddingHorizontal: 16,
    paddingVertical: 16,
    gap: 4,
  },
  metricValue: {
    fontSize: 30,
    fontWeight: "600",
  },
  metricLabel: {
    fontSize: 14,
    fontWeight: "500",
  },
  sectionBlock: {
    marginBottom: 8,
  },
  sectionHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    marginBottom: 10,
    paddingHorizontal: 2,
  },
  sectionTitle: {
    fontSize: 20,
    fontWeight: "700",
  },
  seeAllText: {
    fontSize: 15,
    fontWeight: "600",
  },
  itemRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 12,
    gap: 12,
  },
  itemCol: { flex: 1 },
  itemTitle: { fontSize: 16, fontWeight: "600" },
  itemSub: { fontSize: 14, marginTop: 2 },
  moreBtn: {
    paddingHorizontal: 6,
    paddingVertical: 8,
  },
  allGoodCard: {
    padding: 24,
    alignItems: "center",
    gap: 8,
  },
  allGoodTitle: {
    fontSize: 17,
    fontWeight: "700",
  },
  allGoodSub: {
    fontSize: 14,
    textAlign: "center",
    lineHeight: 20,
  },
  inlineOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    backgroundColor: "rgba(0,0,0,0.58)",
    justifyContent: "center",
    alignItems: "center",
    paddingHorizontal: 24,
    zIndex: 100,
  },
  menuCard: {
    width: "100%",
    maxWidth: 320,
    borderRadius: 20,
    borderWidth: 1,
    overflow: "hidden",
  },
  menuHeader: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  menuRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  menuRowText: {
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
});
