import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useMemo, useRef, useState, type ComponentRef } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GlassSurface } from "../../components/GlassSurface";
import { GroupedCard } from "../../components/GroupedCard";
import { safeGoBack } from "../../lib/navigation";
import { useVault } from "../../lib/vault-context";
import { isLoginItem } from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

type CollectionSummary = {
  id: string;
  title: string;
  itemCount: number;
};

export default function CollectionsScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { entries, collections, createCollection } = useVault();
  const [search, setSearch] = useState("");
  const [createVisible, setCreateVisible] = useState(false);
  const [newName, setNewName] = useState("");
  const [creating, setCreating] = useState(false);
  const inputRef = useRef<ComponentRef<typeof TextInput>>(null);

  const activeEntries = useMemo(
    () => entries.filter((e) => !e.item.trashedAt),
    [entries],
  );

  const allCollections = useMemo<CollectionSummary[]>(() => {
    const out: CollectionSummary[] = [];
    const seenLower = new Set<string>();

    for (const col of collections) {
      const lower = col.title.trim().toLowerCase();
      if (!lower || seenLower.has(lower)) continue;
      seenLower.add(lower);
      const count = activeEntries.filter((e) => {
        if ((e.item.collectionIds ?? []).includes(col.id)) return true;
        if (isLoginItem(e.item)) {
          return (e.item.collections ?? []).some(
            (name) => name.trim().toLowerCase() === lower,
          );
        }
        return false;
      }).length;
      out.push({ id: col.id, title: col.title.trim(), itemCount: count });
    }

    // Also include legacy string collections present on logins if no synced record yet
    const legacyCounts = new Map<string, { title: string; count: number }>();
    for (const e of activeEntries) {
      if (!isLoginItem(e.item)) continue;
      for (const raw of e.item.collections ?? []) {
        const trimmed = raw.trim();
        const lower = trimmed.toLowerCase();
        if (!trimmed || seenLower.has(lower)) continue;
        const prev = legacyCounts.get(lower);
        legacyCounts.set(lower, {
          title: prev?.title ?? trimmed,
          count: (prev?.count ?? 0) + 1,
        });
      }
    }
    for (const [lower, info] of legacyCounts.entries()) {
      out.push({
        id: `legacy:${lower}`,
        title: info.title,
        itemCount: info.count,
      });
    }

    return out.sort((a, b) => a.title.localeCompare(b.title));
  }, [activeEntries, collections]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return allCollections;
    return allCollections.filter((c) => c.title.toLowerCase().includes(q));
  }, [allCollections, search]);

  const handleCreate = async () => {
    const trimmed = newName.trim();
    if (!trimmed || creating) return;
    setCreating(true);
    try {
      await createCollection(trimmed);
      setNewName("");
      setCreateVisible(false);
    } catch (err) {
      Alert.alert(
        "Could not create collection",
        err instanceof Error ? err.message : "Try another name.",
      );
    } finally {
      setCreating(false);
    }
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
          onPress={() => safeGoBack("/(tabs)/tools")}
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

        <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
          Collections
        </Text>

        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Create collection"
          onPress={() => {
            setNewName("");
            setCreateVisible(true);
          }}
          style={({ pressed }) => [
            styles.addCircleBtn,
            {
              backgroundColor: theme.dark ? "#0D9AA6" : theme.accentPrimary,
              opacity: pressed ? 0.82 : 1,
            },
          ]}
        >
          <Ionicons name="add" size={26} color="#FFFFFF" />
        </Pressable>
      </View>

      {/* Search bar */}
      <View style={styles.searchWrap}>
        <View
          style={[
            styles.searchPill,
            {
              backgroundColor: theme.card,
              borderColor: theme.cardBorder,
            },
          ]}
        >
          <Ionicons name="search" size={18} color={theme.textMuted} />
          <TextInput
            placeholder="Search collections"
            placeholderTextColor={theme.textMuted}
            style={[styles.searchInput, { color: theme.textPrimary }]}
            value={search}
            onChangeText={setSearch}
          />
          {search.length > 0 ? (
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Clear search"
              onPress={() => setSearch("")}
            >
              <Ionicons name="close-circle" size={18} color={theme.textMuted} />
            </Pressable>
          ) : null}
        </View>
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
        keyboardShouldPersistTaps="handled"
      >
        {/* intro card */}
        <GroupedCard>
          <View style={styles.introCard}>
            <View
              style={[styles.introBadge, { backgroundColor: theme.accentSoft }]}
            >
              <Ionicons
                name="library-outline"
                size={24}
                color={theme.accentBright}
              />
            </View>
            <Text style={[styles.introTitle, { color: theme.textPrimary }]}>
              Organize your vault with collections
            </Text>
            <Text style={[styles.introBody, { color: theme.textMuted }]}>
              Collections work like folders for your logins and Secure Notes.
              Add an item to more than one Collection to find it wherever you
              need it.
            </Text>
          </View>
        </GroupedCard>

        {filtered.length > 0 ? (
          <GroupedCard>
            {filtered.map((col, idx) => (
              <View key={col.id}>
                {idx > 0 ? (
                  <View
                    style={[
                      styles.insetDivider,
                      { backgroundColor: theme.divider },
                    ]}
                  />
                ) : null}
                <Pressable
                  accessibilityRole="button"
                  onPress={() =>
                    router.push({
                      pathname: "/tools/collection/[id]",
                      params: { id: col.id },
                    })
                  }
                  style={({ pressed }) => [
                    styles.row,
                    pressed && { opacity: 0.72 },
                  ]}
                >
                  <View
                    style={[
                      styles.rowIconBox,
                      {
                        backgroundColor: theme.dark ? "#252A30" : "#EEF3F6",
                        borderColor: theme.cardBorder,
                      },
                    ]}
                  >
                    <Ionicons
                      name="library-outline"
                      size={20}
                      color={theme.textMuted}
                    />
                  </View>
                  <View style={styles.rowCol}>
                    <Text
                      numberOfLines={1}
                      style={[styles.rowTitle, { color: theme.textPrimary }]}
                    >
                      {col.title}
                    </Text>
                    <Text style={[styles.rowSub, { color: theme.textMuted }]}>
                      {col.itemCount} {col.itemCount === 1 ? "item" : "items"}
                    </Text>
                  </View>
                  <Ionicons
                    name="chevron-forward"
                    size={18}
                    color={theme.textMuted}
                  />
                </Pressable>
              </View>
            ))}
          </GroupedCard>
        ) : (
          <View style={styles.emptyWrap}>
            <Text style={[styles.emptyText, { color: theme.textMuted }]}>
              {search.trim()
                ? "No collections match your search."
                : "Tap + to create your first collection."}
            </Text>
          </View>
        )}
      </ScrollView>

      {/* Inline create-collection overlay (no nested modal issues) */}
      {createVisible ? (
        <KeyboardAvoidingView
          behavior={Platform.OS === "ios" ? "padding" : undefined}
          style={styles.overlay}
        >
          <Pressable
            style={styles.overlayBackdrop}
            onPress={() => setCreateVisible(false)}
          >
            <Pressable
              onPress={(e) => e.stopPropagation()}
              style={[
                styles.dialogCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                },
              ]}
            >
              <Text style={[styles.dialogTitle, { color: theme.textPrimary }]}>
                New collection
              </Text>
              <TextInput
                ref={inputRef}
                autoFocus
                maxLength={128}
                placeholder="Collection name (e.g. Finance)"
                placeholderTextColor={theme.textMuted}
                returnKeyType="done"
                selectionColor={theme.accentBright}
                style={[
                  styles.dialogInput,
                  {
                    color: theme.textPrimary,
                    backgroundColor: theme.canvas,
                    borderColor: theme.accentBright,
                  },
                ]}
                value={newName}
                onChangeText={setNewName}
                onSubmitEditing={() => void handleCreate()}
              />
              <View style={styles.dialogActions}>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => setCreateVisible(false)}
                  style={styles.dialogCancel}
                >
                  <Text style={{ color: theme.textMuted, fontWeight: "600" }}>
                    Cancel
                  </Text>
                </Pressable>
                <Pressable
                  accessibilityRole="button"
                  disabled={!newName.trim() || creating}
                  onPress={() => void handleCreate()}
                  style={[
                    styles.dialogConfirm,
                    {
                      backgroundColor: theme.accentPrimary,
                      opacity: newName.trim() && !creating ? 1 : 0.5,
                    },
                  ]}
                >
                  {creating ? (
                    <ActivityIndicator size="small" color="#FFFFFF" />
                  ) : (
                    <Text style={{ color: "#FFFFFF", fontWeight: "600" }}>
                      Create
                    </Text>
                  )}
                </Pressable>
              </View>
            </Pressable>
          </Pressable>
        </KeyboardAvoidingView>
      ) : null}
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
  addCircleBtn: {
    width: 44,
    height: 44,
    borderRadius: 22,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    fontSize: 17,
    fontWeight: "700",
  },
  searchWrap: {
    paddingHorizontal: 16,
    paddingBottom: 14,
  },
  searchPill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 10,
    height: 44,
    borderRadius: 999,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 16,
  },
  searchInput: {
    flex: 1,
    fontSize: 16,
    paddingVertical: 2,
  },
  content: {
    paddingHorizontal: 16,
    paddingBottom: 48,
  },
  introCard: {
    padding: 18,
    gap: 10,
  },
  introBadge: {
    width: 52,
    height: 52,
    borderRadius: 15,
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 4,
  },
  introTitle: {
    fontSize: 22,
    fontWeight: "700",
    lineHeight: 28,
    letterSpacing: -0.2,
  },
  introBody: {
    fontSize: 15,
    lineHeight: 21,
  },
  insetDivider: {
    height: StyleSheet.hairlineWidth,
    marginLeft: 72,
    marginRight: 16,
  },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
    gap: 14,
  },
  rowIconBox: {
    width: 42,
    height: 42,
    borderRadius: 12,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  rowCol: {
    flex: 1,
    gap: 2,
  },
  rowTitle: {
    fontSize: 17,
    fontWeight: "400",
  },
  rowSub: {
    fontSize: 14,
  },
  emptyWrap: {
    alignItems: "center",
    paddingVertical: 28,
  },
  emptyText: {
    fontSize: 15,
  },
  overlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    zIndex: 100,
  },
  overlayBackdrop: {
    flex: 1,
    backgroundColor: "rgba(0,0,0,0.62)",
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 22,
  },
  dialogCard: {
    width: "100%",
    maxWidth: 340,
    borderRadius: 20,
    borderWidth: 1,
    padding: 20,
    gap: 14,
  },
  dialogTitle: {
    fontSize: 18,
    fontWeight: "700",
  },
  dialogInput: {
    borderWidth: 1.5,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 12,
    fontSize: 16,
  },
  dialogActions: {
    flexDirection: "row",
    justifyContent: "flex-end",
    alignItems: "center",
    gap: 12,
  },
  dialogCancel: {
    paddingHorizontal: 12,
    paddingVertical: 10,
  },
  dialogConfirm: {
    paddingHorizontal: 18,
    paddingVertical: 10,
    borderRadius: 999,
  },
});
