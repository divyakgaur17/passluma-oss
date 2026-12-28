import { Ionicons } from "@expo/vector-icons";
import { router, useLocalSearchParams } from "expo-router";
import { useMemo, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Platform,
  Pressable,
  SectionList,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import {
  GlassPopoverMenu,
  type PopoverAnchor,
} from "../../../components/GlassPopoverMenu";
import { GlassSurface } from "../../../components/GlassSurface";
import { VaultItemIcon } from "../../../components/VaultItemIcon";
import { safeGoBack } from "../../../lib/navigation";
import { useVault } from "../../../lib/vault-context";
import {
  entrySubtitle,
  entryTitle,
  isLoginItem,
  type MobileVaultEntry,
} from "../../../lib/vault-helpers";
import { getMobileTheme } from "../../../theme/tokens";

export default function CollectionDetailScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { id } = useLocalSearchParams<{ id: string }>();
  const { entries, collections, renameCollection, deleteCollection } =
    useVault();

  const [menuOpen, setMenuOpen] = useState(false);
  const [menuAnchor, setMenuAnchor] = useState<PopoverAnchor | null>(null);
  const [renameOpen, setRenameOpen] = useState(false);
  const [draftTitle, setDraftTitle] = useState("");
  const [saving, setSaving] = useState(false);

  const decodedId = id ? decodeURIComponent(id) : "";
  const isLegacy = decodedId.startsWith("legacy:");
  const legacyLower = isLegacy ? decodedId.slice("legacy:".length) : "";
  const syncedCollection = !isLegacy
    ? collections.find((c) => c.id === decodedId)
    : undefined;

  const collectionTitle = useMemo(() => {
    if (syncedCollection) return syncedCollection.title;
    if (isLegacy) {
      for (const e of entries) {
        if (!isLoginItem(e.item)) continue;
        const match = (e.item.collections ?? []).find(
          (name) => name.trim().toLowerCase() === legacyLower,
        );
        if (match) return match.trim();
      }
      return legacyLower;
    }
    return "Collection";
  }, [entries, isLegacy, legacyLower, syncedCollection]);

  const matchingEntries = useMemo(() => {
    const targetLower = collectionTitle.trim().toLowerCase();
    return entries
      .filter((e) => {
        if (e.item.trashedAt) return false;
        if (syncedCollection && (e.item.collectionIds ?? []).includes(syncedCollection.id)) {
          return true;
        }
        if (isLoginItem(e.item)) {
          return (e.item.collections ?? []).some(
            (name) => name.trim().toLowerCase() === targetLower,
          );
        }
        return false;
      })
      .sort((a, b) => entryTitle(a.item).localeCompare(entryTitle(b.item)));
  }, [collectionTitle, entries, syncedCollection]);

  const logins = useMemo(
    () => matchingEntries.filter((e) => isLoginItem(e.item)),
    [matchingEntries],
  );
  const secureNotes = useMemo(
    () =>
      matchingEntries.filter(
        (e) => e.item.schema === 2 && e.item.type === "SECURE_NOTE",
      ),
    [matchingEntries],
  );
  const otherItems = useMemo(
    () =>
      matchingEntries.filter(
        (e) =>
          !isLoginItem(e.item) &&
          !(e.item.schema === 2 && e.item.type === "SECURE_NOTE"),
      ),
    [matchingEntries],
  );

  const handleRename = async () => {
    if (!syncedCollection || !draftTitle.trim() || saving) return;
    setSaving(true);
    try {
      await renameCollection(syncedCollection.id, draftTitle.trim());
      setRenameOpen(false);
    } catch (err) {
      Alert.alert(
        "Rename failed",
        err instanceof Error ? err.message : "Could not rename collection.",
      );
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = () => {
    if (!syncedCollection) return;
    setMenuOpen(false);
    Alert.alert(
      `Delete "${syncedCollection.title}"?`,
      "Your vault items will remain in your vault; only this collection will be removed.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: () => {
            void deleteCollection(syncedCollection.id).then(() => {
              safeGoBack("/tools/collections");
            });
          },
        },
      ],
    );
  };

  const sections = useMemo(() => {
    const out: Array<{ title: string; data: MobileVaultEntry[] }> = [];
    if (logins.length > 0) out.push({ title: "Logins", data: logins });
    if (secureNotes.length > 0)
      out.push({ title: "Secure Notes", data: secureNotes });
    if (otherItems.length > 0) out.push({ title: "Items", data: otherItems });
    return out;
  }, [logins, otherItems, secureNotes]);

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <View style={styles.header}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
          onPress={() => safeGoBack("/tools/collections")}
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

        <Text
          numberOfLines={1}
          style={[styles.headerTitle, { color: theme.textPrimary }]}
        >
          {collectionTitle}
        </Text>

        {syncedCollection ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Collection options"
            onPress={(e) => {
              setMenuAnchor({
                x: e.nativeEvent.pageX,
                y: e.nativeEvent.pageY,
              });
              setMenuOpen(true);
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
              <Ionicons
                name="ellipsis-horizontal"
                size={21}
                color={theme.textPrimary}
              />
            </GlassSurface>
          </Pressable>
        ) : (
          <View style={styles.spacer} />
        )}
      </View>

      <SectionList
        sections={sections}
        keyExtractor={(entry) => entry.id}
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
        stickySectionHeadersEnabled={false}
        initialNumToRender={18}
        maxToRenderPerBatch={18}
        windowSize={7}
        removeClippedSubviews
        renderSectionHeader={({ section }) => (
          <Text
            style={{
              fontSize: 13,
              fontWeight: "600",
              textTransform: "uppercase",
              letterSpacing: 0.5,
              color: theme.textMuted,
              marginTop: 12,
              marginBottom: 8,
              marginLeft: 4,
            }}
          >
            {section.title}
          </Text>
        )}
        renderItem={({ item: entry, index: idx, section }) => {
          const subtitle = entrySubtitle(entry.item);
          const isFirst = idx === 0;
          const isLast = idx === section.data.length - 1;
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
                marginBottom: isLast ? 8 : 0,
              }}
            >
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
                onPress={() => router.push(`/item/${entry.id}`)}
                style={({ pressed }) => [
                  styles.itemRow,
                  pressed && { opacity: 0.72 },
                ]}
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
              </Pressable>
            </View>
          );
        }}
        ListEmptyComponent={
          <View style={styles.emptyWrap}>
            <View
              style={[
                styles.emptyIconTile,
                { backgroundColor: theme.dark ? "#262B31" : "#E6ECEF" },
              ]}
            >
              <Ionicons
                name="library-outline"
                size={28}
                color={theme.textPrimary}
              />
            </View>
            <Text style={[styles.emptyTitle, { color: theme.textPrimary }]}>
              Collection is empty
            </Text>
            <Text style={[styles.emptySub, { color: theme.textMuted }]}>
              This collection doesn&apos;t have any items yet.
            </Text>
          </View>
        }
      />

      {/* Top-right Apple Liquid Glass floating popover ("Edit" / "Delete") */}
      <GlassPopoverMenu
        visible={menuOpen && Boolean(syncedCollection)}
        anchor={menuAnchor}
        align="right"
        width={220}
        onClose={() => setMenuOpen(false)}
        items={
          syncedCollection
            ? [
                {
                  key: "edit",
                  label: "Edit",
                  icon: "pencil-outline",
                  onPress: () => {
                    setDraftTitle(syncedCollection.title);
                    setRenameOpen(true);
                  },
                },
                {
                  key: "delete",
                  label: "Delete",
                  icon: "trash-outline",
                  destructive: true,
                  onPress: handleDelete,
                },
              ]
            : []
        }
      />

      {/* Inline rename dialog */}
      {renameOpen && syncedCollection ? (
        <KeyboardAvoidingView
          behavior={Platform.OS === "ios" ? "padding" : undefined}
          style={styles.dialogOverlay}
        >
          <Pressable
            style={styles.dialogBackdrop}
            onPress={() => setRenameOpen(false)}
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
                Rename collection
              </Text>
              <TextInput
                autoFocus
                maxLength={128}
                placeholder="Collection name"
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
                value={draftTitle}
                onChangeText={setDraftTitle}
                onSubmitEditing={() => void handleRename()}
              />
              <View style={styles.dialogActions}>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => setRenameOpen(false)}
                  style={styles.dialogCancel}
                >
                  <Text style={{ color: theme.textMuted, fontWeight: "600" }}>
                    Cancel
                  </Text>
                </Pressable>
                <Pressable
                  accessibilityRole="button"
                  disabled={!draftTitle.trim() || saving}
                  onPress={() => void handleRename()}
                  style={[
                    styles.dialogConfirm,
                    {
                      backgroundColor: theme.accentPrimary,
                      opacity: draftTitle.trim() && !saving ? 1 : 0.5,
                    },
                  ]}
                >
                  {saving ? (
                    <ActivityIndicator size="small" color="#FFFFFF" />
                  ) : (
                    <Text style={{ color: "#FFFFFF", fontWeight: "600" }}>
                      Save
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
    gap: 10,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  spacer: { width: 40 },
  headerTitle: {
    flex: 1,
    textAlign: "center",
    fontSize: 17,
    fontWeight: "700",
  },
  content: {
    paddingHorizontal: 16,
    paddingTop: 8,
    paddingBottom: 48,
  },
  insetDivider: {
    height: StyleSheet.hairlineWidth,
    marginLeft: 66,
    marginRight: 16,
  },
  itemRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 12,
    gap: 12,
  },
  itemCol: {
    flex: 1,
    gap: 2,
  },
  itemTitle: {
    fontSize: 17,
    fontWeight: "400",
  },
  itemSub: {
    fontSize: 14,
  },
  emptyWrap: {
    alignItems: "center",
    paddingVertical: 110,
    paddingHorizontal: 28,
  },
  emptyIconTile: {
    width: 64,
    height: 64,
    borderRadius: 18,
    borderCurve: "continuous",
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 18,
  },
  emptyTitle: {
    fontSize: 22,
    fontWeight: "600",
    marginBottom: 8,
  },
  emptySub: {
    fontSize: 15,
    textAlign: "center",
    lineHeight: 22,
  },
  popoverBackdrop: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    backgroundColor: "rgba(0,0,0,0.34)",
    zIndex: 100,
  },
  popoverCard: {
    position: "absolute",
    top: 66,
    right: 16,
    width: 224,
    borderRadius: 22,
    borderWidth: 1,
    overflow: "hidden",
    shadowColor: "#000000",
    shadowOpacity: 0.38,
    shadowRadius: 20,
    shadowOffset: { width: 0, height: 10 },
    elevation: 12,
  },
  popoverRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 14,
    paddingHorizontal: 20,
    paddingVertical: 16,
  },
  popoverDivider: {
    height: StyleSheet.hairlineWidth,
    marginHorizontal: 16,
  },
  popoverText: {
    fontSize: 17,
    fontWeight: "400",
  },
  dialogOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    zIndex: 120,
  },
  dialogBackdrop: {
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
