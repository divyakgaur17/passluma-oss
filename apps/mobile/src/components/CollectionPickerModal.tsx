import { Ionicons } from "@expo/vector-icons";
import { useEffect, useMemo, useRef, useState, type ComponentRef } from "react";
import {
  ActivityIndicator,
  Alert,
  KeyboardAvoidingView,
  Modal,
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
import { useVault } from "../lib/vault-context";
import type { MobileVaultCollection } from "../lib/vault-storage";
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";
import { CardDivider, GroupedCard } from "./GroupedCard";

export const DEFAULT_COLLECTION_SUGGESTIONS = [
  "Business",
  "Email",
  "Social Media",
] as const;

type PickerChip = {
  key: string;
  title: string;
  collectionId?: string;
  legacyName?: string;
};

export function resolveItemCollectionLabels(params: {
  collectionIds?: readonly string[];
  legacyCollections?: readonly string[];
  collections: readonly MobileVaultCollection[];
}): { id?: string; legacyName?: string; title: string }[] {
  const byId = new Map(params.collections.map((c) => [c.id, c]));
  const result: { id?: string; legacyName?: string; title: string }[] = [];
  const seenLower = new Set<string>();

  for (const cid of params.collectionIds ?? []) {
    const col = byId.get(cid);
    const title = col?.title?.trim() || "";
    if (title) {
      const lower = title.toLowerCase();
      if (!seenLower.has(lower)) {
        seenLower.add(lower);
        result.push({ id: cid, title });
      }
    }
  }
  for (const name of params.legacyCollections ?? []) {
    const trimmed = name.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (!seenLower.has(lower)) {
      seenLower.add(lower);
      result.push({ legacyName: trimmed, title: trimmed });
    }
  }
  return result;
}

export function CollectionPickerModal({
  visible,
  selectedCollectionIds,
  legacyCollectionNames = [],
  onClose,
  onChangeSelection,
}: {
  visible: boolean;
  selectedCollectionIds: readonly string[];
  legacyCollectionNames?: readonly string[];
  onClose: () => void;
  onChangeSelection: (
    nextCollectionIds: string[],
    nextLegacyNames: string[],
  ) => void | Promise<void>;
}) {
  const theme = getMobileTheme(useColorScheme());
  const { collections, createCollection } = useVault();
  const [query, setQuery] = useState("");
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const inputRef = useRef<ComponentRef<typeof TextInput>>(null);

  useEffect(() => {
    if (!visible) {
      setQuery("");
      setBusyKey(null);
    }
  }, [visible]);

  const selectedIdSet = useMemo(
    () => new Set(selectedCollectionIds),
    [selectedCollectionIds],
  );
  const selectedLegacyLowerSet = useMemo(
    () => new Set(legacyCollectionNames.map((n) => n.trim().toLowerCase())),
    [legacyCollectionNames],
  );

  const allChips = useMemo<PickerChip[]>(() => {
    const chips: PickerChip[] = [];
    const seenLower = new Set<string>();

    // Existing synced collections first
    for (const col of collections) {
      const lower = col.title.trim().toLowerCase();
      if (!lower || seenLower.has(lower)) continue;
      seenLower.add(lower);
      chips.push({
        key: `col:${col.id}`,
        title: col.title.trim(),
        collectionId: col.id,
      });
    }

    // Any legacy string collections assigned on this item
    for (const name of legacyCollectionNames) {
      const trimmed = name.trim();
      const lower = trimmed.toLowerCase();
      if (!trimmed || seenLower.has(lower)) continue;
      seenLower.add(lower);
      chips.push({
        key: `legacy:${lower}`,
        title: trimmed,
        legacyName: trimmed,
      });
    }

    // Default suggestions (Business, Email, Social Media)
    for (const suggestion of DEFAULT_COLLECTION_SUGGESTIONS) {
      const lower = suggestion.toLowerCase();
      if (seenLower.has(lower)) continue;
      seenLower.add(lower);
      chips.push({
        key: `suggest:${lower}`,
        title: suggestion,
      });
    }

    return chips;
  }, [collections, legacyCollectionNames]);

  const filteredChips = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allChips;
    return allChips.filter((chip) => chip.title.toLowerCase().includes(q));
  }, [allChips, query]);

  const trimmedQuery = query.trim();
  const exactMatchExists = useMemo(() => {
    if (!trimmedQuery) return true;
    const lower = trimmedQuery.toLowerCase();
    return allChips.some((chip) => chip.title.toLowerCase() === lower);
  }, [allChips, trimmedQuery]);

  const isChipSelected = (chip: PickerChip): boolean => {
    if (chip.collectionId && selectedIdSet.has(chip.collectionId)) return true;
    if (selectedLegacyLowerSet.has(chip.title.toLowerCase())) return true;
    return false;
  };

  const handleToggleChip = async (chip: PickerChip) => {
    if (busyKey) return;
    setBusyKey(chip.key);
    try {
      const lowerTitle = chip.title.toLowerCase();
      const nextIds = new Set(selectedCollectionIds);
      const nextLegacy = legacyCollectionNames.filter(
        (n) => n.trim().toLowerCase() !== lowerTitle,
      );

      if (isChipSelected(chip)) {
        if (chip.collectionId) {
          nextIds.delete(chip.collectionId);
        }
        await onChangeSelection([...nextIds], nextLegacy);
      } else {
        let targetId = chip.collectionId;
        if (!targetId) {
          const created = await createCollection(chip.title);
          targetId = created.id;
        }
        nextIds.add(targetId);
        await onChangeSelection([...nextIds], nextLegacy);
      }
    } catch (err) {
      Alert.alert(
        "Collection error",
        err instanceof Error ? err.message : "Could not update collection.",
      );
    } finally {
      setBusyKey(null);
    }
  };

  const handleCreateFromQuery = async () => {
    const name = query.trim();
    if (!name || busyKey) return;
    const matching = allChips.find(
      (chip) => chip.title.toLowerCase() === name.toLowerCase(),
    );
    if (matching) {
      setQuery("");
      if (!isChipSelected(matching)) {
        await handleToggleChip(matching);
      }
      return;
    }

    setBusyKey("__create__");
    try {
      const created = await createCollection(name);
      const nextIds = Array.from(new Set([...selectedCollectionIds, created.id]));
      const nextLegacy = legacyCollectionNames.filter(
        (n) => n.trim().toLowerCase() !== name.toLowerCase(),
      );
      setQuery("");
      await onChangeSelection(nextIds, nextLegacy);
    } catch (err) {
      Alert.alert(
        "Could not create collection",
        err instanceof Error ? err.message : "Try another name.",
      );
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <Modal
      visible={visible}
      animationType="slide"
      presentationStyle={Platform.OS === "ios" ? "pageSheet" : "fullScreen"}
      onRequestClose={onClose}
    >
      <SafeAreaView
        edges={["top", "bottom"]}
        style={[styles.safe, { backgroundColor: theme.canvas }]}
      >
        <View style={styles.header}>
          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Close"
            onPress={onClose}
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

          <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
            Add a collection
          </Text>

          <Pressable
            accessibilityRole="button"
            onPress={
              trimmedQuery.length > 0 && !exactMatchExists
                ? () => void handleCreateFromQuery()
                : onClose
            }
            style={styles.rightAction}
          >
            <Text style={[styles.rightActionText, { color: theme.accentBright }]}>
              {trimmedQuery.length > 0 && !exactMatchExists ? "Add" : "Done"}
            </Text>
          </Pressable>
        </View>

        <KeyboardAvoidingView
          behavior={Platform.OS === "ios" ? "padding" : undefined}
          style={styles.flex}
        >
          <ScrollView
            contentContainerStyle={styles.content}
            keyboardShouldPersistTaps="handled"
          >
            <GroupedCard>
              <View style={styles.inputRow}>
                <TextInput
                  ref={inputRef}
                  autoFocus
                  maxLength={128}
                  placeholder="Add a collection"
                  placeholderTextColor={theme.textMuted}
                  returnKeyType="done"
                  selectionColor={theme.accentBright}
                  style={[styles.input, { color: theme.textPrimary }]}
                  value={query}
                  onChangeText={setQuery}
                  onSubmitEditing={() => void handleCreateFromQuery()}
                />
                {query.length > 0 ? (
                  <Pressable
                    accessibilityRole="button"
                    accessibilityLabel="Clear collection name"
                    onPress={() => setQuery("")}
                    style={styles.clearBtn}
                  >
                    <Ionicons
                      name="close-circle"
                      size={18}
                      color={theme.textMuted}
                    />
                  </Pressable>
                ) : null}
              </View>

              {trimmedQuery.length > 0 && !exactMatchExists ? (
                <>
                  <CardDivider />
                  <Pressable
                    accessibilityRole="button"
                    disabled={busyKey !== null}
                    onPress={() => void handleCreateFromQuery()}
                    style={styles.chipRow}
                  >
                    <View
                      style={[
                        styles.pill,
                        {
                          borderColor: theme.accentBright,
                          backgroundColor: theme.accentSoft,
                        },
                      ]}
                    >
                      {busyKey === "__create__" ? (
                        <ActivityIndicator
                          size="small"
                          color={theme.accentBright}
                        />
                      ) : (
                        <Ionicons
                          name="add"
                          size={16}
                          color={theme.accentBright}
                        />
                      )}
                      <Text
                        style={[
                          styles.pillText,
                          { color: theme.accentBright, fontWeight: "600" },
                        ]}
                      >
                        Create "{trimmedQuery}"
                      </Text>
                    </View>
                  </Pressable>
                </>
              ) : null}

              {filteredChips.map((chip) => {
                const selected = isChipSelected(chip);
                const isBusy = busyKey === chip.key;
                return (
                  <View key={chip.key}>
                    <CardDivider />
                    <Pressable
                      accessibilityRole="checkbox"
                      accessibilityState={{ checked: selected }}
                      disabled={busyKey !== null}
                      onPress={() => void handleToggleChip(chip)}
                      style={({ pressed }) => [
                        styles.chipRow,
                        pressed && { opacity: 0.7 },
                      ]}
                    >
                      <View
                        style={[
                          styles.pill,
                          {
                            borderColor: selected
                              ? theme.accentBright
                              : theme.cardBorder,
                            backgroundColor: selected
                              ? theme.accentSoft
                              : theme.dark
                                ? "rgba(255,255,255,0.03)"
                                : "rgba(0,0,0,0.02)",
                          },
                        ]}
                      >
                        {isBusy ? (
                          <ActivityIndicator
                            size="small"
                            color={theme.accentBright}
                          />
                        ) : selected ? (
                          <Ionicons
                            name="checkmark"
                            size={15}
                            color={theme.accentBright}
                          />
                        ) : null}
                        <Text
                          style={[
                            styles.pillText,
                            {
                              color: selected
                                ? theme.accentBright
                                : theme.textPrimary,
                              fontWeight: selected ? "600" : "500",
                            },
                          ]}
                        >
                          {chip.title}
                        </Text>
                      </View>
                    </Pressable>
                  </View>
                );
              })}
            </GroupedCard>
          </ScrollView>
        </KeyboardAvoidingView>
      </SafeAreaView>
    </Modal>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  flex: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 12,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    fontSize: 17,
    fontWeight: "700",
  },
  rightAction: {
    minWidth: 48,
    alignItems: "flex-end",
    paddingVertical: 6,
  },
  rightActionText: {
    fontSize: 16,
    fontWeight: "600",
  },
  content: {
    paddingHorizontal: 16,
    paddingTop: 12,
    paddingBottom: 32,
  },
  inputRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  input: {
    flex: 1,
    fontSize: 17,
    paddingVertical: 2,
  },
  clearBtn: {
    paddingLeft: 8,
  },
  chipRow: {
    paddingHorizontal: 16,
    paddingVertical: 12,
    alignItems: "flex-start",
  },
  pill: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 12,
    borderWidth: 1,
  },
  pillText: {
    fontSize: 16,
  },
});
