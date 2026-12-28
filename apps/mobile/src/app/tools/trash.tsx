import { Ionicons } from "@expo/vector-icons";
import { useMemo } from "react";
import {
  Alert,
  FlatList,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { VaultItemIcon } from "../../components/VaultItemIcon";
import { useVault } from "../../lib/vault-context";
import { entryTitle } from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

export default function TrashScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { entries, restoreEntry, permanentlyDeleteEntry } = useVault();
  const trashed = useMemo(
    () => entries.filter((e) => Boolean(e.item.trashedAt)),
    [entries],
  );

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <ScreenHeader title="Trash" />

      {trashed.length === 0 ? (
        <View style={styles.content}>
          <GroupedCard>
            <View style={styles.emptyBox}>
              <Ionicons
                name="trash-outline"
                size={28}
                color={theme.textMuted}
              />
              <Text style={[styles.emptyText, { color: theme.textMuted }]}>
                Trash is empty
              </Text>
            </View>
          </GroupedCard>
        </View>
      ) : (
        <FlatList
          data={trashed}
          keyExtractor={(entry) => entry.id}
          contentContainerStyle={styles.content}
          initialNumToRender={18}
          maxToRenderPerBatch={18}
          windowSize={7}
          removeClippedSubviews
          ListHeaderComponent={
            <Text style={[styles.sectionLabel, { color: theme.textMuted }]}>
              {`${trashed.length} deleted items`}
            </Text>
          }
          renderItem={({ item: entry, index: idx }) => {
            const isFirst = idx === 0;
            const isLast = idx === trashed.length - 1;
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
                {idx > 0 ? <CardDivider insetLeft={70} /> : null}
                <View style={styles.row}>
                  <VaultItemIcon item={entry.item} size="sm" />
                  <Text
                    numberOfLines={1}
                    style={[styles.rowTitle, { color: theme.textPrimary }]}
                  >
                    {entryTitle(entry.item)}
                  </Text>
                  <Pressable
                    accessibilityRole="button"
                    onPress={() => restoreEntry(entry.id)}
                    style={styles.action}
                  >
                    <Text
                      style={{
                        color: theme.accentBright,
                        fontSize: 15,
                        fontWeight: "500",
                      }}
                    >
                      Restore
                    </Text>
                  </Pressable>
                  <Pressable
                    accessibilityRole="button"
                    onPress={() =>
                      Alert.alert(
                        "Delete permanently?",
                        "This cannot be undone.",
                        [
                          { text: "Cancel", style: "cancel" },
                          {
                            text: "Delete",
                            style: "destructive",
                            onPress: () => permanentlyDeleteEntry(entry.id),
                          },
                        ],
                      )
                    }
                    style={styles.action}
                  >
                    <Ionicons
                      name="trash-outline"
                      size={18}
                      color={theme.danger}
                    />
                  </Pressable>
                </View>
              </View>
            );
          }}
        />
      )}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 44 },
  sectionLabel: {
    fontSize: 13,
    fontWeight: "600",
    textTransform: "uppercase",
    letterSpacing: 0.5,
    marginBottom: 8,
    marginLeft: 4,
  },
  emptyBox: { padding: 32, alignItems: "center", gap: 10 },
  emptyText: { fontSize: 16, fontWeight: "400" },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 13,
    gap: 12,
  },
  rowTitle: { flex: 1, fontSize: 17, fontWeight: "400" },
  action: { paddingHorizontal: 6, paddingVertical: 4 },
});
