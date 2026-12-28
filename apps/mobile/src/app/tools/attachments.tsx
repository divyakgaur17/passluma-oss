import { Ionicons } from "@expo/vector-icons";
import {
  DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES,
  MAX_ATTACHMENT_PLAINTEXT_BYTES,
  sanitizeAttachmentFileName,
  type VaultAttachmentRefV1,
} from "@passluma/crypto";
import { router } from "expo-router";
import { useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { ScreenHeader } from "../../components/ScreenHeader";
import { pickPhoneFileForAttachment } from "../../lib/attachments";
import { useVault } from "../../lib/vault-context";
import { entryTitle } from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export default function AttachmentsScreen() {
  const theme = getMobileTheme(useColorScheme());
  const {
    apiClient,
    entries,
    uploadAttachment,
    downloadAndPreviewAttachment,
    deleteItemAttachment,
  } = useVault();
  const [selectedItemId, setSelectedItemId] = useState<string | null>(null);
  const [busyMessage, setBusyMessage] = useState<string | null>(null);
  const [serverQuota, setServerQuota] = useState<{
    usedBytes: number;
    quotaBytes: number;
  } | null>(null);

  const activeEntries = useMemo(
    () => entries.filter((e) => !e.item.trashedAt).slice(0, 25),
    [entries],
  );

  useEffect(() => {
    if (!selectedItemId && activeEntries.length > 0) {
      setSelectedItemId(activeEntries[0].id);
    }
  }, [activeEntries, selectedItemId]);

  useEffect(() => {
    if (!apiClient) return;
    let active = true;
    void apiClient
      .getAttachmentQuota()
      .then((q) => {
        if (active) setServerQuota({ usedBytes: q.usedBytes, quotaBytes: q.quotaBytes });
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [apiClient, entries]);

  const { rows, localUsedBytes } = useMemo(() => {
    const list: { itemId: string; itemTitle: string; ref: VaultAttachmentRefV1 }[] =
      [];
    let total = 0;
    for (const entry of entries) {
      if (entry.item.trashedAt) continue;
      for (const ref of entry.item.attachments ?? []) {
        list.push({ itemId: entry.id, itemTitle: entryTitle(entry.item), ref });
        total += ref.sizeBytes;
      }
    }
    return { rows: list, localUsedBytes: total };
  }, [entries]);

  const usedBytes = serverQuota?.usedBytes ?? localUsedBytes;
  const quotaBytes = serverQuota?.quotaBytes ?? DEFAULT_VAULT_ATTACHMENT_QUOTA_BYTES;
  const pct = Math.min(100, Math.round((usedBytes / Math.max(1, quotaBytes)) * 100));

  const handleUploadFromPhone = async () => {
    if (!selectedItemId) {
      Alert.alert("Select an item", "Add a vault item first before attaching files.");
      return;
    }
    try {
      const picked = await pickPhoneFileForAttachment();
      if (!picked) return;
      setBusyMessage(`Encrypting & uploading ${picked.fileName}...`);
      try {
        await uploadAttachment(selectedItemId, picked);
        Alert.alert(
          "Uploaded",
          `${picked.fileName} was encrypted on your phone and attached.`,
        );
      } finally {
        picked.bytes.fill(0);
      }
    } catch (err) {
      Alert.alert(
        "Upload failed",
        err instanceof Error ? err.message : "Could not upload encrypted file.",
      );
    } finally {
      setBusyMessage(null);
    }
  };

  const handleDownload = async (ref: VaultAttachmentRefV1) => {
    setBusyMessage(`Downloading & decrypting ${ref.fileName}...`);
    try {
      await downloadAndPreviewAttachment(ref);
    } catch (err) {
      Alert.alert(
        "Download failed",
        err instanceof Error ? err.message : "Could not open encrypted file.",
      );
    } finally {
      setBusyMessage(null);
    }
  };

  const handleDelete = (itemId: string, ref: VaultAttachmentRefV1) => {
    Alert.alert(
      "Delete encrypted file?",
      `Remove ${sanitizeAttachmentFileName(ref.fileName)} from your vault and cloud storage?`,
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: () => {
            setBusyMessage(`Deleting ${ref.fileName}...`);
            void deleteItemAttachment(itemId, ref.attachmentId)
              .catch((err) =>
                Alert.alert(
                  "Delete failed",
                  err instanceof Error ? err.message : "Could not delete file.",
                ),
              )
              .finally(() => setBusyMessage(null));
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
      <ScreenHeader title="Encrypted files" />
      <ScrollView contentContainerStyle={styles.content}>
        <GroupedCard label="Storage quota (client-encrypted S3)">
          <View style={styles.quotaBox}>
            <Text style={[styles.quotaText, { color: theme.textPrimary }]}>
              {formatBytes(usedBytes)} of {formatBytes(quotaBytes)} used ({pct}%)
            </Text>
            <View style={styles.track}>
              <View
                style={[
                  styles.fill,
                  { width: `${pct}%`, backgroundColor: theme.accentPrimary },
                ]}
              />
            </View>
            <Text style={[styles.quotaSub, { color: theme.textMuted }]}>
              Max {formatBytes(MAX_ATTACHMENT_PLAINTEXT_BYTES)} per file. Encrypted
              with AES-256-GCM on your phone before upload; temp previews purge on lock.
            </Text>
          </View>
        </GroupedCard>

        <GroupedCard label="Upload from phone">
          {activeEntries.length === 0 ? (
            <View style={styles.quotaBox}>
              <Text style={{ color: theme.textMuted, fontSize: 14 }}>
                Create a vault item first to attach encrypted files.
              </Text>
            </View>
          ) : (
            <>
              <ScrollView
                horizontal
                showsHorizontalScrollIndicator={false}
                contentContainerStyle={styles.itemPicker}
              >
                {activeEntries.map((entry) => {
                  const selected = entry.id === selectedItemId;
                  return (
                    <Pressable
                      key={entry.id}
                      onPress={() => setSelectedItemId(entry.id)}
                      style={[
                        styles.itemChip,
                        selected && {
                          borderColor: theme.accentBright,
                          borderWidth: 1.5,
                        },
                      ]}
                    >
                      <Text
                        numberOfLines={1}
                        style={{ color: theme.textPrimary, fontSize: 13, maxWidth: 160 }}
                      >
                        {entryTitle(entry.item)}
                      </Text>
                    </Pressable>
                  );
                })}
              </ScrollView>
              <CardDivider />
              <Pressable
                accessibilityRole="button"
                disabled={busyMessage !== null}
                onPress={() => void handleUploadFromPhone()}
                style={styles.uploadBtn}
              >
                {busyMessage ? (
                  <View style={styles.busyRow}>
                    <ActivityIndicator size="small" color={theme.accentBright} />
                    <Text style={{ color: theme.accentBright, fontWeight: "600" }}>
                      {busyMessage}
                    </Text>
                  </View>
                ) : (
                  <View style={styles.busyRow}>
                    <Ionicons
                      name="cloud-upload-outline"
                      size={20}
                      color={theme.accentBright}
                    />
                    <Text style={{ color: theme.accentBright, fontWeight: "700" }}>
                      Choose file from phone
                    </Text>
                  </View>
                )}
              </Pressable>
            </>
          )}
        </GroupedCard>

        <GroupedCard label={`${rows.length} encrypted attachments`}>
          {rows.length === 0 ? (
            <View style={styles.empty}>
              <Ionicons
                name="document-lock-outline"
                size={28}
                color={theme.textMuted}
              />
              <Text style={{ color: theme.textMuted, fontSize: 14 }}>
                No encrypted attachments in your vault
              </Text>
            </View>
          ) : (
            rows.map(({ itemId, itemTitle, ref }, idx) => (
              <View key={`${itemId}-${ref.attachmentId}`}>
                {idx > 0 ? <CardDivider /> : null}
                <Pressable
                  accessibilityRole="button"
                  disabled={busyMessage !== null}
                  onPress={() =>
                    Alert.alert(
                      sanitizeAttachmentFileName(ref.fileName),
                      `Attached to ${itemTitle} (${formatBytes(ref.sizeBytes)}).`,
                      [
                        { text: "Cancel", style: "cancel" },
                        {
                          text: "Download & open",
                          onPress: () => void handleDownload(ref),
                        },
                        {
                          text: "Open item",
                          onPress: () => router.push(`/item/${itemId}`),
                        },
                        {
                          text: "Delete",
                          style: "destructive",
                          onPress: () => handleDelete(itemId, ref),
                        },
                      ],
                    )
                  }
                  style={styles.row}
                >
                  <Ionicons
                    name="document-attach-outline"
                    size={22}
                    color={theme.accentBright}
                  />
                  <View style={styles.col}>
                    <Text
                      numberOfLines={1}
                      style={[styles.name, { color: theme.textPrimary }]}
                    >
                      {sanitizeAttachmentFileName(ref.fileName)}
                    </Text>
                    <Text style={[styles.sub, { color: theme.textMuted }]}>
                      {itemTitle} · {formatBytes(ref.sizeBytes)}
                    </Text>
                  </View>
                  <Ionicons
                    name="download-outline"
                    size={20}
                    color={theme.accentBright}
                  />
                </Pressable>
              </View>
            ))
          )}
        </GroupedCard>
      </ScrollView>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  content: { paddingHorizontal: 16, paddingBottom: 40 },
  quotaBox: { padding: 16, gap: 10 },
  quotaText: { fontSize: 15, fontWeight: "600" },
  track: {
    height: 6,
    borderRadius: 3,
    backgroundColor: "#2B3137",
    overflow: "hidden",
  },
  fill: { height: 6, borderRadius: 3 },
  quotaSub: { fontSize: 12, lineHeight: 17 },
  itemPicker: { paddingHorizontal: 14, paddingVertical: 12, gap: 8 },
  itemChip: {
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 999,
    backgroundColor: "#2B3137",
  },
  uploadBtn: { padding: 16, alignItems: "center" },
  busyRow: { flexDirection: "row", alignItems: "center", gap: 8 },
  empty: { padding: 28, alignItems: "center", gap: 8 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    padding: 14,
    gap: 12,
  },
  col: { flex: 1 },
  name: { fontSize: 15, fontWeight: "600" },
  sub: { fontSize: 12, marginTop: 2 },
});
