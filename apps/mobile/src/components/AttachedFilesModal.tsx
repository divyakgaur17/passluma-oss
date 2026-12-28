import { Ionicons } from "@expo/vector-icons";
import {
  sanitizeAttachmentFileName,
  type VaultAttachmentRefV1,
} from "@passluma/crypto";
import { useState } from "react";
import {
  ActivityIndicator,
  Alert,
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
import {
  formatAttachmentSize,
  formatAttachmentUploadDate,
} from "../lib/attachments";
import { getMobileTheme } from "../theme/tokens";
import { AnimatedDialogOverlay } from "./AnimatedDialogOverlay";
import {
  GlassPopoverMenu,
  type GlassPopoverMenuItem,
  type PopoverAnchor,
} from "./GlassPopoverMenu";
import { GlassSurface } from "./GlassSurface";
import { CardDivider, GroupedCard } from "./GroupedCard";

export type AttachSourceChoice = "camera" | "scan" | "photo" | "file";

/**
 * 4-option Apple Liquid Glass attachment picker:
 * Take a photo / Scan documents / Choose a photo / Choose a file.
 */
export function AttachFileActionSheet({
  visible,
  anchor,
  align = "center",
  inlineOverlay = false,
  onClose,
  onSelect,
}: {
  visible: boolean;
  anchor?: PopoverAnchor | null;
  align?: "right" | "left" | "center";
  inlineOverlay?: boolean;
  onClose: () => void;
  onSelect: (choice: AttachSourceChoice) => void;
}) {
  const items: GlassPopoverMenuItem[] = [
    {
      key: "camera",
      label: "Take a photo",
      icon: "camera-outline",
      onPress: () => onSelect("camera"),
    },
    {
      key: "scan",
      label: "Scan documents",
      icon: "scan-outline",
      onPress: () => onSelect("scan"),
    },
    {
      key: "photo",
      label: "Choose a photo",
      icon: "image-outline",
      onPress: () => onSelect("photo"),
    },
    {
      key: "file",
      label: "Choose a file",
      icon: "document-outline",
      onPress: () => onSelect("file"),
    },
  ];

  return (
    <GlassPopoverMenu
      visible={visible}
      items={items}
      anchor={anchor}
      align={align}
      width={256}
      inlineOverlay={inlineOverlay}
      onClose={onClose}
    />
  );
}

/**
 * "Attached files" detail modal:
 * - Header: `<` back, `Attached files` title, `+` add button
 * - GroupedCard listing files with icon tile, filename + synced badge, upload date, size, and `...` button
 * - Apple Liquid Glass anchored popover menu for Open / Rename / Delete
 */
export function AttachedFilesModal({
  visible,
  attachments,
  busy,
  onClose,
  onRequestAttach,
  onOpenAttachment,
  onRenameAttachment,
  onDeleteAttachment,
}: {
  visible: boolean;
  attachments: readonly VaultAttachmentRefV1[];
  busy: boolean;
  onClose: () => void;
  onRequestAttach: (choice: AttachSourceChoice) => void;
  onOpenAttachment: (att: VaultAttachmentRefV1) => Promise<void>;
  onRenameAttachment: (att: VaultAttachmentRefV1, nextName: string) => Promise<void>;
  onDeleteAttachment: (att: VaultAttachmentRefV1) => Promise<void>;
}) {
  const theme = getMobileTheme(useColorScheme());
  const [attachSheetAnchor, setAttachSheetAnchor] =
    useState<PopoverAnchor | null>(null);
  const [attachSheetVisible, setAttachSheetVisible] = useState(false);
  const [menuTarget, setMenuTarget] = useState<{
    att: VaultAttachmentRefV1;
    anchor: PopoverAnchor;
  } | null>(null);
  const [renameTarget, setRenameTarget] = useState<VaultAttachmentRefV1 | null>(
    null,
  );
  const [renameDraft, setRenameDraft] = useState("");
  const [workingId, setWorkingId] = useState<string | null>(null);

  const handleOpen = async (att: VaultAttachmentRefV1) => {
    setWorkingId(att.attachmentId);
    try {
      await onOpenAttachment(att);
    } catch (err) {
      Alert.alert(
        "Download failed",
        err instanceof Error ? err.message : "Could not open file.",
      );
    } finally {
      setWorkingId(null);
    }
  };

  const handleConfirmDelete = (att: VaultAttachmentRefV1) => {
    const safeName = sanitizeAttachmentFileName(att.fileName);
    Alert.alert(
      "Delete file?",
      `Remove "${safeName}" from this secure note?`,
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: () => {
            setWorkingId(att.attachmentId);
            void onDeleteAttachment(att)
              .catch((err) =>
                Alert.alert(
                  "Delete failed",
                  err instanceof Error ? err.message : "Could not delete file.",
                ),
              )
              .finally(() => setWorkingId(null));
          },
        },
      ],
    );
  };

  const handleStartRename = (att: VaultAttachmentRefV1) => {
    setRenameDraft(sanitizeAttachmentFileName(att.fileName));
    setRenameTarget(att);
  };

  const handleSaveRename = async () => {
    if (!renameTarget) return;
    const trimmed = renameDraft.trim();
    if (!trimmed) return;
    const target = renameTarget;
    setRenameTarget(null);
    setWorkingId(target.attachmentId);
    try {
      await onRenameAttachment(target, trimmed);
    } catch (err) {
      Alert.alert(
        "Rename failed",
        err instanceof Error ? err.message : "Could not rename file.",
      );
    } finally {
      setWorkingId(null);
    }
  };

  const fileMenuItems: GlassPopoverMenuItem[] = menuTarget
    ? [
        {
          key: "open",
          label: "Open",
          icon: "eye-outline",
          onPress: () => void handleOpen(menuTarget.att),
        },
        {
          key: "rename",
          label: "Rename",
          icon: "pencil-outline",
          onPress: () => handleStartRename(menuTarget.att),
        },
        {
          key: "delete",
          label: "Delete",
          icon: "trash-outline",
          destructive: true,
          onPress: () => handleConfirmDelete(menuTarget.att),
        },
      ]
    : [];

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
            accessibilityLabel="Back"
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
              <Ionicons
                name="chevron-back"
                size={22}
                color={theme.textPrimary}
              />
            </GlassSurface>
          </Pressable>

          <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
            Attached files
          </Text>

          <Pressable
            accessibilityRole="button"
            accessibilityLabel="Attach file"
            disabled={busy}
            onPress={(e) => {
              setAttachSheetAnchor({
                x: e.nativeEvent.pageX,
                y: e.nativeEvent.pageY,
              });
              setAttachSheetVisible(true);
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
              {busy ? (
                <ActivityIndicator size="small" color={theme.accentBright} />
              ) : (
                <Ionicons name="add" size={24} color={theme.textPrimary} />
              )}
            </GlassSurface>
          </Pressable>
        </View>

        <ScrollView contentContainerStyle={styles.content}>
          {attachments.length === 0 ? (
            <View style={styles.emptyWrap}>
              <View
                style={[
                  styles.emptyIconTile,
                  { backgroundColor: theme.dark ? "#262B31" : "#E6ECEF" },
                ]}
              >
                <Ionicons
                  name="attach-outline"
                  size={28}
                  color={theme.textPrimary}
                />
              </View>
              <Text style={[styles.emptyTitle, { color: theme.textPrimary }]}>
                No files attached
              </Text>
              <Text style={[styles.emptySub, { color: theme.textMuted }]}>
                Tap + to attach an encrypted photo, document scan, or file.
              </Text>
            </View>
          ) : (
            <GroupedCard>
              {attachments.map((att, idx) => {
                const safeName = sanitizeAttachmentFileName(att.fileName);
                const isWorking = workingId === att.attachmentId;
                return (
                  <View key={att.attachmentId}>
                    {idx > 0 ? <CardDivider /> : null}
                    <Pressable
                      accessibilityRole="button"
                      disabled={isWorking || busy}
                      onPress={() => void handleOpen(att)}
                      style={({ pressed }) => [
                        styles.fileRow,
                        pressed && { opacity: 0.72 },
                      ]}
                    >
                      <View
                        style={[
                          styles.fileIconTile,
                          {
                            backgroundColor: theme.dark ? "#2A3036" : "#E8EEF2",
                          },
                        ]}
                      >
                        <Ionicons
                          name="attach"
                          size={20}
                          color={theme.textPrimary}
                        />
                      </View>
                      <View style={styles.fileCol}>
                        <View style={styles.fileNameRow}>
                          <Text
                            numberOfLines={1}
                            style={[
                              styles.fileName,
                              { color: theme.textPrimary },
                            ]}
                          >
                            {safeName}
                          </Text>
                          <Ionicons
                            name="checkmark-circle-outline"
                            size={14}
                            color={theme.textMuted}
                          />
                        </View>
                        <Text
                          style={[styles.fileMeta, { color: theme.textMuted }]}
                        >
                          {formatAttachmentUploadDate(att.createdAt)}
                        </Text>
                        <Text
                          style={[styles.fileMeta, { color: theme.textMuted }]}
                        >
                          {formatAttachmentSize(att.sizeBytes)}
                        </Text>
                      </View>
                      {isWorking ? (
                        <ActivityIndicator
                          size="small"
                          color={theme.accentBright}
                        />
                      ) : (
                        <Pressable
                          accessibilityRole="button"
                          accessibilityLabel={`Actions for ${safeName}`}
                          hitSlop={10}
                          onPress={(e) =>
                            setMenuTarget({
                              att,
                              anchor: {
                                x: e.nativeEvent.pageX,
                                y: e.nativeEvent.pageY,
                              },
                            })
                          }
                          style={styles.moreBtn}
                        >
                          <Ionicons
                            name="ellipsis-horizontal"
                            size={20}
                            color={theme.accentBright}
                          />
                        </Pressable>
                      )}
                    </Pressable>
                  </View>
                );
              })}
            </GroupedCard>
          )}
        </ScrollView>

        <AttachFileActionSheet
          visible={attachSheetVisible}
          anchor={attachSheetAnchor}
          align="right"
          inlineOverlay
          onClose={() => setAttachSheetVisible(false)}
          onSelect={(choice) => {
            setAttachSheetVisible(false);
            if (choice === "camera" || choice === "scan") {
              onClose();
              setTimeout(() => onRequestAttach(choice), 280);
            } else {
              onRequestAttach(choice);
            }
          }}
        />

        <GlassPopoverMenu
          visible={menuTarget !== null}
          items={fileMenuItems}
          anchor={menuTarget?.anchor}
          align="right"
          width={220}
          inlineOverlay
          onClose={() => setMenuTarget(null)}
        />

        <AnimatedDialogOverlay
          visible={renameTarget !== null}
          inlineOverlay
          onClose={() => setRenameTarget(null)}
        >
          <View
            style={[
              styles.renameCard,
              {
                backgroundColor: theme.card,
                borderColor: theme.cardBorder,
              },
            ]}
          >
            <Text style={[styles.renameTitle, { color: theme.textPrimary }]}>
              Rename file
            </Text>
            <TextInput
              autoFocus
              value={renameDraft}
              onChangeText={setRenameDraft}
              placeholder="File name"
              placeholderTextColor={theme.textMuted}
              style={[
                styles.renameInput,
                {
                  color: theme.textPrimary,
                  borderColor: theme.accentPrimary,
                  backgroundColor: theme.canvas,
                },
              ]}
            />
            <View style={styles.renameActions}>
              <Pressable
                accessibilityRole="button"
                onPress={() => setRenameTarget(null)}
                style={styles.renameCancel}
              >
                <Text style={{ color: theme.textMuted, fontWeight: "600" }}>
                  Cancel
                </Text>
              </Pressable>
              <Pressable
                accessibilityRole="button"
                disabled={!renameDraft.trim()}
                onPress={() => void handleSaveRename()}
                style={[
                  styles.renameSave,
                  {
                    backgroundColor: theme.accentPrimary,
                    opacity: renameDraft.trim() ? 1 : 0.5,
                  },
                ]}
              >
                <Text style={{ color: "#FFFFFF", fontWeight: "600" }}>Save</Text>
              </Pressable>
            </View>
          </View>
        </AnimatedDialogOverlay>
      </SafeAreaView>
    </Modal>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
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
    fontWeight: "600",
  },
  content: {
    paddingHorizontal: 16,
    paddingTop: 8,
    paddingBottom: 40,
  },
  emptyWrap: {
    alignItems: "center",
    paddingVertical: 72,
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
    fontSize: 20,
    fontWeight: "600",
    marginBottom: 8,
  },
  emptySub: {
    fontSize: 15,
    textAlign: "center",
    lineHeight: 22,
  },
  fileRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
    gap: 14,
  },
  fileIconTile: {
    width: 40,
    height: 40,
    borderRadius: 11,
    alignItems: "center",
    justifyContent: "center",
  },
  fileCol: {
    flex: 1,
    gap: 2,
  },
  fileNameRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 6,
  },
  fileName: {
    fontSize: 16,
    fontWeight: "500",
    flexShrink: 1,
  },
  fileMeta: {
    fontSize: 13,
    lineHeight: 18,
  },
  moreBtn: {
    padding: 6,
  },
  renameCard: {
    width: "100%",
    borderRadius: 22,
    borderWidth: StyleSheet.hairlineWidth,
    padding: 20,
    gap: 14,
  },
  renameTitle: {
    fontSize: 17,
    fontWeight: "700",
  },
  renameInput: {
    borderWidth: 1,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 11,
    fontSize: 16,
  },
  renameActions: {
    flexDirection: "row",
    justifyContent: "flex-end",
    gap: 10,
  },
  renameCancel: {
    paddingHorizontal: 14,
    paddingVertical: 10,
  },
  renameSave: {
    paddingHorizontal: 18,
    paddingVertical: 10,
    borderRadius: 10,
  },
});
