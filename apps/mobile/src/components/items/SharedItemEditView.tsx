import { Ionicons } from "@expo/vector-icons";
import { router } from "expo-router";
import { useMemo, useState } from "react";
import {
  Alert,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GroupedCard } from "../GroupedCard";
import { formatSharePermissionLabel } from "../PermissionLevelSheet";
import { safeGoBack } from "../../lib/navigation";
import { useVault, type MobileIncomingShare } from "../../lib/vault-context";
import {
  entryTitle,
  incomingShareToVaultEntry,
  isLoginItem,
} from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

export function SharedItemEditView({ share }: { share: MobileIncomingShare }) {
  const theme = getMobileTheme(useColorScheme());
  const { revokeShareById } = useVault();
  const [deleting, setDeleting] = useState(false);

  const synthetic = useMemo(() => incomingShareToVaultEntry(share), [share]);
  const login = isLoginItem(synthetic.item) ? synthetic.item : null;
  const decrypted = Boolean(share.plaintext);
  const permissionLabel = formatSharePermissionLabel(share.permission);
  const itemName = entryTitle(synthetic.item);
  const usernameVal = login
    ? login.username || login.email || (decrypted ? "This field is empty" : "—")
    : "";
  const hasPassword = Boolean(login?.password);
  const websiteVal = login?.url || "";

  const handleDelete = () => {
    Alert.alert(
      "Delete shared login?",
      "You will lose access to this shared item.",
      [
        { text: "Cancel", style: "cancel" },
        {
          text: "Delete",
          style: "destructive",
          onPress: () => {
            setDeleting(true);
            void revokeShareById(share.shareId)
              .then(() => {
                router.replace("/(tabs)");
              })
              .catch((err) => {
                Alert.alert(
                  "Delete failed",
                  err instanceof Error
                    ? err.message
                    : "Could not remove this shared item.",
                );
              })
              .finally(() => setDeleting(false));
          },
        },
      ],
    );
  };

  return (
    <SafeAreaView
      edges={["top", "bottom"]}
      style={[sharedEditStyles.safe, { backgroundColor: theme.canvas }]}
    >
      <View
        style={[
          sharedEditStyles.header,
          { borderBottomColor: theme.cardBorder },
        ]}
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
          onPress={() => safeGoBack(`/item/share:${share.shareId}`)}
          style={sharedEditStyles.headerBtn}
        >
          <Ionicons name="arrow-back" size={24} color={theme.textPrimary} />
        </Pressable>
        <Text
          style={[sharedEditStyles.headerTitle, { color: theme.textPrimary }]}
        >
          Edit
        </Text>
        <View style={sharedEditStyles.headerBtn}>
          <Ionicons
            name="checkmark"
            size={24}
            color={theme.textMuted}
            style={{ opacity: 0.45 }}
          />
        </View>
      </View>

      <ScrollView
        contentContainerStyle={sharedEditStyles.content}
        showsVerticalScrollIndicator={false}
      >
        {/* Permission notice banner */}
        <View
          style={[
            sharedEditStyles.noticeBanner,
            {
              backgroundColor: theme.dark ? "#262C32" : "#DCE1E6",
            },
          ]}
        >
          <Ionicons
            name="information-circle-outline"
            size={20}
            color={theme.textPrimary}
            style={{ marginTop: 1 }}
          />
          <View style={sharedEditStyles.noticeCol}>
            <Text
              style={[
                sharedEditStyles.noticeTitle,
                { color: theme.textPrimary },
              ]}
            >
              Your permission: &quot;{permissionLabel}&quot;
            </Text>
            <Text
              style={[
                sharedEditStyles.noticeBody,
                { color: theme.textMuted },
              ]}
            >
              You are not allowed to edit this item.
            </Text>
          </View>
        </View>

        {/* Locked read-only field cards */}
        <View
          style={[
            sharedEditStyles.fieldCard,
            {
              backgroundColor: theme.card,
              borderColor: theme.cardBorder,
            },
          ]}
        >
          <Text
            style={[
              sharedEditStyles.fieldLabel,
              { color: theme.textMuted },
            ]}
          >
            Item name
          </Text>
          <View
            style={[
              sharedEditStyles.lockedChip,
              { backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF" },
            ]}
          >
            <Ionicons
              name="lock-closed"
              size={14}
              color={theme.textMuted}
            />
            <Text
              numberOfLines={1}
              style={[
                sharedEditStyles.lockedValue,
                { color: theme.textPrimary },
              ]}
            >
              {itemName}
            </Text>
          </View>
        </View>

        {login ? (
          <>
            <View
              style={[
                sharedEditStyles.fieldCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                },
              ]}
            >
              <Text
                style={[
                  sharedEditStyles.fieldLabel,
                  { color: theme.textMuted },
                ]}
              >
                Username
              </Text>
              <View
                style={[
                  sharedEditStyles.lockedChip,
                  { backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF" },
                ]}
              >
                <Ionicons
                  name="lock-closed"
                  size={14}
                  color={theme.textMuted}
                />
                <Text
                  numberOfLines={1}
                  style={[
                    sharedEditStyles.lockedValue,
                    {
                      color:
                        usernameVal === "This field is empty"
                          ? theme.textMuted
                          : theme.textPrimary,
                    },
                  ]}
                >
                  {usernameVal}
                </Text>
              </View>
            </View>

            <View
              style={[
                sharedEditStyles.fieldCard,
                {
                  backgroundColor: theme.card,
                  borderColor: theme.cardBorder,
                },
              ]}
            >
              <Text
                style={[
                  sharedEditStyles.fieldLabel,
                  { color: theme.textMuted },
                ]}
              >
                Password
              </Text>
              <View
                style={[
                  sharedEditStyles.lockedChip,
                  { backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF" },
                ]}
              >
                <Ionicons
                  name="lock-closed"
                  size={14}
                  color={theme.textMuted}
                />
                <Text
                  style={[
                    sharedEditStyles.lockedValue,
                    {
                      color:
                        hasPassword || !decrypted
                          ? theme.textPrimary
                          : theme.textMuted,
                    },
                  ]}
                >
                  {hasPassword || !decrypted
                    ? "••••••••••"
                    : "This field is empty"}
                </Text>
              </View>
            </View>

            {websiteVal ? (
              <View
                style={[
                  sharedEditStyles.fieldCard,
                  {
                    backgroundColor: theme.card,
                    borderColor: theme.cardBorder,
                  },
                ]}
              >
                <Text
                  style={[
                    sharedEditStyles.fieldLabel,
                    { color: theme.textMuted },
                  ]}
                >
                  Website
                </Text>
                <View
                  style={[
                    sharedEditStyles.lockedChip,
                    {
                      backgroundColor: theme.dark ? "#2A3036" : "#E8ECEF",
                    },
                  ]}
                >
                  <Ionicons
                    name="lock-closed"
                    size={14}
                    color={theme.textMuted}
                  />
                  <Text
                    numberOfLines={1}
                    style={[
                      sharedEditStyles.lockedValue,
                      { color: theme.textPrimary },
                    ]}
                  >
                    {websiteVal}
                  </Text>
                </View>
              </View>
            ) : null}
          </>
        ) : null}

        <GroupedCard label="Organization">
          <View style={sharedEditStyles.orgRow}>
            <View style={sharedEditStyles.noticeCol}>
              <Text
                style={[
                  sharedEditStyles.fieldLabel,
                  { color: theme.textMuted },
                ]}
              >
                Collections
              </Text>
              <Text
                style={[
                  sharedEditStyles.orgValue,
                  { color: theme.textPrimary },
                ]}
              >
                Add a collection
              </Text>
            </View>
            <Ionicons
              name="arrow-forward"
              size={20}
              color={theme.textPrimary}
            />
          </View>
        </GroupedCard>

        <View style={sharedEditStyles.deleteWrap}>
          <Pressable
            accessibilityRole="button"
            disabled={deleting}
            onPress={handleDelete}
            style={({ pressed }) => [
              sharedEditStyles.deleteBtn,
              { opacity: deleting ? 0.6 : pressed ? 0.85 : 1 },
            ]}
          >
            <Text style={sharedEditStyles.deleteBtnText}>
              {login ? "DELETE LOGIN" : "DELETE ITEM"}
            </Text>
          </Pressable>
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}

const sharedEditStyles = StyleSheet.create({
  safe: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 14,
    paddingVertical: 12,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  headerBtn: {
    width: 36,
    height: 36,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    flex: 1,
    fontSize: 20,
    fontWeight: "600",
    marginLeft: 12,
  },
  content: {
    paddingHorizontal: 16,
    paddingTop: 16,
    paddingBottom: 40,
    gap: 12,
  },
  noticeBanner: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 10,
    borderRadius: 12,
    paddingHorizontal: 14,
    paddingVertical: 14,
    marginBottom: 4,
  },
  noticeCol: { flex: 1 },
  noticeTitle: { fontSize: 15, fontWeight: "600", marginBottom: 4 },
  noticeBody: { fontSize: 14, lineHeight: 20 },
  fieldCard: {
    borderRadius: 12,
    borderWidth: StyleSheet.hairlineWidth,
    paddingHorizontal: 14,
    paddingVertical: 12,
    gap: 6,
  },
  fieldLabel: { fontSize: 13, fontWeight: "400" },
  lockedChip: {
    flexDirection: "row",
    alignItems: "center",
    alignSelf: "flex-start",
    maxWidth: "100%",
    gap: 6,
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 6,
  },
  lockedValue: { fontSize: 16, fontWeight: "400", flexShrink: 1 },
  orgRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  orgValue: { fontSize: 17, fontWeight: "400", marginTop: 2 },
  deleteWrap: {
    flexDirection: "row",
    justifyContent: "flex-end",
    marginTop: 12,
  },
  deleteBtn: {
    backgroundColor: "#D32F3F",
    paddingHorizontal: 20,
    paddingVertical: 13,
    borderRadius: 8,
  },
  deleteBtnText: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "700",
    letterSpacing: 0.4,
  },
});
