import { Ionicons } from "@expo/vector-icons";
import type { SharePermission } from "@passluma/crypto";
import {
  ActivityIndicator,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { getMobileTheme } from "../theme/tokens";
import { GlassSurface } from "./GlassSurface";
import { CardDivider, GroupedCard } from "./GroupedCard";

export type SharePermissionTier =
  | "full_access"
  | "can_edit"
  | "can_view"
  | "can_autofill";

export type ShareCapabilityKey =
  | "AUTOFILL"
  | "REVEAL"
  | "COPY"
  | "EDIT"
  | "SHARE";

export type PermissionMeta = {
  id: SharePermissionTier;
  title: string;
  description: string;
  protocolPermission: SharePermission;
  loginCapabilities: ShareCapabilityKey[];
  noteCapabilities: ShareCapabilityKey[];
};

export const PERMISSION_TIERS: readonly PermissionMeta[] = [
  {
    id: "full_access",
    title: "Full access",
    description:
      "People can manage sharing, including revoking your access to the selected items.",
    protocolPermission: "full",
    loginCapabilities: ["AUTOFILL", "REVEAL", "COPY", "EDIT", "SHARE"],
    noteCapabilities: ["REVEAL", "COPY", "EDIT", "SHARE"],
  },
  {
    id: "can_edit",
    title: "Can edit",
    description: "People can edit but not share the selected items.",
    protocolPermission: "edit",
    loginCapabilities: ["AUTOFILL", "REVEAL", "COPY", "EDIT"],
    noteCapabilities: ["REVEAL", "COPY", "EDIT"],
  },
  {
    id: "can_view",
    title: "Can view",
    description:
      "People can see the password of a shared login. Secrets and Secure Notes are always viewable.",
    protocolPermission: "read",
    loginCapabilities: ["AUTOFILL", "REVEAL", "COPY"],
    noteCapabilities: ["REVEAL", "COPY"],
  },
  {
    id: "can_autofill",
    title: "Can autofill",
    description:
      "Only applies to logins. People can autofill a shared login without showing the password in plain text. Other item types will be set to Can view permissions.",
    protocolPermission: "autofill",
    loginCapabilities: ["AUTOFILL"],
    noteCapabilities: ["REVEAL", "COPY"],
  },
] as const;

export const ALL_SHARE_CAPABILITIES: readonly ShareCapabilityKey[] = [
  "AUTOFILL",
  "REVEAL",
  "COPY",
  "EDIT",
  "SHARE",
];

export function defaultTierForPermission(
  permission: SharePermission,
): SharePermissionTier {
  if (permission === "full") return "full_access";
  if (permission === "edit") return "can_edit";
  if (permission === "autofill") return "can_autofill";
  return "can_view";
}

export function formatSharePermissionLabel(
  permission: SharePermission,
): string {
  const tier = defaultTierForPermission(permission);
  return PERMISSION_TIERS.find((t) => t.id === tier)?.title ?? "Can view";
}

export function capabilitiesForPermission(
  permission: SharePermission,
  isLogin: boolean,
): Set<ShareCapabilityKey> {
  const tier = defaultTierForPermission(permission);
  const meta =
    PERMISSION_TIERS.find((t) => t.id === tier) ?? PERMISSION_TIERS[2];
  return new Set<ShareCapabilityKey>(
    isLogin ? meta.loginCapabilities : meta.noteCapabilities,
  );
}

export function protocolPermissionForTier(
  tier: SharePermissionTier,
): SharePermission {
  return (
    PERMISSION_TIERS.find((t) => t.id === tier)?.protocolPermission ?? "read"
  );
}

export function PermissionLevelView({
  selectedTier,
  onSelectTier,
  isLogin,
  leadingIcon = "close",
  onLeadingPress,
  onConfirm,
  submitting = false,
}: {
  selectedTier: SharePermissionTier;
  onSelectTier: (tier: SharePermissionTier) => void;
  isLogin: boolean;
  leadingIcon?: "close" | "back";
  onLeadingPress: () => void;
  onConfirm: () => void;
  submitting?: boolean;
}) {
  const theme = getMobileTheme(useColorScheme());
  const selectedMeta =
    PERMISSION_TIERS.find((t) => t.id === selectedTier) ?? PERMISSION_TIERS[2];
  const activeCapabilities = new Set<ShareCapabilityKey>(
    isLogin ? selectedMeta.loginCapabilities : selectedMeta.noteCapabilities,
  );

  return (
    <View style={[styles.container, { backgroundColor: theme.canvas }]}>
      <View style={[styles.header, { borderBottomColor: theme.cardBorder }]}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={leadingIcon === "close" ? "Close" : "Back"}
          onPress={onLeadingPress}
        >
          <GlassSurface
            interactive
            style={styles.circleBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: StyleSheet.hairlineWidth,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons
              name={leadingIcon === "close" ? "close" : "chevron-back"}
              size={22}
              color={theme.textPrimary}
            />
          </GlassSurface>
        </Pressable>

        <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
          Select permission level
        </Text>

        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Confirm permission level"
          disabled={submitting}
          onPress={onConfirm}
          style={({ pressed }) => [
            styles.confirmCircleBtn,
            {
              backgroundColor: theme.accentPrimary,
              opacity: submitting ? 0.65 : pressed ? 0.85 : 1,
            },
          ]}
        >
          {submitting ? (
            <ActivityIndicator size="small" color="#FFFFFF" />
          ) : (
            <Ionicons name="checkmark" size={24} color="#FFFFFF" />
          )}
        </Pressable>
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
      >
        <GroupedCard>
          {PERMISSION_TIERS.map((tier, idx) => {
            const selected = selectedTier === tier.id;
            return (
              <View key={tier.id}>
                {idx > 0 ? <CardDivider insetLeft={56} /> : null}
                <Pressable
                  accessibilityRole="radio"
                  accessibilityState={{ selected }}
                  onPress={() => onSelectTier(tier.id)}
                  style={({ pressed }) => [
                    styles.permRow,
                    pressed && { opacity: 0.78 },
                  ]}
                >
                  <View style={styles.permCheckSlot}>
                    {selected ? (
                      <Ionicons
                        name="checkmark"
                        size={22}
                        color={theme.accentBright}
                      />
                    ) : null}
                  </View>
                  <View style={styles.flex}>
                    <Text
                      style={[styles.permTitle, { color: theme.textPrimary }]}
                    >
                      {tier.title}
                    </Text>
                    <Text style={[styles.permDesc, { color: theme.textMuted }]}>
                      {tier.description}
                    </Text>
                  </View>
                </Pressable>
              </View>
            );
          })}
        </GroupedCard>

        <GroupedCard>
          <View style={styles.capBox}>
            <Text style={[styles.capHeading, { color: theme.textMuted }]}>
              ACTIONS PEOPLE CAN TAKE
            </Text>
            <Text style={[styles.capSubhead, { color: theme.textPrimary }]}>
              {isLogin ? "Logins" : "Secure Notes"}
            </Text>
            <View style={styles.capPillRow}>
              {ALL_SHARE_CAPABILITIES.map((cap) => {
                const enabled = activeCapabilities.has(cap);
                return (
                  <View
                    key={cap}
                    style={[
                      styles.capPill,
                      {
                        backgroundColor: enabled
                          ? theme.dark
                            ? "#0E6B7B"
                            : theme.accentPrimary
                          : theme.dark
                            ? "#2E3339"
                            : "#E6ECEF",
                      },
                    ]}
                  >
                    <Text
                      style={[
                        styles.capPillText,
                        {
                          color: enabled
                            ? "#FFFFFF"
                            : theme.dark
                              ? "#B0B8C0"
                              : theme.textMuted,
                        },
                      ]}
                    >
                      {cap}
                    </Text>
                  </View>
                );
              })}
            </View>
          </View>
        </GroupedCard>

        <Pressable
          accessibilityRole="link"
          onPress={() => void Linking.openURL("https://passluma.com")}
          style={({ pressed }) => [
            styles.helpLinkRow,
            pressed && { opacity: 0.72 },
          ]}
        >
          <Text style={[styles.helpLinkText, { color: theme.accentBright }]}>
            Learn more in our Help Center
          </Text>
          <Ionicons
            name="open-outline"
            size={16}
            color={theme.accentBright}
          />
        </Pressable>
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  flex: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingTop: 10,
    paddingBottom: 14,
    borderBottomWidth: StyleSheet.hairlineWidth,
  },
  circleBtn: {
    width: 42,
    height: 42,
    borderRadius: 21,
    alignItems: "center",
    justifyContent: "center",
  },
  confirmCircleBtn: {
    width: 42,
    height: 42,
    borderRadius: 21,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    flex: 1,
    textAlign: "center",
    fontSize: 17,
    fontWeight: "600",
    letterSpacing: -0.2,
    marginHorizontal: 8,
  },
  content: {
    paddingHorizontal: 16,
    paddingTop: 18,
    paddingBottom: 36,
  },
  permRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingVertical: 16,
    paddingRight: 18,
    paddingLeft: 12,
  },
  permCheckSlot: {
    width: 44,
    alignItems: "center",
    justifyContent: "center",
  },
  permTitle: {
    fontSize: 17,
    fontWeight: "400",
    lineHeight: 22,
  },
  permDesc: {
    fontSize: 14,
    fontWeight: "400",
    lineHeight: 20,
    marginTop: 4,
  },
  capBox: {
    paddingHorizontal: 18,
    paddingVertical: 18,
  },
  capHeading: {
    fontSize: 12,
    fontWeight: "500",
    letterSpacing: 0.5,
  },
  capSubhead: {
    fontSize: 16,
    fontWeight: "400",
    marginTop: 14,
    marginBottom: 12,
  },
  capPillRow: {
    flexDirection: "row",
    flexWrap: "wrap",
    gap: 6,
  },
  capPill: {
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 8,
  },
  capPillText: {
    fontSize: 12,
    fontWeight: "600",
    letterSpacing: 0.4,
  },
  helpLinkRow: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 6,
    paddingVertical: 14,
  },
  helpLinkText: {
    fontSize: 16,
    fontWeight: "500",
  },
});
