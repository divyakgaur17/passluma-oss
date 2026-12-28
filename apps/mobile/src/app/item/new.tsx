import { Ionicons } from "@expo/vector-icons";
import type { GovernmentIdDocumentType } from "@passluma/crypto";
import { GOVERNMENT_ID_CATALOG } from "@passluma/vault-core";
import { router, useLocalSearchParams } from "expo-router";
import { useState } from "react";
import {
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { safeGoBack } from "../../lib/navigation";
import { getMobileTheme } from "../../theme/tokens";

type NewItemRowSpec = {
  icon: keyof typeof Ionicons.glyphMap;
  title: string;
  subtitle?: string;
  params: {
    kind: string;
    label: string;
    docType?: string;
    subtype?: string;
  };
};

const PAYMENT_ROWS: NewItemRowSpec[] = [
  {
    icon: "card-outline",
    title: "Add credit/debit card",
    params: { kind: "card", label: "Add credit/debit card" },
  },
  {
    icon: "business-outline",
    title: "Add bank account",
    params: { kind: "bank", label: "Add bank account" },
  },
  {
    icon: "swap-horizontal-outline",
    title: "Add UPI account",
    params: { kind: "upi", label: "Add UPI account" },
  },
];

const PERSONAL_ROWS: NewItemRowSpec[] = [
  {
    icon: "person-outline",
    title: "Add name",
    params: { kind: "personal", subtype: "name", label: "Add a name" },
  },
  {
    icon: "mail-outline",
    title: "Add email",
    params: { kind: "personal", subtype: "email", label: "Add an email" },
  },
  {
    icon: "phone-portrait-outline",
    title: "Add phone number",
    params: { kind: "personal", subtype: "phone", label: "Add a phone number" },
  },
  {
    icon: "location-outline",
    title: "Add address",
    params: { kind: "address", subtype: "address", label: "Add an address" },
  },
  {
    icon: "briefcase-outline",
    title: "Add company",
    params: { kind: "personal", subtype: "company", label: "Add a company" },
  },
  {
    icon: "globe-outline",
    title: "Add website",
    params: { kind: "personal", subtype: "website", label: "Add a website" },
  },
];

const ID_TYPE_ICONS: Record<
  GovernmentIdDocumentType,
  keyof typeof Ionicons.glyphMap
> = {
  passport: "book-outline",
  driving_licence: "car-outline",
  aadhaar: "finger-print-outline",
  pan_card: "card-outline",
  voter_id: "checkbox-outline",
  national_id: "id-card-outline",
  ssn: "shield-checkmark-outline",
  residence_permit: "home-outline",
  tax_id: "receipt-outline",
  custom: "document-outline",
};

const PROPER_CASE_ID_TYPES = new Set<GovernmentIdDocumentType>([
  "aadhaar",
  "pan_card",
  "voter_id",
]);

const ID_ROWS: NewItemRowSpec[] = GOVERNMENT_ID_CATALOG.map((doc) => {
  const display = PROPER_CASE_ID_TYPES.has(doc.type)
    ? doc.label
    : doc.label.toLowerCase();
  const title = `Add ${display}`;
  return {
    icon: ID_TYPE_ICONS[doc.type] ?? "id-card-outline",
    title,
    params: {
      kind: "id",
      docType: doc.type,
      label: title,
    },
  };
});

export default function NewItemSheetScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { category } = useLocalSearchParams<{ category?: string }>();
  const [scrolled, setScrolled] = useState(false);

  const showAll = !category;
  const showPayments = showAll || category === "payments";
  const showPersonal = showAll || category === "personal";
  const showIds = showAll || category === "ids";

  const badgeBg = theme.dark ? "#2A3136" : "#E8EEF2";
  const badgeIconColor = theme.dark ? "#D6DFE4" : "#243540";

  const openEditor = (params: NewItemRowSpec["params"]) => {
    router.replace({
      pathname: "/item/edit",
      params,
    });
  };

  const renderRow = (spec: NewItemRowSpec) => (
    <Pressable
      key={spec.title}
      accessibilityRole="button"
      onPress={() => openEditor(spec.params)}
      style={({ pressed }) => [styles.row, pressed && { opacity: 0.7 }]}
    >
      <View style={[styles.iconBadge, { backgroundColor: badgeBg }]}>
        <Ionicons name={spec.icon} size={20} color={badgeIconColor} />
      </View>
      <View style={styles.rowText}>
        <Text style={[styles.rowTitle, { color: theme.textPrimary }]}>
          {spec.title}
        </Text>
        {spec.subtitle ? (
          <Text style={[styles.rowSub, { color: theme.textMuted }]}>
            {spec.subtitle}
          </Text>
        ) : null}
      </View>
    </Pressable>
  );

  return (
    <SafeAreaView
      edges={["top", "bottom"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      <View
        style={[
          styles.header,
          scrolled && {
            borderBottomWidth: StyleSheet.hairlineWidth,
            borderBottomColor: theme.divider,
          },
        ]}
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Close"
          onPress={() => safeGoBack("/(tabs)")}
        >
          <GlassSurface
            interactive
            style={styles.closeBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: 1,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons name="close" size={22} color={theme.textPrimary} />
          </GlassSurface>
        </Pressable>
        <Text
          style={[
            styles.compactTitle,
            { color: theme.textPrimary, opacity: scrolled ? 1 : 0 },
          ]}
        >
          New item
        </Text>
        <View style={styles.headerSpacer} />
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        showsVerticalScrollIndicator={false}
        scrollEventThrottle={16}
        onScroll={(e) => {
          const next = e.nativeEvent.contentOffset.y > 28;
          if (next !== scrolled) setScrolled(next);
        }}
      >
        <Text style={[styles.heroTitle, { color: theme.textPrimary }]}>
          New item
        </Text>

        {showAll ? (
          <GroupedCard>
            {renderRow({
              icon: "lock-closed-outline",
              title: "Add login",
              subtitle: "Save a username and password",
              params: { kind: "login", label: "Add login" },
            })}
          </GroupedCard>
        ) : null}

        {showPayments ? (
          <GroupedCard label="Payments">
            {PAYMENT_ROWS.map((row, idx) => (
              <View key={row.title}>
                {idx > 0 ? <CardDivider /> : null}
                {renderRow(row)}
              </View>
            ))}
          </GroupedCard>
        ) : null}

        {showAll ? (
          <GroupedCard>
            {renderRow({
              icon: "document-text-outline",
              title: "Add Secure Note",
              subtitle: "Store private text and files",
              params: { kind: "note", label: "Add Secure Note" },
            })}
          </GroupedCard>
        ) : null}

        {showPersonal ? (
          <GroupedCard label="Personal Info">
            {PERSONAL_ROWS.map((row, idx) => (
              <View key={row.title}>
                {idx > 0 ? <CardDivider /> : null}
                {renderRow(row)}
              </View>
            ))}
          </GroupedCard>
        ) : null}

        {showIds ? (
          <GroupedCard label="IDs">
            {ID_ROWS.map((row, idx) => (
              <View key={row.title}>
                {idx > 0 ? <CardDivider /> : null}
                {renderRow(row)}
              </View>
            ))}
          </GroupedCard>
        ) : null}

        {showAll ? (
          <GroupedCard>
            {renderRow({
              icon: "wifi-outline",
              title: "Add Wi-Fi",
              params: { kind: "wifi", label: "Add Wi-Fi" },
            })}
          </GroupedCard>
        ) : null}
      </ScrollView>

      <View
        style={[
          styles.footer,
          {
            backgroundColor: theme.canvas,
            borderTopColor: theme.divider,
          },
        ]}
      >
        <Pressable
          accessibilityRole="button"
          onPress={() => router.push("/item/import")}
          style={({ pressed }) => [
            styles.importBtn,
            {
              backgroundColor: theme.accentPrimary,
              opacity: pressed ? 0.85 : 1,
            },
          ]}
        >
          <Ionicons name="share-outline" size={20} color="#FFFFFF" />
          <Text style={styles.importBtnText}>
            Import data from another app
          </Text>
        </Pressable>
      </View>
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
    paddingTop: 8,
    paddingBottom: 10,
  },
  closeBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  compactTitle: {
    fontSize: 17,
    fontWeight: "600",
  },
  headerSpacer: { width: 40 },
  content: {
    paddingHorizontal: 16,
    paddingBottom: 24,
  },
  heroTitle: {
    fontSize: 34,
    fontWeight: "700",
    letterSpacing: -0.5,
    marginBottom: 18,
    marginTop: 4,
  },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 13,
    gap: 14,
  },
  iconBadge: {
    width: 38,
    height: 38,
    borderRadius: 12,
    borderCurve: "continuous",
    alignItems: "center",
    justifyContent: "center",
  },
  rowText: { flex: 1 },
  rowTitle: {
    fontSize: 16,
    fontWeight: "500",
  },
  rowSub: {
    fontSize: 13,
    marginTop: 2,
  },
  footer: {
    paddingHorizontal: 16,
    paddingTop: 10,
    paddingBottom: 12,
    borderTopWidth: StyleSheet.hairlineWidth,
  },
  importBtn: {
    height: 52,
    borderRadius: 999,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 10,
  },
  importBtnText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
});
