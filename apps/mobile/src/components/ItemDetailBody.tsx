import { Ionicons } from "@expo/vector-icons";
import type { VaultItemPlaintext } from "@passluma/crypto";
import {
  getGovernmentIdConfig,
  maskDocumentNumber,
} from "@passluma/vault-core";
import { useState } from "react";
import { Pressable, StyleSheet, Text, View, useColorScheme } from "react-native";
import {
  getCustomFieldValue,
  getPersonalSubtype,
} from "../lib/vault-helpers";
import { getMobileTheme } from "../theme/tokens";
import { CardDivider, GroupedCard } from "./GroupedCard";

type Props = {
  item: VaultItemPlaintext;
  onCopy: (value: string, label: string) => void;
};

type FieldDef = {
  label: string;
  value: string;
  copyable?: boolean;
  secret?: boolean;
  masked?: string;
};

function maskTrailing(raw: string, visible = 4): string {
  const digits = raw.replace(/\s+/g, "");
  if (digits.length <= visible) return "••••";
  return `•••• •••• ${digits.slice(-visible)}`;
}

function formatDocType(raw: string): string {
  return raw
    .split("_")
    .map((p) => (p ? p[0].toUpperCase() + p.slice(1) : ""))
    .join(" ");
}

function FieldCard({
  label,
  fields,
  onCopy,
}: {
  label?: string;
  fields: FieldDef[];
  onCopy: (value: string, label: string) => void;
}) {
  const theme = getMobileTheme(useColorScheme());
  const [revealed, setRevealed] = useState<Record<string, boolean>>({});
  const nonEmpty = fields.filter((f) => f.value.trim().length > 0);
  if (nonEmpty.length === 0) return null;

  return (
    <GroupedCard label={label}>
      {nonEmpty.map((field, idx) => {
        const isShown = !field.secret || Boolean(revealed[field.label]);
        const shownValue = isShown
          ? field.value
          : (field.masked ?? "••••••••••••");
        return (
          <View key={`${field.label}-${idx}`}>
            {idx > 0 ? <CardDivider /> : null}
            <View style={styles.fieldRow}>
              <View style={styles.fieldCol}>
                <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                  {field.label}
                </Text>
                <Text
                  selectable={!field.secret || isShown}
                  style={[styles.fieldValue, { color: theme.textPrimary }]}
                >
                  {shownValue}
                </Text>
              </View>
              {field.secret ? (
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={isShown ? `Hide ${field.label}` : `Show ${field.label}`}
                  onPress={() =>
                    setRevealed((prev) => ({
                      ...prev,
                      [field.label]: !prev[field.label],
                    }))
                  }
                  style={styles.iconBtn}
                >
                  <Ionicons
                    name={isShown ? "eye-off-outline" : "eye-outline"}
                    size={20}
                    color={theme.accentBright}
                  />
                </Pressable>
              ) : null}
              {field.copyable ? (
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={`Copy ${field.label}`}
                  onPress={() => onCopy(field.value, field.label)}
                  style={styles.iconBtn}
                >
                  <Ionicons
                    name="copy-outline"
                    size={20}
                    color={theme.accentBright}
                  />
                </Pressable>
              ) : null}
            </View>
          </View>
        );
      })}
    </GroupedCard>
  );
}

/**
 * detail cards for non-login vault items (F-21).
 * Strictly omits CVV, ATM/UPI PIN, and passkey `privateKeyPkcs8`.
 */
export function ItemDetailBody({ item, onCopy }: Props) {
  const theme = getMobileTheme(useColorScheme());
  if (item.schema !== 2) return null;

  const notesCard =
    item.notes.trim().length > 0 ? (
      <GroupedCard label="Notes">
        <View style={styles.fieldRow}>
          <Text
            selectable
            style={[styles.fieldValue, { color: theme.textPrimary }]}
          >
            {item.notes}
          </Text>
        </View>
      </GroupedCard>
    ) : null;

  switch (item.type) {
    case "PAYMENT_CARD": {
      const exp = `${String(item.expirationMonth).padStart(2, "0")}/${String(item.expirationYear).slice(-2)}`;
      return (
        <>
          <FieldCard
            label="Payment card"
            onCopy={onCopy}
            fields={[
              { label: "Cardholder name", value: item.cardholderName, copyable: true },
              {
                label: "Card number",
                value: item.cardNumber,
                secret: true,
                masked: maskTrailing(item.cardNumber),
                copyable: true,
              },
              { label: "Expiration", value: exp, copyable: true },
              {
                label: "Card type",
                value: [item.cardBrand, formatDocType(item.cardType)]
                  .filter(Boolean)
                  .join(" · "),
              },
              { label: "Billing address", value: item.billingAddress ?? "" },
            ]}
          />
          {notesCard}
        </>
      );
    }

    case "BANK_ACCOUNT":
      return (
        <>
          <FieldCard
            label="Bank account"
            onCopy={onCopy}
            fields={[
              { label: "Account holder", value: item.accountHolderName, copyable: true },
              { label: "Bank name", value: item.bankName },
              {
                label: "Account number",
                value: item.accountNumber,
                secret: true,
                masked: maskTrailing(item.accountNumber),
                copyable: true,
              },
              { label: "Account type", value: formatDocType(item.accountType) },
              { label: "IFSC", value: item.ifsc ?? "", copyable: true },
              { label: "SWIFT / BIC", value: item.swiftBic ?? "", copyable: true },
              { label: "IBAN", value: item.iban ?? "", copyable: true },
              { label: "Branch details", value: item.branchDetails ?? "" },
            ]}
          />
          {notesCard}
        </>
      );

    case "UPI_ACCOUNT":
      return (
        <>
          <FieldCard
            label="UPI account"
            onCopy={onCopy}
            fields={[
              { label: "Account name", value: item.accountName },
              { label: "UPI ID", value: item.upiId, copyable: true },
              { label: "Bank name", value: item.bankName ?? "" },
            ]}
          />
          {notesCard}
        </>
      );

    case "GOVERNMENT_ID": {
      const cfg = getGovernmentIdConfig(item.documentType);
      return (
        <>
          <FieldCard
            label={item.customDocumentLabel?.trim() || cfg.label}
            onCopy={onCopy}
            fields={[
              { label: "Holder name", value: item.holderName, copyable: true },
              {
                label: cfg.numberLabel,
                value: item.documentNumber,
                secret: true,
                masked: maskDocumentNumber(
                  item.documentNumber,
                  item.documentType,
                ),
                copyable: true,
              },
              { label: "Issue date", value: item.issueDate ?? "", copyable: true },
              {
                label: "Expiration date",
                value: item.expirationDate ?? "",
                copyable: true,
              },
              { label: "Country", value: item.country ?? "" },
              { label: "Issuing authority", value: item.issuingAuthority ?? "" },
              {
                label: cfg.additionalInfoLabel,
                value: item.additionalInfo ?? "",
              },
            ]}
          />
          {notesCard}
        </>
      );
    }

    case "PERSONAL_IDENTITY": {
      const subtype = getPersonalSubtype(item);
      const nameTitle = getCustomFieldValue(item.custom, "Title");
      const placeOfBirth = getCustomFieldValue(item.custom, "Place of birth");
      const emailType = getCustomFieldValue(item.custom, "Email type");
      const countryCode = getCustomFieldValue(item.custom, "Country code");
      const phoneType = getCustomFieldValue(item.custom, "Phone type");
      const fullName = [nameTitle, item.firstName, item.middleName, item.lastName]
        .filter((p) => p && p.trim().length > 0)
        .join(" ");
      const addressParts = [
        item.residentialAddress,
        item.city,
        item.state,
        item.postalCode,
        item.country,
      ].filter((p) => p && p.trim().length > 0);
      const dialMatch =
        countryCode.match(/\(\s*(\+[\d-]+)\s*\)/) ??
        countryCode.match(/^(\+[\d-]+)$/);
      const dial = dialMatch?.[1] ?? "";
      const formatPhone = (raw: string) =>
        raw.trim().startsWith("+") || !dial ? raw.trim() : `${dial} ${raw.trim()}`;

      const sectionLabel =
        subtype === "name"
          ? "Identity details"
          : subtype === "email"
            ? "Email details"
            : subtype === "phone"
              ? "Phone details"
              : subtype === "company"
                ? "Company details"
                : subtype === "website"
                  ? "Website details"
                  : "Personal info";

      return (
        <>
          <FieldCard
            label={sectionLabel}
            onCopy={onCopy}
            fields={[
              { label: "Full name", value: fullName, copyable: true },
              {
                label: "Default username",
                value: item.displayName ?? "",
                copyable: true,
              },
              { label: "Date of birth", value: item.dateOfBirth ?? "", copyable: true },
              { label: "Place of birth", value: placeOfBirth, copyable: true },
              ...item.emails.map((email, i) => ({
                label: item.emails.length > 1 ? `Email ${i + 1}` : "Email address",
                value: email,
                copyable: true,
              })),
              ...(subtype === "email" && emailType
                ? [{ label: "Type", value: emailType }]
                : []),
              ...item.phones.map((phone, i) => ({
                label: item.phones.length > 1 ? `Phone ${i + 1}` : "Phone number",
                value: formatPhone(phone),
                copyable: true,
              })),
              ...(subtype === "phone" && countryCode
                ? [{ label: "Country code", value: countryCode }]
                : []),
              ...(subtype === "phone" && phoneType
                ? [{ label: "Type", value: phoneType }]
                : []),
              { label: "Company name", value: item.company ?? "", copyable: true },
              { label: "Job title", value: item.jobTitle ?? "", copyable: true },
              { label: "Website URL", value: item.website ?? "", copyable: true },
              { label: "Address", value: addressParts.join(", "), copyable: true },
            ]}
          />
          {notesCard}
        </>
      );
    }

    case "ADDRESS": {
      const building = getCustomFieldValue(item.custom, "Building");
      const floor = getCustomFieldValue(item.custom, "Floor");
      const doorCode = getCustomFieldValue(item.custom, "Door code");
      const formatted = [
        item.streetLine1,
        item.streetLine2,
        [item.city, item.state, item.postalCode].filter(Boolean).join(", "),
        item.country,
      ]
        .filter((p) => p && p.trim().length > 0)
        .join("\n");
      return (
        <>
          <FieldCard
            label="Address details"
            onCopy={onCopy}
            fields={[
              { label: "Address", value: formatted, copyable: true },
              { label: "Recipient", value: item.recipientName ?? "", copyable: true },
              { label: "Building", value: building, copyable: true },
              { label: "Floor", value: floor, copyable: true },
              { label: "Apartment", value: item.streetLine2 ?? "", copyable: true },
              { label: "Door code", value: doorCode, secret: true, copyable: true },
              { label: "Phone number", value: item.phone ?? "", copyable: true },
            ]}
          />
          {notesCard}
        </>
      );
    }

    case "WIFI_CREDENTIAL":
      return (
        <>
          <FieldCard
            label="Wi-Fi details"
            onCopy={onCopy}
            fields={[
              { label: "Network name (SSID)", value: item.ssid, copyable: true },
              {
                label: "Wi-Fi password",
                value: item.password,
                secret: true,
                copyable: true,
              },
              { label: "Security type", value: item.securityType },
              ...(item.hiddenNetwork
                ? [{ label: "Hidden network", value: "Yes" }]
                : []),
              { label: "Router URL", value: item.routerUrl ?? "", copyable: true },
              {
                label: "Router username",
                value: item.routerUsername ?? "",
                copyable: true,
              },
              {
                label: "Router password",
                value: item.routerPassword ?? "",
                secret: true,
                copyable: true,
              },
            ]}
          />
          {notesCard}
        </>
      );

    case "PASSKEY":
      return (
        <>
          <FieldCard
            label="Passkey"
            onCopy={onCopy}
            fields={[
              { label: "Relying party", value: item.rpName },
              { label: "RP ID", value: item.rpId, copyable: true },
              { label: "Username", value: item.userName, copyable: true },
              { label: "Display name", value: item.userDisplayName },
            ]}
          />
          {notesCard}
        </>
      );

    case "SECURE_NOTE":
      return (
        <GroupedCard label="Note">
          <View style={styles.fieldRow}>
            <Text
              selectable
              style={[styles.fieldValue, { color: theme.textPrimary }]}
            >
              {item.notes || "No details"}
            </Text>
          </View>
        </GroupedCard>
      );

    default:
      return (
        notesCard ?? (
          <GroupedCard label="Details">
            <View style={styles.fieldRow}>
              <Text style={[styles.fieldValue, { color: theme.textMuted }]}>
                View full details for this item type in the PassLuma browser extension.
              </Text>
            </View>
          </GroupedCard>
        )
      );
  }
}

const styles = StyleSheet.create({
  fieldRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 18,
    paddingVertical: 15,
  },
  fieldCol: { flex: 1 },
  fieldLabel: { fontSize: 13, fontWeight: "400", marginBottom: 4 },
  fieldValue: { fontSize: 17, fontWeight: "400", lineHeight: 23 },
  iconBtn: { paddingLeft: 14, paddingVertical: 6 },
});
