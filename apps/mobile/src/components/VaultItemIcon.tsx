import { Ionicons } from "@expo/vector-icons";
import type { VaultItemPlaintext } from "@passluma/crypto";
import {
  buildRichIconUrl,
  getSiteVisual,
  parseUrlInfo,
} from "@passluma/vault-core";
import { memo, useState } from "react";
import {
  Image,
  StyleSheet,
  Text,
  View,
  useColorScheme,
  type ViewStyle,
} from "react-native";
import { useShowRichIcons } from "../lib/vault-context";
import { getPersonalSubtype } from "../lib/vault-helpers";
import { getMobileTheme } from "../theme/tokens";

type BadgePalette = { outer: string; border: string; inner: string; fg: string };

const NOTE_COLORS_DARK: Record<string, BadgePalette> = {
  red: { outer: "#4B1E1E", border: "rgba(255,107,107,0.22)", inner: "#C93B32", fg: "#FFFFFF" },
  blue: { outer: "#19304D", border: "rgba(99,179,237,0.22)", inner: "#3B82C4", fg: "#FFFFFF" },
  green: { outer: "#193B2C", border: "rgba(104,211,145,0.22)", inner: "#2E8B57", fg: "#FFFFFF" },
  orange: { outer: "#4F2812", border: "rgba(246,173,85,0.22)", inner: "#D97724", fg: "#FFFFFF" },
  purple: { outer: "#33204F", border: "rgba(183,148,244,0.22)", inner: "#7C58D6", fg: "#FFFFFF" },
  pink: { outer: "#4A1C34", border: "rgba(246,135,179,0.22)", inner: "#C93E7B", fg: "#FFFFFF" },
  yellow: { outer: "#4A3A12", border: "rgba(246,224,94,0.22)", inner: "#C4941A", fg: "#FFFFFF" },
  brown: { outer: "#3E2A1E", border: "rgba(214,162,126,0.22)", inner: "#8E5D3B", fg: "#FFFFFF" },
  default: { outer: "#2A2F35", border: "rgba(255,255,255,0.10)", inner: "#5B6570", fg: "#FFFFFF" },
};

const NOTE_COLORS_LIGHT: Record<string, BadgePalette> = {
  red: { outer: "#F4CBC6", border: "rgba(214,58,47,0.20)", inner: "#D63A2F", fg: "#FFFFFF" },
  blue: { outer: "#D2E4F8", border: "rgba(59,130,196,0.20)", inner: "#3B82C4", fg: "#FFFFFF" },
  green: { outer: "#CEEBDA", border: "rgba(46,139,87,0.20)", inner: "#2E8B57", fg: "#FFFFFF" },
  orange: { outer: "#FBDCC6", border: "rgba(217,119,36,0.20)", inner: "#D97724", fg: "#FFFFFF" },
  purple: { outer: "#E2D6F9", border: "rgba(124,88,214,0.20)", inner: "#7C58D6", fg: "#FFFFFF" },
  pink: { outer: "#F8D3E3", border: "rgba(201,62,123,0.20)", inner: "#C93E7B", fg: "#FFFFFF" },
  yellow: { outer: "#F7EAC3", border: "rgba(196,148,26,0.20)", inner: "#C4941A", fg: "#FFFFFF" },
  brown: { outer: "#E7D6CB", border: "rgba(142,93,59,0.20)", inner: "#8E5D3B", fg: "#FFFFFF" },
  default: { outer: "#E6E9EC", border: "rgba(25,29,33,0.10)", inner: "#828F9A", fg: "#FFFFFF" },
};

const ICONS_ORIGIN =
  process.env.EXPO_PUBLIC_PASSLUMA_ICONS_ORIGIN?.trim() || undefined;

type Props = {
  item: VaultItemPlaintext;
  size?: "sm" | "lg";
  showRichIcons?: boolean;
};

/**
 * continuous-curvature double-ring squircle badge:
 * - Outer holder: 35% continuous squircle radius + subtle 1px border.
 * - Rich icons: NO white background box; brand-matched soft blurred tint behind
 *   the transparent icon directly inside the squircle holder.
 * - Fallback / non-login items: 60% inner squircle tile with crisp icon or initials.
 */
export const VaultItemIcon = memo(function VaultItemIcon({
  item,
  size = "sm",
  showRichIcons: showRichIconsProp,
}: Props) {
  const theme = getMobileTheme(useColorScheme());
  const ctxRichIcons = useShowRichIcons();
  const showRichIcons = showRichIconsProp ?? ctxRichIcons;
  const [failedUri, setFailedUri] = useState<string | null>(null);

  const outer = size === "lg" ? 64 : 40;
  const inner = Math.round(outer * 0.6); // 24 for sm, 38 for lg (60% inner ratio)
  const outerRadius = Math.round(outer * 0.35); // 14 for sm, 22 for lg (continuous squircle)
  const innerRadius = Math.round(inner * 0.34); // 8 for sm, 13 for lg
  const iconSize = size === "lg" ? 22 : 14;

  const baseOuter: ViewStyle = {
    width: outer,
    height: outer,
    borderRadius: outerRadius,
    borderCurve: "continuous",
    borderWidth: 1,
    overflow: "hidden",
  };

  const baseInner: ViewStyle = {
    width: inner,
    height: inner,
    borderRadius: innerRadius,
    borderCurve: "continuous",
  };

  const renderDoubleRing = (
    palette: BadgePalette,
    content: React.ReactNode,
  ) => (
    <View
      style={[
        styles.center,
        baseOuter,
        { backgroundColor: palette.outer, borderColor: palette.border },
      ]}
    >
      <View
        style={[styles.center, baseInner, { backgroundColor: palette.inner }]}
      >
        {content}
      </View>
    </View>
  );

  if ("type" in item && item.type === "SECURE_NOTE") {
    const map = theme.dark ? NOTE_COLORS_DARK : NOTE_COLORS_LIGHT;
    const palette = map[item.color ?? "default"] ?? map.default;
    return renderDoubleRing(
      palette,
      <Ionicons
        name={item.requireMasterPassword ? "document-lock" : "document-text"}
        size={iconSize}
        color={palette.fg}
      />,
    );
  }

  if (
    "type" in item &&
    (item.type === "PAYMENT_CARD" ||
      item.type === "BANK_ACCOUNT" ||
      item.type === "UPI_ACCOUNT")
  ) {
    const iconName =
      item.type === "PAYMENT_CARD"
        ? "card"
        : item.type === "BANK_ACCOUNT"
          ? "business"
          : "qr-code";
    return renderDoubleRing(
      {
        outer: theme.accentSoft,
        border: theme.dark
          ? "rgba(43,184,206,0.22)"
          : "rgba(14,107,123,0.18)",
        inner: "#0E6B7B",
        fg: "#FFFFFF",
      },
      <Ionicons name={iconName} size={iconSize} color="#FFFFFF" />,
    );
  }

  if ("type" in item && item.type === "PASSKEY") {
    return renderDoubleRing(
      {
        outer: theme.accentSoft,
        border: theme.dark
          ? "rgba(43,184,206,0.22)"
          : "rgba(14,107,123,0.18)",
        inner: "#0E6B7B",
        fg: "#FFFFFF",
      },
      <Ionicons name="key" size={iconSize} color="#FFFFFF" />,
    );
  }

  if ("type" in item && item.type === "GOVERNMENT_ID") {
    return renderDoubleRing(
      theme.dark
        ? {
            outer: "#1E3246",
            border: "rgba(123,196,240,0.22)",
            inner: "#2E6DA4",
            fg: "#FFFFFF",
          }
        : {
            outer: "#D6E7F7",
            border: "rgba(46,109,164,0.20)",
            inner: "#2E6DA4",
            fg: "#FFFFFF",
          },
      <Ionicons name="id-card" size={iconSize} color="#FFFFFF" />,
    );
  }

  if (
    "type" in item &&
    (item.type === "PERSONAL_IDENTITY" || item.type === "ADDRESS")
  ) {
    const subtype = getPersonalSubtype(item);
    const personalIcon: keyof typeof Ionicons.glyphMap =
      subtype === "address"
        ? "home"
        : subtype === "email"
          ? "mail"
          : subtype === "phone"
            ? "call"
            : subtype === "company"
              ? "business"
              : subtype === "website"
                ? "globe"
                : "person";
    return renderDoubleRing(
      theme.dark
        ? {
            outer: "#2A2F35",
            border: "rgba(255,255,255,0.10)",
            inner: "#56616C",
            fg: "#FFFFFF",
          }
        : {
            outer: "#E6E9EC",
            border: "rgba(25,29,33,0.10)",
            inner: "#76828E",
            fg: "#FFFFFF",
          },
      <Ionicons name={personalIcon} size={iconSize} color="#FFFFFF" />,
    );
  }

  if ("type" in item && item.type === "WIFI_CREDENTIAL") {
    return renderDoubleRing(
      {
        outer: theme.accentSoft,
        border: theme.dark
          ? "rgba(43,184,206,0.22)"
          : "rgba(14,107,123,0.18)",
        inner: "#0E6B7B",
        fg: "#FFFFFF",
      },
      <Ionicons name="wifi" size={iconSize} color="#FFFFFF" />,
    );
  }

  // LOGIN: Rich icon directly inside continuous tinted squircle (no white box)
  const loginUrl = "url" in item ? item.url : "";
  const richUrl = showRichIcons
    ? (buildRichIconUrl(loginUrl, ICONS_ORIGIN) ??
      buildRichIconUrl(item.title, ICONS_ORIGIN))
    : undefined;
  const { hostname } = parseUrlInfo(loginUrl);
  const isIpOrBlank =
    !hostname || hostname.startsWith("[") || /^[0-9.]+$/.test(hostname);

  if (richUrl && failedUri !== richUrl) {
    const richImgSize = size === "lg" ? 38 : 24;
    const richImgRadius = Math.round(richImgSize * 0.25);
    return (
      <View
        style={[
          styles.center,
          baseOuter,
          {
            backgroundColor: theme.dark ? "#262B31" : "#ECEFF2",
            borderColor: theme.dark
              ? "rgba(255,255,255,0.10)"
              : "rgba(25,29,33,0.10)",
          },
        ]}
      >
        {/* Subtle brand-matched wash derived directly from the icon's own colors */}
        <Image
          source={{ uri: richUrl }}
          blurRadius={16}
          style={[
            StyleSheet.absoluteFill,
            {
              transform: [{ scale: 1.9 }],
              opacity: theme.dark ? 0.28 : 0.22,
            },
          ]}
          resizeMode="cover"
        />
        <Image
          source={{ uri: richUrl }}
          style={{
            width: richImgSize,
            height: richImgSize,
            borderRadius: richImgRadius,
            borderCurve: "continuous",
          }}
          resizeMode="contain"
          onError={() => setFailedUri(richUrl)}
        />
      </View>
    );
  }

  if (isIpOrBlank) {
    return renderDoubleRing(
      theme.dark
        ? {
            outer: "#2A2F35",
            border: "rgba(255,255,255,0.10)",
            inner: "#525C66",
            fg: "#FFFFFF",
          }
        : {
            outer: "#E6E9EC",
            border: "rgba(25,29,33,0.10)",
            inner: "#84919C",
            fg: "#FFFFFF",
          },
      <Ionicons name="globe-outline" size={iconSize} color="#FFFFFF" />,
    );
  }

  const { initials } = getSiteVisual(item.title, loginUrl);
  return renderDoubleRing(
    {
      outer: theme.accentSoft,
      border: theme.dark
        ? "rgba(43,184,206,0.22)"
        : "rgba(14,107,123,0.18)",
      inner: "#0E6B7B",
      fg: "#FFFFFF",
    },
    <Text
      style={{
        color: "#FFFFFF",
        fontWeight: "700",
        fontSize: size === "lg" ? 17 : 11,
      }}
    >
      {initials}
    </Text>,
  );
});

const styles = StyleSheet.create({
  center: {
    alignItems: "center",
    justifyContent: "center",
  },
});
