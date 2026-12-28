export type MobileTheme = {
  dark: boolean;
  canvas: string;
  card: string;
  cardBorder: string;
  divider: string;
  textPrimary: string;
  textMuted: string;
  accentPrimary: string;
  accentBright: string;
  accentSoft: string;
  danger: string;
  tabBarBg: string;
  tabBarActiveBg: string;
};

export const DARK_THEME: MobileTheme = {
  dark: true,
  canvas: "#13171B",
  card: "#1E2226",
  cardBorder: "#2C3136",
  divider: "#2B3035",
  textPrimary: "#F0F2F3",
  textMuted: "#91A1AC",
  accentPrimary: "#0E6B7B",
  accentBright: "#2BB8CE",
  accentSoft: "#143840",
  danger: "#F06A6A",
  tabBarBg: "#1A1E22",
  tabBarActiveBg: "#0B0E11",
};

export const LIGHT_THEME: MobileTheme = {
  dark: false,
  canvas: "#F7F8FA",
  card: "#FFFFFF",
  cardBorder: "#E3E7EB",
  divider: "#EBEEF2",
  textPrimary: "#13171B",
  textMuted: "#5E6E7A",
  accentPrimary: "#036372",
  accentBright: "#0E6B7B",
  accentSoft: "#D9EEF1",
  danger: "#D93838",
  tabBarBg: "#FFFFFF",
  tabBarActiveBg: "#EAF4F6",
};

export function getMobileTheme(scheme: "light" | "dark" | null | undefined): MobileTheme {
  return scheme === "light" ? LIGHT_THEME : DARK_THEME;
}
