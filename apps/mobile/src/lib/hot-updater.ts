import { HotUpdater, insights } from "@hot-updater/react-native";

const DEFAULT_HOT_UPDATER_BASE_URL =
  "";

// Use static dot-notation so Expo Metro inlines EXPO_PUBLIC_* at bundle time.
const rawConfiguredBaseUrl =
  process.env.EXPO_PUBLIC_HOT_UPDATER_URL?.trim().replace(/\/+$/, "") ||
  DEFAULT_HOT_UPDATER_BASE_URL;
// SEC-10: Require HTTPS for OTA update endpoints; reject insecure HTTP origins.
const configuredBaseUrl = rawConfiguredBaseUrl.startsWith("https://")
  ? rawConfiguredBaseUrl
  : "";
const configuredApiKey =
  process.env.EXPO_PUBLIC_HOT_UPDATER_API_KEY?.trim() || "";

export const isHotUpdaterEnabled = Boolean(
  !__DEV__ && configuredBaseUrl && configuredApiKey,
);

export const hotUpdater = HotUpdater.init({
  baseURL: configuredBaseUrl || DEFAULT_HOT_UPDATER_BASE_URL,
  ...(configuredApiKey
    ? { requestHeaders: { "x-api-key": configuredApiKey } }
    : {}),
  plugins: [insights()],
  onError: (error) => {
    if (typeof __DEV__ !== "undefined" && __DEV__) {
      console.warn("[PassLuma HotUpdater]", error);
    }
  },
});
