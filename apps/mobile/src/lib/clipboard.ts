import * as Clipboard from "expo-clipboard";
import { NativeModules, Platform } from "react-native";
import { copySensitiveTextNative } from "./native-autofill";

const FIVE_MINUTES_MS = 5 * 60_000;
let activeTimer: ReturnType<typeof setTimeout> | null = null;
let prefClearAfter5Min = false;
let prefUniversalClipboard = true;

type PassLumaIosClipboardNative = {
  setString(
    value: string,
    localOnly: boolean,
    clearAfterMs: number,
  ): Promise<boolean>;
};

export function configureClipboardPreferences(opts: {
  clearAfter5Min: boolean;
  universalClipboard: boolean;
}): void {
  prefClearAfter5Min = opts.clearAfter5Min;
  prefUniversalClipboard = opts.universalClipboard;
}

/**
 * Copies a sensitive value:
 * - Android: routes through native ClipData with Android 13+ `EXTRA_IS_SENSITIVE` (F-16).
 * - iOS: routes through native `UIPasteboard.setItems` honoring `localOnly` (Universal Clipboard)
 *   and OS-enforced `expirationDate` when Clear Clipboard after 5 minutes is enabled.
 */
export async function copySensitiveToClipboard(
  secret: string,
  clearAfterMs?: number,
): Promise<void> {
  const effectiveClearMs =
    clearAfterMs !== undefined
      ? clearAfterMs
      : prefClearAfter5Min
        ? FIVE_MINUTES_MS
        : 0;

  if (Platform.OS === "android") {
    const handled = await copySensitiveTextNative(secret, effectiveClearMs);
    if (handled) return;
  }

  if (Platform.OS === "ios") {
    const mod = (
      NativeModules as { PassLumaClipboard?: PassLumaIosClipboardNative }
    ).PassLumaClipboard;
    if (mod && typeof mod.setString === "function") {
      try {
        await mod.setString(secret, !prefUniversalClipboard, effectiveClearMs);
        return;
      } catch {
        // Fall through to expo-clipboard if native bridge unavailable
      }
    }
  }

  await Clipboard.setStringAsync(secret);
  if (activeTimer) {
    clearTimeout(activeTimer);
    activeTimer = null;
  }
  if (effectiveClearMs > 0) {
    activeTimer = setTimeout(() => {
      activeTimer = null;
      void (async () => {
        try {
          const current = await Clipboard.getStringAsync();
          if (current === secret) {
            await Clipboard.setStringAsync("");
          }
        } catch {
          // Ignore background clipboard read restrictions on iOS/Android
        }
      })();
    }, effectiveClearMs);
  }
}
