import { browser } from "wxt/browser";
import {
  DEFAULT_VAULT_PREFERENCES,
  vaultPreferencesSchema,
  type ThemePreference,
  type VaultPreferences,
} from "@passluma/vault-core";
import {
  isSafariExtensionRuntime,
  safariCopyConcealed,
} from "./safari-native-bridge";

export const PREFERENCES_STORAGE_KEY = "passluma.preferences.v1";
const THEME_CACHE_KEY = "passluma-color-scheme";

export function applyThemePreference(theme: ThemePreference): void {
  if (typeof document === "undefined") return;
  const content = theme === "system" ? "light dark" : theme;
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (meta) {
    meta.setAttribute("content", content);
  }
  try {
    if (typeof localStorage === "undefined") return;
    localStorage.setItem(THEME_CACHE_KEY, theme);
  } catch {
    // Ignore restricted storage contexts.
  }
}

export async function readPreferences(): Promise<VaultPreferences> {
  try {
    const data = await browser.storage.local.get(PREFERENCES_STORAGE_KEY);
    const parsed = vaultPreferencesSchema.safeParse(
      data[PREFERENCES_STORAGE_KEY],
    );
    if (parsed.success) return parsed.data;
  } catch {
    // Fall back to defaults if local storage read fails.
  }
  return DEFAULT_VAULT_PREFERENCES;
}

let preferenceWriteQueue: Promise<VaultPreferences> | null = null;

export function writePreferences(
  patch: Partial<VaultPreferences>,
): Promise<VaultPreferences> {
  const previous =
    preferenceWriteQueue ?? Promise.resolve(DEFAULT_VAULT_PREFERENCES);
  const nextWrite = previous
    .catch(() => DEFAULT_VAULT_PREFERENCES)
    .then(async () => {
      const current = await readPreferences();
      const next = vaultPreferencesSchema.parse({ ...current, ...patch });
      await browser.storage.local.set({ [PREFERENCES_STORAGE_KEY]: next });
      applyThemePreference(next.theme);
      return next;
    });
  preferenceWriteQueue = nextWrite;
  return nextWrite;
}

export function subscribePreferences(
  onUpdate: (prefs: VaultPreferences) => void,
): () => void {
  const onStorageChanged = (
    changes: Record<string, { newValue?: unknown }>,
    area: string,
  ) => {
    if (area === "local" && Object.hasOwn(changes, PREFERENCES_STORAGE_KEY)) {
      const parsed = vaultPreferencesSchema.safeParse(
        changes[PREFERENCES_STORAGE_KEY]?.newValue,
      );
      if (parsed.success) {
        applyThemePreference(parsed.data.theme);
        onUpdate(parsed.data);
      }
    }
  };
  const onLocalStorage = (event: StorageEvent) => {
    if (event.key === THEME_CACHE_KEY) {
      const theme: ThemePreference =
        event.newValue === "light" ||
        event.newValue === "dark" ||
        event.newValue === "system"
          ? event.newValue
          : DEFAULT_VAULT_PREFERENCES.theme;
      applyThemePreference(theme);
    }
  };
  browser.storage.onChanged.addListener(onStorageChanged);
  window.addEventListener("storage", onLocalStorage);
  return () => {
    browser.storage.onChanged.removeListener(onStorageChanged);
    window.removeEventListener("storage", onLocalStorage);
  };
}

let clipboardTimer: ReturnType<typeof setTimeout> | undefined;
let clipboardToken = 0;

export async function copyWithAutoClear(
  value: string,
  clearSeconds: number,
  isSecret: boolean,
): Promise<void> {
  let wroteConcealed = false;
  if (isSecret && isSafariExtensionRuntime()) {
    wroteConcealed = await safariCopyConcealed(
      value,
      clearSeconds > 0 ? clearSeconds : 0,
    );
  }
  if (!wroteConcealed) {
    await navigator.clipboard.writeText(value);
  }
  const currentToken = ++clipboardToken;
  if (clipboardTimer !== undefined) {
    clearTimeout(clipboardTimer);
    clipboardTimer = undefined;
  }
  if (!isSecret || clearSeconds <= 0) return;

  // Delegate auto-clear to the background worker (alarms + MV3 offscreen document)
  // so clipboard clearing still runs after the popup closes or the tab loses focus.
  void browser.runtime
    ?.sendMessage?.({
      passLumaScheduleClipboardClear: { delaySeconds: clearSeconds },
    })
    ?.catch?.(() => {});

  if (wroteConcealed) return;

  clipboardTimer = setTimeout(() => {
    void (async () => {
      try {
        if (clipboardToken !== currentToken || !document.hasFocus()) return;
        await navigator.clipboard.writeText("");
      } catch {
        // Handled by background offscreen clear when focus is lost.
      }
    })();
  }, clearSeconds * 1000);
}
