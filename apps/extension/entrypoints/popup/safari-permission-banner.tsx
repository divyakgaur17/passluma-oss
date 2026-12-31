import { useCallback, useEffect, useState } from "react";
import { browser } from "wxt/browser";
import { ShieldCheck, X } from "lucide-react";
import { Button } from "@passluma/ui";
import {
  isSafariExtensionRuntime,
  safariHasAllWebsitesPermission,
  safariOpenExtensionSettings,
  safariRequestAllWebsitesPermission,
} from "../../lib/safari-native-bridge";

/**
 * Shown only inside Safari when website access hasn't been granted yet.
 * Guides users to enable PassLuma across websites in Safari Settings.
 */
export function SafariPermissionBanner() {
  const [visible, setVisible] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const [requesting, setRequesting] = useState(false);
  const [openedSettings, setOpenedSettings] = useState(false);

  const refreshPermission = useCallback(async () => {
    if (!isSafariExtensionRuntime()) return;
    const granted = await safariHasAllWebsitesPermission();
    setVisible(!granted);
  }, []);

  useEffect(() => {
    if (!isSafariExtensionRuntime()) return;
    let mounted = true;
    void safariHasAllWebsitesPermission().then((granted) => {
      if (mounted) {
        setVisible(!granted);
      }
    });
    const onChanged = () => {
      void refreshPermission();
    };
    browser.permissions?.onAdded?.addListener?.(onChanged);
    browser.permissions?.onRemoved?.addListener?.(onChanged);
    window.addEventListener("focus", onChanged);
    return () => {
      mounted = false;
      browser.permissions?.onAdded?.removeListener?.(onChanged);
      browser.permissions?.onRemoved?.removeListener?.(onChanged);
      window.removeEventListener("focus", onChanged);
    };
  }, [refreshPermission]);

  if (!visible || dismissed) return null;

  async function handleEnable() {
    setRequesting(true);
    try {
      const granted = await safariRequestAllWebsitesPermission();
      if (granted) {
        setVisible(false);
        return;
      }
      // Safari often ignores wildcard https://*/* permission prompts from an
      // extension popup on an extension tab. Open Safari → Settings → Extensions
      // directly to PassLuma via the native SafariServices bridge.
      const opened = await safariOpenExtensionSettings();
      setOpenedSettings(opened);
    } finally {
      setRequesting(false);
    }
  }

  return (
    <section
      aria-label="Enable PassLuma in Safari"
      className="flex items-start gap-2.5 rounded-lg border border-accent-text/25 bg-accent-soft p-3 text-xs"
    >
      <ShieldCheck
        className="mt-0.5 h-4 w-4 shrink-0 text-accent-text"
        aria-hidden="true"
      />
      <div className="min-w-0 flex-1 space-y-2">
        <div className="space-y-0.5">
          <p className="m-0 font-medium text-fg">
            Allow PassLuma on websites in Safari
          </p>
          <p className="m-0 text-muted leading-snug">
            {openedSettings
              ? "In Safari Settings, click “Edit Websites…” or “Always Allow on Every Website” for PassLuma."
              : "Enable “Always Allow on Every Website” in Safari → Settings → Extensions for inline autofill."}
          </p>
        </div>
        <Button
          variant="primary"
          size="sm"
          disabled={requesting}
          onClick={() => void handleEnable()}
        >
          {requesting
            ? "Opening…"
            : openedSettings
              ? "Open Safari Settings again"
              : "Enable website access"}
        </Button>
      </div>
      <button
        type="button"
        aria-label="Dismiss Safari permission banner"
        onClick={() => setDismissed(true)}
        className="rounded p-0.5 text-muted hover:text-fg"
      >
        <X className="h-3.5 w-3.5" aria-hidden="true" />
      </button>
    </section>
  );
}
