import { useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIndicator,
  Image,
  Modal,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import type {
  WebViewMessageEvent,
  WebViewNavigation,
  WebViewProps,
} from "react-native-webview";
import passlumaLogo from "../../assets/icon.png";

type WebViewComponent = React.ComponentType<WebViewProps>;

function loadWebViewComponent(): WebViewComponent | null {
  try {
    // Lazy-require so iOS cold-start never initializes RNCWebViewModule unless needed.
    // eslint-disable-next-line @typescript-eslint/no-require-imports
    const mod = require("react-native-webview") as {
      WebView?: WebViewComponent;
      default?: WebViewComponent;
    };
    return mod.WebView ?? mod.default ?? null;
  } catch {
    return null;
  }
}
import {
  rejectActiveTurnstileRequest,
  resolveActiveTurnstileRequest,
  subscribeTurnstileRequests,
  type TurnstileRequest,
} from "../lib/turnstile-bridge";
import { getMobileTheme } from "../theme/tokens";

const MOBILE_TURNSTILE_REDIRECT_URI = "passluma://turnstile";

function extractTurnstileTokenFromUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    if (
      parsed.protocol !== "passluma:" ||
      parsed.hostname.toLowerCase() !== "turnstile"
    ) {
      return null;
    }
    const hashParams = new URLSearchParams(
      parsed.hash.startsWith("#") ? parsed.hash.slice(1) : parsed.hash,
    );
    const token =
      hashParams.get("turnstileToken") ??
      parsed.searchParams.get("turnstileToken");
    return token && token.trim() ? token.trim() : null;
  } catch {
    return null;
  }
}

/**
 * Uses a minimalist verification layout (no header bar, no card chrome,
 * only the centered Cloudflare Turnstile widget) and notifies React Native as soon
 * as the Cloudflare iframe mounts so the native loading ring transitions smoothly.
 */
const APP_MODE_INJECT_JS = `
(function() {
  try {
    document.documentElement.classList.add('app-mode');
    function applyMinimalLayout() {
      document.documentElement.style.background = 'transparent';
      if (document.body) {
        document.body.style.background = 'transparent';
        document.body.style.margin = '0';
        document.body.style.padding = '0';
      }
      var hideSelectors = [
        '.verify-header',
        '.verify-card-brand',
        '.verify-card h1',
        '.verify-desc',
        '.status-banner'
      ];
      for (var i = 0; i < hideSelectors.length; i++) {
        var el = document.querySelector(hideSelectors[i]);
        if (el) el.style.display = 'none';
      }
      var main = document.querySelector('.verify-main');
      if (main) {
        main.style.minHeight = '100vh';
        main.style.padding = '0 16px';
        main.style.display = 'flex';
        main.style.alignItems = 'center';
        main.style.justifyContent = 'center';
      }
      var card = document.querySelector('.verify-card');
      if (card) {
        card.style.background = 'transparent';
        card.style.border = '0';
        card.style.boxShadow = 'none';
        card.style.padding = '0';
        card.style.maxWidth = 'none';
        card.style.width = 'auto';
        card.style.display = 'flex';
        card.style.alignItems = 'center';
        card.style.justifyContent = 'center';
      }
      var slot = document.getElementById('turnstile-container');
      if (slot) {
        slot.style.margin = '0';
        slot.style.minHeight = '65px';
        slot.style.display = 'flex';
        slot.style.alignItems = 'center';
        slot.style.justifyContent = 'center';
      }
    }
    applyMinimalLayout();
    var notified = false;
    function notifyReady() {
      applyMinimalLayout();
      if (notified) return;
      var slot = document.getElementById('turnstile-container');
      if (slot && (slot.querySelector('iframe') || slot.childElementCount > 0)) {
        notified = true;
        if (window.ReactNativeWebView && window.ReactNativeWebView.postMessage) {
          window.ReactNativeWebView.postMessage(JSON.stringify({ type: 'turnstile_ready' }));
        }
      }
    }
    notifyReady();
    var observer = new MutationObserver(notifyReady);
    observer.observe(document.documentElement, { childList: true, subtree: true });
    setTimeout(function() {
      if (!notified && window.ReactNativeWebView && window.ReactNativeWebView.postMessage) {
        notified = true;
        window.ReactNativeWebView.postMessage(JSON.stringify({ type: 'turnstile_ready' }));
      }
    }, 3000);
  } catch (e) {}
})();
true;
`;

/**
 * Full-screen in-app Cloudflare Turnstile sheet.
 * Renders a clean branded canvas (top-left PassLuma logo + centered teal spinner
 * that transitions seamlessly into the centered Cloudflare widget) with zero
 * external browser chrome and zero URL deep-link navigation.
 */
export function TurnstileModalHost() {
  const theme = getMobileTheme(useColorScheme());
  const [request, setRequest] = useState<TurnstileRequest | null>(null);
  const [widgetReady, setWidgetReady] = useState(false);
  const settledIdRef = useRef<number | null>(null);

  useEffect(() => {
    return subscribeTurnstileRequests((next) => {
      setRequest((prev) => {
        if (!next || prev?.id !== next.id) {
          setWidgetReady(false);
          settledIdRef.current = null;
        }
        return next;
      });
    });
  }, []);

  const verifyUri = useMemo(() => {
    if (!request) return null;
    const url = new URL(request.verifyBaseUrl);
    url.searchParams.set("mode", "app");
    url.searchParams.set("theme", theme.dark ? "dark" : "light");
    url.searchParams.set("redirect_uri", MOBILE_TURNSTILE_REDIRECT_URI);
    return url.toString();
  }, [request, theme.dark]);

  const verifyHost = useMemo(() => {
    if (!request) return null;
    try {
      return new URL(request.verifyBaseUrl).hostname.toLowerCase();
    } catch {
      return null;
    }
  }, [request]);

  const isAllowedTurnstileUrl = (rawUrl: string): boolean => {
    const trimmed = rawUrl.trim();
    if (!trimmed) return false;
    if (trimmed === "about:blank" || trimmed === "about:srcdoc") return true;
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol !== "https:") return false;
      const host = parsed.hostname.toLowerCase();
      if (verifyHost && host === verifyHost) return true;
      if (
        host === "challenges.cloudflare.com" ||
        host.endsWith(".challenges.cloudflare.com")
      ) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  };

  const settleWithToken = (token: string) => {
    if (!request || settledIdRef.current === request.id) return;
    settledIdRef.current = request.id;
    resolveActiveTurnstileRequest(request.id, token);
  };

  const settleWithError = (message: string) => {
    if (!request || settledIdRef.current === request.id) return;
    settledIdRef.current = request.id;
    rejectActiveTurnstileRequest(request.id, message);
  };

  const handleMessage = (event: WebViewMessageEvent) => {
    if (!request) return;
    // SEC-37: Verify the WebView page origin before trusting postMessage payloads.
    const sourceUrl = event.nativeEvent.url;
    if (sourceUrl && !isAllowedTurnstileUrl(sourceUrl)) {
      return;
    }
    try {
      const data = JSON.parse(event.nativeEvent.data) as {
        type?: string;
        token?: string;
        reason?: string;
      };
      if (data.type === "turnstile_ready") {
        setWidgetReady(true);
      } else if (
        data.type === "turnstile_token" &&
        typeof data.token === "string" &&
        data.token.trim()
      ) {
        settleWithToken(data.token.trim());
      } else if (data.type === "turnstile_error") {
        settleWithError(
          "Security verification couldn’t complete. Check your connection and try again.",
        );
      }
    } catch {
      // Ignore non-JSON messages from embedded frames
    }
  };

  const handleShouldStartLoad = (nav: WebViewNavigation): boolean => {
    if (nav.url.toLowerCase().startsWith("passluma://")) {
      const token = extractTurnstileTokenFromUrl(nav.url);
      if (token) {
        settleWithToken(token);
      } else {
        settleWithError("Complete the security verification and try again.");
      }
      return false;
    }
    // SEC-37: Restrict WebView navigation strictly to the configured Turnstile
    // verification host and Cloudflare challenge frames.
    return isAllowedTurnstileUrl(nav.url);
  };

  const isSending = request?.phase === "sending";
  const canvasBg = theme.dark ? "#13171B" : "#FFFFFF";
  const NativeWebView = useMemo(
    () => (request && verifyUri ? loadWebViewComponent() : null),
    [request, verifyUri],
  );
  const allowedOriginWhitelist = useMemo(
    () => [
      ...(verifyHost ? [`https://${verifyHost}`] : []),
      "https://challenges.cloudflare.com",
      "https://*.challenges.cloudflare.com",
      "passluma://*",
      "about:*",
    ],
    [verifyHost],
  );

  return (
    <Modal
      visible={Boolean(request && verifyUri)}
      animationType="fade"
      statusBarTranslucent
      onRequestClose={() => {
        if (isSending) return;
        settleWithError(
          "Security verification was cancelled. Try again to receive your code.",
        );
      }}
    >
      <SafeAreaView style={[styles.safe, { backgroundColor: canvasBg }]}>
        <View style={styles.brandHeader}>
          <Image
            source={passlumaLogo}
            style={styles.logo}
            resizeMode="contain"
          />
          <Text style={[styles.wordmark, { color: theme.textPrimary }]}>
            PASSLUMA
          </Text>
        </View>

        <View style={styles.stage}>
          {verifyUri && !isSending && NativeWebView ? (
            <NativeWebView
              key={request?.id}
              source={{ uri: verifyUri }}
              originWhitelist={allowedOriginWhitelist}
              javaScriptEnabled
              domStorageEnabled
              thirdPartyCookiesEnabled
              sharedCookiesEnabled
              injectedJavaScript={APP_MODE_INJECT_JS}
              onMessage={handleMessage}
              onShouldStartLoadWithRequest={handleShouldStartLoad}
              onError={() =>
                settleWithError(
                  "Couldn’t reach security verification. Check your connection and try again.",
                )
              }
              style={[
                styles.webview,
                { opacity: widgetReady ? 1 : 0 },
              ]}
              containerStyle={styles.webviewContainer}
            />
          ) : null}

          {!widgetReady || isSending ? (
            <View pointerEvents="none" style={styles.spinnerOverlay}>
              <ActivityIndicator size="large" color={theme.accentPrimary} />
            </View>
          ) : null}
        </View>
      </SafeAreaView>
    </Modal>
  );
}

const styles = StyleSheet.create({
  safe: {
    flex: 1,
  },
  brandHeader: {
    flexDirection: "row",
    alignItems: "center",
    gap: 8,
    paddingHorizontal: 20,
    paddingTop: 14,
    paddingBottom: 8,
  },
  logo: {
    width: 26,
    height: 26,
    borderRadius: 6,
  },
  wordmark: {
    fontSize: 16,
    fontWeight: "800",
    letterSpacing: 1.2,
  },
  stage: {
    flex: 1,
  },
  webviewContainer: {
    flex: 1,
    backgroundColor: "transparent",
  },
  webview: {
    flex: 1,
    backgroundColor: "transparent",
  },
  spinnerOverlay: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    alignItems: "center",
    justifyContent: "center",
  },
});
