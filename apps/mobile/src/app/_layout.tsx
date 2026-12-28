import { Ionicons } from "@expo/vector-icons";
import * as Linking from "expo-linking";
import { router, Stack, useSegments } from "expo-router";
import { StatusBar } from "expo-status-bar";
import { Component, useEffect, useState, type ReactNode } from "react";
import {
  AppState,
  Image,
  Pressable,
  StyleSheet,
  Text,
  View,
  useColorScheme,
} from "react-native";
import {
  SafeAreaProvider,
  useSafeAreaInsets,
} from "react-native-safe-area-context";
import passlumaLogo from "../../assets/icon.png";
import { TurnstileModalHost } from "../components/TurnstileModal";
import { initMobileCryptoRuntime } from "../lib/crypto-runtime";
import { hotUpdater, isHotUpdaterEnabled } from "../lib/hot-updater";
import { useVault, VaultProvider } from "../lib/vault-context";
import { getMobileTheme } from "../theme/tokens";

initMobileCryptoRuntime();

/**
 * Enforces root-level lock redirect and renders an opaque privacy curtain whenever
 * the app moves to `inactive`/`background` (INV-02, F-07).
 */
function RootShell() {
  const theme = getMobileTheme(useColorScheme());
  const insets = useSafeAreaInsets();
  const { authState, authReady, liveShareBanner, dismissLiveShareBanner } =
    useVault();
  const segments = useSegments();

  useEffect(() => {
    if (!liveShareBanner) return;
    const timer = setTimeout(() => {
      dismissLiveShareBanner();
    }, 6000);
    return () => clearTimeout(timer);
  }, [dismissLiveShareBanner, liveShareBanner]);
  const [obscured, setObscured] = useState(AppState.currentState !== "active");
  const [pendingOtpauth, setPendingOtpauth] = useState<string | null>(null);
  const [pendingPairUri, setPendingPairUri] = useState<string | null>(null);
  const [pendingShareLink, setPendingShareLink] = useState<{
    shareId?: string;
    claim?: string;
  } | null>(null);

  useEffect(() => {
    const sub = AppState.addEventListener("change", (next) => {
      setObscured(next !== "active");
    });
    return () => sub.remove();
  }, []);

  // Capture otpauth://totp/..., passluma://pair?..., and passluma://tools/sharing deep links
  useEffect(() => {
    const capture = (rawUrl: string | null) => {
      if (!rawUrl) return;
      const trimmed = rawUrl.trim();
      if (/^otpauth:\/\/totp\//i.test(trimmed)) {
        setPendingOtpauth(trimmed);
        return;
      }
      if (/^passluma:\/\/pair(?:\?|$)/i.test(trimmed)) {
        setPendingPairUri(trimmed);
        return;
      }
      if (/^passluma:\/\/(?:tools\/)?sharing/i.test(trimmed)) {
        try {
          const parsed = new URL(trimmed);
          const rawShareId = parsed.searchParams.get("shareId")?.trim() ?? "";
          const hashParams = new URLSearchParams(parsed.hash.replace(/^#/, ""));
          const rawClaim = (
            parsed.searchParams.get("claim") ??
            hashParams.get("claim") ??
            ""
          ).trim();
          const shareId = /^[A-Za-z0-9_-]{8,128}$/.test(rawShareId)
            ? rawShareId
            : undefined;
          const claim = /^[A-Za-z0-9_-]{16,128}$/.test(rawClaim)
            ? rawClaim
            : undefined;
          setPendingShareLink({
            ...(shareId ? { shareId } : {}),
            ...(claim ? { claim } : {}),
          });
        } catch {
          setPendingShareLink({});
        }
      }
    };
    void Linking.getInitialURL().then(capture).catch(() => {});
    const sub = Linking.addEventListener("url", ({ url }) => capture(url));
    return () => sub.remove();
  }, []);

  useEffect(() => {
    if (!authReady || !pendingPairUri) return;
    if (authState === "VAULT_UNLOCKED") {
      const uri = pendingPairUri;
      setPendingPairUri(null);
      router.push({
        pathname: "/tools/add-device-qr",
        params: { pairUri: uri },
      });
    } else if (authState === "UNAUTHENTICATED") {
      // Redirected from system QR scanner while signed out: go straight to Login.
      setPendingPairUri(null);
      router.replace({
        pathname: "/(auth)/email",
        params: { mode: "login" },
      });
    } else if (authState === "REVOKED_WIPING") {
      setPendingPairUri(null);
    }
  }, [authReady, authState, pendingPairUri]);

  useEffect(() => {
    if (!pendingOtpauth) return;
    if (authState === "VAULT_UNLOCKED") {
      const uri = pendingOtpauth;
      setPendingOtpauth(null);
      router.push({
        pathname: "/tools/authenticator",
        params: { otpauth: uri },
      });
    } else if (
      authState === "UNAUTHENTICATED" ||
      authState === "REVOKED_WIPING"
    ) {
      setPendingOtpauth(null);
    }
  }, [authState, pendingOtpauth]);

  useEffect(() => {
    if (!pendingShareLink) return;
    if (authState === "VAULT_UNLOCKED") {
      const target = pendingShareLink;
      setPendingShareLink(null);
      router.push({
        pathname: "/tools/sharing",
        params: {
          ...(target.shareId ? { shareId: target.shareId } : {}),
          ...(target.claim ? { claim: target.claim } : {}),
        },
      });
    } else if (authState === "REVOKED_WIPING") {
      setPendingShareLink(null);
    }
  }, [authState, pendingShareLink]);

  useEffect(() => {
    const first = segments[0];
    const inProtected =
      first === "(tabs)" ||
      first === "item" ||
      first === "tools" ||
      first === "settings";
    if (!inProtected) return;

    if (authState === "VAULT_LOCKED" || authState === "REVOKED_WIPING") {
      router.replace("/(auth)/master-password");
    } else if (authState === "UNAUTHENTICATED") {
      router.replace("/");
    }
  }, [authState, segments]);

  return (
    <View style={styles.root}>
      <StatusBar style={theme.dark ? "light" : "dark"} />
      <Stack
        screenOptions={{
          headerShown: false,
          contentStyle: { backgroundColor: theme.canvas },
        }}
      />
      <TurnstileModalHost />
      {authState === "VAULT_UNLOCKED" && liveShareBanner && !obscured ? (
        <View
          pointerEvents="box-none"
          style={[styles.bannerWrap, { top: Math.max(insets.top, 12) + 6 }]}
        >
          <Pressable
            accessibilityRole="button"
            onPress={() => {
              dismissLiveShareBanner();
              router.push("/tools/sharing");
            }}
            style={({ pressed }) => [
              styles.bannerCard,
              {
                backgroundColor: theme.card,
                borderColor: theme.accentPrimary,
                opacity: pressed ? 0.9 : 1,
              },
            ]}
          >
            <View
              style={[
                styles.bannerIcon,
                { backgroundColor: theme.accentSoft },
              ]}
            >
              <Ionicons
                name="people-outline"
                size={20}
                color={theme.accentBright}
              />
            </View>
            <View style={styles.bannerCol}>
              <Text
                numberOfLines={1}
                style={[styles.bannerTitle, { color: theme.textPrimary }]}
              >
                New login shared with you
              </Text>
              <Text
                numberOfLines={1}
                style={[styles.bannerBody, { color: theme.textMuted }]}
              >
                {liveShareBanner.ownerEmail} shared &quot;
                {liveShareBanner.itemTitle}&quot;
              </Text>
            </View>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel="Dismiss notification"
              hitSlop={10}
              onPress={(e) => {
                e.stopPropagation();
                dismissLiveShareBanner();
              }}
              style={styles.bannerClose}
            >
              <Ionicons name="close" size={18} color={theme.textMuted} />
            </Pressable>
          </Pressable>
        </View>
      ) : null}
      {obscured ? (
        <View
          accessibilityElementsHidden
          importantForAccessibility="no-hide-descendants"
          style={[styles.curtain, { backgroundColor: theme.canvas }]}
        >
          <Image
            source={passlumaLogo}
            style={styles.curtainLogo}
            resizeMode="contain"
          />
        </View>
      ) : null}
    </View>
  );
}

type ErrorBoundaryProps = {
  children: ReactNode;
};

type ErrorBoundaryState = {
  hasError: boolean;
};

class MobileErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  override state: ErrorBoundaryState = { hasError: false };

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  override render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }
    return (
      <MobileErrorFallback
        onRetry={() => this.setState({ hasError: false })}
      />
    );
  }
}

function MobileErrorFallback({ onRetry }: { onRetry: () => void }) {
  const theme = getMobileTheme(useColorScheme());
  return (
    <View
      style={[
        styles.errorContainer,
        { backgroundColor: theme.canvas },
      ]}
    >
      <Image
        source={passlumaLogo}
        style={styles.curtainLogo}
        resizeMode="contain"
      />
      <Text style={[styles.errorTitle, { color: theme.textPrimary }]}>
        Something went wrong
      </Text>
      <Text style={[styles.errorBody, { color: theme.textMuted }]}>
        PassLuma hit an unexpected display error. Your encrypted vault is safe.
      </Text>
      <Pressable
        accessibilityRole="button"
        onPress={onRetry}
        style={({ pressed }) => [
          styles.errorButton,
          {
            backgroundColor: theme.accentPrimary,
            opacity: pressed ? 0.85 : 1,
          },
        ]}
      >
        <Text style={styles.errorButtonText}>Try again</Text>
      </Pressable>
    </View>
  );
}

function RootLayout() {
  return (
    <SafeAreaProvider>
      <MobileErrorBoundary>
        <VaultProvider>
          <RootShell />
        </VaultProvider>
      </MobileErrorBoundary>
    </SafeAreaProvider>
  );
}

export default isHotUpdaterEnabled
  ? hotUpdater.wrap({
      updateStrategy: "fingerprint",
      reloadOnForceUpdate: true,
    })(RootLayout)
  : RootLayout;

const styles = StyleSheet.create({
  root: { flex: 1 },
  curtain: {
    position: "absolute",
    top: 0,
    right: 0,
    bottom: 0,
    left: 0,
    alignItems: "center",
    justifyContent: "center",
    zIndex: 9999,
  },
  curtainLogo: {
    width: 96,
    height: 96,
    borderRadius: 24,
  },
  bannerWrap: {
    position: "absolute",
    left: 16,
    right: 16,
    zIndex: 9000,
  },
  bannerCard: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    borderRadius: 16,
    borderWidth: 1,
    paddingHorizontal: 14,
    paddingVertical: 12,
    shadowColor: "#000000",
    shadowOpacity: 0.25,
    shadowRadius: 12,
    shadowOffset: { width: 0, height: 6 },
    elevation: 8,
  },
  bannerIcon: {
    width: 38,
    height: 38,
    borderRadius: 12,
    alignItems: "center",
    justifyContent: "center",
  },
  bannerCol: {
    flex: 1,
    gap: 2,
  },
  bannerTitle: {
    fontSize: 15,
    fontWeight: "600",
  },
  bannerBody: {
    fontSize: 13,
    fontWeight: "400",
  },
  bannerClose: {
    padding: 4,
  },
  errorContainer: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 32,
    gap: 14,
  },
  errorTitle: {
    fontSize: 22,
    fontWeight: "600",
    textAlign: "center",
    marginTop: 8,
  },
  errorBody: {
    fontSize: 15,
    lineHeight: 22,
    textAlign: "center",
  },
  errorButton: {
    marginTop: 12,
    paddingHorizontal: 28,
    paddingVertical: 14,
    borderRadius: 999,
  },
  errorButtonText: {
    color: "#ffffff",
    fontSize: 16,
    fontWeight: "600",
  },
});
