import { Ionicons } from "@expo/vector-icons";
import { generateTotp } from "@passluma/vault-core";
import {
  CameraView,
  useCameraPermissions,
  type BarcodeScanningResult,
} from "expo-camera";
import { router, useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Alert,
  FlatList,
  KeyboardAvoidingView,
  Linking,
  Modal,
  Platform,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { GlassSurface } from "../../components/GlassSurface";
import { CardDivider, GroupedCard } from "../../components/GroupedCard";
import { VaultItemIcon } from "../../components/VaultItemIcon";
import { copySensitiveToClipboard } from "../../lib/clipboard";
import { safeGoBack } from "../../lib/navigation";
import {
  findBestMatchingLogin,
  findCompatible2faLogins,
  parseOtpauthMeta,
} from "../../lib/totp-helpers";
import { useVault } from "../../lib/vault-context";
import {
  entryTitle,
  isLoginItem,
  type MobileVaultEntry,
} from "../../lib/vault-helpers";
import { getMobileTheme } from "../../theme/tokens";

type TotpRowState = {
  code: string;
  expiresAt: number;
};

type AuthTab = "active" | "compatible";

export default function AuthenticatorToolScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { otpauth: otpauthParam } = useLocalSearchParams<{
    otpauth?: string;
  }>();
  const { authState, entries, upsertEntry, markItemUsed } = useVault();
  const [tab, setTab] = useState<AuthTab>("active");
  const [codes, setCodes] = useState<Record<string, TotpRowState>>({});

  // Add / Scan 2FA modal state
  const [addModalOpen, setAddModalOpen] = useState(false);
  const [scannerOpen, setScannerOpen] = useState(false);
  const [torchOn, setTorchOn] = useState(false);
  const [totpInput, setTotpInput] = useState("");
  const [selectedLoginId, setSelectedLoginId] = useState<string | "new">("new");
  const [loginSearch, setLoginSearch] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newAccount, setNewAccount] = useState("");
  const [cameraPermission, requestCameraPermission] = useCameraPermissions();
  const scanLockedRef = useRef(false);
  const consumedOtpauthRef = useRef<string | null>(null);

  const savedLogins = useMemo(
    () =>
      entries
        .filter((e) => !e.item.trashedAt && isLoginItem(e.item))
        .sort((a, b) =>
          entryTitle(a.item).localeCompare(entryTitle(b.item), undefined, {
            sensitivity: "base",
          }),
        ),
    [entries],
  );

  const totpEntries = useMemo(
    () =>
      savedLogins.filter(
        (e) => isLoginItem(e.item) && Boolean(e.item.totp?.trim()),
      ),
    [savedLogins],
  );

  const compatibleLogins = useMemo(
    () => findCompatible2faLogins(entries),
    [entries],
  );

  const parsedMeta = useMemo(() => parseOtpauthMeta(totpInput), [totpInput]);

  // F-07: Clear sensitive TOTP input immediately when vault locks
  useEffect(() => {
    if (authState !== "VAULT_UNLOCKED") {
      setTotpInput("");
      setAddModalOpen(false);
      setScannerOpen(false);
    }
  }, [authState]);

  const applyScannedOrLinkedTotp = useCallback(
    (rawUri: string, presetLoginId?: string) => {
      const trimmed = rawUri.trim();
      const meta = parseOtpauthMeta(trimmed);
      setTotpInput(trimmed);
      if (presetLoginId) {
        setSelectedLoginId(presetLoginId);
      } else {
        const best = findBestMatchingLogin(entries, meta);
        if (best) {
          setSelectedLoginId(best.id);
        } else {
          setSelectedLoginId("new");
          if (meta.issuer) setNewTitle(meta.issuer);
          if (meta.account) setNewAccount(meta.account);
        }
      }
      setAddModalOpen(true);
    },
    [entries],
  );

  // Auto-open when launched via otpauth:// deep link
  useEffect(() => {
    if (!otpauthParam || consumedOtpauthRef.current === otpauthParam) return;
    consumedOtpauthRef.current = otpauthParam;
    applyScannedOrLinkedTotp(otpauthParam);
  }, [otpauthParam, applyScannedOrLinkedTotp]);

  // PERF-15: Cache generated TOTP codes until their step expiresAt and tick
  // a lightweight 1s clock for the countdown instead of recomputing every HMAC every second.
  const [nowMs, setNowMs] = useState(() => Date.now());
  const codesRef = useRef<Record<string, TotpRowState>>({});
  useEffect(() => {
    if (totpEntries.length === 0) {
      codesRef.current = {};
      setCodes({});
      return;
    }
    let cancelled = false;
    const refreshExpired = async (now: number) => {
      const prev = codesRef.current;
      const toCompute: MobileVaultEntry[] = [];
      const next: Record<string, TotpRowState> = {};
      for (const entry of totpEntries) {
        if (!isLoginItem(entry.item) || !entry.item.totp) continue;
        const existing = prev[entry.id];
        if (existing && existing.expiresAt > now) {
          next[entry.id] = existing;
        } else {
          toCompute.push(entry);
        }
      }
      if (toCompute.length > 0) {
        const computed = await Promise.all(
          toCompute.map(async (entry) => {
            if (!isLoginItem(entry.item) || !entry.item.totp) return null;
            const res = await generateTotp(entry.item.totp, now).catch(
              () => null,
            );
            return res
              ? ([entry.id, { code: res.code, expiresAt: res.expiresAt }] as const)
              : null;
          }),
        );
        for (const pair of computed) {
          if (pair) next[pair[0]] = pair[1];
        }
      }
      if (!cancelled) {
        codesRef.current = next;
        if (
          toCompute.length > 0 ||
          Object.keys(next).length !== Object.keys(prev).length
        ) {
          setCodes(next);
        }
      }
    };
    const initialNow = Date.now();
    setNowMs(initialNow);
    void refreshExpired(initialNow);
    const timer = setInterval(() => {
      const tickNow = Date.now();
      setNowMs(tickNow);
      void refreshExpired(tickNow);
    }, 1000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [totpEntries]);

  const openAddModal = (presetLogin?: MobileVaultEntry) => {
    setTotpInput("");
    setLoginSearch("");
    setNewTitle("");
    setNewAccount("");
    setSelectedLoginId(presetLogin ? presetLogin.id : savedLogins[0]?.id ?? "new");
    setAddModalOpen(true);
  };

  const closeAddModal = () => {
    setAddModalOpen(false);
    setScannerOpen(false);
    setTorchOn(false);
    setTotpInput("");
    setLoginSearch("");
  };

  const openQrScanner = async () => {
    if (!cameraPermission?.granted) {
      const res = await requestCameraPermission();
      if (!res.granted) {
        Alert.alert(
          "Camera access required",
          "Enable camera permission in Settings to scan 2FA QR codes.",
        );
        return;
      }
    }
    scanLockedRef.current = false;
    setScannerOpen(true);
  };

  const handleBarcodeScanned = (result: BarcodeScanningResult) => {
    if (scanLockedRef.current) return;
    const data = result.data?.trim() ?? "";
    if (!data) return;
    const meta = parseOtpauthMeta(data);
    if (!meta.valid) {
      scanLockedRef.current = true;
      Alert.alert(
        "Not a 2FA QR code",
        "Point your camera at a TOTP authenticator QR code (otpauth://totp/...).",
        [{ text: "Try again", onPress: () => (scanLockedRef.current = false) }],
      );
      return;
    }
    scanLockedRef.current = true;
    setScannerOpen(false);
    setTorchOn(false);
    const keepTarget =
      selectedLoginId !== "new" ? selectedLoginId : undefined;
    applyScannedOrLinkedTotp(data, keepTarget);
  };

  const filteredLogins = useMemo(() => {
    const q = loginSearch.trim().toLowerCase();
    if (!q) return savedLogins.slice(0, 30);
    return savedLogins
      .filter((e) => {
        if (!isLoginItem(e.item)) return false;
        return (
          e.item.title.toLowerCase().includes(q) ||
          e.item.url.toLowerCase().includes(q) ||
          (e.item.email ?? "").toLowerCase().includes(q) ||
          e.item.username.toLowerCase().includes(q)
        );
      })
      .slice(0, 30);
  }, [savedLogins, loginSearch]);

  const handleSaveToken = () => {
    if (!parsedMeta.valid) {
      Alert.alert(
        "Invalid 2FA key",
        "Scan a 2FA QR code or paste a valid Base32 setup key or otpauth://totp URI.",
      );
      return;
    }
    const now = Date.now();
    const iso = new Date(now).toISOString();

    if (selectedLoginId !== "new") {
      const target = entries.find((e) => e.id === selectedLoginId);
      if (target && isLoginItem(target.item)) {
        const loginItem = target.item;
        const commitUpdate = () => {
          upsertEntry({
            ...target,
            revision: target.revision + 1,
            updatedAt: now,
            item: {
              ...loginItem,
              totp: parsedMeta.raw,
              updatedAt: iso,
            },
          });
          closeAddModal();
          setTab("active");
        };
        // SEC-38: Confirm before overwriting an existing TOTP secret.
        if (loginItem.totp && loginItem.totp !== parsedMeta.raw) {
          Alert.alert(
            "Replace existing 2FA key?",
            `"${loginItem.title || loginItem.url}" already has a 2FA authenticator key. Replacing it will overwrite the existing secret.`,
            [
              { text: "Cancel", style: "cancel" },
              {
                text: "Replace",
                style: "destructive",
                onPress: commitUpdate,
              },
            ],
          );
          return;
        }
        commitUpdate();
        return;
      }
    }

    const title =
      newTitle.trim() ||
      parsedMeta.issuer ||
      parsedMeta.account ||
      "2FA Account";
    const acct = newAccount.trim() || parsedMeta.account;
    const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(acct);
    const itemId =
      typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
        ? crypto.randomUUID()
        : `mob_${now.toString(36)}_${Math.random().toString(36).slice(2, 10)}`;

    upsertEntry({
      id: itemId,
      revision: 1,
      createdAt: now,
      updatedAt: now,
      item: {
        schema: 1,
        title,
        url: "",
        email: isEmail ? acct : undefined,
        username: isEmail ? "" : acct,
        password: "",
        totp: parsedMeta.raw,
        notes: "",
        favorite: false,
        custom: [],
        createdAt: iso,
        updatedAt: iso,
      },
    });
    closeAddModal();
    setTab("active");
  };

  const trackBg = theme.dark ? "#1E2328" : "#E5EBF0";
  const pillActiveBg = theme.dark ? "#2E343B" : "#FFFFFF";
  const badgeBg = theme.dark ? "#262C32" : "#E6ECEF";

  return (
    <SafeAreaView
      edges={["top"]}
      style={[styles.safe, { backgroundColor: theme.canvas }]}
    >
      {/* header: < | Authenticator | + */}
      <View style={styles.header}>
        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Back"
          onPress={() => safeGoBack("/(tabs)/tools")}
        >
          <GlassSurface
            interactive
            style={styles.circleBtn}
            fallbackStyle={{
              backgroundColor: theme.card,
              borderWidth: 1,
              borderColor: theme.cardBorder,
            }}
          >
            <Ionicons name="chevron-back" size={22} color={theme.textPrimary} />
          </GlassSurface>
        </Pressable>

        <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
          Authenticator
        </Text>

        <Pressable
          accessibilityRole="button"
          accessibilityLabel="Add 2FA token"
          onPress={() => openAddModal()}
        >
          <GlassSurface
            interactive
            tintColor={theme.accentPrimary}
            style={styles.circleBtn}
            fallbackStyle={{ backgroundColor: theme.accentPrimary }}
          >
            <Ionicons name="add" size={24} color="#FFFFFF" />
          </GlassSurface>
        </Pressable>
      </View>

      {/* Active / Compatible segmented control */}
      <View style={styles.segmentWrap}>
        <View style={[styles.segmentTrack, { backgroundColor: trackBg }]}>
          {(
            [
              { key: "active", label: "Active" },
              {
                key: "compatible",
                label:
                  compatibleLogins.length > 0
                    ? `Compatible (${compatibleLogins.length})`
                    : "Compatible",
              },
            ] as const
          ).map((item) => {
            const active = tab === item.key;
            return (
              <Pressable
                key={item.key}
                accessibilityRole="tab"
                accessibilityState={{ selected: active }}
                onPress={() => setTab(item.key)}
                style={[
                  styles.segmentBtn,
                  active && { backgroundColor: pillActiveBg },
                ]}
              >
                <Text
                  style={[
                    styles.segmentLabel,
                    { color: active ? theme.textPrimary : theme.textMuted },
                  ]}
                >
                  {item.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </View>

      {tab === "active" ? (
        totpEntries.length === 0 ? (
          <View style={styles.emptyCenter}>
            <View style={[styles.emptyBadge, { backgroundColor: badgeBg }]}>
              <Ionicons
                name="laptop-outline"
                size={26}
                color={theme.textPrimary}
              />
            </View>
            <Text style={[styles.emptyHeading, { color: theme.textPrimary }]}>
              Turn on 2FA for your{"\n"}saved logins
            </Text>
            <Text style={[styles.emptyBody, { color: theme.textMuted }]}>
              2-factor authentication (2FA) adds an extra layer of security to
              accounts.
            </Text>
            <Pressable
              accessibilityRole="button"
              onPress={() => openAddModal()}
              style={({ pressed }) => [
                styles.primaryPill,
                {
                  backgroundColor: theme.accentPrimary,
                  opacity: pressed ? 0.85 : 1,
                },
              ]}
            >
              <Text style={styles.primaryPillText}>Add 2FA token</Text>
            </Pressable>
          </View>
        ) : (
          <FlatList
            data={totpEntries}
            keyExtractor={(entry) => entry.id}
            contentContainerStyle={styles.content}
            initialNumToRender={16}
            maxToRenderPerBatch={16}
            windowSize={7}
            removeClippedSubviews
            ListHeaderComponent={
              <Text
                style={{
                  fontSize: 13,
                  fontWeight: "600",
                  textTransform: "uppercase",
                  letterSpacing: 0.5,
                  color: theme.textMuted,
                  marginBottom: 8,
                  marginLeft: 4,
                }}
              >
                {`${totpEntries.length} active tokens`}
              </Text>
            }
            renderItem={({ item: entry, index: idx }) => {
              const state = codes[entry.id];
              const remainingSeconds = state
                ? Math.max(0, Math.ceil((state.expiresAt - nowMs) / 1000))
                : null;
              const login = isLoginItem(entry.item) ? entry.item : null;
              const acct = login?.email || login?.username || "";
              const isFirst = idx === 0;
              const isLast = idx === totpEntries.length - 1;
              return (
                <View
                  style={{
                    backgroundColor: theme.card,
                    borderLeftWidth: 1,
                    borderRightWidth: 1,
                    borderTopWidth: isFirst ? 1 : 0,
                    borderBottomWidth: isLast ? 1 : 0,
                    borderColor: theme.cardBorder,
                    borderTopLeftRadius: isFirst ? 18 : 0,
                    borderTopRightRadius: isFirst ? 18 : 0,
                    borderBottomLeftRadius: isLast ? 18 : 0,
                    borderBottomRightRadius: isLast ? 18 : 0,
                    overflow: "hidden",
                  }}
                >
                  {idx > 0 ? <CardDivider /> : null}
                  <Pressable
                    accessibilityRole="button"
                    disabled={!state}
                    onPress={() => {
                      if (!state) return;
                      markItemUsed(entry.id);
                      void copySensitiveToClipboard(state.code).then(() =>
                        Alert.alert(
                          "Copied",
                          "2FA code copied (auto-clears in 30s).",
                        ),
                      );
                    }}
                    style={styles.row}
                  >
                    <VaultItemIcon item={entry.item} size="sm" />
                    <View style={styles.col}>
                      <Text
                        numberOfLines={1}
                        style={[styles.title, { color: theme.textPrimary }]}
                      >
                        {entryTitle(entry.item)}
                      </Text>
                      {acct ? (
                        <Text
                          numberOfLines={1}
                          style={[styles.sub, { color: theme.textMuted }]}
                        >
                          {acct}
                        </Text>
                      ) : null}
                      <Text
                        style={[styles.code, { color: theme.accentBright }]}
                      >
                        {state
                          ? `${state.code.slice(0, 3)} ${state.code.slice(3)}`
                          : "••• •••"}
                      </Text>
                    </View>
                    <Text style={[styles.timer, { color: theme.textMuted }]}>
                      {remainingSeconds !== null ? `${remainingSeconds}s` : "—"}
                    </Text>
                    <Pressable
                      accessibilityRole="button"
                      accessibilityLabel="Open login details"
                      onPress={() =>
                        router.push({
                          pathname: "/item/[id]",
                          params: { id: entry.id },
                        })
                      }
                      style={styles.chevronBtn}
                    >
                      <Ionicons
                        name="chevron-forward"
                        size={18}
                        color={theme.textMuted}
                      />
                    </Pressable>
                  </Pressable>
                </View>
              );
            }}
          />
        )
      ) : compatibleLogins.length === 0 ? (
        <View style={styles.emptyCenter}>
          <View style={[styles.emptyBadge, { backgroundColor: badgeBg }]}>
            <Ionicons
              name="shield-checkmark-outline"
              size={26}
              color={theme.accentBright}
            />
          </View>
          <Text style={[styles.emptyHeading, { color: theme.textPrimary }]}>
            You’re all caught up
          </Text>
          <Text style={[styles.emptyBody, { color: theme.textMuted }]}>
            None of your remaining saved logins are missing 2FA on our
            compatible sites list. You can still add a 2FA token to any account.
          </Text>
          <Pressable
            accessibilityRole="button"
            onPress={() => openAddModal()}
            style={({ pressed }) => [
              styles.primaryPill,
              {
                backgroundColor: theme.accentPrimary,
                opacity: pressed ? 0.85 : 1,
              },
            ]}
          >
            <Text style={styles.primaryPillText}>Add 2FA token</Text>
          </Pressable>
        </View>
      ) : (
        <ScrollView contentContainerStyle={styles.content}>
          <GroupedCard label="Ready for 2FA">
            {compatibleLogins.map(({ entry, setupUrl }, idx) => {
              const login = isLoginItem(entry.item) ? entry.item : null;
              const acct = login?.email || login?.username || "";
              return (
                <View key={entry.id}>
                  {idx > 0 ? <CardDivider /> : null}
                  <Pressable
                    accessibilityRole="button"
                    onPress={() =>
                      Alert.alert(
                        `Turn on 2FA for ${entryTitle(entry.item)}`,
                        "Open the site's 2FA settings to get a QR code or setup key, then scan or paste it in PassLuma.",
                        [
                          { text: "Cancel", style: "cancel" },
                          {
                            text: "Open 2FA settings",
                            onPress: () => void Linking.openURL(setupUrl),
                          },
                          {
                            text: "Add 2FA token",
                            onPress: () => openAddModal(entry),
                          },
                        ],
                      )
                    }
                    style={styles.row}
                  >
                    <VaultItemIcon item={entry.item} size="sm" />
                    <View style={styles.col}>
                      <Text
                        numberOfLines={1}
                        style={[styles.title, { color: theme.textPrimary }]}
                      >
                        {entryTitle(entry.item)}
                      </Text>
                      {acct ? (
                        <Text
                          numberOfLines={1}
                          style={[styles.sub, { color: theme.textMuted }]}
                        >
                          {acct}
                        </Text>
                      ) : null}
                    </View>
                    <View
                      style={[
                        styles.setupChip,
                        { backgroundColor: theme.accentSoft },
                      ]}
                    >
                      <Text
                        style={{
                          color: theme.accentBright,
                          fontSize: 13,
                          fontWeight: "600",
                        }}
                      >
                        Set up
                      </Text>
                    </View>
                  </Pressable>
                </View>
              );
            })}
          </GroupedCard>
        </ScrollView>
      )}

      {/* Add / Attach 2FA Token Modal */}
      <Modal
        animationType="slide"
        presentationStyle="pageSheet"
        visible={addModalOpen}
        onRequestClose={closeAddModal}
      >
        <SafeAreaView
          edges={["top", "bottom"]}
          style={[styles.safe, { backgroundColor: theme.canvas }]}
        >
          <KeyboardAvoidingView
            behavior={Platform.OS === "ios" ? "padding" : "height"}
            style={styles.flex}
          >
            <View style={styles.header}>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Close"
                onPress={closeAddModal}
              >
                <GlassSurface
                  interactive
                  style={styles.circleBtn}
                  fallbackStyle={{
                    backgroundColor: theme.card,
                    borderWidth: 1,
                    borderColor: theme.cardBorder,
                  }}
                >
                  <Ionicons name="close" size={22} color={theme.textPrimary} />
                </GlassSurface>
              </Pressable>
              <Text style={[styles.headerTitle, { color: theme.textPrimary }]}>
                Add 2FA token
              </Text>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel="Save 2FA token"
                disabled={!parsedMeta.valid}
                onPress={handleSaveToken}
                style={{ opacity: parsedMeta.valid ? 1 : 0.4 }}
              >
                <GlassSurface
                  interactive={parsedMeta.valid}
                  tintColor={theme.accentPrimary}
                  style={styles.circleBtn}
                  fallbackStyle={{ backgroundColor: theme.accentPrimary }}
                >
                  <Ionicons name="checkmark" size={22} color="#FFFFFF" />
                </GlassSurface>
              </Pressable>
            </View>

            <ScrollView
              contentContainerStyle={styles.content}
              keyboardShouldPersistTaps="handled"
            >
              <Pressable
                accessibilityRole="button"
                onPress={() => void openQrScanner()}
                style={({ pressed }) => [
                  styles.scanBtn,
                  {
                    backgroundColor: theme.accentPrimary,
                    opacity: pressed ? 0.88 : 1,
                  },
                ]}
              >
                <Ionicons name="qr-code-outline" size={20} color="#FFFFFF" />
                <Text style={styles.primaryPillText}>Scan QR code</Text>
              </Pressable>

              <GroupedCard label="Or enter setup key">
                <View style={styles.field}>
                  <Text style={[styles.fieldLabel, { color: theme.textMuted }]}>
                    2FA secret or otpauth:// URI
                  </Text>
                  <TextInput
                    autoCapitalize="none"
                    autoCorrect={false}
                    placeholder="JBSWY3DPEHPK3PXP or otpauth://totp/..."
                    placeholderTextColor={theme.textMuted}
                    style={[styles.input, { color: theme.textPrimary }]}
                    value={totpInput}
                    onChangeText={(val) => {
                      setTotpInput(val);
                      const meta = parseOtpauthMeta(val);
                      if (meta.valid && (meta.issuer || meta.account)) {
                        const best = findBestMatchingLogin(entries, meta);
                        if (best) {
                          setSelectedLoginId(best.id);
                        } else if (selectedLoginId === "new") {
                          if (meta.issuer && !newTitle) setNewTitle(meta.issuer);
                          if (meta.account && !newAccount)
                            setNewAccount(meta.account);
                        }
                      }
                    }}
                  />
                  {totpInput.trim().length > 0 ? (
                    <Text
                      style={{
                        fontSize: 12,
                        marginTop: 6,
                        color: parsedMeta.valid ? "#5CC98B" : theme.danger,
                      }}
                    >
                      {parsedMeta.valid
                        ? parsedMeta.issuer
                          ? `Valid 2FA key · ${parsedMeta.issuer}${parsedMeta.account ? ` (${parsedMeta.account})` : ""}`
                          : "Valid 2FA setup key"
                        : "Enter a valid Base32 secret or otpauth://totp/ URI"}
                    </Text>
                  ) : null}
                </View>
              </GroupedCard>

              <GroupedCard label="Attach to login">
                <Pressable
                  accessibilityRole="button"
                  onPress={() => setSelectedLoginId("new")}
                  style={styles.pickRow}
                >
                  <Ionicons
                    name={
                      selectedLoginId === "new"
                        ? "radio-button-on"
                        : "radio-button-off"
                    }
                    size={20}
                    color={
                      selectedLoginId === "new"
                        ? theme.accentBright
                        : theme.textMuted
                    }
                  />
                  <Text
                    style={[
                      styles.pickTitle,
                      { color: theme.textPrimary, fontWeight: "600" },
                    ]}
                  >
                    Create new login item
                  </Text>
                </Pressable>

                {selectedLoginId === "new" ? (
                  <>
                    <CardDivider />
                    <View style={styles.field}>
                      <Text
                        style={[styles.fieldLabel, { color: theme.textMuted }]}
                      >
                        Item name
                      </Text>
                      <TextInput
                        placeholder={parsedMeta.issuer || "e.g. GitHub"}
                        placeholderTextColor={theme.textMuted}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={newTitle}
                        onChangeText={setNewTitle}
                      />
                    </View>
                    <CardDivider />
                    <View style={styles.field}>
                      <Text
                        style={[styles.fieldLabel, { color: theme.textMuted }]}
                      >
                        Account / Email (optional)
                      </Text>
                      <TextInput
                        autoCapitalize="none"
                        placeholder={parsedMeta.account || "you@example.com"}
                        placeholderTextColor={theme.textMuted}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={newAccount}
                        onChangeText={setNewAccount}
                      />
                    </View>
                  </>
                ) : null}

                {savedLogins.length > 0 ? (
                  <>
                    <CardDivider />
                    <View style={styles.field}>
                      <TextInput
                        autoCapitalize="none"
                        placeholder="Search saved logins..."
                        placeholderTextColor={theme.textMuted}
                        style={[styles.input, { color: theme.textPrimary }]}
                        value={loginSearch}
                        onChangeText={setLoginSearch}
                      />
                    </View>
                    {filteredLogins.map((entry) => {
                      const selected = selectedLoginId === entry.id;
                      const login = isLoginItem(entry.item) ? entry.item : null;
                      const acct = login?.email || login?.username || "";
                      return (
                        <View key={entry.id}>
                          <CardDivider />
                          <Pressable
                            accessibilityRole="button"
                            onPress={() => setSelectedLoginId(entry.id)}
                            style={styles.pickRow}
                          >
                            <Ionicons
                              name={
                                selected
                                  ? "radio-button-on"
                                  : "radio-button-off"
                              }
                              size={20}
                              color={
                                selected ? theme.accentBright : theme.textMuted
                              }
                            />
                            <VaultItemIcon item={entry.item} size="sm" />
                            <View style={styles.col}>
                              <Text
                                numberOfLines={1}
                                style={[
                                  styles.pickTitle,
                                  { color: theme.textPrimary },
                                ]}
                              >
                                {entryTitle(entry.item)}
                              </Text>
                              {acct ? (
                                <Text
                                  numberOfLines={1}
                                  style={[styles.sub, { color: theme.textMuted }]}
                                >
                                  {acct}
                                </Text>
                              ) : null}
                            </View>
                          </Pressable>
                        </View>
                      );
                    })}
                  </>
                ) : null}
              </GroupedCard>
            </ScrollView>
          </KeyboardAvoidingView>
        </SafeAreaView>

        {/* Full-screen QR Camera Scanner Overlay */}
        <Modal
          animationType="fade"
          visible={scannerOpen}
          onRequestClose={() => setScannerOpen(false)}
        >
          <View style={styles.scannerRoot}>
            <CameraView
              style={StyleSheet.absoluteFill}
              facing="back"
              enableTorch={torchOn}
              barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
              onBarcodeScanned={handleBarcodeScanned}
            />
            <SafeAreaView edges={["top", "bottom"]} style={styles.scannerUi}>
              <View style={styles.scannerHeader}>
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel="Close scanner"
                  onPress={() => {
                    setScannerOpen(false);
                    setTorchOn(false);
                  }}
                  style={styles.scannerBtn}
                >
                  <Ionicons name="close" size={24} color="#FFFFFF" />
                </Pressable>
                <Text style={styles.scannerTitle}>Scan 2FA QR code</Text>
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel="Toggle flashlight"
                  onPress={() => setTorchOn((v) => !v)}
                  style={styles.scannerBtn}
                >
                  <Ionicons
                    name={torchOn ? "flash" : "flash-outline"}
                    size={22}
                    color="#FFFFFF"
                  />
                </Pressable>
              </View>
              <View style={styles.viewfinderWrap}>
                <View style={styles.viewfinder} />
                <Text style={styles.scannerHint}>
                  Align the website’s 2FA QR code inside the frame
                </Text>
              </View>
              <View style={{ height: 48 }} />
            </SafeAreaView>
          </View>
        </Modal>
      </Modal>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  flex: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  circleBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: {
    fontSize: 18,
    fontWeight: "700",
  },
  segmentWrap: {
    paddingHorizontal: 16,
    paddingBottom: 14,
  },
  segmentTrack: {
    flexDirection: "row",
    borderRadius: 999,
    padding: 3,
  },
  segmentBtn: {
    flex: 1,
    paddingVertical: 8,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  segmentLabel: {
    fontSize: 14,
    fontWeight: "600",
  },
  emptyCenter: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    paddingHorizontal: 32,
    paddingBottom: 64,
  },
  emptyBadge: {
    width: 56,
    height: 56,
    borderRadius: 16,
    borderCurve: "continuous",
    alignItems: "center",
    justifyContent: "center",
    marginBottom: 20,
  },
  emptyHeading: {
    fontSize: 26,
    fontWeight: "700",
    textAlign: "center",
    letterSpacing: -0.4,
    marginBottom: 10,
  },
  emptyBody: {
    fontSize: 15,
    textAlign: "center",
    lineHeight: 21,
    marginBottom: 24,
  },
  primaryPill: {
    paddingHorizontal: 26,
    height: 48,
    borderRadius: 999,
    alignItems: "center",
    justifyContent: "center",
  },
  primaryPillText: {
    color: "#FFFFFF",
    fontSize: 16,
    fontWeight: "600",
  },
  scanBtn: {
    height: 50,
    borderRadius: 999,
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 10,
    marginBottom: 16,
  },
  content: { paddingHorizontal: 16, paddingBottom: 40 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    padding: 14,
    gap: 12,
  },
  col: { flex: 1 },
  title: { fontSize: 15, fontWeight: "600" },
  sub: { fontSize: 13, marginTop: 1 },
  code: { fontSize: 20, fontWeight: "700", letterSpacing: 2, marginTop: 3 },
  timer: { fontSize: 13, fontWeight: "600" },
  chevronBtn: { paddingLeft: 4, paddingVertical: 6 },
  setupChip: {
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 999,
  },
  field: { paddingHorizontal: 16, paddingVertical: 12 },
  fieldLabel: { fontSize: 12, marginBottom: 4 },
  input: { fontSize: 16, paddingVertical: 2 },
  pickRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 12,
    gap: 12,
  },
  pickTitle: { fontSize: 15, fontWeight: "500" },
  scannerRoot: { flex: 1, backgroundColor: "#000000" },
  scannerUi: {
    flex: 1,
    justifyContent: "space-between",
    paddingHorizontal: 16,
  },
  scannerHeader: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingVertical: 10,
  },
  scannerBtn: {
    width: 42,
    height: 42,
    borderRadius: 21,
    backgroundColor: "rgba(0,0,0,0.55)",
    alignItems: "center",
    justifyContent: "center",
  },
  scannerTitle: {
    color: "#FFFFFF",
    fontSize: 17,
    fontWeight: "700",
  },
  viewfinderWrap: {
    alignItems: "center",
    gap: 18,
  },
  viewfinder: {
    width: 240,
    height: 240,
    borderRadius: 24,
    borderWidth: 2.5,
    borderColor: "#2BB8CE",
    backgroundColor: "transparent",
  },
  scannerHint: {
    color: "#FFFFFF",
    fontSize: 14,
    fontWeight: "500",
    textAlign: "center",
    backgroundColor: "rgba(0,0,0,0.55)",
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 999,
    overflow: "hidden",
  },
});
