import { Ionicons } from "@expo/vector-icons";
import { router, useLocalSearchParams } from "expo-router";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  AppState,
  FlatList,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
  useColorScheme,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { CardDivider, GroupedCard } from "../components/GroupedCard";
import { VaultItemIcon } from "../components/VaultItemIcon";
import { copySensitiveToClipboard } from "../lib/clipboard";
import {
  cancelAutofill,
  completeAutofill,
  hasActiveAutofillSession,
} from "../lib/native-autofill";
import { safeGoBack } from "../lib/navigation";
import { useVault } from "../lib/vault-context";
import {
  entrySubtitle,
  entryTitle,
  isLoginItem,
  type MobileVaultEntry,
} from "../lib/vault-helpers";
import { getMobileTheme } from "../theme/tokens";

/**
 * Deep-link target for `passluma://autofill?itemId=...&domain=...&app=...&session=1`
 * launched by Android `PassLumaAutofillActivity`.
 * - Auto-prompts biometrics when locked.
 * - Immediately fills via `EXTRA_AUTHENTICATION_RESULT` when a specific item was tapped,
 *   or presents a searchable login picker for native apps & unmatched domains.
 */
export default function AutofillScreen() {
  const theme = getMobileTheme(useColorScheme());
  const { itemId, domain, app, session } = useLocalSearchParams<{
    itemId?: string;
    domain?: string;
    app?: string;
    session?: string;
  }>();
  const {
    authState,
    biometricsEnabled,
    entries,
    markItemUsed,
    unlockWithBiometric,
    unlockWithMasterPassword,
    clearPendingOnboardingPassword,
  } = useVault();
  const [password, setPassword] = useState("");
  const [unlocking, setUnlocking] = useState(false);
  const [search, setSearch] = useState("");
  const [inSession, setInSession] = useState(session === "1");
  const autoPromptedRef = useRef(false);
  const autoFilledRef = useRef(false);

  useEffect(() => {
    autoFilledRef.current = false;
    void hasActiveAutofillSession().then((active) => {
      setInSession(active);
    });
  }, [session, itemId, domain, app]);

  const handleClose = useCallback(() => {
    if (inSession) {
      void cancelAutofill();
    } else {
      safeGoBack("/(tabs)");
    }
  }, [inSession]);

  const fillEntry = useCallback(
    async (entry: MobileVaultEntry) => {
      if (!isLoginItem(entry.item)) return;
      const username = entry.item.username || entry.item.email || "";
      if (inSession) {
        const ok = await completeAutofill(username, entry.item.password);
        markItemUsed(entry.id);
        if (ok) {
          router.replace("/(tabs)");
          return;
        }
      } else {
        markItemUsed(entry.id);
      }
      await copySensitiveToClipboard(entry.item.password);
      Alert.alert("Copied", "Password copied (auto-clears in 30s).");
    },
    [inSession, markItemUsed],
  );

  const handleBiometric = useCallback(
    async (silent = false) => {
      if (unlocking) return;
      setUnlocking(true);
      try {
        const ok = await unlockWithBiometric();
        if (!ok && !silent) {
          Alert.alert("Cancelled", "Use your Master Password to unlock.");
        }
      } catch (err) {
        Alert.alert(
          "Biometric failed",
          err instanceof Error ? err.message : "Try your Master Password.",
        );
      } finally {
        setUnlocking(false);
      }
    },
    [unlocking, unlockWithBiometric],
  );

  // Auto-prompt biometrics when opened locked for Autofill
  useEffect(() => {
    if (
      authState !== "VAULT_LOCKED" ||
      !biometricsEnabled ||
      autoPromptedRef.current
    ) {
      return;
    }
    const trigger = () => {
      if (autoPromptedRef.current || AppState.currentState !== "active") return;
      autoPromptedRef.current = true;
      void handleBiometric(true);
    };
    if (AppState.currentState === "active") {
      trigger();
      return;
    }
    const sub = AppState.addEventListener("change", trigger);
    return () => sub.remove();
  }, [authState, biometricsEnabled, handleBiometric]);

  const matchedEntry = useMemo(
    () => (itemId ? entries.find((e) => e.id === itemId) : undefined),
    [entries, itemId],
  );

  // Immediately deliver the tapped login back to Chrome/app once unlocked
  useEffect(() => {
    if (
      authState !== "VAULT_UNLOCKED" ||
      !inSession ||
      !matchedEntry ||
      !isLoginItem(matchedEntry.item) ||
      autoFilledRef.current
    ) {
      return;
    }
    autoFilledRef.current = true;
    void fillEntry(matchedEntry);
  }, [authState, fillEntry, inSession, matchedEntry]);

  const logins = useMemo(() => {
    const q = search.trim().toLowerCase();
    const domainHint = domain?.toLowerCase() ?? "";
    const all = entries.filter(
      (e) => !e.item.trashedAt && isLoginItem(e.item),
    );
    const filtered = q
      ? all.filter((e) => {
          const login = isLoginItem(e.item) ? e.item : null;
          if (!login) return false;
          return (
            login.title.toLowerCase().includes(q) ||
            login.username.toLowerCase().includes(q) ||
            (login.email ?? "").toLowerCase().includes(q) ||
            login.url.toLowerCase().includes(q)
          );
        })
      : all;

    if (!domainHint) return filtered;
    return [...filtered].sort((a, b) => {
      const aMatch =
        isLoginItem(a.item) && a.item.url.toLowerCase().includes(domainHint)
          ? 0
          : 1;
      const bMatch =
        isLoginItem(b.item) && b.item.url.toLowerCase().includes(domainHint)
          ? 0
          : 1;
      return aMatch - bMatch;
    });
  }, [domain, entries, search]);

  const handleUnlock = async () => {
    if (!password) return;
    setUnlocking(true);
    try {
      await unlockWithMasterPassword(password);
      clearPendingOnboardingPassword();
      setPassword("");
    } catch (err) {
      Alert.alert(
        "Unlock failed",
        err instanceof Error ? err.message : "Incorrect Master Password.",
      );
    } finally {
      setUnlocking(false);
    }
  };

  const copyField = (id: string, value: string, label: string) => {
    markItemUsed(id);
    void copySensitiveToClipboard(value).then(() => {
      Alert.alert("Copied", `${label} copied (auto-clears in 30s).`);
    });
  };

  const renderHeader = (title: string) => (
    <View style={styles.header}>
      <Pressable
        accessibilityRole="button"
        accessibilityLabel="Close"
        onPress={handleClose}
        style={[
          styles.backBtn,
          { backgroundColor: theme.card, borderColor: theme.cardBorder },
        ]}
      >
        <Ionicons name="close" size={20} color={theme.textPrimary} />
      </Pressable>
      <Text numberOfLines={1} style={[styles.headerTitle, { color: theme.textPrimary }]}>
        {title}
      </Text>
      <View style={styles.headerSpacer} />
    </View>
  );

  if (authState === "UNAUTHENTICATED") {
    return (
      <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
        {renderHeader("Autofill")}
        <View style={styles.center}>
          <Text style={[styles.msg, { color: theme.textMuted }]}>
            Sign in to PassLuma to autofill credentials.
          </Text>
          <Pressable
            accessibilityRole="button"
            onPress={() => router.replace("/")}
            style={[styles.primaryBtn, { backgroundColor: theme.accentPrimary }]}
          >
            <Text style={styles.primaryBtnText}>Open PassLuma</Text>
          </Pressable>
        </View>
      </SafeAreaView>
    );
  }

  if (authState !== "VAULT_UNLOCKED") {
    return (
      <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
        {renderHeader("Unlock for Autofill")}
        <View style={styles.content}>
          {domain ? (
            <Text style={[styles.contextHint, { color: theme.textMuted }]}>
              Requested by {domain}
            </Text>
          ) : null}
          <GroupedCard label="Master Password">
            <View style={styles.field}>
              <TextInput
                autoCapitalize="none"
                autoFocus={!biometricsEnabled}
                placeholder="Enter Master Password"
                placeholderTextColor={theme.textMuted}
                secureTextEntry
                style={[styles.input, { color: theme.textPrimary }]}
                value={password}
                onChangeText={setPassword}
                onSubmitEditing={() => void handleUnlock()}
              />
            </View>
            <CardDivider />
            <Pressable
              accessibilityRole="button"
              disabled={unlocking || password.length === 0}
              onPress={() => void handleUnlock()}
              style={styles.actionRow}
            >
              {unlocking ? (
                <ActivityIndicator color={theme.accentBright} />
              ) : (
                <Text style={{ color: theme.accentBright, fontWeight: "700" }}>
                  Unlock vault
                </Text>
              )}
            </Pressable>
          </GroupedCard>
          {biometricsEnabled ? (
            <Pressable
              accessibilityRole="button"
              disabled={unlocking}
              onPress={() => void handleBiometric(false)}
              style={[
                styles.bioBtn,
                { backgroundColor: theme.card, borderColor: theme.cardBorder },
              ]}
            >
              <Ionicons
                name="finger-print-outline"
                size={20}
                color={theme.accentBright}
              />
              <Text style={{ color: theme.textPrimary, fontWeight: "600" }}>
                Unlock with biometrics
              </Text>
            </Pressable>
          ) : null}
        </View>
      </SafeAreaView>
    );
  }

  const login =
    matchedEntry && isLoginItem(matchedEntry.item) ? matchedEntry.item : null;

  if (matchedEntry && login && !inSession) {
    return (
      <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
        {renderHeader("Autofill")}
        <ScrollView contentContainerStyle={styles.content}>
          <GroupedCard label={entryTitle(matchedEntry.item)}>
            <Pressable
              accessibilityRole="button"
              disabled={!login.username}
              onPress={() => copyField(matchedEntry.id, login.username, "Username")}
              style={styles.row}
            >
              <View style={styles.col}>
                <Text style={[styles.label, { color: theme.textMuted }]}>
                  Username
                </Text>
                <Text style={[styles.value, { color: theme.textPrimary }]}>
                  {login.username || "—"}
                </Text>
              </View>
              <Ionicons
                name="copy-outline"
                size={20}
                color={theme.accentBright}
              />
            </Pressable>
            <CardDivider />
            <Pressable
              accessibilityRole="button"
              onPress={() => copyField(matchedEntry.id, login.password, "Password")}
              style={styles.row}
            >
              <View style={styles.col}>
                <Text style={[styles.label, { color: theme.textMuted }]}>
                  Password
                </Text>
                <Text style={[styles.value, { color: theme.textPrimary }]}>
                  ••••••••••••
                </Text>
              </View>
              <Ionicons
                name="copy-outline"
                size={20}
                color={theme.accentBright}
              />
            </Pressable>
            <CardDivider />
            <Pressable
              accessibilityRole="button"
              onPress={() =>
                router.push({
                  pathname: "/item/[id]",
                  params: { id: matchedEntry.id },
                })
              }
              style={styles.actionRow}
            >
              <Text style={{ color: theme.accentBright, fontWeight: "600" }}>
                Open full item
              </Text>
            </Pressable>
          </GroupedCard>
        </ScrollView>
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={[styles.safe, { backgroundColor: theme.canvas }]}>
      {renderHeader(domain ? `Autofill · ${domain}` : "Choose login to autofill")}
      <View
        style={[
          styles.searchBar,
          { backgroundColor: theme.card, borderColor: theme.cardBorder },
        ]}
      >
        <Ionicons name="search" size={18} color={theme.textMuted} />
        <TextInput
          autoFocus
          placeholder="Search logins to autofill"
          placeholderTextColor={theme.textMuted}
          style={[styles.searchInput, { color: theme.textPrimary }]}
          value={search}
          onChangeText={setSearch}
        />
        {search.length > 0 ? (
          <Pressable onPress={() => setSearch("")}>
            <Ionicons name="close-circle" size={18} color={theme.textMuted} />
          </Pressable>
        ) : null}
      </View>

      <FlatList
        data={logins}
        keyExtractor={(item) => item.id}
        contentContainerStyle={styles.pickerList}
        keyboardShouldPersistTaps="handled"
        ItemSeparatorComponent={() => <View style={styles.sep} />}
        renderItem={({ item }) => (
          <Pressable
            accessibilityRole="button"
            onPress={() => void fillEntry(item)}
            style={({ pressed }) => [
              styles.pickRow,
              {
                backgroundColor: theme.card,
                borderColor: theme.cardBorder,
                opacity: pressed ? 0.75 : 1,
              },
            ]}
          >
            <VaultItemIcon item={item.item} size="sm" />
            <View style={styles.col}>
              <Text
                numberOfLines={1}
                style={[styles.pickTitle, { color: theme.textPrimary }]}
              >
                {entryTitle(item.item)}
              </Text>
              <Text
                numberOfLines={1}
                style={[styles.pickSub, { color: theme.textMuted }]}
              >
                {entrySubtitle(item.item)}
              </Text>
            </View>
            <Ionicons
              name="arrow-forward-circle-outline"
              size={22}
              color={theme.accentBright}
            />
          </Pressable>
        )}
        ListEmptyComponent={
          <View style={styles.center}>
            <Text style={[styles.msg, { color: theme.textMuted }]}>
              No matching logins found.
            </Text>
          </View>
        }
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1 },
  header: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "space-between",
    paddingHorizontal: 16,
    paddingVertical: 10,
  },
  backBtn: {
    width: 40,
    height: 40,
    borderRadius: 20,
    borderWidth: 1,
    alignItems: "center",
    justifyContent: "center",
  },
  headerTitle: { fontSize: 17, fontWeight: "700", flex: 1, textAlign: "center", marginHorizontal: 8 },
  headerSpacer: { width: 40 },
  content: { paddingHorizontal: 16, paddingTop: 12 },
  contextHint: { fontSize: 13, marginBottom: 12, textAlign: "center" },
  center: {
    flex: 1,
    alignItems: "center",
    justifyContent: "center",
    padding: 24,
    gap: 16,
  },
  msg: { fontSize: 15, textAlign: "center" },
  field: { paddingHorizontal: 16, paddingVertical: 14 },
  input: { fontSize: 16, paddingVertical: 4 },
  row: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 16,
    paddingVertical: 14,
  },
  col: { flex: 1 },
  label: { fontSize: 12, marginBottom: 4 },
  value: { fontSize: 16, fontWeight: "500" },
  actionRow: { padding: 16, alignItems: "center" },
  primaryBtn: {
    paddingHorizontal: 22,
    paddingVertical: 12,
    borderRadius: 999,
  },
  primaryBtnText: { color: "#FFFFFF", fontSize: 15, fontWeight: "600" },
  bioBtn: {
    flexDirection: "row",
    alignItems: "center",
    justifyContent: "center",
    gap: 8,
    padding: 14,
    borderRadius: 14,
    borderWidth: 1,
  },
  searchBar: {
    flexDirection: "row",
    alignItems: "center",
    marginHorizontal: 16,
    marginBottom: 12,
    paddingHorizontal: 14,
    height: 44,
    borderRadius: 999,
    borderWidth: 1,
    gap: 10,
  },
  searchInput: { flex: 1, fontSize: 15 },
  pickerList: { paddingHorizontal: 16, paddingBottom: 32 },
  sep: { height: 8 },
  pickRow: {
    flexDirection: "row",
    alignItems: "center",
    paddingHorizontal: 14,
    paddingVertical: 12,
    borderRadius: 14,
    borderWidth: 1,
    gap: 12,
  },
  pickTitle: { fontSize: 15, fontWeight: "600", marginBottom: 2 },
  pickSub: { fontSize: 13 },
});
