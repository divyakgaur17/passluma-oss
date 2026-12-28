import { useCallback, useEffect, useMemo, useState } from "react";
import type { CloudVaultMetadata } from "./api-client";
import { useVaultBreachCounts } from "./breach-cache";
import {
  getCachedNotificationsState,
  resetMobileNotificationsMemoryCache,
  setCachedNotificationsState,
  subscribeNotificationState,
} from "./mobile-cache-stores";
import {
  DEFAULT_NOTIFICATIONS_STATE,
  loadNotificationsState,
  saveNotificationsState,
  type StoredNotificationsState,
} from "./secure-storage";
import {
  useVault,
  type MobileIncomingShare,
  type MobileShareLink,
} from "./vault-context";
import {
  entryTitle,
  isLoginItem,
  type MobileVaultEntry,
} from "./vault-helpers";

export type MobileNotificationCategory = "security" | "account";

export type MobileNotificationItem = {
  id: string;
  category: MobileNotificationCategory;
  severity: "danger" | "warning" | "info";
  title: string;
  body: string;
  timestampMs: number;
  read: boolean;
  route: string;
};

export { resetMobileNotificationsMemoryCache };

export function formatNotificationDateGroup(timestampMs: number): string {
  const date = new Date(timestampMs);
  if (!Number.isFinite(date.getTime())) return "Recent";
  const day = date.getDate();
  const month = date.toLocaleString("en-US", { month: "long" });
  const year = date.getFullYear();
  return `${day} ${month} ${year}`;
}

export function deriveMobileNotifications(params: {
  entries: readonly MobileVaultEntry[];
  vaultMeta: CloudVaultMetadata | null;
  incomingShares: readonly MobileIncomingShare[];
  shareLinks: readonly MobileShareLink[];
  compromisedBreachCounts: Readonly<Record<string, number>>;
  readIds: ReadonlySet<string>;
  nowMs?: number;
}): MobileNotificationItem[] {
  const now = params.nowMs ?? Date.now();
  const alerts: MobileNotificationItem[] = [];

  // 1. Compromised password alerts (HIBP k-anonymity matches)
  // PERF-2: Read compromisedBreachCounts directly instead of running full-vault
  // zxcvbn analyzePasswordHealth() on every notification/sync tick.
  let compromisedShown = 0;
  for (const entry of params.entries) {
    if (compromisedShown >= 8) break;
    if (entry.item.trashedAt || !isLoginItem(entry.item)) continue;
    const count = params.compromisedBreachCounts[entry.id] ?? 0;
    if (count <= 0) continue;
    compromisedShown += 1;
    const id = `sec_compromised_${entry.id}`;
    alerts.push({
      id,
      category: "security",
      severity: "danger",
      title: "Compromised password alert",
      body: `Your password for ${entryTitle(entry.item)} appeared in a known data breach.`,
      timestampMs: entry.updatedAt || now,
      read: params.readIds.has(id),
      route: `/item/${entry.id}`,
    });
  }

  // 2. Recovery Key reminder
  if (params.vaultMeta && !params.vaultMeta.recoveryEnvelope) {
    const id = "sec_recovery_key";
    alerts.push({
      id,
      category: "security",
      severity: "warning",
      title: "Set up your Recovery Key",
      body: "Create an encrypted Recovery Key so you can regain access if you forget your Master Password.",
      timestampMs: now,
      read: params.readIds.has(id),
      route: "/settings/recovery",
    });
  }

  // 3. Pending incoming shared items
  for (const share of params.incomingShares) {
    if (share.status !== "pending" || share.expired) continue;
    const id = `acc_share_in_${share.shareId}`;
    const itemName = share.plaintext
      ? entryTitle(share.plaintext)
      : share.itemLabel || "a vault item";
    alerts.push({
      id,
      category: "account",
      severity: "info",
      title: "New login shared with you",
      body: `${share.ownerEmail} shared "${itemName}" with you. Tap to accept.`,
      timestampMs: Date.parse(share.createdAt) || now,
      read: params.readIds.has(id),
      route: "/tools/sharing",
    });
  }

  return alerts.sort((a, b) => b.timestampMs - a.timestampMs);
}

export function useMobileNotifications() {
  const { authState, entries, vaultMeta, incomingShares, shareLinks } =
    useVault();
  const { compromisedByItemId, hydrated: breachHydrated, checking: breachChecking, hasChecked: breachChecked } =
    useVaultBreachCounts();
  const [, setVersion] = useState(0);

  useEffect(() => {
    return subscribeNotificationState(() => setVersion((v) => v + 1));
  }, []);

  useEffect(() => {
    if (authState !== "VAULT_UNLOCKED") {
      return;
    }
    if (!getCachedNotificationsState()) {
      void loadNotificationsState().then((loaded) => {
        setCachedNotificationsState(loaded);
      });
    }
  }, [authState]);

  const cachedState = getCachedNotificationsState();
  const state = cachedState ?? DEFAULT_NOTIFICATIONS_STATE;

  const notifications = useMemo(() => {
    if (authState !== "VAULT_UNLOCKED") return [];
    return deriveMobileNotifications({
      entries,
      vaultMeta,
      incomingShares,
      shareLinks,
      compromisedBreachCounts: compromisedByItemId,
      readIds: new Set(state.readIds),
    });
  }, [
    authState,
    compromisedByItemId,
    entries,
    incomingShares,
    shareLinks,
    state.readIds,
    vaultMeta,
  ]);

  const loading =
    authState === "VAULT_UNLOCKED" &&
    (!cachedState || !breachHydrated || (!breachChecked && breachChecking));

  const unreadCount = useMemo(
    () => notifications.filter((n) => !n.read).length,
    [notifications],
  );

  const markRead = useCallback(async (id: string) => {
    const base = getCachedNotificationsState() ?? (await loadNotificationsState());
    if (base.readIds.includes(id)) return;
    const next: StoredNotificationsState = {
      ...base,
      readIds: [...base.readIds, id],
    };
    setCachedNotificationsState(next);
    await saveNotificationsState(next);
  }, []);

  const markAllRead = useCallback(async () => {
    const base = getCachedNotificationsState() ?? (await loadNotificationsState());
    const merged = Array.from(
      new Set([...base.readIds, ...notifications.map((n) => n.id)]),
    );
    const next: StoredNotificationsState = {
      ...base,
      readIds: merged,
    };
    setCachedNotificationsState(next);
    await saveNotificationsState(next);
  }, [notifications]);

  const dismissGetStarted = useCallback(async () => {
    const base = getCachedNotificationsState() ?? (await loadNotificationsState());
    const next: StoredNotificationsState = {
      ...base,
      dismissedGetStarted: true,
    };
    setCachedNotificationsState(next);
    await saveNotificationsState(next);
  }, []);

  return {
    notifications,
    loading,
    unreadCount,
    getStartedDismissed: state.dismissedGetStarted,
    markRead,
    markAllRead,
    dismissGetStarted,
  };
}
