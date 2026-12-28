import { checkVaultPasswordBreaches } from "@passluma/vault-core";
import {
  loadBreachCache,
  saveBreachCache,
  type StoredBreachCache,
  type StoredNotificationsState,
} from "./secure-storage";
import { isLoginItem, type MobileVaultEntry } from "./vault-helpers";

// PERF-15: Pure in-memory cache stores split out from React hooks to eliminate
// circular imports between vault-context.tsx, breach-cache.ts, and mobile-notifications.ts.

let breachMemoryCache: StoredBreachCache | null = null;
let breachDiskHydrated = false;
let breachDiskHydrationPromise: Promise<void> | null = null;
let breachFetchInFlight = false;
const breachListeners = new Set<() => void>();

function notifyBreachListeners(): void {
  for (const listener of breachListeners) {
    listener();
  }
}

export function subscribeBreachCache(listener: () => void): () => void {
  breachListeners.add(listener);
  return () => {
    breachListeners.delete(listener);
  };
}

export function getBreachCacheSnapshot() {
  return {
    memoryCache: breachMemoryCache,
    diskHydrated: breachDiskHydrated,
    fetchInFlight: breachFetchInFlight,
  };
}

export function resetBreachCacheMemory(): void {
  breachMemoryCache = null;
  breachDiskHydrated = false;
  breachDiskHydrationPromise = null;
  breachFetchInFlight = false;
  notifyBreachListeners();
}

export function computeLoginsBreachFingerprint(
  entries: readonly MobileVaultEntry[],
): string {
  return entries
    .filter((e) => !e.item.trashedAt && isLoginItem(e.item))
    .map((e) => `${e.id}:${e.revision}`)
    .sort()
    .join("|");
}

export async function hydrateBreachCacheFromDisk(): Promise<void> {
  if (breachDiskHydrated) return;
  if (!breachDiskHydrationPromise) {
    breachDiskHydrationPromise = loadBreachCache()
      .then((loaded) => {
        if (loaded && !breachMemoryCache) {
          breachMemoryCache = loaded;
        }
        breachDiskHydrated = true;
        notifyBreachListeners();
      })
      .catch(() => {
        breachDiskHydrated = true;
        notifyBreachListeners();
      });
  }
  await breachDiskHydrationPromise;
}

export async function runBreachCheckAndPersist(
  entries: readonly MobileVaultEntry[],
  force: boolean,
): Promise<void> {
  const logins = entries
    .filter((e) => !e.item.trashedAt && isLoginItem(e.item))
    .map((e) => ({
      itemId: e.id,
      revision: e.revision,
      plaintext: e.item as Extract<typeof e.item, { schema: 1 }>,
    }));
  const fingerprint = logins
    .map((l) => `${l.itemId}:${l.revision}`)
    .sort()
    .join("|");

  if (!force && breachMemoryCache && breachMemoryCache.fingerprint === fingerprint) {
    return;
  }
  if (breachFetchInFlight) return;
  breachFetchInFlight = true;
  notifyBreachListeners();
  try {
    const res = await checkVaultPasswordBreaches(logins);
    const compromisedByItemId: Record<string, number> = {};
    for (const [id, count] of Object.entries(res.compromisedByItemId)) {
      if (count > 0) compromisedByItemId[id] = count;
    }
    const nextCache: StoredBreachCache = {
      fingerprint,
      compromisedByItemId,
      checkedAt: Date.now(),
    };
    breachMemoryCache = nextCache;
    void saveBreachCache(nextCache).catch(() => undefined);
  } catch {
    // Keep any previously cached breach counts on transient offline errors
  } finally {
    breachFetchInFlight = false;
    notifyBreachListeners();
  }
}

let notificationsCachedState: StoredNotificationsState | null = null;
const notificationListeners = new Set<() => void>();

export function notifyNotificationListeners(): void {
  for (const listener of notificationListeners) {
    listener();
  }
}

export function subscribeNotificationState(listener: () => void): () => void {
  notificationListeners.add(listener);
  return () => {
    notificationListeners.delete(listener);
  };
}

export function getCachedNotificationsState(): StoredNotificationsState | null {
  return notificationsCachedState;
}

export function setCachedNotificationsState(
  next: StoredNotificationsState | null,
): void {
  notificationsCachedState = next;
  notifyNotificationListeners();
}

export function resetMobileNotificationsMemoryCache(): void {
  notificationsCachedState = null;
  resetBreachCacheMemory();
  notifyNotificationListeners();
}
