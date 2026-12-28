import { useCallback, useEffect, useMemo, useState } from "react";
import {
  computeLoginsBreachFingerprint,
  getBreachCacheSnapshot,
  hydrateBreachCacheFromDisk,
  resetBreachCacheMemory,
  runBreachCheckAndPersist,
  subscribeBreachCache,
} from "./mobile-cache-stores";
import { useVault } from "./vault-context";
import { isLoginItem } from "./vault-helpers";

export {
  computeLoginsBreachFingerprint,
  hydrateBreachCacheFromDisk,
  resetBreachCacheMemory,
};

/**
 * Shared persisted HIBP breach-count hook used by Notifications, For You,
 * and Password Health so compromised counts render instantaneously on mount
 * without flashing empty states or jumping scores.
 */
export function useVaultBreachCounts() {
  const { authState, entries } = useVault();
  const [, setTick] = useState(0);

  useEffect(() => {
    return subscribeBreachCache(() => setTick((t) => t + 1));
  }, []);

  useEffect(() => {
    if (authState !== "VAULT_UNLOCKED") return;
    let cancelled = false;
    void hydrateBreachCacheFromDisk().then(() => {
      if (cancelled) return;
      void runBreachCheckAndPersist(entries, false);
    });
    return () => {
      cancelled = true;
    };
  }, [authState, entries]);

  const activeLoginIdSet = useMemo(() => {
    const set = new Set<string>();
    for (const e of entries) {
      if (!e.item.trashedAt && isLoginItem(e.item)) {
        set.add(e.id);
      }
    }
    return set;
  }, [entries]);

  const { memoryCache, diskHydrated, fetchInFlight } = getBreachCacheSnapshot();

  const compromisedByItemId = useMemo(() => {
    if (authState !== "VAULT_UNLOCKED" || !memoryCache) return {};
    const filtered: Record<string, number> = {};
    for (const [id, count] of Object.entries(memoryCache.compromisedByItemId)) {
      if (activeLoginIdSet.has(id) && count > 0) {
        filtered[id] = count;
      }
    }
    return filtered;
  }, [activeLoginIdSet, authState, memoryCache]);

  const refresh = useCallback(() => {
    if (authState !== "VAULT_UNLOCKED") return;
    void runBreachCheckAndPersist(entries, true);
  }, [authState, entries]);

  return {
    compromisedByItemId,
    hydrated: diskHydrated || memoryCache !== null,
    checking: fetchInFlight,
    hasChecked: memoryCache !== null,
    refresh,
  };
}
